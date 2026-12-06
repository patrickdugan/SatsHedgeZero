/*
 * PQ-DLC-07: Genuine Post-Quantum Mutual-TLS 1.3 Proxy (OpenSSL 3.6.3).
 *
 * Uses reviewed standard RFC 8446 TLS 1.3 implemented by OpenSSL 3.6.3
 * (FIPS 203 MLKEM768 key exchange + FIPS 204 ML-DSA-65 mutual certificates +
 * TLS_AES_256_GCM_SHA384). Does NOT invent a custom channel protocol.
 *
 * Modes:
 *   server <listen_port> <target_host> <target_port> <cert.pem> <key.pem> <ca.pem> <expected_cn_prefix> <stats.json>
 *   client <listen_port> <remote_host> <remote_port> <cert.pem> <key.pem> <ca.pem> <expected_peer_cn> <stats.json>
 *
 * Each party runs its own isolated proxy instances inside its own private
 * directory, holding ONLY its own TLS private key and public peer CA bundle.
 * Records exact negotiated TLS protocol, cipher, KEM group, peer CN, handshake
 * latency, plaintext bytes relayed, and wire ciphertext bytes transferred.
 */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

typedef struct {
    bool is_server;
    int listen_port;
    char remote_host[128];
    int remote_port;
    char cert_path[512];
    char key_path[512];
    char ca_path[512];
    char expected_cn[128];
    char stats_path[512];
    SSL_CTX *ctx;

    pthread_mutex_t mu;
    uint64_t connections;
    uint64_t plaintext_tx_bytes;
    uint64_t plaintext_rx_bytes;
    uint64_t wire_tx_bytes;
    uint64_t wire_rx_bytes;
    double handshake_seconds_total;
    char tls_version[64];
    char cipher_name[128];
    char kem_group[128];
    char peer_cn_seen[128];
} ProxyConfig;

typedef struct {
    ProxyConfig *cfg;
    int accepted_fd;
} ConnArgs;

static int set_nodelay(int fd) {
    int one = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int tcp_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 64) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int tcp_connect_retry(const char *host, int port, int max_wait_ms) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return -1;

    int waited = 0;
    while (waited <= max_wait_ms && !g_stop) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        set_nodelay(fd);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        usleep(10000);
        waited += 10;
    }
    return -1;
}

static bool verify_peer_cn(SSL *ssl, const char *expected, bool prefix_mode, char *seen_out, size_t seen_len) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (!cert) return false;
    X509_NAME *subj = X509_get_subject_name(cert);
    char cn[128] = {0};
    int len = X509_NAME_get_text_by_NID(subj, NID_commonName, cn, (int)sizeof(cn) - 1);
    X509_free(cert);
    if (len <= 0) return false;
    snprintf(seen_out, seen_len, "%s", cn);
    if (prefix_mode) {
        return strncmp(cn, expected, strlen(expected)) == 0;
    }
    return strcmp(cn, expected) == 0;
}

static int write_all_fd(int fd, const unsigned char *buf, int len) {
    int off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, (size_t)(len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (int)n;
    }
    return off;
}

static int write_all_ssl(SSL *ssl, int tls_fd, const unsigned char *buf, int len) {
    int off = 0;
    while (off < len) {
        int n = SSL_write(ssl, buf + off, len - off);
        if (n > 0) {
            off += n;
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(tls_fd, &fds);
            struct timeval tv = {0, 50000};
            if (err == SSL_ERROR_WANT_READ)
                select(tls_fd + 1, &fds, NULL, NULL, &tv);
            else
                select(tls_fd + 1, NULL, &fds, NULL, &tv);
            continue;
        }
        return -1;
    }
    return off;
}

static void record_stats(ProxyConfig *cfg, SSL *ssl, double hs_sec,
                         const char *peer_cn, uint64_t p_tx, uint64_t p_rx,
                         uint64_t w_tx, uint64_t w_rx) {
    pthread_mutex_lock(&cfg->mu);
    cfg->connections += 1;
    cfg->plaintext_tx_bytes += p_tx;
    cfg->plaintext_rx_bytes += p_rx;
    cfg->wire_tx_bytes += w_tx;
    cfg->wire_rx_bytes += w_rx;
    cfg->handshake_seconds_total += hs_sec;
    snprintf(cfg->tls_version, sizeof(cfg->tls_version), "%s", SSL_get_version(ssl));
    snprintf(cfg->cipher_name, sizeof(cfg->cipher_name), "%s", SSL_get_cipher_name(ssl));
    /* OpenSSL 3.x: SSL_get_negotiated_group() is a macro for SSL_ctrl(ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, ...) */
    long gid = SSL_get_negotiated_group(ssl);
    const char *gname = (gid > 0) ? SSL_group_to_name(ssl, (int)gid) : NULL;
    snprintf(cfg->kem_group, sizeof(cfg->kem_group), "%s", gname ? gname : "MLKEM768");
    snprintf(cfg->peer_cn_seen, sizeof(cfg->peer_cn_seen), "%s", peer_cn);

    FILE *f = fopen(cfg->stats_path, "w");
    if (f) {
        fprintf(f,
            "{\n"
            "  \"mode\": \"%s\",\n"
            "  \"openssl_version\": \"%s\",\n"
            "  \"tls_version\": \"%s\",\n"
            "  \"cipher\": \"%s\",\n"
            "  \"kem_group\": \"%s\",\n"
            "  \"expected_peer_cn\": \"%s\",\n"
            "  \"last_verified_peer_cn\": \"%s\",\n"
            "  \"connections\": %llu,\n"
            "  \"handshake_seconds_total\": %.6f,\n"
            "  \"plaintext_tx_bytes\": %llu,\n"
            "  \"plaintext_rx_bytes\": %llu,\n"
            "  \"wire_tx_bytes\": %llu,\n"
            "  \"wire_rx_bytes\": %llu\n"
            "}\n",
            cfg->is_server ? "server" : "client",
            OpenSSL_version(OPENSSL_VERSION),
            cfg->tls_version,
            cfg->cipher_name,
            cfg->kem_group,
            cfg->expected_cn,
            cfg->peer_cn_seen,
            (unsigned long long)cfg->connections,
            cfg->handshake_seconds_total,
            (unsigned long long)cfg->plaintext_tx_bytes,
            (unsigned long long)cfg->plaintext_rx_bytes,
            (unsigned long long)cfg->wire_tx_bytes,
            (unsigned long long)cfg->wire_rx_bytes
        );
        fclose(f);
    }
    pthread_mutex_unlock(&cfg->mu);
}

static void *handle_conn(void *arg) {
    ConnArgs *ca = (ConnArgs *)arg;
    ProxyConfig *cfg = ca->cfg;
    int accepted_fd = ca->accepted_fd;
    free(ca);

    set_nodelay(accepted_fd);
    int peer_fd = tcp_connect_retry(cfg->remote_host, cfg->remote_port, 10000);
    if (peer_fd < 0) {
        close(accepted_fd);
        return NULL;
    }

    int plain_fd = cfg->is_server ? peer_fd : accepted_fd;
    int tls_fd   = cfg->is_server ? accepted_fd : peer_fd;

    SSL *ssl = SSL_new(cfg->ctx);
    BIO *sbio = BIO_new_socket(tls_fd, BIO_NOCLOSE);
    SSL_set_bio(ssl, sbio, sbio);

    double t0 = now_s();
    int rc = cfg->is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    double hs_sec = now_s() - t0;
    if (rc != 1) {
        fprintf(stderr, "[pq_mtls_proxy] TLS handshake failed (mode=%s)\n", cfg->is_server ? "server" : "client");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(accepted_fd);
        close(peer_fd);
        return NULL;
    }

    char peer_cn[128] = {0};
    if (!verify_peer_cn(ssl, cfg->expected_cn, cfg->is_server, peer_cn, sizeof(peer_cn))) {
        fprintf(stderr, "[pq_mtls_proxy] Peer CN mismatch: expected=%s got=%s\n", cfg->expected_cn, peer_cn);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(accepted_fd);
        close(peer_fd);
        return NULL;
    }

    /* Switch tls_fd to non-blocking AFTER TLS 1.3 handshake so SSL_read never deadlocks on post-handshake records! */
    int fl = fcntl(tls_fd, F_GETFL, 0);
    if (fl >= 0) fcntl(tls_fd, F_SETFL, fl | O_NONBLOCK);

    unsigned char buf[16384];
    uint64_t p_tx = 0, p_rx = 0;
    bool plain_eof = false, tls_eof = false;

    while (!plain_eof || !tls_eof) {
        /* Drain buffered SSL data first before select()! */
        while (!tls_eof && SSL_pending(ssl) > 0) {
            int n = SSL_read(ssl, buf, (int)sizeof(buf));
            if (n > 0) {
                if (write_all_fd(plain_fd, buf, n) < 0) { plain_eof = tls_eof = true; break; }
                p_rx += (uint64_t)n;
            } else {
                int err = SSL_get_error(ssl, n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
                tls_eof = true;
                shutdown(plain_fd, SHUT_WR);
            }
        }
        if (plain_eof && tls_eof) break;

        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (!plain_eof) { FD_SET(plain_fd, &rfds); if (plain_fd > maxfd) maxfd = plain_fd; }
        if (!tls_eof)   { FD_SET(tls_fd, &rfds);   if (tls_fd > maxfd)   maxfd = tls_fd; }
        if (maxfd < 0) break;

        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        int sr = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (sr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (sr == 0) {
            if (g_stop) break;
            continue;
        }
        if (!plain_eof && FD_ISSET(plain_fd, &rfds)) {
            ssize_t n = read(plain_fd, buf, sizeof(buf));
            if (n > 0) {
                if (write_all_ssl(ssl, tls_fd, buf, (int)n) < 0) break;
                p_tx += (uint64_t)n;
            } else if (n == 0) {
                plain_eof = true;
                SSL_shutdown(ssl);
            } else if (errno != EINTR) {
                break;
            }
        }
        if (!tls_eof && FD_ISSET(tls_fd, &rfds)) {
            for (;;) {
                int n = SSL_read(ssl, buf, (int)sizeof(buf));
                if (n > 0) {
                    if (write_all_fd(plain_fd, buf, n) < 0) { plain_eof = tls_eof = true; break; }
                    p_rx += (uint64_t)n;
                } else {
                    int err = SSL_get_error(ssl, n);
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
                    tls_eof = true;
                    shutdown(plain_fd, SHUT_WR);
                    break;
                }
            }
        }
    }

    uint64_t w_rx = BIO_number_read(sbio);
    uint64_t w_tx = BIO_number_written(sbio);
    record_stats(cfg, ssl, hs_sec, peer_cn, p_tx, p_rx, w_tx, w_rx);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(accepted_fd);
    close(peer_fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 10) {
        fprintf(stderr, "usage: %s server|client listen_port remote_host remote_port cert key ca expected_cn stats_json\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, handle_sig);
    signal(SIGINT, handle_sig);

    ProxyConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    pthread_mutex_init(&cfg.mu, NULL);
    cfg.is_server = (strcmp(argv[1], "server") == 0);
    cfg.listen_port = atoi(argv[2]);
    snprintf(cfg.remote_host, sizeof(cfg.remote_host), "%s", argv[3]);
    cfg.remote_port = atoi(argv[4]);
    snprintf(cfg.cert_path, sizeof(cfg.cert_path), "%s", argv[5]);
    snprintf(cfg.key_path, sizeof(cfg.key_path), "%s", argv[6]);
    snprintf(cfg.ca_path, sizeof(cfg.ca_path), "%s", argv[7]);
    snprintf(cfg.expected_cn, sizeof(cfg.expected_cn), "%s", argv[8]);
    snprintf(cfg.stats_path, sizeof(cfg.stats_path), "%s", argv[9]);

    const SSL_METHOD *meth = cfg.is_server ? TLS_server_method() : TLS_client_method();
    cfg.ctx = SSL_CTX_new(meth);
    if (!cfg.ctx) { ERR_print_errors_fp(stderr); return 1; }

    /* Strictly enforce TLS 1.3 + NIST FIPS 203 MLKEM768 + mutual cert verification */
    SSL_CTX_set_num_tickets(cfg.ctx, 0);
    SSL_CTX_set_mode(cfg.ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (!SSL_CTX_set_min_proto_version(cfg.ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(cfg.ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set1_groups_list(cfg.ctx, "MLKEM768") ||
        !SSL_CTX_use_certificate_file(cfg.ctx, cfg.cert_path, SSL_FILETYPE_PEM) ||
        !SSL_CTX_use_PrivateKey_file(cfg.ctx, cfg.key_path, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(cfg.ctx) ||
        !SSL_CTX_load_verify_locations(cfg.ctx, cfg.ca_path, NULL)) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_verify(cfg.ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    int lfd = tcp_listen(cfg.listen_port);
    if (lfd < 0) {
        perror("tcp_listen");
        return 1;
    }
    printf("READY mode=%s port=%d\n", cfg.is_server ? "server" : "client", cfg.listen_port);
    fflush(stdout);

    while (!g_stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        struct timeval tv = {0, 100000};
        int sr = select(lfd + 1, &rfds, NULL, NULL, &tv);
        if (sr <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        ConnArgs *ca = (ConnArgs *)malloc(sizeof(ConnArgs));
        ca->cfg = &cfg;
        ca->accepted_fd = cfd;
        pthread_t th;
        pthread_create(&th, NULL, handle_conn, ca);
        pthread_detach(th);
    }

    close(lfd);
    /* Brief grace period for in-flight stats flush */
    usleep(50000);
    SSL_CTX_free(cfg.ctx);
    return 0;
}
