/*
 * PQ-DLC-08 Track C: Post-Quantum Mutual-TLS 1.3 Proxy with Full-Duplex
 * Emulated WAN Propagation Delay (OpenSSL 3.6.3).
 *
 * Extends PQ-DLC-07's pq_mtls_proxy.c (kept untouched in research/pq_dlc_07/)
 * with an optional 10th argument `oneway_delay_us` (default 0) that schedules
 * each outbound plaintext burst onto a per-connection non-blocking delay queue
 * before `SSL_write`. Because `SSL_read` continues draining inbound records
 * concurrently while outbound bursts are in flight, full-duplex exchanges
 * overlap accurately and each synchronous round incurs exact emulated
 * RTT = 2 * oneway_delay_us (one-way delay on both client and server hops).
 *
 * Modes:
 *   server <listen_port> <target_host> <target_port> <cert.pem> <key.pem> <ca.pem> <expected_cn_prefix> <stats.json> [oneway_delay_us]
 *   client <listen_port> <remote_host> <remote_port> <cert.pem> <key.pem> <ca.pem> <expected_peer_cn> <stats.json> [oneway_delay_us]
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

typedef struct DelayChunk {
    double ready_at;
    int len;
    unsigned char *data;
    struct DelayChunk *next;
} DelayChunk;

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
    uint64_t oneway_delay_us;
    SSL_CTX *ctx;

    pthread_mutex_t mu;
    uint64_t connections;
    uint64_t plaintext_tx_bytes;
    uint64_t plaintext_rx_bytes;
    uint64_t wire_tx_bytes;
    uint64_t wire_rx_bytes;
    uint64_t delayed_bursts;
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

static void free_delay_queue(DelayChunk *head) {
    while (head) {
        DelayChunk *nx = head->next;
        free(head->data);
        free(head);
        head = nx;
    }
}

static void record_stats(ProxyConfig *cfg, SSL *ssl, double hs_sec,
                         const char *peer_cn, uint64_t p_tx, uint64_t p_rx,
                         uint64_t w_tx, uint64_t w_rx, uint64_t delayed_bursts) {
    pthread_mutex_lock(&cfg->mu);
    cfg->connections += 1;
    cfg->plaintext_tx_bytes += p_tx;
    cfg->plaintext_rx_bytes += p_rx;
    cfg->wire_tx_bytes += w_tx;
    cfg->wire_rx_bytes += w_rx;
    cfg->delayed_bursts += delayed_bursts;
    cfg->handshake_seconds_total += hs_sec;
    snprintf(cfg->tls_version, sizeof(cfg->tls_version), "%s", SSL_get_version(ssl));
    snprintf(cfg->cipher_name, sizeof(cfg->cipher_name), "%s", SSL_get_cipher_name(ssl));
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
            "  \"oneway_delay_us\": %llu,\n"
            "  \"delayed_bursts\": %llu,\n"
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
            (unsigned long long)cfg->oneway_delay_us,
            (unsigned long long)cfg->delayed_bursts,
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
        fprintf(stderr, "[pq_mtls_proxy_wan] TLS handshake failed (mode=%s)\n", cfg->is_server ? "server" : "client");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(accepted_fd);
        close(peer_fd);
        return NULL;
    }

    char peer_cn[128] = {0};
    if (!verify_peer_cn(ssl, cfg->expected_cn, cfg->is_server, peer_cn, sizeof(peer_cn))) {
        fprintf(stderr, "[pq_mtls_proxy_wan] Peer CN mismatch: expected=%s got=%s\n", cfg->expected_cn, peer_cn);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(accepted_fd);
        close(peer_fd);
        return NULL;
    }

    int fl = fcntl(tls_fd, F_GETFL, 0);
    if (fl >= 0) fcntl(tls_fd, F_SETFL, fl | O_NONBLOCK);

    unsigned char buf[16384];
    uint64_t p_tx = 0, p_rx = 0, delayed_bursts = 0;
    bool plain_eof = false, tls_eof = false, shutdown_sent = false;
    DelayChunk *q_head = NULL, *q_tail = NULL;
    double delay_s = (double)cfg->oneway_delay_us * 1e-6;

    while (!g_stop) {
        /* 1. Flush any outbound chunks whose emulated one-way flight time elapsed. */
        double cur = now_s();
        bool write_err = false;
        while (q_head && q_head->ready_at <= cur) {
            DelayChunk *c = q_head;
            q_head = c->next;
            if (!q_head) q_tail = NULL;
            if (write_all_ssl(ssl, tls_fd, c->data, c->len) < 0) {
                write_err = true;
            } else {
                p_tx += (uint64_t)c->len;
            }
            free(c->data);
            free(c);
            if (write_err) break;
        }
        if (write_err) break;

        if (plain_eof && !q_head && !shutdown_sent) {
            SSL_shutdown(ssl);
            shutdown_sent = true;
        }

        /* 2. Drain any buffered decrypted bytes from OpenSSL first. */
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
        if (plain_eof && !q_head && tls_eof) break;

        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (!plain_eof) { FD_SET(plain_fd, &rfds); if (plain_fd > maxfd) maxfd = plain_fd; }
        if (!tls_eof)   { FD_SET(tls_fd, &rfds);   if (tls_fd > maxfd)   maxfd = tls_fd; }

        struct timeval tv;
        if (q_head) {
            double rem = q_head->ready_at - now_s();
            if (rem <= 0.0) {
                tv.tv_sec = 0;
                tv.tv_usec = 0;
            } else {
                if (rem > 0.1) rem = 0.1;
                tv.tv_sec = (time_t)rem;
                tv.tv_usec = (suseconds_t)((rem - (double)tv.tv_sec) * 1e6);
                if (tv.tv_sec == 0 && tv.tv_usec < 50) tv.tv_usec = 50;
            }
        } else {
            if (maxfd < 0) break;
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
        }

        int sr = select(maxfd + 1, (maxfd >= 0 ? &rfds : NULL), NULL, NULL, &tv);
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
                if (delay_s <= 0.0) {
                    if (write_all_ssl(ssl, tls_fd, buf, (int)n) < 0) break;
                    p_tx += (uint64_t)n;
                } else {
                    DelayChunk *c = (DelayChunk *)malloc(sizeof(DelayChunk));
                    unsigned char *cp = (unsigned char *)malloc((size_t)n);
                    if (!c || !cp) { free(c); free(cp); break; }
                    memcpy(cp, buf, (size_t)n);
                    double target = now_s() + delay_s;
                    if (q_tail && target < q_tail->ready_at) target = q_tail->ready_at;
                    c->ready_at = target;
                    c->len = (int)n;
                    c->data = cp;
                    c->next = NULL;
                    if (q_tail) q_tail->next = c;
                    else q_head = c;
                    q_tail = c;
                    delayed_bursts += 1;
                }
            } else if (n == 0) {
                plain_eof = true;
                if (!q_head && !shutdown_sent) {
                    SSL_shutdown(ssl);
                    shutdown_sent = true;
                }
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

    free_delay_queue(q_head);
    uint64_t w_rx = BIO_number_read(sbio);
    uint64_t w_tx = BIO_number_written(sbio);
    record_stats(cfg, ssl, hs_sec, peer_cn, p_tx, p_rx, w_tx, w_rx, delayed_bursts);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(accepted_fd);
    close(peer_fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 10 && argc != 11) {
        fprintf(stderr, "usage: %s server|client listen_port remote_host remote_port cert key ca expected_cn stats_json [oneway_delay_us]\n", argv[0]);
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
    if (argc == 11) {
        long long v = atoll(argv[10]);
        cfg.oneway_delay_us = (v > 0) ? (uint64_t)v : 0;
    }

    const SSL_METHOD *meth = cfg.is_server ? TLS_server_method() : TLS_client_method();
    cfg.ctx = SSL_CTX_new(meth);
    if (!cfg.ctx) { ERR_print_errors_fp(stderr); return 1; }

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
    printf("READY mode=%s port=%d oneway_delay_us=%llu\n",
           cfg.is_server ? "server" : "client", cfg.listen_port,
           (unsigned long long)cfg.oneway_delay_us);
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
    usleep(50000);
    SSL_CTX_free(cfg.ctx);
    return 0;
}
