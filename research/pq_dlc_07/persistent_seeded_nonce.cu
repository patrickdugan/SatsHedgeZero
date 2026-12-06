/* PQ-DLC-07: Persistent OS-Seeded Explicit 256-bit OP_RETURN Nonce Worker.
 *
 * Reuses PQSB-01's unchanged candidate filter (`../pqsb_01/nonce_search.cu` and
 * pinned upstream `search.cu`) verbatim via `#define PQSB_NONCE_LIBRARY`.
 *
 * Protocol (stdin binary requests -> stdout ASCII records):
 *   Request: 32-byte fresh OS-CSPRNG seed + le64 batch_id + le32 count + le32 probes (48 bytes).
 *   count == 0 closes the session cleanly.
 *
 * For each index `at in [0, count)`, the GPU derives a full 256-bit pseudorandom
 * OP_RETURN nonce:
 *     nonce[at] = SHA256(os_seed_32B || le64(batch_id) || le64(at))
 * matching Python `hashlib.sha256(seed + struct.pack("<QQ", batch_id, at)).digest()`
 * bit-for-bit, and evaluates PQSB-01's exact `nonce_outputs`, `nonce_digest`,
 * `legacy_double`, and `key_lookup` functions without modifying locktime, sequence,
 * outputs, or SIGHASH_ALL.
 *
 * This eliminates the ~85x host pipe + os.urandom transfer bottleneck measured on
 * PQ-GPU-04's host-buffered `persistent_nonce.cu` while preserving exact candidate
 * parity (verified 4-way against Python BIP143, CPU, fresh-process GPU, and
 * host-buffered persistent GPU).
 */
#define PQSB_NONCE_LIBRARY
#include "../pqsb_01/nonce_search.cu"
#include <algorithm>
#include <errno.h>

static uint32_t rd_u32_le(const unsigned char *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8)
         | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t rd_u64_le(const unsigned char *p) {
    return uint64_t(rd_u32_le(p)) | (uint64_t(rd_u32_le(p + 4)) << 32);
}

static unsigned checked_arg_u(const char *s, unsigned low, unsigned high) {
    char *end = nullptr;
    errno = 0;
    unsigned long value = strtoul(s, &end, 10);
    if (!s[0] || *end || errno || value < low || value > high) die("invalid worker argument");
    return (unsigned)value;
}

__device__ static inline uint32_t bswap32_dev(uint32_t x) {
    return ((x & 0x000000FFu) << 24)
         | ((x & 0x0000FF00u) << 8)
         | ((x & 0x00FF0000u) >> 8)
         | ((x & 0xFF000000u) >> 24);
}

__device__ static inline void derive_nonce_sha256(
    const uint32_t seed_be[8],
    uint64_t batch_id,
    uint64_t idx,
    uint8_t nonce_out[32]
) {
    uint32_t w[16], st[8];
    for (int i = 0; i < 8; ++i) w[i] = seed_be[i];
    /* Pack le64(batch_id) and le64(idx) as big-endian SHA-256 32-bit words */
    w[8]  = bswap32_dev((uint32_t)(batch_id & 0xFFFFFFFFull));
    w[9]  = bswap32_dev((uint32_t)(batch_id >> 32));
    w[10] = bswap32_dev((uint32_t)(idx & 0xFFFFFFFFull));
    w[11] = bswap32_dev((uint32_t)(idx >> 32));
    w[12] = 0x80000000u;
    w[13] = 0u;
    w[14] = 0u;
    w[15] = 384u; /* 48 bytes * 8 bits */
    sha256_init(st);
    sha256_compress(st, w);
    for (int i = 0; i < 8; ++i) {
        uint32_t v = st[i];
        nonce_out[4 * i + 0] = (uint8_t)(v >> 24);
        nonce_out[4 * i + 1] = (uint8_t)(v >> 16);
        nonce_out[4 * i + 2] = (uint8_t)(v >> 8);
        nonce_out[4 * i + 3] = (uint8_t)(v);
    }
}

struct SeedParams {
    uint32_t seed_be[8];
    uint64_t batch_id;
};

__global__ void nonce_seeded_kernel(
    const NonceJob *j,
    SeedParams sp,
    uint32_t count,
    uint32_t probes,
    uint64_t *probe_out,
    uint32_t *n_hits,
    uint32_t *hits
) {
    uint32_t at = blockIdx.x * blockDim.x + threadIdx.x;
    if (at >= count) return;

    uint8_t nonce[32];
    derive_nonce_sha256(sp.seed_be, sp.batch_id, (uint64_t)at, nonce);

    uint32_t output_hash[8];
    uint64_t z[NONCE_DIGESTS][4];
    bool ready[NONCE_DIGESTS] = {};
    nonce_outputs(j, nonce, output_hash);

    if (at < probes) {
        for (uint32_t i = 0; i <= j->h; i++) {
            nonce_digest(j, i, output_hash, z[i]);
            ready[i] = true;
            for (int b = 0; b < 4; b++)
                probe_out[((uint64_t)at * (j->h + 1) + i) * 4 + b] = z[i][b];
        }
    }

    int used[10];
    for (uint32_t step = 0; step < j->h; step++) {
        uint32_t i = j->order[step];
        for (uint32_t d = i; d <= i + 1; d++) {
            if (!ready[d]) {
                nonce_digest(j, d, output_hash, z[d]);
                ready[d] = true;
            }
        }
        uint64_t distance[4];
        legacy_double(distance, z[i + 1], z[i]);
        int id = key_lookup(j->keys, j->ids, j->targets, distance, j->bound[i], j->floor[i]);
        if (id < 0) return;
        used[step] = id / 2;
        for (uint32_t k = 0; k < step; k++)
            if (used[k] == used[step]) return;
    }

    uint32_t slot = atomicAdd(n_hits, 1);
    if (slot < NONCE_HITS) hits[slot] = at;
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: persistent_seeded_nonce job max_count [cpu_threads]\n");
        return 2;
    }
    const double start = now_s();
    uint32_t capacity = checked_arg_u(argv[2], 1, 1u << 26); /* up to 64M per batch, zero host nonce buffer! */
    unsigned threads = argc == 4 ? checked_arg_u(argv[3], 1, 64) : 4;
#ifdef QSB_HOST_BUILD
    qsb_host_threads = threads;
    const char *backend = "cpu";
#else
    (void)threads;
    const char *backend = "cuda";
#endif
    NonceJob *job = (NonceJob *)calloc(1, sizeof(NonceJob));
    if (!job) die("job host allocation failed");
    nonce_load(argv[1], job);

    const size_t probe_capacity = size_t(64) * (job->h + 1) * 32;
    uint64_t *probe = (uint64_t *)malloc(probe_capacity);
    if (!probe) die("probe host allocation failed");

    NonceJob *dj;
    uint32_t *dh, *dc;
    uint64_t *dp;
    check(cudaMalloc((void **)&dj, sizeof(NonceJob)), "job alloc");
    check(cudaMalloc((void **)&dh, NONCE_HITS * 4), "hit alloc");
    check(cudaMalloc((void **)&dc, 4), "counter alloc");
    check(cudaMalloc((void **)&dp, probe_capacity), "probe alloc");
    check(cudaMemcpy(dj, job, sizeof(NonceJob), cudaMemcpyHostToDevice), "job upload");

#ifndef QSB_HOST_BUILD
    cudaEvent_t ev_start, ev_stop;
    check(cudaEventCreate(&ev_start), "start event");
    check(cudaEventCreate(&ev_stop), "stop event");
#endif
    printf("READY protocol=seeded-v1 backend=%s capacity=%u contexts=%u setup_seconds=%.9f\n",
           backend, capacity, job->h + 1, now_s() - start);
    fflush(stdout);

    unsigned long long request = 0;
    for (;;) {
        unsigned char req[48];
        size_t got = fread(req, 1, sizeof(req), stdin);
        if (!got && feof(stdin)) break;
        if (got != sizeof(req)) die("truncated seeded request header");
        SeedParams sp;
        for (int i = 0; i < 8; ++i) {
            sp.seed_be[i] = ((uint32_t)req[4 * i + 0] << 24)
                          | ((uint32_t)req[4 * i + 1] << 16)
                          | ((uint32_t)req[4 * i + 2] << 8)
                          | ((uint32_t)req[4 * i + 3]);
        }
        sp.batch_id = rd_u64_le(req + 32);
        uint32_t count = rd_u32_le(req + 40);
        uint32_t probes = rd_u32_le(req + 44);
        if (count == 0 && probes == 0) break;
        if (count == 0 || count > capacity || probes > count || probes > 64)
            die("seeded request outside worker bounds");

        ++request;
        double begin = now_s();
        uint32_t zero = 0;
        check(cudaMemcpy(dc, &zero, 4, cudaMemcpyHostToDevice), "counter reset");
        double kernel_start = now_s();
        double upload_seconds = kernel_start - begin;
#ifndef QSB_HOST_BUILD
        check(cudaEventRecord(ev_start), "start event record");
#endif
        QSB_LAUNCH(nonce_seeded_kernel, (count + 127) / 128, 128, dj, sp, count, probes, dp, dc, dh);
        check(cudaGetLastError(), "launch");
#ifndef QSB_HOST_BUILD
        check(cudaEventRecord(ev_stop), "stop event record");
#endif
        check(cudaDeviceSynchronize(), "kernel sync");
        double kernel_seconds = now_s() - kernel_start;
#ifndef QSB_HOST_BUILD
        float event_ms = 0.0f;
        check(cudaEventElapsedTime(&event_ms, ev_start, ev_stop), "event elapsed");
#endif
        double download_start = now_s();
        uint32_t hit_count = 0, hits[NONCE_HITS];
        check(cudaMemcpy(&hit_count, dc, 4, cudaMemcpyDeviceToHost), "counter read");
        if (hit_count > NONCE_HITS) die("hit buffer overflow: decrease batch");
        if (hit_count)
            check(cudaMemcpy(hits, dh, size_t(hit_count) * 4, cudaMemcpyDeviceToHost), "hits read");
        if (probes)
            check(cudaMemcpy(probe, dp, size_t(probes) * (job->h + 1) * 32, cudaMemcpyDeviceToHost), "probes read");
        double download_seconds = now_s() - download_start;
        double work_seconds = now_s() - begin;
        std::sort(hits, hits + hit_count);

        for (uint32_t i = 0; i < hit_count; ++i)
            printf("HIT index=%u\n", hits[i]);
        for (uint32_t a = 0; a < probes; ++a)
            for (uint32_t i = 0; i <= job->h; ++i) {
                uint64_t *z = probe + (size_t(a) * (job->h + 1) + i) * 4;
                printf("DIGEST index=%u context=%u value=%016llx%016llx%016llx%016llx\n",
                       a, i, (unsigned long long)z[3], (unsigned long long)z[2],
                       (unsigned long long)z[1], (unsigned long long)z[0]);
            }
        printf("DONE backend=%s request=%llu searched=%u hits=%u kernel_seconds=%.9f "
               "upload_seconds=%.9f download_seconds=%.9f transfer_and_kernel_seconds=%.9f",
               backend, request, count, hit_count, kernel_seconds, upload_seconds,
               download_seconds, work_seconds);
#ifndef QSB_HOST_BUILD
        printf(" kernel_event_seconds=%.9f", double(event_ms) / 1000.0);
#endif
        printf("\n");
        fflush(stdout);
    }
#ifndef QSB_HOST_BUILD
    cudaEventDestroy(ev_start);
    cudaEventDestroy(ev_stop);
#endif
    cudaFree(dj); cudaFree(dh); cudaFree(dc); cudaFree(dp);
    free(job); free(probe);
    return 0;
}
