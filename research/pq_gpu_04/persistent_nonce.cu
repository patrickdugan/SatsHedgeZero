/* PQ-GPU-04: one fixed PQSB-01 job, several explicit nonce batches.
 * Request: little-endian uint32 count, uint32 probes, then count*32 bytes.
 * (0,0) closes the session. EOF is valid only before a complete request.
 * The protocol keeps job, device allocations, and CUDA context in one process;
 * the candidate kernel and nonce bytes are unchanged from PQSB-01.
 */
#define PQSB_NONCE_LIBRARY
#include "../pqsb_01/nonce_search.cu"
#include <algorithm>
#include <errno.h>

static uint32_t request_u32(const unsigned char *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8)
         | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static unsigned checked_arg(const char *s, unsigned low, unsigned high) {
    char *end = nullptr;
    errno = 0;
    unsigned long value = strtoul(s, &end, 10);
    if (!s[0] || *end || errno || value < low || value > high) die("invalid worker argument");
    return (unsigned)value;
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: persistent_nonce job max_count [cpu_threads]\n");
        return 2;
    }
    const double start = now_s();
    uint32_t capacity = checked_arg(argv[2], 1, 1u << 24);
    unsigned threads = argc == 4 ? checked_arg(argv[3], 1, 64) : 2;
#ifdef QSB_HOST_BUILD
    qsb_host_threads = threads;
    const char *backend = "cpu";
#else
    (void)threads;
    const char *backend = "cuda";
#endif
    NonceJob *job = (NonceJob*)calloc(1, sizeof(NonceJob));
    if (!job) die("job host allocation failed");
    nonce_load(argv[1], job);
    const size_t nonce_bytes = size_t(capacity) * 32;
    const size_t probe_capacity = size_t(64) * (job->h + 1) * 32;
    uint8_t *nonces = (uint8_t*)malloc(nonce_bytes);
    uint64_t *probe = (uint64_t*)malloc(probe_capacity);
    if (!nonces || !probe) die("worker host allocation failed");
    NonceJob *dj;
    uint8_t *dn;
    uint32_t *dh, *dc;
    uint64_t *dp;
    check(cudaMalloc((void**)&dj, sizeof(NonceJob)), "job alloc");
    check(cudaMalloc((void**)&dn, nonce_bytes), "nonce alloc");
    check(cudaMalloc((void**)&dh, NONCE_HITS * 4), "hit alloc");
    check(cudaMalloc((void**)&dc, 4), "counter alloc");
    check(cudaMalloc((void**)&dp, probe_capacity), "probe alloc");
    check(cudaMemcpy(dj, job, sizeof(NonceJob), cudaMemcpyHostToDevice), "job upload");
#ifndef QSB_HOST_BUILD
    cudaEvent_t ev_start, ev_stop;
    check(cudaEventCreate(&ev_start), "start event");
    check(cudaEventCreate(&ev_stop), "stop event");
#endif
    printf("READY protocol=1 backend=%s capacity=%u contexts=%u setup_seconds=%.9f\n",
           backend, capacity, job->h + 1, now_s() - start);
    fflush(stdout);
    unsigned long long request = 0;
    for (;;) {
        unsigned char header[8];
        size_t got = fread(header, 1, sizeof(header), stdin);
        if (!got && feof(stdin)) break;
        if (got != sizeof(header)) die("truncated request header");
        uint32_t count = request_u32(header), probes = request_u32(header + 4);
        if (!count && !probes) break;
        if (!count || count > capacity || probes > count || probes > 64)
            die("request outside worker bounds");
        rd(stdin, nonces, size_t(count) * 32);
        ++request;
        double begin = now_s();
        uint32_t zero = 0;
        check(cudaMemcpy(dn, nonces, size_t(count) * 32, cudaMemcpyHostToDevice), "nonce upload");
        check(cudaMemcpy(dc, &zero, 4, cudaMemcpyHostToDevice), "counter reset");
        double kernel_start = now_s();
        double upload_seconds = kernel_start - begin;
#ifndef QSB_HOST_BUILD
        check(cudaEventRecord(ev_start), "start event record");
#endif
        QSB_LAUNCH(nonce_kernel, (count + 127) / 128, 128, dj, dn, count, probes, dp, dc, dh);
        check(cudaGetLastError(), "launch");
#ifndef QSB_HOST_BUILD
        check(cudaEventRecord(ev_stop), "stop event record");
#endif
        check(cudaDeviceSynchronize(), "kernel sync");
        double kernel_seconds = now_s() - kernel_start;
#ifndef QSB_HOST_BUILD
        float event_ms;
        check(cudaEventElapsedTime(&event_ms, ev_start, ev_stop), "event elapsed");
#endif
        double download_start = now_s();
        uint32_t hit_count = 0, hits[NONCE_HITS];
        check(cudaMemcpy(&hit_count, dc, 4, cudaMemcpyDeviceToHost), "counter read");
        if (hit_count > NONCE_HITS) die("hit buffer overflow: entire batch rejected");
        check(cudaMemcpy(hits, dh, size_t(hit_count) * 4, cudaMemcpyDeviceToHost), "hits read");
        if (probes)
            check(cudaMemcpy(probe, dp, size_t(probes) * (job->h + 1) * 32,
                             cudaMemcpyDeviceToHost), "probes read");
        double download_seconds = now_s() - download_start;
        double work_seconds = now_s() - begin;
        std::sort(hits, hits + hit_count);
        for (uint32_t i = 0; i < hit_count; ++i) printf("HIT index=%u\n", hits[i]);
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
    cudaFree(dj); cudaFree(dn); cudaFree(dh); cudaFree(dc); cudaFree(dp);
    free(job); free(nonces); free(probe);
    return 0;
}
