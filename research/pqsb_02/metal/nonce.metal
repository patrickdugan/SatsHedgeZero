// Explicit 256-bit sample worker. The arithmetic is from the pinned upstream solver.
#include "search.metal"

struct NonceJob {
    uint h, targets, order[10];
    ulong keys[254][4];
    uint ids[254];
    ulong bound[10][4], floor[10][4];
    uint out_blocks, nonce_at;
    uchar outputs[256];
    uint mid[11][8], blocks[11], hash_at[11];
    uchar tail[11][128];
};

static void words(device const uchar *bytes, thread uint *w, uint blocks) {
    for (uint i = 0; i < 16 * blocks; ++i) {
        uint at = 4 * i;
        w[i] = (uint(bytes[at]) << 24) | (uint(bytes[at+1]) << 16)
             | (uint(bytes[at+2]) << 8) | bytes[at+3];
    }
}

static void put_byte(thread uint *w, uint at, uchar byte) {
    uint shift = (3 - (at & 3)) * 8;
    w[at / 4] = (w[at / 4] & ~(0xffu << shift)) | (uint(byte) << shift);
}

static void hash_outputs(device const NonceJob *job, device const uchar *nonce, thread uint *out) {
    uint w[64], st[8];
    words(job->outputs, w, job->out_blocks);
    for (uint i = 0; i < 32; ++i) put_byte(w, job->nonce_at + i, nonce[i]);
    sha256_init(st);
    for (uint b = 0; b < job->out_blocks; ++b) sha256_compress(st, w + 16*b);
    for (uint i = 0; i < 8; ++i) w[i] = st[i];
    w[8] = 0x80000000u;
    for (uint i = 9; i < 15; ++i) w[i] = 0;
    w[15] = 256;
    sha256_init(out);
    sha256_compress(out, w);
}

static void nonce_digest(device const NonceJob *job, uint i, thread const uint *outputs, thread ulong *z) {
    uint w[32], st[8];
    words(job->tail[i], w, job->blocks[i]);
    for (uint b = 0; b < 32; ++b)
        put_byte(w, job->hash_at[i] + b, uchar(outputs[b/4] >> ((3 - b%4) * 8)));
    for (uint b = 0; b < 8; ++b) st[b] = job->mid[i][b];
    for (uint b = 0; b < job->blocks[i]; ++b) sha256_compress(st, w + 16*b);
    legacy_finish(st, z);
}

kernel void pqsb_nonce_layout(device ulong *out [[buffer(0)]]) {
    out[0] = sizeof(NonceJob);
    out[1] = __builtin_offsetof(NonceJob, keys);
    out[2] = __builtin_offsetof(NonceJob, ids);
    out[3] = __builtin_offsetof(NonceJob, bound);
    out[4] = __builtin_offsetof(NonceJob, floor);
    out[5] = __builtin_offsetof(NonceJob, outputs);
    out[6] = __builtin_offsetof(NonceJob, mid);
    out[7] = __builtin_offsetof(NonceJob, blocks);
    out[8] = __builtin_offsetof(NonceJob, hash_at);
    out[9] = __builtin_offsetof(NonceJob, tail);
}

kernel void pqsb_scan_nonce(device const NonceJob *job [[buffer(0)]],
                            device const uchar *nonces [[buffer(1)]],
                            constant uint &probes [[buffer(2)]],
                            device ulong *probe_out [[buffer(3)]],
                            device atomic_uint *count [[buffer(4)]],
                            device uint *hits [[buffer(5)]],
                            uint at [[thread_position_in_grid]]) {
    uint output_hash[8];
    ulong z[11][4];
    bool ready[11] = {};
    hash_outputs(job, nonces + ulong(at) * 32, output_hash);
    if (at < probes) {
        for (uint i = 0; i <= job->h; ++i) {
            nonce_digest(job, i, output_hash, z[i]);
            ready[i] = true;
            for (uint b = 0; b < 4; ++b) probe_out[(ulong(at) * (job->h+1) + i) * 4 + b] = z[i][b];
        }
    }
    int used[10];
    for (uint step = 0; step < job->h; ++step) {
        uint i = job->order[step];
        for (uint d = i; d <= i+1; ++d) {
            if (!ready[d]) {
                nonce_digest(job, d, output_hash, z[d]);
                ready[d] = true;
            }
        }
        ulong distance[4];
        legacy_double(distance, z[i+1], z[i]);
        int id = key_lookup(job->keys, job->ids, int(job->targets), distance, job->bound[i], job->floor[i]);
        if (id < 0) return;
        used[step] = id / 2;
        for (uint k = 0; k < step; ++k) if (used[k] == used[step]) return;
    }
    uint slot = atomic_fetch_add_explicit(count, 1u, memory_order_relaxed);
    if (slot < 4096) hits[slot] = at;
}
