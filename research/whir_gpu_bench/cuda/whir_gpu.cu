// Bit-exact NVIDIA Blackwell (sm_120) CUDA WHIR Prover Kernels
// Field: KoalaBear P = 2^31 - 2^24 + 1 = 0x7f000001
// Hash:  Plonky3 Poseidon2KoalaBear<24> (leaf sponge rate=16, out=8)
//        and Poseidon2KoalaBear<16> (2-to-1 Merkle compress & PoW challenger)
// License: MIT

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static constexpr uint32_t KB_P = 0x7f000001u;         // 2130706433 = 2^31 - 2^24 + 1
static constexpr uint32_t KB_P_INV_NEG = 0x7effffffu; // -P^{-1} mod 2^32
static constexpr uint32_t KB_R = 0x01fffffeu;         // 2^32 mod P
static constexpr uint32_t KB_R2 = 0x17f7efe4u;        // 2^64 mod P

// Canonical Plonky3 458ef546 Poseidon2KoalaBear<16> and <24> round constants & diagonals
__constant__ uint32_t d_RC16_EXT_INIT[64] = {
    0x7ee56a48u, 0x11367045u, 0x12e41941u, 0x7ebbc12bu, 0x1970b7d5u, 0x662b60e8u, 0x3e4990c6u, 0x679f91f5u,
    0x350813bbu, 0x00874ad4u, 0x28a0081au, 0x18fa5872u, 0x5f25b071u, 0x5e5d5998u, 0x5e6fd3e7u, 0x5b2e2660u,
    0x6f1837bfu, 0x3fe6182bu, 0x1edd7ac5u, 0x57470d00u, 0x43d486d5u, 0x1982c70fu, 0x0ea53af9u, 0x61d6165bu,
    0x51639c00u, 0x2dec352cu, 0x2950e531u, 0x2d2cb947u, 0x08256cefu, 0x1a0109f6u, 0x1f51faf3u, 0x5cef1c62u,
    0x3d65e50eu, 0x33d91626u, 0x133d5a1eu, 0x0ff49b0du, 0x38900cd1u, 0x2c22cc3fu, 0x28852bb2u, 0x06c65a02u,
    0x7b2cf7bcu, 0x68016e1au, 0x15e16bc0u, 0x5248149au, 0x6dd212a0u, 0x18d6830au, 0x5001be82u, 0x64dac34eu,
    0x5902b287u, 0x426583a0u, 0x0c921632u, 0x3fe028a5u, 0x245f8e49u, 0x43bb297eu, 0x7873dbd9u, 0x3cc987dfu,
    0x286bb4ceu, 0x640a8dcdu, 0x512a8e36u, 0x03a4cf55u, 0x481837a2u, 0x03d6da84u, 0x73726ac7u, 0x760e7fdfu
};
__constant__ uint32_t d_RC16_EXT_FINAL[64] = {
    0x43e7dc24u, 0x259a5d61u, 0x27e85a3bu, 0x1b9133fau, 0x343e5628u, 0x485cd4c2u, 0x16e269f5u, 0x165b60c6u,
    0x25f683d9u, 0x124f81f9u, 0x174331f9u, 0x77344dc5u, 0x5a821dbau, 0x5fc4177fu, 0x54153bf5u, 0x5e3f1194u,
    0x3bdbf191u, 0x088c84a3u, 0x68256c9bu, 0x3c90bbc6u, 0x6846166au, 0x03f4238du, 0x463335fbu, 0x5e3d3551u,
    0x6e59ae6fu, 0x32d06cc0u, 0x596293f3u, 0x6c87edb2u, 0x08fc60b5u, 0x34bcca80u, 0x24f007f3u, 0x62731c6fu,
    0x1e1db6c6u, 0x0ca409bbu, 0x585c1e78u, 0x56e94edcu, 0x16d22734u, 0x18e11467u, 0x7b2c3730u, 0x770075e4u,
    0x35d1b18cu, 0x22be3db5u, 0x4fb1fbb7u, 0x477cb3edu, 0x7d5311c6u, 0x5b62ae7du, 0x559c5fa8u, 0x77f15048u,
    0x3211570bu, 0x490fef6au, 0x77ec311fu, 0x2247171bu, 0x4e0ac711u, 0x2edf69c9u, 0x3b5a8850u, 0x65809421u,
    0x5619b4aau, 0x362019a7u, 0x6bf9d4edu, 0x5b413dffu, 0x617e181eu, 0x5e7ab57bu, 0x33ad7833u, 0x3466c7cau
};
__constant__ uint32_t d_RC16_INT[20] = {
    0x54dfeb5du, 0x7d40afd6u, 0x722cb316u, 0x106a4573u, 0x45a7ccdbu, 0x44061375u, 0x154077a5u, 0x45744faau,
    0x4eb5e5eeu, 0x3794e83fu, 0x47c7093cu, 0x5694903cu, 0x69cb6299u, 0x373df84cu, 0x46a0df58u, 0x46b8758au,
    0x3241ebcbu, 0x0b09d233u, 0x1af42357u, 0x1e66cec2u
};
__constant__ uint32_t d_DIAG16[16] = {
    2130706431u, 1u, 2u, 1065353217u, 3u, 4u, 1065353216u, 2130706430u,
    2130706429u, 2122383361u, 1864368129u, 2130706306u, 8323072u, 266338304u, 133169152u, 127u
};

__constant__ uint32_t d_RC24_EXT_INIT[96] = {
    0x1d0939dcu, 0x6d050f8du, 0x628058adu, 0x2681385du, 0x3e3c62beu, 0x032cfad8u, 0x5a91ba3cu, 0x015a56e6u,
    0x696b889cu, 0x0dbcd780u, 0x5881b5c9u, 0x2a076f2eu, 0x55393055u, 0x6513a085u, 0x547ac78fu, 0x4281c5b8u,
    0x3e7a3f6cu, 0x34562c19u, 0x2c04e679u, 0x0ed78234u, 0x5f7a1aa9u, 0x0177640eu, 0x0ea4f8d1u, 0x15be7692u,
    0x6eafdd62u, 0x71a572c6u, 0x72416f0au, 0x31ce1ad3u, 0x2136a0cfu, 0x1507c0ebu, 0x1eb6e07au, 0x3a0ccf7bu,
    0x38e4bf31u, 0x44128286u, 0x6b05e976u, 0x244a9b92u, 0x6e4b32a8u, 0x78ee2496u, 0x4761115bu, 0x3d3a7077u,
    0x75d3c670u, 0x396a2475u, 0x26dd00b4u, 0x7df50f59u, 0x0cb922dfu, 0x0568b190u, 0x5bd3fcd6u, 0x1351f58eu,
    0x52191b5fu, 0x119171b8u, 0x1e8bb727u, 0x27d21f26u, 0x36146613u, 0x1ee817a2u, 0x71abe84eu, 0x44b88070u,
    0x5dc04410u, 0x2aeaa2f6u, 0x2b7bb311u, 0x6906884du, 0x0522e053u, 0x0c45a214u, 0x1b016998u, 0x479b1052u,
    0x3acc89beu, 0x0776021au, 0x7a34a1f5u, 0x70f87911u, 0x2caf9d9eu, 0x026aff1bu, 0x2c42468eu, 0x67726b45u,
    0x09b6f53cu, 0x73d76589u, 0x5793eeb0u, 0x29e720f3u, 0x75fc8bdfu, 0x4c2fae0eu, 0x20b41db3u, 0x7e491510u,
    0x2cadef18u, 0x57fc24d6u, 0x4d1ade4au, 0x36bf8e3cu, 0x3511b63cu, 0x64d8476fu, 0x732ba706u, 0x46634978u,
    0x0521c17cu, 0x5ee69212u, 0x3559cba9u, 0x2b33df89u, 0x653538d6u, 0x5fde8344u, 0x4091605du, 0x2933bddeu
};
__constant__ uint32_t d_RC24_EXT_FINAL[96] = {
    0x7d232359u, 0x389d82f9u, 0x259b2e6cu, 0x45a94defu, 0x0d497380u, 0x5b049135u, 0x3c268399u, 0x78feb2f9u,
    0x300a3eecu, 0x505165bbu, 0x20300973u, 0x2327c081u, 0x1a45a2f4u, 0x5b32ea2eu, 0x2d5d1a70u, 0x053e613eu,
    0x5433e39fu, 0x495529f0u, 0x1eaa1aa9u, 0x578f572au, 0x698ede71u, 0x5a0f9dbau, 0x398a2e96u, 0x0c7b2925u,
    0x2e6b9564u, 0x026b00deu, 0x7644c1e9u, 0x5c23d0bdu, 0x3470b5efu, 0x6013cf3au, 0x48747288u, 0x13b7a543u,
    0x3eaebd44u, 0x0004e60cu, 0x1e8363a2u, 0x2343259au, 0x69da0c2au, 0x06e3e4c4u, 0x1095018eu, 0x0deea348u,
    0x1f4c5513u, 0x4f9a3a98u, 0x3179112bu, 0x524abb1fu, 0x21615ba2u, 0x23ab4065u, 0x1202a1d1u, 0x21d25b83u,
    0x6ed17c2fu, 0x391e6b09u, 0x5e4ed894u, 0x6a2f58f2u, 0x5d980d70u, 0x3fa48c5eu, 0x1f6366f7u, 0x63540f5fu,
    0x6a8235edu, 0x14c12a78u, 0x6edde1c9u, 0x58ce1c22u, 0x718588bbu, 0x334313adu, 0x7478dbc7u, 0x647ad52fu,
    0x39e82049u, 0x6fee146au, 0x082c2f24u, 0x1f093015u, 0x30173c18u, 0x53f70c0du, 0x6028ab0cu, 0x2f47a1eeu,
    0x26a6780eu, 0x3540bc83u, 0x1812b49fu, 0x5149c827u, 0x631dd925u, 0x001f2deau, 0x7dc05194u, 0x3789672eu,
    0x7cabf72eu, 0x242dbe2fu, 0x0b07a51du, 0x38653650u, 0x50785c4eu, 0x60e8a7e0u, 0x07464338u, 0x3482d6e1u,
    0x08a69f1eu, 0x3f2aff24u, 0x5814c30du, 0x13fecab2u, 0x61cb291au, 0x68c8226fu, 0x5c757eeau, 0x289b4e1eu
};
__constant__ uint32_t d_RC24_INT[23] = {
    0x1395d4cau, 0x5dbac049u, 0x51fc2727u, 0x13407399u, 0x39ac6953u, 0x45e8726cu, 0x75a7311cu, 0x599f82c9u,
    0x702cf13bu, 0x026b8955u, 0x44e09bbcu, 0x2211207fu, 0x5128b4e3u, 0x591c41afu, 0x674f5c68u, 0x3981d0d3u,
    0x2d82f898u, 0x707cd267u, 0x3b4cca45u, 0x2ad0dc3cu, 0x0cb79b37u, 0x23f2f4e8u, 0x3de4e739u
};
__constant__ uint32_t d_DIAG24[24] = {
    2130706431u, 1u, 2u, 1065353217u, 3u, 4u, 1065353216u, 2130706430u,
    2130706429u, 2122383361u, 1598029825u, 1864368129u, 1997537281u, 2064121857u, 2097414145u, 2130706306u,
    8323072u, 266338304u, 133169152u, 66584576u, 33292288u, 16646144u, 4161536u, 127u
};

// ---------------------------------------------------------------------------
// KoalaBear Montgomery Device Arithmetic
// ---------------------------------------------------------------------------

__device__ __forceinline__ uint32_t kb_add(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return (s >= KB_P) ? (s - KB_P) : s;
}

__device__ __forceinline__ uint32_t kb_sub(uint32_t a, uint32_t b) {
    uint32_t d = a - b;
    return (a < b) ? (d + KB_P) : d;
}

__device__ __forceinline__ uint32_t kb_monty_mul(uint32_t a, uint32_t b) {
    uint64_t t = (uint64_t)a * (uint64_t)b;
    uint32_t m = (uint32_t)t * KB_P_INV_NEG;
    uint32_t u = (uint32_t)((t + (uint64_t)m * (uint64_t)KB_P) >> 32);
    return (u >= KB_P) ? (u - KB_P) : u;
}

__device__ __forceinline__ uint32_t kb_to_monty(uint32_t a) {
    return kb_monty_mul(a, KB_R2);
}

__device__ __forceinline__ uint32_t kb_from_monty(uint32_t a) {
    return kb_monty_mul(a, 1u);
}

__device__ __forceinline__ uint32_t kb_cube_monty(uint32_t x) {
    uint32_t x2 = kb_monty_mul(x, x);
    return kb_monty_mul(x2, x);
}

__device__ __forceinline__ uint32_t kb_pow_monty(uint32_t base_m, uint32_t exp) {
    uint32_t res = KB_R; // 1 in Montgomery form
    uint32_t b = base_m;
    while (exp > 0) {
        if (exp & 1u) res = kb_monty_mul(res, b);
        b = kb_monty_mul(b, b);
        exp >>= 1;
    }
    return res;
}

// ---------------------------------------------------------------------------
// Poseidon2 Device Permutations (Widths 16 and 24, Montgomery domain)
// ---------------------------------------------------------------------------

__device__ __forceinline__ void apply_mat4(uint32_t& x0, uint32_t& x1, uint32_t& x2, uint32_t& x3) {
    uint32_t t01 = kb_add(x0, x1);
    uint32_t t23 = kb_add(x2, x3);
    uint32_t t0123 = kb_add(t01, t23);
    uint32_t t01123 = kb_add(t0123, x1);
    uint32_t t01233 = kb_add(t0123, x3);
    uint32_t x0_2 = kb_add(x0, x0);
    uint32_t x2_2 = kb_add(x2, x2);
    x3 = kb_add(t01233, x0_2);
    x1 = kb_add(t01123, x2_2);
    x0 = kb_add(t01123, t01);
    x2 = kb_add(t01233, t23);
}

template <int W>
__device__ __forceinline__ void external_linear_layer(uint32_t s[W]) {
#pragma unroll
    for (int i = 0; i < W; i += 4) {
        apply_mat4(s[i], s[i + 1], s[i + 2], s[i + 3]);
    }
    uint32_t sums[4] = {0u, 0u, 0u, 0u};
#pragma unroll
    for (int i = 0; i < W; i += 4) {
        sums[0] = kb_add(sums[0], s[i]);
        sums[1] = kb_add(sums[1], s[i + 1]);
        sums[2] = kb_add(sums[2], s[i + 2]);
        sums[3] = kb_add(sums[3], s[i + 3]);
    }
#pragma unroll
    for (int i = 0; i < W; i += 4) {
        s[i]     = kb_add(s[i],     sums[0]);
        s[i + 1] = kb_add(s[i + 1], sums[1]);
        s[i + 2] = kb_add(s[i + 2], sums[2]);
        s[i + 3] = kb_add(s[i + 3], sums[3]);
    }
}

__device__ __forceinline__ void poseidon2_permute_16_monty(uint32_t s[16]) {
    external_linear_layer<16>(s);
#pragma unroll
    for (int r = 0; r < 4; ++r) {
#pragma unroll
        for (int i = 0; i < 16; ++i) {
            uint32_t x = kb_add(s[i], kb_to_monty(d_RC16_EXT_INIT[r * 16 + i]));
            s[i] = kb_cube_monty(x);
        }
        external_linear_layer<16>(s);
    }
#pragma unroll
    for (int r = 0; r < 20; ++r) {
        uint32_t x0 = kb_add(s[0], kb_to_monty(d_RC16_INT[r]));
        s[0] = kb_cube_monty(x0);
        uint32_t sum = s[0];
#pragma unroll
        for (int i = 1; i < 16; ++i) sum = kb_add(sum, s[i]);
#pragma unroll
        for (int i = 0; i < 16; ++i) {
            uint32_t prod = kb_monty_mul(s[i], kb_to_monty(d_DIAG16[i]));
            s[i] = kb_add(sum, prod);
        }
    }
#pragma unroll
    for (int r = 0; r < 4; ++r) {
#pragma unroll
        for (int i = 0; i < 16; ++i) {
            uint32_t x = kb_add(s[i], kb_to_monty(d_RC16_EXT_FINAL[r * 16 + i]));
            s[i] = kb_cube_monty(x);
        }
        external_linear_layer<16>(s);
    }
}

__device__ __forceinline__ void poseidon2_permute_24_monty(uint32_t s[24]) {
    external_linear_layer<24>(s);
#pragma unroll
    for (int r = 0; r < 4; ++r) {
#pragma unroll
        for (int i = 0; i < 24; ++i) {
            uint32_t x = kb_add(s[i], kb_to_monty(d_RC24_EXT_INIT[r * 24 + i]));
            s[i] = kb_cube_monty(x);
        }
        external_linear_layer<24>(s);
    }
#pragma unroll
    for (int r = 0; r < 23; ++r) {
        uint32_t x0 = kb_add(s[0], kb_to_monty(d_RC24_INT[r]));
        s[0] = kb_cube_monty(x0);
        uint32_t sum = s[0];
#pragma unroll
        for (int i = 1; i < 24; ++i) sum = kb_add(sum, s[i]);
#pragma unroll
        for (int i = 0; i < 24; ++i) {
            uint32_t prod = kb_monty_mul(s[i], kb_to_monty(d_DIAG24[i]));
            s[i] = kb_add(sum, prod);
        }
    }
#pragma unroll
    for (int r = 0; r < 4; ++r) {
#pragma unroll
        for (int i = 0; i < 24; ++i) {
            uint32_t x = kb_add(s[i], kb_to_monty(d_RC24_EXT_FINAL[r * 24 + i]));
            s[i] = kb_cube_monty(x);
        }
        external_linear_layer<24>(s);
    }
}

// ---------------------------------------------------------------------------
// Kernel 1: Batch KoalaBear Radix-2 DIT NTT (coalesced across row-major columns W)
// ---------------------------------------------------------------------------

__global__ void compute_twiddles_kernel(uint32_t* d_twiddles, uint32_t half_H, uint32_t omega_m) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < half_H) {
        d_twiddles[idx] = kb_pow_monty(omega_m, idx);
    }
}

__global__ void bitrev_to_monty_kernel(
    const uint32_t* __restrict__ d_in,
    uint32_t* __restrict__ d_out,
    uint32_t H,
    uint32_t W,
    uint32_t log_H
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t total = (uint64_t)H * (uint64_t)W;
    if (tid >= total) return;
    uint32_t row = (uint32_t)(tid / W);
    uint32_t col = (uint32_t)(tid % W);
    uint32_t rev_row = __brev(row) >> (32u - log_H);
    d_out[(uint64_t)rev_row * W + col] = kb_to_monty(d_in[tid]);
}

__global__ void ntt_stage_kernel(
    uint32_t* __restrict__ d_data,
    const uint32_t* __restrict__ d_twiddles,
    uint32_t H,
    uint32_t W,
    uint32_t stage
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t half_total = (uint64_t)(H >> 1) * (uint64_t)W;
    if (tid >= half_total) return;

    uint32_t pair = (uint32_t)(tid / W);
    uint32_t col = (uint32_t)(tid % W);

    uint32_t half_len = 1u << stage;
    uint32_t block = pair >> stage;
    uint32_t j = pair & (half_len - 1u);
    uint32_t row0 = (block << (stage + 1u)) + j;
    uint32_t row1 = row0 + half_len;

    uint32_t tw_stride = (H >> 1) >> stage;
    uint32_t tw = d_twiddles[j * tw_stride];

    uint64_t off0 = (uint64_t)row0 * W + col;
    uint64_t off1 = (uint64_t)row1 * W + col;
    uint32_t u = d_data[off0];
    uint32_t v = kb_monty_mul(d_data[off1], tw);
    d_data[off0] = kb_add(u, v);
    d_data[off1] = kb_sub(u, v);
}

__global__ void from_monty_kernel(uint32_t* __restrict__ d_data, uint64_t total) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid < total) {
        d_data[tid] = kb_from_monty(d_data[tid]);
    }
}

// ---------------------------------------------------------------------------
// Kernel 2: Poseidon2-24 Leaf Hashing + Poseidon2-16 Binary Merkle Tree
// ---------------------------------------------------------------------------

__global__ void poseidon2_leaf_kernel(
    const uint32_t* __restrict__ d_mat,
    uint32_t* __restrict__ d_layer0,
    uint32_t H,
    uint32_t W,
    int input_is_monty
) {
    uint32_t row = blockIdx.x * blockDim.x + threadIdx.x;
    if (row >= H) return;

    uint32_t s[24];
#pragma unroll
    for (int i = 0; i < 24; ++i) s[i] = 0u;

    const uint32_t* row_ptr = d_mat + (uint64_t)row * W;
    for (uint32_t pos = 0; pos < W; pos += 16u) {
        uint32_t chunk = (W - pos < 16u) ? (W - pos) : 16u;
        for (uint32_t j = 0; j < chunk; ++j) {
            uint32_t v = row_ptr[pos + j];
            s[j] = input_is_monty ? v : kb_to_monty(v);
        }
        poseidon2_permute_24_monty(s);
    }

    uint32_t* dst = d_layer0 + (uint64_t)row * 8u;
#pragma unroll
    for (int i = 0; i < 8; ++i) {
        dst[i] = s[i]; // keep in Montgomery form for internal tree compression!
    }
}

__global__ void poseidon2_compress_kernel(
    const uint32_t* __restrict__ d_prev,
    uint32_t* __restrict__ d_next,
    uint32_t next_len
) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= next_len) return;

    const uint32_t* left = d_prev + (uint64_t)(2u * idx) * 8u;
    const uint32_t* right = d_prev + (uint64_t)(2u * idx + 1u) * 8u;
    uint32_t s[16];
#pragma unroll
    for (int i = 0; i < 8; ++i) s[i] = left[i];
#pragma unroll
    for (int i = 0; i < 8; ++i) s[8 + i] = right[i];

    poseidon2_permute_16_monty(s);

    uint32_t* dst = d_next + (uint64_t)idx * 8u;
#pragma unroll
    for (int i = 0; i < 8; ++i) dst[i] = s[i];
}

// ---------------------------------------------------------------------------
// Kernel 3: Plonky3 DuplexChallenger Poseidon2-16 PoW Grinder
// ---------------------------------------------------------------------------

__global__ void poseidon2_grind_kernel(
    const uint32_t* __restrict__ d_base_state,
    uint32_t input_pos,
    uint32_t pow_bits,
    uint64_t start_witness,
    uint64_t num_candidates,
    uint32_t* __restrict__ d_found_flag,
    uint32_t* __restrict__ d_found_witness
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= num_candidates) return;
    if (*d_found_flag != 0u) return;

    uint32_t cand = (uint32_t)(start_witness + tid);
    uint32_t s[16];
#pragma unroll
    for (int i = 0; i < 16; ++i) s[i] = kb_to_monty(d_base_state[i]);
    // Exact Plonky3 DuplexChallenger::observe(cand) + duplexing():
    // overwrite s[input_pos] = cand, zero s[input_pos+1..8], add (input_pos+1) to s[8].
    s[input_pos] = kb_to_monty(cand);
    for (uint32_t i = input_pos + 1u; i < 8u; ++i) s[i] = 0u;
    s[8] = kb_add(s[8], kb_to_monty(input_pos + 1u));
    poseidon2_permute_16_monty(s);

    uint32_t out_word = kb_from_monty(s[7]);
    uint32_t mask = (pow_bits == 0u) ? 0u : ((1u << pow_bits) - 1u);
    if ((out_word & mask) == 0u) {
        if (atomicCAS(d_found_flag, 0u, 1u) == 0u) {
            *d_found_witness = cand;
        }
    }
}

// ---------------------------------------------------------------------------
// Persistent VRAM Scratch Pool (avoids repeated cudaMalloc/cudaFree overhead)
// ---------------------------------------------------------------------------

struct ScratchPool {
    uint32_t* d_buf_a = nullptr;
    size_t cap_a = 0;
    uint32_t* d_buf_b = nullptr;
    size_t cap_b = 0;
    uint32_t* d_twiddles = nullptr;
    size_t cap_tw = 0;
    uint32_t* d_tree = nullptr;
    size_t cap_tree = 0;
    size_t peak_vram_bytes = 0;

    void track() {
        size_t cur = cap_a + cap_b + cap_tw + cap_tree;
        if (cur > peak_vram_bytes) peak_vram_bytes = cur;
    }
    uint32_t* ensure(uint32_t*& ptr, size_t& cap, size_t bytes) {
        if (bytes > cap) {
            if (ptr) cudaFree(ptr);
            cudaError_t err = cudaMalloc(&ptr, bytes);
            if (err != cudaSuccess) {
                ptr = nullptr;
                cap = 0;
                return nullptr;
            }
            cap = bytes;
            track();
        }
        return ptr;
    }
    void release_all() {
        if (d_buf_a) cudaFree(d_buf_a);
        if (d_buf_b) cudaFree(d_buf_b);
        if (d_twiddles) cudaFree(d_twiddles);
        if (d_tree) cudaFree(d_tree);
        d_buf_a = d_buf_b = d_twiddles = d_tree = nullptr;
        cap_a = cap_b = cap_tw = cap_tree = 0;
    }
};

static ScratchPool g_pool;

extern "C" {

struct WhirGpuTimings {
    double h2d_ms;
    double kernel_ms;
    double d2h_ms;
    size_t peak_vram_bytes;
};

int whir_gpu_device_info(
    char* name_buf,
    int buf_len,
    size_t* total_vram,
    size_t* free_vram,
    int* sm_count,
    int* cc_major,
    int* cc_minor
) {
    cudaDeviceProp prop;
    if (cudaGetDeviceProperties(&prop, 0) != cudaSuccess) return -1;
    strncpy(name_buf, prop.name, (size_t)buf_len - 1);
    name_buf[buf_len - 1] = '\0';
    *sm_count = prop.multiProcessorCount;
    *cc_major = prop.major;
    *cc_minor = prop.minor;
    if (cudaMemGetInfo(free_vram, total_vram) != cudaSuccess) return -2;
    return 0;
}

void whir_gpu_free_scratch() {
    g_pool.release_all();
}

int whir_gpu_dft_batch(
    const uint32_t* h_in,
    uint32_t* h_out,
    uint32_t H,
    uint32_t W,
    uint32_t omega_canon,
    WhirGpuTimings* timings
) {
    if (H == 0 || (H & (H - 1u)) != 0u || W == 0) return -1;
    uint32_t log_H = 0;
    while ((1u << log_H) < H) ++log_H;

    uint64_t total = (uint64_t)H * (uint64_t)W;
    size_t bytes = (size_t)(total * sizeof(uint32_t));
    size_t tw_bytes = (size_t)((H >> 1) * sizeof(uint32_t));

    uint32_t* d_in = g_pool.ensure(g_pool.d_buf_a, g_pool.cap_a, bytes);
    uint32_t* d_work = g_pool.ensure(g_pool.d_buf_b, g_pool.cap_b, bytes);
    uint32_t* d_tw = g_pool.ensure(g_pool.d_twiddles, g_pool.cap_tw, tw_bytes ? tw_bytes : 4);
    if (!d_in || !d_work || !d_tw) return -2;

    cudaEvent_t e0, e1, e2, e3;
    cudaEventCreate(&e0); cudaEventCreate(&e1); cudaEventCreate(&e2); cudaEventCreate(&e3);

    cudaEventRecord(e0);
    if (cudaMemcpy(d_in, h_in, bytes, cudaMemcpyHostToDevice) != cudaSuccess) return -3;
    cudaEventRecord(e1);

    uint32_t threads = 256;
    if (H > 1) {
        // Compute omega in Montgomery form on host quickly
        uint32_t omega_m = (uint32_t)(((uint64_t)omega_canon * KB_R) % KB_P);
        uint32_t tw_blocks = ((H >> 1) + threads - 1u) / threads;
        compute_twiddles_kernel<<<tw_blocks, threads>>>(d_tw, H >> 1, omega_m);
    }

    uint32_t full_blocks = (uint32_t)((total + threads - 1u) / threads);
    bitrev_to_monty_kernel<<<full_blocks, threads>>>(d_in, d_work, H, W, log_H);

    uint64_t half_total = (uint64_t)(H >> 1) * (uint64_t)W;
    uint32_t half_blocks = (uint32_t)((half_total + threads - 1u) / threads);
    for (uint32_t s = 0; s < log_H; ++s) {
        ntt_stage_kernel<<<half_blocks, threads>>>(d_work, d_tw, H, W, s);
    }
    from_monty_kernel<<<full_blocks, threads>>>(d_work, total);
    cudaEventRecord(e2);

    if (cudaMemcpy(h_out, d_work, bytes, cudaMemcpyDeviceToHost) != cudaSuccess) return -4;
    cudaEventRecord(e3);
    cudaEventSynchronize(e3);

    if (timings) {
        float h2d = 0, kern = 0, d2h = 0;
        cudaEventElapsedTime(&h2d, e0, e1);
        cudaEventElapsedTime(&kern, e1, e2);
        cudaEventElapsedTime(&d2h, e2, e3);
        timings->h2d_ms = (double)h2d;
        timings->kernel_ms = (double)kern;
        timings->d2h_ms = (double)d2h;
        timings->peak_vram_bytes = g_pool.peak_vram_bytes;
    }

    cudaEventDestroy(e0); cudaEventDestroy(e1); cudaEventDestroy(e2); cudaEventDestroy(e3);
    return (cudaGetLastError() == cudaSuccess) ? 0 : -5;
}

int whir_gpu_poseidon2_merkle(
    const uint32_t* h_mat,
    uint32_t H,
    uint32_t W,
    uint32_t* h_layers_out, // flat buffer of (2*H - 1) * 8 u32s: layer0[H*8], layer1[(H/2)*8], ..., root[8]
    WhirGpuTimings* timings
) {
    if (H == 0 || (H & (H - 1u)) != 0u || W == 0) return -1;
    uint64_t mat_elems = (uint64_t)H * (uint64_t)W;
    size_t mat_bytes = (size_t)(mat_elems * sizeof(uint32_t));
    uint64_t tree_elems = (uint64_t)(2u * H - 1u) * 8u;
    size_t tree_bytes = (size_t)(tree_elems * sizeof(uint32_t));

    uint32_t* d_mat = g_pool.ensure(g_pool.d_buf_a, g_pool.cap_a, mat_bytes);
    uint32_t* d_tree = g_pool.ensure(g_pool.d_tree, g_pool.cap_tree, tree_bytes);
    if (!d_mat || !d_tree) return -2;

    cudaEvent_t e0, e1, e2, e3;
    cudaEventCreate(&e0); cudaEventCreate(&e1); cudaEventCreate(&e2); cudaEventCreate(&e3);

    cudaEventRecord(e0);
    if (cudaMemcpy(d_mat, h_mat, mat_bytes, cudaMemcpyHostToDevice) != cudaSuccess) return -3;
    cudaEventRecord(e1);

    uint32_t threads = 256;
    uint32_t leaf_blocks = (H + threads - 1u) / threads;
    poseidon2_leaf_kernel<<<leaf_blocks, threads>>>(d_mat, d_tree, H, W, 0);

    uint64_t prev_off = 0;
    uint32_t cur_len = H;
    while (cur_len > 1u) {
        uint32_t next_len = cur_len >> 1;
        uint64_t next_off = prev_off + (uint64_t)cur_len * 8u;
        uint32_t blocks = (next_len + threads - 1u) / threads;
        poseidon2_compress_kernel<<<blocks, threads>>>(d_tree + prev_off, d_tree + next_off, next_len);
        prev_off = next_off;
        cur_len = next_len;
    }

    uint32_t tree_blocks = (uint32_t)((tree_elems + threads - 1u) / threads);
    from_monty_kernel<<<tree_blocks, threads>>>(d_tree, tree_elems);
    cudaEventRecord(e2);

    if (cudaMemcpy(h_layers_out, d_tree, tree_bytes, cudaMemcpyDeviceToHost) != cudaSuccess) return -4;
    cudaEventRecord(e3);
    cudaEventSynchronize(e3);

    if (timings) {
        float h2d = 0, kern = 0, d2h = 0;
        cudaEventElapsedTime(&h2d, e0, e1);
        cudaEventElapsedTime(&kern, e1, e2);
        cudaEventElapsedTime(&d2h, e2, e3);
        timings->h2d_ms = (double)h2d;
        timings->kernel_ms = (double)kern;
        timings->d2h_ms = (double)d2h;
        timings->peak_vram_bytes = g_pool.peak_vram_bytes;
    }

    cudaEventDestroy(e0); cudaEventDestroy(e1); cudaEventDestroy(e2); cudaEventDestroy(e3);
    return (cudaGetLastError() == cudaSuccess) ? 0 : -5;
}

int whir_gpu_fused_dft_and_merkle(
    const uint32_t* h_in,
    uint32_t* h_dft_out,
    uint32_t* h_layers_out,
    uint32_t H,
    uint32_t W,
    uint32_t omega_canon,
    WhirGpuTimings* timings
) {
    if (H == 0 || (H & (H - 1u)) != 0u || W == 0) return -1;
    uint32_t log_H = 0;
    while ((1u << log_H) < H) ++log_H;

    uint64_t total = (uint64_t)H * (uint64_t)W;
    size_t bytes = (size_t)(total * sizeof(uint32_t));
    size_t tw_bytes = (size_t)((H >> 1) * sizeof(uint32_t));
    uint64_t tree_elems = (uint64_t)(2u * H - 1u) * 8u;
    size_t tree_bytes = (size_t)(tree_elems * sizeof(uint32_t));

    uint32_t* d_in = g_pool.ensure(g_pool.d_buf_a, g_pool.cap_a, bytes);
    uint32_t* d_work = g_pool.ensure(g_pool.d_buf_b, g_pool.cap_b, bytes);
    uint32_t* d_tw = g_pool.ensure(g_pool.d_twiddles, g_pool.cap_tw, tw_bytes ? tw_bytes : 4);
    uint32_t* d_tree = g_pool.ensure(g_pool.d_tree, g_pool.cap_tree, tree_bytes);
    if (!d_in || !d_work || !d_tw || !d_tree) return -2;

    cudaEvent_t e0, e1, e2, e3;
    cudaEventCreate(&e0); cudaEventCreate(&e1); cudaEventCreate(&e2); cudaEventCreate(&e3);

    cudaEventRecord(e0);
    if (cudaMemcpy(d_in, h_in, bytes, cudaMemcpyHostToDevice) != cudaSuccess) return -3;
    cudaEventRecord(e1);

    uint32_t threads = 256;
    if (H > 1) {
        uint32_t omega_m = (uint32_t)(((uint64_t)omega_canon * KB_R) % KB_P);
        compute_twiddles_kernel<<<((H >> 1) + threads - 1u) / threads, threads>>>(d_tw, H >> 1, omega_m);
    }
    uint32_t full_blocks = (uint32_t)((total + threads - 1u) / threads);
    bitrev_to_monty_kernel<<<full_blocks, threads>>>(d_in, d_work, H, W, log_H);

    uint64_t half_total = (uint64_t)(H >> 1) * (uint64_t)W;
    uint32_t half_blocks = (uint32_t)((half_total + threads - 1u) / threads);
    for (uint32_t s = 0; s < log_H; ++s) {
        ntt_stage_kernel<<<half_blocks, threads>>>(d_work, d_tw, H, W, s);
    }

    // Directly hash leaves from d_work ALREADY in Montgomery form in VRAM! Zero PCIe round-trip!
    uint32_t leaf_blocks = (H + threads - 1u) / threads;
    poseidon2_leaf_kernel<<<leaf_blocks, threads>>>(d_work, d_tree, H, W, 1);

    uint64_t prev_off = 0;
    uint32_t cur_len = H;
    while (cur_len > 1u) {
        uint32_t next_len = cur_len >> 1;
        uint64_t next_off = prev_off + (uint64_t)cur_len * 8u;
        poseidon2_compress_kernel<<<(next_len + threads - 1u) / threads, threads>>>(
            d_tree + prev_off, d_tree + next_off, next_len
        );
        prev_off = next_off;
        cur_len = next_len;
    }

    from_monty_kernel<<<(uint32_t)((tree_elems + threads - 1u) / threads), threads>>>(d_tree, tree_elems);
    if (h_dft_out) {
        from_monty_kernel<<<full_blocks, threads>>>(d_work, total);
    }
    cudaEventRecord(e2);

    if (cudaMemcpy(h_layers_out, d_tree, tree_bytes, cudaMemcpyDeviceToHost) != cudaSuccess) return -4;
    if (h_dft_out) {
        if (cudaMemcpy(h_dft_out, d_work, bytes, cudaMemcpyDeviceToHost) != cudaSuccess) return -4;
    }
    cudaEventRecord(e3);
    cudaEventSynchronize(e3);

    if (timings) {
        float h2d = 0, kern = 0, d2h = 0;
        cudaEventElapsedTime(&h2d, e0, e1);
        cudaEventElapsedTime(&kern, e1, e2);
        cudaEventElapsedTime(&d2h, e2, e3);
        timings->h2d_ms = (double)h2d;
        timings->kernel_ms = (double)kern;
        timings->d2h_ms = (double)d2h;
        timings->peak_vram_bytes = g_pool.peak_vram_bytes;
    }

    cudaEventDestroy(e0); cudaEventDestroy(e1); cudaEventDestroy(e2); cudaEventDestroy(e3);
    return (cudaGetLastError() == cudaSuccess) ? 0 : -5;
}

int whir_gpu_poseidon2_grind(
    const uint32_t* h_base_state16,
    uint32_t input_pos,
    uint32_t pow_bits,
    uint64_t start_witness,
    uint64_t num_candidates,
    uint32_t* out_witness,
    int* out_found,
    WhirGpuTimings* timings
) {
    uint32_t* d_state = nullptr;
    uint32_t* d_flag = nullptr;
    uint32_t* d_wit = nullptr;
    if (cudaMalloc(&d_state, 16 * sizeof(uint32_t)) != cudaSuccess) return -1;
    if (cudaMalloc(&d_flag, sizeof(uint32_t)) != cudaSuccess) { cudaFree(d_state); return -1; }
    if (cudaMalloc(&d_wit, sizeof(uint32_t)) != cudaSuccess) { cudaFree(d_state); cudaFree(d_flag); return -1; }

    cudaEvent_t e0, e1, e2, e3;
    cudaEventCreate(&e0); cudaEventCreate(&e1); cudaEventCreate(&e2); cudaEventCreate(&e3);

    uint32_t zero = 0u;
    cudaEventRecord(e0);
    cudaMemcpy(d_state, h_base_state16, 16 * sizeof(uint32_t), cudaMemcpyHostToDevice);
    cudaMemcpy(d_flag, &zero, sizeof(uint32_t), cudaMemcpyHostToDevice);
    cudaEventRecord(e1);

    uint32_t threads = 256;
    uint32_t blocks = (uint32_t)((num_candidates + threads - 1u) / threads);
    poseidon2_grind_kernel<<<blocks, threads>>>(
        d_state, input_pos, pow_bits, start_witness, num_candidates, d_flag, d_wit
    );
    cudaEventRecord(e2);

    uint32_t found = 0u, wit = 0u;
    cudaMemcpy(&found, d_flag, sizeof(uint32_t), cudaMemcpyDeviceToHost);
    cudaMemcpy(&wit, d_wit, sizeof(uint32_t), cudaMemcpyDeviceToHost);
    cudaEventRecord(e3);
    cudaEventSynchronize(e3);

    *out_found = (int)found;
    *out_witness = wit;

    if (timings) {
        float h2d = 0, kern = 0, d2h = 0;
        cudaEventElapsedTime(&h2d, e0, e1);
        cudaEventElapsedTime(&kern, e1, e2);
        cudaEventElapsedTime(&d2h, e2, e3);
        timings->h2d_ms = (double)h2d;
        timings->kernel_ms = (double)kern;
        timings->d2h_ms = (double)d2h;
        timings->peak_vram_bytes = g_pool.peak_vram_bytes;
    }

    cudaEventDestroy(e0); cudaEventDestroy(e1); cudaEventDestroy(e2); cudaEventDestroy(e3);
    cudaFree(d_state); cudaFree(d_flag); cudaFree(d_wit);
    return (cudaGetLastError() == cudaSuccess) ? 0 : -5;
}

} // extern "C"
