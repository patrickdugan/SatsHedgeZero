#!/usr/bin/env python3
"""Stage 2: Correctness-preserving Fireblocks PQB CUDA optimization study on RTX 5080 (sm_120).

Evaluates implementation-only optimizations ONE CHANGE AT A TIME against the unmodified
native sm_120 baseline, preserving published security parameters (PQB-v1), candidate
distribution, and kernel fusion (QG_FUSE=1).

Every build MUST pass:
  1. Exact upstream KAT hit-set parity (`fleet.grinder_kat()` -> hits=[192, 47], exact sorted hits)
  2. Independent `gpu.HitChecker` verification of every KAT hit and every benchmark gate hit
  3. Independent `grind.verify` re-derivation on the best benchmark gate hit
  4. Deterministic `--queue` fixed-work round parity vs unmodified baseline

All units keep z-blocks (`@batch.z`) strictly separate from DER predicate trials
(`72/z` pin, `192/z` round0, `64/z` round1). Hardware PMU counters (`ncu`) are explicitly
recorded as unavailable (`WSL2 ERR_NVGPUCTRPERM`) and cache residency / achieved occupancy
are never inferred from static register counts or L2 capacity alone.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "pq_gpu_03"))
from common import GpuTelemetrySampler, VRAM_CAP_MIB, append_jsonl, sha256_file, utc_now
from legacy_persistent import wait_for_thermal_envelope

UPSTREAM_PQB = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb"))
UPSTREAM_COMMIT = "e99da3d2ed5d7e248bfdadb6f935ca837214572d"
PQB_PYTHON = str(Path(os.path.expanduser("~/pq-gpu-03/.venv/bin/python")))
BUILD_ROOT = Path(os.path.expanduser("~/pq-gpu-05/builds/pqb"))
PATCH_DIR = HERE / "patches"
RECEIPT_DIR = HERE / "receipts"
RAW_JSONL = RECEIPT_DIR / "stage2_raw_runs.jsonl"
SUMMARY_JSON = RECEIPT_DIR / "stage2_fireblocks.json"

K256 = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

TRIALS_PER_Z = {"pin": 72, "round0": 192, "round1": 64}


# --------------------------------------------------------------------------- C++/CUDA patch generators

def _gen_sha_wk_helper() -> str:
    return r"""
#if defined(__CUDACC__) && !defined(QG_EMU)
#define QG_LDG_U4(ptr) __ldg(ptr)
#else
#define QG_LDG_U4(ptr) (*(ptr))
#endif

QG_FI shst sha_wk(shst s, const uint4 *wk) {
    uint a = s.a, b = s.b, c = s.c, d = s.d, e = s.e, f = s.f, g = s.g, h = s.h;
    uint bc = b ^ c, ab;
#define QG_WK_R4(idx) do { \
    uint4 q_ = QG_LDG_U4(wk + (idx)); \
    { uint t1 = h + SHA_S1(e) + SHA_CH(e, f, g) + q_.x; d += t1; ab = a ^ b; h = t1 + SHA_S0(a) + (b ^ (ab & bc)); bc = ab; } \
    { uint t1 = g + SHA_S1(d) + SHA_CH(d, e, f) + q_.y; c += t1; ab = h ^ a; g = t1 + SHA_S0(h) + (a ^ (ab & bc)); bc = ab; } \
    { uint t1 = f + SHA_S1(c) + SHA_CH(c, d, e) + q_.z; b += t1; ab = g ^ h; f = t1 + SHA_S0(g) + (h ^ (ab & bc)); bc = ab; } \
    { uint t1 = e + SHA_S1(b) + SHA_CH(b, c, d) + q_.w; a += t1; ab = f ^ g; e = t1 + SHA_S0(f) + (g ^ (ab & bc)); bc = ab; } \
} while (0)
#define QG_WK_R4B(idx) do { \
    uint4 q_ = QG_LDG_U4(wk + (idx)); \
    { uint t1 = d + SHA_S1(a) + SHA_CH(a, b, c) + q_.x; h += t1; ab = e ^ f; d = t1 + SHA_S0(e) + (f ^ (ab & bc)); bc = ab; } \
    { uint t1 = c + SHA_S1(h) + SHA_CH(h, a, b) + q_.y; g += t1; ab = d ^ e; c = t1 + SHA_S0(d) + (e ^ (ab & bc)); bc = ab; } \
    { uint t1 = b + SHA_S1(g) + SHA_CH(g, h, a) + q_.z; f += t1; ab = c ^ d; b = t1 + SHA_S0(c) + (d ^ (ab & bc)); bc = ab; } \
    { uint t1 = a + SHA_S1(f) + SHA_CH(f, g, h) + q_.w; e += t1; ab = b ^ c; a = t1 + SHA_S0(b) + (c ^ (ab & bc)); bc = ab; } \
} while (0)
    QG_WK_R4(0);  QG_WK_R4B(1);  QG_WK_R4(2);  QG_WK_R4B(3);
    QG_WK_R4(4);  QG_WK_R4B(5);  QG_WK_R4(6);  QG_WK_R4B(7);
    QG_WK_R4(8);  QG_WK_R4B(9);  QG_WK_R4(10); QG_WK_R4B(11);
    QG_WK_R4(12); QG_WK_R4B(13); QG_WK_R4(14); QG_WK_R4B(15);
#undef QG_WK_R4
#undef QG_WK_R4B
    shst r; r.a = s.a + a; r.b = s.b + b; r.c = s.c + c; r.d = s.d + d;
    r.e = s.e + e; r.f = s.f + f; r.g = s.g + g; r.h = s.h + h;
    return r;
}
"""


def _gen_sha_blk2_pair_helper() -> str:
    """Generate exact unrolled dual-state sparse Block-2 compression sharing one message schedule."""
    rot = [
        ("a", "b", "c", "d", "e", "f", "g", "h"),
        ("h", "a", "b", "c", "d", "e", "f", "g"),
        ("g", "h", "a", "b", "c", "d", "e", "f"),
        ("f", "g", "h", "a", "b", "c", "d", "e"),
        ("e", "f", "g", "h", "a", "b", "c", "d"),
        ("d", "e", "f", "g", "h", "a", "b", "c"),
        ("c", "d", "e", "f", "g", "h", "a", "b"),
        ("b", "c", "d", "e", "f", "g", "h", "a"),
    ]
    lines = [
        "QG_FI void sha_blk2_pair(shst &s1, shst &s2, uint w0_in) {",
        "    uint w0 = w0_in, w1 = 0u, w2 = 0u, w3 = 0u, w4 = 0u, w5 = 0u, w6 = 0u, w7 = 0u;",
        "    uint w8 = 0u, w9 = 0u, w10 = 0u, w11 = 0u, w12 = 0u, w13 = 0u, w14 = 0u, w15 = 520u;",
        "    uint a1 = s1.a, b1 = s1.b, c1 = s1.c, d1 = s1.d, e1 = s1.e, f1 = s1.f, g1 = s1.g, h1 = s1.h;",
        "    uint a2 = s2.a, b2 = s2.b, c2 = s2.c, d2 = s2.d, e2 = s2.e, f2 = s2.f, g2 = s2.g, h2 = s2.h;",
        "    uint bc1 = b1 ^ c1, ab1, bc2 = b2 ^ c2, ab2;",
    ]
    for i in range(64):
        a, b, c, d, e, f, g, h = rot[i % 8]
        khex = f"0x{K256[i]:08x}u"
        if i == 0:
            lines.append(f"    {{ uint kw = {khex} + w0;")
        elif 1 <= i <= 14:
            lines.append(f"    {{ uint kw = {khex};")
        elif i == 15:
            lines.append(f"    {{ uint kw = {khex} + 520u;")
        else:
            idx = i % 16
            i14 = (i - 2) % 16
            i9 = (i - 7) % 16
            i1 = (i - 15) % 16
            lines.append(f"    w{idx} += SHA_s1(w{i14}) + w{i9} + SHA_s0(w{i1});")
            lines.append(f"    {{ uint kw = {khex} + w{idx};")
        lines.append(
            f"      uint t1 = {h}1 + SHA_S1({e}1) + SHA_CH({e}1, {f}1, {g}1) + kw; "
            f"{d}1 += t1; ab1 = {a}1 ^ {b}1; {h}1 = t1 + SHA_S0({a}1) + ({b}1 ^ (ab1 & bc1)); bc1 = ab1;"
        )
        lines.append(
            f"      uint t2 = {h}2 + SHA_S1({e}2) + SHA_CH({e}2, {f}2, {g}2) + kw; "
            f"{d}2 += t2; ab2 = {a}2 ^ {b}2; {h}2 = t2 + SHA_S0({a}2) + ({b}2 ^ (ab2 & bc2)); bc2 = ab2; }}"
        )
    lines.extend([
        "    s1.a += a1; s1.b += b1; s1.c += c1; s1.d += d1; s1.e += e1; s1.f += f1; s1.g += g1; s1.h += h1;",
        "    s2.a += a2; s2.b += b2; s2.c += c2; s2.d += d2; s2.e += e2; s2.f += f2; s2.g += g2; s2.h += h2;",
        "}",
    ])
    return "\n".join(lines) + "\n"


def apply_features(
    common_src: str, grind_src: str, features: set[str]
) -> tuple[str, str, list[str]]:
    """Apply a clean, composable subset of correctness-preserving optimizations."""
    c = common_src
    g = grind_src
    extra_flags: list[str] = []

    # Feature 1: 3-way PTX lop3.b32 0x96 for SHA_S0 / SHA_S1 / SHA_s0 / SHA_s1
    if "opt1_sha_s01_lop3" in features:
        old = """#define SHA_S0(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 9), 11), 2)      // = ROTR2^ROTR13^ROTR22
#define SHA_S1(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 14), 5), 6)      // = ROTR6^ROTR11^ROTR25 (0.8% faster)
#define SHA_s0(x) (SHA_ROTR(x, 7) ^ SHA_ROTR(x, 18) ^ ((x) >> 3))
#define SHA_s1(x) (SHA_ROTR(x, 17) ^ SHA_ROTR(x, 19) ^ ((x) >> 10))"""
        new = """#if defined(__CUDACC__) && !defined(QG_EMU)
QG_FI uint qg_xor3(uint a, uint b, uint c) {
    uint r;
    asm("lop3.b32 %0, %1, %2, %3, 0x96;" : "=r"(r) : "r"(a), "r"(b), "r"(c));
    return r;
}
#define SHA_S0(x) qg_xor3(SHA_ROTR((x), 2), SHA_ROTR((x), 13), SHA_ROTR((x), 22))
#define SHA_S1(x) qg_xor3(SHA_ROTR((x), 6), SHA_ROTR((x), 11), SHA_ROTR((x), 25))
#define SHA_s0(x) qg_xor3(SHA_ROTR((x), 7), SHA_ROTR((x), 18), ((x) >> 3))
#define SHA_s1(x) qg_xor3(SHA_ROTR((x), 17), SHA_ROTR((x), 19), ((x) >> 10))
#else
#define SHA_S0(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 9), 11), 2)      // = ROTR2^ROTR13^ROTR22
#define SHA_S1(x) SHA_ROTR((x) ^ SHA_ROTR((x) ^ SHA_ROTR((x), 14), 5), 6)      // = ROTR6^ROTR11^ROTR25 (0.8% faster)
#define SHA_s0(x) (SHA_ROTR(x, 7) ^ SHA_ROTR(x, 18) ^ ((x) >> 3))
#define SHA_s1(x) (SHA_ROTR(x, 17) ^ SHA_ROTR(x, 19) ^ ((x) >> 10))
#endif"""
        assert old in c, "opt1 anchor not found in common.cuh"
        c = c.replace(old, new, 1)

    need_sha_wk = ("opt2b_blk2_lut64k" in features) or ("opt4_ztail_wk" in features)
    if need_sha_wk:
        anchor = "QG_FI shst sha_of_digest(shst d) {"
        assert anchor in g, "sha_of_digest anchor not found"
        g = g.replace(anchor, _gen_sha_wk_helper() + "\n" + anchor, 1)

    # Host wk expansion helper (used by opt2b and/or opt4)
    if need_sha_wk:
        host_anchor = "static void compress(uint32_t *st, const uint8_t *p) {"
        wk_host = """static void build_wk_words(const uint32_t *m16, uint32_t *out64) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = m16[i];
    for (int i = 16; i < 64; i++)
        w[i] = w[i-16] + (rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)) + w[i-7] + (rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10));
    for (int i = 0; i < 64; i++) out64[i] = w[i] + K256[i];
}
"""
        assert host_anchor in g, "host compress anchor not found"
        g = g.replace(host_anchor, wk_host + host_anchor, 1)

    # Feature 2a: Shared sparse Block-2 schedule + interleaved s1/s2 in hash_point (zero extra mem)
    if "opt2a_blk2_shared_alu" in features:
        assert "opt2b_blk2_lut64k" not in features, "opt2a and opt2b are mutually exclusive"
        anchor = "QG_FI shst sha_of_digest(shst d) {"
        g = g.replace(anchor, _gen_sha_blk2_pair_helper() + "\n" + anchor, 1)
        old_hp = """#pragma unroll
    for (int e = 0; e < (QG_STAGE == 6 ? 1 : NE); e++) {     // cut 6: compressed only
        shst s;
        if (e == 0) {
            s = sha_blk(SHA_IV, 0x02000000u | ((y7 & 1u) << 24) | (x0 >> 8), (x0 << 24) | (x1 >> 8), (x1 << 24) | (x2 >> 8),
                        (x2 << 24) | (x3 >> 8), (x3 << 24) | (x4 >> 8), (x4 << 24) | (x5 >> 8), (x5 << 24) | (x6 >> 8),
                        (x6 << 24) | (x7 >> 8), (x7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 264u);
        } else {
            uint pfx = e == 1 ? 0x04000000u : (0x06000000u | ((y7 & 1u) << 24));
            s = sha_blk(SHA_IV, pfx | (x0 >> 8), (x0 << 24) | (x1 >> 8), (x1 << 24) | (x2 >> 8),
                        (x2 << 24) | (x3 >> 8), (x3 << 24) | (x4 >> 8), (x4 << 24) | (x5 >> 8), (x5 << 24) | (x6 >> 8),
                        (x6 << 24) | (x7 >> 8), (x7 << 24) | (y0 >> 8), (y0 << 24) | (y1 >> 8), (y1 << 24) | (y2 >> 8),
                        (y2 << 24) | (y3 >> 8), (y3 << 24) | (y4 >> 8), (y4 << 24) | (y5 >> 8), (y5 << 24) | (y6 >> 8),
                        (y6 << 24) | (y7 >> 8));
            s = sha_blk(s, (y7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 520u);
        }
#if QG_STAGE == 6 || QG_STAGE == 7
        if (s.a == 0x9E3779B9u) atom_add(count, 1u);
        continue;
#endif
        uint ce = c | ((uint)e << 16);
        if (gate(s.a)) emit(count, hits, zinfo[zi], ce | (1u << 24));
        for (uint lvl = 2; lvl <= (uint)H; lvl++) {
            s = sha_of_digest(s);
            if (gate(s.a)) emit(count, hits, zinfo[zi], ce | (lvl << 24));
        }
    }"""
        new_hp = """    {
        shst s0 = sha_blk(SHA_IV, 0x02000000u | ((y7 & 1u) << 24) | (x0 >> 8), (x0 << 24) | (x1 >> 8), (x1 << 24) | (x2 >> 8),
                          (x2 << 24) | (x3 >> 8), (x3 << 24) | (x4 >> 8), (x4 << 24) | (x5 >> 8), (x5 << 24) | (x6 >> 8),
                          (x6 << 24) | (x7 >> 8), (x7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 264u);
#if QG_STAGE == 6 || QG_STAGE == 7
        if (s0.a == 0x9E3779B9u) atom_add(count, 1u);
#else
        if (gate(s0.a)) emit(count, hits, zinfo[zi], c | (1u << 24));
        for (uint lvl = 2; lvl <= (uint)H; lvl++) {
            s0 = sha_of_digest(s0);
            if (gate(s0.a)) emit(count, hits, zinfo[zi], c | (lvl << 24));
        }
#endif
    }
    if constexpr (NE == 3 && QG_STAGE != 6) {
        uint w1 = (x0 << 24) | (x1 >> 8), w2 = (x1 << 24) | (x2 >> 8), w3 = (x2 << 24) | (x3 >> 8);
        uint w4 = (x3 << 24) | (x4 >> 8), w5 = (x4 << 24) | (x5 >> 8), w6 = (x5 << 24) | (x6 >> 8);
        uint w7 = (x6 << 24) | (x7 >> 8), w8 = (x7 << 24) | (y0 >> 8), w9 = (y0 << 24) | (y1 >> 8);
        uint w10 = (y1 << 24) | (y2 >> 8), w11 = (y2 << 24) | (y3 >> 8), w12 = (y3 << 24) | (y4 >> 8);
        uint w13 = (y4 << 24) | (y5 >> 8), w14 = (y5 << 24) | (y6 >> 8), w15 = (y6 << 24) | (y7 >> 8);
        shst s1 = sha_blk(SHA_IV, 0x04000000u | (x0 >> 8), w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15);
        shst s2 = sha_blk(SHA_IV, (0x06000000u | ((y7 & 1u) << 24)) | (x0 >> 8), w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15);
        sha_blk2_pair(s1, s2, (y7 << 24) | 0x00800000u);
#if QG_STAGE == 6 || QG_STAGE == 7
        if ((s1.a ^ s2.a) == 0x9E3779B9u) atom_add(count, 1u);
#else
        {
            uint ce = c | (1u << 16);
            if (gate(s1.a)) emit(count, hits, zinfo[zi], ce | (1u << 24));
            for (uint lvl = 2; lvl <= (uint)H; lvl++) {
                s1 = sha_of_digest(s1);
                if (gate(s1.a)) emit(count, hits, zinfo[zi], ce | (lvl << 24));
            }
        }
        {
            uint ce = c | (2u << 16);
            if (gate(s2.a)) emit(count, hits, zinfo[zi], ce | (1u << 24));
            for (uint lvl = 2; lvl <= (uint)H; lvl++) {
                s2 = sha_of_digest(s2);
                if (gate(s2.a)) emit(count, hits, zinfo[zi], ce | (lvl << 24));
            }
        }
#endif
    }"""
        assert old_hp in g, "opt2a hash_point anchor not found"
        g = g.replace(old_hp, new_hp, 1)

    # Feature 2b: 64 KiB precomputed blk2_wk[256][64] LUT via sha_wk
    if "opt2b_blk2_lut64k" in features:
        sym_anchor = "QG_CMEM uint c_gate[2];"
        assert sym_anchor in g
        g = g.replace(sym_anchor, sym_anchor + "\nQG_CMEM const uint4 *c_blk2_wk;", 1)
        old_b2 = "            s = sha_blk(s, (y7 << 24) | 0x00800000u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 520u);"
        new_b2 = "            s = sha_wk(s, c_blk2_wk + (size_t)(y7 & 0xFFu) * 16u);"
        assert g.count(old_b2) >= 1, "opt2b blk2 anchor not found"
        g = g.replace(old_b2, new_b2, 1)
        # Allocate and upload blk2_wk once in grind()
        init_anchor = "    TO_SYMBOL(c_cpts, P.C.data(), P.C.size() * 4);"
        init_code = """    TO_SYMBOL(c_cpts, P.C.data(), P.C.size() * 4);
    uint4 *d_blk2_wk = nullptr;
    {
        std::vector<uint32_t> h_b2(256 * 64);
        for (uint32_t b = 0; b < 256; b++) {
            uint32_t m16[16] = {0};
            m16[0] = (b << 24) | 0x00800000u;
            m16[15] = 520u;
            build_wk_words(m16, &h_b2[b * 64]);
        }
        d_blk2_wk = (uint4 *)dalloc(h_b2.size() * 4);
        h2d(d_blk2_wk, h_b2.data(), h_b2.size() * 4);
        const uint4 *ptr_b2 = d_blk2_wk;
        TO_SYMBOL(c_blk2_wk, &ptr_b2, sizeof(ptr_b2));
    }"""
        assert init_anchor in g, "opt2b init anchor not found"
        g = g.replace(init_anchor, init_code, 1)

    # Feature 3: Defer (x1, y1) until after hash_point(x0, y0) + avoid double-unrolling e=1,2
    if "opt3_ec_menu_reg_defer" in features:
        old_em = """        ge c0 = c_cpts[2 * p], c1 = c_cpts[2 * p + 1];
        fe D = fe_sub(c0.x, xW);
        fe il = s > 0 ? fe_mul(inv, sq[(s - 1) * nth + gid]) : inv;     // 1/(x_C - x_W)
        if (s > 0) inv = fe_mul(inv, D);
        fe l0 = fe_mul(fe_sub(c0.y, yW), il);
        fe x0 = fe_sub(fe_sub(fe_sqr(l0), xW), c0.x);
        fe y0 = fe_sub(fe_mul(l0, fe_sub(xW, x0)), yW);
        fe l1 = fe_mul(fe_sub(c1.y, yW), il);
        fe x1 = fe_sub(fe_sub(fe_sqr(l1), xW), c1.x);
        fe y1 = fe_sub(fe_mul(l1, fe_sub(xW, x1)), yW);
#if QG_STAGE == 4
        acc4 ^= x0.v0 ^ y0.v1 ^ x1.v2 ^ y1.v3; continue;
#endif
        uint zi = gid * ZB + b;
        if (zi >= nz) continue;
#if QG_FUSE
        hash_point<NP, NENC, H>(x0, y0, 2 * p, zi, zinfo, count, hits);
        hash_point<NP, NENC, H>(x1, y1, 2 * p + 1, zi, zinfo, count, hits);
#else
        store_pt(pts, zi * PPZ + 2 * p, x0, y0);
        store_pt(pts, zi * PPZ + 2 * p + 1, x1, y1);
#endif"""
        new_em = """        ge c0 = c_cpts[2 * p];
        fe D = fe_sub(c0.x, xW);
        fe il = s > 0 ? fe_mul(inv, sq[(s - 1) * nth + gid]) : inv;     // 1/(x_C - x_W)
        if (s > 0) inv = fe_mul(inv, D);
        uint zi = gid * ZB + b;
#if QG_STAGE != 4
        if (zi >= nz) continue;
#endif
        {
            fe l0 = fe_mul(fe_sub(c0.y, yW), il);
            fe x0 = fe_sub(fe_sub(fe_sqr(l0), xW), c0.x);
            fe y0 = fe_sub(fe_mul(l0, fe_sub(xW, x0)), yW);
#if QG_STAGE == 4
            acc4 ^= x0.v0 ^ y0.v1;
#elif QG_FUSE
            hash_point<NP, NENC, H>(x0, y0, 2 * p, zi, zinfo, count, hits);
#else
            store_pt(pts, zi * PPZ + 2 * p, x0, y0);
#endif
        }
        {
            ge c1 = c_cpts[2 * p + 1];
            fe l1 = fe_mul(fe_sub(c1.y, yW), il);
            fe x1 = fe_sub(fe_sub(fe_sqr(l1), xW), c1.x);
            fe y1 = fe_sub(fe_mul(l1, fe_sub(xW, x1)), yW);
#if QG_STAGE == 4
            acc4 ^= x1.v2 ^ y1.v3;
#elif QG_FUSE
            hash_point<NP, NENC, H>(x1, y1, 2 * p + 1, zi, zinfo, count, hits);
#else
            store_pt(pts, zi * PPZ + 2 * p + 1, x1, y1);
#endif
        }"""
        assert old_em in g, "opt3 ec_menu anchor not found"
        g = g.replace(old_em, new_em, 1)
        # Also change #pragma unroll to #pragma unroll 1 on the e=0..NE loop if not replaced by opt2a
        if "opt2a_blk2_shared_alu" not in features:
            old_unr = "#pragma unroll\n    for (int e = 0; e < (QG_STAGE == 6 ? 1 : NE); e++) {"
            new_unr = "#pragma unroll 1\n    for (int e = 0; e < (QG_STAGE == 6 ? 1 : NE); e++) {"
            assert old_unr in g, "opt3 unroll anchor not found"
            g = g.replace(old_unr, new_unr, 1)

    # Feature 4: Host-precomputed Region-T K+W schedules in ztail (Metal port)
    if "opt4_ztail_wk" in features:
        old_zt = """template <int T>
KERNEL ztail(RoundGeo g, uint *zbuf, const uint4 *zinfo, uint *ctr, const uint *rw) {
    uint nz = *(volatile uint *)&ctr[2];
    uint zi = atom_add(&ctr[3], 1u);
    if (zi >= nz) return;
    const uint *rT = rw + T * g.rwn;
    uint4 *zo = (uint4 *)(zbuf + zi * 8);
    uint4 s0 = zo[0], s1 = zo[1];
    shst S; S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
    uint b = zinfo[zi].w;
    for (;;) {
        bool fin = b >= g.nblk;
        const uint *src = rT + qg_min(b, g.nblk - 1) * 16;
        uint w[16];
#pragma unroll
        for (int i = 0; i < 16; i++) w[i] = src[i];
        if (fin) {
            w[0] = S.a; w[1] = S.b; w[2] = S.c; w[3] = S.d; w[4] = S.e; w[5] = S.f; w[6] = S.g; w[7] = S.h;
            w[8] = 0x80000000u; w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0; w[15] = 256u;
        }
        shst in = fin ? SHA_IV : S;
        shst r = sha_blk(in, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
        if (!fin) { S = r; b++; continue; }
        zo[0] = make_uint4(r.a, r.b, r.c, r.d); zo[1] = make_uint4(r.e, r.f, r.g, r.h);
        zi = atom_add(&ctr[3], 1u);
        if (zi >= nz) break;
        zo = (uint4 *)(zbuf + zi * 8);
        s0 = zo[0]; s1 = zo[1];
        S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
        b = zinfo[zi].w;
    }
}"""
        new_zt = """template <int T>
KERNEL ztail(RoundGeo g, uint *zbuf, const uint4 *zinfo, uint *ctr, const uint4 *rt_wk) {
    uint nz = *(volatile uint *)&ctr[2];
    uint zi = atom_add(&ctr[3], 1u);
    if (zi >= nz) return;
    uint4 *zo = (uint4 *)(zbuf + zi * 8);
    uint4 s0 = zo[0], s1 = zo[1];
    shst S; S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
    uint b = zinfo[zi].w;
    for (;;) {
        while (b < g.nblk) {
            S = sha_wk(S, rt_wk + (size_t)b * 16u);
            b++;
        }
        shst r = sha_of_digest(S);
        zo[0] = make_uint4(r.a, r.b, r.c, r.d); zo[1] = make_uint4(r.e, r.f, r.g, r.h);
        zi = atom_add(&ctr[3], 1u);
        if (zi >= nz) break;
        zo = (uint4 *)(zbuf + zi * 8);
        s0 = zo[0]; s1 = zo[1];
        S.a = s0.x; S.b = s0.y; S.c = s0.z; S.d = s0.w; S.e = s1.x; S.f = s1.y; S.g = s1.z; S.h = s1.w;
        b = zinfo[zi].w;
    }
}"""
        assert old_zt in g, "opt4 ztail anchor not found"
        g = g.replace(old_zt, new_zt, 1)

        old_rwd = """    uint *rwd = nullptr, *midd = nullptr, *soffd = nullptr;
    if (ROUND) {
        rwd = (uint *)dalloc(rwords.size() * 4); h2d(rwd, rwords.data(), rwords.size() * 4);
        midd = (uint *)dalloc(mids.size() * 4); h2d(midd, mids.data(), mids.size() * 4);
        soffd = (uint *)dalloc(P.slot_offs.size() * 4); h2d(soffd, P.slot_offs.data(), P.slot_offs.size() * 4);
    }"""
        new_rwd = """    uint *rwd = nullptr, *midd = nullptr, *soffd = nullptr;
    uint4 *rt_wkd = nullptr;
    if (ROUND) {
        rwd = (uint *)dalloc(rwords.size() * 4); h2d(rwd, rwords.data(), rwords.size() * 4);
        midd = (uint *)dalloc(mids.size() * 4); h2d(midd, mids.data(), mids.size() * 4);
        soffd = (uint *)dalloc(P.slot_offs.size() * 4); h2d(soffd, P.slot_offs.data(), P.slot_offs.size() * 4);
        std::vector<uint32_t> rt_wk((size_t)nblk * 64u);
        const uint32_t *rT_host = rwords.data() + (size_t)T * rwn;
        for (uint b = 0; b < nblk; b++) build_wk_words(rT_host + (size_t)b * 16u, &rt_wk[(size_t)b * 64u]);
        rt_wkd = (uint4 *)dalloc(rt_wk.size() * 4); h2d(rt_wkd, rt_wk.data(), rt_wk.size() * 4);
    }"""
        assert old_rwd in g, "opt4 rwd anchor not found"
        g = g.replace(old_rwd, new_rwd, 1)

        old_lzt = "LAUNCH(ztail<T>, LANES, 64, s.st, geo, s.zbuf, s.zinfo, s.ctr, rwd);"
        new_lzt = "LAUNCH(ztail<T>, LANES, 64, s.st, geo, s.zbuf, s.zinfo, s.ctr, rt_wkd);"
        assert old_lzt in g, "opt4 launch ztail anchor not found"
        g = g.replace(old_lzt, new_lzt, 1)

    # Feature 5: Signed-digit (Booth) 16-bit comb recoding (64 MiB -> 32 MiB table)
    if "opt5_signed_comb" in features:
        sym_anchor = "QG_CMEM uint c_gate[2];"
        assert sym_anchor in g
        g = g.replace(sym_anchor, sym_anchor + "\nQG_CMEM ge c_p256;", 1)

        old_bt = """#define TB_CHUNK 64u
KERNEL build_table(ge *table, const ge *bases, fe *zq, fe *zz) {
    uint tid = GID;
    if (tid >= 16 * (65536 / TB_CHUNK)) return;
    uint w = tid / (65536 / TB_CHUNK), c = tid % (65536 / TB_CHUNK);
    ge base = bases[w];
    uint lo = qg_max(c * TB_CHUNK, 1u), hi = c * TB_CHUNK + TB_CHUNK;
    gej acc; acc.x = base.x; acc.y = base.y; acc.z = fe_one();
    int top = 31 - (int)qg_clz(lo);
    for (int bit = top - 1; bit >= 0; bit--) {
        acc = gej_double(acc);
        if ((lo >> bit) & 1u) acc = gej_add_ge(acc, base);
    }
    uint o = w * 65536;"""
        new_bt = """#define TB_CHUNK 64u
#define TB_STRIDE 32769u
#define TB_CHUNKS_PER_WIN (32768u / TB_CHUNK)
KERNEL build_table(ge *table, const ge *bases, fe *zq, fe *zz) {
    uint tid = GID;
    if (tid >= 16u * TB_CHUNKS_PER_WIN) return;
    uint w = tid / TB_CHUNKS_PER_WIN, c = tid % TB_CHUNKS_PER_WIN;
    ge base = bases[w];
    uint lo = qg_max(c * TB_CHUNK, 1u);
    uint hi = (c == TB_CHUNKS_PER_WIN - 1u) ? TB_STRIDE : (c * TB_CHUNK + TB_CHUNK);
    gej acc; acc.x = base.x; acc.y = base.y; acc.z = fe_one();
    int top = 31 - (int)qg_clz(lo);
    for (int bit = top - 1; bit >= 0; bit--) {
        acc = gej_double(acc);
        if ((lo >> bit) & 1u) acc = gej_add_ge(acc, base);
    }
    uint o = w * TB_STRIDE;"""
        assert old_bt in g, "opt5 build_table anchor not found"
        g = g.replace(old_bt, new_bt, 1)

        old_comb = """QG_FI gej comb(const uint *zw, const ge *table) {
    fe z; z.v0 = zw[7]; z.v1 = zw[6]; z.v2 = zw[5]; z.v3 = zw[4]; z.v4 = zw[3]; z.v5 = zw[2]; z.v6 = zw[1]; z.v7 = zw[0];
    gej w; bool inf = true;
    w.x = fe_zero(); w.y = fe_zero(); w.z = fe_zero();
    for (uint win = 0; win < 16; win++) {
        uint dg = z.v0 & 0xFFFFu;
        z.v0 = (z.v0 >> 16) | (z.v1 << 16); z.v1 = (z.v1 >> 16) | (z.v2 << 16); z.v2 = (z.v2 >> 16) | (z.v3 << 16);
        z.v3 = (z.v3 >> 16) | (z.v4 << 16); z.v4 = (z.v4 >> 16) | (z.v5 << 16); z.v5 = (z.v5 >> 16) | (z.v6 << 16);
        z.v6 = (z.v6 >> 16) | (z.v7 << 16); z.v7 >>= 16;
        if (dg) {
            ge t = table[win * 65536 + dg];
            if (inf) { w.x = t.x; w.y = t.y; w.z = fe_one(); inf = false; }
            else w = gej_add_ge(w, t);
        }
    }
    return w;
}"""
        new_comb = """QG_FI fe fe_neg_norm(fe y) {
    fe p;
    p.v0 = 0xFFFFFC2Fu; p.v1 = 0xFFFFFFFEu;
    p.v2 = p.v3 = p.v4 = p.v5 = p.v6 = p.v7 = 0xFFFFFFFFu;
    return fe_sub(p, y);
}

QG_FI gej comb(const uint *zw, const ge *table) {
    fe z; z.v0 = zw[7]; z.v1 = zw[6]; z.v2 = zw[5]; z.v3 = zw[4]; z.v4 = zw[3]; z.v5 = zw[2]; z.v6 = zw[1]; z.v7 = zw[0];
    gej w; bool inf = true;
    w.x = fe_zero(); w.y = fe_zero(); w.z = fe_zero();
    uint carry = 0u;
    for (uint win = 0; win < 16; win++) {
        uint dg = (z.v0 & 0xFFFFu) + carry;
        z.v0 = (z.v0 >> 16) | (z.v1 << 16); z.v1 = (z.v1 >> 16) | (z.v2 << 16); z.v2 = (z.v2 >> 16) | (z.v3 << 16);
        z.v3 = (z.v3 >> 16) | (z.v4 << 16); z.v4 = (z.v4 >> 16) | (z.v5 << 16); z.v5 = (z.v5 >> 16) | (z.v6 << 16);
        z.v6 = (z.v6 >> 16) | (z.v7 << 16); z.v7 >>= 16;
        bool neg = dg > 32768u;
        uint mag = neg ? (65536u - dg) : dg;
        carry = neg ? 1u : 0u;
        if (mag) {
            ge t = table[win * TB_STRIDE + mag];
            if (neg) t.y = fe_neg_norm(t.y);
            if (inf) { w.x = t.x; w.y = t.y; w.z = fe_one(); inf = false; }
            else w = gej_add_ge(w, t);
        }
    }
    if (carry) {
        ge p256 = c_p256;
        if (inf) { w.x = p256.x; w.y = p256.y; w.z = fe_one(); inf = false; }
        else w = gej_add_ge(w, p256);
    }
    return w;
}"""
        assert old_comb in g, "opt5 comb anchor not found"
        g = g.replace(old_comb, new_comb, 1)

        old_wb = "static void window_bases(const uint32_t *B32, uint32_t *out) {"
        new_wb = "static void window_bases(const uint32_t *B32, uint32_t *out, int nwin = 16) {"
        assert old_wb in g, "opt5 window_bases sig not found"
        g = g.replace(old_wb, new_wb, 1)
        old_wbloop = "    for (int w = 0; w < 16; w++) {"
        new_wbloop = "    for (int w = 0; w < nwin; w++) {"
        assert old_wbloop in g, "opt5 window_bases loop not found"
        g = g.replace(old_wbloop, new_wbloop, 1)

        old_tbl_setup = """    std::vector<uint32_t> bases(16 * 16);
    window_bases(P.B.data(), bases.data());
    ge *table = (ge *)dalloc((size_t)16 * 65536 * sizeof(ge));
    ge *based = (ge *)dalloc(bases.size() * 4);
    h2d(based, bases.data(), bases.size() * 4);
    LAUNCH(build_table, 16 * (65536 / TB_CHUNK), 64, slots[0].st, table, based, slots[0].scratch, slots[1].scratch);"""
        new_tbl_setup = """    std::vector<uint32_t> bases(17 * 16);
    window_bases(P.B.data(), bases.data(), 17);
    TO_SYMBOL(c_p256, &bases[16 * 16], sizeof(ge));
    ge *table = (ge *)dalloc((size_t)16 * TB_STRIDE * sizeof(ge));
    ge *based = (ge *)dalloc(16 * 16 * 4);
    h2d(based, bases.data(), 16 * 16 * 4);
    LAUNCH(build_table, 16u * TB_CHUNKS_PER_WIN, 64, slots[0].st, table, based, slots[0].scratch, slots[1].scratch);"""
        assert old_tbl_setup in g, "opt5 table setup anchor not found"
        g = g.replace(old_tbl_setup, new_tbl_setup, 1)

    if "opt6_zb8" in features:
        extra_flags.append("-DQG_ZB=8")
    if "opt7_tpb256" in features:
        extra_flags.append("-DQG_TPB=256")

    return c, g, extra_flags


# --------------------------------------------------------------------------- Compilation & ptxas parser

def parse_ptxas(log_text: str) -> dict[str, dict[str, int]]:
    kernels: dict[str, dict[str, int]] = {}
    cur: str | None = None
    for line in log_text.splitlines():
        m = re.search(r"Compiling entry function '([^']+)'", line)
        if m:
            cur = m.group(1)
            kernels[cur] = {"regs": 0, "stack_bytes": 0, "spill_stores_bytes": 0, "spill_loads_bytes": 0}
            continue
        if cur is None:
            continue
        m_sp = re.search(r"(\d+) bytes stack frame, (\d+) bytes spill stores, (\d+) bytes spill loads", line)
        if m_sp:
            kernels[cur]["stack_bytes"] = int(m_sp.group(1))
            kernels[cur]["spill_stores_bytes"] = int(m_sp.group(2))
            kernels[cur]["spill_loads_bytes"] = int(m_sp.group(3))
        m_rg = re.search(r"Used (\d+) registers", line)
        if m_rg:
            kernels[cur]["regs"] = int(m_rg.group(1))
    return kernels


def summarize_ptxas_key_kernels(kernels: dict[str, dict[str, int]]) -> dict[str, Any]:
    """Extract clean summary for the 3 ec_menu, 3 ec_comb, and ztail/zpre/build_table kernels."""
    out: dict[str, Any] = {}
    for sym, info in kernels.items():
        if "ec_menuILi12ELi2ELi3ELi1" in sym:
            out["ec_menu_pin"] = info
        elif "ec_menuILi16ELi4ELi3ELi1" in sym:
            out["ec_menu_round0"] = info
        elif "ec_menuILi16ELi4ELi1ELi1" in sym:
            out["ec_menu_round1"] = info
        elif "ec_combILi12ELi2" in sym:
            out["ec_comb_pin"] = info
        elif "ec_combILi16ELi4" in sym:
            out["ec_comb_round"] = info
        elif "ztailILi8" in sym:
            out["ztail_round0"] = info
        elif "ztailILi9" in sym:
            out["ztail_round1"] = info
        elif "build_table" in sym:
            out["build_table"] = info
    out["total_spill_stores_bytes"] = sum(v["spill_stores_bytes"] for v in kernels.values())
    out["total_spill_loads_bytes"] = sum(v["spill_loads_bytes"] for v in kernels.values())
    out["max_regs_any_kernel"] = max((v["regs"] for v in kernels.values()), default=0)
    return out


def build_variant(name: str, features: set[str], save_patch: bool = True, reuse_existing: bool = False) -> dict[str, Any]:
    grinder = UPSTREAM_PQB / "grinder"
    common_orig = (grinder / "common.cuh").read_text(encoding="utf-8")
    grind_orig = (grinder / "grind.cu").read_text(encoding="utf-8")
    common_new, grind_new, extra_flags = apply_features(common_orig, grind_orig, features)

    vdir = BUILD_ROOT / name
    vdir.mkdir(parents=True, exist_ok=True)
    bin_path = vdir / f"grind_{name}"
    log_path = vdir / "build.log"
    can_reuse = (
        reuse_existing
        and bin_path.exists()
        and log_path.exists()
        and (vdir / "common.cuh").exists()
        and (vdir / "grind.cu").exists()
        and (vdir / "common.cuh").read_text(encoding="utf-8") == common_new
        and (vdir / "grind.cu").read_text(encoding="utf-8") == grind_new
    )

    if not can_reuse:
        (vdir / "common.cuh").write_text(common_new, encoding="utf-8")
        (vdir / "grind.cu").write_text(grind_new, encoding="utf-8")
        shutil.copyfile(grinder / "ptx_field.cuh", vdir / "ptx_field.cuh")

    patch_path: Path | None = None
    if save_patch and (common_new != common_orig or grind_new != grind_orig):
        PATCH_DIR.mkdir(parents=True, exist_ok=True)
        patch_path = PATCH_DIR / f"fireblocks_{name}.patch"
        chunks = []
        for fn, orig_p, new_p in [
            ("grinder/common.cuh", grinder / "common.cuh", vdir / "common.cuh"),
            ("grinder/grind.cu", grinder / "grind.cu", vdir / "grind.cu"),
        ]:
            d = subprocess.run(
                ["diff", "-u", "-L", f"a/{fn}", "-L", f"b/{fn}", str(orig_p), str(new_p)],
                capture_output=True, text=True,
            )
            if d.stdout:
                chunks.append(d.stdout)
        patch_path.write_text("".join(chunks), encoding="utf-8")

    if can_reuse:
        log_txt = log_path.read_text(encoding="utf-8")
        compile_s = 0.0
    else:
        cmd = ["nvcc", "-O3", "-std=c++17", "-arch=sm_120", "-Xptxas", "-v", *extra_flags, str(vdir / "grind.cu"), "-o", str(bin_path)]
        env = dict(os.environ, PATH="/usr/local/cuda/bin:" + os.environ.get("PATH", ""))
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)
        compile_s = time.perf_counter() - t0
        log_txt = proc.stdout + "\n" + proc.stderr
        log_path.write_text(log_txt, encoding="utf-8")
        if proc.returncode != 0:
            raise RuntimeError(f"nvcc failed for {name}:\n{log_txt[-1500:]}")
    kernels = parse_ptxas(log_txt)
    key_k = summarize_ptxas_key_kernels(kernels)
    return {
        "variant": name,
        "features": sorted(features),
        "compile_flags": ["-O3", "-std=c++17", "-arch=sm_120", *extra_flags],
        "compile_s": round(compile_s, 3),
        "reused_cached_binary": can_reuse,
        "binary": str(bin_path),
        "binary_sha256": sha256_file(bin_path),
        "patch_file": str(patch_path.relative_to(HERE)) if patch_path else None,
        "patch_sha256": sha256_file(patch_path) if patch_path else None,
        "ptxas_summary": key_k,
        "ptxas_all_kernels": kernels,
    }


# --------------------------------------------------------------------------- Python-venv PQB helper

_PQB_HELPER_CODE = r"""
import hashlib, json, os, random, subprocess, sys, tempfile, time
from pathlib import Path

UPSTREAM = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb"))
for p in (UPSTREAM / "pqb" / "src", UPSTREAM / "src", UPSTREAM):
    if p.exists() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from pqb import Lock, fleet, gpu, grind, PqbError
from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness

mode = sys.argv[1]
payload = json.loads(sys.argv[2])


def det_vault_packets(vi: int):
    seed = hashlib.sha256(f"SHZ/PQ-GPU-05/PQB-v1/fixture-vault-{vi}".encode()).digest()
    rng = random.Random(int.from_bytes(hashlib.sha256(b"tx/" + seed).digest()[:8], "big"))
    lk = Lock.new("PQB", seed=seed)
    tx = CTransaction()
    tx.version = 2
    prev_h = int.from_bytes(hashlib.sha256(b"prev/" + seed).digest(), "big")
    dest20 = hashlib.sha256(b"dest/" + seed).digest()[:20]
    tx.vin.append(CTxIn(COutPoint(prev_h, 0), b"", 0xFFFFFFFF))
    tx.vout.append(CTxOut(90000, bytes.fromhex("0014") + dest20))
    tx.wit.vtxinwit = [CTxInWitness()]
    pin = rng.randrange(grind.PIN_NONCE_SPACE)
    selected = sorted(rng.sample(range(109), 8))
    packets = grind.packets_for_lock(lk, tx.serialize().hex(), pin_nonce=pin, prior_selections=[selected])
    return lk, packets


def parse_telemetry(text, problem):
    setup = None
    batches = []
    done = None
    lost = 0
    for line in text.splitlines():
        if line.startswith("@setup "):
            setup = json.loads(line[7:])
        elif line.startswith("@batch "):
            batches.append(json.loads(line[7:]))
        elif line.startswith("@done "):
            done = json.loads(line[6:])
        elif line.startswith("@lost "):
            lost += int(json.loads(line[6:]).get("n", 0))
    tpz = int(problem["K"]) * int(problem["npts"]) * int(problem["nenc"])
    # Steady host wall rate: exclude first completed batch; sum of host wall_ms (exact PQ-GPU-04 pqb_local.py definition)
    steady = batches[1:] if len(batches) >= 2 else batches
    steady_z = sum(int(b["z"]) for b in steady)
    steady_wall_s = sum(float(b["wall_ms"]) for b in steady) / 1000.0
    steady_gpu_ms = sum(float(b.get("gpu_ms", 0.0)) for b in steady)
    total_z = int(done["zblocks"]) if (done and "zblocks" in done) else sum(int(b["z"]) for b in batches)
    total_wall_s = float(done["elapsed_s"]) if (done and "elapsed_s" in done) else (sum(float(b["wall_ms"]) for b in batches) / 1000.0)
    z_per_s = (steady_z / steady_wall_s) if steady_wall_s > 0 else 0.0
    trials_per_s = z_per_s * tpz
    gpu_z_per_s = (steady_z / (steady_gpu_ms / 1000.0)) if steady_gpu_ms > 0 else 0.0
    gpu_trials_per_s = gpu_z_per_s * tpz
    return {
        "setup": setup,
        "setup_t_s": float(setup["t_s"]) if (setup and "t_s" in setup) else None,
        "batches_count": len(batches),
        "total_z": total_z,
        "steady_z": steady_z,
        "steady_wall_s": steady_wall_s,
        "steady_gpu_ms_sum_overlapped": steady_gpu_ms,
        "total_wall_s": total_wall_s,
        "tries_per_z": tpz,
        "steady_zblocks_per_s": z_per_s,
        "steady_predicate_trials_per_s": trials_per_s,
        "cuda_event_overlapped_zblocks_per_s": gpu_z_per_s,
        "cuda_event_overlapped_predicate_trials_per_s": gpu_trials_per_s,
        "lost_hits": lost,
    }


if mode == "kat":
    binary = payload["binary"]
    out_cases = []
    for idx, known in enumerate(fleet.grinder_kat()):
        with tempfile.TemporaryDirectory(prefix="pq05-kat-") as td:
            tdp = Path(td)
            p_json = gpu.write_problem(known["prob"], str(tdp / "P.json"))
            hits_f = tdp / "hits.txt"
            q_f = tdp / "queue.txt"
            d_f = tdp / "done.txt"
            q_f.write_text(f'{known["lo"]} {known["hi"]}\n')
            cmd = [
                binary, "--problem", str(p_json), "--hits", str(hits_f), "--seconds", "1",
                "--queue", str(q_f), "--done", str(d_f),
            ]
            t0 = time.perf_counter()
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            dt = time.perf_counter() - t0
            if r.returncode != 0:
                print(json.dumps({"passed": False, "case": idx, "error": r.stderr[-500:]}))
                sys.exit(1)
            raw_hits = [ln.strip() for ln in hits_f.read_text().splitlines() if ln.strip()]
            sorted_hits = sorted(raw_hits)
            hit_sha = hashlib.sha256(("\n".join(sorted_hits) + "\n").encode()).hexdigest()
            seen = {gpu.parse_hit(known["packet"], ln) for ln in raw_hits}
            expected = known["want"]
            ok = (seen == expected) and ("@lost " not in r.stdout) and (len(raw_hits) == len(expected))
            out_cases.append({
                "case_idx": idx,
                "track": known["prob"]["track"],
                "gate_bits": fleet.KAT_GATE,
                "expected_hits": len(expected),
                "observed_hits": len(seen),
                "missing": len(expected - seen),
                "unexpected": len(seen - expected),
                "exact_python_ground_truth_match": seen == expected,
                "sorted_hits_sha256": hit_sha,
                "wall_s": round(dt, 4),
                "passed": ok,
            })
            if not ok:
                print(json.dumps({"passed": False, "cases": out_cases}))
                sys.exit(1)
    print(json.dumps({"passed": True, "cases": out_cases}))

elif mode == "gen_fixtures":
    out_dir = Path(payload["out_dir"])
    n_vaults = int(payload["n_vaults"])
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for vi in range(n_vaults):
        lk, pkts = det_vault_packets(vi)
        vdir = out_dir / f"vault_{vi}"
        vdir.mkdir(parents=True, exist_ok=True)
        v_rec = {"vault_idx": vi, "config_id": lk.config.id, "stages": {}}
        for pkt in pkts:
            prob = gpu.problem_from_packet(pkt)
            st_name = prob["track"]
            p_json = gpu.write_problem(prob, str(vdir / f"{st_name}.json"))
            v_rec["stages"][st_name] = {
                "problem_json": str(p_json),
                "packet_digest": pkt.digest,
                "track": st_name,
                "K": prob["K"],
                "npts": prob["npts"],
                "nenc": prob["nenc"],
                "H": prob["H"],
                "gate_bits": prob["gate_bits"],
                "tries_per_z": int(prob["K"]) * int(prob["npts"]) * int(prob["nenc"]),
            }
        manifest.append(v_rec)
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps({"ok": True, "vaults": len(manifest)}))

elif mode == "queue_parity":
    binary = payload["binary"]
    prob_json = Path(payload["problem_json"])
    q_lo, q_hi = int(payload["q_lo"]), int(payload["q_hi"])
    prob = json.loads(prob_json.read_text())
    with tempfile.TemporaryDirectory(prefix="pq05-qp-") as td:
        tdp = Path(td)
        hits_f = tdp / "hits.txt"
        q_f = tdp / "q.txt"
        d_f = tdp / "done.txt"
        q_f.write_text(f"{q_lo} {q_hi}\n")
        r = subprocess.run(
            [binary, "--problem", str(prob_json), "--hits", str(hits_f), "--seconds", "1",
             "--queue", str(q_f), "--done", str(d_f)],
            capture_output=True, text=True, timeout=180,
        )
        if r.returncode != 0:
            print(json.dumps({"ok": False, "error": r.stderr[-500:]}))
            sys.exit(1)
        tel = parse_telemetry(r.stdout, prob)
        raw_hits = sorted(ln.strip() for ln in hits_f.read_text().splitlines() if ln.strip())
        hit_sha = hashlib.sha256(("\n".join(raw_hits) + "\n").encode()).hexdigest()
        print(json.dumps({
            "ok": True,
            "total_z": tel["total_z"],
            "n_hits": len(raw_hits),
            "sorted_hits_sha256": hit_sha,
        }))

elif mode == "run_stage":
    binary = payload["binary"]
    vi = int(payload["vault_idx"])
    st_name = payload["stage"]
    seconds = float(payload["seconds"])
    prob_json = Path(payload["problem_json"])
    lk, pkts = det_vault_packets(vi)
    pkt = next(p for p in pkts if gpu.problem_from_packet(p)["track"] == st_name)
    prob = gpu.problem_from_packet(pkt)

    with tempfile.TemporaryDirectory(prefix="pq05-run-") as td:
        hits_f = Path(td) / "hits.txt"
        cmd = [binary, "--problem", str(prob_json), "--hits", str(hits_f), "--seconds", str(seconds)]
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=max(90.0, seconds * 4.0 + 45.0))
        wall_s = time.perf_counter() - t0
        if r.returncode != 0:
            print(json.dumps({"ok": False, "error": r.stderr[-500:]}))
            sys.exit(1)
        tel = parse_telemetry(r.stdout, prob)
        raw_hits = [ln.strip() for ln in hits_f.read_text().splitlines() if ln.strip()]
        checker = gpu.HitChecker(pkt, prob)
        verified_hits = 0
        for ln in raw_hits:
            checker.check(ln)
            verified_hits += 1
        grind_verify_ok = None
        best_valid_der = None
        if checker.best is not None:
            proof = grind.verify(
                lk, pkt,
                {"packet_sha256": pkt.digest, "stage": pkt["stage"], "solution": checker.best.as_dict()},
            )
            grind_verify_ok = True
            best_valid_der = bool(proof.get("valid_der"))
        print(json.dumps({
            "ok": True,
            "process_wall_s": round(wall_s, 6),
            "hits_observed": len(raw_hits),
            "hits_hitchecker_verified": verified_hits,
            "canonical_hit_checks": checker.canonical,
            "full_stage_solutions": checker.full,
            "grind_verify_checked": grind_verify_ok,
            "best_hit_valid_der": best_valid_der,
            "telemetry": tel,
        }))

elif mode == "expected_hours":
    import math
    rates = payload["rates"]  # {"pin": float, "round0": float, "round1": float}
    lk = Lock.new("PQB", seed=hashlib.sha256(b"SHZ/PQ-GPU-05/PQB-v1/fixture-vault-0").digest())
    models = fleet.stage_models(lk, rates=rates)
    eh = fleet.expected_hours(models)
    # Also compute canonical single_filter=False reference matching PQ-GPU-03 if different
    print(json.dumps({
        "expected_hours": float(eh),
        "rates_predicate_trials_per_s": rates,
        "stages": [
            {
                "stage_idx": int(m.stage),
                "track": str(m.track),
                "tries_per_z": int(m.tries_per_z),
                "space": int(m.space) if m.space is not None else None,
                "single_filter": bool(m.single_filter),
                "p_solve": float(m.p),
                "expected_trials_per_attempt": float(1.0 / m.p),
                "unit_hours_per_attempt": float(m.unit_h),
                "lambda_expected_solutions": float(m.lam) if m.lam is not None else None,
                "p_empty": float(math.exp(-m.lam)) if m.lam is not None else None,
            }
            for m in models
        ],
    }))
"""


def run_pqb_helper(mode: str, payload: dict[str, Any], timeout_s: float = 240.0) -> dict[str, Any]:
    r = subprocess.run(
        [PQB_PYTHON, "-c", _PQB_HELPER_CODE, mode, json.dumps(payload)],
        capture_output=True, text=True, timeout=timeout_s,
    )
    if r.returncode != 0:
        raise RuntimeError(f"PQB helper ({mode}) failed (rc={r.returncode}):\nSTDOUT: {r.stdout[-800:]}\nSTDERR: {r.stderr[-800:]}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def verify_build_parity(
    build_rec: dict[str, Any],
    fixtures: list[dict[str, Any]],
    ref_kat_hashes: list[str] | None,
    ref_queue_hashes: dict[str, tuple[int, str]] | None,
) -> dict[str, Any]:
    """Run mandatory KAT + HitChecker + deterministic --queue parity BEFORE any benchmark."""
    binary = build_rec["binary"]
    kat = run_pqb_helper("kat", {"binary": binary}, timeout_s=240.0)
    assert kat["passed"], f"KAT failed for {build_rec['variant']}: {kat}"
    kat_hashes = [c["sorted_hits_sha256"] for c in kat["cases"]]
    if ref_kat_hashes is not None:
        assert kat_hashes == ref_kat_hashes, (
            f"KAT hit-set hash mismatch for {build_rec['variant']}: {kat_hashes} != {ref_kat_hashes}"
        )

    # Deterministic --queue parity on fixture vault_0 round0 [0, 300) and round1 [0, 300)
    q_parity: dict[str, Any] = {}
    for st in ("round0", "round1"):
        qp = run_pqb_helper(
            "queue_parity",
            {"binary": binary, "problem_json": fixtures[0]["stages"][st]["problem_json"], "q_lo": 0, "q_hi": 300},
            timeout_s=180.0,
        )
        assert qp["ok"], f"queue_parity failed for {build_rec['variant']} {st}: {qp}"
        if ref_queue_hashes is not None:
            exp_z, exp_h = ref_queue_hashes[st]
            assert (qp["total_z"], qp["sorted_hits_sha256"]) == (exp_z, exp_h), (
                f"queue_parity mismatch on {st} for {build_rec['variant']}: {(qp['total_z'], qp['sorted_hits_sha256'])} != {(exp_z, exp_h)}"
            )
        q_parity[st] = qp

    return {
        "kat_passed": True,
        "kat_cases": kat["cases"],
        "kat_exact_match_with_baseline": True,
        "queue_parity_passed": True,
        "queue_parity": q_parity,
    }


def run_timed_stage(
    variant: str,
    binary: str,
    phase: str,
    vault_idx: int,
    stage: str,
    problem_json: str,
    seconds: float,
    max_start_c: float = 84.0,
) -> dict[str, Any]:
    cool = wait_for_thermal_envelope(max_start_c=max_start_c, target_cool_c=76.0, max_wait_s=90.0)
    sampler = GpuTelemetrySampler()
    sampler.start()
    try:
        res = run_pqb_helper(
            "run_stage",
            {"binary": binary, "vault_idx": vault_idx, "stage": stage, "problem_json": problem_json, "seconds": seconds},
            timeout_s=max(120.0, seconds * 4.0 + 60.0),
        )
    finally:
        sampler.stop()
    telem = sampler.summary(elapsed_s=res.get("process_wall_s"))

    assert res["ok"], f"run_stage failed for {variant} {stage}: {res}"
    peak_vram = telem.get("peak_vram_mib") or 0.0
    assert peak_vram <= VRAM_CAP_MIB, f"VRAM cap exceeded ({peak_vram} > {VRAM_CAP_MIB} MiB)"

    tel = res["telemetry"]
    rec = {
        "schema": "shz-pq-gpu-05/stage2-fireblocks-run/v1",
        "captured_utc": utc_now(),
        "phase": phase,
        "variant": variant,
        "vault_idx": vault_idx,
        "stage": stage,
        "seconds_requested": seconds,
        "thermal_guard": cool,
        "process_wall_s": res["process_wall_s"],
        "setup_t_s": tel["setup_t_s"],
        "batches_count": tel["batches_count"],
        "tries_per_z": tel["tries_per_z"],
        "total_zblocks": tel["total_z"],
        "steady_zblocks": tel["steady_z"],
        "steady_wall_s": round(tel["steady_wall_s"], 6),
        "steady_zblocks_per_s": round(tel["steady_zblocks_per_s"], 3),
        "steady_predicate_trials_per_s": round(tel["steady_predicate_trials_per_s"], 2),
        "cuda_event_overlapped_zblocks_per_s": round(tel["cuda_event_overlapped_zblocks_per_s"], 3),
        "cuda_event_overlapped_predicate_trials_per_s": round(tel["cuda_event_overlapped_predicate_trials_per_s"], 2),
        "hits_observed": res["hits_observed"],
        "hits_hitchecker_verified": res["hits_hitchecker_verified"],
        "grind_verify_checked": res["grind_verify_checked"],
        "lost_hits": tel["lost_hits"],
        "telemetry": telem,
    }
    append_jsonl(RAW_JSONL, rec)
    return rec


def summarize_variant_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"stages": {}, "projection_model": None}
    med_rates: dict[str, float] = {}
    for st in ("pin", "round0", "round1"):
        sub = [r for r in runs if r["stage"] == st]
        if not sub:
            continue
        z_rates = [r["steady_zblocks_per_s"] for r in sub]
        t_rates = [r["steady_predicate_trials_per_s"] for r in sub]
        ev_rates = [r["cuda_event_overlapped_predicate_trials_per_s"] for r in sub]
        setups = [r["setup_t_s"] for r in sub if r["setup_t_s"] is not None]
        vrams = [r["telemetry"]["peak_vram_mib"] for r in sub if r["telemetry"].get("peak_vram_mib") is not None]
        temps = [r["telemetry"]["peak_temp_c"] for r in sub if r["telemetry"].get("peak_temp_c") is not None]
        pwrs = [r["telemetry"]["mean_power_w"] for r in sub if r["telemetry"].get("mean_power_w") is not None]
        sm_clks = [r["telemetry"]["mean_sm_clock_mhz"] for r in sub if r["telemetry"].get("mean_sm_clock_mhz") is not None]
        med_t = statistics.median(t_rates)
        med_rates[st] = med_t
        out["stages"][st] = {
            "n": len(sub),
            "tries_per_z": TRIALS_PER_Z[st],
            "steady_zblocks_per_s_median": round(statistics.median(z_rates), 2),
            "steady_zblocks_per_s_mean": round(statistics.mean(z_rates), 2),
            "steady_predicate_trials_per_s_median": round(med_t, 2),
            "steady_predicate_trials_per_s_mean": round(statistics.mean(t_rates), 2),
            "steady_predicate_trials_per_s_min": round(min(t_rates), 2),
            "steady_predicate_trials_per_s_max": round(max(t_rates), 2),
            "cuda_event_overlapped_trials_per_s_median": round(statistics.median(ev_rates), 2),
            "setup_t_s_median": round(statistics.median(setups), 4) if setups else None,
            "peak_vram_mib": max(vrams) if vrams else None,
            "max_temp_c": max(temps) if temps else None,
            "mean_power_w": round(statistics.mean(pwrs), 2) if pwrs else None,
            "mean_sm_clock_mhz": round(statistics.mean(sm_clks), 1) if sm_clks else None,
            "total_hits_verified": sum(r["hits_hitchecker_verified"] for r in sub),
            "total_hits_observed": sum(r["hits_observed"] for r in sub),
        }
    if len(med_rates) == 3:
        out["projection_model"] = run_pqb_helper("expected_hours", {"rates": med_rates})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--screen-seconds", type=float, default=10.0)
    ap.add_argument("--screen-vaults", type=int, default=2)
    ap.add_argument("--final-seconds", type=float, default=20.0)
    ap.add_argument("--final-vaults", type=int, default=3)
    ap.add_argument("--budget-s", type=float, default=2400.0)
    ap.add_argument("--reuse-builds", action="store_true")
    args = ap.parse_args()

    t_start = time.monotonic()
    RECEIPT_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    if RAW_JSONL.exists():
        RAW_JSONL.unlink()

    # 1. Generate deterministic shared PQB-v1 synthetic fixtures (3 vaults)
    fix_dir = BUILD_ROOT / "fixtures"
    print("=== [Stage 2.0] Generating shared deterministic PQB-v1 synthetic fixtures ===", flush=True)
    run_pqb_helper("gen_fixtures", {"out_dir": str(fix_dir), "n_vaults": max(args.screen_vaults, args.final_vaults)})
    fixtures = json.loads((fix_dir / "manifest.json").read_text(encoding="utf-8"))

    # 2. Define one-change-at-a-time variants
    single_variants: list[tuple[str, set[str], str]] = [
        ("baseline", set(), "Unmodified upstream grind.cu + common.cuh + ptx_field.cuh (sm_120, QG_ZB=4, QG_TPB=128, QG_FUSE=1)"),
        ("opt1_sha_s01_lop3", {"opt1_sha_s01_lop3"}, "Unchain SHA_S0/S1/s0/s1 into 3-way PTX lop3.b32 (0x96) in common.cuh"),
        ("opt2a_blk2_shared_alu", {"opt2a_blk2_shared_alu"}, "Share sparse Block-2 schedule + interleaved s1/s2 rounds across e=1,2 in hash_point"),
        ("opt2b_blk2_lut64k", {"opt2b_blk2_lut64k"}, "Host-precomputed 64 KiB blk2_wk[256][64] K+W schedule via sha_wk for e=1,2 Block-2"),
        ("opt3_ec_menu_reg_defer", {"opt3_ec_menu_reg_defer"}, "Defer (x1,y1) until after hash_point(x0,y0) + unroll 1 on e=0..NE loop in ec_menu"),
        ("opt4_ztail_wk", {"opt4_ztail_wk"}, "Port Fireblocks Metal host-precomputed Region-T K+W schedule (sha_wk) to CUDA ztail"),
        ("opt5_signed_comb", {"opt5_signed_comb"}, "Signed-digit (Booth) 16-bit comb recoding halving comb table 64 MiB -> 32 MiB (+c_p256)"),
        ("opt6_zb8", {"opt6_zb8"}, "Upstream compile-time knob -DQG_ZB=8 (halves fe_inv_sg frequency per z-block)"),
        ("opt7_tpb256", {"opt7_tpb256"}, "Upstream compile-time knob -DQG_TPB=256 (256 threads per block)"),
    ]

    builds: dict[str, dict[str, Any]] = {}
    parity_reports: dict[str, dict[str, Any]] = {}
    ref_kat_hashes: list[str] | None = None
    ref_queue_hashes: dict[str, tuple[int, str]] | None = None

    print("\n=== [Stage 2.1] Build + ptxas Audit + Mandatory KAT [192,47] & --queue Parity ===", flush=True)
    for name, feats, desc in single_variants:
        print(f"  Building {name}...", flush=True)
        b = build_variant(name, feats, save_patch=(name != "baseline"), reuse_existing=args.reuse_builds)
        b["description"] = desc
        builds[name] = b
        p = verify_build_parity(b, fixtures, ref_kat_hashes, ref_queue_hashes)
        parity_reports[name] = p
        if ref_kat_hashes is None:
            ref_kat_hashes = [c["sorted_hits_sha256"] for c in p["kat_cases"]]
            ref_queue_hashes = {
                st: (p["queue_parity"][st]["total_z"], p["queue_parity"][st]["sorted_hits_sha256"])
                for st in ("round0", "round1")
            }
        ps = b["ptxas_summary"]
        print(
            f"  OK {name:24s}: KAT=[{','.join(str(c['observed_hits']) for c in p['kat_cases'])}] "
            f"ec_menu(pin/r0/r1)={ps.get('ec_menu_pin',{}).get('regs')}/{ps.get('ec_menu_round0',{}).get('regs')}/{ps.get('ec_menu_round1',{}).get('regs')}r "
            f"spills={ps['total_spill_stores_bytes']}/{ps['total_spill_loads_bytes']}B",
            flush=True,
        )

    # Start GPU benchmark wall-time budget AFTER CPU-only nvcc compilation!
    t_gpu_bench0 = time.monotonic()

    # 3. One-at-a-time screening benchmark (randomized variant order per vault/stage)
    print(f"\n=== [Stage 2.2] One-at-a-Time Matched Screening ({args.screen_vaults} vaults x 3 stages x {args.screen_seconds}s) ===", flush=True)
    rng = random.Random(20261206)
    screen_runs: dict[str, list[dict[str, Any]]] = {name: [] for name, _, _ in single_variants}
    for vi in range(args.screen_vaults):
        for st in ("pin", "round0", "round1"):
            order = [name for name, _, _ in single_variants]
            rng.shuffle(order)
            prob_json = fixtures[vi]["stages"][st]["problem_json"]
            for name in order:
                if (time.monotonic() - t_gpu_bench0) > args.budget_s * 0.65:
                    print("  [budget guard] ending screening early to reserve budget for final head-to-head", flush=True)
                    break
                rec = run_timed_stage(name, builds[name]["binary"], "screening_one_at_a_time", vi, st, prob_json, args.screen_seconds)
                screen_runs[name].append(rec)
                print(
                    f"  [screen v={vi} {st:6s} {name:24s}] {rec['steady_predicate_trials_per_s']/1e9:.3f} G/s "
                    f"({rec['steady_zblocks_per_s']/1e6:.2f} Mz/s, setup={rec['setup_t_s']:.3f}s, "
                    f"Tmax={rec['telemetry'].get('peak_temp_c')}C, clk={rec['telemetry'].get('mean_sm_clock_mhz')}MHz, "
                    f"hits={rec['hits_hitchecker_verified']}/{rec['hits_observed']})",
                    flush=True,
                )

    screen_summary: dict[str, Any] = {}
    for name, _, _ in single_variants:
        screen_summary[name] = summarize_variant_runs(screen_runs[name])

    base_eh = screen_summary["baseline"]["projection_model"]["expected_hours"]
    print(f"\n--- Screening Summary vs Baseline (expected_hours={base_eh:.3f} h) ---", flush=True)
    winners: list[tuple[str, float]] = []
    for name, _, _ in single_variants:
        if name == "baseline":
            continue
        sm = screen_summary[name]
        eh = sm["projection_model"]["expected_hours"] if sm.get("projection_model") else None
        pct_pin = (sm["stages"]["pin"]["steady_predicate_trials_per_s_median"] / screen_summary["baseline"]["stages"]["pin"]["steady_predicate_trials_per_s_median"] - 1.0) * 100.0
        pct_r0 = (sm["stages"]["round0"]["steady_predicate_trials_per_s_median"] / screen_summary["baseline"]["stages"]["round0"]["steady_predicate_trials_per_s_median"] - 1.0) * 100.0
        pct_r1 = (sm["stages"]["round1"]["steady_predicate_trials_per_s_median"] / screen_summary["baseline"]["stages"]["round1"]["steady_predicate_trials_per_s_median"] - 1.0) * 100.0
        eh_speedup = (base_eh / eh) if eh else 1.0
        sm["delta_vs_baseline_pct"] = {
            "pin": round(pct_pin, 2),
            "round0": round(pct_r0, 2),
            "round1": round(pct_r1, 2),
            "projected_expected_hours_speedup": round(eh_speedup, 4),
        }
        print(
            f"  {name:24s}: Pin {pct_pin:+6.2f}% | R0 {pct_r0:+6.2f}% | R1 {pct_r1:+6.2f}% | "
            f"proj={eh:.3f}h ({eh_speedup:.4f}x)",
            flush=True,
        )
        # Keep only clearly positive contributors (> +0.5% overall expected_hours speedup)
        if eh_speedup > 1.005:
            winners.append((name, eh_speedup))

    # Select non-conflicting positive winners for combined build
    chosen_feats: set[str] = set()
    # Pick better of opt2a vs opt2b if either won
    opt2_cands = [(n, sp) for n, sp in winners if n in ("opt2a_blk2_shared_alu", "opt2b_blk2_lut64k")]
    if opt2_cands:
        opt2_cands.sort(key=lambda x: x[1], reverse=True)
        chosen_feats.add(opt2_cands[0][0])
    for n, sp in winners:
        if n not in ("opt2a_blk2_shared_alu", "opt2b_blk2_lut64k"):
            chosen_feats.add(n)

    # If >1 feature won, build opt_combined; if exactly 1 won, test that exact winner head-to-head; if 0 won, test best single variant head-to-head transparently
    best_single = max(
        [(n, screen_summary[n]["delta_vs_baseline_pct"]["projected_expected_hours_speedup"]) for n, _, _ in single_variants if n != "baseline"],
        key=lambda x: x[1],
    )
    if len(chosen_feats) >= 2:
        final_name = "opt_combined"
        print(f"\n=== [Stage 2.3] Building & Verifying Combined Winner: {sorted(chosen_feats)} ===", flush=True)
        comb_build = build_variant(final_name, chosen_feats, save_patch=True)
        comb_build["description"] = "Combined positive individual optimizations: " + ", ".join(sorted(chosen_feats))
        builds[final_name] = comb_build
        parity_reports[final_name] = verify_build_parity(comb_build, fixtures, ref_kat_hashes, ref_queue_hashes)
        ps = comb_build["ptxas_summary"]
        print(
            f"  OK {final_name}: KAT=[{','.join(str(c['observed_hits']) for c in parity_reports[final_name]['kat_cases'])}] "
            f"ec_menu={ps.get('ec_menu_pin',{}).get('regs')}/{ps.get('ec_menu_round0',{}).get('regs')}/{ps.get('ec_menu_round1',{}).get('regs')}r "
            f"spills={ps['total_spill_stores_bytes']}/{ps['total_spill_loads_bytes']}B",
            flush=True,
        )
    elif len(chosen_feats) == 1:
        final_name = next(iter(chosen_feats))
        print(f"\n=== [Stage 2.3] Single positive winner selected for head-to-head: {final_name} ===", flush=True)
    else:
        final_name = best_single[0]
        print(f"\n=== [Stage 2.3] No >+0.5% winner; running head-to-head on top candidate ({final_name}) for transparent verification ===", flush=True)

    # 4. Head-to-head alternating paired benchmark (baseline vs final_name, 3 vaults x 3 stages x 20 s)
    print(f"\n=== [Stage 2.4] Head-to-Head Alternating Benchmark: baseline vs {final_name} ({args.final_vaults} vaults x 3 stages x {args.final_seconds}s) ===", flush=True)
    h2h_runs: dict[str, list[dict[str, Any]]] = {"baseline": [], final_name: []}
    pair_idx = 0
    for vi in range(args.final_vaults):
        for st in ("pin", "round0", "round1"):
            prob_json = fixtures[vi]["stages"][st]["problem_json"]
            arms = ["baseline", final_name] if (pair_idx % 2 == 0) else [final_name, "baseline"]
            pair_idx += 1
            for arm in arms:
                rec = run_timed_stage(arm, builds[arm]["binary"], "head_to_head_final", vi, st, prob_json, args.final_seconds, max_start_c=83.0)
                h2h_runs[arm].append(rec)
                print(
                    f"  [h2h v={vi} {st:6s} {arm:24s}] {rec['steady_predicate_trials_per_s']/1e9:.3f} G/s "
                    f"({rec['steady_zblocks_per_s']/1e6:.2f} Mz/s, setup={rec['setup_t_s']:.3f}s, "
                    f"Tmax={rec['telemetry'].get('peak_temp_c')}C, clk={rec['telemetry'].get('mean_sm_clock_mhz')}MHz, "
                    f"P={rec['telemetry'].get('mean_power_w')}W, VRAM={rec['telemetry'].get('peak_vram_mib')}MiB)",
                    flush=True,
                )

    h2h_base = summarize_variant_runs(h2h_runs["baseline"])
    h2h_cand = summarize_variant_runs(h2h_runs[final_name])

    paired_speedups: dict[str, Any] = {}
    for st in ("pin", "round0", "round1"):
        b_by_v = {r["vault_idx"]: r for r in h2h_runs["baseline"] if r["stage"] == st}
        c_by_v = {r["vault_idx"]: r for r in h2h_runs[final_name] if r["stage"] == st}
        ratios = [
            c_by_v[v]["steady_predicate_trials_per_s"] / b_by_v[v]["steady_predicate_trials_per_s"]
            for v in sorted(b_by_v) if v in c_by_v
        ]
        b_med = h2h_base["stages"][st]["steady_predicate_trials_per_s_median"]
        c_med = h2h_cand["stages"][st]["steady_predicate_trials_per_s_median"]
        paired_speedups[st] = {
            "baseline_median_trials_per_s": b_med,
            "candidate_median_trials_per_s": c_med,
            "baseline_median_zblocks_per_s": h2h_base["stages"][st]["steady_zblocks_per_s_median"],
            "candidate_median_zblocks_per_s": h2h_cand["stages"][st]["steady_zblocks_per_s_median"],
            "median_ratio": round(c_med / b_med, 4),
            "paired_ratios": [round(x, 4) for x in ratios],
            "paired_median_speedup": round(statistics.median(ratios), 4),
            "delta_pct": round((c_med / b_med - 1.0) * 100.0, 2),
        }

    base_eh_h2h = h2h_base["projection_model"]["expected_hours"]
    cand_eh_h2h = h2h_cand["projection_model"]["expected_hours"]
    summary = {
        "schema": "shz-pq-gpu-05/stage2-fireblocks-summary/v1",
        "captured_utc": utc_now(),
        "elapsed_wall_s": round(time.monotonic() - t_start, 2),
        "upstream_repo": "https://github.com/fireblocks-labs/pqb",
        "upstream_commit": UPSTREAM_COMMIT,
        "config_id": "PQB-v1",
        "invariants": {
            "security_parameters_unchanged": True,
            "candidate_distribution_unchanged": True,
            "fusion_enabled_QG_FUSE_1": True,
            "vram_cap_mib": VRAM_CAP_MIB,
            "all_kat_parity_passed": all(p["kat_passed"] and p["kat_exact_match_with_baseline"] for p in parity_reports.values()),
            "all_queue_parity_passed": all(p["queue_parity_passed"] for p in parity_reports.values()),
            "completed_bitcoin_spends": 0,
        },
        "hardware_pmu_counters": {
            "ncu_status": "unavailable",
            "reason": "ERR_NVGPUCTRPERM under WSL2 host NVIDIA driver (requires elevated Windows host counter permission)",
            "inference_guard": "Cache residency and achieved occupancy are NOT inferred from static register counts or L2 capacity alone; all optimization judgments rest solely on matched measured wall throughput and exact ptxas regs/spills.",
        },
        "builds": {
            k: {kk: vv for kk, vv in v.items() if kk not in ("ptxas_all_kernels", "binary")}
            for k, v in builds.items()
        },
        "parity": parity_reports,
        "one_at_a_time_screening": screen_summary,
        "selected_final_candidate": {
            "name": final_name,
            "features": sorted(builds[final_name]["features"]),
            "positive_individual_winners": [{"variant": n, "screening_expected_hours_speedup": round(sp, 4)} for n, sp in winners],
        },
        "head_to_head_final": {
            "baseline": h2h_base,
            "candidate": h2h_cand,
            "candidate_name": final_name,
            "stage_speedups": paired_speedups,
            "projection_comparison_model_only": {
                "scope": "Model projection via live upstream fleet.expected_hours() — NOT a measured full-parameter signing run",
                "baseline_expected_hours": round(base_eh_h2h, 4),
                "candidate_expected_hours": round(cand_eh_h2h, 4),
                "projected_speedup": round(base_eh_h2h / cand_eh_h2h, 4),
                "projected_hours_saved": round(base_eh_h2h - cand_eh_h2h, 4),
            },
        },
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\n=== Stage 2 Complete in {summary['elapsed_wall_s']:.1f}s ===", flush=True)
    print(
        f"Head-to-Head ({final_name} vs baseline): "
        f"Pin {paired_speedups['pin']['delta_pct']:+.2f}% | "
        f"R0 {paired_speedups['round0']['delta_pct']:+.2f}% | "
        f"R1 {paired_speedups['round1']['delta_pct']:+.2f}% | "
        f"Model proj: {base_eh_h2h:.2f}h -> {cand_eh_h2h:.2f}h ({base_eh_h2h/cand_eh_h2h:.4f}x)",
        flush=True,
    )


if __name__ == "__main__":
    main()
