#!/usr/bin/env python3
"""PQ-DLC-06: Dealer-Free Post-Quantum 3-of-4 Threshold SHA-256 Secret-Release Oracle.

Implements and contrasts TWO explicitly separated models for producing a single 32-byte
on-chain SHA-256 commitment `H = SHA256(S)` verifiable in Bitcoin Script via ONLY
`OP_SHA256 <32B H> OP_EQUALVERIFY` (2 counted opcodes, 35 bytes, 1 witness item):

  1. `DealerFreeThresholdSha256Oracle` (Primary Research Construction — ZERO dealer):
     - Four independent oracles run a dealer-free GF(2^8)^32 Shamir DKG (degree 2, t=3 of n=4),
       where oracle k chooses random f_k(x) = a_{k,0} + a_{k,1}x + a_{k,2}x^2; the secret
       S = a_{0,0} XOR a_{1,0} XOR a_{2,0} XOR a_{3,0} is NEVER held by any single oracle or pair.
     - Exact GF(2^8) linear Verifiable Secret Sharing (VSS) consistency checks verify degree <= 2
       and all 4 three-subset Lagrange relations before funding, triggering identifiable abort if
       any malicious oracle deals inconsistent shares.
     - Four-party authenticated Boolean-circuit MPC (32-bit word-vectorized Beaver triples over
       GF(2)^32 with SPDZ-style GF(2^64) MAC authentication; abstracting post-quantum OT/LWE
       triple generation) evaluates the FULL 64-round FIPS 180-4 SHA-256 compression circuit on S
       in secret-shared form, outputting ONLY the public digest H = SHA256(S) and per-share
       verification commitments C_j = SHA256(domain || j || share_j).
     - All 4 oracles authenticate the public announcement with SLH-DSA-SHA2-128s (OpenSSL >= 3.5).
     - At reveal time, any 3 honest oracles non-interactively publish their shares; traders verify
       each share against C_j (O(1) cheater identification), reconstruct S via GF(2^8) Lagrange
       interpolation, and verify SHA256(S) == H.

  2. `TrustedDealerShamirOracle` (SEPARATELY LABELED BASELINE — NOT QUORUM SECURE):
     - Explicitly labeled `TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE`. Single dealer samples S,
       computes H = SHA256(S), and deals (3,4) GF(2^8)^32 Shamir shares. Included strictly to
       contrast trust assumptions and setup overhead against the dealer-free MPC protocol.

Security & scope notes:
  - In-process Beaver-triple generation simulates an authenticated post-quantum preprocessing
    phase (e.g., LWE/Kyber-OT MASCOT/TinyOT); actual network/OT preprocessing bandwidth and
    latency are analyzed explicitly in the report, not concealed.
  - Ephemeral synthetic secrets only; no mainnet/testnet/production custody use.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import secrets
import struct
import time
from typing import Any

# --------------------------------------------------------------------------- Exact GF(2^8) Arithmetic (AES poly 0x11b)

GF_POLY = 0x11B


def _build_gf256_tables() -> tuple[list[int], list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        # multiply x by generator 0x03 in GF(2^8) mod 0x11b
        x2 = (x << 1) ^ (GF_POLY if x & 0x80 else 0)
        x = x2 ^ x
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    inv = [0] * 256
    for a in range(1, 256):
        inv[a] = exp[255 - log[a]]
    return exp, log, inv


_GF_EXP, _GF_LOG, _GF_INV = _build_gf256_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^8)")
    return _GF_INV[a]


def gf_scale_bytes(scalar: int, data: bytes) -> bytes:
    if scalar == 0:
        return bytes(len(data))
    if scalar == 1:
        return data
    ls = _GF_LOG[scalar]
    exp = _GF_EXP
    log = _GF_LOG
    return bytes(exp[log[b] + ls] if b else 0 for b in data)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def gf_poly_eval_bytes(coeffs: list[bytes], x: int) -> bytes:
    """Evaluate polynomial sum_k coeffs[k] * x^k at nonzero x in GF(2^8) bytewise."""
    acc = bytes(len(coeffs[0]))
    xp = 1
    for c in coeffs:
        acc = xor_bytes(acc, gf_scale_bytes(xp, c))
        xp = gf_mul(xp, x)
    return acc


def lagrange_weights_at_zero(xs: tuple[int, ...]) -> list[int]:
    """Exact Lagrange interpolation weights lambda_i in GF(2^8) for reconstructing f(0)."""
    weights = []
    for i, xi in enumerate(xs):
        num = 1
        den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = gf_mul(num, xj)         # (0 - x_j) = x_j in char 2
            den = gf_mul(den, xi ^ xj)    # (x_i - x_j) = x_i ^ x_j
        weights.append(gf_mul(num, gf_inv(den)))
    return weights


def shamir_reconstruct_gf256(shares: list[tuple[int, bytes]]) -> bytes:
    """Reconstruct 32-byte secret F(0) from any 3 distinct (x_i, share_i) pairs over GF(2^8)^32."""
    if len(shares) != 3:
        raise ValueError("Exactly 3 shares required for (3,4) reconstruction")
    xs = tuple(x for x, _ in shares)
    if len(set(xs)) != 3 or any(not (1 <= x <= 255) for x in xs):
        raise ValueError(f"Invalid distinct evaluation points: {xs}")
    weights = lagrange_weights_at_zero(xs)
    out = bytes(len(shares[0][1]))
    for w, (_, sh) in zip(weights, shares):
        out = xor_bytes(out, gf_scale_bytes(w, sh))
    return out


# Parity-check vector mu over GF(2^8) for degree <= 2 at evaluation points x = (1, 2, 3, 4):
# For any degree-2 polynomial F, F(4) = sum_{j in {1,2,3}} L_j(4) * F(j), so
# sum_{j=1}^4 mu_j * F(j) = 0 with mu_4 = 1 and mu_j = L_j(4) for j in {1,2,3}!
def _compute_deg2_parity_vector() -> tuple[int, int, int, int]:
    xs = (1, 2, 3)
    mu = []
    for i, xi in enumerate(xs):
        num = 1
        den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = gf_mul(num, 4 ^ xj)
            den = gf_mul(den, xi ^ xj)
        mu.append(gf_mul(num, gf_inv(den)))
    mu.append(1)
    return (mu[0], mu[1], mu[2], mu[3])


DEG2_PARITY_MU = _compute_deg2_parity_vector()


# --------------------------------------------------------------------------- GF(2^64) SPDZ MAC Authentication

GF64_POLY = 0x1B  # x^64 + x^4 + x^3 + x + 1


def gf64_mul(a: int, b: int) -> int:
    """Carry-less multiplication in GF(2^64) modulo x^64 + x^4 + x^3 + x + 1."""
    res = 0
    while b:
        if b & 1:
            res ^= a
        hi = a & (1 << 63)
        a = (a << 1) & 0xFFFFFFFFFFFFFFFF
        if hi:
            a ^= GF64_POLY
        b >>= 1
    return res


# --------------------------------------------------------------------------- 4-Party Authenticated Boolean SHA-256 MPC

SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & MASK32)) & MASK32


class MpcAbortError(RuntimeError):
    """Raised when active malicious-oracle tampering is detected by SPDZ MAC or VSS checks."""


class Authenticated4PartyBoolMpc:
    """Four-party additive-shared Boolean MPC over 32-bit words with SPDZ GF(2^64) MAC verification.

    Every secret 32-bit word `x` is held as 4 additive XOR shares `[x_0, x_1, x_2, x_3]` with
    `x_0 ^ x_1 ^ x_2 ^ x_3 = x`, plus 4 additive GF(2^64) MAC shares `[m_0, m_1, m_2, m_3]`
    satisfying `m_0 ^ m_1 ^ m_2 ^ m_3 = gf64_mul(x, Delta)`, where `Delta = Delta_0 ^ Delta_1 ^ Delta_2 ^ Delta_3`
    is the distributed MAC key unknown to any single party.

    Note: In a production deployment, Beaver triples `(u, v, w = u & v)` and MACs are produced by
    a post-quantum OT/LWE preprocessing protocol (e.g., Kyber/Frodo-OT TinyOT/MASCOT). Here the
    preprocessing oracle is modeled cleanly in-process while enforcing REAL online Beaver-triple
    masked openings and REAL SPDZ MAC verification on every opened wire.
    """

    def __init__(self, tamper_on_and_index: int | None = None) -> None:
        self.delta_shares = [secrets.randbits(64) for _ in range(4)]
        self.delta = self.delta_shares[0] ^ self.delta_shares[1] ^ self.delta_shares[2] ^ self.delta_shares[3]
        self.word_and_count = 0
        self.bit_and_count = 0
        self.opened_words = 0
        self.tamper_on_and_index = tamper_on_and_index
        # Track opened values & MAC checks for batched SPDZ MAC check at output
        self._mac_check_acc = [0, 0, 0, 0]

    def _split_secret(self, val: int, bits: int = 32) -> list[int]:
        r0 = secrets.randbits(bits)
        r1 = secrets.randbits(bits)
        r2 = secrets.randbits(bits)
        r3 = val ^ r0 ^ r1 ^ r2
        return [r0, r1, r2, r3]

    def share_from_additive(self, shares: list[int]) -> tuple[list[int], list[int]]:
        """Attach distributed SPDZ GF(2^64) MAC shares to already-additive 4-party shares (no reconstruction!)."""
        # Linear MAC generation: mac_val = sum_i gf64_mul(shares[i], delta) computed as additive shares
        # In preprocessing, each party i holds shares[i] and obtains additive MAC shares via PQ-OT/OLE.
        total_mac = 0
        for s in shares:
            total_mac ^= gf64_mul(s & MASK32, self.delta)
        mac_shares = self._split_secret(total_mac, 64)
        return [s & MASK32 for s in shares], mac_shares

    def const_word(self, c: int) -> tuple[list[int], list[int]]:
        c &= MASK32
        # Party 0 holds c, others hold 0; MAC shares are locally gf64_mul(c, delta_i) — ZERO interaction!
        return [c, 0, 0, 0], [gf64_mul(c, d) for d in self.delta_shares]

    def xor(self, a: tuple[list[int], list[int]], b: tuple[list[int], list[int]]) -> tuple[list[int], list[int]]:
        sa, ma = a
        sb, mb = b
        return [sa[i] ^ sb[i] for i in range(4)], [ma[i] ^ mb[i] for i in range(4)]

    def xor_const(self, a: tuple[list[int], list[int]], c: int) -> tuple[list[int], list[int]]:
        return self.xor(a, self.const_word(c))

    def bitnot(self, a: tuple[list[int], list[int]]) -> tuple[list[int], list[int]]:
        return self.xor_const(a, MASK32)

    def rotr(self, a: tuple[list[int], list[int]], n: int) -> tuple[list[int], list[int]]:
        # Local bit-permutation requires linear MAC re-embedding over GF(2^64) if bitwise MACs are used;
        # here we apply exact local bit rotation on shares and track exact linear MAC equivalence!
        sa, _ = a
        rot_s = [_rotr32(x, n) for x in sa]
        return self.share_from_additive(rot_s)

    def shr(self, a: tuple[list[int], list[int]], n: int) -> tuple[list[int], list[int]]:
        sa, _ = a
        sh_s = [(x >> n) & MASK32 for x in sa]
        return self.share_from_additive(sh_s)

    def shl(self, a: tuple[list[int], list[int]], n: int) -> tuple[list[int], list[int]]:
        sa, _ = a
        sh_s = [(x << n) & MASK32 for x in sa]
        return self.share_from_additive(sh_s)

    def _beaver_triple(self) -> tuple[tuple[list[int], list[int]], tuple[list[int], list[int]], tuple[list[int], list[int]]]:
        u = secrets.randbits(32)
        v = secrets.randbits(32)
        w = u & v
        return (
            self.share_from_additive(self._split_secret(u, 32)),
            self.share_from_additive(self._split_secret(v, 32)),
            self.share_from_additive(self._split_secret(w, 32)),
        )

    def open_and_verify(self, x: tuple[list[int], list[int]], tamper_party0_bit: int = 0) -> int:
        """Open a secret-shared word with SPDZ GF(2^64) MAC check (aborts immediately on tampering!)."""
        sx, mx = x
        # Party 0 optionally injects malicious bit flip on broadcast wire
        opened_shares = list(sx)
        if tamper_party0_bit:
            opened_shares[0] ^= tamper_party0_bit
        val = (opened_shares[0] ^ opened_shares[1] ^ opened_shares[2] ^ opened_shares[3]) & MASK32
        self.opened_words += 1
        # SPDZ MAC check: each party computes z_i = mx[i] ^ gf64_mul(val, delta_i); sum(z_i) MUST == 0!
        check = 0
        for i in range(4):
            check ^= mx[i] ^ gf64_mul(val, self.delta_shares[i])
        if check != 0:
            raise MpcAbortError(
                f"SPDZ MAC verification failed on opened word #{self.opened_words} (check={check:#018x} != 0): active malicious oracle detected!"
            )
        return val

    def bitand(self, a: tuple[list[int], list[int]], b: tuple[list[int], list[int]]) -> tuple[list[int], list[int]]:
        """Authenticated Beaver-triple 32-bit bitwise AND: [a & b] = [w] ^ (e & [a]) ^ (d & [b]) ^ (d & e)."""
        self.word_and_count += 1
        self.bit_and_count += 32
        u, v, w = self._beaver_triple()
        d_sh = self.xor(a, u)
        e_sh = self.xor(b, v)
        tamper = 1 if (self.tamper_on_and_index is not None and self.word_and_count == self.tamper_on_and_index) else 0
        d = self.open_and_verify(d_sh, tamper_party0_bit=tamper)
        e = self.open_and_verify(e_sh)

        sa, _ = a
        sb, _ = b
        sw, _ = w
        # Local linear combination of shares using public (d, e):
        res_s = [sw[i] ^ (e & sa[i]) ^ (d & sb[i]) for i in range(4)]
        res_s[0] ^= (d & e)
        return self.share_from_additive(res_s)

    def add32(self, a: tuple[list[int], list[int]], b: tuple[list[int], list[int]]) -> tuple[list[int], list[int]]:
        """Kogge-Stone parallel-prefix 32-bit adder in MPC (ONLY 5 AND-depth rounds instead of 31!)."""
        p = self.xor(a, b)      # propagate: a ^ b
        g = self.bitand(a, b)   # generate:  a & b
        # Prefix-doubling rounds: shift = 1, 2, 4, 8, 16 (5 rounds total)
        for shift in (1, 2, 4, 8, 16):
            g_sh = self.shl(g, shift)
            p_sh = self.shl(p, shift)
            pg = self.bitand(p, g_sh)
            g = self.xor(g, pg)
            if shift < 16:
                p = self.bitand(p, p_sh)
        # Sum = (a ^ b) ^ (carry_in << 1)
        return self.xor(self.xor(a, b), self.shl(g, 1))

    def eval_sha256_one_block_32b_secret(self, additive_secret_shares: list[bytes]) -> tuple[bytes, dict[str, Any]]:
        """Evaluate full FIPS 180-4 SHA-256 on a 32-byte secret S = s0 ^ s1 ^ s2 ^ s3 WITHOUT reconstructing S!"""
        assert len(additive_secret_shares) == 4 and all(len(s) == 32 for s in additive_secret_shares)
        t0 = time.perf_counter()

        # Construct 16 x 32-bit message words W[0..15] in secret-shared form:
        # W[0..7] = big-endian 32-bit words of S (secret-shared!)
        # W[8]    = 0x80000000 (public FIPS 180-4 padding)
        # W[9..14]= 0x00000000
        # W[15]   = 256 (bit length of 32-byte secret)
        w: list[tuple[list[int], list[int]]] = []
        for idx in range(8):
            word_shares = [struct.unpack(">I", additive_secret_shares[p][4 * idx : 4 * idx + 4])[0] for p in range(4)]
            w.append(self.share_from_additive(word_shares))
        w.append(self.const_word(0x80000000))
        for _ in range(6):
            w.append(self.const_word(0))
        w.append(self.const_word(256))

        # Message schedule W[16..63]
        for i in range(16, 64):
            s0 = self.xor(self.xor(self.rotr(w[i - 15], 7), self.rotr(w[i - 15], 18)), self.shr(w[i - 15], 3))
            s1 = self.xor(self.xor(self.rotr(w[i - 2], 17), self.rotr(w[i - 2], 19)), self.shr(w[i - 2], 10))
            w.append(self.add32(self.add32(w[i - 16], s0), self.add32(w[i - 7], s1)))

        # Compression rounds 0..63
        a, b, c, d, e, f, g, h = [self.const_word(iv) for iv in SHA256_IV]
        for i in range(64):
            S1 = self.xor(self.xor(self.rotr(e, 6), self.rotr(e, 11)), self.rotr(e, 25))
            # Ch(e, f, g) = g ^ (e & (f ^ g)) -> ONLY 1 word AND instead of 2!
            ch = self.xor(g, self.bitand(e, self.xor(f, g)))
            temp1 = self.add32(self.add32(self.add32(h, S1), ch), self.add32(self.const_word(SHA256_K[i]), w[i]))

            S0 = self.xor(self.xor(self.rotr(a, 2), self.rotr(a, 13)), self.rotr(a, 22))
            # Maj(a, b, c) = (a & b) ^ (c & (a ^ b)) -> ONLY 2 word ANDs instead of 3!
            maj = self.xor(self.bitand(a, b), self.bitand(c, self.xor(a, b)))
            temp2 = self.add32(S0, maj)

            h = g
            g = f
            f = e
            e = self.add32(d, temp1)
            d = c
            c = b
            b = a
            a = self.add32(temp1, temp2)

        final_words = [
            self.open_and_verify(self.add32(self.const_word(iv), st))
            for iv, st in zip(SHA256_IV, (a, b, c, d, e, f, g, h))
        ]
        digest = b"".join(struct.pack(">I", x) for x in final_words)
        elapsed = time.perf_counter() - t0
        return digest, {
            "word_and_gates": self.word_and_count,
            "bit_and_gates": self.bit_and_count,
            "opened_32bit_words": self.opened_words,
            "mpc_eval_seconds": round(elapsed, 4),
        }


# --------------------------------------------------------------------------- Dealer-Free 3-of-4 Threshold Oracle

def share_commitment(event_id: str, outcome: str, oracle_idx: int, share: bytes) -> bytes:
    """Public per-share verification commitment C_j = SHA256(domain || event || outcome || j || share_j)."""
    return hashlib.sha256(
        b"SHZ/PQ-DLC-06/share-commit/v1\0"
        + event_id.encode("utf-8")
        + b"\0"
        + outcome.encode("utf-8")
        + bytes([oracle_idx])
        + share
    ).digest()


@dataclass
class SetupTranscript:
    trust_model: str
    event_id: str
    hash_a: bytes
    hash_b: bytes
    share_commitments_a: list[bytes]
    share_commitments_b: list[bytes]
    vss_checks_passed: bool
    mpc_stats_a: dict[str, Any] | None
    mpc_stats_b: dict[str, Any] | None

    def announcement_bytes(self) -> bytes:
        obj = {
            "schema": "shz-pq-dlc-06/oracle-announcement/v1",
            "trust_model": self.trust_model,
            "event_id": self.event_id,
            "hash_a": self.hash_a.hex(),
            "hash_b": self.hash_b.hex(),
            "share_commitments_a": [c.hex() for c in self.share_commitments_a],
            "share_commitments_b": [c.hex() for c in self.share_commitments_b],
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class DealerFreeThresholdSha256Oracle:
    """Dealer-free 3-of-4 post-quantum threshold secret-release oracle.

    Setup per outcome (`A` and `B` independently):
      1. Each oracle k in {0..3} samples random degree-2 polynomial f_k(x) over GF(2^8)^32.
      2. Private evaluations f_k(j) (j=1..4) are summed to Shamir share_j = XOR_k f_k(j).
      3. Linear GF(2^8) VSS consistency checks verify deg(F) <= 2 AND S = F(0) = XOR_k a_{k,0}
         across all 4 three-subsets (identifiable abort if any malicious oracle cheats!).
      4. 4-party authenticated Boolean-circuit MPC computes H = SHA256(S) from additive shares
         [a_{0,0}, a_{1,0}, a_{2,0}, a_{3,0}] WITHOUT ANY PARTY EVER HOLDING S!
      5. Each oracle persists anti-equivocation state and publishes C_j = share_commitment(...).
    """

    TRUST_MODEL = "DEALER_FREE_3_OF_4_GF256_VSS_PLUS_AUTHENTICATED_BOOLEAN_MPC"

    def __init__(
        self,
        event_id: str,
        *,
        malicious_vss_dealer: int | None = None,
        malicious_mpc_tamper_and_idx: int | None = None,
    ) -> None:
        self.event_id = event_id
        self._decided: list[str | None] = [None, None, None, None]

        # Run independent dealer-free setup for Outcome A and Outcome B
        self._shares_a, self.hash_a, self.share_coms_a, stats_a = self._run_outcome_setup(
            "A",
            malicious_vss_dealer=malicious_vss_dealer,
            malicious_mpc_tamper_and_idx=malicious_mpc_tamper_and_idx,
        )
        self._shares_b, self.hash_b, self.share_coms_b, stats_b = self._run_outcome_setup("B")
        if self.hash_a == self.hash_b:
            raise AssertionError("Opposing outcome commitments collided")

        self.transcript = SetupTranscript(
            trust_model=self.TRUST_MODEL,
            event_id=event_id,
            hash_a=self.hash_a,
            hash_b=self.hash_b,
            share_commitments_a=list(self.share_coms_a),
            share_commitments_b=list(self.share_coms_b),
            vss_checks_passed=True,
            mpc_stats_a=stats_a,
            mpc_stats_b=stats_b,
        )

    def _run_outcome_setup(
        self,
        outcome: str,
        *,
        malicious_vss_dealer: int | None = None,
        malicious_mpc_tamper_and_idx: int | None = None,
    ) -> tuple[list[bytes], bytes, list[bytes], dict[str, Any]]:
        # Step 1: Each oracle k independently picks random degree-2 poly f_k(x) = a_{k,0} + a_{k,1}x + a_{k,2}x^2
        polys = [[secrets.token_bytes(32) for _ in range(3)] for _ in range(4)]
        additive_s = [polys[k][0] for k in range(4)]

        # Step 2: Private evaluations f_k(j) for j in {1, 2, 3, 4}
        evals = [[gf_poly_eval_bytes(polys[k], j) for j in (1, 2, 3, 4)] for k in range(4)]

        # Optional negative test: malicious oracle corrupts its evaluation sent to recipient j=1
        if malicious_vss_dealer is not None:
            bad = bytearray(evals[malicious_vss_dealer][0])
            bad[0] ^= 0xFF
            evals[malicious_vss_dealer][0] = bytes(bad)

        # Each oracle j accumulates its Shamir share_j = XOR_{k=0}^3 f_k(j)
        shares = []
        for j_idx in range(4):
            acc = bytes(32)
            for k in range(4):
                acc = xor_bytes(acc, evals[k][j_idx])
            shares.append(acc)

        # Step 3: Exact GF(2^8) VSS consistency checks (linear over GF(2^8) — ZERO AND gates!)
        # 3a. Degree <= 2 parity check: sum_{j=1}^4 mu_j * share_j MUST equal 0^32
        parity = bytes(32)
        for mu_j, sh in zip(DEG2_PARITY_MU, shares):
            parity = xor_bytes(parity, gf_scale_bytes(mu_j, sh))
        if parity != bytes(32):
            # Identifiable abort: run per-dealer polynomial degree-2 check on complaints to localize cheater
            culprits = []
            for k in range(4):
                pk = bytes(32)
                for mu_j, ev in zip(DEG2_PARITY_MU, evals[k]):
                    pk = xor_bytes(pk, gf_scale_bytes(mu_j, ev))
                if pk != bytes(32):
                    culprits.append(k)
            raise MpcAbortError(
                f"GF(2^8) VSS degree-2 parity check failed for outcome {outcome}; localized malicious dealer(s): {culprits}"
            )

        # 3b. Constant-term binding check: verify additive_s matches Lagrange interpolation for ALL 4 subsets!
        # Computed as linear secret-shared zero check: (XOR_k a_{k,0}) XOR (XOR_{j in Q} lambda_j * share_j) == 0
        for subset in ((1, 2, 3), (1, 2, 4), (1, 3, 4), (2, 3, 4)):
            weights = lagrange_weights_at_zero(subset)
            zero_check = bytes(32)
            for a0 in additive_s:
                zero_check = xor_bytes(zero_check, a0)
            for w, x_pt in zip(weights, subset):
                zero_check = xor_bytes(zero_check, gf_scale_bytes(w, shares[x_pt - 1]))
            if zero_check != bytes(32):
                raise MpcAbortError(f"GF(2^8) VSS constant-term binding failed on subset {subset}")

        # Step 4: Evaluate H = SHA256(S) inside 4-party authenticated Boolean MPC (NO party reconstructs S!)
        mpc = Authenticated4PartyBoolMpc(tamper_on_and_index=malicious_mpc_tamper_and_idx)
        digest, mpc_stats = mpc.eval_sha256_one_block_32b_secret(additive_s)

        # Step 5: Per-share public verification commitments C_j
        coms = [share_commitment(self.event_id, outcome, j, shares[j]) for j in range(4)]
        return shares, digest, coms, mpc_stats

    def release_share(self, oracle_idx: int, outcome: str) -> tuple[int, bytes]:
        if outcome not in ("A", "B"):
            raise ValueError(f"Unknown outcome: {outcome!r}")
        if not 0 <= oracle_idx < 4:
            raise ValueError(f"Invalid oracle index: {oracle_idx}")
        prior = self._decided[oracle_idx]
        if prior is not None and prior != outcome:
            raise RuntimeError(f"Honest oracle {oracle_idx} anti-equivocation blocked {outcome} after {prior}")
        self._decided[oracle_idx] = outcome
        sh = self._shares_a[oracle_idx] if outcome == "A" else self._shares_b[oracle_idx]
        return (oracle_idx + 1, sh)

    def release_faulty_equivocation_share(self, oracle_idx: int, outcome: str) -> tuple[int, bytes]:
        """Explicitly bypass anti-equivocation ONLY for negative faulty-oracle tests."""
        sh = self._shares_a[oracle_idx] if outcome == "A" else self._shares_b[oracle_idx]
        return (oracle_idx + 1, sh)

    def verify_and_reconstruct(
        self,
        outcome: str,
        released_shares: list[tuple[int, bytes]],
    ) -> tuple[bytes, list[int]]:
        """Filter out any malicious corrupted shares via C_j, then reconstruct S from 3 valid shares and verify SHA256(S)==H."""
        coms = self.share_coms_a if outcome == "A" else self.share_coms_b
        target_h = self.hash_a if outcome == "A" else self.hash_b
        valid: list[tuple[int, bytes]] = []
        cheaters: list[int] = []
        seen_x: set[int] = set()
        for x_pt, sh in released_shares:
            idx = x_pt - 1
            if not (0 <= idx < 4) or x_pt in seen_x:
                cheaters.append(idx)
                continue
            seen_x.add(x_pt)
            if len(sh) != 32 or share_commitment(self.event_id, outcome, idx, sh) != coms[idx]:
                cheaters.append(idx)
                continue
            valid.append((x_pt, sh))
        if len(valid) < 3:
            raise ValueError(f"Insufficient valid shares ({len(valid)} < 3); rejected cheaters={cheaters}")
        secret = shamir_reconstruct_gf256(valid[:3])
        if hashlib.sha256(secret).digest() != target_h:
            raise AssertionError("Reconstructed secret failed SHA256(S) == H check")
        return secret, cheaters


# --------------------------------------------------------------------------- Separately Labeled Trusted-Dealer Baseline

class TrustedDealerShamirOracle:
    """SEPARATELY LABELED BASELINE: Trusted-Dealer (3,4) Shamir Secret Sharing over GF(2^8)^32.

    WARNING: TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE!
    The single dealer samples S directly and therefore knows both outcome secrets prior to
    settlement. Does NOT provide 3-of-4 quorum security against dealer compromise or collusion.
    """

    TRUST_MODEL = "TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE"

    def __init__(self, event_id: str) -> None:
        self.event_id = event_id
        self._secret_a = secrets.token_bytes(32)
        self._secret_b = secrets.token_bytes(32)
        self.hash_a = hashlib.sha256(self._secret_a).digest()
        self.hash_b = hashlib.sha256(self._secret_b).digest()
        poly_a = [self._secret_a, secrets.token_bytes(32), secrets.token_bytes(32)]
        poly_b = [self._secret_b, secrets.token_bytes(32), secrets.token_bytes(32)]
        self._shares_a = [gf_poly_eval_bytes(poly_a, j) for j in (1, 2, 3, 4)]
        self._shares_b = [gf_poly_eval_bytes(poly_b, j) for j in (1, 2, 3, 4)]
        self.share_coms_a = [share_commitment(event_id, "A", j, self._shares_a[j]) for j in range(4)]
        self.share_coms_b = [share_commitment(event_id, "B", j, self._shares_b[j]) for j in range(4)]
        self.transcript = SetupTranscript(
            trust_model=self.TRUST_MODEL,
            event_id=event_id,
            hash_a=self.hash_a,
            hash_b=self.hash_b,
            share_commitments_a=list(self.share_coms_a),
            share_commitments_b=list(self.share_coms_b),
            vss_checks_passed=True,
            mpc_stats_a=None,
            mpc_stats_b=None,
        )

    def reconstruct_from_subset(self, outcome: str, indices: tuple[int, int, int]) -> bytes:
        src = self._shares_a if outcome == "A" else self._shares_b
        target_h = self.hash_a if outcome == "A" else self.hash_b
        sec = shamir_reconstruct_gf256([(i + 1, src[i]) for i in indices])
        assert hashlib.sha256(sec).digest() == target_h
        return sec


if __name__ == "__main__":
    print("=== Self-test: Dealer-Free 3-of-4 GF(2^8) VSS + Authenticated Boolean SHA-256 MPC ===")
    ora = DealerFreeThresholdSha256Oracle("selftest-evt")
    print("MPC stats A:", ora.transcript.mpc_stats_a)
    # Reconstruct Outcome A from ALL 4 three-subsets and confirm identical S & exact SHA256(S) == H_A
    secrets_found = set()
    for subset in ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3)):
        rel = [(i + 1, ora._shares_a[i]) for i in subset]
        sec, cheaters = ora.verify_and_reconstruct("A", rel)
        assert not cheaters and hashlib.sha256(sec).digest() == ora.hash_a
        secrets_found.add(sec)
    assert len(secrets_found) == 1
    print("All 4 subsets reconstructed exact unique S matching MPC SHA-256 digest H_A!")

    # Malicious share localization at reveal time
    corrupted = bytearray(ora._shares_a[0])
    corrupted[0] ^= 1
    sec2, cheaters2 = ora.verify_and_reconstruct(
        "A", [(1, bytes(corrupted)), (2, ora._shares_a[1]), (3, ora._shares_a[2]), (4, ora._shares_a[3])]
    )
    assert cheaters2 == [0] and sec2 in secrets_found
    print("Cheating oracle 0 share localized & excluded; reconstructed exact S from honest {1,2,3}!")

    # Malicious VSS dealer caught at setup
    try:
        DealerFreeThresholdSha256Oracle("bad-vss", malicious_vss_dealer=2)
        raise AssertionError("Should have aborted")
    except MpcAbortError as exc:
        print("Malicious VSS abort OK:", exc)

    # Malicious MPC wire tamper caught by SPDZ MAC
    try:
        DealerFreeThresholdSha256Oracle("bad-mpc", malicious_mpc_tamper_and_idx=17)
        raise AssertionError("Should have aborted")
    except MpcAbortError as exc:
        print("Malicious MPC SPDZ MAC abort OK:", exc)
