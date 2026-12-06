#!/usr/bin/env python3
"""PQ-DLC-02 study: shared verification machinery for independent settlement and refund authorization.

1. Reproduces research/pq_dlc_01/refund_budget.py verbatim.
2. Verifies the old-model opcode formula 16h + 6c + ceil((n-h-c)/2) + [c=0] against pinned
   EspressoSystems/PQSB (944bc932151ea61bfd4774b6855a36a2b96b62bb) qsb2.p2wsh_pins.script_of.
3. Compares alternative dual-branch P2WSH architectures within Bitcoin's 201-opcode limit,
   3,600-byte standardness limit, and 10,000-byte consensus limit using exact rational arithmetic.
4. Compiles real shared-verifier dual-pool Scripts (symmetric and asymmetric OP_0-padded) and
   verifies both OP_IF settlement and OP_ELSE CLTV refund paths on isolated stock Bitcoin Core 31.1
   regtest and libbitcoinconsensus (qsb_verify), using separate fresh pools per spend (zero
   multi-disclosure from any pool).

Scope: finite research study and regtest script validation; no changes to production custody,
no claim of solved trustless refund without covenants or secure key erasure / threshold PQSB.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
from fractions import Fraction
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import platform
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from nonce_reference import append_nonce, set_nonce
import parameter_frontier as pf
from pinned_source import PIN, sha256, snapshot
import refund_budget as rb
from run_custody_regtest import key_identity
from run_reference import free_port

COIN = Decimal(100_000_000)
OP_0 = 0x00
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_DROP = 0x75
OP_2DROP = 0x6D
OP_OVER = 0x78
OP_PICK = 0x79
OP_ROLL = 0x7A
OP_SIZE = 0x82
OP_EQUALVERIFY = 0x88
OP_ADD = 0x93
OP_RIPEMD160 = 0xA6
OP_HASH160 = 0xA9
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKLOCKTIMEVERIFY = 0xB1

MAX_OPS = 201
MAX_STANDARD_SCRIPT_BYTES = 3600
MAX_CONSENSUS_SCRIPT_BYTES = 10000
MAX_STANDARD_WITNESS_ITEMS = 100
BORROWED_RATE_LOCKTIME = 1.335e9  # same reference rate used in refund_budget.py


def sats(value) -> int:
    exact = Decimal(str(value)) * COIN
    if exact != exact.to_integral_value():
        raise ValueError(f"nonintegral BTC amount: {value!r}")
    return int(exact)


def encode_script_num(v: int) -> bytes:
    if v == 0:
        return b""
    out, a = bytearray(), abs(v)
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if v < 0 else 0)
    elif v < 0:
        out[-1] |= 0x80
    return bytes(out)


def push_num(v: int) -> bytes:
    if v == 0:
        return bytes([OP_0])
    if 1 <= v <= 16:
        return bytes([0x50 + v])
    data = encode_script_num(v)
    return bytes([len(data)]) + data


def push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return bytes([0x4C, n]) + data
    return bytes([0x4D]) + n.to_bytes(2, "little") + data


def shared_script_altstack(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_refund: list[bytes],
    pub_refund: bytes,
    limits: tuple[int, ...],
    k: int,
    expiry: int,
) -> bytes:
    """Compile a dual-pool shared-verifier P2WSH script with OP_TOALTSTACK/OP_FROMALTSTACK cosig.

    Supports both symmetric (len(coms_settle) == len(coms_refund)) and asymmetric
    (len(coms_refund) < len(coms_settle)) pools via 1-byte OP_0 unopenable dead-slot padding at the
    bottom of the shorter pool so both branches enter the shared verifier at identical stack depth.
    """
    n_s, n_r = len(coms_settle), len(coms_refund)
    if n_r > n_s:
        raise ValueError("shared_script_altstack expects len(coms_settle) >= len(coms_refund)")
    if not set(coms_settle).isdisjoint(coms_refund):
        raise ValueError("settlement and refund commitment pools must be disjoint")
    n, h = n_s, len(limits)

    below = []
    for i in reversed(range(h)):
        if i < k:
            below.append(("tag", i))
        below.extend([("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)])

    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)

    s = bytearray()
    # Branch selection: witness top item b"\x01" -> settlement, b"" -> CLTV refund.
    s += bytes([OP_IF])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += push_bytes(pub_settle)
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    # Pad bottom of shorter refund pool with unopenable OP_0 slots (1 byte each, 0 counted ops).
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_refund[j - 1])
    s += push_bytes(pub_refund)
    s += bytes([OP_ENDIF, OP_TOALTSTACK])

    # Shared pick + pin + pool cleanup + gate verification loop.
    for i in range(h):
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_PICK])
        else:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
        s += bytes([OP_ROLL])
        pool -= 1
        top = 1
        s += push_num(depth(("H", i))) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY])
        top = 0
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
            if i:
                s += push_num(i) + bytes([OP_ADD])
            s += bytes([OP_ROLL])
            pool -= 1
            top = 1
            s += push_num(depth(("tag", i))) + bytes([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY])
            below.remove(("tag", i))
            top = 0
    s += bytes([OP_2DROP]) * (pool // 2) + bytes([OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([OP_OVER]) + push_num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += push_num(3) + bytes([OP_PICK, OP_SIZE]) + push_num(limits[i])
        s += bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY])
    s += bytes([OP_FROMALTSTACK, OP_CHECKSIG])
    return bytes(s)


def shared_script_front_cosig(
    coms_settle: list[bytes],
    pub_settle: bytes,
    coms_refund: list[bytes],
    pub_refund: bytes,
    limits: tuple[int, ...],
    k: int,
    expiry: int,
) -> bytes:
    """Alternative shared verifier checking ordinary ECDSA cosig inside OP_IF/OP_ELSE (+6 ops total)."""
    n_s, n_r = len(coms_settle), len(coms_refund)
    if n_r > n_s:
        raise ValueError("expects len(coms_settle) >= len(coms_refund)")
    if not set(coms_settle).isdisjoint(coms_refund):
        raise ValueError("settlement and refund commitment pools must be disjoint")
    n, h = n_s, len(limits)

    below = []
    for i in reversed(range(h)):
        if i < k:
            below.append(("tag", i))
        below.extend([("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)])

    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)

    s = bytearray()
    s += bytes([OP_IF])
    s += push_bytes(pub_settle) + bytes([OP_CHECKSIGVERIFY])
    for j in range(n_s, 0, -1):
        s += push_bytes(coms_settle[j - 1])
    s += bytes([OP_ELSE])
    s += push_num(expiry) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
    s += push_bytes(pub_refund) + bytes([OP_CHECKSIGVERIFY])
    s += bytes([OP_0]) * (n_s - n_r)
    for j in range(n_r, 0, -1):
        s += push_bytes(coms_refund[j - 1])
    s += bytes([OP_ENDIF])

    for i in range(h):
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_PICK])
        else:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
        s += bytes([OP_ROLL])
        pool -= 1
        top = 1
        s += push_num(depth(("H", i))) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY])
        top = 0
        if i < k:
            s += push_num(depth(("idx", i))) + bytes([OP_ROLL])
            below.remove(("idx", i))
            if i:
                s += push_num(i) + bytes([OP_ADD])
            s += bytes([OP_ROLL])
            pool -= 1
            top = 1
            s += push_num(depth(("tag", i))) + bytes([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY])
            below.remove(("tag", i))
            top = 0
    s += bytes([OP_2DROP]) * (pool // 2) + bytes([OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([OP_OVER]) + push_num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += push_num(3) + bytes([OP_PICK, OP_SIZE]) + push_num(limits[i])
        s += bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        last_op = OP_CHECKSIG if i == h - 1 else OP_CHECKSIGVERIFY
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, last_op])
    return bytes(s)


def shared_ops_altstack(n_s: int, h: int, c: int) -> int:
    return 7 + 16 * h + 6 * c + (n_s - h - c + 1) // 2 + int(c == 0)


def shared_ops_front_cosig(n_s: int, h: int, c: int) -> int:
    return 6 + 16 * h + 6 * c + (n_s - h - c + 1) // 2 + int(c == 0)


def shared_script_bytes_altstack(n_s: int, n_r: int, h: int, c: int, expiry: int = 1_000_000) -> int:
    dummy_s = [bytes([1]) * 20] * n_s
    dummy_r = [bytes([2]) * 20] * n_r
    pub = b"\x02" + bytes(32)
    return len(shared_script_altstack(dummy_s, pub, dummy_r, pub, (59,) * h, c, expiry))


def shared_script_bytes_front_cosig(n_s: int, n_r: int, h: int, c: int, expiry: int = 1_000_000) -> int:
    dummy_s = [bytes([1]) * 20] * n_s
    dummy_r = [bytes([2]) * 20] * n_r
    pub = b"\x02" + bytes(32)
    return len(shared_script_front_cosig(dummy_s, pub, dummy_r, pub, (59,) * h, c, expiry))


def verify_old_model_against_source() -> dict:
    """Verify 16h + 6c + ceil((n-h-c)/2) + [c=0] against actual qsb2.p2wsh_pins.script_of."""
    from qsb2 import p2wsh_pins as pins, script as qscript

    test_cases = [
        # Published and candidate single-branch layouts
        (79, 9, 4),
        (110, 8, 4),
        (88, 8, 6),
        (99, 8, 5),
        # Weak duplicated branch winner from refund_budget.py
        (50, 4, 2),
        # Edge cases c = 0 and c = h and shared-verifier target sizes
        (20, 4, 0),
        (50, 4, 0),
        (20, 4, 4),
        (50, 4, 4),
        (74, 8, 6),
        (76, 8, 5),
        (65, 9, 4),
        (85, 8, 5),
    ]
    pub = b"\x02" + bytes(32)
    rows = []
    for n, h, c in test_cases:
        coms = [hashlib.sha256(f"old:{n}:{h}:{c}:{i}".encode()).digest()[:20] for i in range(n)]
        raw = pins.script_of(coms, pub, (59,) * h, c)
        actual_ops = qscript.count_ops(raw)
        formula_ops = 16 * h + 6 * c + (n - h - c + 1) // 2 + int(c == 0)
        assert actual_ops == formula_ops, f"mismatch at {(n, h, c)}: {actual_ops} != {formula_ops}"
        assert pf.script_bytes(pf.Layout(n, h, c, (59,) * h)) == len(raw)
        rows.append({"n": n, "h": h, "c": c, "formula_ops": formula_ops, "actual_ops": actual_ops, "script_bytes": len(raw)})

    # Also compile actual naive duplicated dual-branch Script at (50, 4, 2) + CLTV and verify ops == 201.
    coms_a = [hashlib.sha256(f"dupA:{i}".encode()).digest()[:20] for i in range(50)]
    coms_b = [hashlib.sha256(f"dupB:{i}".encode()).digest()[:20] for i in range(50)]
    branch_a = pins.script_of(coms_a, pub, (59,) * 4, 2)
    branch_b = pins.script_of(coms_b, pub, (59,) * 4, 2)
    naive_dual = (
        bytes([OP_IF]) + branch_a + bytes([OP_ELSE])
        + push_num(1_000_000) + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP])
        + branch_b + bytes([OP_ENDIF])
    )
    naive_ops = qscript.count_ops(naive_dual)
    assert naive_ops == 201, f"expected 201 ops for naive 50/4/2 duplication, got {naive_ops}"

    # Verify shared-verifier opcode formulas against actual compiled scripts too.
    shared_checks = []
    for n_s, n_r, h, c in ((74, 74, 8, 6), (76, 76, 8, 5), (65, 65, 9, 4), (85, 67, 8, 5), (85, 85, 8, 5), (76, 66, 8, 0)):
        cs = [hashlib.sha256(f"s:{n_s}:{h}:{c}:{i}".encode()).digest()[:20] for i in range(n_s)]
        cr = [hashlib.sha256(f"r:{n_r}:{h}:{c}:{i}".encode()).digest()[:20] for i in range(n_r)]
        sc_alt = shared_script_altstack(cs, pub, cr, pub, (59,) * h, c, 1_000_000)
        sc_fr = shared_script_front_cosig(cs, pub, cr, pub, (59,) * h, c, 1_000_000)
        ops_alt = qscript.count_ops(sc_alt)
        ops_fr = qscript.count_ops(sc_fr)
        assert ops_alt == shared_ops_altstack(n_s, h, c), (n_s, n_r, h, c, ops_alt)
        assert ops_fr == shared_ops_front_cosig(n_s, h, c), (n_s, n_r, h, c, ops_fr)
        shared_checks.append({
            "n_settle": n_s, "n_refund": n_r, "h": h, "c": c,
            "altstack_ops": ops_alt, "altstack_bytes": len(sc_alt),
            "front_cosig_ops": ops_fr, "front_cosig_bytes": len(sc_fr),
        })

    return {
        "old_model_cases_verified": len(rows),
        "all_exact_match": True,
        "cases": rows,
        "naive_duplicated_50_4_2_compiled": {
            "counted_ops": naive_ops,
            "script_bytes": len(naive_dual),
            "standard_relayable_bytes": len(naive_dual) <= MAX_STANDARD_SCRIPT_BYTES,
        },
        "shared_verifier_formula_verified": shared_checks,
    }


def evaluate_architecture(
    *,
    name: str,
    ops_fn,
    bytes_fn,
    max_script_bytes: int,
    expiry: int = 1_000_000,
    samples_kept: int = 5000,
    seed: int = 20261206,
) -> dict:
    """Exact rational enumeration of symmetric dual-pool layouts under (201 ops, max_script_bytes)."""
    best_ratio = (Fraction(0), None)
    feasible_by_hc = {}
    for h in range(1, 13):
        for c in range(0, h + 1):
            max_n = None
            for n in range(h + c, 128):
                if any(x <= 0 for x in pf.choice_factors(n, h, c)):
                    continue
                ops = ops_fn(n, h, c)
                if ops > MAX_OPS:
                    continue
                sbytes = bytes_fn(n, n, h, c, expiry)
                if sbytes > max_script_bytes:
                    continue
                if 1 + 5 * h + c + 1 > MAX_STANDARD_WITNESS_ITEMS:
                    continue
                max_n = (n, ops, sbytes)
            if max_n is None:
                continue
            n, ops, sbytes = max_n
            layout = pf.Layout(n, h, c, (59,) * h)
            ratio = Fraction(pf.assignment_count(layout), layout.mu)
            feasible_by_hc[(h, c)] = (n, ops, sbytes, ratio)
            if ratio > best_ratio[0]:
                best_ratio = (ratio, (n, h, c, ops, sbytes))

    # Evaluate concrete 80-bit and 88-bit target winners across feasible (h in 7..10, c in 1..6) layouts.
    target_winners = {}
    candidates = []
    for (h, c), (n, ops, sbytes, _ratio) in feasible_by_hc.items():
        if not (7 <= h <= 10 and 1 <= c <= 6):
            continue
        for lengths in itertools.combinations_with_replacement(range(54, 60), h):
            layout = pf.Layout(n, h, c, lengths)
            alpha, theta, _ = pf.model(layout)
            candidates.append((alpha, 1 / theta, layout, ops, sbytes))

    kept_cache = {}
    for target in (64, 80, 87, 88, 91, 95):
        possible = [cand for cand in candidates if cand[0] <= Fraction(1, 1 << target)]
        if not possible:
            target_winners[str(target)] = None
            continue
        alpha, inv_theta_f1, layout, ops, sbytes = min(possible, key=lambda x: (x[1], x[0]))
        kkey = (layout.n, layout.h, layout.c)
        if kkey not in kept_cache:
            kept_cache[kkey] = pf.sample_kept(layout.n, layout.h, layout.c, samples_kept, seed)
        sample = kept_cache[kkey]
        kept = Fraction(sample["kept"], sample["samples"])
        _, theta_emp, _ = pf.model(layout, kept)
        trials_emp = 1 / theta_emp
        target_winners[str(target)] = {
            "n": layout.n,
            "h": layout.h,
            "c": layout.c,
            "lengths": list(layout.lengths),
            "counted_ops": ops,
            "script_bytes": sbytes,
            "witness_items": 1 + 5 * layout.h + layout.c + 1,
            "W": pf.assignment_count(layout),
            "mu": layout.mu,
            "advantage_upper_bits_f1": pf.log2_fraction(Fraction(pf.assignment_count(layout), layout.mu)),
            "classical_target_bits": -pf.log2_fraction(alpha),
            "expected_trials_log2_f1": pf.log2_fraction(inv_theta_f1),
            "empirical_kept_f": sample["estimate"],
            "empirical_kept_hoeffding_99_lower": sample["one_sided_99pct_hoeffding_lower"],
            "expected_trials_log2_empirical_f": pf.log2_fraction(trials_emp),
            "illustrative_seconds_at_borrowed_1_335Gs_rate_empirical_f": float(trials_emp / BORROWED_RATE_LOCKTIME),
            "illustrative_seconds_at_rtx5090_4_05Gs_rate_empirical_f": float(trials_emp / 4_050_000_000),
        }

    ratio, best_tuple = best_ratio
    bn, bh, bc, bops, bsbytes = best_tuple
    return {
        "architecture": name,
        "max_script_bytes": max_script_bytes,
        "best_selection_ratio": {
            "n": bn,
            "h": bh,
            "c": bc,
            "counted_ops": bops,
            "script_bytes": bsbytes,
            "ratio": str(ratio),
            "advantage_upper_bits": pf.log2_fraction(ratio),
            "illustrative_seconds_lower_bound_at_borrowed_1_335Gs": {
                str(b): float(2 ** (b - pf.log2_fraction(ratio)) / BORROWED_RATE_LOCKTIME)
                for b in (64, 72, 80, 88)
            },
        },
        "target_winners": target_winners,
    }


def evaluate_asymmetric_standard(expiry: int = 1_000_000) -> list[dict]:
    """Explore asymmetric OP_0-padded shared-verifier layouts under 201 ops and 3,600 bytes."""
    rows = []
    for h, c in ((8, 6), (8, 5), (9, 4)):
        # Find max n_s under 201 ops
        max_ns = max(n for n in range(h + c, 128) if shared_ops_altstack(n, h, c) <= MAX_OPS)
        for n_s in range(max(70, max_ns - 10), max_ns + 1):
            ops = shared_ops_altstack(n_s, h, c)
            if ops > MAX_OPS:
                continue
            # Find max n_r <= n_s fitting in 3,600 bytes
            valid_nr = [
                n_r for n_r in range(h + c, n_s + 1)
                if all(x > 0 for x in pf.choice_factors(n_r, h, c))
                and shared_script_bytes_altstack(n_s, n_r, h, c, expiry) <= MAX_STANDARD_SCRIPT_BYTES
            ]
            if not valid_nr:
                continue
            n_r = max(valid_nr)
            sbytes = shared_script_bytes_altstack(n_s, n_r, h, c, expiry)
            ls = pf.Layout(n_s, h, c, (59,) * h)
            lr = pf.Layout(n_r, h, c, (59,) * h)
            adv_s = pf.log2_fraction(Fraction(pf.assignment_count(ls), ls.mu))
            adv_r = pf.log2_fraction(Fraction(pf.assignment_count(lr), lr.mu))
            rows.append({
                "h": h, "c": c, "n_settle": n_s, "n_refund": n_r,
                "op_0_padding_bytes": n_s - n_r,
                "counted_ops": ops, "script_bytes": sbytes,
                "settle_advantage_bits": adv_s, "refund_advantage_bits": adv_r,
                "min_branch_advantage_bits": min(adv_s, adv_r),
            })
    return rows


class SharedDualPoolLock:
    """Executable dual-pool shared-verifier PQSB lock for real consensus & regtest validation."""

    def __init__(self, settle_lock, refund_lock, expiry: int):
        from qsb2.script import separators_after

        if settle_lock.D != refund_lock.D or settle_lock.k != refund_lock.k:
            raise ValueError("shared verifier requires matching limits and pin counts")
        if not set(settle_lock.coms).isdisjoint(refund_lock.coms):
            raise ValueError("settlement and refund pools must be completely disjoint")
        self.settle = settle_lock
        self.refund = refund_lock
        self.expiry = expiry
        self.limits = settle_lock.D
        self.h = len(self.limits)
        self.k = settle_lock.k
        self.script = shared_script_altstack(
            settle_lock.coms, settle_lock.pub,
            refund_lock.coms, refund_lock.pub,
            self.limits, self.k, expiry,
        )
        self.codes = [0] + separators_after(self.script)
        assert len(self.codes) == self.h + 1

    def _branch(self, mode: str):
        if mode == "settle":
            return self.settle, b"\x01"
        if mode == "refund":
            return self.refund, b""
        raise ValueError(f"unknown branch mode: {mode}")

    def digests(self, tx, amount: int) -> list[int]:
        return [tx.bip143_digest(0, self.script[at:], amount) for at in self.codes]

    def search_branch(self, mode: str, tx, amount: int, max_trials: int = 2_000_000, timeout_seconds: float = 120.0):
        """Search an OP_RETURN 256-bit nonce for the chosen branch without modifying the other pool."""
        from qsb2 import predicate as pr

        branch_lock, _ = self._branch(mode)
        nonce_index = append_nonce(tx)
        set_nonce(tx, nonce_index, bytes(32))

        outputs_prefix = hashlib.sha256(tx.outputs_bytes()[:-32])
        prefixes, suffixes = [], []
        for at in self.codes:
            pre = tx.bip143_preimage(0, self.script[at:], amount)
            prefixes.append(hashlib.sha256(pre[:-40]))
            suffixes.append(pre[-8:])

        def cached_digests(nonce: bytes, wanted):
            h = outputs_prefix.copy()
            h.update(nonce)
            out_hash = hashlib.sha256(h.digest()).digest()
            vals = {}
            for idx in wanted:
                ph = prefixes[idx].copy()
                ph.update(out_hash + suffixes[idx])
                vals[idx] = int.from_bytes(hashlib.sha256(ph.digest()).digest(), "big")
            return vals

        first = min(range(self.h), key=lambda i: self.limits[i])
        n_pref, prefix_set = pr.near_keys(branch_lock._table()[1], pr.bounds(self.limits[first])[1])
        shift = 256 - 8 * n_pref
        start = time.perf_counter()
        trials, candidates = 0, 0
        solution = None

        for trials in range(1, max_trials + 1):
            nonce = secrets.token_bytes(32)
            z = cached_digests(nonce, (first, first + 1))
            if (z[first] - z[first + 1]) % pr.N >> shift in prefix_set:
                candidates += 1
                set_nonce(tx, nonce_index, nonce)
                # Full exact check against the dual-pool script digests
                dig = {}

                def get_d(idx):
                    if idx not in dig:
                        dig[idx] = tx.bip143_digest(0, self.script[self.codes[idx]:], amount)
                    return dig[idx]

                cand = [None] * self.h
                ok = True
                for i in sorted(range(self.h), key=lambda idx: self.limits[idx]):
                    cand[i] = branch_lock.matches(get_d(i + 1), get_d(i), self.limits[i])
                    if not cand[i]:
                        ok = False
                        break
                if ok:
                    hit = branch_lock.assign(cand)
                    if hit is not None:
                        # Confirm strict DER lengths match limits
                        full_dig = self.digests(tx, amount)
                        items_valid = True
                        for i, (j, e) in enumerate(hit):
                            t_sig, _, _ = pr.items(full_dig[i + 1], full_dig[i], branch_lock.s[j], e)
                            if len(t_sig) != self.limits[i]:
                                items_valid = False
                                break
                        if items_valid:
                            solution = hit
                            break
            if trials % 1024 == 0 and time.perf_counter() - start >= timeout_seconds:
                break

        elapsed = time.perf_counter() - start
        return solution, {
            "mode": mode,
            "trials": trials,
            "first_position_candidates": candidates,
            "search_seconds": elapsed,
            "trials_per_second": trials / elapsed if elapsed > 0 else 0.0,
            "found": solution is not None,
        }

    def witness_branch(self, mode: str, tx, amount: int, sol) -> tuple[list[bytes], int]:
        from qsb2 import ecc, p2wsh_pins as pins, predicate as pr
        from qsb2.script import encode_num

        branch_lock, selector = self._branch(mode)
        dig = self.digests(tx, amount)
        got = pins.picks(branch_lock.n, branch_lock.k, [j for j, _ in sol])
        if not got:
            raise ValueError("branch pins cannot be met")
        idx, tags = got
        arr = pins.arrangements(branch_lock.n, branch_lock.h, branch_lock.k, [j for j, _ in sol], tags)
        if arr > branch_lock.cutoff:
            raise ValueError(f"arrangements {arr} exceeds cutoff {branch_lock.cutoff}")
        groups = []
        for i, (j, e) in enumerate(sol):
            t_sig, a_key, b_key = pr.items(dig[i + 1], dig[i], branch_lock.s[j], e)
            groups.append(
                ([branch_lock.tags[tags[i]]] if i < branch_lock.k else [])
                + [t_sig, a_key, branch_lock.openings[j], b_key, encode_num(idx[i])]
            )
        cosig = ecc.der(*ecc.sign(branch_lock.key, dig[-1]))
        return [cosig] + [x for g in reversed(groups) for x in g] + [selector, self.script], arr


def run_live_dual_pool_regtest(args) -> dict:
    """Compile and spend real shared-verifier dual-pool P2WSH UTXOs on stock Bitcoin Core 31.1."""
    from qsb2 import check, ecc, model, p2wsh_pins as pins, script as qscript
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    check.VERIFIER = str(args.verifier.resolve(strict=True))
    check.bitcoind = lambda: str(args.bitcoind.resolve(strict=True))
    node = check.Node(
        port=free_port(),
        extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0"),
    )
    try:
        net = node.call("getnetworkinfo")
        chain = node.call("getblockchaininfo")["chain"]
        assert chain == "regtest" and net["networkactive"] is False and net["connections"] == 0

        # Test TWO distinct shared-verifier dual-pool configurations (both <= 201 ops AND <= 3600B!):
        # 1) Symmetric standard-relayable: n_s=74, n_r=74, h=8, c=6, smoke limits (58, 59*7) -> 201 ops, 3474B
        # 2) Asymmetric OP_0-padded standard-relayable: n_s=85, n_r=67, h=8, c=5, smoke limits (58, 59*7) -> 201 ops, 3571B
        # Each branch test uses its OWN freshly generated dual-pool lock (4 distinct contracts = 8 disjoint pools)
        # so ZERO pools ever disclose more than one witness!
        configs = [
            ("symmetric_74_74_h8_c6", 74, 74, 8, 6, (58,) + (59,) * 7),
            ("asymmetric_op0_85_67_h8_c5", 85, 67, 8, 5, (58,) + (59,) * 7),
        ]

        # Track every commitment across all generated pools to assert global disjointness.
        global_coms = set()
        results = {}
        expiry = node.call("getblockcount") + 8

        for cfg_name, n_s, n_r, h, c, limits in configs:
            cfg_res = {}
            for mode in ("settle", "refund"):
                # Fresh independent settlement & refund pools for THIS contract spend only.
                lock_s = pins.PinLock.generate(limits, n_s, c)
                lock_r = pins.PinLock.generate(limits, n_r, c)
                for lk in (lock_s, lock_r):
                    s_coms = set(lk.coms)
                    assert global_coms.isdisjoint(s_coms), "pool commitment collision"
                    global_coms.update(s_coms)
                dual = SharedDualPoolLock(lock_s, lock_r, expiry)
                counted_ops = qscript.count_ops(dual.script)
                script_len = len(dual.script)
                assert counted_ops <= MAX_OPS, f"ops {counted_ops} > {MAX_OPS}"
                assert script_len <= MAX_STANDARD_SCRIPT_BYTES, f"len {script_len} > {MAX_STANDARD_SCRIPT_BYTES}"

                spk = b"\x00\x20" + hashlib.sha256(dual.script).digest()
                addr = p2wsh_address("regtest", dual.script)
                f_txid = node.call("sendtoaddress", addr, "0.00100000")
                f_tx = parse_tx(bytes.fromhex(node.call("gettransaction", f_txid)["hex"]))
                (vout,) = [i for i, (_, sc) in enumerate(f_tx.outputs) if sc == spk]
                amount = f_tx.outputs[vout][0]
                assert amount == 100_000
                node.call("generatetoaddress", 1, node.addr)

                dest_a = node.spk(node.call("getnewaddress", "", "bech32"))
                dest_b = node.spk(node.call("getnewaddress", "", "bech32"))
                fee = 2_500
                out_a, out_b = (90_000, 7_500) if mode == "settle" else (48_750, 48_750)
                locktime = 0 if mode == "settle" else expiry

                tx = Tx(2, locktime)
                tx.inputs.append(Input(f_txid, vout, sequence=0xFFFFFFFE))
                tx.outputs.append((out_a, dest_a))
                tx.outputs.append((out_b, dest_b))

                sol, timing = dual.search_branch(mode, tx, amount, max_trials=args.max_trials, timeout_seconds=args.timeout_seconds)
                assert sol is not None, f"search failed for {cfg_name}/{mode}"
                witness, arrangements = dual.witness_branch(mode, tx, amount, sol)
                tx.inputs[0].witness = witness
                raw = tx.serialize()

                relay_errors = model.p2wsh_relay_rules(witness)
                assert not relay_errors, f"relay errors: {relay_errors}"
                consensus_ok = check.consensus_output(raw.hex(), spk, amount)
                assert consensus_ok is True, f"qsb_verify rejected {cfg_name}/{mode}"

                # Negative control 1: flip branch selector (proves cross-pool isolation).
                bad_branch = parse_tx(raw)
                bad_branch.inputs[0].witness[-2] = b"" if mode == "settle" else b"\x01"
                assert check.consensus_output(bad_branch.serialize().hex(), spk, amount) is False

                # Negative control 2: mutate payout -1 sat with repaired ECDSA cosignature.
                bad_pay = parse_tx(raw)
                bad_pay.outputs[0] = (bad_pay.outputs[0][0] - 1, bad_pay.outputs[0][1])
                branch_lock = lock_s if mode == "settle" else lock_r
                z_last = dual.digests(bad_pay, amount)[-1]
                bad_pay.inputs[0].witness[0] = ecc.der(*ecc.sign(branch_lock.key, z_last))
                assert check.consensus_output(bad_pay.serialize().hex(), spk, amount) is False

                # Negative control 3 (refund only): CLTV enforcement before expiry.
                cltv_controls = None
                if mode == "refund":
                    # Consensus CLTV check with lowered nLockTime (repaired cosig).
                    bad_lt = parse_tx(raw)
                    bad_lt.locktime = expiry - 1
                    z_lt = dual.digests(bad_lt, amount)[-1]
                    bad_lt.inputs[0].witness[0] = ecc.der(*ecc.sign(lock_r.key, z_lt))
                    assert check.consensus_output(bad_lt.serialize().hex(), spk, amount) is False

                    # Mempool pre-expiry rejection at height < expiry.
                    cur_h = node.call("getblockcount")
                    assert cur_h < expiry, f"expected height < expiry ({cur_h} >= {expiry})"
                    pre_verdict = node.call("testmempoolaccept", [raw.hex()])[0]
                    assert pre_verdict["allowed"] is False
                    # Advance to expiry height so the refund becomes final & valid.
                    node.call("generatetoaddress", expiry - cur_h, node.addr)
                    assert node.call("getblockcount") == expiry
                    cltv_controls = {
                        "lowered_locktime_consensus_rejected": True,
                        "mempool_rejected_at_height": cur_h,
                        "mempool_reject_reason": pre_verdict.get("reject-reason"),
                    }

                verdict = node.call("testmempoolaccept", [raw.hex()])[0]
                assert verdict["allowed"] is True, f"Core mempool rejected {cfg_name}/{mode}: {verdict}"
                assert sats(verdict["fees"]["base"]) == fee
                txid = node.call("sendrawtransaction", raw.hex())
                blk = node.call("generatetoaddress", 1, node.addr)[0]
                confirmed = node.call("getrawtransaction", txid, True, blk)
                assert confirmed["confirmations"] == 1
                assert sats(node.call("gettxout", txid, 0, False)["value"]) == out_a
                assert sats(node.call("gettxout", txid, 1, False)["value"]) == out_b
                assert node.call("gettxout", f_txid, vout, False) is None

                # Bump expiry ahead for the next config's refund pre-expiry test.
                if mode == "refund":
                    expiry = node.call("getblockcount") + 4

                cfg_res[mode] = {
                    "n_settle": n_s,
                    "n_refund": n_r,
                    "op_0_padding_bytes": n_s - n_r,
                    "h": h,
                    "c": c,
                    "limits": list(limits),
                    "counted_ops": counted_ops,
                    "script_bytes": script_len,
                    "witness_items": len(witness) - 1,
                    "relay_model_errors": relay_errors,
                    "consensus_library_accepted": consensus_ok,
                    "arrangements": arrangements,
                    "arrangement_cutoff": branch_lock.cutoff,
                    "settle_pool_id": key_identity(lock_s),
                    "refund_pool_id": key_identity(lock_r),
                    "search": timing,
                    "mempool_allowed": True,
                    "vsize": verdict["vsize"],
                    "weight": confirmed["weight"],
                    "fee_sats": fee,
                    "txid": txid,
                    "block": blk,
                    "cross_branch_selector_flip_rejected": True,
                    "mutated_payout_with_repaired_cosig_rejected": True,
                    "cltv_controls": cltv_controls,
                    "passed": True,
                }
            results[cfg_name] = cfg_res

        return {
            "core_version": net["subversion"],
            "chain": chain,
            "networkactive": net["networkactive"],
            "bitcoind_sha256": sha256(args.bitcoind),
            "verifier_sha256": sha256(args.verifier),
            "total_fresh_disjoint_pools": 8,
            "total_distinct_commitments": len(global_coms),
            "multiple_disclosures_from_any_pool": False,
            "configs": results,
            "all_passed": all(r["passed"] for cfg in results.values() for r in cfg.values()),
        }
    finally:
        node.stop()


def run(args) -> dict:
    started = time.perf_counter()
    # Step 1: Reproduce refund_budget.py verbatim.
    baseline_report = rb.report()
    assert baseline_report["weak_branch"]["layout"] == (50, 4, 2, 98)
    assert baseline_report["weak_branch"]["ratio"] == "2332890"
    assert baseline_report["single_branch"]["layout"] == (99, 8, 5, 201)
    assert baseline_report["single_branch"]["ratio"] == "744503334541120"

    with snapshot(args.source) as (_app, provenance):
        # Step 2: Verify old-model and shared-verifier opcode counts against pinned source.
        opcode_verification = verify_old_model_against_source()

        # Step 3: Exact rational architecture comparison.
        arch_altstack_std = evaluate_architecture(
            name="shared_verifier_altstack_standard_3600B",
            ops_fn=shared_ops_altstack,
            bytes_fn=shared_script_bytes_altstack,
            max_script_bytes=MAX_STANDARD_SCRIPT_BYTES,
            samples_kept=args.samples,
        )
        arch_front_std = evaluate_architecture(
            name="shared_verifier_front_cosig_standard_3600B",
            ops_fn=shared_ops_front_cosig,
            bytes_fn=shared_script_bytes_front_cosig,
            max_script_bytes=MAX_STANDARD_SCRIPT_BYTES,
            samples_kept=args.samples,
        )
        arch_altstack_cons = evaluate_architecture(
            name="shared_verifier_altstack_consensus_10000B",
            ops_fn=shared_ops_altstack,
            bytes_fn=shared_script_bytes_altstack,
            max_script_bytes=MAX_CONSENSUS_SCRIPT_BYTES,
            samples_kept=args.samples,
        )
        arch_front_cons = evaluate_architecture(
            name="shared_verifier_front_cosig_consensus_10000B",
            ops_fn=shared_ops_front_cosig,
            bytes_fn=shared_script_bytes_front_cosig,
            max_script_bytes=MAX_CONSENSUS_SCRIPT_BYTES,
            samples_kept=args.samples,
        )
        asymmetric_std = evaluate_asymmetric_standard()

        # Reference boundary: classical ECDSA+CLTV refund (non-PQ refund, 5 ops overhead, 196 ops settlement).
        classical_ref_best = rb.best(196)

        # Reference boundary: shared gate loop ONLY (duplicated pick+pin loops) -> quantify why it fails.
        # Duplicated picks/pins: 2*(5h + 6c - [c>0] + ceil((n-h-c)/2)) + 11h + 7 <= 201 => 21h + 12c + n - h - c <= 194
        shared_gates_only_best = (Fraction(0), None)
        for h in range(1, 10):
            for c in range(0, h + 1):
                for n in range(h + c, 128):
                    if any(x <= 0 for x in pf.choice_factors(n, h, c)):
                        continue
                    ops = 7 + 2 * (5 * h + 6 * c - int(c > 0) + (n - h - c + 1) // 2) + 11 * h + 1
                    if ops > MAX_OPS:
                        continue
                    ratio = Fraction(pf.assignment_count(pf.Layout(n, h, c, (59,) * h)), math.factorial(h - c))
                    if ratio > shared_gates_only_best[0]:
                        shared_gates_only_best = (ratio, (n, h, c, ops))

        # Step 4: Live Bitcoin Core 31.1 regtest & libbitcoinconsensus validation of compiled scripts.
        live_regtest = None
        if args.bitcoind and args.verifier:
            live_regtest = run_live_dual_pool_regtest(args)

    elapsed = time.perf_counter() - started
    return {
        "schema": "shz-pq-dlc-02/shared-verifier-study/v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count(),
        },
        "upstream": provenance,
        "source_sha256": {
            "pq_dlc_01/pq_dlc_02_study.py": sha256(Path(__file__)),
            "pq_dlc_01/refund_budget.py": sha256(HERE / "refund_budget.py"),
            "pqsb_01/parameter_frontier.py": sha256(RESEARCH / "pqsb_01" / "parameter_frontier.py"),
        },
        "reproduced_refund_budget_baseline": baseline_report,
        "opcode_verification_against_pinned_source": opcode_verification,
        "architectures": {
            "naive_full_duplication_98ops": baseline_report["weak_branch"],
            "shared_gates_only_duplicated_picks": {
                "layout": list(shared_gates_only_best[1]),
                "ratio": str(shared_gates_only_best[0]),
                "advantage_upper_bits": pf.log2_fraction(shared_gates_only_best[0]),
            },
            "shared_verifier_altstack_standard_3600B": arch_altstack_std,
            "shared_verifier_front_cosig_standard_3600B": arch_front_std,
            "shared_verifier_altstack_consensus_10000B": arch_altstack_cons,
            "shared_verifier_front_cosig_consensus_10000B": arch_front_cons,
            "classical_ecdsa_cltv_refund_reference_non_pq": classical_ref_best,
        },
        "asymmetric_op0_padded_standard_3600B": asymmetric_std,
        "live_regtest_validation": live_regtest,
        "open_security_caveats": [
            "Shared OP_CODESEPARATOR suffixes across OP_IF/OP_ELSE do not enable cross-branch opening reuse because Pool_S and Pool_R are cryptographically disjoint HASH160 commitment sets, verified via negative selector-flip consensus tests.",
            "Putting both pools in one P2WSH script reveals both public commitment lists upon funding-script sharing or spend, permitting precomputation against the disclosed witness once any branch is signed; however, disclosing a Pool_R witness reveals zero openings or tags from Pool_S.",
            "Shared verification machinery solves the 201-opcode and 3,600-byte Script feasibility barrier for two independent PQSB authorization branches, NOT trustless non-custodial refund output enforcement: enforcing fixed refund payouts still requires either a pre-signed refund tx with secure Pool_R key erasure / threshold PQSB (starting Pool_R's exposure clock at funding) or a Bitcoin covenant (e.g., OP_CTV / OP_CAT).",
            "No changes to production custody; level 64 regtest runs are smoke checks only.",
        ],
        "elapsed_seconds": elapsed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--bitcoind", type=Path)
    parser.add_argument("--verifier", type=Path)
    parser.add_argument("--samples", type=int, default=5000)
    parser.add_argument("--max-trials", type=int, default=2_000_000)
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    args = parser.parse_args()
    if args.receipt.exists():
        parser.error(f"fresh receipt path required: {args.receipt}")

    result = run(args)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")

    alt_std = result["architectures"]["shared_verifier_altstack_standard_3600B"]["best_selection_ratio"]
    fr_std = result["architectures"]["shared_verifier_front_cosig_standard_3600B"]["best_selection_ratio"]
    alt_con = result["architectures"]["shared_verifier_altstack_consensus_10000B"]["best_selection_ratio"]
    summary = {
        "elapsed_seconds": round(result["elapsed_seconds"], 3),
        "baseline_weak_98ops_bits": round(result["reproduced_refund_budget_baseline"]["weak_branch"]["advantage_upper_bits"], 4),
        "shared_gates_only_bits": round(result["architectures"]["shared_gates_only_duplicated_picks"]["advantage_upper_bits"], 4),
        "shared_altstack_std_3600B": {k: alt_std[k] for k in ("n", "h", "c", "counted_ops", "script_bytes", "advantage_upper_bits")},
        "shared_front_cosig_std_3600B": {k: fr_std[k] for k in ("n", "h", "c", "counted_ops", "script_bytes", "advantage_upper_bits")},
        "shared_altstack_consensus_10000B": {k: alt_con[k] for k in ("n", "h", "c", "counted_ops", "script_bytes", "advantage_upper_bits")},
        "live_regtest_all_passed": result["live_regtest_validation"]["all_passed"] if result["live_regtest_validation"] else None,
        "receipt": str(args.receipt),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
