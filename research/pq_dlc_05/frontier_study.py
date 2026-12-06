#!/usr/bin/env python3
"""PQ-DLC-05 Phase 1 & Phase 3 Resource Frontier, Exact 80/88-bit DER Screening, and Empirical Retention.

Compares:
  1. Ungated front-cosig (PQ-DLC-02/04 baseline, +0 ops, +0 B)
  2. Phase 1 Direct 3-of-4 Oracle Gate (+16 ops, +149 B; optimal 66/8/4)
  3. Phase 1 + Optional Settlement Maturity CLTV (+18 ops, +155 B)
  4. Phase 3 Immediate Recovery — Design 3C Shared Oracle Gate, 2 pools (+29 ops, +298 B)
  5. Phase 3 Immediate Recovery — Design 3C + Maturity CLTV (+31 ops, +304 B)
  6. Phase 3 Immediate Recovery — Design 3A Nested Oracle Gates, 2 pools (+35 ops, +301 B)
  7. Phase 3 Immediate Recovery — Design 3B Separate 3rd Pool (+29 ops, +21*n extra B — dominated)

Verifies exact compiled script opcounts & bytes against `oracle_tranche_script.py` AND screens
exact DER short-signature lengths (30..59) at >= 80-bit and >= 88-bit classical forgery targets
using `parameter_frontier.py` + Monte Carlo empirical retained fraction `f`.
"""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (
    HERE,
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import oracle_tranche as ot
import oracle_tranche_script as ots
import parameter_frontier as pf

BORROWED_RATE_LOCKTIME = 1.335e9  # Reference single-GPU locktime rate from PQ-DLC-02/05 (explicitly non-measured)


def exact_script_metrics(
    n: int,
    h: int,
    c: int,
    variant: str,
    limits: tuple[int, ...] | None = None,
    expiry: int = 1_000_000,
    maturity: int = 999_900,
) -> dict[str, Any]:
    """Compile a REAL Bitcoin Script with synthetic hashes/commitments and parse exact consensus ops/bytes."""
    lims = limits if limits is not None else (59,) * h
    coms_s = [hashlib.sha256(f"s-{i}".encode()).digest()[:20] for i in range(n)]
    coms_r = [hashlib.sha256(f"r-{i}".encode()).digest()[:20] for i in range(n)]
    pub_s = b"\x02" + hashlib.sha256(b"pub-s").digest()
    pub_r = b"\x02" + hashlib.sha256(b"pub-r").digest()
    h_b = [hashlib.sha256(f"hb-{i}".encode()).digest() for i in range(4)]
    h_a = [hashlib.sha256(f"ha-{i}".encode()).digest() for i in range(4)]

    if variant == "ungated_front_cosig":
        from pq_dlc_02_study import shared_script_front_cosig
        script = shared_script_front_cosig(coms_s, pub_s, coms_r, pub_r, lims, c, expiry)
        max_wit = 5 * h + c + 3
    elif variant == "phase1_direct_gated":
        script = ots.shared_script_oracle_gated_front_cosig(coms_s, pub_s, coms_r, pub_r, h_b, lims, c, expiry)
        max_wit = 5 * h + c + 7
    elif variant == "phase1_direct_gated_maturity_cltv":
        script = ots.shared_script_oracle_gated_front_cosig(coms_s, pub_s, coms_r, pub_r, h_b, lims, c, expiry, maturity_cltv=maturity)
        max_wit = 5 * h + c + 7
    elif variant == "phase3_shared_gate":
        script = ots.shared_script_immediate_recovery_shared_gate(coms_s, pub_s, coms_r, pub_r, h_b, h_a, lims, c, expiry)
        max_wit = 5 * h + c + 8
    elif variant == "phase3_shared_gate_maturity_cltv":
        script = ots.shared_script_immediate_recovery_shared_gate(coms_s, pub_s, coms_r, pub_r, h_b, h_a, lims, c, expiry, maturity_cltv=maturity)
        max_wit = 5 * h + c + 8
    elif variant == "phase3_nested_gate":
        script = ots.shared_script_immediate_recovery_nested(coms_s, pub_s, coms_r, pub_r, h_b, h_a, lims, c, expiry)
        max_wit = 5 * h + c + 8
    else:
        raise ValueError(variant)

    parsed = ots.parse_script_opcodes(script)
    return {
        "compiled_ops": parsed["counted_ops"],
        "compiled_bytes": parsed["total_bytes"],
        "codesep_count": len(parsed["codesep_offsets"]),
        "max_witness_items_including_script": max_wit,
        "passes_standardness": parsed["counted_ops"] <= 201 and parsed["total_bytes"] <= 3600 and max_wit <= 100,
    }


def screen_variant_old_model(
    variant: str,
    gate_ops: int,
    gate_bytes: int,
    extra_wit: int,
    extra_pool_copy: bool = False,
    expiry: int = 1_000_000,
) -> dict[str, Any]:
    """Enumerate all standard-relayable symmetric (n, h, c) layouts under the oracle_tranche.py model."""
    best = None
    feasible = 0
    for h in range(1, 13):
        for c in range(h + 1):
            for n in range(h + c, 403):
                factors = [n - 3 * i + 2 for i in range(1, c + 1)] + [n - c - i + 1 for i in range(c + 1, h + 1)]
                if min(factors) <= 0:
                    continue
                ops = 6 + 16 * h + 6 * c + (n - h - c + 1) // 2 + int(c == 0) + gate_ops
                if ops > 201:
                    break
                size = ot.base_bytes(n, h, c) + (42 if extra_pool_copy else 21) * n + 40 + ot.number_bytes(expiry) + gate_bytes
                wit_items = 1 + 5 * h + c + 1 + 1 + extra_wit
                if size > 3600 or wit_items > 100:
                    continue
                ratio = Fraction(math.prod(factors), math.factorial(h - c))
                feasible += 1
                if best is None or ratio > best[0]:
                    best = (ratio, n, h, c, ops, size, wit_items)
    assert best is not None
    ratio, n, h, c, ops, size, wit = best
    adv = math.log2(ratio.numerator) - math.log2(ratio.denominator)
    out = {
        "variant": variant,
        "gate_ops_over_ungated": gate_ops,
        "gate_bytes_over_ungated": gate_bytes,
        "feasible_layouts": feasible,
        "optimal_layout": {"n": n, "h": h, "c": c},
        "model_ops": ops,
        "model_bytes": size,
        "max_witness_items_including_script": wit,
        "advantage_upper_bits": round(adv, 4),
        "illustrative_80bit_seconds_lower_bound": round(2 ** (80 - adv) / BORROWED_RATE_LOCKTIME, 3),
        "illustrative_88bit_seconds_lower_bound": round(2 ** (88 - adv) / BORROWED_RATE_LOCKTIME, 3),
    }
    if not extra_pool_copy:
        out["compiled_verification"] = exact_script_metrics(n, h, c, variant, expiry=expiry)
    return out


def empirical_retained_fraction(n: int, h: int, c: int, cutoff: int, samples: int = 10_000, seed: int = 202605) -> dict[str, Any]:
    """Estimate empirical retained fraction f = P(arrangements <= cutoff) via Monte Carlo sampling of random pools."""
    rng = random.Random(seed)
    valid = 0
    kept = 0
    for _ in range(samples):
        gates = tuple(rng.sample(range(n), h))
        tags = pf.pool_tags(n, c, gates)
        if tags is None:
            continue
        valid += 1
        arr = pf.arrangement_count(n, h, c, gates, tags)
        if arr <= cutoff:
            kept += 1
    f_hat = kept / valid if valid > 0 else 0.0
    return {
        "samples": samples,
        "valid_assignments": valid,
        "kept_at_cutoff": kept,
        "cutoff": cutoff,
        "empirical_f": round(f_hat, 4),
    }


def best_concrete_der_lengths(
    n: int,
    h: int,
    c: int,
    target_bits: float,
    variant: str,
    expiry: int = 1_000_000,
) -> dict[str, Any] | None:
    """Find the globally optimal monotone DER length vector from {55..59}^h meeting >= target_bits classical security."""
    import itertools

    best_entry = None
    best_trials = None
    for lengths in itertools.combinations_with_replacement(range(55, 60), h):
        layout = pf.Layout(n, h, c, lengths)
        res = pf.resources(layout)
        if not (res["packing_condition"] and res["upstream_keygen_spread_at_least_2_pow_200"]):
            continue
        alpha, theta, exc = pf.model(layout, Fraction(1))
        sec_bits = -pf.log2_fraction(alpha)
        if sec_bits < target_bits:
            continue
        comp = exact_script_metrics(n, h, c, variant, limits=lengths, expiry=expiry)
        if not comp["passes_standardness"]:
            continue
        trials = 1 / theta
        if best_trials is None or trials < best_trials:
            best_trials = trials
            best_entry = (layout, alpha, theta, exc, comp)
    if best_entry is None:
        return None
    layout, alpha, theta, exc, comp = best_entry
    cutoff = math.factorial(h - c)
    mc = empirical_retained_fraction(n, h, c, cutoff, samples=5_000, seed=1000 * n + 100 * h + c)
    f_frac = Fraction(mc["kept_at_cutoff"], mc["valid_assignments"]) if mc["valid_assignments"] > 0 and mc["kept_at_cutoff"] > 0 else Fraction(1)
    _, theta_emp, _ = pf.model(layout, f_frac)
    trials_opt = 1 / theta
    trials_emp = 1 / theta_emp
    return {
        "n": n, "h": h, "c": c,
        "lengths": list(layout.lengths),
        "cutoff_mu": cutoff,
        "classical_forgery_bits": round(-pf.log2_fraction(alpha), 4),
        "exceptional_term_bits": round(-pf.log2_fraction(exc), 4),
        "optimistic_log2_work": round(pf.log2_fraction(trials_opt), 4),
        "empirical_retention": mc,
        "empirical_log2_work": round(pf.log2_fraction(trials_emp), 4),
        "projected_seconds_borrowed_1_335Gs_empirical_f": round(float(trials_emp / BORROWED_RATE_LOCKTIME), 3),
        "compiled_script": comp,
    }


def best_concrete_for_variant(variant: str, gate_ops: int, gate_bytes: int, target_bits: float) -> dict[str, Any]:
    """Search best feasible (n, h, c) across EVERY (h, c) bucket for `variant` at >= target_bits classical security."""
    by_hc: dict[tuple[int, int], tuple[Fraction, int, int, int]] = {}
    for h in range(5, 11):
        for c in range(1, h + 1):
            for n in range(h + c, 120):
                factors = [n - 3 * i + 2 for i in range(1, c + 1)] + [n - c - i + 1 for i in range(c + 1, h + 1)]
                if min(factors) <= 0:
                    continue
                ops = 6 + 16 * h + 6 * c + (n - h - c + 1) // 2 + int(c == 0) + gate_ops
                if ops > 201:
                    break
                size = ot.base_bytes(n, h, c) + 21 * n + 40 + ot.number_bytes(1_000_000) + gate_bytes
                if size > 3600:
                    continue
                ratio = Fraction(math.prod(factors), math.factorial(h - c))
                cur = by_hc.get((h, c))
                if cur is None or ratio > cur[0]:
                    by_hc[(h, c)] = (ratio, n, h, c)

    # Check the top 20 (h, c) buckets globally (covers all h=6..10 optima cleanly!)
    cands = sorted(by_hc.values(), key=lambda x: x[0], reverse=True)[:20]

    best = None
    for _, n, h, c in cands:
        res = best_concrete_der_lengths(n, h, c, target_bits, variant)
        if res is None:
            continue
        if best is None or res["empirical_log2_work"] < best["empirical_log2_work"]:
            best = res
    assert best is not None, f"No feasible concrete {target_bits}-bit layout found for {variant}"
    return best


def main() -> None:
    print("=== PQ-DLC-05 Phase 1 & Phase 3 Resource Frontier & Exact 80/88-bit Screening ===", flush=True)

    variants = [
        ("ungated_front_cosig", 0, 0, 0, False),
        ("phase1_direct_gated", 16, 149, 4, False),
        ("phase1_direct_gated_maturity_cltv", 18, 155, 4, False),
        ("phase3_shared_gate", 29, 298, 5, False),
        ("phase3_shared_gate_maturity_cltv", 31, 304, 5, False),
        ("phase3_nested_gate", 35, 301, 5, False),
        ("phase3_separate_3rd_pool_dominated", 29, 298, 5, True),
    ]

    old_model_rows = []
    for name, gops, gbytes, ewit, extra_pool in variants:
        row = screen_variant_old_model(name, gops, gbytes, ewit, extra_pool_copy=extra_pool)
        old_model_rows.append(row)
        opt = row["optimal_layout"]
        print(
            f"  [old-model] {name:36s}: opt={opt['n']}/{opt['h']}/{opt['c']} "
            f"ops={row['model_ops']} B={row['model_bytes']} wit={row['max_witness_items_including_script']} "
            f"adv={row['advantage_upper_bits']:.4f}b (80b lb={row['illustrative_80bit_seconds_lower_bound']}s)",
            flush=True,
        )

    concrete_80 = {}
    concrete_88 = {}
    for name, gops, gbytes, _, extra_pool in variants:
        if extra_pool:
            continue
        r80 = best_concrete_for_variant(name, gops, gbytes, 80.0)
        r88 = best_concrete_for_variant(name, gops, gbytes, 88.0)
        concrete_80[name] = r80
        concrete_88[name] = r88
        print(
            f"  [exact 80b] {name:36s}: {r80['n']}/{r80['h']}/{r80['c']} sec={r80['classical_forgery_bits']}b "
            f"f={r80['empirical_retention']['empirical_f']} log2W={r80['empirical_log2_work']} "
            f"({r80['projected_seconds_borrowed_1_335Gs_empirical_f']}s @1.335G/s) "
            f"ops={r80['compiled_script']['compiled_ops']} B={r80['compiled_script']['compiled_bytes']}",
            flush=True,
        )
        print(
            f"  [exact 88b] {name:36s}: {r88['n']}/{r88['h']}/{r88['c']} sec={r88['classical_forgery_bits']}b "
            f"f={r88['empirical_retention']['empirical_f']} log2W={r88['empirical_log2_work']} "
            f"({r88['projected_seconds_borrowed_1_335Gs_empirical_f']}s @1.335G/s) "
            f"ops={r88['compiled_script']['compiled_ops']} B={r88['compiled_script']['compiled_bytes']}",
            flush=True,
        )

    out = {
        "schema": "shz-pq-dlc-05/frontier-study/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "scope": (
            "Exact script-compiled resource audit + parameter_frontier.py DER length screening with Monte Carlo "
            "empirical retention f. Projected timings use borrowed 1.335 G/s locktime rate and are NOT measured "
            "device timings for fixed-locktime OP_RETURN oracle-gated workloads."
        ),
        "old_model_frontier": old_model_rows,
        "concrete_80bit_screen": concrete_80,
        "concrete_88bit_screen": concrete_88,
        "threshold_secret_release_note": (
            "Later-design option: replacing 4 separate 32-byte oracle hashes (149 B, 16 ops) with a single threshold "
            "secret / adaptor / FROST-style preimage check (1 SHA-256 + EQUALVERIFY = 2 ops, 35 B) would recover 14 ops "
            "and 114 bytes per oracle gate, restoring near-ungated advantage (~47 bits). However, threshold key generation "
            "with a trusted dealer does NOT provide equivalent quorum security to 4 independent hash oracles; true "
            "quorum security would require a post-quantum distributed key generation / threshold PRF protocol without "
            "a single trusted dealer."
        ),
    }
    out_path = HERE / "receipts" / "frontier_study.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
