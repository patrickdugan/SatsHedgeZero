#!/usr/bin/env python3
"""PQ-DLC-07 Track C: Corrected Exact Resource Frontier & Independent Security Review.

Fixes PQ-DLC-06 discrepancies and performs the full Track C security analysis:
  1. Regenerates exact unrounded frontier for all 7 variants x {80, 88, 96, 128} classical bits
     with 20,000 Monte Carlo retention samples + exact 95% Wilson confidence intervals on `f` and
     projected work.
  2. Explicitly corrects PQ-DLC-06 report.md's Design 6A RTX 5090 projection typo:
       - Unrounded exact: trials_emp / 4.05e9 = 60.717 s (rounded 2^37.84 / 4.05e9 = 60.75 s),
         NOT 45.5 s as misprinted in PQ-DLC-06 report.md!
  3. Separates computational budget classifications for searched layouts from universal
     mathematical impossibility claims (all 128-bit model rows have finite work).
  4. Never equates 80 classical bits with 80 quantum bits; separates classical single-target
     forgery, multi-target hash/forgery union bounds, finite query budget, generic Grover query
     heuristics, and physical quantum circuit/surface-code overhead.
  5. Reviews multi-branch composition under a DLP/quantum oracle (ECDSA front-cosig bypassed
     immediately by Shor), one-disclosure & no-RBF-second-witness invariants, maturity-gated
     nLockTime in [maturity, expiry) vs non-maturity nLockTime=0, oracle transcript hiding (C_j),
     and pool creation assumptions.
  6. Computes combined honest settlement + immediate recovery latency and refund deadline budget
     with uncertainty using measured RTX 5080 Track B rates when present (and explicitly labels
     borrowed vs measured rates!).
"""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import json
import math
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for d in (
    HERE,
    RESEARCH / "pq_dlc_06",
    RESEARCH / "pq_dlc_05",
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import compressed_frontier_and_audit as cfa
import parameter_frontier as pf

BORROWED_RATE_LOCKTIME_ONLY = 1.335e9   # Borrowed upstream locktime-only rate (NOT OP_RETURN workload!)
BORROWED_RATE_RTX5090_LOCKTIME = 4.05e9 # Borrowed RTX 5090 locktime-only rate (NOT OP_RETURN workload!)


def wilson_ci_95(k: int, n: int) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    z = 1.959963984540054
    phat = k / n
    denom = 1.0 + z * z / n
    center = (phat + z * z / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((phat * (1.0 - phat) + z * z / (4.0 * n)) / n)
    return (max(0.0, center - half), min(1.0, center + half))


def classify_budget(seconds_at_ref_rate: float) -> str:
    """Explicit computational budget classification for searched layouts (NOT mathematical impossibility)."""
    if seconds_at_ref_rate <= 3600.0:
        return "WITHIN_1HR_SINGLE_GPU_BUDGET_IN_SEARCHED_LAYOUTS"
    if seconds_at_ref_rate <= 30.0 * 86400.0:
        return "WITHIN_30D_HIGH_COMPUTE_BUDGET_IN_SEARCHED_LAYOUTS"
    return "EXCEEDS_30D_SINGLE_GPU_BUDGET_IN_SEARCHED_LAYOUTS"


def regenerate_frontier(mc_samples: int = 20_000) -> dict[str, Any]:
    variants = [
        ("ungated_front_cosig", 0, 0),
        ("pq_dlc_05_direct_3of4", 16, 149),
        ("pq_dlc_05_design3c_imm_rec", 29, 298),
        ("pq_dlc_06_compressed_direct", 2, 35),
        ("pq_dlc_06_compressed_direct_maturity", 4, 41),
        ("pq_dlc_06_compressed_imm_rec_6a", 7, 73),
        ("pq_dlc_06_compressed_imm_rec_6a_maturity", 11, 85),
    ]
    targets = [80.0, 88.0, 96.0, 128.0]

    # Cache exact MC retention per (n, h, c, cutoff) so all bit-targets share exact 20k MC estimate
    mc_cache: dict[tuple[int, int, int, int], dict[str, Any]] = {}
    out: dict[str, dict[str, Any]] = {}

    for vname, g_ops, g_bytes in variants:
        out[vname] = {}
        for tbits in targets:
            base = cfa.best_concrete_for_variant_and_target(vname, g_ops, g_bytes, tbits)
            n, h, c = base["n"], base["h"], base["c"]
            lengths = tuple(base["lengths"])
            cutoff = base["cutoff_mu"]
            lay = pf.Layout(n, h, c, lengths)
            alpha, theta_opt, exc = pf.model(lay, Fraction(1))

            key = (n, h, c, cutoff)
            if key not in mc_cache:
                mc_cache[key] = cfa.empirical_retained_fraction(
                    n, h, c, cutoff, samples=mc_samples, seed=202607 + 1000 * n + 100 * h + c
                )
            mc = mc_cache[key]
            f_point = Fraction(mc["kept_at_cutoff"], mc["valid_assignments"])
            f_lo, f_hi = wilson_ci_95(mc["kept_at_cutoff"], mc["valid_assignments"])

            _, theta_emp, _ = pf.model(lay, f_point)
            exact_trials_opt = float(1 / theta_opt)
            exact_trials_emp = float(1 / theta_emp)
            # Lower f -> higher trials; higher f -> lower trials
            exact_trials_ci_lo = exact_trials_opt / f_hi
            exact_trials_ci_hi = exact_trials_opt / f_lo

            sec_lock_1335 = exact_trials_emp / BORROWED_RATE_LOCKTIME_ONLY
            sec_lock_4050 = exact_trials_emp / BORROWED_RATE_RTX5090_LOCKTIME

            out[vname][str(int(tbits))] = {
                "variant": vname,
                "target_classical_bits": int(tbits),
                "layout": f"{n}/{h}/{c}",
                "n": n, "h": h, "c": c,
                "lengths": list(lengths),
                "cutoff_mu": cutoff,
                "compiled_script": base["compiled_script"],
                "classical_single_target_forgery_bits": round(-pf.log2_fraction(alpha), 6),
                "exceptional_term_bits": round(-pf.log2_fraction(exc), 6),
                "optimistic_expected_trials": exact_trials_opt,
                "optimistic_log2_trials": round(math.log2(exact_trials_opt), 6),
                "empirical_retention_mc": {
                    **mc,
                    "f_point": round(float(f_point), 6),
                    "f_wilson_95_ci": [round(f_lo, 6), round(f_hi, 6)],
                },
                "empirical_expected_trials": exact_trials_emp,
                "empirical_expected_trials_95_ci": [exact_trials_ci_lo, exact_trials_ci_hi],
                "empirical_log2_trials": round(math.log2(exact_trials_emp), 6),
                "model_projection_borrowed_locktime_1_335Gs_seconds": sec_lock_1335,
                "model_projection_borrowed_locktime_4_05Gs_seconds": sec_lock_4050,
                "budget_classification_at_borrowed_1_335Gs": classify_budget(sec_lock_1335),
                "is_mathematical_impossibility_theorem": False,
                "finite_model_work_confirmed": math.isfinite(exact_trials_emp),
                "warning_borrowed_rate_not_op_return_workload": True,
            }
    return out


def multi_target_and_quantum_analysis(frontier: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Explicitly separate classical single-target, multi-target, Grover query heuristic, and quantum resource bounds."""
    rows = []
    for variant, tbits_str in [
        ("pq_dlc_06_compressed_direct", "80"),
        ("pq_dlc_06_compressed_direct_maturity", "80"),
        ("pq_dlc_06_compressed_imm_rec_6a", "80"),
        ("pq_dlc_06_compressed_imm_rec_6a_maturity", "80"),
        ("pq_dlc_06_compressed_direct", "88"),
        ("pq_dlc_06_compressed_imm_rec_6a", "88"),
        ("pq_dlc_06_compressed_direct", "96"),
        ("pq_dlc_06_compressed_direct", "128"),
    ]:
        e = frontier[variant][tbits_str]
        b = e["classical_single_target_forgery_bits"]
        # Multi-target union bound across M simultaneous active vaults / Q oracle queries:
        #   Pr[forge any of M vaults in T classical queries] <= M * T * 2^(-b)  (conservative union bound)
        # Generic Grover heuristic (unstructured search over candidate digest space, ignoring circuit depth):
        #   Success prob ~ O(Q^2 / 2^b) -> O(2^(b/2)) quantum oracle evaluations for single target.
        #   Multi-target Grover over M identical-structure vaults (Zalka / Banegas-Bernstein): O(sqrt(2^b / M)) = 2^((b - log2 M)/2).
        #   NOTE: Actual fault-tolerant SHA-256 + secp256k1 modular-division quantum oracle circuit adds
        #         substantial T-depth/Toffoli overhead (~2^16-2^20 logical gates per oracle call, plus MAXDEPTH
        #         parallelism penalty: Zalka shows S parallel quantum machines only speed up by sqrt(S)!).
        rows.append({
            "variant": variant,
            "layout": e["layout"],
            "target_classical_bits": e["target_classical_bits"],
            "classical_single_target_bits": round(b, 4),
            "classical_multi_target_M_1e3_bits": round(b - math.log2(1e3), 4),
            "classical_multi_target_M_1e6_bits": round(b - math.log2(1e6), 4),
            "grover_single_target_query_exponent_heuristic": round(b / 2.0, 4),
            "grover_multi_target_M_1e3_query_exponent_heuristic": round((b - math.log2(1e3)) / 2.0, 4),
            "grover_note": (
                "Generic Grover query exponent is b/2 (e.g. ~40 query-exponent for 80 classical bits — NEVER 80 quantum bits!). "
                "Converting query exponent to physical quantum resources requires multiplying by full reversible BIP143 double-SHA256 + "
                "secp256k1 modular inversion gate depth AND accounting for Zalka's sqrt(parallelism) penalty under bounded MAXDEPTH."
            ),
            "ecdsa_front_cosig_quantum_security_bits": 0.0,
            "sha256_oracle_preimage_classical_bits": 256.0,
            "sha256_oracle_preimage_grover_query_exponent": 128.0,
            "sha256_oracle_multi_target_M_1e6_classical_bits": round(256.0 - math.log2(1e6), 4),
        })
    return {
        "never_equate_classical_and_quantum_bits": True,
        "summary_statement": (
            "80 classical forgery bits corresponds to ~40 generic Grover query-exponent bits (single target) and ~30 query-exponent bits "
            "against M=10^6 simultaneous vaults, BEFORE counting reversible SHA-256 + secp256k1 modular-arithmetic circuit depth and "
            "MAXDEPTH parallelism limits. Meanwhile, Shor's algorithm breaks the classical ECDSA front-cosig in polynomial quantum time "
            "(0 quantum bits), so post-quantum spend security rests strictly on the PQSB one-disclosure predicate + 256-bit SHA-256 oracle preimage."
        ),
        "rows": rows,
    }


def independent_security_review(frontier: dict[str, dict[str, Any]], track_b_receipt: dict[str, Any] | None) -> dict[str, Any]:
    # Verify exact PQ-DLC-06 6A 5090 discrepancy!
    r6a_80 = frontier["pq_dlc_06_compressed_imm_rec_6a"]["80"]
    exact_6a_5090 = r6a_80["model_projection_borrowed_locktime_4_05Gs_seconds"]
    rounded_pow_6a_5090 = (2.0 ** 37.84) / BORROWED_RATE_RTX5090_LOCKTIME

    review: dict[str, Any] = {
        "frontier_corrections_from_pq_dlc_06": {
            "design_6a_80b_5090_typo_in_pq_dlc_06_report_md": 45.5,
            "design_6a_80b_5090_from_rounded_2_pow_37_84_seconds": round(rounded_pow_6a_5090, 3),
            "design_6a_80b_5090_from_exact_unrounded_trials_seconds": round(exact_6a_5090, 3),
            "impossibility_wording_corrected": (
                "PQ-DLC-06 labeled >30 day projected work as COMPUTATIONALLY_INFEASIBLE_IN_201OP_SEGWIT. "
                "PQ-DLC-07 replaces this with EXCEEDS_30D_SINGLE_GPU_BUDGET_IN_SEARCHED_LAYOUTS: it is a budget "
                "classification for searched front-cosig layouts, NOT a universal 201-op P2WSH impossibility theorem. "
                "Every 128-bit model row has finite work (e.g. ungated 67/9/4: ~2^83.04 optimistic / ~2^82.24 empirical)."
            ),
        },
        "multi_branch_composition_under_dlp_oracle": {
            "status": "CONDITIONALLY_SAFE_UNDER_SINGLE_DISCLOSURE_AND_ORACLE_SECRECY",
            "analysis": [
                "Under a quantum / DLP oracle adversary, the classical ECDSA front-cosig (`pub_settle`, `pub_owner`) provides 0 security — the adversary forges any ECDSA cosig at will.",
                "Because `OP_SHA256 <H_settle> OP_EQUALVERIFY` runs BEFORE `coms_settle`, even a DLP oracle cannot reach the beneficiary settlement branch until the 3-of-4 threshold oracle releases `S_settle` (256-bit SHA-256 preimage, ~128 Grover query-exponent bits).",
                "For Design 6A's shared owner pool (`coms_owner` shared across Branch 2 immediate recovery and Branch 3 timelocked refund), the DLP oracle sees AT MOST ONE honest PQSB witness across BOTH branches iff the owner enforces ONE durable local monotone fence (`<= 1` total disclosure) and prohibits any unilateral RBF/fee-bump re-sign that would disclose a second witness.",
                "In Branch 2 (non-maturity), freezing `nLockTime = 0` ensures Branch 3 CLTV (`expiry > 0`) cannot evaluate on that transaction; in maturity-gated Design 6A, freezing `nLockTime in [maturity, expiry)` with nonfinal `sequence = 0xFFFFFFFE` satisfies maturity CLTV while still blocking Branch 3 (`expiry`) CLTV — preventing pre-expiry `wtxid` malleability in BOTH variants!",
            ],
        },
        "oracle_transcript_hiding_and_adversary_separation": {
            "setup_adversary": "Static active t <= 1 of 4 honest-majority malicious-ccd-party.x over reviewed PQ-mTLS 1.3 (MLKEM768 + ML-DSA-65). Does NOT claim t = 2 active corruption security.",
            "release_adversary": "3-of-4 threshold release; tolerates 1 offline or corrupt/equivocating oracle. 2 equivocators break mutual exclusion.",
            "public_C_j_privacy_shift": "Uncommitted Shamir degree-2 shares have perfect IT 2-privacy; publishing C_j = SHA256(ctx_hash || j || share_j) shifts pre-release privacy to computational hiding/preimage resistance of SHA-256 over high-entropy 256-bit shares.",
            "no_universal_lean_claim": "Lean 4 theorems in formal/DistributedOracleAudit.lean verify algebraic degree-conversion, OTP masking, slot-poisoning prevention, locktime gating, and state-machine invariants ONLY — NOT computational cryptographic security or distributed network liveness.",
        },
        "malicious_pool_generation_and_funding_gate": {
            "checks_required_before_funding": [
                "Strict opcode parse (parse_script_opcodes) verifying <= 201 ops, <= 3,600 B, <= 100 witness items, exact CODESEPARATOR count without 0xab pushdata confusion.",
                "Strict pool disjointness (`coms_settle ∩ coms_owner = ∅`), no intra-pool duplicate HASH160s, distinct compressed pubkeys, distinct `H_A != H_B`.",
                "4/4 SLH-DSA-SHA2-128s signatures over canonical transcript binding `(version, event_id, epoch, maturity, expiry, oracle_ids, H_A, H_B, C_A, C_B)`.",
                "Weak counterparty scalar spread cannot bypass the pre-branch SHA-256 oracle gate; counterparty only weakens its own post-release third-party forgery margin.",
            ],
        },
        "multi_target_and_quantum_bounds": multi_target_and_quantum_analysis(frontier),
    }

    # Combine honest settlement + immediate recovery latency & refund deadline budget using Track B measured rates if available!
    if track_b_receipt is not None and "measured_op_return_rates" in track_b_receipt:
        rates = track_b_receipt["measured_op_return_rates"]
        budgets = {}
        for cfg_key, variant, label in [
            ("compressed_direct_63_9_4", "pq_dlc_06_compressed_direct", "Direct 63/9/4 (settle only; owner waits for refund expiry)"),
            ("compressed_direct_maturity_59_9_4", "pq_dlc_06_compressed_direct_maturity", "Direct+Maturity 59/9/4 (settle only)"),
            ("compressed_imm_rec_6a_53_9_4", "pq_dlc_06_compressed_imm_rec_6a", "Design 6A 53/9/4 (winner signs settle on loser vault + immediate recovery on own vault)"),
            ("compressed_imm_rec_6a_maturity_75_7_6", "pq_dlc_06_compressed_imm_rec_6a_maturity", "Design 6A+Maturity 75/7/6 (winner signs settle + immediate recovery)"),
        ]:
            if cfg_key not in rates:
                continue
            r_info = rates[cfg_key]
            rate = r_info["measured_seeded_candidates_per_second"]
            f_row = frontier[variant]["80"]
            exp_trials = f_row["empirical_expected_trials"]
            ci_lo, ci_hi = f_row["empirical_expected_trials_95_ci"]
            mean_one_s = exp_trials / rate
            # Under IID exponential signing times:
            #   1 signature: E[T1] = mean_one_s; P(T1 <= t) = 1 - exp(-t/mean_one_s); p95 = -ln(0.05)*mean = 2.996*mean; p99 = 4.605*mean
            #   2 independent sequential signatures (settle + immediate recovery on 1 GPU): Erlang(k=2, mean=2*mean_one_s):
            #     p95 = 4.74386 * mean_one_s, p99 = 6.63835 * mean_one_s
            is_imm = "imm_rec" in cfg_key
            k_sigs = 2 if is_imm else 1
            mean_comb = k_sigs * mean_one_s
            p95_comb = (4.7438645 if is_imm else 2.9957323) * mean_one_s
            p99_comb = (6.6383521 if is_imm else 4.6051702) * mean_one_s
            # Add 6-block Bitcoin confirmation buffer (~3600s) + oracle release (~2s) for recommended minimum refund deadline margin!
            rec_refund_margin_s = p99_comb + 3600.0
            budgets[cfg_key] = {
                "label": label,
                "measured_rtx5080_seeded_op_return_rate_per_s": round(rate, 1),
                "signatures_required_by_winner": k_sigs,
                "expected_single_sig_seconds": round(mean_one_s, 2),
                "expected_single_sig_95_ci_from_f_seconds": [round(ci_lo / rate, 2), round(ci_hi / rate, 2)],
                "expected_combined_signing_seconds_sequential_1_gpu": round(mean_comb, 2),
                "iid_p95_combined_signing_seconds": round(p95_comb, 2),
                "iid_p99_combined_signing_seconds": round(p99_comb, 2),
                "recommended_min_refund_expiry_buffer_after_maturity_seconds": round(rec_refund_margin_s, 1),
                "recommended_min_refund_expiry_buffer_blocks_10min": math.ceil(rec_refund_margin_s / 600.0),
                "caveat": "Completion quantiles assume IID geometric/exponential trials at measured RTX 5080 seeded OP_RETURN rate; parallel 2-GPU signing halves sequential 2-signature latency.",
            }
        review["measured_rtx5080_deadline_budgets"] = budgets
    else:
        review["measured_rtx5080_deadline_budgets"] = "PENDING_TRACK_B_MEASURED_RATES"

    return review


def main() -> None:
    print("=== PQ-DLC-07 TRACK C: REGENERATING EXACT FRONTIER (20,000 MC) & INDEPENDENT REVIEW ===")
    frontier = regenerate_frontier(mc_samples=20_000)

    track_b_path = HERE / "receipts/track_b_gpu_signing.json"
    track_b_data = json.loads(track_b_path.read_text()) if track_b_path.exists() else None
    review = independent_security_review(frontier, track_b_data)

    out = {
        "schema": "shz-pq-dlc-07/track-c-frontier-and-review/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "mc_samples_per_layout": 20_000,
        "borrowed_reference_rates_warning": (
            "BORROWED_RATE_LOCKTIME_ONLY (1.335 G/s) and BORROWED_RATE_RTX5090_LOCKTIME (4.05 G/s) are upstream "
            "locktime-only benchmarks and are NOT measurements of the fixed-locktime 256-bit OP_RETURN nonce workload. "
            "See Track B receipt for measured RTX 5080 OP_RETURN rates."
        ),
        "frontier_by_variant_and_classical_bits": frontier,
        "independent_security_review": review,
    }
    out_path = HERE / "receipts/track_c_frontier_and_review.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")

    print("\nRegenerated Target-80 Summary (exact unrounded):")
    for v in (
        "pq_dlc_06_compressed_direct",
        "pq_dlc_06_compressed_direct_maturity",
        "pq_dlc_06_compressed_imm_rec_6a",
        "pq_dlc_06_compressed_imm_rec_6a_maturity",
    ):
        r = frontier[v]["80"]
        print(
            f"  {v:42s} {r['layout']:7s} D={r['lengths']} cutoff={r['cutoff_mu']:3d} "
            f"bits={r['classical_single_target_forgery_bits']:.4f} log2W={r['empirical_log2_trials']:.4f} "
            f"f={r['empirical_retention_mc']['f_point']:.4f} CI={r['empirical_retention_mc']['f_wilson_95_ci']} "
            f"5090_locktime={r['model_projection_borrowed_locktime_4_05Gs_seconds']:.2f}s"
        )
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
