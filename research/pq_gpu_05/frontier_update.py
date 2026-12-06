#!/usr/bin/env python3
"""Stage 3: Update PQ-GPU-04 mathematical frontier projections with measured RTX 5080 rates.

Pure CPU arithmetic & conditional projection — completely separate from GPU performance benchmarks.
Preserves strict separation between:
  1. Released single-position-pin layouts (runnable at pinned PQSB commit 944bc932)
  2. Announced multi-position-pin layouts (Dec 5 Delving post; source absent; rate transfer hypothetical)
  3. 128-bit classical target required selection-advantage arithmetic (no achievability claim)
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pq_gpu_04"))
import frontier_model as fm

BASELINE_COMMIT = "e2ea27fc348501a88d1254bd9007082a9b61a62c"
PQ03_SUMMARY_CSV = HERE.parent / "pq_gpu_03" / "summary.csv"
OUT_JSON = HERE / "receipts" / "frontier_5080.json"


def _load_pq03_segwit_rates() -> dict[str, dict[str, Any]]:
    rates: dict[str, dict[str, Any]] = {}
    with PQ03_SUMMARY_CSV.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if (
                row["system"] == "espresso_pqsb"
                and row["scheme"] == "segwit_pins"
                and row["build"] == "sm120"
                and row["run_kind"] == "full_sign"
                and row["config_or_level"] in ("L80", "L88")
            ):
                lvl = row["config_or_level"]
                rates[lvl] = {
                    "level": lvl,
                    "rate_p50": float(row["rate_p50"]),
                    "rate_mean": float(row["rate_mean"]),
                    "rate_unit": row["rate_unit"],
                    "n_total": int(row["n_total"]),
                    "n_completed": int(row["n_completed"]),
                    "n_censored": int(row["n_censored"]),
                    "source_commit": BASELINE_COMMIT,
                    "source_file": "research/pq_gpu_03/summary.csv",
                    "device": "NVIDIA GeForce RTX 5080 Laptop GPU (sm_120, WSL2)",
                }
    if "L80" not in rates or "L88" not in rates:
        raise RuntimeError(f"Expected L80 and L88 sm120 full_sign rows in {PQ03_SUMMARY_CSV}")
    return rates


def build_stage3_frontier() -> dict[str, Any]:
    measured = _load_pq03_segwit_rates()
    rate_specs = [
        (
            "rtx5080_segwit_l80_median",
            measured["L80"]["rate_p50"],
            "Measured RTX 5080 sm_120 SegWit L80 full-sign median locktime rate (1.335 G/s, n=30, PQ-GPU-03 e2ea27fc)",
            measured["L80"],
        ),
        (
            "rtx5080_segwit_l88_median",
            measured["L88"]["rate_p50"],
            "Measured RTX 5080 sm_120 SegWit L88 full-sign median locktime rate (1.102 G/s, n=4 completed + 1 censored at 115.14s, PQ-GPU-03 e2ea27fc)",
            measured["L88"],
        ),
        (
            "upstream_rtx5090_reference",
            fm.REPORTED_5090_RATE,
            "Reported upstream RTX 5090 locktime candidate rate (4.050 G/s, PQSB docs/opt-cuda.md)",
            None,
        ),
    ]

    budgets = (60.0, 7200.0)
    targets = (96.0, 128.0)

    scenarios: dict[str, Any] = {}
    for key, rate, label, provenance in rate_specs:
        rep = fm.build_report(
            rate,
            rate_label=None if provenance is None else label,
            budgets=budgets,
            targets=targets,
        )
        runnable_rows = [
            dict(r, rate_transfer_status="direct_same_family_measured_rate" if provenance else "upstream_reported_rate")
            for r in rep["profiles"]
            if r["family"] == "single_position_pins"
        ]
        announced_rows = [
            dict(
                r,
                rate_transfer_status="hypothetical_rate_transfer_unverified_layout",
                rate_transfer_warning=(
                    "Announced multi-position-pin source is absent at pinned commit 944bc932; "
                    "applying single-position locktime throughput is strictly hypothetical."
                ),
            )
            for r in rep["profiles"]
            if r["family"] == "multi_position_pins"
        ]

        # Compute explicit required selection advantage for 128-bit classical target at 60 s and 7200 s
        runnable_88 = next(r for r in runnable_rows if r["nominal_level_bits"] == 88)
        announced_88 = next(r for r in announced_rows if r["nominal_level_bits"] == 88)
        req_128: list[dict[str, Any]] = []
        for sec in budgets:
            screen_announced = fm.fixed_gap_screen(
                announced_88["effective_selection_gap_bits"], rate, sec, 128.0
            )
            screen_runnable = fm.fixed_gap_screen(
                runnable_88["effective_selection_gap_bits"], rate, sec, 128.0
            )
            req_128.append(
                {
                    "budget_seconds": sec,
                    "log2_trial_budget": round(screen_announced["log2_trial_budget"], 6),
                    "target_classical_bits": 128.0,
                    "required_selection_advantage_bits": round(
                        screen_announced["required_selection_advantage_bits"], 6
                    ),
                    "vs_released_single_position_l88": {
                        "anchor_id": runnable_88["id"],
                        "anchor_gap_bits": round(runnable_88["effective_selection_gap_bits"], 6),
                        "expected_one_hit_target_bits_at_fixed_gap": round(
                            screen_runnable["expected_one_hit_target_bits"], 6
                        ),
                        "additional_advantage_bits_required": round(
                            screen_runnable["additional_advantage_bits_required"], 6
                        ),
                    },
                    "vs_announced_multi_position_l88_hypothetical": {
                        "anchor_id": announced_88["id"],
                        "anchor_gap_bits": round(announced_88["effective_selection_gap_bits"], 6),
                        "expected_one_hit_target_bits_at_fixed_gap": round(
                            screen_announced["expected_one_hit_target_bits"], 6
                        ),
                        "additional_advantage_bits_required": round(
                            screen_announced["additional_advantage_bits_required"], 6
                        ),
                    },
                    "achievability_claim": "none — conditional arithmetic only; no valid Script layout or security proof exists for 128-bit SegWit pins",
                }
            )

        scenarios[key] = {
            "rate_candidates_per_second": rate,
            "rate_ghz_equivalent": round(rate / 1e9, 6),
            "rate_label": label,
            "measured_rate_provenance": provenance,
            "released_single_position_pins": runnable_rows,
            "announced_multi_position_pins_hypothetical": announced_rows,
            "fixed_gap_screens_128bit_classical": req_128,
            "all_fixed_gap_screens_pq04_compat": rep["fixed_gap_screens"],
        }

    # Explicit OP_RETURN rate contrast note (from Stage 1A PQ-GPU-04 CUDA worker)
    op_return_note = None
    pq04_summary_path = HERE / "receipts" / "pq04_cuda_transport" / "summary.json"
    if pq04_summary_path.exists():
        pq04 = json.loads(pq04_summary_path.read_text(encoding="utf-8"))
        b262 = next((r for r in pq04 if isinstance(r, dict) and r.get("batch_count") == 262144), None)
        if b262:
            op_return_rate = float(b262["persistent_candidates_per_host_second_median"])
            op_return_note = {
                "worker": "research/pq_gpu_04/persistent_nonce.cu (OP_RETURN 256-bit OS-random nonce)",
                "measured_batch_262144_persistent_cand_s": round(op_return_rate, 2),
                "ratio_vs_locktime_l80": round(measured["L80"]["rate_p50"] / op_return_rate, 2),
                "caveat": (
                    "OP_RETURN 256-bit nonces recompute hashOutputs every candidate and are NOT interchangeable "
                    "with BIP143 locktime-only search rates (1.335 G/s L80 / 1.102 G/s L88)."
                ),
            }

    return {
        "schema": "shz-pq-gpu-05/frontier-5080/v1",
        "kind": "cpu_mathematical_frontier_projection_separate_from_gpu_benchmarks",
        "baseline_commit": BASELINE_COMMIT,
        "upstream_pqsb_commit": fm.UPSTREAM_SHA,
        "scope_and_caveats": {
            "separation": "Released single-position-pin layouts and announced multi-position-pin layouts are reported in separate arrays.",
            "rate_transfer": "Applying RTX 5080 single-position locktime rates (1.335 G/s L80 or 1.102 G/s L88) to the announced multi-position layout is strictly hypothetical until multi-position source exists and is benchmarked.",
            "no_achievability_claim": "Required selection-advantage bits for a 128-bit classical target at 60 s and 7200 s are pure conditional arithmetic (A_req = 128 - log2(R * t)) with no claim that a Script-valid or secure construction exists.",
            "timing_basis": "Search-only projection; excludes setup, entropy generation, process/IPC overhead, host verification, and Bitcoin Core validation.",
            "censoring_note": "The L88 rate (1.102 G/s) is the median across 4 completed sm_120 runs (with 1 additional run right-censored at 115.14 s due to outer stage cap); L80 (1.335 G/s) is the median across 30/30 completed runs.",
        },
        "measured_rates_used": measured,
        "op_return_worker_rate_contrast": op_return_note,
        "scenarios": scenarios,
    }


def main() -> None:
    report = build_stage3_frontier()
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_JSON}")
    for key in ("rtx5080_segwit_l80_median", "rtx5080_segwit_l88_median", "upstream_rtx5090_reference"):
        sc = report["scenarios"][key]
        print(f"\n=== {key} ({sc['rate_ghz_equivalent']:.3f} G/s) ===")
        for item in sc["fixed_gap_screens_128bit_classical"]:
            print(
                f"  t={item['budget_seconds']:6.0f}s | log2(R*t)={item['log2_trial_budget']:6.2f} "
                f"| A_req(128b)={item['required_selection_advantage_bits']:6.2f} bits "
                f"| +delta vs single-pos L88={item['vs_released_single_position_l88']['additional_advantage_bits_required']:5.2f}b "
                f"| +delta vs announced L88(hyp)={item['vs_announced_multi_position_l88_hypothetical']['additional_advantage_bits_required']:5.2f}b"
            )


if __name__ == "__main__":
    main()
