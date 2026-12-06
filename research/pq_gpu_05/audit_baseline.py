#!/usr/bin/env python3
"""Audit PQ-GPU-03 baseline commit e2ea27fc348501a88d1254bd9007082a9b61a62c artifacts and statistics."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
from typing import Any

HERE = Path(__file__).resolve().parent
PQ03 = HERE.parent / "pq_gpu_03"
OUT = HERE / "receipts" / "baseline_audit.json"


def kaplan_meier(events: list[tuple[float, bool]]) -> dict[str, Any]:
    """Right-censored Kaplan-Meier survival estimate with small-sample caveat."""
    ordered = sorted(events, key=lambda x: (x[0], 0 if x[1] else 1))
    n_at_risk = len(ordered)
    surv = 1.0
    curve = []
    median_est = None
    for t, is_event in ordered:
        if is_event:
            surv *= (n_at_risk - 1) / n_at_risk
            if median_est is None and surv <= 0.5:
                median_est = t
        curve.append({"time_s": round(t, 4), "event": is_event, "n_at_risk": n_at_risk, "survival": round(surv, 6)})
        n_at_risk -= 1
    return {
        "n_total": len(ordered),
        "n_events": sum(1 for _, e in ordered if e),
        "n_censored": sum(1 for _, e in ordered if not e),
        "km_median_s": round(median_est, 4) if median_est is not None else None,
        "final_survival": round(surv, 6),
        "curve": curve,
        "caveat": "Small sample (n=5 total, 4 events, 1 right-censored); descriptive risk-set estimate only, not a tight population quantile.",
    }


def main() -> None:
    receipt = json.loads((PQ03 / "receipt.json").read_text())
    hash_checks = {}
    for rel, expected in sorted(receipt["artifacts_sha256"].items()):
        raw = (PQ03 / rel).read_bytes()
        got_lf = hashlib.sha256(raw).hexdigest()
        match_exact = got_lf == expected
        match_crlf = False
        if not match_exact and rel.endswith(".csv"):
            # Python csv.DictWriter writes CRLF by default; git checkout normalizes text files to LF.
            crlf_bytes = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            match_crlf = hashlib.sha256(crlf_bytes).hexdigest() == expected
        if not (match_exact or match_crlf):
            raise AssertionError(f"Hash mismatch for {rel}: got {got_lf}, expected {expected}")
        hash_checks[rel] = {
            "expected_sha256": expected,
            "checked_out_sha256": got_lf,
            "exact_match": match_exact,
            "crlf_normalized_match": match_crlf,
        }

    rows = [json.loads(ln) for ln in (PQ03 / "raw_runs.jsonl").read_text().splitlines() if ln.strip()]
    censored_rows = [r for r in rows if r.get("censored")]
    gpu_rows = [r for r in rows if r.get("device_kind") == "gpu"]
    temps = [r["telemetry"]["peak_temp_c"] for r in gpu_rows if r.get("telemetry") and r["telemetry"].get("peak_temp_c") is not None]

    cohorts = {}
    for label, scheme, level in [
        ("legacy_124", "legacy", 124),
        ("legacy_132", "legacy", 132),
        ("segwit_80", "segwit_pins", 80),
        ("segwit_88", "segwit_pins", 88),
    ]:
        grp = [
            r for r in rows
            if r["system"] == "espresso_pqsb"
            and r["scheme"] == scheme
            and int(r["level_bits"]) == level
            and r["build"] == "sm120"
            and r["run_kind"] in ("full_sign", "full_sign_attempt")
        ]
        comp = [r for r in grp if r.get("completed") and not r.get("censored")]
        cens = [r for r in grp if r.get("censored")]
        e2e = [r["timing_s"]["e2e_wall_s"] for r in comp]
        ov_frac = [r["timing_s"]["subprocess_overhead_s"] / r["timing_s"]["e2e_wall_s"] for r in comp]
        optimistic_net = [r["timing_s"]["e2e_wall_s"] - r["timing_s"]["subprocess_overhead_s"] for r in comp]
        entry = {
            "n_total": len(grp),
            "n_completed": len(comp),
            "n_censored": len(cens),
            "median_e2e_wall_s": round(statistics.median(e2e), 7),
            "median_subprocess_overhead_fraction": round(statistics.median(ov_frac), 6),
            "median_optimistic_e2e_minus_overhead_s": round(statistics.median(optimistic_net), 7),
            "median_search_wall_s": round(statistics.median([r["timing_s"]["search_wall_s"] for r in comp]), 7),
            "median_solver_s": round(statistics.median([r["timing_s"]["solver_s_total"] for r in comp]), 7),
            "censored_details": [
                {
                    "run_idx": r.get("run_idx"),
                    "timeout_cap_s": r.get("timeout_cap_s"),
                    "wall_s": r.get("wall_s"),
                    "solver_s": r["timing_s"]["solver_s_total"],
                    "tries_log2": r["trials"]["total_tries_log2"],
                }
                for r in cens
            ],
        }
        if cens:
            km_events = [(r["timing_s"]["e2e_wall_s"], True) for r in comp] + [(r["wall_s"], False) for r in cens]
            entry["kaplan_meier_e2e"] = kaplan_meier(km_events)
        cohorts[label] = entry

    all_censored = []
    for r in censored_rows:
        all_censored.append({
            "system": r["system"],
            "scheme": r["scheme"],
            "level_or_track": r.get("level_bits") or r.get("track"),
            "run_idx": r.get("run_idx", r.get("vault_idx")),
            "timeout_cap_s": r.get("timeout_cap_s", r.get("window_target_s")),
            "wall_s": r.get("wall_s"),
            "trials_log2": (r.get("trials", {}).get("total_tries_log2")
                            if "trials" in r else r.get("batches", {}).get("total_trials_log2")),
        })

    audit = {
        "schema": "shz-pq-gpu-05/baseline-audit/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_commit": "e2ea27fc348501a88d1254bd9007082a9b61a62c",
        "pq_gpu_04_commit": "de55fb041a0773b7f1ace3d148e19794d8401cb0",
        "counts": {
            "total_raw_rows": len(rows),
            "censored_rows": len(censored_rows),
            "gpu_rows": len(gpu_rows),
            "peak_temp_c_observed": max(temps) if temps else None,
        },
        "artifact_hash_checks": hash_checks,
        "cohorts_completed_descriptive": cohorts,
        "all_censored_runs": all_censored,
    }
    OUT.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n")
    print("Baseline audit OK:", json.dumps({k: v["median_e2e_wall_s"] for k, v in cohorts.items()}))


if __name__ == "__main__":
    main()
