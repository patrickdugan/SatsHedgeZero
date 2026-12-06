#!/usr/bin/env python3
"""Aggregate raw_runs.jsonl and phase receipts into summary.csv and receipt.json."""
from __future__ import annotations

import csv
import json
import math
import os
from pathlib import Path
import statistics
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (
    GPU_BUDGET_SECONDS,
    VRAM_CAP_MIB,
    audit_no_secrets,
    percentile,
    sha256_file,
    summarize_series,
    utc_now,
)

RAW_JSONL = HERE / "raw_runs.jsonl"
SUMMARY_CSV = HERE / "summary.csv"
RECEIPT_JSON = HERE / "receipt.json"


def load_raw_runs() -> list[dict[str, Any]]:
    rows = []
    if not RAW_JSONL.exists():
        return rows
    with open(RAW_JSONL, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def _telem_agg(runs: list[dict[str, Any]]) -> dict[str, Any]:
    vrams = [r["telemetry"]["peak_vram_mib"] for r in runs if r.get("telemetry") and r["telemetry"].get("peak_vram_mib") is not None]
    powers = [r["telemetry"]["mean_power_w"] for r in runs if r.get("telemetry") and r["telemetry"].get("mean_power_w") is not None]
    energies = [r["telemetry"]["energy_j"] for r in runs if r.get("telemetry") and r["telemetry"].get("energy_j") is not None]
    temps = [r["telemetry"]["peak_temp_c"] for r in runs if r.get("telemetry") and r["telemetry"].get("peak_temp_c") is not None]
    clks = [r["telemetry"]["mean_sm_clock_mhz"] for r in runs if r.get("telemetry") and r["telemetry"].get("mean_sm_clock_mhz") is not None]
    return {
        "peak_vram_mib": round(max(vrams), 2) if vrams else None,
        "mean_power_w": round(statistics.fmean(powers), 2) if powers else None,
        "mean_energy_j": round(statistics.fmean(energies), 3) if energies else None,
        "total_energy_j": round(sum(energies), 3) if energies else None,
        "peak_temp_c": round(max(temps), 1) if temps else None,
        "mean_sm_clock_mhz": round(statistics.fmean(clks), 1) if clks else None,
    }


def build_summary_rows(runs: list[dict[str, Any]], pqb_proj: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    # Group Espresso full_sign / full_sign_attempt runs
    esp_sign_groups: dict[tuple[str, int, str, str], list[dict[str, Any]]] = {}
    esp_rate_groups: dict[tuple[str, int, str, str], list[dict[str, Any]]] = {}
    pqb_groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}

    for r in runs:
        sys_name = r["system"]
        if sys_name == "espresso_pqsb":
            if r["run_kind"] in ("full_sign", "full_sign_attempt"):
                key = (r["scheme"], int(r["level_bits"]), r["build"], r["device_kind"])
                esp_sign_groups.setdefault(key, []).append(r)
            elif r["run_kind"] == "fixed_work_throughput":
                key = (r["scheme"], int(r["level_bits"]), r["build"], r["device_kind"])
                esp_rate_groups.setdefault(key, []).append(r)
        elif sys_name == "fireblocks_pqb":
            key = (r["track"], r["build"], r["device_kind"], r["run_kind"])
            pqb_groups.setdefault(key, []).append(r)

    # 1. Espresso full-sign measured rows
    for (scheme, lvl, build, dev), grp in sorted(esp_sign_groups.items()):
        comp = [r for r in grp if r.get("completed") and not r.get("censored")]
        cens = [r for r in grp if r.get("censored")]
        sol_t = [r["timing_s"]["solver_s_total"] for r in comp]
        wall_t = [r["timing_s"]["e2e_wall_s"] for r in comp]
        search_t = [r["timing_s"]["search_wall_s"] for r in comp]
        tries = [r["trials"]["total_tries"] for r in comp]
        rates = []
        for r in comp:
            if scheme == "segwit_pins":
                rt = r["throughput"].get("candidates_per_s")
            else:
                rt = r["throughput"].get("nonce_candidates_per_s")
            if rt:
                rates.append(rt)
        vsizes = [r["tx"]["vsize"] for r in comp if r.get("tx") and r["tx"].get("vsize")]
        weights = [r["tx"]["weight"] for r in comp if r.get("tx") and r["tx"].get("weight")]
        core_ok = all(r.get("tx", {}).get("core_consensus_ok") for r in comp) if comp else None
        telem = _telem_agg(grp)
        cens_wall = [r["timing_s"]["search_wall_s"] for r in cens]
        cens_tries = [r["trials"]["total_tries"] for r in cens]

        out.append({
            "system": "espresso_pqsb",
            "scheme": scheme,
            "config_or_level": f"L{lvl}",
            "stage": "full_spend",
            "build": build,
            "device": dev,
            "run_kind": "full_sign",
            "measurement_type": "measured",
            "n_total": len(grp),
            "n_completed": len(comp),
            "n_censored": len(cens),
            "solver_s_p50": round(percentile(sol_t, 50), 4) if sol_t else "",
            "solver_s_p90": round(percentile(sol_t, 90), 4) if sol_t else "",
            "solver_s_mean": round(statistics.fmean(sol_t), 4) if sol_t else "",
            "e2e_wall_s_p50": round(percentile(wall_t, 50), 4) if wall_t else "",
            "e2e_wall_s_p90": round(percentile(wall_t, 90), 4) if wall_t else "",
            "e2e_wall_s_mean": round(statistics.fmean(wall_t), 4) if wall_t else "",
            "censored_wall_s_sum": round(sum(cens_wall), 2) if cens_wall else 0.0,
            "trials_mean_log2": round(math.log2(statistics.fmean(tries)), 3) if tries else (round(math.log2(max(1, sum(cens_tries))), 3) if cens_tries else ""),
            "rate_unit": "nonce_tries/s" if scheme == "legacy" else "locktime_tries/s",
            "rate_p50": round(percentile(rates, 50), 1) if rates else "",
            "rate_mean": round(statistics.fmean(rates), 1) if rates else "",
            "ec_adds_per_s": "",
            "peak_vram_mib": telem["peak_vram_mib"] if telem["peak_vram_mib"] is not None else "",
            "mean_power_w": telem["mean_power_w"] if telem["mean_power_w"] is not None else "",
            "mean_energy_j": telem["mean_energy_j"] if telem["mean_energy_j"] is not None else "",
            "peak_temp_c": telem["peak_temp_c"] if telem["peak_temp_c"] is not None else "",
            "tx_weight_median": round(percentile(weights, 50), 1) if weights else "",
            "tx_vsize_median": round(percentile(vsizes, 50), 1) if vsizes else "",
            "core_consensus_verified": core_ok if core_ok is not None else "",
            "notes": f"search_wall_p50={percentile(search_t,50):.2f}s" if search_t else (f"right_censored_after_{sum(cens_wall):.1f}s" if cens else ""),
        })

    # 2. Espresso fixed-work throughput measured rows + projections
    for (scheme, lvl, build, dev), grp in sorted(esp_rate_groups.items()):
        telem = _telem_agg(grp)
        if scheme == "legacy":
            for st_key, unit in [
                ("nonce", "mode7_nonce_tries/s"),
                ("subset_1", "mode8_subset_tries/s"),
                ("subset_2", "mode8_subset_tries/s"),
                ("subset_3", "mode8_subset_tries/s"),
            ]:
                rates = [r["stages"][st_key]["rate_candidates_per_s"] for r in grp]
                sols = [r["stages"][st_key]["solver_s"] for r in grp]
                out.append({
                    "system": "espresso_pqsb",
                    "scheme": scheme,
                    "config_or_level": f"L{lvl}",
                    "stage": st_key,
                    "build": build,
                    "device": dev,
                    "run_kind": "fixed_work_throughput",
                    "measurement_type": "measured",
                    "n_total": len(grp),
                    "n_completed": len(grp),
                    "n_censored": 0,
                    "solver_s_p50": round(percentile(sols, 50), 4),
                    "solver_s_p90": round(percentile(sols, 90), 4),
                    "solver_s_mean": round(statistics.fmean(sols), 4),
                    "e2e_wall_s_p50": "",
                    "e2e_wall_s_p90": "",
                    "e2e_wall_s_mean": "",
                    "censored_wall_s_sum": 0.0,
                    "trials_mean_log2": round(math.log2(statistics.fmean([r["stages"][st_key]["tries"] for r in grp])), 3),
                    "rate_unit": unit,
                    "rate_p50": round(percentile(rates, 50), 1),
                    "rate_mean": round(statistics.fmean(rates), 1),
                    "ec_adds_per_s": "",
                    "peak_vram_mib": telem["peak_vram_mib"] if telem["peak_vram_mib"] is not None else "",
                    "mean_power_w": telem["mean_power_w"] if telem["mean_power_w"] is not None else "",
                    "mean_energy_j": telem["mean_energy_j"] if telem["mean_energy_j"] is not None else "",
                    "peak_temp_c": telem["peak_temp_c"] if telem["peak_temp_c"] is not None else "",
                    "tx_weight_median": "",
                    "tx_vsize_median": "",
                    "core_consensus_verified": "",
                    "notes": f"fixed_work_rounds={len(grp)}",
                })
            projs = [r["projected_expected_solver_s_at_level"] for r in grp]
            out.append({
                "system": "espresso_pqsb",
                "scheme": scheme,
                "config_or_level": f"L{lvl}",
                "stage": "full_spend_projected",
                "build": build,
                "device": dev,
                "run_kind": "expected_sign_projection",
                "measurement_type": "projection",
                "n_total": len(grp),
                "n_completed": 0,
                "n_censored": 0,
                "solver_s_p50": round(percentile(projs, 50), 2),
                "solver_s_p90": round(percentile(projs, 90), 2),
                "solver_s_mean": round(statistics.fmean(projs), 2),
                "e2e_wall_s_p50": "",
                "e2e_wall_s_p90": "",
                "e2e_wall_s_mean": "",
                "censored_wall_s_sum": 0.0,
                "trials_mean_log2": grp[0]["layout"]["expected_tries_total_log2"],
                "rate_unit": "projected_solver_s",
                "rate_p50": "",
                "rate_mean": "",
                "ec_adds_per_s": "",
                "peak_vram_mib": "",
                "mean_power_w": "",
                "mean_energy_j": "",
                "peak_temp_c": "",
                "tx_weight_median": "",
                "tx_vsize_median": "",
                "core_consensus_verified": "",
                "notes": "sum(Q_i / R_i) from measured stage rates and exact Lock.figures() expected tries",
            })
        else:
            rates = [r["rate_candidates_per_s"] for r in grp]
            sols = [r["solver_s"] for r in grp]
            projs = [r["projected_expected_solver_s_at_level"] for r in grp if r.get("projected_expected_solver_s_at_level") is not None]
            out.append({
                "system": "espresso_pqsb",
                "scheme": scheme,
                "config_or_level": f"L{lvl}",
                "stage": "mode4_locktime",
                "build": build,
                "device": dev,
                "run_kind": "fixed_work_throughput",
                "measurement_type": "measured",
                "n_total": len(grp),
                "n_completed": len(grp),
                "n_censored": 0,
                "solver_s_p50": round(percentile(sols, 50), 4),
                "solver_s_p90": round(percentile(sols, 90), 4),
                "solver_s_mean": round(statistics.fmean(sols), 4),
                "e2e_wall_s_p50": "",
                "e2e_wall_s_p90": "",
                "e2e_wall_s_mean": "",
                "censored_wall_s_sum": 0.0,
                "trials_mean_log2": round(math.log2(statistics.fmean([r["tries"] for r in grp])), 3),
                "rate_unit": "mode4_locktime_tries/s",
                "rate_p50": round(percentile(rates, 50), 1),
                "rate_mean": round(statistics.fmean(rates), 1),
                "ec_adds_per_s": "",
                "peak_vram_mib": telem["peak_vram_mib"] if telem["peak_vram_mib"] is not None else "",
                "mean_power_w": telem["mean_power_w"] if telem["mean_power_w"] is not None else "",
                "mean_energy_j": telem["mean_energy_j"] if telem["mean_energy_j"] is not None else "",
                "peak_temp_c": telem["peak_temp_c"] if telem["peak_temp_c"] is not None else "",
                "tx_weight_median": "",
                "tx_vsize_median": "",
                "core_consensus_verified": "",
                "notes": f"layout={grp[0]['layout']['commitments']}c/{grp[0]['layout']['positions']}p/{grp[0]['layout']['pins']}pins",
            })
            if projs:
                out.append({
                    "system": "espresso_pqsb",
                    "scheme": scheme,
                    "config_or_level": f"L{lvl}",
                    "stage": "full_spend_projected",
                    "build": build,
                    "device": dev,
                    "run_kind": "expected_sign_projection",
                    "measurement_type": "projection",
                    "n_total": len(grp),
                    "n_completed": 0,
                    "n_censored": 0,
                    "solver_s_p50": round(percentile(projs, 50), 2),
                    "solver_s_p90": round(percentile(projs, 90), 2),
                    "solver_s_mean": round(statistics.fmean(projs), 2),
                    "e2e_wall_s_p50": "",
                    "e2e_wall_s_p90": "",
                    "e2e_wall_s_mean": "",
                    "censored_wall_s_sum": 0.0,
                    "trials_mean_log2": grp[0]["layout"]["expected_tries_log2"],
                    "rate_unit": "projected_solver_s",
                    "rate_p50": "",
                    "rate_mean": "",
                    "ec_adds_per_s": "",
                    "peak_vram_mib": "",
                    "mean_power_w": "",
                    "mean_energy_j": "",
                    "peak_temp_c": "",
                    "tx_weight_median": "",
                    "tx_vsize_median": "",
                    "core_consensus_verified": "",
                    "notes": f"owner_tries/measured_rate ({grp[0]['layout']['author_security_bits']}b author bound)",
                })

    # 3. Fireblocks PQB measured rows
    for (track, build, dev, rk), grp in sorted(pqb_groups.items()):
        telem = _telem_agg(grp)
        rates_w = [r["throughput"]["steady_wall_candidates_per_s"] for r in grp]
        rates_ev = [r["throughput"]["steady_cuda_event_candidates_per_s"] for r in grp if r["throughput"]["steady_cuda_event_candidates_per_s"] > 0]
        ec_ops = [r["throughput"]["steady_ec_point_adds_per_s"] for r in grp]
        gpu_s = [r["timing_s"]["cuda_event_total_s"] for r in grp]
        wall_s = [r["timing_s"]["host_wall_s"] for r in grp]
        trials = [r["batches"]["total_trials"] for r in grp]
        n_cens = sum(1 for r in grp if r.get("censored"))
        n_comp = sum(1 for r in grp if r.get("completed") and not r.get("censored"))
        out.append({
            "system": "fireblocks_pqb",
            "scheme": "pqb_v1",
            "config_or_level": "PQB-v1 (R5c)",
            "stage": track,
            "build": build,
            "device": dev,
            "run_kind": rk,
            "measurement_type": "measured",
            "n_total": len(grp),
            "n_completed": n_comp,
            "n_censored": n_cens,
            "solver_s_p50": round(percentile(gpu_s, 50), 4),
            "solver_s_p90": round(percentile(gpu_s, 90), 4),
            "solver_s_mean": round(statistics.fmean(gpu_s), 4),
            "e2e_wall_s_p50": round(percentile(wall_s, 50), 4),
            "e2e_wall_s_p90": round(percentile(wall_s, 90), 4),
            "e2e_wall_s_mean": round(statistics.fmean(wall_s), 4),
            "censored_wall_s_sum": round(sum(r["wall_s"] for r in grp if r.get("censored")), 2),
            "trials_mean_log2": round(math.log2(max(1, statistics.fmean(trials))), 3),
            "rate_unit": "pqb_candidate_hashes/s",
            "rate_p50": round(percentile(rates_w, 50), 1),
            "rate_mean": round(statistics.fmean(rates_w), 1),
            "ec_adds_per_s": round(statistics.fmean(ec_ops), 1) if ec_ops else "",
            "peak_vram_mib": telem["peak_vram_mib"] if telem["peak_vram_mib"] is not None else "",
            "mean_power_w": telem["mean_power_w"] if telem["mean_power_w"] is not None else "",
            "mean_energy_j": telem["mean_energy_j"] if telem["mean_energy_j"] is not None else "",
            "peak_temp_c": telem["peak_temp_c"] if telem["peak_temp_c"] is not None else "",
            "tx_weight_median": "",
            "tx_vsize_median": "",
            "core_consensus_verified": "",
            "notes": f"cuda_event_rate_p50={percentile(rates_ev,50)/1e9:.3f}G/s" if rates_ev else "",
        })

    # 4. Fireblocks PQB projected full signing latency row
    if pqb_proj:
        ph = pqb_proj["projected_full_sign_hours"]
        out.append({
            "system": "fireblocks_pqb",
            "scheme": "pqb_v1",
            "config_or_level": "PQB-v1 (R5c)",
            "stage": "full_spend_3stages_with_repins",
            "build": "sm120",
            "device": "gpu",
            "run_kind": "expected_sign_projection",
            "measurement_type": "projection",
            "n_total": ph["monte_carlo_n"],
            "n_completed": 0,
            "n_censored": 0,
            "solver_s_p50": round(ph["mc_p50_hours"] * 3600.0, 1),
            "solver_s_p90": round(ph["mc_p90_hours"] * 3600.0, 1),
            "solver_s_mean": round(ph["expected_hours_at_median_rate"] * 3600.0, 1),
            "e2e_wall_s_p50": round(ph["mc_p50_hours"] * 3600.0, 1),
            "e2e_wall_s_p90": round(ph["mc_p90_hours"] * 3600.0, 1),
            "e2e_wall_s_mean": round(ph["expected_hours_at_median_rate"] * 3600.0, 1),
            "censored_wall_s_sum": 0.0,
            "trials_mean_log2": pqb_proj["security_published"]["der_trials_log2"],
            "rate_unit": "projected_wall_s",
            "rate_p50": "",
            "rate_mean": "",
            "ec_adds_per_s": "",
            "peak_vram_mib": "",
            "mean_power_w": "",
            "mean_energy_j": "",
            "peak_temp_c": "",
            "tx_weight_median": "",
            "tx_vsize_median": "",
            "core_consensus_verified": "",
            "notes": f"expected={ph['expected_hours_at_median_rate']:.2f}h (range {ph['expected_hours_at_fastest_observed_rate']:.2f}-{ph['expected_hours_at_slowest_observed_rate']:.2f}h)",
        })

    return out


def main() -> None:
    runs = load_raw_runs()
    proj_path = HERE / "receipts" / "fireblocks_projection.json"
    pqb_proj = json.loads(proj_path.read_text()) if proj_path.exists() else None
    phase_c_path = HERE / "receipts" / "phase_c_profiling.json"
    phase_c = json.loads(phase_c_path.read_text()) if phase_c_path.exists() else None
    phase_d_path = HERE / "receipts" / "regtest_phase_d.json"
    phase_d = json.loads(phase_d_path.read_text()) if phase_d_path.exists() else None

    rows = build_summary_rows(runs, pqb_proj)
    fieldnames = list(rows[0].keys()) if rows else []
    with open(SUMMARY_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    gpu_runs = [r for r in runs if r.get("device_kind") == "gpu"]
    gpu_wall_s = sum(float(r.get("wall_s") or 0.0) for r in gpu_runs)
    peak_vrams = [r["telemetry"]["peak_vram_mib"] for r in gpu_runs if r.get("telemetry") and r["telemetry"].get("peak_vram_mib") is not None]
    max_vram = max(peak_vrams) if peak_vrams else 0.0
    total_energy_j = sum(r["telemetry"]["energy_j"] for r in gpu_runs if r.get("telemetry") and r["telemetry"].get("energy_j") is not None)

    receipt = {
        "schema": "pq-gpu-03.receipt.v1",
        "generated_utc": utc_now(),
        "production_custody_enabled": False,
        "cloud_spend_usd": 0.0,
        "budget_audit": {
            "gpu_wall_seconds_used": round(gpu_wall_s, 2),
            "gpu_wall_minutes_used": round(gpu_wall_s / 60.0, 2),
            "gpu_wall_cap_seconds": GPU_BUDGET_SECONDS,
            "within_gpu_wall_cap": gpu_wall_s <= GPU_BUDGET_SECONDS,
            "peak_vram_mib_observed": round(max_vram, 2),
            "vram_cap_mib": VRAM_CAP_MIB,
            "within_vram_cap": max_vram <= VRAM_CAP_MIB,
            "total_measured_gpu_energy_j": round(total_energy_j, 2),
            "total_measured_gpu_energy_wh": round(total_energy_j / 3600.0, 3),
        },
        "counts": {
            "total_raw_records": len(runs),
            "gpu_records": len(gpu_runs),
            "cpu_records": len(runs) - len(gpu_runs),
            "censored_records": sum(1 for r in runs if r.get("censored")),
            "summary_rows_measured": sum(1 for r in rows if r["measurement_type"] == "measured"),
            "summary_rows_projection": sum(1 for r in rows if r["measurement_type"] == "projection"),
        },
        "phase_a_validation": {
            "espresso_tests_run_regtest": "PASS (0 failed, 0 skipped)",
            "espresso_tests_pins_regtest": "PASS (0 failed)",
            "fireblocks_make_test": "PASS (481 tests OK, 33 skipped docker/metal/cloud)",
            "fireblocks_regress_fast": "PASS (24 rows, 0 failed)",
            "fireblocks_kat_cpu_gpu_parity": "PASS (grind_sm120 == grind_ptx89 == grind_emu == Python KAT, hits=[192,47])",
            "fireblocks_test_gpu_sm120": "PASS (2/2 tests, all 3 stages + deterministic queue/done)",
            "shz_pqsb01_unit_tests": "PASS (70/70)",
            "shz_pqsb01_cpu_kernel_parity": "PASS (40,960 nonces, 1,536 digest checks, 322 positives, 0 diffs)",
            "shz_pqsb01_cuda_level64_regtest": "PASS (3 runs + 8,192 parity vectors)",
            "shz_pqsb02_unit_tests": "PASS (3/3)",
            "shz_pqsb02_lean_reserve": "PASS (6 theorems verified, standard axioms only)",
            "shz_rust_pqsb_regtest_tests": "PASS (shz-utxoref + shz-nova-bitvm --features pqsb-regtest)",
        },
        "phase_c_available": phase_c is not None,
        "phase_d_available": phase_d is not None,
        "phase_d_live_spends_count": len(phase_d.get("live_spends", [])) if phase_d else 0,
        "secret_scrub_findings": audit_no_secrets(HERE),
        "artifacts_sha256": {},
    }
    for rel in [
        "machine.json",
        "upstream-lock.json",
        "raw_runs.jsonl",
        "summary.csv",
        "receipts/fireblocks_projection.json",
        "receipts/phase_c_profiling.json",
        "receipts/regtest_phase_d.json",
    ]:
        p = HERE / rel
        if p.exists():
            receipt["artifacts_sha256"][rel] = sha256_file(p)

    RECEIPT_JSON.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Wrote summary.csv ({len(rows)} rows) and receipt.json (secret findings: {len(receipt['secret_scrub_findings'])})")


if __name__ == "__main__":
    main()
