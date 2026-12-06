#!/usr/bin/env python3
"""WP5: Resource, fee, capital-overhead, and security-profile operational audit
for LIGHTNINGER-PQSB-03 / JB-PQVM-05 native hybrid custody integration.

Reuses exact measured PQ-GPU-03 benchmarks (commit e2ea27fc348501a88d41254bd9007082a9b61a62c)
and JB-PQVM-04/05 native Bitcoin Core 31.1 geometry. Strictly separates:
  1. reduced_work_fixtures
  2. measured_real_length
  3. projections

Never claims end-to-end 124-bit security from a Stage-2 Level-124 terminal output
while Stage 1 uses the 63-bit classical research profile.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

PQ_GPU_03_COMMIT = "e2ea27fc348501a88d41254bd9007082a9b61a62c"
JB_PQVM_04_COMMIT = "a63ec2836182142522e5ea1b12ff392534a9e69a"
ESPRESSO_PQSB_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"

# Measured native JB-PQVM-04 / PQ-GPU-03 transaction virtual sizes (vB)
STAGE1_ASSERT_VB = 1_027
STAGE1_DISPROVE_VB = 1_266
STAGE1_CPFP_CHILD_VB = 154
STAGE1_ANCHOR_SATS = 240
STAGE1_TOTAL_VB = STAGE1_ASSERT_VB + STAGE1_DISPROVE_VB + STAGE1_CPFP_CHILD_VB  # 2,447 vB

STAGE2_SWEEP_FUNDING_VB = 10_189  # Carries 9,987-byte bare legacy scriptPubKey (miner-direct)
STAGE2_TERMINAL_SPEND_VB = 1_747  # Measured PQ-GPU-03 L124 median 6,988 WU / 1,747 vB
STAGE2_TOTAL_VB = STAGE2_SWEEP_FUNDING_VB + STAGE2_TERMINAL_SPEND_VB  # 11,936 vB

FEE_RATES_SAT_VB = (1, 3, 10, 25, 50)
MINER_DIRECT_MULTIPLIERS = (1.0, 1.5, 2.0)
FEE_DRAG_TARGETS_BPS = (10, 50, 100)  # 0.1%, 0.5%, 1.0%


def build_reduced_work_fixtures() -> list[dict[str, Any]]:
    """Reduced-work regtest fixtures used ONLY for functional Core 31.1 consensus
    replay, raw block validation, and custody state-machine testing."""
    return [
        {
            "category": "reduced_work_fixture",
            "id": "jb-pqvm-05-native-capture-reduced-cpu",
            "source_commit": JB_PQVM_04_COMMIT,
            "profile_label": "reduced_cpu_fixture",
            "difficulty_vector": "D=(59,59,59,59)",
            "reserve_sats": 300_000,
            "safe_holding_sats": 285_000,
            "anchor_sats": 240,
            "assert_fee_sats": 5_000,
            "disprove_fee_sats": 9_760,
            "recovery_debit_sats": 15_000,
            "sweep_fee_sats": 35_000,
            "terminal_custody_sats": 250_000,
            "captured_reserve_block_bytes": 495,
            "captured_safe_block_bytes": 5_225,
            "captured_terminal_block_bytes": 13_761,
            "core_consensus_verified": True,
            "full_cryptographic_strength": False,
            "notes": (
                "Reduced CPU fixture proves stock Core 31.1 script/witness/reorg "
                "mechanics only; it is NOT a full-strength signing demonstration."
            ),
        }
    ]


def build_measured_real_length() -> list[dict[str, Any]]:
    """Exact measured real-length benchmarks reused verbatim from PQ-GPU-03
    summary.csv (commit e2ea27fc348501a88d41254bd9007082a9b61a62c) on RTX 5080
    Laptop (sm_120) and Ryzen AI 9 365 (SHA-NI)."""
    return [
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L64",
            "device": "cpu_shani",
            "n_total": 3,
            "n_completed": 3,
            "n_censored": 0,
            "solver_s_p50": 0.0,
            "e2e_wall_s_p50": 0.0456,
            "e2e_wall_s_p90": 0.0644,
            "rate_p50": 19_660_800.0,
            "rate_unit": "locktime_tries/s",
            "peak_vram_mib": None,
            "mean_power_w": None,
            "mean_energy_j": None,
            "tx_weight_median": 4_241,
            "tx_vsize_median": 1_061,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L64",
            "device": "gpu_sm120",
            "n_total": 5,
            "n_completed": 5,
            "n_censored": 0,
            "solver_s_p50": 0.0,
            "e2e_wall_s_p50": 1.9124,
            "e2e_wall_s_p90": 2.4049,
            "rate_p50": 19_660_800.0,
            "rate_unit": "locktime_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 30.63,
            "mean_energy_j": 46.925,
            "tx_weight_median": 4_241,
            "tx_vsize_median": 1_061,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L80",
            "device": "gpu_sm120",
            "n_total": 30,
            "n_completed": 30,
            "n_censored": 0,
            "solver_s_p50": 1.81,
            "e2e_wall_s_p50": 4.0817,
            "e2e_wall_s_p90": 8.6897,
            "rate_p50": 1_334_646_782.7,
            "rate_unit": "locktime_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 75.82,
            "mean_energy_j": 401.465,
            "tx_weight_median": 4_239,
            "tx_vsize_median": 1_060,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L88",
            "device": "gpu_sm120",
            "n_total": 5,
            "n_completed": 4,
            "n_censored": 1,
            "solver_s_p50": 374.08,
            "e2e_wall_s_p50": 422.5294,
            "e2e_wall_s_p90": 602.5588,
            "censored_wall_s_sum": 115.14,
            "rate_p50": 1_102_315_508.0,
            "rate_unit": "locktime_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 96.39,
            "mean_energy_j": 34_645.231,
            "tx_weight_median": 4_239,
            "tx_vsize_median": 1_060,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L95",
            "device": "gpu_sm120",
            "n_total": 1,
            "n_completed": 0,
            "n_censored": 1,
            "solver_s_p50": None,
            "e2e_wall_s_p50": None,
            "e2e_wall_s_p90": None,
            "censored_wall_s_sum": 180.51,
            "rate_p50": None,
            "rate_unit": "locktime_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 95.31,
            "mean_energy_j": 17_198.184,
            "tx_weight_median": None,
            "tx_vsize_median": None,
            "core_consensus_verified": False,
            "notes": "Right-censored after 180.51s; see projection row for expected full solve.",
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L92",
            "device": "cpu_shani",
            "n_total": 3,
            "n_completed": 3,
            "n_censored": 0,
            "solver_s_p50": 0.06,
            "e2e_wall_s_p50": 0.1381,
            "e2e_wall_s_p90": 0.1767,
            "rate_p50": 18_179_600.0,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": None,
            "mean_power_w": None,
            "mean_energy_j": None,
            "tx_weight_median": 7_012,
            "tx_vsize_median": 1_753,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L108",
            "device": "gpu_sm120",
            "n_total": 5,
            "n_completed": 5,
            "n_censored": 0,
            "solver_s_p50": 0.66,
            "e2e_wall_s_p50": 2.2911,
            "e2e_wall_s_p90": 3.4399,
            "rate_p50": 1_217_447_614.3,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 64.76,
            "mean_energy_j": 161.235,
            "tx_weight_median": 7_004,
            "tx_vsize_median": 1_751,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L124",
            "device": "cpu_shani",
            "n_total": 2,
            "n_completed": 2,
            "n_censored": 0,
            "solver_s_p50": 37.2,
            "e2e_wall_s_p50": 37.3536,
            "e2e_wall_s_p90": 48.1065,
            "rate_p50": 34_203_031.7,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": None,
            "mean_power_w": None,
            "mean_energy_j": None,
            "tx_weight_median": 6_996,
            "tx_vsize_median": 1_749,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L124",
            "device": "gpu_sm120",
            "n_total": 30,
            "n_completed": 30,
            "n_censored": 0,
            "solver_s_p50": 1.185,
            "e2e_wall_s_p50": 3.4764,
            "e2e_wall_s_p90": 7.0049,
            "rate_p50": 1_221_278_936.4,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 74.78,
            "mean_energy_j": 324.986,
            "tx_weight_median": 6_988,
            "tx_vsize_median": 1_747,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L132",
            "device": "gpu_sm120",
            "n_total": 22,
            "n_completed": 22,
            "n_censored": 0,
            "solver_s_p50": 24.3,
            "e2e_wall_s_p50": 54.1864,
            "e2e_wall_s_p90": 119.419,
            "rate_p50": 1_215_129_600.8,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 77.83,
            "mean_energy_j": 5_425.968,
            "tx_weight_median": 6_984,
            "tx_vsize_median": 1_746,
            "core_consensus_verified": True,
        },
        {
            "category": "measured_real_length",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L140",
            "device": "gpu_sm120",
            "n_total": 1,
            "n_completed": 0,
            "n_censored": 1,
            "solver_s_p50": None,
            "e2e_wall_s_p50": None,
            "e2e_wall_s_p90": None,
            "censored_wall_s_sum": 900.09,
            "rate_p50": None,
            "rate_unit": "nonce_tries/s",
            "peak_vram_mib": 196.0,
            "mean_power_w": 88.33,
            "mean_energy_j": 79_403.955,
            "tx_weight_median": None,
            "tx_vsize_median": None,
            "core_consensus_verified": False,
            "notes": "Right-censored after 900.09s.",
        },
    ]


def build_projections() -> list[dict[str, Any]]:
    """Explicit projections derived from fixed-work throughput measurements in
    PQ-GPU-03; NEVER presented as completed full-spend timings."""
    return [
        {
            "category": "projection",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "legacy",
            "level": "L124",
            "device": "cpu_avx512",
            "projected_solver_s_p50": 147.76,
            "trials_mean_log2": 28.7122,
            "basis": "sum(Q_i / R_i) from measured mode7/mode8 throughput and exact expected tries",
        },
        {
            "category": "projection",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L95",
            "device": "gpu_sm120",
            "projected_solver_s_p50": 47_518.26,
            "projected_solver_hours_p50": round(47_518.26 / 3600.0, 2),
            "trials_mean_log2": 45.7877,
            "basis": "owner_tries / measured mode4_locktime rate (1.278 G/s)",
        },
        {
            "category": "projection",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "espresso_pqsb",
            "scheme": "segwit_pins",
            "level": "L95",
            "device": "cpu_shani",
            "projected_solver_s_p50": 3_692_847.59,
            "projected_solver_days_p50": round(3_692_847.59 / 86_400.0, 2),
            "trials_mean_log2": 45.7877,
            "basis": "owner_tries / measured mode4_locktime rate (16.45 M/s)",
        },
        {
            "category": "projection",
            "source_commit": PQ_GPU_03_COMMIT,
            "system": "fireblocks_pqb",
            "scheme": "pqb_v1",
            "level": "PQB-v1 (R5c)",
            "device": "gpu_sm120",
            "projected_wall_s_p50": 70_523.3,
            "projected_wall_s_mean": 86_122.8,
            "projected_wall_hours_mean": 23.92,
            "trials_mean_log2": 47.198,
            "basis": "20,000 Monte Carlo draws over measured pin/round0/round1 GPU throughput",
        },
    ]


def build_fee_and_capital_overhead() -> list[dict[str, Any]]:
    """Compute Stage 1 standard-relay recovery vs Stage 2 asynchronous
    miner-direct sweep fees and minimum economic reserve thresholds."""
    rows: list[dict[str, Any]] = []
    for rate in FEE_RATES_SAT_VB:
        stage1_fee_sats = STAGE1_TOTAL_VB * rate + STAGE1_ANCHOR_SATS
        for mult in MINER_DIRECT_MULTIPLIERS:
            stage2_eff_rate = rate * mult
            stage2_sweep_fee_sats = int(math.ceil(STAGE2_SWEEP_FUNDING_VB * stage2_eff_rate))
            stage2_spend_fee_sats = int(math.ceil(STAGE2_TERMINAL_SPEND_VB * rate))
            stage2_total_fee_sats = stage2_sweep_fee_sats + stage2_spend_fee_sats
            combined_fee_sats = stage1_fee_sats + stage2_total_fee_sats
            min_reserve_by_drag_bps = {
                f"max_drag_{bps}bps": int(math.ceil(combined_fee_sats * 10_000 / bps))
                for bps in FEE_DRAG_TARGETS_BPS
            }
            rows.append(
                {
                    "fee_rate_sat_vb": rate,
                    "miner_direct_multiplier": mult,
                    "stage1_standard_relay_vb": STAGE1_TOTAL_VB,
                    "stage1_anchor_sats": STAGE1_ANCHOR_SATS,
                    "stage1_total_cost_sats": stage1_fee_sats,
                    "stage2_sweep_vb": STAGE2_SWEEP_FUNDING_VB,
                    "stage2_terminal_spend_vb": STAGE2_TERMINAL_SPEND_VB,
                    "stage2_total_vb": STAGE2_TOTAL_VB,
                    "stage2_total_cost_sats": stage2_total_fee_sats,
                    "combined_two_stage_cost_sats": combined_fee_sats,
                    "stage2_to_stage1_cost_ratio": round(
                        stage2_total_fee_sats / stage1_fee_sats, 3
                    ),
                    "min_reserve_sats": min_reserve_by_drag_bps,
                }
            )
    return rows


def build_security_and_scope_audit() -> dict[str, Any]:
    """Explicit weakest-link security accounting and research-scope boundaries."""
    stage1_classical_bits = 63
    stage2_classical_bits = 124
    stage2_grover_bits = 62
    end_to_end_classical_upper_bound_bits = min(stage1_classical_bits, stage2_classical_bits)
    return {
        "stage1_profile": {
            "name": "standard_relay_p2wsh_research_profile",
            "classical_bits": stage1_classical_bits,
            "relay_policy": "Bitcoin Core 31.1 standard relay (-acceptnonstdtxn=0)",
            "role": "Urgent dispute recovery & safe holding (285,000 sats fixture)",
        },
        "stage2_terminal_profile": {
            "name": "legacy_bare_espresso_level124_research_profile",
            "classical_bits": stage2_classical_bits,
            "grover_bits": stage2_grover_bits,
            "relay_policy": "Nonstandard bare legacy scriptPubKey (~9,987 B); requires miner-direct submission",
            "role": "Asynchronous terminal holding vault",
        },
        "end_to_end_classical_upper_bound_bits": end_to_end_classical_upper_bound_bits,
        "end_to_end_claims_124_bit_security": False,
        "security_honesty_note": (
            "End-to-end security is upper-bounded by min(stage1=63, stage2=124) = 63 bits "
            "classical during the Stage 1 exposure window; terminal Level-124 output strength "
            "does NOT elevate Stage 1 to 124-bit security."
        ),
        "research_scope_boundaries": {
            "stock_bitcoin_consensus_only": True,
            "production_custody_enabled": False,
            "binohash_symmetry_result_is_construction_specific": True,
            "general_keyless_impossibility_established": False,
            "combinatorial_coverage_proves_distributed_pqsb_security": False,
            "combinatorial_coverage_proves_setup_deletion": False,
        },
    }


def generate_audit_report() -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": "shz-pqsb-03-operational-audit-v1",
        "pinned_sources": {
            "pq_gpu_03_commit": PQ_GPU_03_COMMIT,
            "jb_pqvm_04_commit": JB_PQVM_04_COMMIT,
            "espresso_pqsb_commit": ESPRESSO_PQSB_COMMIT,
        },
        "geometry_vb": {
            "stage1_assert_vb": STAGE1_ASSERT_VB,
            "stage1_disprove_vb": STAGE1_DISPROVE_VB,
            "stage1_cpfp_child_vb": STAGE1_CPFP_CHILD_VB,
            "stage1_anchor_sats": STAGE1_ANCHOR_SATS,
            "stage1_total_vb": STAGE1_TOTAL_VB,
            "stage2_sweep_funding_vb": STAGE2_SWEEP_FUNDING_VB,
            "stage2_terminal_spend_vb": STAGE2_TERMINAL_SPEND_VB,
            "stage2_total_vb": STAGE2_TOTAL_VB,
            "stage2_to_stage1_vb_ratio": round(STAGE2_TOTAL_VB / STAGE1_TOTAL_VB, 3),
        },
        "reduced_work_fixtures": build_reduced_work_fixtures(),
        "measured_real_length": build_measured_real_length(),
        "projections": build_projections(),
        "fee_and_capital_overhead": build_fee_and_capital_overhead(),
        "security_and_scope_audit": build_security_and_scope_audit(),
    }
    return report


def main(argv: list[str]) -> int:
    report = generate_audit_report()
    encoded = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if len(argv) > 1:
        out_path = Path(argv[1])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(encoded, encoding="utf-8", newline="\n")
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        print(f"Wrote {out_path} ({len(encoded)} bytes, sha256={digest})")
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
