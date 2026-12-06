#!/usr/bin/env python3
"""Phase B local CUDA benchmark & projection suite for fireblocks-labs/pqb (PQB-v1)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PQB_SRC = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb/pqb/src"))
sys.path.insert(0, str(PQB_SRC))

from common import (
    GPU_BUDGET_SECONDS,
    GpuTelemetrySampler,
    append_jsonl,
    gpu_budget_used_seconds,
    percentile,
    summarize_series,
    utc_now,
)
from pqb import fleet, gpu as pqb_gpu, gpus as pqb_gpus, grind as pqb_grind, oracle as pqb_oracle
from pqb.lock import Lock
from pqb.spend import Spend

BUILDS = Path(os.path.expanduser("~/pq-gpu-03/builds/pqb"))
GRIND_SM120 = str(BUILDS / "grind_sm120")
GRIND_PTX89 = str(BUILDS / "grind_ptx89")
GRIND_EMU = str(BUILDS / "grind_emu")
RAW_JSONL = HERE / "raw_runs.jsonl"
PROJECTION_PATH = HERE / "receipts" / "fireblocks_projection.json"
FIXTURE_PATH = HERE / "fixtures" / "fireblocks_spend.json"

# Exact EC point additions per z-block from grinder/grind.cu:
# - comb(): 16 windows of 16 bits => 15*(65535/65536) ~= 15 Jacobian mixed additions (gej_add_ge)
# - ec_menu(): K * npts affine point additions (sharing 1/(x_C - x_W) across +-R pairs)
# Plus 2 Montgomery batch inversions per ZB=4 z-blocks (0.5 fe_inv_sg / z-block).
EC_COMB_ADDS_PER_Z = 15.0 * (65535.0 / 65536.0)


def _fresh_vault_and_packets(salt: bytes) -> tuple[Lock, list[dict[str, Any]], str]:
    """Create a fresh synthetic PQB-v1 vault and its 3 unmodified stage packets (no real funds)."""
    from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut

    seed = hashlib.sha256(b"SHZ/PQ-GPU-03/pqb-synthetic-seed/" + salt).digest()
    lock = Lock.new("PQB", seed=seed)
    tx = CTransaction()
    tx.version = 2
    prev_txid = int.from_bytes(hashlib.sha256(b"SHZ/PQ-GPU-03/pqb-prev/" + salt).digest(), "big")
    tx.vin.append(CTxIn(COutPoint(prev_txid, 0), b"", 0xFFFFFFFF))
    dest_h20 = hashlib.sha256(b"SHZ/PQ-GPU-03/pqb-dest/" + salt).digest()[:20]
    tx.vout.append(CTxOut(90_000, b"\x00\x14" + dest_h20))
    tx.wit.vtxinwit = [CTxInWitness()]
    tx_hex = tx.serialize().hex()
    rng = random.Random(int.from_bytes(hashlib.sha256(b"SHZ/PQ-GPU-03/pqb-rng/" + salt).digest()[:8], "big"))
    pin_nonce = rng.randrange(pqb_grind.PIN_NONCE_SPACE)
    prior_sel = sorted(rng.sample(range(109), 8))
    packets = pqb_grind.packets_for_lock(lock, tx_hex, pin_nonce=pin_nonce, prior_selections=[prior_sel])
    return lock, packets, tx_hex


def _parse_grinder_stdout(stdout: str) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any], dict[str, Any] | None]:
    setup: dict[str, Any] = {}
    batches: list[dict[str, Any]] = []
    done: dict[str, Any] = {}
    space: dict[str, Any] | None = None
    for ln in stdout.splitlines():
        if ln.startswith("@setup"):
            setup = json.loads(ln[len("@setup") :])
        elif ln.startswith("@batch"):
            batches.append(json.loads(ln[len("@batch") :]))
        elif ln.startswith("@done"):
            done = json.loads(ln[len("@done") :])
        elif ln.startswith("@space"):
            space = json.loads(ln[len("@space") :])
    return setup, batches, done, space


def run_stage_window(
    exe: str,
    build_label: str,
    device_kind: str,
    vault_idx: int,
    packet: dict[str, Any],
    seconds: int,
    use_queue: bool = False,
    run_kind: str = "fixed_work_throughput",
    verify_hits_sample: int = 64,
) -> dict[str, Any]:
    """Run one PQB stage (`pin`, `round0`, or `round1`) for `seconds` and collect full metrics."""
    t_prep0 = time.perf_counter()
    prob = pqb_gpu.problem_from_packet(packet)
    track = prob["track"]
    tpn = int(packet["tries_per_nonce"])
    k_menu = int(prob["K"])
    npts = int(prob["npts"])
    nenc = int(prob["nenc"])
    ec_adds_per_z = EC_COMB_ADDS_PER_Z + float(k_menu * npts)
    # SHA-256 compressions inside ec_menu per z-block:
    # e=0 (compressed 33B): 1 block; e=1 (uncompressed 65B): 2 blocks; e=2 (hybrid 65B): 2 blocks
    sha_blocks_menu_per_pt = 1 if nenc == 1 else 5
    sha_comp_menu_per_z = float(k_menu * npts * sha_blocks_menu_per_pt)
    prep_s = time.perf_counter() - t_prep0

    gpu_mode = device_kind == "gpu"
    with tempfile.TemporaryDirectory() as d:
        pj = pqb_gpu.write_problem(prob, os.path.join(d, f"{track}.json"))
        hits_path = os.path.join(d, f"{track}.hits.txt")
        cmd = [exe, "--problem", pj, "--hits", hits_path, "--seconds", str(seconds)]
        if use_queue and prob["kind"] == "round":
            total_prefixes = math.comb(prob["n_slots"] - 1, prob["t"] - 1)
            q_path = os.path.join(d, "q.txt")
            d_path = os.path.join(d, "done.txt")
            with open(q_path, "w") as f:
                f.write(f"0 {total_prefixes}\n")
            cmd += ["--queue", q_path, "--done", d_path]

        sampler = GpuTelemetrySampler() if gpu_mode else None
        t0 = time.perf_counter()
        if sampler:
            sampler.start()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 180)
        finally:
            wall_s = time.perf_counter() - t0
            telem = sampler.stop() if sampler else None
            if sampler and telem:
                telem = sampler.summary(elapsed_s=wall_s)

        if proc.returncode != 0:
            raise RuntimeError(f"grinder failed ({proc.returncode}): {proc.stderr.strip()[:500]}")

        setup, batches, done, space = _parse_grinder_stdout(proc.stdout)
        zblocks = int(done.get("zblocks", sum(int(b["z"]) for b in batches)))
        elapsed_s = float(done.get("elapsed_s", wall_s))

        # Separate warmup/ramp batches (small z < max_z) from steady-state batches
        max_z = max((int(b["z"]) for b in batches), default=0)
        steady = [b for b in batches if int(b["z"]) >= max(1, max_z // 2)]
        if len(steady) > 2:
            steady = steady[1:]  # drop first full-size warmup batch
        elif not steady:
            steady = batches

        total_gpu_ms = sum(float(b.get("gpu_ms", 0.0)) for b in batches)
        total_batch_wall_ms = sum(float(b.get("wall_ms", 0.0)) for b in batches)
        steady_z = sum(int(b["z"]) for b in steady)
        steady_gpu_s = sum(float(b.get("gpu_ms", 0.0)) for b in steady) / 1000.0
        steady_wall_s = sum(float(b.get("wall_ms", 0.0)) for b in steady) / 1000.0

        # Verify hits with Fireblocks' own HitChecker (re-derives from packet, checks best DER bytes)
        t_chk0 = time.perf_counter()
        hit_lines = []
        if os.path.isfile(hits_path):
            with open(hits_path) as f:
                hit_lines = [ln.strip() for ln in f if ln.strip()]
        checked = 0
        best_der_bytes = 0
        best_full = False
        if hit_lines:
            ck = pqb_gpu.HitChecker(packet, prob, canonical_first=min(5, len(hit_lines)))
            step = max(1, len(hit_lines) // verify_hits_sample) if verify_hits_sample > 0 else 1
            for ln in hit_lines[::step]:
                ck.check(ln)
                checked += 1
            if ck.best is not None:
                best_der_bytes = int(ck.best.der_bytes)
                best_full = bool(ck.best_full)
        verify_s = time.perf_counter() - t_chk0

    total_trials = zblocks * tpn
    steady_trials = steady_z * tpn
    rate_overall_wall = total_trials / elapsed_s if elapsed_s > 0 else 0.0
    rate_steady_wall = steady_trials / steady_wall_s if steady_wall_s > 0 else rate_overall_wall
    rate_steady_gpu_event = steady_trials / steady_gpu_s if steady_gpu_s > 0 else 0.0
    zblocks_per_s_steady = steady_z / steady_wall_s if steady_wall_s > 0 else (zblocks / elapsed_s if elapsed_s > 0 else 0.0)
    ec_adds_per_s = zblocks_per_s_steady * ec_adds_per_z
    sha_menu_comp_per_s = zblocks_per_s_steady * sha_comp_menu_per_z

    rec = {
        "timestamp_utc": utc_now(),
        "system": "fireblocks_pqb",
        "scheme": "pqb_v1",
        "config_id": "PQB-v1",
        "research_row": "R5c",
        "track": track,
        "stage_idx": int(packet["stage"]),
        "run_kind": run_kind,
        "measurement_type": "measured",
        "build": build_label,
        "device_kind": device_kind,
        "vault_idx": vault_idx,
        "window_target_s": seconds,
        "queue_mode": use_queue,
        "censored": (run_kind == "full_sign_attempt" and not best_full),
        "completed": best_full if run_kind == "full_sign_attempt" else True,
        "shape": {
            "K": k_menu,
            "npts": npts,
            "nenc": nenc,
            "H": int(prob["H"]),
            "tries_per_z": tpn,
            "gate_bits": int(prob["gate_bits"]),
            "ec_adds_per_z": round(ec_adds_per_z, 4),
            "sha_menu_compressions_per_z": sha_comp_menu_per_z,
        },
        "setup": setup,
        "batches": {
            "total_batches": len(batches),
            "steady_batches": len(steady),
            "max_batch_z": max_z,
            "total_zblocks": zblocks,
            "steady_zblocks": steady_z,
            "total_trials": total_trials,
            "total_trials_log2": round(math.log2(max(1, total_trials)), 4),
        },
        "timing_s": {
            "problem_prep_s": round(prep_s, 6),
            "setup_table_s": float(setup.get("t_s", 0.0)),
            "cuda_event_total_s": round(total_gpu_ms / 1000.0, 6),
            "batch_wall_total_s": round(total_batch_wall_ms / 1000.0, 6),
            "steady_cuda_event_s": round(steady_gpu_s, 6),
            "steady_batch_wall_s": round(steady_wall_s, 6),
            "grinder_elapsed_s": round(elapsed_s, 6),
            "host_wall_s": round(wall_s, 6),
            "hit_verify_s": round(verify_s, 6),
        },
        "wall_s": round(wall_s, 6),
        "throughput": {
            "overall_candidates_per_s": rate_overall_wall,
            "steady_wall_candidates_per_s": rate_steady_wall,
            "steady_cuda_event_candidates_per_s": rate_steady_gpu_event,
            "steady_zblocks_per_s": zblocks_per_s_steady,
            "steady_ec_point_adds_per_s": ec_adds_per_s,
            "steady_sha256_menu_compressions_per_s": sha_menu_comp_per_s,
        },
        "hits": {
            "reported_count": len(hit_lines),
            "expected_24bit_hits": round(total_trials / (2.0 ** int(prob["gate_bits"])), 2),
            "verified_sample_count": checked,
            "best_der_bytes": best_der_bytes,
            "best_full_stage_solution": best_full,
        },
        "telemetry": telem,
    }
    append_jsonl(RAW_JSONL, rec)
    print(
        f"  [pqb {track:6s} {build_label:11s} v={vault_idx} w={seconds:3d}s q={int(use_queue)}] "
        f"steady_wall={rate_steady_wall/1e9:.3f}G/s cuda_ev={rate_steady_gpu_event/1e9:.3f}G/s "
        f"ec={ec_adds_per_s/1e9:.3f}Gadd/s hits={len(hit_lines)} best_der={best_der_bytes}B",
        flush=True,
    )
    return rec


def build_reduced_work_regtest_fixture() -> dict[str, Any]:
    """Build a synthetic reduced-work PQB regtest rehearsal spend verified by Bitcoin Core's sxlab."""
    from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut

    salt = b"SHZ/PQ-GPU-03/pqb-regtest-rehearsal-v1"
    seed = hashlib.sha256(salt + b"/seed").digest()
    # Explicitly reduced-work regtest rehearsal lock (elided DER puzzle checks; never fundable outside regtest)
    lock = Lock.new("PQB", seed=seed, _elide=True)
    assert lock.elided_sites, "expected elided rehearsal lock"
    fund_value = 100_000
    pay_value = 90_000
    dest_h20 = hashlib.sha256(salt + b"/dest").digest()[:20]
    dest_spk = b"\x00\x14" + dest_h20

    # Synthetic funding tx template (Phase D will replace with real regtest UTXO and re-assemble on the live node!)
    funding_tx = CTransaction()
    funding_tx.version = 2
    funding_tx.vin.append(CTxIn(COutPoint(int.from_bytes(hashlib.sha256(salt + b"/prev").digest(), "big"), 0), b"", 0xFFFFFFFF))
    funding_tx.vout.append(CTxOut(fund_value, lock.script))
    sp = Spend.assemble(
        lock,
        {"txid": funding_tx.txid_hex, "vout": 0, "amount": fund_value},
        [(pay_value, dest_spk)],
        oracle=pqb_oracle.active(),
    )
    sp.verify()
    raw_hex = sp.raw_hex
    raw_bytes = bytes.fromhex(raw_hex)
    fixture = {
        "schema": "pq-gpu-03.pqb-reduced-work-fixture.v1",
        "label": "REDUCED_WORK_REHEARSAL_ELIDED_NOT_FULL_SECURITY",
        "note": "Elided regtest rehearsal verifying full PQB-v1 HORS/Lamport/ECDSA script layout and stack depth; NOT a full-puzzle signing measurement.",
        "config_id": lock.config.id,
        "script_pubkey_bytes": len(lock.script),
        "script_pubkey_opcodes": lock.opcodes,
        "script_pubkey_sha256": lock.sha256,
        "elided_sites": list(lock.elided_sites),
        "spend_bytes": len(raw_bytes),
        "spend_weight": len(raw_bytes) * 4,
        "spend_vsize": int(sp.vsize),
        "scriptsig_bytes": int(sp.scriptsig_bytes),
        "sxlab_verify_ok": bool(sp.core_ok),
        "sxlab_error": sp.core_error,
        "funding_tx_hex": funding_tx.serialize().hex(),
        "spend_tx_hex": raw_hex,
    }
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE_PATH.write_text(json.dumps(fixture, indent=2, sort_keys=True) + "\n")
    print(
        f"  [pqb reduced-work fixture] spk={len(lock.script)}B ({lock.opcodes} ops) "
        f"spend={len(raw_bytes)} vB sxlab_ok={fixture['sxlab_verify_ok']}",
        flush=True,
    )
    return fixture


def compute_and_save_projection(measured_runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute Fireblocks PQB full-signing latency projection strictly separated from measured runs."""
    lock, _, _ = _fresh_vault_and_packets(b"projection-reference")
    by_track: dict[str, list[float]] = {"pin": [], "round0": [], "round1": []}
    by_track_event: dict[str, list[float]] = {"pin": [], "round0": [], "round1": []}
    for r in measured_runs:
        if r["build"] == "sm120" and r["device_kind"] == "gpu" and r["run_kind"] == "fixed_work_throughput":
            by_track[r["track"]].append(float(r["throughput"]["steady_wall_candidates_per_s"]))
            if r["throughput"]["steady_cuda_event_candidates_per_s"] > 0:
                by_track_event[r["track"]].append(float(r["throughput"]["steady_cuda_event_candidates_per_s"]))

    med_rates = {t: statistics.median(v) for t, v in by_track.items()}
    min_rates = {t: min(v) for t, v in by_track.items()}
    max_rates = {t: max(v) for t, v in by_track.items()}

    models_med = fleet.stage_models(lock, rates=med_rates)
    models_slow = fleet.stage_models(lock, rates=min_rates)
    models_fast = fleet.stage_models(lock, rates=max_rates)

    exp_h_med = fleet.expected_hours(models_med)
    exp_h_slow = fleet.expected_hours(models_slow)
    exp_h_fast = fleet.expected_hours(models_fast)
    sim = fleet.simulate(models_med, n=20000, seed=42)

    # Compare against upstream reference cards from pqb.gpus.MEASURED
    upstream_cards = {}
    for card in ("RTX 4090", "RTX 5090", "H100 SXM", "RTX 4080"):
        card_rates = dict(zip(pqb_gpus.TRACKS, pqb_gpus.MEASURED[card][0]))
        m = fleet.stage_models(lock, rates=card_rates)
        upstream_cards[card] = {
            "rates_candidates_per_s": card_rates,
            "expected_hours": round(fleet.expected_hours(m), 3),
        }

    stages_detail = []
    for m in models_med:
        stages_detail.append(
            {
                "stage_idx": m.stage,
                "track": m.track,
                "tries_per_z": m.tries_per_z,
                "space_subsets": m.space,
                "verify_form": m.is_round and False,
                "single_filter": m.single_filter,
                "p_solve": m.p,
                "expected_trials_per_attempt": 1.0 / m.p,
                "expected_trials_per_attempt_log2": round(math.log2(1.0 / m.p), 4),
                "lambda_expected_solutions_in_space": round(m.lam, 6) if m.lam is not None else None,
                "p_empty_repin": round(m.p_empty, 6) if m.is_round else None,
                "measured_rate_median_candidates_per_s": med_rates[m.track],
                "measured_rate_summary": summarize_series(by_track[m.track]),
                "measured_cuda_event_rate_summary": summarize_series(by_track_event[m.track]),
                "projected_unit_hours_per_attempt": round(m.unit_h, 4),
            }
        )

    proj = {
        "schema": "pq-gpu-03.fireblocks-projection.v1",
        "measurement_type": "projection",
        "captured_utc": utc_now(),
        "config_id": "PQB-v1",
        "research_row": "R5c",
        "security_published": lock.config.security,
        "assumptions": [
            "Uses Fireblocks upstream fleet.stage_models(PQB-v1, rates=measured_5080_sm120_steady_median) and fleet.expected_hours() including re-pin probabilities.",
            "Assumes sustained RTX 5080 Laptop steady-state clock/thermal envelope holds over multi-hour runs; laptop thermal throttling over hours would increase wall time.",
            "Does not assume RTX 4090-hour scaling transfers linearly; uses directly measured per-stage RTX 5080 sm_120 rates.",
        ],
        "measured_input_rates_sm120_steady_wall": {
            "median_candidates_per_s": med_rates,
            "min_candidates_per_s": min_rates,
            "max_candidates_per_s": max_rates,
        },
        "stages": stages_detail,
        "projected_full_sign_hours": {
            "expected_hours_at_median_rate": round(exp_h_med, 4),
            "expected_hours_at_fastest_observed_rate": round(exp_h_fast, 4),
            "expected_hours_at_slowest_observed_rate": round(exp_h_slow, 4),
            "monte_carlo_n": len(sim),
            "mc_p10_hours": round(percentile(sim, 10.0), 4),
            "mc_p50_hours": round(percentile(sim, 50.0), 4),
            "mc_p90_hours": round(percentile(sim, 90.0), 4),
            "mc_mean_hours": round(statistics.fmean(sim), 4),
        },
        "upstream_card_comparison": upstream_cards,
    }
    PROJECTION_PATH.parent.mkdir(parents=True, exist_ok=True)
    PROJECTION_PATH.write_text(json.dumps(proj, indent=2, sort_keys=True) + "\n")
    print(
        f"\n[PQB PROJECTION] Expected full sign on RTX 5080 Laptop: {exp_h_med:.2f} h "
        f"(range {exp_h_fast:.2f}–{exp_h_slow:.2f} h; MC p50={proj['projected_full_sign_hours']['mc_p50_hours']:.2f} h, "
        f"p90={proj['projected_full_sign_hours']['mc_p90_hours']:.2f} h)",
        flush=True,
    )
    return proj


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--full-attempt-seconds", type=int, default=420)
    args = ap.parse_args()

    measured_runs: list[dict[str, Any]] = []

    print("=== [1/5] Warmup + Interleaved grind_sm120 vs grind_ptx89 (3 rounds x 8s/stage) ===", flush=True)
    _, warm_packets, _ = _fresh_vault_and_packets(b"warmup-ab")
    # Untimed warmup on sm_120
    with tempfile.TemporaryDirectory() as d:
        prob = pqb_gpu.problem_from_packet(warm_packets[0])
        pj = pqb_gpu.write_problem(prob, os.path.join(d, "w.json"))
        subprocess.run([GRIND_SM120, "--problem", pj, "--hits", os.path.join(d, "h.txt"), "--seconds", "2"],
                       capture_output=True, check=True)

    for r in range(3):
        _, pkts, _ = _fresh_vault_and_packets(f"ab-round-{r}".encode())
        for lbl, exe in [("sm120", GRIND_SM120), ("ptx89", GRIND_PTX89)]:
            for p in pkts:
                rec = run_stage_window(exe, lbl, "gpu", r, p, seconds=8, run_kind="build_comparison")
                measured_runs.append(rec)

    print("\n=== [2/5] Fireblocks PQB-v1 Native sm_120 Stage Matrix (3 fresh vaults x 3 windows x 3 stages) ===", flush=True)
    for v in range(3):
        _, pkts, _ = _fresh_vault_and_packets(f"matrix-vault-{v}".encode())
        for win_s in (10, 20, 30):
            for p in pkts:
                rec = run_stage_window(GRIND_SM120, "sm120", "gpu", v, p, seconds=win_s, run_kind="fixed_work_throughput")
                measured_runs.append(rec)

    print("\n=== [3/5] Fireblocks PQB-v1 Deterministic --queue/--done Round Throughput ===", flush=True)
    _, q_pkts, _ = _fresh_vault_and_packets(b"queue-vault")
    for p in q_pkts:
        if p["kind"] == "round":
            rec = run_stage_window(GRIND_SM120, "sm120", "gpu", 0, p, seconds=15, use_queue=True, run_kind="queued_round_throughput")
            measured_runs.append(rec)

    print("\n=== [4/5] Fireblocks PQB-v1 CPU Emulation Reference (grind_emu, 10s/stage) ===", flush=True)
    _, emu_pkts, _ = _fresh_vault_and_packets(b"emu-vault")
    for p in emu_pkts:
        run_stage_window(GRIND_EMU, "cpu_emu", "cpu", 0, p, seconds=10, run_kind="fixed_work_throughput")

    compute_and_save_projection(measured_runs)

    # Check remaining GPU budget before bounded full signing attempt
    used = gpu_budget_used_seconds(RAW_JSONL)
    rem_budget = GPU_BUDGET_SECONDS - used - 600.0  # reserve >= 10 min for Phase C Nsight + Phase D
    attempt_s = int(min(args.full_attempt_seconds, max(0.0, rem_budget)))
    if attempt_s >= 60:
        print(f"\n=== [5/5] Bounded Full Signing Attempt on Unmodified PQB-v1 Stage 0 (cap {attempt_s}s) ===", flush=True)
        _, att_pkts, _ = _fresh_vault_and_packets(b"bounded-full-attempt-0")
        run_stage_window(
            GRIND_SM120, "sm120", "gpu", 99, att_pkts[0], seconds=attempt_s,
            run_kind="full_sign_attempt", verify_hits_sample=128
        )
    else:
        print(f"\n=== [5/5] Skipping bounded full attempt (remaining GPU budget {rem_budget:.0f}s < 60s) ===", flush=True)

    print("\n=== Building Reduced-Work PQB Regtest Rehearsal Fixture (sxlab verified) ===", flush=True)
    build_reduced_work_regtest_fixture()

    used = gpu_budget_used_seconds(RAW_JSONL)
    print(f"\n=== FIREBLOCKS PHASE B COMPLETE | Cumulative GPU wall time: {used:.1f}s ({used/60:.1f} min) / {GPU_BUDGET_SECONDS:.0f}s ===", flush=True)


if __name__ == "__main__":
    main()
