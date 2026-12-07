#!/usr/bin/env python3
"""PQ-DLC-08 Track B: RTX 5080 (sm_120) Full Target-80 Prepared-Settlement Benchmarks & Target-88 Probes.

Separates pre-attestation private GPU candidate preparation from post-attestation
fenced finalization (`prepared_custody.py` + `core_bridge.bind_finalizer` + pinned
Espresso `qsb2` + `libbitcoinconsensus` + isolated stock Bitcoin Core v31.1.0 regtest).

Preserves:
  - Claim-before-witness-assembly ordering (`IndependentFence` claimed inside `VaultStore.generate_once`)
  - Real `libbitcoinconsensus` verification before sealing
  - Local `testmempoolaccept` gating before release
  - Shared owner fence across immediate recovery & timeout refund (`<= 1` witness per pool)
  - Exact byte-identical cached reorg replay (`0` extra signer calls)
  - Explicit 256-bit `OP_RETURN` nonces (`SHA256(os_seed_32B || le64(batch_id) || le64(idx))`),
    fixed locktime, immutable outputs, ordinary `SIGHASH_ALL`
  - <= 100 min hard GPU wall cap (inside 120 min cap), <= 12 GiB VRAM cap, $0 cloud,
    all right-censored trials retained honestly.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for d in (
    HERE,
    RESEARCH / "pq_dlc_07",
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

import split_collateral as sc
sc.ensure_pqsb_on_path()
from qsb2 import p2wsh_pins as pins, predicate as pr, tx as qtx
from qsb2.check import Node
from accelerated_nonce import job_bytes
import compressed_oracle_script as cos
from custody import CustodyError, IndependentFence, VaultStore, digest as custody_digest
import preparation_model as pm
import prepared_custody as pc
import core_bridge as cb
import run_track_b_gpu_signing as tb7

BITCOIN_BIN = Path.home() / "shz-char02-core/bitcoin-31.1/bin"
BITCOIND = BITCOIN_BIN / "bitcoind"
VERIFIER = Path.home() / ".cache/pqsb02-verifier/release/qsb_verify"
BIN_SEEDED_GPU = Path.home() / "pq-dlc-07/builds/persistent_seeded_nonce_sm120"

VRAM_CAP_MIB = 12_288.0
HARD_GPU_BUDGET_SECONDS = 6_000.0  # 100 min hard guard (safely inside 120 min cap)
BATCH_SIZE = 4_194_304             # 4M batch (~385-440 M/s sustained on RTX 5080, < 250 MiB VRAM)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def btc_str(sats_val: int) -> str:
    return f"{sats_val / 1e8:.8f}"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fresh_p2wsh_dest_hex(tag: str) -> str:
    return "0020" + hashlib.sha256(f"pq-dlc-08-gpu-dest-{tag}-{secrets.token_hex(8)}".encode()).hexdigest()


def fund_vault(node: Node, spk: bytes, amount_sats: int) -> tuple[str, int, str]:
    addr = node.call("decodescript", spk.hex())["address"]
    raw_u = node.call("createrawtransaction", [], [{addr: btc_str(amount_sats)}])
    funded = node.call("fundrawtransaction", raw_u, {"changePosition": 1})
    signed = node.call("signrawtransactionwithwallet", funded["hex"])
    assert signed["complete"]
    txid = node.call("sendrawtransaction", signed["hex"])
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", txid, True, blk)
    assert info["confirmations"] == 1
    return txid, 0, blk


def mine_broadcast_tx(node: Node, raw: bytes) -> dict[str, Any]:
    t0 = time.perf_counter()
    txid = node.call("sendrawtransaction", raw.hex())
    blk = node.call("generatetoaddress", 1, node.addr)[0]
    info = node.call("getrawtransaction", txid, True, blk)
    assert info["confirmations"] == 1
    return {
        "txid": txid,
        "wtxid": info["hash"],
        "block": blk,
        "vsize": info["vsize"],
        "weight": info["weight"],
        "raw_bytes": len(raw),
        "confirm_seconds": round(time.perf_counter() - t0, 6),
    }


def gpu_prepare_target80_job(
    *,
    policy: pc.Policy,
    branch: str,
    vault: cos.CompressedTrancheVault,
    pool: sc.PoolSecrets,
    finalizer: pc.Finalizer,
    max_wall_seconds: float,
    batch_size: int = BATCH_SIZE,
) -> tuple[pc.Prepared | None, dict[str, Any]]:
    """Run one independent pre-attestation RTX 5080 candidate search (ZERO oracle secret, ZERO claim!)."""
    zero_u = policy.unsigned(branch, bytes(32))
    tx_zero = qtx.parse_tx(zero_u)
    assert tx_zero.serialize(False) == zero_u
    jb = job_bytes(tb7.ScriptJobLock(pool, vault), tx_zero, policy.amount)
    seed32 = secrets.token_bytes(32)

    mon = tb7.GpuTelemetryMonitor()
    mon.start()
    t0 = time.perf_counter()
    trials = 0
    batches = 0
    gate_candidates = 0
    predicate_checks = 0
    kernel_event_s = 0.0
    host_ipc_s = 0.0
    private_check_s = 0.0
    cand_ready: pc.Prepared | None = None
    first_ready_trial: int | None = None
    right_censored = False

    with tb7.SeededWorker(BIN_SEEDED_GPU, jb, max_count=batch_size) as sw:
        startup_s = sw.startup_seconds
        while True:
            if time.perf_counter() - t0 >= max_wall_seconds:
                right_censored = True
                break
            hits, digs, done = sw.invoke(seed32, batches, batch_size, probes=(4 if batches == 0 else 0))
            if batches == 0:
                # Verify live probe digest parity against pinned BIP143 on every job!
                for a in range(4):
                    n_a = tb7.derive_nonce_py(seed32, 0, a)
                    tx_a = qtx.parse_tx(policy.unsigned(branch, n_a))
                    exp = vault.digests(tx_a, 0, policy.amount)
                    for idx_a, ctx_i, val in digs:
                        if idx_a == a and val != exp[ctx_i] % pr.N:
                            raise AssertionError("GPU probe mismatch during pre-attestation prep!")
            kernel_event_s += done["kernel_event_seconds"]
            host_ipc_s += done["host_roundtrip_seconds"]
            gate_candidates += len(hits)
            prior = trials
            trials += batch_size
            batches += 1

            for hit in hits:
                cand_nonce = tb7.derive_nonce_py(seed32, batches - 1, hit)
                predicate_checks += 1
                t_chk0 = time.perf_counter()
                try:
                    cand = pc.prepare(policy, branch, cand_nonce, finalizer.check_candidate)
                    private_check_s += time.perf_counter() - t_chk0
                    cand_ready = cand
                    first_ready_trial = prior + hit + 1
                    break
                except CustodyError:
                    private_check_s += time.perf_counter() - t_chk0
                    continue
            if cand_ready is not None:
                break

    wall_s = time.perf_counter() - t0
    tel = mon.stop()
    if tel.get("max_vram_mib") is not None and not tel["within_12gib_vram_cap"]:
        raise RuntimeError(f"VRAM cap exceeded: {tel['max_vram_mib']} MiB > {VRAM_CAP_MIB} MiB")

    return cand_ready, {
        "candidate_ready": cand_ready is not None,
        "right_censored": right_censored,
        "max_wall_seconds_cap": round(max_wall_seconds, 2),
        "gpu_prep_wall_seconds": round(wall_s, 4),
        "gpu_worker_startup_seconds": round(startup_s, 4),
        "gpu_kernel_event_seconds": round(kernel_event_s, 4),
        "gpu_host_ipc_seconds": round(host_ipc_s, 4),
        "private_prepare_check_seconds": round(private_check_s, 6),
        "batches": batches,
        "batch_size": batch_size,
        "trials_searched": trials,
        "first_ready_trial": first_ready_trial,
        "gate_candidates_returned": gate_candidates,
        "private_predicate_checks": predicate_checks,
        "measured_candidates_per_wall_second": round(trials / max(1e-9, wall_s), 1),
        "measured_candidates_per_kernel_second": round(trials / max(1e-9, kernel_event_s), 1),
        "gpu_telemetry": tel,
        "probe_parity_verified": True,
        "oracle_secret_used_during_prep": False,
        "witness_assembled_during_prep": False,
    }


def run_bounded_target88_probes(frontier: dict[str, Any]) -> list[dict[str, Any]]:
    """Bounded sustained 16-batch (67.1M candidates each) RTX 5080 throughput probes on exact 88-bit scripts."""
    specs = [
        ("compressed_direct_63_9_4", "pq_dlc_06_compressed_direct", "compressed_direct", False),
        ("compressed_direct_maturity_59_9_4", "pq_dlc_06_compressed_direct_maturity", "compressed_direct", True),
        ("compressed_imm_rec_6a_53_9_4", "pq_dlc_06_compressed_imm_rec_6a", "compressed_imm_rec_6a", False),
        ("compressed_imm_rec_6a_maturity_75_7_6", "pq_dlc_06_compressed_imm_rec_6a_maturity", "compressed_imm_rec_6a", True),
    ]
    n_batches = 16
    total_cands = n_batches * BATCH_SIZE
    out = []
    for key, vname, mode, has_mat in specs:
        frow = frontier[vname]["88"]
        n, h, c = frow["n"], frow["h"], frow["c"]
        limits = tuple(frow["lengths"])
        cutoff = frow["cutoff_mu"]
        pool_s = sc.PoolSecrets("s88", pins.PinLock.generate(limits, n, c, cutoff))
        pool_r = sc.PoolSecrets("r88", pins.PinLock.generate(limits, n, c, cutoff))
        vault = cos.CompressedTrancheVault(
            owner="A", beneficiary="B",
            coms_settle=pool_s.lock.coms, pub_settle=pool_s.lock.pub,
            coms_owner=pool_r.lock.coms, pub_owner=pool_r.lock.pub,
            hash_settle=hashlib.sha256(b"s88").digest(),
            limits=limits, k=c, expiry=200, mode=mode,
            hash_recover=(hashlib.sha256(b"r88").digest() if mode == "compressed_imm_rec_6a" else None),
            maturity_cltv=(120 if has_mat else None),
        )
        tx = qtx.Tx(2, 120 if has_mat else 0)
        tx.inputs.append(qtx.Input("dd" * 32, 0, sequence=0xFFFFFFFE))
        tx.outputs.append((248_500, b"\x00\x20" + b"\x55" * 32))
        tx.outputs.append((0, b"\x6a\x20" + bytes(32)))
        jb = job_bytes(tb7.ScriptJobLock(pool_s, vault), tx, 250_000)
        seed = secrets.token_bytes(32)
        ke_sum = 0.0
        with tb7.SeededWorker(BIN_SEEDED_GPU, jb, max_count=BATCH_SIZE) as sw:
            # 2 warmup batches to stabilize RTX 5080 clocks
            sw.invoke(seed, 9001, BATCH_SIZE, probes=0)
            sw.invoke(seed, 9002, BATCH_SIZE, probes=0)
            t0 = time.perf_counter()
            for b in range(n_batches):
                _, _, done = sw.invoke(seed, b, BATCH_SIZE, probes=0)
                ke_sum += done["kernel_event_seconds"]
            host_s = time.perf_counter() - t0
        rate_host = total_cands / host_s
        rate_kern = total_cands / ke_sum
        exp_trials = frow["empirical_expected_trials"]
        m_sec = exp_trials / rate_host
        out.append({
            "config": key,
            "target_classical_bits": 88,
            "layout": frow["layout"],
            "lengths": frow["lengths"],
            "cutoff_mu": cutoff,
            "scope": "BOUNDED_FIXED_WORK_THROUGHPUT_PROBE_AND_MODEL_PROJECTION_NOT_FULL_RUN",
            "measured_probe_candidates": total_cands,
            "measured_host_seconds": round(host_s, 4),
            "measured_rtx5080_seeded_host_rate_per_s": round(rate_host, 1),
            "measured_rtx5080_seeded_kernel_rate_per_s": round(rate_kern, 1),
            "projected_single_job_mean_seconds": round(m_sec, 1),
            "projected_single_job_mean_hours": round(m_sec / 3600.0, 2),
            "projected_erlang_p99_1_job_hours": round(pm.quantile(m_sec, 1, 0.99) / 3600.0, 2),
            "projected_erlang_p99_2_serial_jobs_hours": round(pm.quantile(m_sec, 2, 0.99) / 3600.0, 2),
            "projected_erlang_p99_3_serial_jobs_hours": round(pm.quantile(m_sec, 3, 0.99) / 3600.0, 2),
            "model_prob_single_job_ready_before_6_blocks": round(pm.before_expiry(6, m_sec), 6),
            "model_prob_single_job_ready_before_144_blocks_1d": round(pm.before_expiry(144, m_sec), 6),
        })
    return out


def summarize_prepared_config(jobs: list[dict[str, Any]], expected_trials: float) -> dict[str, Any]:
    ready = [j for j in jobs if j["candidate_ready"]]
    censored = [j for j in jobs if j["right_censored"]]
    completed = [j for j in ready if j.get("post_attestation", {}).get("core_mined")]
    rates = [j["measured_candidates_per_wall_second"] for j in jobs]
    mean_rate = statistics.mean(rates)
    total_wall = sum(j["gpu_prep_wall_seconds"] for j in jobs)
    total_trials = sum(j["trials_searched"] for j in jobs)
    total_energy = sum(j["gpu_telemetry"]["energy_joules"] for j in jobs if j["gpu_telemetry"].get("energy_joules") is not None)

    all_prep_t = sorted(j["gpu_prep_wall_seconds"] for j in jobs)
    min_cens = min((j["gpu_prep_wall_seconds"] for j in censored), default=float("inf"))
    p50_prep = None
    p50_note = "omitted: median lies in right-censored tail or sample < 5"
    if len(jobs) >= 5 and len(ready) >= math.ceil(len(jobs) / 2.0):
        med = statistics.median(all_prep_t)
        if med < min_cens:
            p50_prep = round(med, 3)
            p50_note = f"identified median across {len(jobs)} jobs ({len(ready)} ready, {len(censored)} right-censored)"

    # Post-attestation latency distribution across completed signatures!
    fin_ms = [j["post_attestation"]["finalize_seconds"] * 1e3 for j in completed]
    rel_ms = [j["post_attestation"]["release_seconds"] * 1e3 for j in completed]
    tot_ms = [j["post_attestation"]["total_post_attest_seconds"] * 1e3 for j in completed]
    conf_ms = [j["post_attestation"]["mined"]["confirm_seconds"] * 1e3 for j in completed]

    model_mean_s = round(expected_trials / mean_rate, 2)
    mle_mean_s = round(total_wall / len(ready), 2) if ready else None
    return {
        "jobs_total": len(jobs),
        "candidate_ready_count": len(ready),
        "candidate_ready_fraction": round(len(ready) / len(jobs), 4),
        "right_censored_count": len(censored),
        "completed_signatures_count": len(completed),
        "total_gpu_prep_wall_seconds": round(total_wall, 3),
        "total_trials_searched": total_trials,
        "total_gpu_energy_joules": round(total_energy, 2),
        "mean_seeded_rate_candidates_per_s": round(mean_rate, 1),
        "gpu_prep_ready_wall_seconds": [j["gpu_prep_wall_seconds"] for j in ready],
        "gpu_prep_censored_wall_seconds": [j["gpu_prep_wall_seconds"] for j in censored],
        "gpu_prep_p50_seconds": p50_prep,
        "gpu_prep_p50_caveat": p50_note,
        "gpu_prep_mle_mean_seconds": mle_mean_s,
        "gpu_prep_model_mean_seconds_at_measured_rate": model_mean_s,
        "post_attest_finalize_ms_samples": [round(x, 3) for x in fin_ms],
        "post_attest_release_ms_samples": [round(x, 3) for x in rel_ms],
        "post_attest_total_ms_samples": [round(x, 3) for x in tot_ms],
        "post_attest_total_ms_median": round(statistics.median(tot_ms), 3) if tot_ms else None,
        "post_attest_total_ms_max": round(max(tot_ms), 3) if tot_ms else None,
        "core_confirm_ms_median": round(statistics.median(conf_ms), 3) if conf_ms else None,
        "prep_vs_post_attest_speedup_ratio": (
            round((statistics.mean(j["gpu_prep_wall_seconds"] for j in completed)) / (statistics.mean(tot_ms) / 1e3), 1)
            if completed else None
        ),
    }


def main() -> None:
    t_gpu0 = time.perf_counter()
    print("=== PQ-DLC-08 TRACK B: RTX 5080 TARGET-80 PREPARED SETTLEMENT & TARGET-88 PROBES ===")
    os.environ["BITCOIN_BIN"] = str(BITCOIN_BIN.resolve())

    frontier_path = RESEARCH / "pq_dlc_07/receipts/track_c_frontier_and_review.json"
    frontier = json.loads(frontier_path.read_text())["frontier_by_variant_and_classical_bits"]

    gpu_info = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=name,driver_version,memory.total,memory.free,temperature.gpu", "--format=csv,noheader"],
        text=True,
    ).strip()
    print("GPU:", gpu_info)

    # 1. Bounded Target-88 sustained probes first (~2 seconds total!)
    print("\n[B1] Bounded sustained 16-batch (67.1M cands each) Target-88 RTX 5080 throughput probes...")
    probes_88 = run_bounded_target88_probes(frontier)
    for p88 in probes_88:
        print(f"  {p88['config']:38s} 88b: {p88['measured_rtx5080_seeded_host_rate_per_s']/1e6:6.1f} M/s -> mean {p88['projected_single_job_mean_hours']:6.2f} hr (p99 2-job={p88['projected_erlang_p99_2_serial_jobs_hours']:.1f} hr)")

    # 2. Full Target-80 Prepared-Settlement Benchmarks on Live Isolated Core v31.1.0!
    configs = [
        {
            "key": "compressed_direct_63_9_4",
            "variant": "pq_dlc_06_compressed_direct",
            "mode": "compressed_direct",
            "has_maturity": False,
            "plan_jobs": [("beneficiary", "settle")] * 5,
            "per_job_cap_s": 360.0,
        },
        {
            "key": "compressed_direct_maturity_59_9_4",
            "variant": "pq_dlc_06_compressed_direct_maturity",
            "mode": "compressed_direct",
            "has_maturity": True,
            "plan_jobs": [("beneficiary", "settle")] * 5,
            "per_job_cap_s": 450.0,
        },
        {
            "key": "compressed_imm_rec_6a_53_9_4",
            "variant": "pq_dlc_06_compressed_imm_rec_6a",
            "mode": "compressed_imm_rec_6a",
            "has_maturity": False,
            "plan_jobs": [
                ("beneficiary", "settle"),
                ("owner", "immediate_recovery"),
                ("owner", "refund"),
                ("owner", "immediate_recovery"),
                ("beneficiary", "settle"),
            ],
            "per_job_cap_s": 540.0,
        },
        {
            "key": "compressed_imm_rec_6a_maturity_75_7_6",
            "variant": "pq_dlc_06_compressed_imm_rec_6a_maturity",
            "mode": "compressed_imm_rec_6a",
            "has_maturity": True,
            "plan_jobs": [
                ("owner", "immediate_recovery"),
                ("beneficiary", "settle"),
                ("owner", "immediate_recovery"),
                ("beneficiary", "settle"),
                ("owner", "immediate_recovery"),
            ],
            "per_job_cap_s": 540.0,
        },
    ]
    for cfg in configs:
        frow = frontier[cfg["variant"]]["80"]
        cfg.update({
            "layout": frow["layout"],
            "n": frow["n"], "h": frow["h"], "c": frow["c"],
            "lengths": frow["lengths"], "cutoff_mu": frow["cutoff_mu"],
            "expected_trials": frow["empirical_expected_trials"],
            "classical_bits": frow["classical_single_target_forgery_bits"],
        })

    jobs_log = HERE / "receipts/track_b_jobs.jsonl"
    if jobs_log.exists():
        jobs_log.unlink()

    jobs_by_cfg: dict[str, list[dict[str, Any]]] = {c["key"]: [] for c in configs}
    core_meta: dict[str, Any] = {}
    pools_created = 0
    pools_disclosed = 0

    with tempfile.TemporaryDirectory(prefix="pq-dlc-08-track-b-") as td:
        root = Path(td)
        node = Node(port=free_port(), extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1"))
        try:
            net = node.call("getnetworkinfo")
            genesis = node.call("getblockhash", 0)
            assert net["networkactive"] is False and net["connections"] == 0
            core_meta = {
                "subversion": net["subversion"],
                "networkactive": net["networkactive"],
                "connections": net["connections"],
                "bitcoind_sha256": sha256_file(BITCOIND),
                "libbitcoinconsensus_sha256": sha256_file(VERIFIER),
            }

            print("\n[B2] Target-80 Pre-Attestation GPU Preparation + Live Post-Attestation Fenced Finalization...")
            for cfg_i, cfg in enumerate(configs):
                cfg_key = cfg["key"]
                print(f"\n--- Config: {cfg_key} ({cfg['layout']}, D={cfg['lengths']}, cutoff={cfg['cutoff_mu']}, {cfg['classical_bits']:.2f}b) ---")
                reorg_done = False

                for j_idx, (role, branch) in enumerate(cfg["plan_jobs"]):
                    elapsed = time.perf_counter() - t_gpu0
                    remaining = HARD_GPU_BUDGET_SECONDS - elapsed
                    jobs_left = sum(len(c["plan_jobs"]) for c in configs[cfg_i + 1 :]) + (len(cfg["plan_jobs"]) - j_idx)
                    if remaining < 30.0:
                        print(f"  [BUDGET GUARD] Hard GPU cap reached ({elapsed:.1f}s); stopping gracefully.")
                        break
                    fair_share = remaining / max(1, jobs_left)
                    cap_s = min(cfg["per_job_cap_s"], max(180.0, fair_share * 1.35), remaining)

                    n, h, c = cfg["n"], cfg["h"], cfg["c"]
                    limits = tuple(cfg["lengths"])
                    cutoff = cfg["cutoff_mu"]
                    pool_s = sc.PoolSecrets("settle", pins.PinLock.generate(limits, n, c, cutoff))
                    pool_r = sc.PoolSecrets("owner", pins.PinLock.generate(limits, n, c, cutoff))
                    pools_created += 2
                    sec_s = secrets.token_bytes(32)
                    sec_r = secrets.token_bytes(32)
                    h_s = hashlib.sha256(sec_s).digest()
                    h_r = hashlib.sha256(sec_r).digest()

                    tip = node.call("getblockcount")
                    maturity = tip + 3
                    expiry = tip + 10
                    vault = cos.CompressedTrancheVault(
                        owner="A", beneficiary="B",
                        coms_settle=pool_s.lock.coms, pub_settle=pool_s.lock.pub,
                        coms_owner=pool_r.lock.coms, pub_owner=pool_r.lock.pub,
                        hash_settle=h_s, limits=limits, k=c, expiry=expiry, mode=cfg["mode"],
                        hash_recover=(h_r if cfg["mode"] == "compressed_imm_rec_6a" else None),
                        maturity_cltv=(maturity if cfg["has_maturity"] else None),
                    )
                    ftxid, fvout, _ = fund_vault(node, vault.spk, 250_000)
                    active_pool = pool_s if role == "beneficiary" else pool_r
                    oracle_hash = h_s.hex() if role == "beneficiary" else (h_r.hex() if cfg["mode"] == "compressed_imm_rec_6a" else None)
                    policy = pc.Policy(
                        pool=active_pool.pool_id,
                        txid=ftxid, vout=fvout,
                        script_hash=hashlib.sha256(vault.script).hexdigest(),
                        genesis=genesis,
                        event=custody_digest(f"pq-dlc-08-b-{cfg_key}-{j_idx}".encode()),
                        transcript=custody_digest(f"pq-dlc-08-b-tr-{cfg_key}-{j_idx}".encode()),
                        amount=250_000, fee=1_500,
                        destination=fresh_p2wsh_dest_hex(f"{cfg_key}-{j_idx}"),
                        maturity=maturity, expiry=expiry,
                        maturity_gate=cfg["has_maturity"], mode=cfg["mode"], role=role,
                        oracle_hash=oracle_hash, limits=limits, pins=c,
                    )
                    fdir = root / f"st_{cfg_key}_{j_idx}"
                    fdir.mkdir()
                    fence = IndependentFence.create(fdir / "fence.sqlite")
                    store = VaultStore.create(fdir / "vault.sqlite", fence, policy.binding)
                    finalizer = cb.bind_finalizer(policy, store, vault, active_pool, node, VERIFIER, sc, qtx, pins)
                    calls = {"n": 0}
                    orig_asm = finalizer.assemble
                    def _cnt_asm(cand, sec, _orig=orig_asm, _c=calls):
                        _c["n"] += 1
                        return _orig(cand, sec)
                    finalizer.assemble = _cnt_asm

                    # PHASE 1: Pre-attestation GPU preparation (BEFORE oracle release, BEFORE maturity!)
                    print(f"  Job {j_idx+1}/5 [{role}/{branch}, nLockTime={policy.locktime(branch)}, cap={cap_s:.0f}s]...", flush=True)
                    cand, prep_meta = gpu_prepare_target80_job(
                        policy=policy, branch=branch, vault=vault, pool=active_pool,
                        finalizer=finalizer, max_wall_seconds=cap_s,
                    )
                    # Strictly verify fence remained UNCLAIMED and 0 witnesses built during GPU prep!
                    assert fence.status(policy.binding)["claimed"] is False
                    assert calls["n"] == 0

                    rec: dict[str, Any] = {
                        "config": cfg_key,
                        "job": j_idx + 1,
                        "role": role,
                        "branch": branch,
                        "nLockTime": policy.locktime(branch),
                        "maturity": maturity,
                        "expiry": expiry,
                        **prep_meta,
                    }

                    # PHASE 2: Post-attestation finalization (timed separately from GPU preparation!)
                    if cand is not None:
                        target_h = expiry if branch == "refund" else maturity
                        cur_h = node.call("getblockcount")
                        if target_h > cur_h:
                            node.call("generatetoaddress", target_h - cur_h, node.addr)
                        oracle_sec = None if branch == "refund" else (sec_s if branch == "settle" else sec_r)

                        t_fin0 = time.perf_counter()
                        art_hash = finalizer.finalize(cand, oracle_sec)
                        t_fin = time.perf_counter() - t_fin0
                        assert calls["n"] == 1
                        assert fence.status(policy.binding)["claimed"] is True
                        assert fence.status(policy.binding)["artifact_sha256"] == art_hash

                        t_rel0 = time.perf_counter()
                        raw_tx = finalizer.release(cand)
                        t_rel = time.perf_counter() - t_rel0
                        pools_disclosed += 1

                        # Verify single fence blocks any second witness/RBF!
                        sec_blk = False
                        try:
                            store.generate_once(cand.plan + b"-second", lambda _p: b"x", lambda _p, _b: True)
                        except CustodyError:
                            sec_blk = True
                        assert sec_blk

                        mined = mine_broadcast_tx(node, raw_tx)
                        store.observe_confirmation(art_hash, node.call("getblockcount"))

                        reorg_ok = False
                        if not reorg_done:
                            node.call("invalidateblock", mined["block"])
                            node.call("generateblock", node.addr, [])
                            node.call("generateblock", node.addr, [])
                            store.observe_reorg()
                            # Core v31.1.0 returns raw_tx to local mempool on invalidateblock; verify exact cached bytes!
                            replayed = store.release("broadcaster")
                            assert replayed == raw_tx and calls["n"] == 1
                            if mined["txid"] not in node.call("getrawmempool"):
                                replayed2 = finalizer.release(cand)
                                assert replayed2 == raw_tx and calls["n"] == 1
                                rm = mine_broadcast_tx(node, replayed2)
                            else:
                                b2 = node.call("generatetoaddress", 1, node.addr)[0]
                                info2 = node.call("getrawtransaction", mined["txid"], True, b2)
                                assert info2["confirmations"] == 1
                                rm = {"txid": mined["txid"], "wtxid": info2["hash"], "block": b2}
                            assert rm["txid"] == mined["txid"] and rm["wtxid"] == mined["wtxid"]
                            reorg_done = True
                            reorg_ok = True

                        rec["post_attestation"] = {
                            "finalize_seconds": round(t_fin, 6),
                            "release_seconds": round(t_rel, 6),
                            "total_post_attest_seconds": round(t_fin + t_rel, 6),
                            "assemble_calls": calls["n"],
                            "second_witness_blocked": sec_blk,
                            "core_mined": True,
                            "mined": mined,
                            "reorg_exact_byte_replay_verified": reorg_ok,
                        }
                        print(f"    READY in {prep_meta['gpu_prep_wall_seconds']:.2f}s ({prep_meta['trials_searched']/1e9:.2f}B, {prep_meta['measured_candidates_per_wall_second']/1e6:.1f} M/s) | POST-ATTEST: {(t_fin+t_rel)*1e3:.2f} ms (fin={t_fin*1e3:.2f}ms, rel={t_rel*1e3:.2f}ms) -> MINED {mined['txid'][:16]}... ({mined['vsize']} vB)")
                    else:
                        print(f"    RIGHT-CENSORED at {prep_meta['gpu_prep_wall_seconds']:.2f}s ({prep_meta['trials_searched']/1e9:.2f}B, {prep_meta['measured_candidates_per_wall_second']/1e6:.1f} M/s, fence unclaimed)")

                    jobs_by_cfg[cfg_key].append(rec)
                    with jobs_log.open("a") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
        finally:
            node.stop()

    total_gpu_wall = time.perf_counter() - t_gpu0
    summaries = {
        cfg["key"]: summarize_prepared_config(jobs_by_cfg[cfg["key"]], cfg["expected_trials"])
        for cfg in configs
    }

    receipt = {
        "schema": "shz-pq-dlc-08/track-b-gpu-prepared/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "total_gpu_wall_seconds": round(total_gpu_wall, 3),
        "hard_gpu_budget_seconds": HARD_GPU_BUDGET_SECONDS,
        "vram_cap_mib": VRAM_CAP_MIB,
        "gpu_info": gpu_info,
        "bitcoin_core_regtest": core_meta,
        "source_pins": {
            "upstream_pqsb_commit": "944bc932151ea61bfd4774b6855a36a2b96b62bb",
            "pq_dlc_08_cpu_base_commit": "9811f940f10adddf7103135a220626ba001b969e",
            "prepared_custody_py_sha256": sha256_file(HERE / "prepared_custody.py"),
            "core_bridge_py_sha256": sha256_file(HERE / "core_bridge.py"),
            "seeded_gpu_bin_sha256": sha256_file(BIN_SEEDED_GPU),
        },
        "custody_invariants": {
            "production_custody_enabled": False,
            "fresh_synthetic_pools_created": pools_created,
            "pools_disclosed_once": pools_disclosed,
            "multiple_disclosures_from_any_pool": False,
            "claim_before_witness_assembly_enforced": True,
            "independent_consensus_before_seal_enforced": True,
            "local_testmempoolaccept_gates_release": True,
            "sighash": "SIGHASH_ALL",
            "upstream_locktime_rate_used_as_measurement": False,
        },
        "stage_b1_bounded_target88_probes": probes_88,
        "stage_b2_target80_summaries": summaries,
        "jobs_by_config": jobs_by_cfg,
    }
    out_p = HERE / "receipts/track_b_gpu_prepared.json"
    out_p.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"\nTRACK B COMPLETE in {total_gpu_wall/60:.2f} min! Wrote {out_p}")


if __name__ == "__main__":
    main()
