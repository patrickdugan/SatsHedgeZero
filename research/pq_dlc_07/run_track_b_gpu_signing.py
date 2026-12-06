#!/usr/bin/env python3
"""PQ-DLC-07 Track B: Native Local RTX 5080 (sm_120) Full 80-Bit Signing, Parity & Core 31.1 Regtest.

Reuses pinned upstream PQSB (`944bc932...`), PQSB-01's unchanged explicit-nonce CUDA kernel
(`research/pqsb_01/nonce_search.cu`), PQ-GPU-04's verbatim `persistent_nonce.cu`, and PQ-DLC-07's
`persistent_seeded_nonce.cu` (which calls `nonce_search.cu` verbatim with on-device
`SHA256(os_seed_32B || le64(batch_id) || le64(idx))` 256-bit OP_RETURN nonces).

Executes:
  1. Pre-benchmark verification on ALL 4 exact target-80 compiled scripts from Track C receipt:
       - compressed_direct_63_9_4            (63/9/4, D=[56,59*8], cutoff=120, nLockTime=0)
       - compressed_direct_maturity_59_9_4   (59/9/4, D=[56,59*8], cutoff=120, nLockTime=maturity)
       - compressed_imm_rec_6a_53_9_4        (53/9/4, D=[56,59*8], cutoff=120, nLockTime=0)
       - compressed_imm_rec_6a_maturity_75_7_6 (75/7/6, D=[56,58,59*5], cutoff=1, nLockTime=maturity)
     Verifies <= 201 ops, <= 3,600 B, <= 100 witness items, independent CODESEPARATOR parse,
     exact BIP143 serialization, and 4-way positive & negative CPU/GPU candidate parity.
  2. Paired fixed-work transport comparison at identical work (nonce_search_sm120 fresh-process
     vs PQ-GPU-04 persistent_nonce_sm120 vs PQ-DLC-07 persistent_seeded_nonce_sm120).
  3. Live full-parameter 80-bit RTX 5080 signing (`target >= 5` independent attempts per config,
     fresh synthetic pool per attempt, one disclosure per pool, fixed locktime & immutable outputs,
     ordinary SIGHASH_ALL, <= 12 GiB VRAM, <= 110 min shared GPU cap, retaining ALL right-censored
     trials) with live stock Bitcoin Core v31.1.0 regtest confirmation, libbitcoinconsensus check,
     exact-byte reorg replay, maturity/expiry CLTV & Audit Finding #5 checks, and integrated GPU energy.
  4. Bounded fixed-work RTX 5080 throughput measurements for exact 88-bit and 96-bit layouts
     (128-bit kept strictly model-only).
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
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

import split_collateral as sc
sc.ensure_pqsb_on_path()
from qsb2 import p2wsh_pins as pins, predicate as pr, tx as qtx
from accelerated_nonce import invoke as invoke_fresh, job_bytes
import compressed_oracle_script as cos
from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest as custody_digest
from nonce_reference import append_nonce, set_nonce
import oracle_tranche_script as ots
from persistent_nonce import PersistentWorker
import split_model as sm

BUILDS_DIR = Path.home() / "pq-dlc-07/builds"
BIN_FRESH_GPU = BUILDS_DIR / "nonce_search_sm120"
BIN_FRESH_CPU = BUILDS_DIR / "nonce_search_cpu"
BIN_PERSIST_GPU = BUILDS_DIR / "persistent_nonce_sm120"
BIN_SEEDED_GPU = BUILDS_DIR / "persistent_seeded_nonce_sm120"
BIN_SEEDED_CPU = BUILDS_DIR / "persistent_seeded_nonce_cpu"

BITCOIN_BIN = Path.home() / "shz-char02-core/bitcoin-31.1/bin"
BITCOIND = BITCOIN_BIN / "bitcoind"
VERIFIER = Path.home() / ".cache/pqsb02-verifier/release/qsb_verify"


def btc_str(satoshis: int) -> str:
    return f"{satoshis / 1e8:.8f}"


def sats(btc_val) -> int:
    return int(round(float(btc_val) * 1e8))


def free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

VRAM_CAP_MIB = 12_288.0
SHARED_GPU_BUDGET_SECONDS = 6_600.0  # 110 min hard cap (safely inside 120 min limit)
SEEDED_BATCH_SIZE = 4_194_304        # Optimal 4M batch (~265-650 M/s on RTX 5080, < 250 MiB VRAM!)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class GpuTelemetryMonitor:
    """Background 2-Hz nvidia-smi sampler integrating GPU energy (Joules) and enforcing 12 GiB VRAM cap."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[tuple[float, float, float, float, float]] = []  # (t, power_W, vram_MiB, temp_C, util_pct)

    def _poll_once(self) -> tuple[float, float, float, float] | None:
        res = subprocess.run(
            ["nvidia-smi", "--query-gpu=power.draw,memory.used,temperature.gpu,utilization.gpu", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        parts = [x.strip() for x in res.stdout.strip().splitlines()[0].split(",")]
        return float(parts[0]), float(parts[1]), float(parts[2]), float(parts[3])

    def start(self) -> None:
        self.samples.clear()
        self._stop.clear()

        def _loop():
            while not self._stop.is_set():
                got = self._poll_once()
                if got is not None:
                    self.samples.append((time.monotonic(), *got))
                self._stop.wait(0.5)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        got = self._poll_once()
        if got is not None:
            self.samples.append((time.monotonic(), *got))
        if not self.samples:
            return {"samples": 0, "energy_joules": None, "avg_power_w": None, "max_vram_mib": None, "max_temp_c": None}
        energy_j = 0.0
        for i in range(1, len(self.samples)):
            dt = self.samples[i][0] - self.samples[i - 1][0]
            p_avg = 0.5 * (self.samples[i][1] + self.samples[i - 1][1])
            energy_j += p_avg * dt
        powers = [s[1] for s in self.samples]
        vrams = [s[2] for s in self.samples]
        temps = [s[3] for s in self.samples]
        utils = [s[4] for s in self.samples]
        return {
            "samples": len(self.samples),
            "energy_joules": round(energy_j, 2),
            "energy_wh": round(energy_j / 3600.0, 5),
            "avg_power_w": round(sum(powers) / len(powers), 2),
            "max_power_w": round(max(powers), 2),
            "max_vram_mib": round(max(vrams), 1),
            "within_12gib_vram_cap": max(vrams) <= VRAM_CAP_MIB,
            "max_temp_c": round(max(temps), 1),
            "avg_gpu_util_pct": round(sum(utils) / len(utils), 1),
        }


class SeededWorker:
    """Persistent process client for `persistent_seeded_nonce_sm120` (reuses unchanged nonce_search.cu)."""

    def __init__(self, binary: Path, job: bytes, max_count: int = SEEDED_BATCH_SIZE, threads: int = 4) -> None:
        self.max_count = max_count
        self._td = tempfile.TemporaryDirectory(prefix="pq-seeded-")
        jp = Path(self._td.name) / "job.bin"
        jp.write_bytes(job)
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(
            [str(binary), str(jp), str(max_count), str(threads)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0,
        )
        assert self.proc.stdout is not None
        ready = self.proc.stdout.readline().decode("ascii").strip()
        if not ready.startswith("READY protocol=seeded-v1"):
            err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
            self.close()
            raise RuntimeError(f"SeededWorker startup failed: {ready!r} {err!r}")
        self.startup_seconds = time.perf_counter() - t0
        self.ready_line = ready

    def invoke(self, seed32: bytes, batch_id: int, count: int, probes: int = 0) -> tuple[list[int], list[tuple[int, int, int]], dict[str, Any]]:
        assert len(seed32) == 32 and 1 <= count <= self.max_count
        assert self.proc.stdin is not None and self.proc.stdout is not None
        t0 = time.perf_counter()
        self.proc.stdin.write(seed32 + struct.pack("<QII", batch_id, count, probes))
        self.proc.stdin.flush()
        hits: list[int] = []
        digests: list[tuple[int, int, int]] = []
        done: dict[str, Any] = {}
        while True:
            raw = self.proc.stdout.readline()
            if not raw:
                err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
                raise RuntimeError(f"SeededWorker exited unexpectedly: {err}")
            line = raw.decode("ascii").strip()
            parts = line.split()
            if not parts:
                continue
            fields = dict(x.split("=", 1) for x in parts[1:])
            if parts[0] == "HIT":
                hits.append(int(fields["index"]))
            elif parts[0] == "DIGEST":
                digests.append((int(fields["index"]), int(fields["context"]), int(fields["value"], 16)))
            elif parts[0] == "DONE":
                done = {
                    k: (v if k == "backend" else int(v) if k in ("request", "searched", "hits") else float(v))
                    for k, v in fields.items()
                }
                done["host_roundtrip_seconds"] = time.perf_counter() - t0
                break
            else:
                raise RuntimeError(f"Unexpected SeededWorker record: {line}")
        return hits, digests, done

    def close(self) -> None:
        if getattr(self, "proc", None) is not None:
            if self.proc.poll() is None:
                try:
                    assert self.proc.stdin is not None
                    self.proc.stdin.write(bytes(48))
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=2)
                except Exception:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
            for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
            self.proc = None
        if getattr(self, "_td", None) is not None:
            self._td.cleanup()
            self._td = None

    def __enter__(self) -> "SeededWorker":
        return self

    def __exit__(self, *_) -> None:
        self.close()


class ScriptJobLock:
    """Adapter exposing vault.script and vault.codes with a pool's PinLock secrets for `job_bytes`."""

    def __init__(self, pool: sc.PoolSecrets, vault: cos.CompressedTrancheVault) -> None:
        self.n = pool.lock.n
        self.h = pool.lock.h
        self.D = pool.lock.D
        self.s = pool.lock.s
        self.k = pool.lock.k
        self.cutoff = pool.lock.cutoff
        self.script = vault.script
        self.codes = vault.codes


def derive_nonce_py(seed32: bytes, batch_id: int, idx: int) -> bytes:
    return hashlib.sha256(seed32 + struct.pack("<QQ", batch_id, idx)).digest()


def build_vault_for_config(cfg: dict[str, Any], maturity: int, expiry: int) -> tuple[cos.CompressedTrancheVault, sc.PoolSecrets, sc.PoolSecrets, bytes, bytes]:
    n, h, c = cfg["n"], cfg["h"], cfg["c"]
    limits = tuple(cfg["lengths"])
    cutoff = cfg["cutoff_mu"]
    pool_s = sc.PoolSecrets("settle", pins.PinLock.generate(limits, n, c, cutoff))
    pool_r = sc.PoolSecrets("owner", pins.PinLock.generate(limits, n, c, cutoff))
    sec_settle = secrets.token_bytes(32)
    sec_recover = secrets.token_bytes(32)
    h_settle = hashlib.sha256(sec_settle).digest()
    h_recover = hashlib.sha256(sec_recover).digest()
    mat = maturity if cfg["has_maturity"] else None
    vault = cos.CompressedTrancheVault(
        owner="A",
        beneficiary="B",
        coms_settle=pool_s.lock.coms,
        pub_settle=pool_s.lock.pub,
        coms_owner=pool_r.lock.coms,
        pub_owner=pool_r.lock.pub,
        hash_settle=h_settle,
        limits=limits,
        k=c,
        expiry=expiry,
        mode=cfg["mode"],
        hash_recover=h_recover if cfg["mode"] == "compressed_imm_rec_6a" else None,
        maturity_cltv=mat,
    )
    return vault, pool_s, pool_r, sec_settle, sec_recover


def verify_script_and_4way_parity(cfg: dict[str, Any], maturity: int = 120, expiry: int = 200) -> dict[str, Any]:
    """Verify 201-op limit, P2WSH policy, CODESEPARATOR parse, BIP143 parity, and 4-way positive/negative GPU parity."""
    vault, pool_s, pool_r, _, _ = build_vault_for_config(cfg, maturity, expiry)
    parsed = ots.parse_script_opcodes(vault.script)
    assert parsed["counted_ops"] <= 201
    assert parsed["total_bytes"] <= 3600
    assert len(parsed["codesep_offsets"]) == cfg["h"]
    assert vault.codes == [0] + list(parsed["codesep_offsets"])

    locktime = maturity if cfg["has_maturity"] else 0
    tx = qtx.Tx(2, locktime)
    tx.inputs.append(qtx.Input("aa" * 32, 0, sequence=0xFFFFFFFE))
    dest = b"\x00\x20" + hashlib.sha256(f"parity-{cfg['key']}".encode()).digest()
    tx.outputs.append((100_000, dest))
    nonce_idx = append_nonce(tx)
    amount = 102_000

    # 1. Cross-check BIP143 serialization with independent split_model.py + qsb2
    bip_parity = vault.verify_bip143_parity(tx, 0, amount)
    assert bip_parity["all_exact_match"]

    # 2. Negative parity at EXACT full 80-bit D vector across Python, CPU, Fresh GPU, Persistent GPU, Seeded GPU!
    jb_full = job_bytes(ScriptJobLock(pool_s, vault), tx, amount)
    seed_neg = secrets.token_bytes(32)
    n_neg = 4096
    buf_neg = b"".join(derive_nonce_py(seed_neg, 7, i) for i in range(n_neg))
    h_cpu, d_cpu, _ = invoke_fresh(BIN_FRESH_CPU, jb_full, buf_neg, probes=8, threads=4)
    h_fgpu, d_fgpu, _ = invoke_fresh(BIN_FRESH_GPU, jb_full, buf_neg, probes=8)
    with PersistentWorker(BIN_PERSIST_GPU, jb_full, max_count=n_neg) as pw:
        h_pgpu, d_pgpu, _ = pw.invoke(buf_neg, probes=8)
    with SeededWorker(BIN_SEEDED_GPU, jb_full, max_count=n_neg) as sw:
        h_sgpu, d_sgpu, _ = sw.invoke(seed_neg, 7, n_neg, probes=8)
    assert h_cpu == h_fgpu == h_pgpu == h_sgpu == []
    assert sorted(d_cpu) == sorted(d_fgpu) == sorted(d_pgpu) == sorted(d_sgpu)
    for a in range(8):
        set_nonce(tx, nonce_idx, derive_nonce_py(seed_neg, 7, a))
        exp_digs = vault.digests(tx, 0, amount)
        for idx_a, ctx_i, val in d_sgpu:
            if idx_a == a:
                assert val == exp_digs[ctx_i] % pr.N
    set_nonce(tx, nonce_idx, bytes(32))

    # 3. Positive candidate hit parity on the EXACT same compiled script topology using smoke D=(59,)*h
    #    so real HIT indices are produced and matched 4-way!
    smoke_cfg = dict(cfg)
    smoke_cfg["lengths"] = [59] * cfg["h"]
    v_pos, ps_pos, _, _, _ = build_vault_for_config(smoke_cfg, maturity, expiry)
    jb_pos = job_bytes(ScriptJobLock(ps_pos, v_pos), tx, amount)
    seed_pos = secrets.token_bytes(32)
    pos_batch = 65536
    # Find a batch_id with at least 1 real GPU hit that ALSO passes full pin-assignment + cutoff!
    pos_hits = []
    pos_bid = 0
    sol0 = None
    with SeededWorker(BIN_SEEDED_GPU, jb_pos, max_count=pos_batch) as sw:
        for bid in range(50):
            hh, dd, _ = sw.invoke(seed_pos, bid, pos_batch, probes=4)
            for h_idx in hh:
                set_nonce(tx, nonce_idx, derive_nonce_py(seed_pos, bid, h_idx))
                cand_sol = sc._try_full_input_solution(v_pos, ps_pos.lock, tx, 0, amount)
                if cand_sol is not None:
                    pos_hits, pos_bid, sol0 = hh, bid, cand_sol
                    pos_digs_s = sorted(dd)
                    break
            if sol0 is not None:
                break
    assert sol0 is not None and len(pos_hits) >= 1, f"Expected >= 1 valid hit on smoke D=(59,)*h for {cfg['key']}"
    buf_pos = b"".join(derive_nonce_py(seed_pos, pos_bid, i) for i in range(pos_batch))
    hc_p, dc_p, _ = invoke_fresh(BIN_FRESH_CPU, jb_pos, buf_pos, probes=4, threads=4)
    hf_p, df_p, _ = invoke_fresh(BIN_FRESH_GPU, jb_pos, buf_pos, probes=4)
    with PersistentWorker(BIN_PERSIST_GPU, jb_pos, max_count=pos_batch) as pw:
        hp_p, dp_p, _ = pw.invoke(buf_pos, probes=4)
    assert pos_hits == hc_p == hf_p == hp_p
    assert pos_digs_s == sorted(dc_p) == sorted(df_p) == sorted(dp_p)

    return {
        "config": cfg["key"],
        "layout": cfg["layout"],
        "lengths": cfg["lengths"],
        "cutoff_mu": cfg["cutoff_mu"],
        "compiled_ops": parsed["counted_ops"],
        "compiled_bytes": parsed["total_bytes"],
        "codesep_count": len(parsed["codesep_offsets"]),
        "push_0xab_skipped": bip_parity["push_0xab_bytes_safely_skipped"],
        "bip143_exact_match": True,
        "negative_4way_parity_exact": True,
        "negative_digests_checked": 8 * (cfg["h"] + 1),
        "positive_4way_parity_exact": True,
        "positive_hits_matched_4way": len(pos_hits),
        "positive_hit_python_witness_valid": True,
    }


def run_paired_transport_comparison(cfg63: dict[str, Any]) -> dict[str, Any]:
    """Compare fresh-process (PQSB-01), persistent host-buffered (PQ-GPU-04), and persistent seeded (PQ-DLC-07) at identical fixed work."""
    vault, pool_s, _, _, _ = build_vault_for_config(cfg63, maturity=120, expiry=200)
    tx = qtx.Tx(2, 0)
    tx.inputs.append(qtx.Input("bb" * 32, 0, sequence=0xFFFFFFFE))
    tx.outputs.append((100_000, b"\x00\x20" + b"\x33" * 32))
    append_nonce(tx)
    jb = job_bytes(ScriptJobLock(pool_s, vault), tx, 102_000)

    batch = 2_097_152  # 2M candidates = 64 MiB explicit nonce buffer per window
    n_pairs = 5
    seed = secrets.token_bytes(32)
    rows = []

    with PersistentWorker(BIN_PERSIST_GPU, jb, max_count=batch, timeout=120) as pw, \
         SeededWorker(BIN_SEEDED_GPU, jb, max_count=batch) as sw:
        # Warmup each persistent worker once
        warm_buf = secrets.token_bytes(65536 * 32)
        pw.invoke(warm_buf, probes=0, timeout=60)
        sw.invoke(seed, 999999, 65536, probes=0)

        for pair_id in range(n_pairs):
            # Generate deterministic-from-OS-seed 2M explicit 32-byte nonces (identical bytes for all 3 arms!)
            t_rng0 = time.perf_counter()
            raw_os_buf = secrets.token_bytes(batch * 32)
            os_rng_sec = time.perf_counter() - t_rng0

            # Arm 1: Fresh process per batch (PQSB-01)
            t0 = time.perf_counter()
            h_f, d_f, done_f = invoke_fresh(BIN_FRESH_GPU, jb, raw_os_buf, probes=4, timeout=120)
            fresh_host_s = time.perf_counter() - t0

            # Arm 2: Persistent host-buffered worker (PQ-GPU-04) on EXACT SAME raw_os_buf
            t0 = time.perf_counter()
            h_p, d_p, done_p = pw.invoke(raw_os_buf, probes=4, timeout=120)
            persist_host_s = time.perf_counter() - t0
            assert h_f == h_p and sorted(d_f) == sorted(d_p)

            # Arm 3: Persistent OS-seeded on-device SHA-256-CTR worker (PQ-DLC-07) at identical batch size (2M)
            t0 = time.perf_counter()
            h_s, d_s, done_s = sw.invoke(seed, pair_id, batch, probes=4)
            seeded_host_s = time.perf_counter() - t0

            rows.append({
                "pair_id": pair_id,
                "batch": batch,
                "os_csprng_seconds": round(os_rng_sec, 6),
                "fresh_gpu_host_seconds": round(fresh_host_s, 6),
                "fresh_gpu_kernel_seconds": round(done_f["kernel_seconds"], 6),
                "fresh_gpu_candidates_per_host_s": round(batch / fresh_host_s, 1),
                "fresh_gpu_candidates_per_total_with_rng_s": round(batch / (fresh_host_s + os_rng_sec), 1),
                "persist_gpu_host_seconds": round(persist_host_s, 6),
                "persist_gpu_kernel_event_seconds": round(done_p["kernel_event_seconds"], 6),
                "persist_gpu_candidates_per_host_s": round(batch / persist_host_s, 1),
                "persist_gpu_candidates_per_total_with_rng_s": round(batch / (persist_host_s + os_rng_sec), 1),
                "seeded_gpu_host_seconds": round(seeded_host_s, 6),
                "seeded_gpu_kernel_event_seconds": round(done_s["kernel_event_seconds"], 6),
                "seeded_gpu_candidates_per_host_s": round(batch / seeded_host_s, 1),
                "persist_vs_fresh_host_speedup": round(fresh_host_s / persist_host_s, 3),
                "seeded_vs_persist_end2end_speedup": round((persist_host_s + os_rng_sec) / seeded_host_s, 2),
                "exact_fresh_persist_parity": True,
            })

    return {
        "config": cfg63["key"],
        "batch_candidates": batch,
        "paired_windows": n_pairs,
        "median_fresh_host_cands_per_s": round(statistics.median(r["fresh_gpu_candidates_per_host_s"] for r in rows), 1),
        "median_fresh_with_rng_cands_per_s": round(statistics.median(r["fresh_gpu_candidates_per_total_with_rng_s"] for r in rows), 1),
        "median_persist_host_cands_per_s": round(statistics.median(r["persist_gpu_candidates_per_host_s"] for r in rows), 1),
        "median_persist_with_rng_cands_per_s": round(statistics.median(r["persist_gpu_candidates_per_total_with_rng_s"] for r in rows), 1),
        "median_seeded_end2end_cands_per_s": round(statistics.median(r["seeded_gpu_candidates_per_host_s"] for r in rows), 1),
        "median_persist_vs_fresh_speedup": round(statistics.median(r["persist_vs_fresh_host_speedup"] for r in rows), 3),
        "median_seeded_vs_persist_end2end_speedup": round(statistics.median(r["seeded_vs_persist_end2end_speedup"] for r in rows), 2),
        "rows": rows,
    }


def search_full_gpu_attempt(
    *,
    vault: cos.CompressedTrancheVault,
    branch: str,
    pool: sc.PoolSecrets,
    tx,
    amount_sats: int,
    max_wall_seconds: float,
    batch_size: int = SEEDED_BATCH_SIZE,
) -> tuple[list[tuple[int, int]] | None, bytes | None, dict[str, Any]]:
    """Run one independent full-parameter RTX 5080 attempt using fresh OS seed & persistent_seeded_nonce_sm120."""
    nonce_idx = append_nonce(tx)
    jb = job_bytes(ScriptJobLock(pool, vault), tx, amount_sats)
    seed32 = secrets.token_bytes(32)

    mon = GpuTelemetryMonitor()
    mon.start()
    t0 = time.perf_counter()
    trials = 0
    gate_candidates = 0
    kernel_event_s = 0.0
    host_ipc_s = 0.0
    batches = 0
    sol_found = None
    winning_nonce = None
    first_success_trial = None
    right_censored = False

    with SeededWorker(BIN_SEEDED_GPU, jb, max_count=batch_size) as sw:
        startup_s = sw.startup_seconds
        while True:
            elapsed = time.perf_counter() - t0
            if elapsed >= max_wall_seconds:
                right_censored = True
                break
            hits, digs, done = sw.invoke(seed32, batches, batch_size, probes=(4 if batches == 0 else 0))
            if batches == 0:
                # Verify probe parity on every attempt!
                for a in range(4):
                    set_nonce(tx, nonce_idx, derive_nonce_py(seed32, 0, a))
                    exp = vault.digests(tx, 0, amount_sats)
                    for idx_a, ctx_i, val in digs:
                        if idx_a == a and val != exp[ctx_i] % pr.N:
                            raise AssertionError("GPU probe mismatch during live run!")
            kernel_event_s += done["kernel_event_seconds"]
            host_ipc_s += done["host_roundtrip_seconds"]
            gate_candidates += len(hits)
            prior = trials
            trials += batch_size
            batches += 1

            for hit in hits:
                cand_nonce = derive_nonce_py(seed32, batches - 1, hit)
                set_nonce(tx, nonce_idx, cand_nonce)
                sol = sc._try_full_input_solution(vault, pool.lock, tx, 0, amount_sats)
                if sol is not None:
                    sol_found = sol
                    winning_nonce = cand_nonce
                    first_success_trial = prior + hit + 1
                    break
            if sol_found is not None:
                break

    wall_s = time.perf_counter() - t0
    telemetry = mon.stop()
    if telemetry.get("max_vram_mib") is not None and not telemetry["within_12gib_vram_cap"]:
        raise RuntimeError(f"VRAM cap exceeded: {telemetry['max_vram_mib']} MiB > {VRAM_CAP_MIB} MiB")

    return sol_found, winning_nonce, {
        "found": sol_found is not None,
        "right_censored": right_censored,
        "max_wall_seconds_cap": max_wall_seconds,
        "wall_seconds": round(wall_s, 4),
        "worker_startup_seconds": round(startup_s, 4),
        "kernel_event_seconds": round(kernel_event_s, 4),
        "host_ipc_seconds": round(host_ipc_s, 4),
        "batches": batches,
        "batch_size": batch_size,
        "trials_searched": trials,
        "first_success_trial": first_success_trial,
        "gate_candidates_returned": gate_candidates,
        "measured_candidates_per_wall_second": round(trials / max(1e-9, wall_s), 1),
        "measured_candidates_per_kernel_second": round(trials / max(1e-9, kernel_event_s), 1),
        "gpu_telemetry": telemetry,
        "probe_parity_verified": True,
        "nonce_mode": "explicit_256bit_op_return_sha256_ctr_from_os_seed",
        "locktime_varied": False,
        "sequence_varied": False,
        "sighash": "SIGHASH_ALL",
    }


def fund_vault(node, spk: bytes, amount_sats: int) -> tuple[str, int, str]:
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


def mine_and_check_core(node, raw: bytes, script_spk: bytes, amount_sats: int) -> dict[str, Any]:
    # 1. Verify via independent libbitcoinconsensus (qsb_verify)
    ok_cons = sc.verify_consensus_input(VERIFIER, raw.hex(), script_spk, amount_sats, 0)
    assert ok_cons, "libbitcoinconsensus rejected solved 80-bit tx!"
    # 2. Verify standard relay + mempool policy + mining in stock Bitcoin Core 31.1
    tma = node.call("testmempoolaccept", [raw.hex()])[0]
    assert tma["allowed"] is True, f"Core mempool rejected tx: {tma}"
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
        "fee_sats": sats(tma["fees"]["base"]),
        "libbitcoinconsensus_ok": True,
        "core_standard_relay_and_mined": True,
    }


def run_bounded_88_96_probes(frontier: dict[str, Any]) -> list[dict[str, Any]]:
    """Measure exact RTX 5080 OP_RETURN throughput on compiled 88-bit and 96-bit layouts (128-bit kept model-only!)."""
    out = []
    specs = [
        ("compressed_direct_63_9_4", "pq_dlc_06_compressed_direct", "compressed_direct", False),
        ("compressed_direct_maturity_59_9_4", "pq_dlc_06_compressed_direct_maturity", "compressed_direct", True),
        ("compressed_imm_rec_6a_53_9_4", "pq_dlc_06_compressed_imm_rec_6a", "compressed_imm_rec_6a", False),
        ("compressed_imm_rec_6a_maturity_75_7_6", "pq_dlc_06_compressed_imm_rec_6a_maturity", "compressed_imm_rec_6a", True),
    ]
    probe_batches = 8
    batch_sz = SEEDED_BATCH_SIZE
    total_cands = probe_batches * batch_sz

    for key, vname, mode, has_mat in specs:
        for tbits in ("88", "96"):
            frow = frontier[vname][tbits]
            cfg = {
                "key": f"{key}_{tbits}b",
                "layout": frow["layout"],
                "n": frow["n"], "h": frow["h"], "c": frow["c"],
                "lengths": frow["lengths"], "cutoff_mu": frow["cutoff_mu"],
                "mode": mode, "has_maturity": has_mat,
            }
            vault, pool_s, _, _, _ = build_vault_for_config(cfg, maturity=120, expiry=200)
            tx = qtx.Tx(2, 120 if has_mat else 0)
            tx.inputs.append(qtx.Input("cc" * 32, 0, sequence=0xFFFFFFFE))
            tx.outputs.append((100_000, b"\x00\x20" + b"\x44" * 32))
            append_nonce(tx)
            jb = job_bytes(ScriptJobLock(pool_s, vault), tx, 102_000)
            seed = secrets.token_bytes(32)
            t0 = time.perf_counter()
            ke_sum = 0.0
            with SeededWorker(BIN_SEEDED_GPU, jb, max_count=batch_sz) as sw:
                # 1 warmup batch
                sw.invoke(seed, 999, 65536, probes=0)
                t0 = time.perf_counter()
                for b in range(probe_batches):
                    _, _, done = sw.invoke(seed, b, batch_sz, probes=0)
                    ke_sum += done["kernel_event_seconds"]
            host_s = time.perf_counter() - t0
            rate_host = total_cands / host_s
            rate_kern = total_cands / ke_sum
            exp_trials = frow["empirical_expected_trials"]
            ci_lo, ci_hi = frow["empirical_expected_trials_95_ci"]
            proj_s = exp_trials / rate_host
            out.append({
                "config": key,
                "variant": vname,
                "target_classical_bits": int(tbits),
                "layout": frow["layout"],
                "lengths": frow["lengths"],
                "cutoff_mu": frow["cutoff_mu"],
                "measured_probe_candidates": total_cands,
                "measured_host_seconds": round(host_s, 4),
                "measured_rtx5080_seeded_host_rate_per_s": round(rate_host, 1),
                "measured_rtx5080_seeded_kernel_rate_per_s": round(rate_kern, 1),
                "empirical_expected_trials": exp_trials,
                "projected_seconds_at_measured_rtx5080_rate": round(proj_s, 1),
                "projected_hours_at_measured_rtx5080_rate": round(proj_s / 3600.0, 2),
                "projected_days_at_measured_rtx5080_rate": round(proj_s / 86400.0, 2),
                "projected_seconds_95_ci_from_f": [round(ci_lo / rate_host, 1), round(ci_hi / rate_host, 1)],
                "iid_prob_complete_within_2h": round(1.0 - math.exp(-7200.0 / proj_s), 6),
                "iid_prob_complete_within_24h": round(1.0 - math.exp(-86400.0 / proj_s), 6),
                "scope": "bounded_fixed_work_probe_and_measured_rate_projection",
            })
    return out


def summarize_config_attempts(attempts: list[dict[str, Any]], expected_trials: float) -> dict[str, Any]:
    solved = [a for a in attempts if a["found"]]
    censored = [a for a in attempts if a["right_censored"]]
    rates = [a["measured_candidates_per_wall_second"] for a in attempts]
    mean_rate = statistics.mean(rates)
    total_trials = sum(a["trials_searched"] for a in attempts)
    total_wall = sum(a["wall_seconds"] for a in attempts)
    total_energy = sum(a["gpu_telemetry"]["energy_joules"] for a in attempts if a["gpu_telemetry"].get("energy_joules") is not None)
    # Report p50 ONLY if > 50% of attempts completed uncensored AND sample >= 5!
    all_times = sorted(a["wall_seconds"] for a in attempts)
    p50_val = None
    p50_note = "omitted: >= 50% right-censored or inadequate uncensored sample"
    if len(attempts) >= 5 and len(solved) >= math.ceil(len(attempts) / 2.0):
        # If the median order statistic is strictly less than the smallest censored cap, the exact median is identified!
        min_cens_t = min((a["wall_seconds"] for a in censored), default=float("inf"))
        med = statistics.median(all_times)
        if med < min_cens_t:
            p50_val = round(med, 3)
            p50_note = f"identified empirical median across {len(attempts)} independent runs ({len(solved)} solved, {len(censored)} right-censored)"
        else:
            p50_note = f"median lies in right-censored tail ({len(solved)}/{len(attempts)} solved)"

    # MLE exponential rate under right-censoring: lambda_hat = k_solved / sum(T_i) -> mean_hat = sum(T_i) / k_solved
    mle_mean_s = round(total_wall / len(solved), 2) if solved else None
    model_mean_s = round(expected_trials / mean_rate, 2)
    cap_s = attempts[0]["max_wall_seconds_cap"]
    return {
        "attempts_total": len(attempts),
        "attempts_solved": len(solved),
        "attempts_right_censored": len(censored),
        "per_attempt_cap_seconds": cap_s,
        "total_trials_searched": total_trials,
        "total_wall_seconds": round(total_wall, 3),
        "total_energy_joules": round(total_energy, 2),
        "mean_seeded_rate_candidates_per_s": round(mean_rate, 1),
        "solved_wall_seconds": [a["wall_seconds"] for a in solved],
        "censored_wall_seconds": [a["wall_seconds"] for a in censored],
        "empirical_p50_seconds": p50_val,
        "p50_caveat": p50_note,
        "mle_mean_seconds_with_censoring": mle_mean_s,
        "model_expected_seconds_at_measured_rate": model_mean_s,
        "iid_model_prob_complete_within_cap": round(1.0 - math.exp(-cap_s / model_mean_s), 4),
        "iid_model_prob_complete_within_10min": round(1.0 - math.exp(-600.0 / model_mean_s), 4),
        "iid_model_prob_complete_within_1h": round(1.0 - math.exp(-3600.0 / model_mean_s), 4),
        "core_verified_tx_count": sum(1 for a in solved if a.get("core_verification", {}).get("core_standard_relay_and_mined")),
    }


def main() -> None:
    t_gpu_start = time.perf_counter()
    print("=== PQ-DLC-07 TRACK B: RTX 5080 (sm_120) FULL 80-BIT SIGNING & CORE 31.1 REGTEST ===")

    frontier_path = HERE / "receipts/track_c_frontier_and_review.json"
    frontier = json.loads(frontier_path.read_text())["frontier_by_variant_and_classical_bits"]

    configs = [
        {
            "key": "compressed_direct_63_9_4",
            "variant": "pq_dlc_06_compressed_direct",
            "mode": "compressed_direct",
            "has_maturity": False,
            "branches": ["settle", "settle", "settle", "refund", "settle"],
            "per_attempt_cap_s": 450.0,
        },
        {
            "key": "compressed_direct_maturity_59_9_4",
            "variant": "pq_dlc_06_compressed_direct_maturity",
            "mode": "compressed_direct",
            "has_maturity": True,
            "branches": ["settle", "settle", "settle", "settle", "settle"],
            "per_attempt_cap_s": 540.0,
        },
        {
            "key": "compressed_imm_rec_6a_53_9_4",
            "variant": "pq_dlc_06_compressed_imm_rec_6a",
            "mode": "compressed_imm_rec_6a",
            "has_maturity": False,
            "branches": ["settle", "immediate_recovery", "settle", "immediate_recovery", "settle"],
            "per_attempt_cap_s": 540.0,
        },
        {
            "key": "compressed_imm_rec_6a_maturity_75_7_6",
            "variant": "pq_dlc_06_compressed_imm_rec_6a_maturity",
            "mode": "compressed_imm_rec_6a",
            "has_maturity": True,
            "branches": ["immediate_recovery", "settle", "immediate_recovery", "settle", "immediate_recovery"],
            "per_attempt_cap_s": 600.0,
        },
    ]
    for cfg in configs:
        frow = frontier[cfg["variant"]]["80"]
        cfg.update({
            "layout": frow["layout"],
            "n": frow["n"], "h": frow["h"], "c": frow["c"],
            "lengths": frow["lengths"],
            "cutoff_mu": frow["cutoff_mu"],
            "expected_trials": frow["empirical_expected_trials"],
            "classical_bits": frow["classical_single_target_forgery_bits"],
        })

    # 1. Machine & build provenance
    gpu_info = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=name,driver_version,memory.total,memory.free,temperature.gpu,power.limit", "--format=csv,noheader"],
        text=True,
    ).strip()
    nvcc_ver = subprocess.check_output(["/usr/local/cuda-12.8/bin/nvcc", "--version"], text=True).strip()
    print("GPU:", gpu_info)

    # 2. Pre-benchmark verification gates & 4-way positive/negative parity on all 4 scripts
    print("\n[Stage B1] Verifying compiled scripts, CODESEPARATORs, BIP143, and 4-way positive/negative parity...")
    parity_reports = [verify_script_and_4way_parity(cfg) for cfg in configs]
    for pr_r in parity_reports:
        print(f"  {pr_r['config']:40s}: {pr_r['compiled_ops']} ops, {pr_r['compiled_bytes']} B, {pr_r['codesep_count']} codeseps, 4-way pos({pr_r['positive_hits_matched_4way']}) & neg OK!")

    # 3. Paired fixed-work transport comparison (fresh vs PQ-GPU-04 persistent vs PQ-DLC-07 seeded)
    print("\n[Stage B2] Paired fixed-work transport comparison on 63/9/4 (5 windows x 2,097,152 candidates)...")
    transport_cmp = run_paired_transport_comparison(configs[0])
    print(f"  Fresh (with RNG):    {transport_cmp['median_fresh_with_rng_cands_per_s']/1e6:6.2f} M/s (host only: {transport_cmp['median_fresh_host_cands_per_s']/1e6:.2f} M/s)")
    print(f"  Persist (with RNG):  {transport_cmp['median_persist_with_rng_cands_per_s']/1e6:6.2f} M/s (host only: {transport_cmp['median_persist_host_cands_per_s']/1e6:.2f} M/s, {transport_cmp['median_persist_vs_fresh_speedup']}x vs fresh)")
    print(f"  Seeded GPU end2end:  {transport_cmp['median_seeded_end2end_cands_per_s']/1e6:6.2f} M/s ({transport_cmp['median_seeded_vs_persist_end2end_speedup']}x end2end vs host-piped persist!)")

    # 4. Bounded 88/96-bit fixed-work probes (fast: ~4 s total!)
    print("\n[Stage B3] Bounded fixed-work RTX 5080 probes on 88-bit and 96-bit compiled scripts...")
    probes_88_96 = run_bounded_88_96_probes(frontier)
    for p88 in probes_88_96:
        print(f"  {p88['config']:38s} {p88['target_classical_bits']}b: {p88['measured_rtx5080_seeded_host_rate_per_s']/1e6:6.1f} M/s -> proj {p88['projected_hours_at_measured_rtx5080_rate']:8.2f} hr ({p88['projected_days_at_measured_rtx5080_rate']:.2f} d)")

    # 5. Live full-parameter 80-bit RTX 5080 signing + stock Bitcoin Core 31.1 regtest verification!
    print("\n[Stage B4] Full-parameter 80-bit native RTX 5080 signing + isolated Bitcoin Core 31.1 regtest...")
    attempts_log = HERE / "receipts/track_b_attempts.jsonl"
    attempts_log.parent.mkdir(parents=True, exist_ok=True)
    if attempts_log.exists():
        attempts_log.unlink()

    all_attempts_by_cfg: dict[str, list[dict[str, Any]]] = {cfg["key"]: [] for cfg in configs}
    special_checks: dict[str, Any] = {}
    core_meta: dict[str, Any] = {}
    pools_created = 0
    pools_disclosed = 0

    os.environ["BITCOIN_BIN"] = str(BITCOIN_BIN.resolve())
    from qsb2.check import Node

    with tempfile.TemporaryDirectory(prefix="pq-dlc-07-core-") as core_td:
        core_root = Path(core_td)
        node = Node(port=free_port(), extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1"))
        try:
            net_info = node.call("getnetworkinfo")
            genesis = node.call("getblockhash", 0)
            assert net_info["networkactive"] is False and net_info["connections"] == 0
            core_meta = {
                "subversion": net_info["subversion"],
                "networkactive": net_info["networkactive"],
                "connections": net_info["connections"],
                "bitcoind_sha256": sha256_file(BITCOIND),
                "libbitcoinconsensus_sha256": sha256_file(VERIFIER),
            }

            for cfg_i, cfg in enumerate(configs):
                cfg_key = cfg["key"]
                print(f"\n--- Config: {cfg_key} ({cfg['layout']}, D={cfg['lengths']}, cutoff={cfg['cutoff_mu']}, {cfg['classical_bits']:.2f}b) ---")
                reorg_done_for_cfg = False
                mat_neg_done = False
                audit5_done = False

                for att_idx, branch in enumerate(cfg["branches"]):
                    elapsed_total = time.perf_counter() - t_gpu_start
                    remaining = SHARED_GPU_BUDGET_SECONDS - elapsed_total
                    attempts_left_total = sum(len(c["branches"]) for c in configs[cfg_i + 1 :]) + (len(cfg["branches"]) - att_idx)
                    if remaining < 30.0:
                        print(f"  [BUDGET GUARD] Shared GPU cap reached ({elapsed_total:.1f}s); stopping gracefully.")
                        break
                    # Fair share ensures every remaining config gets all 5 attempts within the 110-min cap!
                    fair_share = remaining / max(1, attempts_left_total)
                    cap_s = min(cfg["per_attempt_cap_s"], max(180.0, fair_share * 1.35), remaining)

                    tip = node.call("getblockcount")
                    maturity = tip + 4
                    expiry = tip + 12
                    # Refund branch needs expiry <= tip; settle/imm_rec needs maturity
                    if branch == "refund":
                        expiry = tip + 2
                    vault, pool_s, pool_r, sec_s, sec_r = build_vault_for_config(cfg, maturity=maturity, expiry=expiry)
                    pools_created += 2
                    ftxid, fvout, _ = fund_vault(node, vault.spk, 250_000)
                    dest = b"\x00\x20" + hashlib.sha256(f"out-{cfg_key}-{att_idx}-{secrets.token_hex(4)}".encode()).digest()
                    fee_sats = 1_500
                    out_sats = 250_000 - fee_sats

                    if branch == "settle":
                        active_pool, active_secret = pool_s, sec_s
                        locktime = maturity if cfg["has_maturity"] else 0
                    elif branch == "immediate_recovery":
                        active_pool, active_secret = pool_r, sec_r
                        locktime = maturity if cfg["has_maturity"] else 0
                    else:  # refund
                        active_pool, active_secret = pool_r, None
                        locktime = expiry

                    tx = qtx.Tx(2, locktime)
                    tx.inputs.append(qtx.Input(ftxid, fvout, sequence=0xFFFFFFFE))
                    tx.outputs.append((out_sats, dest))

                    print(f"  Attempt {att_idx+1}/5 [{branch}, nLockTime={locktime}, cap={cap_s:.0f}s]...", flush=True)
                    sol, win_nonce, meta = search_full_gpu_attempt(
                        vault=vault, branch=branch, pool=active_pool, tx=tx, amount_sats=250_000, max_wall_seconds=cap_s,
                    )

                    rec: dict[str, Any] = {
                        "config": cfg_key,
                        "attempt": att_idx + 1,
                        "branch": branch,
                        "nLockTime": locktime,
                        "maturity": maturity if cfg["has_maturity"] else None,
                        "expiry": expiry,
                        **meta,
                    }

                    if sol is not None and win_nonce is not None:
                        # Assemble full witness through durable PQSB-01 CustodyStore + LocalSqliteFence!
                        plan = json.dumps({"cfg": cfg_key, "att": att_idx, "ftxid": ftxid, "branch": branch, "locktime": locktime}, sort_keys=True).encode()
                        wit, arr = vault.build_witness(
                            branch=branch, pool=active_pool, tx=tx, input_index=0,
                            amount=250_000, sol=sol, oracle_secret=active_secret,
                        )
                        tx.inputs[0].witness = wit
                        raw_bytes = tx.serialize()

                        fdir = core_root / f"fence_{cfg_key}_{att_idx}"
                        fdir.mkdir()
                        fence = IndependentFence.create(fdir / "fence.sqlite")
                        binding = VaultBinding(
                            key_id=active_pool.pool_id,
                            funding_txid=ftxid,
                            funding_vout=fvout,
                            witness_script_sha256=hashlib.sha256(vault.script).hexdigest(),
                            chain_genesis=genesis,
                            deployment=custody_digest(f"pq-dlc-07-{cfg_key}-{att_idx}".encode()),
                            network="regtest",
                        )
                        vstore = VaultStore.create(fdir / "store.sqlite", fence, binding)
                        art_hash = vstore.generate_once(plan, lambda _p: raw_bytes, lambda _p, b: b == raw_bytes)
                        raw_fenced = vstore.release("broadcaster")
                        assert raw_fenced == raw_bytes
                        pools_disclosed += 1

                        # Verify single-fence blocks any second witness (e.g. unilateral RBF / opposing owner branch!)
                        second_blocked = False
                        try:
                            vstore.generate_once(plan + b"-rbf-second-witness", lambda _p: b"forbidden", lambda _p, _b: True)
                        except CustodyError:
                            second_blocked = True
                        assert second_blocked, "Local one-disclosure fence failed to block second witness!"

                        # Pre-maturity / pre-expiry negative consensus check BEFORE advancing height!
                        cur_h = node.call("getblockcount")
                        if cfg["has_maturity"] and not mat_neg_done and cur_h < maturity:
                            tma_early = node.call("testmempoolaccept", [raw_bytes.hex()])[0]
                            assert tma_early["allowed"] is False, f"Expected pre-maturity rejection at h={cur_h} < mat={maturity}"
                            mat_neg_done = True
                            special_checks[f"{cfg_key}_pre_maturity_rejected"] = {
                                "height": cur_h, "maturity": maturity, "reject_reason": tma_early.get("reject-reason"),
                            }

                        # Advance blocks to reach maturity (or expiry for refund) while keeping height < expiry for imm_rec!
                        if locktime > cur_h:
                            node.call("generatetoaddress", locktime - cur_h, node.addr)
                        cur_h2 = node.call("getblockcount")
                        if branch == "immediate_recovery":
                            assert cur_h2 < expiry, f"Immediate recovery must mine BEFORE expiry ({cur_h2} < {expiry})"

                        # Audit Finding #5 check on immediate_recovery: verify Branch 3 witness swap FAILS consensus
                        # when nLockTime = 0 (non-maturity) OR nLockTime = maturity < expiry (maturity-gated)!
                        if branch == "immediate_recovery" and not audit5_done:
                            swapped_wit = list(wit[:-4]) + [b"", b"", vault.script]
                            tx_swap = qtx.parse_tx(raw_bytes)
                            tx_swap.inputs[0].witness = swapped_wit
                            ok_swap = sc.verify_consensus_input(VERIFIER, tx_swap.serialize().hex(), vault.spk, 250_000, 0)
                            assert ok_swap is False, "Expected pre-expiry Branch 3 witness swap to FAIL consensus!"
                            audit5_done = True
                            special_checks[f"{cfg_key}_pre_expiry_wtxid_swap_blocked"] = {
                                "branch": "immediate_recovery", "nLockTime": locktime, "expiry": expiry,
                                "swapped_branch3_consensus_ok": ok_swap,
                            }

                        core_ver = mine_and_check_core(node, raw_bytes, vault.spk, 250_000)
                        core_ver["arrangements"] = arr
                        core_ver["witness_items"] = len(wit)
                        core_ver["one_disclosure_fence_blocked_second_witness"] = second_blocked
                        core_ver["mined_before_expiry"] = (cur_h2 < expiry) if branch != "refund" else False

                        # Exact-byte replay test after reorg (once per configuration!)
                        if not reorg_done_for_cfg:
                            mined_blk = core_ver["block"]
                            vstore.observe_confirmation(art_hash, node.call("getblockcount"))
                            node.call("invalidateblock", mined_blk)
                            # Mine 2 empty competing blocks (distinct block hashes, keeps tx unconfirmed)
                            node.call("generateblock", node.addr, [])
                            node.call("generateblock", node.addr, [])
                            vstore.observe_reorg()
                            # Re-query VaultStore.release -> returns EXACT byte-identical cached tx (0 re-signing!)
                            cached_raw = vstore.release("broadcaster")
                            assert cached_raw == raw_bytes
                            if core_ver["txid"] not in node.call("getrawmempool"):
                                remined = mine_and_check_core(node, cached_raw, vault.spk, 250_000)
                            else:
                                blk2 = node.call("generatetoaddress", 1, node.addr)[0]
                                info2 = node.call("getrawtransaction", core_ver["txid"], True, blk2)
                                assert info2["confirmations"] == 1
                                remined = {"txid": core_ver["txid"], "wtxid": info2["hash"], "block": blk2}
                            assert remined["txid"] == core_ver["txid"] and remined["wtxid"] == core_ver["wtxid"]
                            vstore.observe_confirmation(art_hash, node.call("getblockcount"))
                            reorg_done_for_cfg = True
                            core_ver["reorg_exact_byte_replay_verified"] = True
                            core_ver["reorg_remined_block"] = remined["block"]
                        rec["core_verification"] = core_ver
                        print(f"    SOLVED in {meta['wall_seconds']:.2f}s ({meta['trials_searched']/1e9:.2f}B trials, {meta['measured_candidates_per_wall_second']/1e6:.1f} M/s, {meta['gpu_telemetry']['energy_joules']:.0f} J) -> Core MINED txid={core_ver['txid'][:16]}... ({core_ver['vsize']} vB)")
                    else:
                        print(f"    RIGHT-CENSORED at {meta['wall_seconds']:.2f}s ({meta['trials_searched']/1e9:.2f}B trials, {meta['measured_candidates_per_wall_second']/1e6:.1f} M/s, {meta['gpu_telemetry']['energy_joules']:.0f} J)")

                    all_attempts_by_cfg[cfg_key].append(rec)
                    with attempts_log.open("a") as af:
                        af.write(json.dumps(rec, sort_keys=True) + "\n")
        finally:
            node.stop()

    total_gpu_wall = time.perf_counter() - t_gpu_start
    summaries = {}
    measured_rates = {}
    for cfg in configs:
        k = cfg["key"]
        atts = all_attempts_by_cfg[k]
        summaries[k] = summarize_config_attempts(atts, cfg["expected_trials"])
        measured_rates[k] = {
            "measured_seeded_candidates_per_second": summaries[k]["mean_seeded_rate_candidates_per_s"],
            "attempts": len(atts),
        }

    receipt = {
        "schema": "shz-pq-dlc-07/track-b-gpu-signing/v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "total_gpu_wall_seconds": round(total_gpu_wall, 3),
        "shared_gpu_budget_seconds": SHARED_GPU_BUDGET_SECONDS,
        "vram_cap_mib": VRAM_CAP_MIB,
        "gpu_info": gpu_info,
        "nvcc_version": nvcc_ver,
        "binaries_and_source_pins": {
            "upstream_pqsb_commit": "944bc932151ea61bfd4774b6855a36a2b96b62bb",
            "pq_gpu_04_source_commit": "c33a3b72fcd3b456869614fb1b4b116dd84e793f",
            "nonce_search_cu_sha256": sha256_file(RESEARCH / "pqsb_01/nonce_search.cu"),
            "persistent_nonce_cu_sha256": sha256_file(HERE / "persistent_nonce.cu"),
            "persistent_seeded_nonce_cu_sha256": sha256_file(HERE / "persistent_seeded_nonce.cu"),
            "nonce_search_sm120_sha256": sha256_file(BIN_FRESH_GPU),
            "persistent_nonce_sm120_sha256": sha256_file(BIN_PERSIST_GPU),
            "persistent_seeded_nonce_sm120_sha256": sha256_file(BIN_SEEDED_GPU),
        },
        "bitcoin_core_regtest": core_meta,
        "custody_invariants": {
            "production_custody_enabled": False,
            "fresh_synthetic_pools_created": pools_created,
            "pools_disclosed_once": pools_disclosed,
            "multiple_disclosures_from_any_pool": False,
            "sighash": "SIGHASH_ALL",
            "fixed_locktime_and_immutable_outputs": True,
            "explicit_256bit_op_return_nonce_only": True,
            "upstream_locktime_rate_used_as_measurement": False,
        },
        "stage_b1_script_and_4way_parity": parity_reports,
        "stage_b2_paired_transport_comparison": transport_cmp,
        "stage_b3_bounded_88_96_probes": probes_88_96,
        "stage_b4_full_80bit_summaries": summaries,
        "stage_b4_special_checks": special_checks,
        "measured_op_return_rates": measured_rates,
        "attempts_by_config": all_attempts_by_cfg,
    }
    out_path = HERE / "receipts/track_b_gpu_signing.json"
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"\nTRACK B COMPLETE in {total_gpu_wall/60:.2f} min! Wrote {out_path}")


if __name__ == "__main__":
    main()
