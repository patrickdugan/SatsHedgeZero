#!/usr/bin/env python3
"""Phase B benchmark tournament for EspressoSystems/PQSB (Legacy & SegWit, CUDA sm_120 vs PTX vs CPU)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
sys.path.insert(0, str(PQSB_APP))

from common import (
    GPU_BUDGET_SECONDS,
    GpuTelemetrySampler,
    append_jsonl,
    gpu_budget_used_seconds,
    utc_now,
)
from qsb2 import (
    check as qcheck,
    legacy as qlegacy,
    legacy_four as qleg4,
    legacy_four_solver as ql4s,
    p2wsh_pins as qpins,
    solver as qsolver,
    tx as qtx,
)

BUILDS = Path(os.path.expanduser("~/pq-gpu-03/builds/pqsb"))
SOLVER_SM120 = str(BUILDS / "search_sm120")
SOLVER_PTX = str(BUILDS / "search_ptx_default")
SOLVER_SHANI = str(BUILDS / "search_shani_cpu")
SOLVER_CPU = str(BUILDS / "search_cpu")
RAW_JSONL = HERE / "raw_runs.jsonl"
FIXTURES_PATH = HERE / "fixtures" / "espresso_spends.json"


def _make_funding_tx(spk: bytes, value: int, salt: bytes) -> qtx.Tx:
    """Create a fresh synthetic funding transaction paying `value` sats to `spk`."""
    tx = qtx.Tx(2, 0)
    prev = hashlib.sha256(b"SHZ/PQ-GPU-03/synthetic-fund/" + salt).hexdigest()
    tx.inputs.append(qtx.Input(prev, 0, sequence=0xFFFFFFFE))
    tx.outputs.append((value, spk))
    return tx


def _make_dest_spk(salt: bytes) -> bytes:
    """Fresh synthetic P2WPKH destination scriptPubKey (never holds real funds)."""
    h20 = hashlib.sha256(b"SHZ/PQ-GPU-03/synthetic-dest/" + salt).digest()[:20]
    return b"\x00\x14" + h20


def _tx_weight_vsize(raw: bytes, tx_obj: qtx.Tx) -> dict[str, int]:
    """Compute exact BIP141 base_bytes, total_bytes, weight, and vsize."""
    total_bytes = len(raw)
    base_bytes = len(tx_obj.serialize(witness=False))
    weight = base_bytes * 3 + total_bytes
    vsize = (weight + 3) // 4
    return {
        "base_bytes": base_bytes,
        "total_bytes": total_bytes,
        "weight": weight,
        "vsize": vsize,
    }


def _run_solver_timed(
    solver_path: str,
    jobs: list[bytes],
    args: list[Any],
    cpu_batch: int = 1024,
    timeout_s: float | None = None,
) -> tuple[list[list[str]], float, float, int, bool]:
    """Run solver binary on job files; returns (lines, solver_s, host_wall_s, searched, timed_out)."""
    names: list[str] = []
    timed_out = False
    try:
        for b in jobs:
            with tempfile.NamedTemporaryFile(suffix=".qsbjob", delete=False) as f:
                f.write(b)
            names.append(f.name)
        cmd = [solver_path] + names + [str(a) for a in args]
        if qsolver.is_cpu(solver_path):
            cmd += ["--threads", str(os.cpu_count() or 1), "--batch", str(cpu_batch)]
        t0 = time.perf_counter()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            host_wall = time.perf_counter() - t0
            if p.returncode != 0:
                raise RuntimeError(f"solver failed ({p.returncode}): {p.stderr.strip()}")
            stdout = p.stdout
        except subprocess.TimeoutExpired as exc:
            host_wall = time.perf_counter() - t0
            timed_out = True
            stdout = (
                exc.stdout.decode("utf-8", "replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
        lines = [ln.split() for ln in stdout.splitlines() if ln.strip()]
        solver_s = 0.0
        searched = 0
        for ln in lines:
            if ln[0] == "DONE":
                d = dict(w.split("=") for w in ln[1:])
                searched += int(d["searched"])
                solver_s += float(d["seconds"])
        return lines, solver_s, host_wall, searched, timed_out
    finally:
        for n in names:
            try:
                os.unlink(n)
            except OSError:
                pass


def _record_saved_fixture(fixtures: dict[str, Any], key: str, entry: dict[str, Any]) -> None:
    if key not in fixtures:
        fixtures[key] = entry
        FIXTURES_PATH.parent.mkdir(parents=True, exist_ok=True)
        FIXTURES_PATH.write_text(json.dumps(fixtures, indent=2, sort_keys=True) + "\n")


def warmup_gpu() -> None:
    """Warm up RTX 5080 clocks and CUDA context before timed runs."""
    print("[warmup] Warming up RTX 5080 on search_sm120...", flush=True)
    lock = qpins.PinLock.level(64)
    tx = qtx.Tx(2, 500_000_000)
    tx.inputs.append(qtx.Input("00" * 32, 0, sequence=qtx.SEQ_NO_RELATIVE))
    tx.outputs.append((48_000, _make_dest_spk(b"warmup")))
    j = qsolver.job(lock, tx, 50_000, count=1 << 24)
    _run_solver_timed(SOLVER_SM120, [j], ["--batch", 1 << 22, "--max-hits", 1 << 20])


# ------------------------------------------------------------------ Legacy throughput & full sign
def measure_legacy_rate(
    level: int,
    solver_path: str,
    build_label: str,
    device_kind: str,
    round_idx: int,
    nonce_tries: int,
    subset_tries: int,
) -> dict[str, Any]:
    lock = qleg4.Lock.level(level)
    salt = f"leg-rate-{level}-{build_label}-{round_idx}".encode()
    fund = _make_funding_tx(lock.script, 100_000, salt)
    dest = _make_dest_spk(salt)
    pre = qlegacy._Pre((fund.txid(), 0), [(95_000, dest)])
    tl = pre.tail(7, 500_000_000)
    gpu = device_kind == "gpu"

    stages: dict[str, Any] = {}
    sampler = GpuTelemetrySampler() if gpu else None
    t_all0 = time.perf_counter()
    if sampler:
        sampler.start()
    try:
        t_job0 = time.perf_counter()
        j_nonce = ql4s.nonce_job(lock, pre, 500_000_000, 0, ql4s.SEQ_END)
        job_gen_s = time.perf_counter() - t_job0
        args_n = ql4s._args(solver_path, 1 << 30) + ["--limit", nonce_tries]
        _, sol_s, host_s, searched, _ = _run_solver_timed(
            solver_path, [j_nonce], args_n, cpu_batch=ql4s.CPU_BATCH
        )
        stages["nonce"] = {
            "mode": 7,
            "tries": searched,
            "solver_s": round(sol_s, 6),
            "host_wall_s": round(host_s, 6),
            "job_gen_s": round(job_gen_s, 6),
            "rate_candidates_per_s": searched / sol_s if sol_s > 0 else 0.0,
            "rate_wall_candidates_per_s": searched / host_s if host_s > 0 else 0.0,
        }
        for ci in (1, 2, 3):
            t_job0 = time.perf_counter()
            taken = set(range(1, 1 + sum(lock.t[: ci - 1])))
            comp = ql4s.Component(lock, ci, pre, tl, taken)
            reps = min(-(-subset_tries // comp.subsets), 200)
            limit = min(subset_tries, reps * comp.subsets)
            j_sub = ql4s.subset_job(comp, 0, comp.subsets)
            job_gen_s = time.perf_counter() - t_job0
            args_s = ql4s._args(solver_path, 1 << 30) + ["--limit", limit]
            _, sol_s, host_s, searched, _ = _run_solver_timed(
                solver_path, [j_sub] * reps, args_s, cpu_batch=ql4s.CPU_BATCH
            )
            stages[f"subset_{ci}"] = {
                "mode": 8,
                "t_i": lock.t[ci - 1],
                "comp_subsets": comp.subsets,
                "tries": searched,
                "solver_s": round(sol_s, 6),
                "host_wall_s": round(host_s, 6),
                "job_gen_s": round(job_gen_s, 6),
                "rate_candidates_per_s": searched / sol_s if sol_s > 0 else 0.0,
                "rate_wall_candidates_per_s": searched / host_s if host_s > 0 else 0.0,
            }
    finally:
        wall_s = time.perf_counter() - t_all0
        telem = sampler.stop() if sampler else None
        if sampler and telem:
            telem = sampler.summary(elapsed_s=wall_s)

    figs = lock.figures()
    expected_tries = figs["tries"]
    rates_vec = [
        stages["nonce"]["rate_candidates_per_s"],
        stages["subset_1"]["rate_candidates_per_s"],
        stages["subset_2"]["rate_candidates_per_s"],
        stages["subset_3"]["rate_candidates_per_s"],
    ]
    projected_solver_s = sum(et / r for et, r in zip(expected_tries, rates_vec) if r > 0)
    rec = {
        "timestamp_utc": utc_now(),
        "system": "espresso_pqsb",
        "scheme": "legacy",
        "run_kind": "fixed_work_throughput",
        "measurement_type": "measured",
        "level_bits": level,
        "layout": {
            "D": list(lock.D),
            "t": list(lock.t),
            "K": lock.K,
            "Ns": list(lock.Ns),
            "script_bytes": len(lock.script),
            "expected_tries_by_comp": expected_tries,
            "expected_tries_total_log2": round(math.log2(sum(expected_tries)), 4),
        },
        "build": build_label,
        "device_kind": device_kind,
        "round": round_idx,
        "stages": stages,
        "solver_s": round(sum(s["solver_s"] for s in stages.values()), 6),
        "wall_s": round(wall_s, 6),
        "projected_expected_solver_s_at_level": round(projected_solver_s, 4),
        "telemetry": telem,
        "censored": False,
    }
    append_jsonl(RAW_JSONL, rec)
    print(
        f"  [legacy rate L={level} {build_label} r={round_idx}] "
        f"nonce={rates_vec[0]/1e9:.3f}G/s sub=({rates_vec[1]/1e6:.1f}, {rates_vec[2]/1e6:.1f}, {rates_vec[3]/1e6:.1f})M/s "
        f"proj_sign={projected_solver_s:.1f}s",
        flush=True,
    )
    return rec


def sign_legacy_vault(
    level: int,
    solver_path: str,
    build_label: str,
    device_kind: str,
    run_idx: int,
    timeout_s: float | None = None,
    fixtures: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one fresh independent Espresso Legacy signing run with full stage & telemetry breakdown."""
    t_total0 = time.perf_counter()
    t_setup0 = time.perf_counter()
    lock = qleg4.Lock.level(level)
    salt = f"leg-sign-{level}-{build_label}-{run_idx}-{os.urandom(8).hex()}".encode()
    fund_value = 100_000
    pay_value = 95_000
    fund = _make_funding_tx(lock.script, fund_value, salt)
    dest = _make_dest_spk(salt)
    pre = qlegacy._Pre((fund.txid(), 0), [(pay_value, dest)])
    setup_s = time.perf_counter() - t_setup0

    batch = ql4s.nonce_batch(lock)
    b0 = ql4s._launch(solver_path, batch / lock.chances()[0])
    gpu = device_kind == "gpu"
    deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None

    nonce_tries = 0
    subset_tries = [0, 0, 0]
    solver_s = [0.0, 0.0, 0.0, 0.0]
    host_proc_s = [0.0, 0.0, 0.0, 0.0]
    job_gen_s = 0.0
    python_check_s = 0.0
    solver_starts = 0
    nonces_tried = 0
    seq0 = 0
    locktime = 500_000_000
    pending: list[tuple[int, int, int]] = []
    censored = False
    found: tuple[int, int, dict[str, Any]] | None = None

    sampler = GpuTelemetrySampler() if gpu else None
    t_search0 = time.perf_counter()
    if sampler:
        sampler.start()
    try:
        while found is None:
            if deadline is not None and time.monotonic() >= deadline:
                censored = True
                break
            while not pending:
                rem = (deadline - time.monotonic()) if deadline is not None else None
                if rem is not None and rem <= 0:
                    censored = True
                    break
                tj0 = time.perf_counter()
                jb = ql4s.nonce_job(lock, pre, locktime, seq0, ql4s.SEQ_END - seq0)
                job_gen_s += time.perf_counter() - tj0
                args = ql4s._args(solver_path, batch, b0)
                lines, s_sec, h_sec, srch, to = _run_solver_timed(
                    solver_path, [jb], args, cpu_batch=b0, timeout_s=rem
                )
                solver_s[0] += s_sec
                host_proc_s[0] += h_sec
                solver_starts += 1
                if to:
                    nonce_tries += srch
                    censored = True
                    break
                hits = []
                for ln in lines:
                    if ln[0] == "HIT":
                        d = dict(w.split("=") for w in ln[1:])
                        hits.append((int(d["b"]), int(d["j"]), int(d["e"])))
                nonce_tries += (hits[-1][0] + 1 if hits else ql4s.SEQ_END) - seq0
                tc0 = time.perf_counter()
                for sq, j, e in hits:
                    if ql4s.nonce_hit(lock, pre, sq, locktime) == (j, e):
                        pending.append((sq, locktime, j))
                python_check_s += time.perf_counter() - tc0
                seq0 = hits[-1][0] + 1 if hits else ql4s.SEQ_END
                if seq0 >= ql4s.SEQ_END:
                    seq0, locktime = 0, locktime + 1
            if censored:
                break

            rem = (deadline - time.monotonic()) if deadline is not None else None
            if rem is not None and rem <= 0:
                censored = True
                break
            tj0 = time.perf_counter()
            comps1 = [ql4s.Component(lock, 1, pre, pre.tail(sq, lt)) for sq, lt, _ in pending]
            jobs1 = [ql4s.subset_job(c, 0, c.subsets) for c in comps1]
            b1 = ql4s._launch(solver_path, 1.0 / lock.chances()[1])
            job_gen_s += time.perf_counter() - tj0
            args1 = ql4s._args(solver_path, 1, b1)
            lines1, s_sec, h_sec, srch, to = _run_solver_timed(
                solver_path, jobs1, args1, cpu_batch=b1, timeout_s=rem
            )
            solver_s[1] += s_sec
            host_proc_s[1] += h_sec
            solver_starts += 1
            if to:
                subset_tries[0] += srch
                censored = True
                break
            got1 = None
            k = 0
            tc0 = time.perf_counter()
            for ln in lines1:
                if ln[0] == "JOB":
                    k = int(ln[1])
                elif ln[0] == "HIT":
                    d = dict(w.split("=") for w in ln[1:])
                    c_rank, j1, e1 = int(d["r"]), int(d["j"]), int(d["e"])
                    c_pos = comps1[k].unrank(c_rank)
                    if comps1[k].hit(c_pos) == (j1, e1):
                        got1 = (k, c_rank, c_pos, j1)
                        break
            python_check_s += time.perf_counter() - tc0
            if got1 is None:
                subset_tries[0] += sum(c.subsets for c in comps1)
                nonces_tried += len(pending)
                pending = []
                continue
            k, c1_rank, c1_pos, j1 = got1
            subset_tries[0] += sum(c.subsets for c in comps1[:k]) + c1_rank + 1
            nonces_tried += k + 1
            (sq, lt, j0), pending = pending[k], pending[k + 1 :]
            picks = [j0, j1]
            subs = [comps1[k].subset(c1_pos)]
            taken = set(subs[0])

            for ci in (2, 3):
                rem = (deadline - time.monotonic()) if deadline is not None else None
                if rem is not None and rem <= 0:
                    censored = True
                    break
                tj0 = time.perf_counter()
                comp = ql4s.Component(lock, ci, pre, comps1[k].tail, taken)
                jb = ql4s.subset_job(comp, 0, comp.subsets)
                bi = ql4s._launch(solver_path, 1.0 / lock.chances()[ci])
                job_gen_s += time.perf_counter() - tj0
                argsi = ql4s._args(solver_path, 1, bi)
                linesi, s_sec, h_sec, srch, to = _run_solver_timed(
                    solver_path, [jb], argsi, cpu_batch=bi, timeout_s=rem
                )
                solver_s[ci] += s_sec
                host_proc_s[ci] += h_sec
                solver_starts += 1
                if to:
                    subset_tries[ci - 1] += srch
                    censored = True
                    break
                goti = None
                tc0 = time.perf_counter()
                for ln in linesi:
                    if ln[0] == "HIT":
                        d = dict(w.split("=") for w in ln[1:])
                        r_i, j_i, e_i = int(d["r"]), int(d["j"]), int(d["e"])
                        c_pos_i = comp.unrank(r_i)
                        if comp.hit(c_pos_i) == (j_i, e_i):
                            goti = (r_i, c_pos_i, j_i)
                            break
                python_check_s += time.perf_counter() - tc0
                if goti is None:
                    subset_tries[ci - 1] += comp.subsets
                    break
                subset_tries[ci - 1] += goti[0] + 1
                subs.append(comp.subset(goti[1]))
                picks.append(goti[2])
                taken |= set(subs[-1])
            if censored:
                break
            if len(subs) == 3:
                found = (sq, lt, dict(pick=picks, subs=subs))
    finally:
        search_wall_s = time.perf_counter() - t_search0
        telem = sampler.stop() if sampler else None
        if sampler and telem:
            telem = sampler.summary(elapsed_s=search_wall_s)

    tx_info: dict[str, Any] = {}
    verify_s = 0.0
    if found is not None:
        tv0 = time.perf_counter()
        sq, lt, sol = found
        spend_tx = qlegacy.spend_tx((fund.txid(), 0), sq, lt, [(pay_value, dest)])
        spend_tx.inputs[0].script_sig = lock.script_sig(spend_tx, sol)
        spend_raw = spend_tx.serialize()
        fund_raw = fund.serialize()
        core_ok = qcheck.consensus(spend_raw.hex(), fund_raw.hex(), 0, 0)
        bad_tx = qlegacy.spend_tx((fund.txid(), 0), sq, lt, [(pay_value - 1, dest)])
        bad_tx.inputs[0].script_sig = spend_tx.inputs[0].script_sig
        core_mutated_rejected = not qcheck.consensus(bad_tx.serialize().hex(), fund_raw.hex(), 0, 0)
        verify_s = time.perf_counter() - tv0
        if not (core_ok and core_mutated_rejected):
            raise RuntimeError(f"Core consensus verification failed: ok={core_ok} neg={core_mutated_rejected}")
        wt = _tx_weight_vsize(spend_raw, spend_tx)
        tx_info = {
            "txid": spend_tx.txid(),
            "funding_txid": fund.txid(),
            "core_consensus_ok": core_ok,
            "core_mutated_1sat_rejected": core_mutated_rejected,
            **wt,
            "script_pubkey_bytes": len(lock.script),
            "script_sig_bytes": len(spend_tx.inputs[0].script_sig),
        }
        if fixtures is not None and device_kind == "gpu":
            _record_saved_fixture(
                fixtures,
                f"legacy_{level}",
                {
                    "scheme": "legacy",
                    "level_bits": level,
                    "funding_hex": fund_raw.hex(),
                    "spend_hex": spend_raw.hex(),
                    "funding_vout": 0,
                    "funding_value_sats": fund_value,
                    "spend_txid": spend_tx.txid(),
                    "weight": wt["weight"],
                    "vsize": wt["vsize"],
                    "script_pubkey_bytes": len(lock.script),
                    "script_sig_bytes": len(spend_tx.inputs[0].script_sig),
                },
            )

    total_wall_s = time.perf_counter() - t_total0
    tot_solver_s = sum(solver_s)
    tot_host_proc_s = sum(host_proc_s)
    tot_tries = nonce_tries + sum(subset_tries)
    rec = {
        "timestamp_utc": utc_now(),
        "system": "espresso_pqsb",
        "scheme": "legacy",
        "run_kind": "full_sign_attempt" if timeout_s is not None else "full_sign",
        "measurement_type": "measured",
        "level_bits": level,
        "build": build_label,
        "device_kind": device_kind,
        "run_idx": run_idx,
        "censored": censored,
        "completed": found is not None,
        "timeout_cap_s": timeout_s,
        "trials": {
            "nonce_tries": nonce_tries,
            "subset_tries": subset_tries,
            "total_tries": tot_tries,
            "total_tries_log2": round(math.log2(max(1, tot_tries)), 4),
            "nonces_passed_comp0": nonces_tried,
        },
        "timing_s": {
            "setup_s": round(setup_s, 6),
            "job_gen_s": round(job_gen_s, 6),
            "solver_s_by_comp": [round(x, 6) for x in solver_s],
            "solver_s_total": round(tot_solver_s, 6),
            "host_proc_s_by_comp": [round(x, 6) for x in host_proc_s],
            "subprocess_overhead_s": round(max(0.0, tot_host_proc_s - tot_solver_s), 6),
            "python_check_s": round(python_check_s, 6),
            "verify_s": round(verify_s, 6),
            "search_wall_s": round(search_wall_s, 6),
            "e2e_wall_s": round(total_wall_s, 6),
        },
        "solver_starts": solver_starts,
        "wall_s": round(search_wall_s, 6),
        "throughput": {
            "nonce_candidates_per_s": (nonce_tries / solver_s[0]) if solver_s[0] > 0 else None,
            "subset_1_candidates_per_s": (subset_tries[0] / solver_s[1]) if solver_s[1] > 0 else None,
            "subset_2_candidates_per_s": (subset_tries[1] / solver_s[2]) if solver_s[2] > 0 else None,
            "subset_3_candidates_per_s": (subset_tries[2] / solver_s[3]) if solver_s[3] > 0 else None,
        },
        "tx": tx_info,
        "telemetry": telem,
    }
    append_jsonl(RAW_JSONL, rec)
    status = "DONE" if found else "CENSORED"
    print(
        f"  [legacy L={level} {build_label} #{run_idx:02d}] {status} "
        f"solver={tot_solver_s:.2f}s search_wall={search_wall_s:.2f}s "
        f"starts={solver_starts} tries=2^{math.log2(max(1,tot_tries)):.2f} "
        f"nonces={nonces_tried} vB={tx_info.get('vsize')}",
        flush=True,
    )
    return rec


# ------------------------------------------------------------------ SegWit throughput & full sign
def measure_segwit_rate(
    level: int,
    solver_path: str,
    build_label: str,
    device_kind: str,
    round_idx: int,
    total_tries: int,
) -> dict[str, Any]:
    lock = qpins.PinLock.level(level)
    salt = f"sw-rate-{level}-{build_label}-{round_idx}".encode()
    tx = qtx.Tx(2, 500_000_000)
    tx.inputs.append(qtx.Input(hashlib.sha256(salt).hexdigest(), 0, sequence=qtx.SEQ_NO_RELATIVE))
    tx.outputs.append((95_000, _make_dest_spk(salt)))
    gpu = device_kind == "gpu"

    per_job = min(total_tries, qsolver.LOCKTIME_COUNT)
    n_jobs = max(1, min(200, -(-total_tries // per_job)))
    t_job0 = time.perf_counter()
    jobs = []
    for k in range(n_jobs):
        tx.inputs[0].sequence = qtx.SEQ_NO_RELATIVE | (k + 1)
        jobs.append(qsolver.job(lock, tx, 100_000, count=per_job))
    job_gen_s = time.perf_counter() - t_job0

    args = ["--max-hits", 1 << 30] + ([] if not gpu else ["--batch", qsolver.FULL_LOAD_BATCH])
    sampler = GpuTelemetrySampler() if gpu else None
    t0 = time.perf_counter()
    if sampler:
        sampler.start()
    try:
        _, sol_s, host_s, searched, _ = _run_solver_timed(
            solver_path, jobs, args, cpu_batch=qsolver.CPU_FULL_BATCH
        )
    finally:
        wall_s = time.perf_counter() - t0
        telem = sampler.stop() if sampler else None
        if sampler and telem:
            telem = sampler.summary(elapsed_s=wall_s)

    rate = searched / sol_s if sol_s > 0 else 0.0
    exp_tries = lock.owner_tries()
    proj_s = exp_tries / rate if rate > 0 else None
    rec = {
        "timestamp_utc": utc_now(),
        "system": "espresso_pqsb",
        "scheme": "segwit_pins",
        "run_kind": "fixed_work_throughput",
        "measurement_type": "measured",
        "level_bits": level,
        "layout": {
            "D": list(lock.D),
            "commitments": lock.n,
            "positions": lock.h,
            "pins": lock.k,
            "script_bytes": len(lock.script),
            "author_security_bits": round(-math.log2(lock.forgery_bound()), 4),
            "expected_tries": exp_tries,
            "expected_tries_log2": round(math.log2(exp_tries), 4),
        },
        "build": build_label,
        "device_kind": device_kind,
        "round": round_idx,
        "tries": searched,
        "solver_s": round(sol_s, 6),
        "host_wall_s": round(host_s, 6),
        "job_gen_s": round(job_gen_s, 6),
        "wall_s": round(wall_s, 6),
        "rate_candidates_per_s": rate,
        "rate_wall_candidates_per_s": searched / host_s if host_s > 0 else 0.0,
        "projected_expected_solver_s_at_level": round(proj_s, 4) if proj_s is not None else None,
        "telemetry": telem,
        "censored": False,
    }
    append_jsonl(RAW_JSONL, rec)
    print(
        f"  [segwit rate L={level} {build_label} r={round_idx}] "
        f"{searched:,} tries in {sol_s:.3f}s => {rate/1e9:.3f} G/s (proj={proj_s:.1f}s)",
        flush=True,
    )
    return rec


def sign_segwit_vault(
    level: int,
    solver_path: str,
    build_label: str,
    device_kind: str,
    run_idx: int,
    timeout_s: float | None = None,
    fixtures: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one fresh independent Espresso SegWit (P2WSH with pins) signing run."""
    t_total0 = time.perf_counter()
    t_setup0 = time.perf_counter()
    lock = qpins.PinLock.level(level)
    salt = f"sw-sign-{level}-{build_label}-{run_idx}-{os.urandom(8).hex()}".encode()
    fund_value = 100_000
    pay_value = 98_000
    wsh_spk = b"\x00\x20" + hashlib.sha256(lock.script).digest()
    fund = _make_funding_tx(wsh_spk, fund_value, salt)
    dest = _make_dest_spk(salt)
    tx = qtx.Tx(2, qsolver.LOCKTIME_START)
    tx.inputs.append(qtx.Input(fund.txid(), 0, sequence=qtx.SEQ_NO_RELATIVE))
    tx.outputs.append((pay_value, dest))
    setup_s = time.perf_counter() - t_setup0

    gpu = device_kind == "gpu"
    expected = lock.owner_tries()
    group = 1 if not gpu else max(1, min(qsolver.JOBS_A_RUN, math.ceil(4 * expected / qsolver.LOCKTIME_COUNT)))
    batch = qsolver.launch_tries(expected, solver_path, qsolver.CPU_FULL_BATCH if not gpu else qsolver.FULL_LOAD_BATCH)
    args = ["--max-hits", 1] + ([] if not gpu else ["--batch", batch])

    deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None
    tries = 0
    solver_s = 0.0
    host_proc_s = 0.0
    job_gen_s = 0.0
    python_check_s = 0.0
    solver_starts = 0
    first = 1
    sol = None
    censored = False

    sampler = GpuTelemetrySampler() if gpu else None
    t_search0 = time.perf_counter()
    if sampler:
        sampler.start()
    try:
        while sol is None:
            rem = (deadline - time.monotonic()) if deadline is not None else None
            if rem is not None and rem <= 0:
                censored = True
                break
            cur_group = group
            if gpu and rem is not None and rem < 20.0:
                cur_group = max(1, min(group, int(max(1, rem * 1.1e9 / qsolver.LOCKTIME_COUNT))))
            tj0 = time.perf_counter()
            jobs = []
            for seq in range(first, first + cur_group):
                tx.inputs[0].sequence = qtx.SEQ_NO_RELATIVE | seq
                jobs.append(qsolver.job(lock, tx, fund_value))
            job_gen_s += time.perf_counter() - tj0

            lines, s_sec, h_sec, srch, to = _run_solver_timed(
                solver_path, jobs, args, cpu_batch=batch, timeout_s=rem
            )
            tries += srch
            solver_s += s_sec
            host_proc_s += h_sec
            solver_starts += 1
            if to:
                censored = True
                break
            tc0 = time.perf_counter()
            k = 0
            for ln in lines:
                if ln[0] == "JOB":
                    k = int(ln[1])
                elif ln[0] == "HIT":
                    lt = int(dict(w.split("=") for w in ln[1:])["b"])
                    tx.inputs[0].sequence = qtx.SEQ_NO_RELATIVE | (first + k)
                    tx.locktime = lt
                    cand = lock.try_tx(tx, fund_value)
                    if cand and lock.items_ok(tx, fund_value, cand):
                        sol = cand
                        break
            python_check_s += time.perf_counter() - tc0
            first += cur_group
    finally:
        search_wall_s = time.perf_counter() - t_search0
        telem = sampler.stop() if sampler else None
        if sampler and telem:
            telem = sampler.summary(elapsed_s=search_wall_s)

    tx_info: dict[str, Any] = {}
    verify_s = 0.0
    if sol is not None:
        tv0 = time.perf_counter()
        tx.inputs[0].witness = lock.witness(tx, fund_value, sol)
        spend_raw = tx.serialize()
        fund_raw = fund.serialize()
        core_ok = qcheck.consensus(spend_raw.hex(), fund_raw.hex(), 0, 0)
        bad_tx = qtx.Tx(2, tx.locktime)
        bad_tx.inputs.append(qtx.Input(fund.txid(), 0, sequence=tx.inputs[0].sequence, witness=tx.inputs[0].witness))
        bad_tx.outputs.append((pay_value - 1, dest))
        core_mutated_rejected = not qcheck.consensus(bad_tx.serialize().hex(), fund_raw.hex(), 0, 0)
        verify_s = time.perf_counter() - tv0
        if not (core_ok and core_mutated_rejected):
            raise RuntimeError(f"Core consensus verification failed: ok={core_ok} neg={core_mutated_rejected}")
        wt = _tx_weight_vsize(spend_raw, tx)
        tx_info = {
            "txid": tx.txid(),
            "funding_txid": fund.txid(),
            "core_consensus_ok": core_ok,
            "core_mutated_1sat_rejected": core_mutated_rejected,
            **wt,
            "witness_script_bytes": len(lock.script),
            "witness_items": len(tx.inputs[0].witness),
        }
        if fixtures is not None and device_kind == "gpu":
            _record_saved_fixture(
                fixtures,
                f"segwit_{level}",
                {
                    "scheme": "segwit_pins",
                    "level_bits": level,
                    "funding_hex": fund_raw.hex(),
                    "spend_hex": spend_raw.hex(),
                    "funding_vout": 0,
                    "funding_value_sats": fund_value,
                    "spend_txid": tx.txid(),
                    "weight": wt["weight"],
                    "vsize": wt["vsize"],
                    "witness_script_bytes": len(lock.script),
                    "witness_items": len(tx.inputs[0].witness),
                },
            )

    total_wall_s = time.perf_counter() - t_total0
    rate = (tries / solver_s) if solver_s > 0 else None
    rec = {
        "timestamp_utc": utc_now(),
        "system": "espresso_pqsb",
        "scheme": "segwit_pins",
        "run_kind": "full_sign_attempt" if timeout_s is not None else "full_sign",
        "measurement_type": "measured",
        "level_bits": level,
        "layout": {
            "D": list(lock.D),
            "commitments": lock.n,
            "positions": lock.h,
            "pins": lock.k,
            "script_bytes": len(lock.script),
            "author_security_bits": round(-math.log2(lock.forgery_bound()), 4),
        },
        "build": build_label,
        "device_kind": device_kind,
        "run_idx": run_idx,
        "censored": censored,
        "completed": sol is not None,
        "timeout_cap_s": timeout_s,
        "trials": {
            "total_tries": tries,
            "total_tries_log2": round(math.log2(max(1, tries)), 4),
        },
        "timing_s": {
            "setup_s": round(setup_s, 6),
            "job_gen_s": round(job_gen_s, 6),
            "solver_s_total": round(solver_s, 6),
            "host_proc_s_total": round(host_proc_s, 6),
            "subprocess_overhead_s": round(max(0.0, host_proc_s - solver_s), 6),
            "python_check_s": round(python_check_s, 6),
            "verify_s": round(verify_s, 6),
            "search_wall_s": round(search_wall_s, 6),
            "e2e_wall_s": round(total_wall_s, 6),
        },
        "solver_starts": solver_starts,
        "wall_s": round(search_wall_s, 6),
        "throughput": {
            "candidates_per_s": rate,
            "wall_candidates_per_s": (tries / search_wall_s) if search_wall_s > 0 else None,
        },
        "tx": tx_info,
        "telemetry": telem,
    }
    append_jsonl(RAW_JSONL, rec)
    status = "DONE" if sol else "CENSORED"
    rate_str = f"{rate/1e9:.3f}G/s" if rate else "n/a"
    print(
        f"  [segwit L={level} {build_label} #{run_idx:02d}] {status} "
        f"solver={solver_s:.2f}s search_wall={search_wall_s:.2f}s "
        f"starts={solver_starts} tries=2^{math.log2(max(1,tries)):.2f} rate={rate_str} vB={tx_info.get('vsize')}",
        flush=True,
    )
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--legacy132-cap-s", type=float, default=1500.0)
    ap.add_argument("--legacy140-cap-s", type=float, default=900.0)
    ap.add_argument("--segwit88-cap-s", type=float, default=1800.0)
    ap.add_argument("--segwit95-cap-s", type=float, default=180.0)
    ap.add_argument("--skip-ab", action="store_true")
    args = ap.parse_args()

    fixtures: dict[str, Any] = {}
    if FIXTURES_PATH.exists():
        fixtures = json.loads(FIXTURES_PATH.read_text())

    warmup_gpu()

    if not args.skip_ab:
        print("\n=== [1/4] Interleaved sm_120 vs PTX-JIT throughput comparison (3 rounds each) ===", flush=True)
        for r in range(3):
            for lbl, path in [("sm120", SOLVER_SM120), ("ptx_default", SOLVER_PTX)]:
                measure_legacy_rate(124, path, lbl, "gpu", r, nonce_tries=1 << 31, subset_tries=1 << 29)
                measure_segwit_rate(80, path, lbl, "gpu", r, total_tries=1 << 31)

    print("\n=== [2/4] Espresso Legacy GPU Tournament (search_sm120) ===", flush=True)
    print("-- Legacy 92 smoke (5 runs) --", flush=True)
    for i in range(5):
        sign_legacy_vault(92, SOLVER_SM120, "sm120", "gpu", i, fixtures=fixtures)
    print("-- Legacy 108 smoke (5 runs) --", flush=True)
    for i in range(5):
        sign_legacy_vault(108, SOLVER_SM120, "sm120", "gpu", i, fixtures=fixtures)
    print("-- Legacy 124 full (30 runs) --", flush=True)
    for i in range(30):
        sign_legacy_vault(124, SOLVER_SM120, "sm120", "gpu", i, fixtures=fixtures)

    print(f"-- Legacy 132 full (target 30 runs, cap {args.legacy132_cap_s:.0f}s) --", flush=True)
    t132_end = time.monotonic() + args.legacy132_cap_s
    for i in range(30):
        rem = t132_end - time.monotonic()
        if rem <= 5.0:
            print(f"  [legacy 132] budget cap reached after {i} runs.", flush=True)
            break
        rec = sign_legacy_vault(132, SOLVER_SM120, "sm120", "gpu", i, timeout_s=rem, fixtures=fixtures)
        if rec["censored"]:
            break

    print("-- Legacy 140 throughput (3 rounds) + bounded full attempt --", flush=True)
    for r in range(3):
        measure_legacy_rate(140, SOLVER_SM120, "sm120", "gpu", r, nonce_tries=1 << 32, subset_tries=1 << 29)
    sign_legacy_vault(140, SOLVER_SM120, "sm120", "gpu", 0, timeout_s=args.legacy140_cap_s, fixtures=fixtures)

    print("\n=== [3/4] Espresso SegWit GPU Tournament (search_sm120) ===", flush=True)
    print("-- SegWit 64 smoke (5 runs) --", flush=True)
    for i in range(5):
        sign_segwit_vault(64, SOLVER_SM120, "sm120", "gpu", i, fixtures=fixtures)
    print("-- SegWit 80 full (30 runs) --", flush=True)
    for i in range(30):
        sign_segwit_vault(80, SOLVER_SM120, "sm120", "gpu", i, fixtures=fixtures)

    print(f"-- SegWit 88 full (target 10 runs, cap {args.segwit88_cap_s:.0f}s) --", flush=True)
    t88_end = time.monotonic() + args.segwit88_cap_s
    for i in range(10):
        rem = t88_end - time.monotonic()
        if rem <= 5.0:
            print(f"  [segwit 88] budget cap reached after {i} runs.", flush=True)
            break
        rec = sign_segwit_vault(88, SOLVER_SM120, "sm120", "gpu", i, timeout_s=rem, fixtures=fixtures)
        if rec["censored"]:
            break

    print("-- SegWit 95 (highest supported: 88c, 8pos, 6pins) throughput (3 rounds) + bounded full attempt --", flush=True)
    for r in range(3):
        measure_segwit_rate(95, SOLVER_SM120, "sm120", "gpu", r, total_tries=1 << 32)
    sign_segwit_vault(95, SOLVER_SM120, "sm120", "gpu", 0, timeout_s=args.segwit95_cap_s, fixtures=fixtures)

    print("\n=== [4/4] CPU Reference Matched Runs (search_shani_cpu & search_cpu) ===", flush=True)
    for lbl, path in [("cpu_shani", SOLVER_SHANI), ("cpu_avx512", SOLVER_CPU)]:
        measure_legacy_rate(124, path, lbl, "cpu", 0, nonce_tries=1 << 25, subset_tries=1 << 23)
        measure_legacy_rate(140, path, lbl, "cpu", 0, nonce_tries=1 << 25, subset_tries=1 << 23)
        measure_segwit_rate(80, path, lbl, "cpu", 0, total_tries=1 << 25)
        measure_segwit_rate(95, path, lbl, "cpu", 0, total_tries=1 << 25)

    for i in range(3):
        sign_legacy_vault(92, SOLVER_SHANI, "cpu_shani", "cpu", i)
        sign_legacy_vault(108, SOLVER_SHANI, "cpu_shani", "cpu", i)
        sign_segwit_vault(64, SOLVER_SHANI, "cpu_shani", "cpu", i)
    for i in range(2):
        sign_legacy_vault(124, SOLVER_SHANI, "cpu_shani", "cpu", i)

    used = gpu_budget_used_seconds(RAW_JSONL)
    print(f"\n=== ESPRESSO PHASE B COMPLETE | Cumulative GPU wall time: {used:.1f}s ({used/60:.1f} min) / {GPU_BUDGET_SECONDS:.0f}s ===", flush=True)


if __name__ == "__main__":
    main()
