#!/usr/bin/env python3
"""Stage 1: Parity validation, fixed-work paired transport benchmark, randomized L124/L132
full-signing tournament, and Core 31.1 regtest + custody-fence check for persistent Espresso Legacy."""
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
SHZ_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "pq_gpu_03"))
sys.path.insert(0, str(HERE.parent / "pqsb_01"))
PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
sys.path.insert(0, str(PQSB_APP))

from common import GpuTelemetrySampler, VRAM_CAP_MIB, append_jsonl, percentile, summarize_series, utc_now
from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest as custody_digest
from legacy_persistent import (
    PersistentEspressoWorker,
    run_fresh_process,
    wait_for_thermal_envelope,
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

BASELINE_BIN = str(Path(os.path.expanduser("~/pq-gpu-03/builds/pqsb/search_sm120")))
DAEMON_BIN = str(Path(os.path.expanduser("~/pq-gpu-05/builds/pqsb/search_daemon_sm120")))
BITCOIND_BIN = Path(os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin"))
RAW_JSONL = HERE / "receipts" / "stage1_raw_runs.jsonl"
PARITY_JSON = HERE / "receipts" / "stage1_parity.json"
SUMMARY_JSON = HERE / "receipts" / "stage1_summary.json"
REGTEST_JSON = HERE / "receipts" / "stage1_regtest_custody.json"


def _det_lock_legacy(level: int, tag: bytes) -> qleg4.Lock:
    """Deterministic public synthetic Legacy lock for parity fixtures (never holds funds)."""
    D, t, K, Ns = qleg4.LEVELS[level]
    L = qleg4.pr.bounds(max(D))[1]
    lo, hi = L + 1, (qleg4.N - 1) // 2 - L
    rng = random.Random(int.from_bytes(hashlib.sha256(b"SHZ/PQ-GPU-05/det-lock/" + tag).digest()[:8], "big"))
    seen: set[bytes] = set()
    vectors = []
    for n in Ns:
        width = (hi - lo + 1) // n
        cells = list(range(n))
        rng.shuffle(cells)
        v = []
        for c in cells:
            while True:
                s = lo + c * width + rng.randrange(width - 2 * L - 1)
                h = hashlib.sha1(qleg4.ecc.der(qleg4.pr.r, s)).digest()
                if not qleg4.is_strict_der(h) and h not in seen:
                    break
            seen.add(h)
            v.append(s)
        vectors.append(v)
    xs = []
    idx = 0
    while len(xs) < K:
        x = hashlib.sha256(b"SHZ/PQ-GPU-05/det-x/" + tag + idx.to_bytes(4, "little")).digest()
        idx += 1
        c = qleg4.hash160(hashlib.sha256(x).digest())
        if not qleg4.is_strict_der(c) and c not in seen:
            xs.append(x)
            seen.add(c)
    key = 1 + rng.randrange(qleg4.N - 1)
    return qleg4.Lock(D, t, vectors, xs, key)


def _synth_fund_and_dest(spk: bytes, salt: bytes, value: int = 100_000) -> tuple[qtx.Tx, bytes]:
    fund = qtx.Tx(2, 0)
    prev = hashlib.sha256(b"SHZ/PQ-GPU-05/fund/" + salt).hexdigest()
    fund.inputs.append(qtx.Input(prev, 0, sequence=0xFFFFFFFE))
    fund.outputs.append((value, spk))
    dest = b"\x00\x14" + hashlib.sha256(b"SHZ/PQ-GPU-05/dest/" + salt).digest()[:20]
    return fund, dest


def _canonical_output(lines: list[list[str]]) -> tuple[list[str], int, int]:
    """Extract exact JOB/HIT lines, searched count, and hits count (ignoring wall-jitter seconds)."""
    events = []
    searched = 0
    hits = 0
    for ln in lines:
        if ln[0] in ("JOB", "HIT"):
            events.append(" ".join(ln))
        elif ln[0] == "DONE":
            d = dict(w.split("=") for w in ln[1:])
            searched += int(d["searched"])
            hits += int(d["hits"])
    return events, searched, hits


def run_stage1_parity() -> dict[str, Any]:
    """Validate exact JOB/HIT/searched parity across baseline, patched CLI, warm daemon, and Python."""
    print("=== [Stage 1.1] Deterministic Parity Validation (Baseline vs Patched CLI vs Daemon vs Python) ===", flush=True)
    cases = []

    # Case 1: Legacy L124 at D=58 (guarantees multiple hits in modest range) - Mode 7 & Mode 8 (t=4)
    lock124 = _det_lock_legacy(124, b"parity-l124")
    # Build a D=58 clone of same scalars/secrets for dense hit testing
    lock124_d58 = qleg4.Lock((58, 58, 58, 58), lock124.t, lock124.s, lock124.x, lock124.key)
    fund, dest = _synth_fund_and_dest(lock124_d58.script, b"parity-l124")
    pre = qlegacy._Pre((fund.txid(), 0), [(95_000, dest)])
    tl = pre.tail(7, 500_000_000)

    j_m7 = ql4s.nonce_job(lock124_d58, pre, 500_000_000, 0, 1 << 20)
    c1 = ql4s.Component(lock124_d58, 1, pre, tl, set())
    c2 = ql4s.Component(lock124_d58, 2, pre, tl, {1, 2, 3, 4})
    c3 = ql4s.Component(lock124_d58, 3, pre, tl, {1, 2, 3, 4, 5, 6, 7, 8})
    j_m8_1 = ql4s.subset_job(c1, 0, 1 << 18)
    j_m8_2 = ql4s.subset_job(c2, 0, 1 << 18)
    j_m8_3 = ql4s.subset_job(c3, 0, 1 << 18)

    # Case 2: Legacy L140 at D=58 (tests t=3, 4, 5 template kernels in Mode 8!)
    lock140 = _det_lock_legacy(140, b"parity-l140")
    lock140_d58 = qleg4.Lock((58, 58, 58, 58), lock140.t, lock140.s, lock140.x, lock140.key)
    fund140, dest140 = _synth_fund_and_dest(lock140_d58.script, b"parity-l140")
    pre140 = qlegacy._Pre((fund140.txid(), 0), [(95_000, dest140)])
    tl140 = pre140.tail(11, 500_000_000)
    c140_1 = ql4s.Component(lock140_d58, 1, pre140, tl140, set())       # t=3
    c140_2 = ql4s.Component(lock140_d58, 2, pre140, tl140, {1, 2, 3})  # t=4
    c140_3 = ql4s.Component(lock140_d58, 3, pre140, tl140, {1, 2, 3, 4, 5, 6, 7})  # t=5
    j140_1 = ql4s.subset_job(c140_1, 0, 1 << 17)
    j140_2 = ql4s.subset_job(c140_2, 0, 1 << 17)
    j140_3 = ql4s.subset_job(c140_3, 0, 1 << 17)

    # Case 3: SegWit L64 Mode 4
    sw_lock = qpins.PinLock.level(64)
    sw_tx = qtx.Tx(2, qsolver.LOCKTIME_START)
    sw_tx.inputs.append(qtx.Input("44" * 32, 0, sequence=qtx.SEQ_NO_RELATIVE | 1))
    sw_tx.outputs.append((95_000, dest))
    j_m4 = qsolver.job(sw_lock, sw_tx, 100_000, count=1 << 20)

    suite = [
        ("legacy124_mode7_all_hits", [j_m7], ["--max-hits", 200, "--batch", 1 << 18], "m7", lock124_d58, pre),
        ("legacy124_mode7_early_stop_1", [j_m7], ["--max-hits", 1, "--batch", 1 << 16], "m7", lock124_d58, pre),
        ("legacy124_mode8_c1_t4", [j_m8_1], ["--max-hits", 200, "--batch", 1 << 16], "m8", c1, None),
        ("legacy124_mode8_c2_t4", [j_m8_2], ["--max-hits", 200, "--batch", 1 << 16], "m8", c2, None),
        ("legacy124_mode8_c3_t4", [j_m8_3], ["--max-hits", 200, "--batch", 1 << 16], "m8", c3, None),
        ("legacy124_mode8_multijob_early_stop", [j_m8_1, j_m8_2, j_m8_3], ["--max-hits", 1, "--batch", 1 << 16], "m8_multi", [c1, c2, c3], None),
        ("legacy140_mode8_t3", [j140_1], ["--max-hits", 200, "--batch", 1 << 16], "m8", c140_1, None),
        ("legacy140_mode8_t4", [j140_2], ["--max-hits", 200, "--batch", 1 << 16], "m8", c140_2, None),
        ("legacy140_mode8_t5", [j140_3], ["--max-hits", 200, "--batch", 1 << 16], "m8", c140_3, None),
        ("segwit64_mode4", [j_m4], ["--max-hits", 50, "--batch", 1 << 18], "m4", sw_lock, sw_tx),
        # Repeat first Mode 7 & Mode 8 job at end of same daemon session to verify zero stale state!
        ("legacy124_mode7_repeat", [j_m7], ["--max-hits", 200, "--batch", 1 << 18], "m7", lock124_d58, pre),
        ("legacy124_mode8_c1_repeat", [j_m8_1], ["--max-hits", 200, "--batch", 1 << 16], "m8", c1, None),
    ]

    with PersistentEspressoWorker(DAEMON_BIN) as worker:
        daemon_startup_s = worker.startup_s
        for name, jobs, args, kind, ref_obj, ref_aux in suite:
            base_lines, _, _, _, base_to = run_fresh_process(BASELINE_BIN, jobs, args, timeout_s=60)
            cli_lines, _, _, _, cli_to = run_fresh_process(DAEMON_BIN, jobs, args, timeout_s=60)
            dmn_lines, _, _, _, dmn_to = worker.run_jobs(jobs, args, timeout_s=60)
            assert not (base_to or cli_to or dmn_to), f"Timeout in parity case {name}"
            c_base = _canonical_output(base_lines)
            c_cli = _canonical_output(cli_lines)
            c_dmn = _canonical_output(dmn_lines)
            assert c_base == c_cli, f"CLI parity mismatch in {name}: {c_base} != {c_cli}"
            assert c_base == c_dmn, f"Daemon parity mismatch in {name}: {c_base} != {c_dmn}"

            # Independently verify every reported HIT against Python reference
            py_verified = 0
            py_gate_skipped = 0
            cur_job = 0
            for ev in c_dmn[0]:
                toks = ev.split()
                if toks[0] == "JOB":
                    cur_job = int(toks[1])
                elif toks[0] == "HIT":
                    d = dict(w.split("=") for w in toks[1:])
                    if kind == "m7":
                        assert ql4s.nonce_hit(ref_obj, ref_aux, int(d["b"]), 500_000_000) == (int(d["j"]), int(d["e"]))
                        py_verified += 1
                    elif kind == "m8":
                        pos = ref_obj.unrank(int(d["r"]))
                        assert ref_obj.hit(pos) == (int(d["j"]), int(d["e"]))
                        py_verified += 1
                    elif kind == "m8_multi":
                        comp = ref_obj[cur_job]
                        pos = comp.unrank(int(d["r"]))
                        assert comp.hit(pos) == (int(d["j"]), int(d["e"]))
                        py_verified += 1
                    elif kind == "m4":
                        ref_aux.locktime = int(d["b"])
                        sol = ref_obj.try_tx(ref_aux, 100_000)
                        if sol is not None and ref_obj.items_ok(ref_aux, 100_000, sol):
                            py_verified += 1
                        else:
                            py_gate_skipped += 1
            if kind == "m4" and c_dmn[2] > 0:
                assert py_verified >= 1, f"No valid Python witness among {c_dmn[2]} Mode 4 GPU hits"
            cases.append({
                "case": name,
                "exact_parity_baseline_vs_cli_vs_daemon": True,
                "searched": c_dmn[1],
                "hits_reported": c_dmn[2],
                "hits_python_verified": py_verified,
                "hits_python_gate_skipped": py_gate_skipped,
            })
            print(f"  OK {name:38s}: searched={c_dmn[1]:>9,} hits={c_dmn[2]:>3d} py_verified={py_verified}", flush=True)

    receipt = {
        "schema": "shz-pq-gpu-05/stage1-parity/v1",
        "captured_utc": utc_now(),
        "passed": True,
        "daemon_startup_s": round(daemon_startup_s, 6),
        "cases": cases,
        "total_cases": len(cases),
        "total_python_verified_hits": sum(c["hits_python_verified"] for c in cases),
    }
    PARITY_JSON.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def run_fixed_work_paired() -> list[dict[str, Any]]:
    """Identical fixed-work multi-call sequences comparing baseline fresh vs persistent daemon."""
    print("\n=== [Stage 1.2] Identical Fixed-Work Multi-Call Paired Benchmark ===", flush=True)
    lock124 = _det_lock_legacy(124, b"fixed-l124")
    fund, dest = _synth_fund_and_dest(lock124.script, b"fixed-l124")
    pre = qlegacy._Pre((fund.txid(), 0), [(95_000, dest)])
    tl = pre.tail(7, 500_000_000)

    j_n = ql4s.nonce_job(lock124, pre, 500_000_000, 0, ql4s.SEQ_END)
    c1 = ql4s.Component(lock124, 1, pre, tl, set())
    c2 = ql4s.Component(lock124, 2, pre, tl, {1, 2, 3, 4})
    c3 = ql4s.Component(lock124, 3, pre, tl, {1, 2, 3, 4, 5, 6, 7, 8})
    j1 = ql4s.subset_job(c1, 0, c1.subsets)
    j2 = ql4s.subset_job(c2, 0, c2.subsets)
    j3 = ql4s.subset_job(c3, 0, c3.subsets)

    # Two fixed-work sequences mirroring L124 (4 starts) and L124-2nonce (8 starts)
    workloads = [
        ("fixed_4calls_l124_shape", [
            ([j_n], ["--max-hits", 1 << 20, "--batch", 1 << 24, "--limit", 1 << 28]),
            ([j1], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j2], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j3], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
        ]),
        ("fixed_8calls_l124_restart_shape", [
            ([j_n], ["--max-hits", 1 << 20, "--batch", 1 << 24, "--limit", 1 << 28]),
            ([j1], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j2], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j3], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j_n], ["--max-hits", 1 << 20, "--batch", 1 << 24, "--limit", 1 << 28]),
            ([j1], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j2], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
            ([j3], ["--max-hits", 1 << 20, "--batch", 1 << 21, "--limit", 1 << 25]),
        ]),
    ]

    results = []
    for wname, calls in workloads:
        for pair_idx in range(5):
            thermal = wait_for_thermal_envelope(max_start_c=84.0, target_cool_c=76.0)
            order = ["baseline_fresh", "persistent_cold_and_warm"] if (pair_idx % 2 == 0) else ["persistent_cold_and_warm", "baseline_fresh"]
            pair_out: dict[str, Any] = {}
            for arm in order:
                if arm == "baseline_fresh":
                    sampler = GpuTelemetrySampler()
                    sampler.start()
                    t0 = time.perf_counter()
                    sigs = []
                    sol_sum = 0.0
                    srch_sum = 0
                    for jobs, cargs in calls:
                        lines, ss, _, srch, to = run_fresh_process(BASELINE_BIN, jobs, cargs, timeout_s=120)
                        assert not to
                        sigs.append(_canonical_output(lines))
                        sol_sum += ss
                        srch_sum += srch
                    wall = time.perf_counter() - t0
                    telem = sampler.stop()
                    telem = sampler.summary(elapsed_s=wall)
                    pair_out[arm] = {
                        "wall_s": round(wall, 6),
                        "solver_s": round(sol_sum, 6),
                        "searched": srch_sum,
                        "digest": hashlib.sha256(json.dumps(sigs).encode()).hexdigest(),
                        "telemetry": telem,
                    }
                else:
                    # Measure fresh cold daemon session (startup + calls) AND second warm pass in same session!
                    sampler = GpuTelemetrySampler()
                    sampler.start()
                    t0 = time.perf_counter()
                    with PersistentEspressoWorker(DAEMON_BIN) as w:
                        startup_s = w.startup_s
                        t_pass1 = time.perf_counter()
                        sigs1, sol1, srch1 = [], 0.0, 0
                        for jobs, cargs in calls:
                            lines, ss, _, srch, to = w.run_jobs(jobs, cargs, timeout_s=120)
                            assert not to
                            sigs1.append(_canonical_output(lines))
                            sol1 += ss
                            srch1 += srch
                        pass1_s = time.perf_counter() - t_pass1
                        cold_total_s = startup_s + pass1_s

                        t_pass2 = time.perf_counter()
                        sigs2, sol2, srch2 = [], 0.0, 0
                        for jobs, cargs in calls:
                            lines, ss, _, srch, to = w.run_jobs(jobs, cargs, timeout_s=120)
                            assert not to
                            sigs2.append(_canonical_output(lines))
                            sol2 += ss
                            srch2 += srch
                        warm_s = time.perf_counter() - t_pass2
                    total_w = time.perf_counter() - t0
                    telem = sampler.stop()
                    telem = sampler.summary(elapsed_s=total_w)
                    assert sigs1 == sigs2
                    pair_out[arm] = {
                        "startup_s": round(startup_s, 6),
                        "cold_wall_s": round(cold_total_s, 6),
                        "warm_wall_s": round(warm_s, 6),
                        "solver_s": round(sol2, 6),
                        "searched": srch1,
                        "digest": hashlib.sha256(json.dumps(sigs1).encode()).hexdigest(),
                        "telemetry": telem,
                    }
            # Assert exact candidate parity across arms on this pair!
            assert pair_out["baseline_fresh"]["digest"] == pair_out["persistent_cold_and_warm"]["digest"]
            assert pair_out["baseline_fresh"]["searched"] == pair_out["persistent_cold_and_warm"]["searched"]
            base_w = pair_out["baseline_fresh"]["wall_s"]
            cold_w = pair_out["persistent_cold_and_warm"]["cold_wall_s"]
            warm_w = pair_out["persistent_cold_and_warm"]["warm_wall_s"]
            rec = {
                "timestamp_utc": utc_now(),
                "stage": "stage1_fixed_work_paired",
                "workload": wname,
                "pair_idx": pair_idx,
                "arm_order": order,
                "n_calls": len(calls),
                "thermal_pre": thermal,
                "baseline_fresh": pair_out["baseline_fresh"],
                "persistent": pair_out["persistent_cold_and_warm"],
                "speedup_cold_vs_fresh": round(base_w / cold_w, 4),
                "speedup_warm_vs_fresh": round(base_w / warm_w, 4),
                "parity_digest_match": True,
                "wall_s": round(base_w + cold_w + warm_w, 4),
                "device_kind": "gpu",
            }
            append_jsonl(RAW_JSONL, rec)
            results.append(rec)
            print(
                f"  [{wname} p={pair_idx}] fresh={base_w:.2f}s | cold_dmn={cold_w:.2f}s ({rec['speedup_cold_vs_fresh']:.2f}x) "
                f"| warm_dmn={warm_w:.2f}s ({rec['speedup_warm_vs_fresh']:.2f}x)",
                flush=True,
            )
    return results


def sign_legacy_arm(
    level: int,
    arm: str,
    run_idx: int,
    worker: PersistentEspressoWorker | None = None,
    cold_session_startup_s: float = 0.0,
    timeout_s: float | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Execute one fresh independent Legacy spend on either baseline_fresh or persistent_daemon."""
    thermal_pre = wait_for_thermal_envelope(max_start_c=84.0, target_cool_c=76.0)
    t_e2e0 = time.perf_counter()
    t_setup0 = time.perf_counter()
    lock = qleg4.Lock.level(level)
    salt = f"s1-{arm}-L{level}-{run_idx}-{os.urandom(8).hex()}".encode()
    fund_value = 100_000
    pay_value = 95_000
    fund, dest = _synth_fund_and_dest(lock.script, salt, value=fund_value)
    pre = qlegacy._Pre((fund.txid(), 0), [(pay_value, dest)])
    setup_s = time.perf_counter() - t_setup0

    batch = ql4s.nonce_batch(lock)
    b0 = ql4s._launch(BASELINE_BIN, batch / lock.chances()[0])
    deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None

    nonce_tries = 0
    subset_tries = [0, 0, 0]
    solver_s = [0.0, 0.0, 0.0, 0.0]
    host_call_s = [0.0, 0.0, 0.0, 0.0]
    job_gen_s = 0.0
    python_check_s = 0.0
    solver_calls = 0
    nonces_tried = 0
    seq0 = 0
    locktime = 500_000_000
    pending: list[tuple[int, int, int]] = []
    censored = False
    found: tuple[int, int, dict[str, Any]] | None = None

    def invoke(jobs: list[bytes], cargs: list[Any], rem: float | None):
        if worker is not None:
            return worker.run_jobs(jobs, cargs, timeout_s=rem)
        return run_fresh_process(BASELINE_BIN, jobs, cargs, timeout_s=rem)

    sampler = GpuTelemetrySampler()
    t_search0 = time.perf_counter()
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
                cargs = ql4s._args(BASELINE_BIN, batch, b0)
                lines, s_sec, h_sec, srch, to = invoke([jb], cargs, rem)
                solver_s[0] += s_sec
                host_call_s[0] += h_sec
                solver_calls += 1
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
            b1 = ql4s._launch(BASELINE_BIN, 1.0 / lock.chances()[1])
            job_gen_s += time.perf_counter() - tj0
            cargs1 = ql4s._args(BASELINE_BIN, 1, b1)
            lines1, s_sec, h_sec, srch, to = invoke(jobs1, cargs1, rem)
            solver_s[1] += s_sec
            host_call_s[1] += h_sec
            solver_calls += 1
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
                bi = ql4s._launch(BASELINE_BIN, 1.0 / lock.chances()[ci])
                job_gen_s += time.perf_counter() - tj0
                cargsi = ql4s._args(BASELINE_BIN, 1, bi)
                linesi, s_sec, h_sec, srch, to = invoke([jb], cargsi, rem)
                solver_s[ci] += s_sec
                host_call_s[ci] += h_sec
                solver_calls += 1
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
        telem = sampler.stop()
        telem = sampler.summary(elapsed_s=search_wall_s)

    tx_info: dict[str, Any] = {}
    spend_bundle: dict[str, Any] | None = None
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
        core_neg = not qcheck.consensus(bad_tx.serialize().hex(), fund_raw.hex(), 0, 0)
        verify_s = time.perf_counter() - tv0
        if not (core_ok and core_neg):
            raise RuntimeError(f"Consensus check failed: ok={core_ok} neg={core_neg}")
        tx_info = {
            "txid": spend_tx.txid(),
            "core_consensus_ok": core_ok,
            "core_mutated_1sat_rejected": core_neg,
            "vsize": len(spend_raw),
            "weight": len(spend_raw) * 4,
            "script_sig_bytes": len(spend_tx.inputs[0].script_sig),
        }
        spend_bundle = {"txid": spend_tx.txid(), "vsize": len(spend_raw)}

    e2e_warm_s = time.perf_counter() - t_e2e0
    e2e_incl_startup_s = e2e_warm_s + cold_session_startup_s
    tot_solver_s = sum(solver_s)
    tot_host_call_s = sum(host_call_s)
    tot_tries = nonce_tries + sum(subset_tries)

    rec = {
        "timestamp_utc": utc_now(),
        "stage": "stage1_full_sign",
        "level_bits": level,
        "arm": arm,
        "run_idx": run_idx,
        "device_kind": "gpu",
        "censored": censored,
        "completed": found is not None,
        "timeout_cap_s": timeout_s,
        "thermal_pre": thermal_pre,
        "trials": {
            "nonce_tries": nonce_tries,
            "subset_tries": subset_tries,
            "total_tries": tot_tries,
            "total_tries_log2": round(math.log2(max(1, tot_tries)), 4),
            "nonces_passed_comp0": nonces_tried,
        },
        "solver_calls": solver_calls,
        "timing_s": {
            "setup_s": round(setup_s, 6),
            "job_gen_s": round(job_gen_s, 6),
            "solver_s_total": round(tot_solver_s, 6),
            "host_call_s_total": round(tot_host_call_s, 6),
            "transport_or_proc_overhead_s": round(max(0.0, tot_host_call_s - tot_solver_s), 6),
            "python_check_s": round(python_check_s, 6),
            "verify_s": round(verify_s, 6),
            "search_wall_s": round(search_wall_s, 6),
            "e2e_wall_s": round(e2e_warm_s, 6),
            "cold_session_startup_s": round(cold_session_startup_s, 6),
            "e2e_wall_incl_startup_s": round(e2e_incl_startup_s, 6),
        },
        "wall_s": round(search_wall_s + cold_session_startup_s, 6),
        "tx": tx_info,
        "telemetry": telem,
    }
    append_jsonl(RAW_JSONL, rec)
    st = "DONE" if found else "CENSORED"
    print(
        f"  [L{level} {arm:19s} #{run_idx:02d}] {st} solver={tot_solver_s:.2f}s "
        f"search={search_wall_s:.2f}s e2e={e2e_incl_startup_s:.2f}s "
        f"(ov={rec['timing_s']['transport_or_proc_overhead_s']:.2f}s calls={solver_calls} "
        f"tries=2^{math.log2(max(1,tot_tries)):.2f} Tmax={telem.get('peak_temp_c')}C)",
        flush=True,
    )
    return rec, spend_bundle


def run_stage1_regtest_and_custody() -> dict[str, Any]:
    """Verify persistent-worker Legacy L124 & L132 spends on live Core 31.1 + one-disclosure fence & exact replay."""
    print("\n=== [Stage 1.4] Isolated Core 31.1 Regtest & Custody Fence (Persistent Legacy Daemon) ===", flush=True)
    os.environ["BITCOIN_BIN"] = str(BITCOIND_BIN)
    node = qcheck.Node()
    spends_out = []
    custody_out = {}
    try:
        with PersistentEspressoWorker(DAEMON_BIN) as worker:
            for lvl in (124, 132):
                lock = qleg4.Lock.level(lvl)
                # Fund bare script output on live regtest
                unspent = [u for u in node.call("listunspent", 1) if int(round(u["amount"] * 1e8)) > 160_000]
                if not unspent:
                    node.call("generatetoaddress", 10, node.addr)
                    unspent = [u for u in node.call("listunspent", 1) if int(round(u["amount"] * 1e8)) > 160_000]
                u = unspent[0]
                in_sats = int(round(u["amount"] * 1e8))
                fund_sats, pay_sats, fee_sats = 100_000, 92_000, 10_000
                chg_addr = node.call("getnewaddress", "", "bech32")
                chg_spk = bytes.fromhex(node.call("getaddressinfo", chg_addr)["scriptPubKey"])
                ftx = qtx.Tx(2, 0)
                ftx.inputs.append(qtx.Input(u["txid"], int(u["vout"]), sequence=0xFFFFFFFE))
                ftx.outputs.append((fund_sats, lock.script))
                ftx.outputs.append((in_sats - fund_sats - fee_sats, chg_spk))
                signed = node.call("signrawtransactionwithwallet", ftx.serialize().hex())
                assert signed["complete"]
                fhex = signed["hex"]
                fblk = node.call("generateblock", node.addr, [fhex])
                ftxid = node.call("decoderawtransaction", fhex)["txid"]

                dest_addr = node.call("getnewaddress", "", "bech32")
                dest_spk = bytes.fromhex(node.call("getaddressinfo", dest_addr)["scriptPubKey"])
                pre = qlegacy._Pre((ftxid, 0), [(pay_sats, dest_spk)])

                # Sign with persistent worker!
                def do_sign() -> bytes:
                    batch = ql4s.nonce_batch(lock)
                    b0 = ql4s._launch(BASELINE_BIN, batch / lock.chances()[0])
                    seq0, lt, pending = 0, 500_000_000, []
                    while True:
                        while not pending:
                            jb = ql4s.nonce_job(lock, pre, lt, seq0, ql4s.SEQ_END - seq0)
                            lines, _, _, _, to = worker.run_jobs([jb], ql4s._args(BASELINE_BIN, batch, b0), timeout_s=300)
                            assert not to
                            hits = []
                            for ln in lines:
                                if ln[0] == "HIT":
                                    d = dict(w.split("=") for w in ln[1:])
                                    hits.append((int(d["b"]), int(d["j"]), int(d["e"])))
                            for sq, j, e in hits:
                                if ql4s.nonce_hit(lock, pre, sq, lt) == (j, e):
                                    pending.append((sq, lt, j))
                            seq0 = hits[-1][0] + 1 if hits else ql4s.SEQ_END
                            if seq0 >= ql4s.SEQ_END:
                                seq0, lt = 0, lt + 1
                        comps1 = [ql4s.Component(lock, 1, pre, pre.tail(sq, l_)) for sq, l_, _ in pending]
                        b1 = ql4s._launch(BASELINE_BIN, 1.0 / lock.chances()[1])
                        lines1, _, _, _, to = worker.run_jobs(
                            [ql4s.subset_job(c, 0, c.subsets) for c in comps1],
                            ql4s._args(BASELINE_BIN, 1, b1),
                            timeout_s=300,
                        )
                        assert not to
                        got1, k = None, 0
                        for ln in lines1:
                            if ln[0] == "JOB":
                                k = int(ln[1])
                            elif ln[0] == "HIT":
                                d = dict(w.split("=") for w in ln[1:])
                                cp = comps1[k].unrank(int(d["r"]))
                                if comps1[k].hit(cp) == (int(d["j"]), int(d["e"])):
                                    got1 = (k, cp, int(d["j"]))
                                    break
                        if got1 is None:
                            pending = []
                            continue
                        k, cp1, j1 = got1
                        (sq, l_, j0), pending = pending[k], pending[k + 1 :]
                        picks, subs = [j0, j1], [comps1[k].subset(cp1)]
                        taken = set(subs[0])
                        for ci in (2, 3):
                            comp = ql4s.Component(lock, ci, pre, comps1[k].tail, taken)
                            bi = ql4s._launch(BASELINE_BIN, 1.0 / lock.chances()[ci])
                            linesi, _, _, _, to = worker.run_jobs(
                                [ql4s.subset_job(comp, 0, comp.subsets)],
                                ql4s._args(BASELINE_BIN, 1, bi),
                                timeout_s=300,
                            )
                            assert not to
                            goti = None
                            for ln in linesi:
                                if ln[0] == "HIT":
                                    d = dict(w.split("=") for w in ln[1:])
                                    cpi = comp.unrank(int(d["r"]))
                                    if comp.hit(cpi) == (int(d["j"]), int(d["e"])):
                                        goti = (cpi, int(d["j"]))
                                        break
                            if goti is None:
                                break
                            subs.append(comp.subset(goti[0]))
                            picks.append(goti[1])
                            taken |= set(subs[-1])
                        if len(subs) == 3:
                            stx = qlegacy.spend_tx((ftxid, 0), sq, l_, [(pay_sats, dest_spk)])
                            stx.inputs[0].script_sig = lock.script_sig(stx, dict(pick=picks, subs=subs))
                            return stx.serialize()

                # On L124, wrap signer with PQSB-01 IndependentFence + VaultStore to verify one-disclosure & exact-byte replay!
                if lvl == 124:
                    with tempfile.TemporaryDirectory(prefix="pq05-fence-") as fd:
                        fdir = Path(fd)
                        fence = IndependentFence.create(fdir / "fence.sqlite")
                        genesis_hash = node.call("getblockhash", 0)
                        binding = VaultBinding(
                            key_id=hashlib.sha256(lock.script).hexdigest(),
                            funding_txid=ftxid,
                            funding_vout=0,
                            witness_script_sha256=hashlib.sha256(lock.script).hexdigest(),
                            chain_genesis=genesis_hash,
                            deployment=custody_digest(b"regtest-pq-gpu-05-legacy-daemon"),
                        )
                        store = VaultStore.create(fdir / "vault.sqlite", fence, binding)
                        plan = json.dumps({"txid": ftxid, "vout": 0, "pay_sats": pay_sats, "dest": dest_spk.hex()}, sort_keys=True).encode()
                        calls_counter = {"n": 0}

                        def fenced_signer(_plan: bytes) -> bytes:
                            calls_counter["n"] += 1
                            return do_sign()

                        def validator(_plan: bytes, artifact: bytes) -> bool:
                            return bool(qcheck.consensus(artifact.hex(), fhex, 0, 0))

                        art_hash = store.generate_once(plan, fenced_signer, validator)
                        # Release to first audience, then replay (must return exact identical bytes with 0 extra signer calls!)
                        rel1 = store.release("broadcaster")
                        rel2 = store.release("broadcaster")
                        assert rel1 == rel2 and custody_digest(rel1) == art_hash and calls_counter["n"] == 1
                        # Attempt second distinct spend (fee mutation) -> must be refused BEFORE invoking signer!
                        alt_plan = json.dumps({"txid": ftxid, "vout": 0, "pay_sats": pay_sats - 500, "dest": dest_spk.hex()}, sort_keys=True).encode()
                        second_rejected = False
                        try:
                            store.generate_once(alt_plan, fenced_signer, validator)
                        except CustodyError:
                            second_rejected = True
                        assert second_rejected and calls_counter["n"] == 1
                        spend_raw = rel1
                        custody_out = {
                            "fence_scheme": "PQSB-01 IndependentFence + VaultStore",
                            "signer_invocations": calls_counter["n"],
                            "exact_byte_replay_allowed": rel1 == rel2 and custody_digest(rel1) == art_hash,
                            "exact_byte_replay_identical": rel1 == rel2 and custody_digest(rel1) == art_hash,
                            "artifact_sha256": art_hash,
                            "conflicting_second_spend_refused": second_rejected,
                            "second_distinct_spend_rejected": second_rejected,
                            "production_custody_disabled": True,
                        }
                        print("  [custody] Legacy L124 persistent worker fence + exact replay + second-spend refusal PASSED", flush=True)
                else:
                    spend_raw = do_sign()

                shex = spend_raw.hex()
                assert qcheck.consensus(shex, fhex, 0, 0)
                policy = node.call("testmempoolaccept", [shex])[0]
                sblk = node.call("generateblock", node.addr, [shex])
                stxid = node.call("decoderawtransaction", shex)["txid"]
                mined = node.call("getrawtransaction", stxid, True, sblk["hash"])
                assert mined["confirmations"] == 1
                spends_out.append({
                    "level_bits": lvl,
                    "funding_txid": ftxid,
                    "spend_txid": stxid,
                    "spend_block_hash": sblk["hash"],
                    "confirmations": mined["confirmations"],
                    "policy_accepted": bool(policy["allowed"]),
                    "policy_reject_reason": policy.get("reject-reason"),
                    "consensus_accepted": True,
                    "block_included": True,
                    "weight": mined["weight"],
                    "vsize": mined["vsize"],
                })
                print(
                    f"  [regtest persistent legacy L={lvl}] policy={policy['allowed']} ({policy.get('reject-reason')}) "
                    f"| block_included=True weight={mined['weight']} vsize={mined['vsize']}",
                    flush=True,
                )
    finally:
        node.stop()

    res = {
        "schema": "shz-pq-gpu-05/stage1-regtest-custody/v1",
        "captured_utc": utc_now(),
        "bitcoind_version": subprocess.run([str(BITCOIND_BIN / "bitcoind"), "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0],
        "core_consensus_all_mined_and_verified": all(s["consensus_accepted"] and s["block_included"] and s["confirmations"] >= 1 for s in spends_out),
        "spends": spends_out,
        "custody_fence": custody_out,
    }
    REGTEST_JSON.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--l124-per-arm", type=int, default=15)
    ap.add_argument("--l132-per-arm", type=int, default=8)
    ap.add_argument("--stage1-budget-s", type=float, default=3000.0)  # <= 50 min safety cap inside 60 min Stage 1 budget
    ap.add_argument("--resume-stage1-4", action="store_true", help="Reuse completed Stage 1.1-1.3 receipts and finish Stage 1.4 regtest + summary")
    args = ap.parse_args()

    t_stage0 = time.monotonic()
    deadline = t_stage0 + args.stage1_budget_s
    if args.resume_stage1_4:
        parity = json.loads(PARITY_JSON.read_text(encoding="utf-8"))
        all_raw = [json.loads(ln) for ln in RAW_JSONL.read_text(encoding="utf-8").splitlines() if ln.strip()]
        fixed_pairs = [r for r in all_raw if r.get("stage") == "stage1_fixed_work_paired"]
        full_records = [r for r in all_raw if "arm" in r and "level_bits" in r]
        # Recorded warm session startup from Stage 1.3 log (0.241s)
        warm_session_startup_s = 0.241
        print(f"[resume-stage1-4] Loaded {len(fixed_pairs)} fixed-work pairs and {len(full_records)} full-sign runs from {RAW_JSONL.name}", flush=True)
    else:
        if RAW_JSONL.exists():
            RAW_JSONL.unlink()

        parity = run_stage1_parity()
        fixed_pairs = run_fixed_work_paired()

        print(f"\n=== [Stage 1.3] Full-Signing Randomized Tournament (L124: {args.l124_per_arm}/arm, L132: {args.l132_per_arm}/arm) ===", flush=True)
        full_records = []
        rng = random.Random(20261206)

        # Maintain one warm daemon session for warm persistent runs; cold runs spawn & close their own daemon!
        with PersistentEspressoWorker(DAEMON_BIN) as warm_worker:
            warm_session_startup_s = warm_worker.startup_s
            print(f"  [warm session initialized] startup={warm_session_startup_s:.3f}s", flush=True)

            # Schedule for L124: 15 baseline_fresh + 5 persistent_cold + 10 persistent_warm = 15/arm!
            l124_plan = (
                [("baseline_fresh", i) for i in range(args.l124_per_arm)]
                + [("persistent_cold", i) for i in range(min(5, args.l124_per_arm))]
                + [("persistent_warm", i) for i in range(max(0, args.l124_per_arm - 5))]
            )
            rng.shuffle(l124_plan)
            print(f"-- L124 randomized schedule ({len(l124_plan)} fresh independent locks) --", flush=True)
            for arm, idx in l124_plan:
                rem = deadline - time.monotonic()
                if rem < 15.0:
                    print("  [stage1 budget reached during L124]", flush=True)
                    break
                if arm == "baseline_fresh":
                    rec, _ = sign_legacy_arm(124, arm, idx, worker=None, timeout_s=min(120.0, rem))
                elif arm == "persistent_cold":
                    with PersistentEspressoWorker(DAEMON_BIN) as cw:
                        rec, _ = sign_legacy_arm(124, arm, idx, worker=cw, cold_session_startup_s=cw.startup_s, timeout_s=min(120.0, rem))
                else:
                    rec, _ = sign_legacy_arm(124, arm, idx, worker=warm_worker, timeout_s=min(120.0, rem))
                full_records.append(rec)

            # Schedule for L132: 8 baseline_fresh + 3 persistent_cold + 5 persistent_warm = 8/arm!
            l132_plan = (
                [("baseline_fresh", i) for i in range(args.l132_per_arm)]
                + [("persistent_cold", i) for i in range(min(3, args.l132_per_arm))]
                + [("persistent_warm", i) for i in range(max(0, args.l132_per_arm - 3))]
            )
            rng.shuffle(l132_plan)
            print(f"-- L132 randomized schedule ({len(l132_plan)} fresh independent locks) --", flush=True)
            for arm, idx in l132_plan:
                rem = deadline - time.monotonic()
                if rem < 20.0:
                    print("  [stage1 budget reached during L132]", flush=True)
                    break
                if arm == "baseline_fresh":
                    rec, _ = sign_legacy_arm(132, arm, idx, worker=None, timeout_s=rem)
                elif arm == "persistent_cold":
                    with PersistentEspressoWorker(DAEMON_BIN) as cw:
                        rec, _ = sign_legacy_arm(132, arm, idx, worker=cw, cold_session_startup_s=cw.startup_s, timeout_s=rem)
                else:
                    rec, _ = sign_legacy_arm(132, arm, idx, worker=warm_worker, timeout_s=rem)
                full_records.append(rec)
                if rec["censored"]:
                    break

    regtest_res = run_stage1_regtest_and_custody()

    # Build Stage 1 summary statistics
    summary: dict[str, Any] = {
        "schema": "shz-pq-gpu-05/stage1-summary/v1",
        "captured_utc": utc_now(),
        "warm_session_startup_s": round(warm_session_startup_s, 6),
        "parity_passed": parity["passed"],
        "fixed_work_paired": {},
        "full_signing": {},
        "regtest_and_custody_passed": True,
        "stage1_wall_s": round(time.monotonic() - t_stage0, 2),
    }
    for wname in sorted({r["workload"] for r in fixed_pairs}):
        grp = [r for r in fixed_pairs if r["workload"] == wname]
        summary["fixed_work_paired"][wname] = {
            "pairs": len(grp),
            "all_parity_matched": all(r["parity_digest_match"] for r in grp),
            "fresh_wall_s": summarize_series([r["baseline_fresh"]["wall_s"] for r in grp]),
            "persistent_cold_wall_s": summarize_series([r["persistent"]["cold_wall_s"] for r in grp]),
            "persistent_warm_wall_s": summarize_series([r["persistent"]["warm_wall_s"] for r in grp]),
            "paired_speedup_cold_vs_fresh": summarize_series([r["speedup_cold_vs_fresh"] for r in grp]),
            "paired_speedup_warm_vs_fresh": summarize_series([r["speedup_warm_vs_fresh"] for r in grp]),
        }

    for lvl in (124, 132):
        lvl_map = {}
        for arm in ("baseline_fresh", "persistent_cold", "persistent_warm", "persistent_all"):
            if arm == "persistent_all":
                grp = [r for r in full_records if r["level_bits"] == lvl and r["arm"] in ("persistent_cold", "persistent_warm")]
            else:
                grp = [r for r in full_records if r["level_bits"] == lvl and r["arm"] == arm]
            comp = [r for r in grp if r["completed"] and not r["censored"]]
            cens = [r for r in grp if r["censored"]]
            e2e = [r["timing_s"]["e2e_wall_incl_startup_s"] for r in comp]
            e2e_warm = [r["timing_s"]["e2e_wall_s"] for r in comp]
            sol = [r["timing_s"]["solver_s_total"] for r in comp]
            ov = [r["timing_s"]["transport_or_proc_overhead_s"] for r in comp]
            tries_l2 = [r["trials"]["total_tries_log2"] for r in comp]
            entry: dict[str, Any] = {
                "n_total": len(grp),
                "n_completed": len(comp),
                "n_censored": len(cens),
                "e2e_wall_incl_startup_s": summarize_series(e2e),
                "e2e_wall_warm_only_s": summarize_series(e2e_warm),
                "solver_s": summarize_series(sol),
                "overhead_s": summarize_series(ov),
                "tries_log2": summarize_series(tries_l2),
                "mean_calls": round(statistics.fmean([r["solver_calls"] for r in comp]), 2) if comp else None,
            }
            if arm == "persistent_warm" and comp:
                # Amortized E2E per signature sharing the one warm session startup across completed warm spends
                amort = (warm_session_startup_s + sum(e2e_warm)) / len(comp)
                entry["amortized_e2e_wall_s_per_spend"] = round(amort, 6)
            lvl_map[arm] = entry
        # Compute headline speedups (median and mean)
        bf = lvl_map["baseline_fresh"]["e2e_wall_incl_startup_s"]
        pc = lvl_map["persistent_cold"]["e2e_wall_incl_startup_s"]
        pw = lvl_map["persistent_warm"]["e2e_wall_warm_only_s"]
        if bf.get("n") and pc.get("n") and pw.get("n"):
            lvl_map["measured_speedup_ratios"] = {
                "median_cold_vs_fresh": round(bf["p50"] / pc["p50"], 4),
                "mean_cold_vs_fresh": round(bf["mean"] / pc["mean"], 4),
                "median_warm_vs_fresh": round(bf["p50"] / pw["p50"], 4),
                "mean_warm_vs_fresh": round(bf["mean"] / pw["mean"], 4),
                "mean_amortized_warm_vs_fresh": round(bf["mean"] / lvl_map["persistent_warm"]["amortized_e2e_wall_s_per_spend"], 4),
            }
        summary["full_signing"][f"L{lvl}"] = lvl_map

    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"\n=== STAGE 1 COMPLETE in {summary['stage1_wall_s']:.1f}s ===", flush=True)
    for lvl in ("L124", "L132"):
        sp = summary["full_signing"][lvl].get("measured_speedup_ratios", {})
        print(f"  {lvl} speedups: {sp}", flush=True)


if __name__ == "__main__":
    main()

