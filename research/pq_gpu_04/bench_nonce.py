#!/usr/bin/env python3
"""Compare process-per-batch and persistent transports on identical nonce buffers.

This is a fixed-work microbenchmark of the existing PQSB-01 candidate filter.
It uses a public fixture at the published single-position-pin parameters.
Full transaction signing, Script verification and pin selection have separate
receipts in PQSB-01/02. A timing here measures only the stated transport scope.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import platform
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pqsb_01"))
from accelerated_nonce import invoke, job_bytes
from kernel_parity import fixture_tx, public_lock, public_nonces
from nonce_reference import set_nonce
from pinned_source import sha256, snapshot
from persistent_nonce import PersistentWorker, build


def checked_result(result, count, probes, contexts):
    """Validate a complete response before using its counts in a rate."""
    hits, digests, done = result
    if done.get("searched") != count or done.get("hits") != len(hits):
        raise ValueError("incomplete candidate count")
    if len(set(hits)) != len(hits) or any(type(i) is not int or i < 0 or i >= count for i in hits):
        raise ValueError("invalid candidate index")
    expected = {(i, j) for i in range(probes) for j in range(contexts)}
    actual = [(i, j) for i, j, _ in digests]
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError("incomplete or repeated digest probe")
    return sorted(hits), sorted(digests)


def summarize(rows):
    """Only complete, matching pairs contribute to a comparative speedup."""
    groups = defaultdict(list)
    for row in rows:
        if row.get("status") == "completed":
            groups[(row["batch_count"], row["backend"], row["cuda_arch"])].append(row)
    output = []
    for (batch, backend, arch), values in sorted(groups.items()):
        pairs = defaultdict(dict)
        for row in values:
            arm = row["arm"]
            if arm in pairs[row["pair_id"]]:
                raise ValueError("duplicate benchmark arm")
            pairs[row["pair_id"]][arm] = row
        valid = []
        for pair in pairs.values():
            if set(pair) != {"fresh_process", "persistent"}:
                continue
            left, right = pair["fresh_process"], pair["persistent"]
            if (left["samples_sha256"] != right["samples_sha256"]
                    or left["searched"] != right["searched"]
                    or left["searched"] != batch
                    or left["candidate_digest"] != right["candidate_digest"]):
                raise ValueError("benchmark pair uses different work or results")
            if any(not math.isfinite(row["host_seconds"]) or row["host_seconds"] <= 0 for row in (left, right)):
                raise ValueError("nonpositive measured duration")
            valid.append((left, right))
        if not valid:
            continue
        ratios = [a["host_seconds"] / b["host_seconds"] for a, b in valid]
        output.append({
            "batch_count": batch, "backend": backend, "cuda_arch": arch,
            "complete_pairs": len(valid), "observed_windows": len(values),
            "median_paired_transport_speedup": statistics.median(ratios),
            "minimum_paired_transport_speedup": min(ratios),
            "maximum_paired_transport_speedup": max(ratios),
            "fresh_process_host_seconds_median": statistics.median(a["host_seconds"] for a, _ in valid),
            "persistent_host_seconds_median": statistics.median(b["host_seconds"] for _, b in valid),
            "fresh_process_candidates_per_host_second_median": statistics.median(batch / a["host_seconds"] for a, _ in valid),
            "persistent_candidates_per_host_second_median": statistics.median(batch / b["host_seconds"] for _, b in valid),
            "p90": None,
            "p90_reason": "short fixed-work paired experiment; individual windows retained",
            "scope": "transport plus candidate-filter kernel, session startup and RNG recorded separately",
        })
    return output


def command_capture(argv, timeout=15):
    if shutil.which(argv[0]) is None:
        return {"available": False}
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return {"available": True, "returncode": result.returncode,
                "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}
    except subprocess.TimeoutExpired:
        return {"available": True, "status": "timeout"}


def machine_info():
    return {
        "platform": platform.platform(), "python": platform.python_version(),
        "cuda_compiler": command_capture(["nvcc", "--version"]),
        "gpu": command_capture(["nvidia-smi", "--query-gpu=name,driver_version,memory.total,memory.used,utilization.gpu,power.draw,temperature.gpu", "--format=csv,noheader"]),
        "cpu_compiler": command_capture(["g++", "--version"]),
    }


def assert_idle_gpu():
    result = command_capture(["nvidia-smi", "--query-gpu=memory.used,utilization.gpu", "--format=csv,noheader,nounits"])
    if result.get("returncode") != 0:
        raise RuntimeError("CUDA measurement requires a visible NVIDIA GPU")
    entries = result["stdout"].splitlines()
    if len(entries) != 1:
        raise RuntimeError("run with one visible NVIDIA device for this benchmark")
    try:
        memory_mib, utilization = (float(x.strip()) for x in entries[0].split(","))
    except ValueError as error:
        raise RuntimeError("GPU telemetry unavailable for the idle check") from error
    if utilization > 5 or memory_mib > 2048:
        raise RuntimeError("GPU has active work; rerun after it becomes idle")


def run(args):
    args.out.mkdir(parents=True, exist_ok=False)
    machine = machine_info()
    receipt = {
        "schema": "shz-pq-gpu-04/nonce-transport/v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "runner_sha256": sha256(Path(__file__)), "machine": machine,
        "backend": args.backend, "gpu_executed": False, "gpu_execution_attempted": False, "status": "started",
        "gpu_executed_definition": "at least one completed CUDA batch was confirmed by the driver",
        "level_label": args.level, "sampling": "fresh OS CSPRNG bytes, same buffer for each paired arm",
        "fixture": "public deterministic scalars and synthetic unfunded transaction",
        "full_signatures_produced": 0, "core_verification": "outside this fixed-work experiment",
        "budget_seconds": args.budget_seconds, "budget_scope": "benchmark phase after compilation",
        "max_batch_nonce_bytes": max(args.counts) * 32,
        "raw_measurements": "raw_runs.jsonl",
    }
    (args.out / "machine.json").write_text(json.dumps(machine, indent=2) + "\n")
    rows, sessions, warmups = [], [], []
    started = None
    try:
        if args.backend == "cuda":
            assert_idle_gpu()
        with tempfile.TemporaryDirectory(prefix="pqsb-transport-build-") as temp:
            baseline_binary, worker_binary = Path(temp) / "fresh", Path(temp) / "worker"
            receipt["builds"] = [
                build(args.source, args.backend, baseline_binary, cuda_arch=args.cuda_arch, persistent=False),
                build(args.source, args.backend, worker_binary, cuda_arch=args.cuda_arch),
            ]
            started = time.perf_counter()

            def remaining():
                value = args.budget_seconds - (time.perf_counter() - started)
                if value <= 0:
                    raise TimeoutError("benchmark wall-time budget exhausted")
                return value

            with snapshot(args.source) as (_, provenance):
                from qsb2 import p2wsh_pins, predicate
                limits, n, k = p2wsh_pins.LEVELS[args.level]
                label = f"pq-gpu-04-single-pin-level-{args.level}"
                base = public_lock(n, len(limits), k, label)
                lock = p2wsh_pins.PinLock(base.s, 1, limits, k)
                tx, nonce_index = fixture_tx(args.output_mode, label)
                job = job_bytes(lock, tx, 100_000)
                receipt.update({"upstream": provenance,
                                "layout": {"commitments": n, "positions": len(limits), "pins": k,
                                           "limits": list(limits), "script_bytes": len(lock.script),
                                           "layout_id": "single-position-pin", "output_mode": args.output_mode},
                                "job_sha256": hashlib.sha256(job).hexdigest()})
                # Full BIP143 serialization checks the independently decoded warmup digests.
                warm = public_nonces(label + "-warmup", 256)
                with PersistentWorker(worker_binary, job, max_count=max(256, max(args.counts)),
                                      threads=args.threads, timeout=remaining()) as worker:
                    sessions.append({"startup_seconds": worker.startup_seconds, "setup": worker.setup})
                    receipt["gpu_execution_attempted"] = args.backend == "cuda"
                    fresh = invoke(baseline_binary, job, warm, probes=8, threads=args.threads, timeout=remaining())
                    if fresh[2].get("backend") != args.backend or worker.backend != args.backend:
                        raise ValueError("compiled worker backend differs from requested backend")
                    receipt["gpu_executed"] = args.backend == "cuda"
                    persistent = worker.invoke(warm, probes=8, timeout=remaining())
                    reference = checked_result(fresh, 256, 8, lock.h + 1)
                    if checked_result(persistent, 256, 8, lock.h + 1) != reference:
                        raise AssertionError("warmup transport parity failed")
                    expected = []
                    for i in range(8):
                        set_nonce(tx, nonce_index, warm[i * 32:(i + 1) * 32])
                        expected.extend((i, j, tx.bip143_digest(0, lock.script[at:], 100_000) % predicate.N)
                                        for j, at in enumerate(lock.codes))
                    if sorted(expected) != reference[1]:
                        raise AssertionError("warmup differs from complete BIP143 reference")
                    warmups.append({"searched_each_arm": 256, "exact_digests_each_arm": len(expected), "passed": True})
                    receipt["gpu_executed"] = args.backend == "cuda"
                    with (args.out / "raw_runs.jsonl").open("w") as raw:
                        for count in args.counts:
                            for repeat in range(args.repeats):
                                remaining()
                                rng_start = time.perf_counter()
                                samples = secrets.token_bytes(count * 32)
                                rng_seconds = time.perf_counter() - rng_start
                                sample_hash = hashlib.sha256(samples).hexdigest()
                                arms = ["fresh_process", "persistent"] if repeat % 2 == 0 else ["persistent", "fresh_process"]
                                pair_results = []
                                for arm in arms:
                                    row = {"pair_id": f"{count}-{repeat}", "batch_count": count,
                                           "backend": args.backend, "cuda_arch": args.cuda_arch,
                                           "arm": arm, "repeat": repeat, "order": arms.index(arm),
                                           "samples_sha256": sample_hash, "sampling_seconds": rng_seconds}
                                    begin = time.perf_counter()
                                    try:
                                        result = (invoke(baseline_binary, job, samples, threads=args.threads, timeout=remaining())
                                                  if arm == "fresh_process" else worker.invoke(samples, timeout=remaining()))
                                        seconds = time.perf_counter() - begin
                                        normalized = checked_result(result, count, 0, lock.h + 1)
                                        pair_results.append(normalized)
                                        row.update({"status": "completed", "host_seconds": seconds,
                                                    "searched": count, "candidate_count": len(normalized[0]),
                                                    "candidate_digest": hashlib.sha256(json.dumps(normalized).encode()).hexdigest(),
                                                    "native_timing": result[2],
                                                    "sampling_plus_transport_seconds": rng_seconds + seconds})
                                    except Exception as error:
                                        row.update({"status": "incomplete", "host_seconds": time.perf_counter() - begin,
                                                    "searched": None, "error": f"{type(error).__name__}: {error}"})
                                        rows.append(row)
                                        raw.write(json.dumps(row, sort_keys=True) + "\n")
                                        raw.flush()
                                        raise
                                    rows.append(row)
                                    raw.write(json.dumps(row, sort_keys=True) + "\n")
                                    raw.flush()
                                if pair_results[0] != pair_results[1]:
                                    raise AssertionError("timed pair returned different candidate sets")
            receipt["status"] = "completed"
    except Exception as error:
        receipt["status"] = "incomplete"
        receipt["error"] = f"{type(error).__name__}: {error}"
    finally:
        receipt["elapsed_benchmark_seconds"] = time.perf_counter() - started if started else None
        receipt["sessions"] = sessions
        receipt["warmups"] = warmups
        try:
            receipt["summary"] = summarize(rows)
        except ValueError as error:
            receipt["status"] = "invalid_comparison"
            receipt["summary_error"] = str(error)
            receipt["summary"] = []
        receipt["machine_after"] = machine_info()
        (args.out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        (args.out / "summary.json").write_text(json.dumps(receipt["summary"], indent=2) + "\n")
    print(json.dumps({"status": receipt["status"], "gpu_executed": receipt["gpu_executed"],
                      "complete_pairs": sum(x["complete_pairs"] for x in receipt["summary"]),
                      "receipt": str(args.out / "receipt.json"), "error": receipt.get("error")}))
    return 0 if receipt["status"] == "completed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    parser.add_argument("--backend", choices=("cpu", "cuda"), default="cpu")
    parser.add_argument("--cuda-arch", choices=("default", "sm_86", "sm_120"), default="default")
    parser.add_argument("--level", type=int, choices=(64, 72, 80, 87, 88, 95), default=80)
    parser.add_argument("--output-mode", choices=("p2wpkh", "nonce_only", "three_blocks", "four_blocks_boundary"), default="p2wpkh")
    parser.add_argument("--counts", type=int, nargs="+", default=(4096, 65536))
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--budget-seconds", type=float, default=300)
    args = parser.parse_args()
    if (any(c < 1 or c > 1 << 24 for c in args.counts) or len(set(args.counts)) != len(args.counts)
            or not 1 <= args.repeats <= 100 or not 1 <= args.threads <= 64
            or not math.isfinite(args.budget_seconds) or args.budget_seconds <= 0):
        parser.error("counts must be unique in 1..2^24; repeats 1..100; threads 1..64; finite positive budget")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
