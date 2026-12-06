#!/usr/bin/env python3
"""Check the CPU or CUDA persistent worker against full-transaction Python hashing.

The public fixtures contain positive gate candidates. Every request runs twice
in the same persistent session, which also checks that the hit counter resets.
Full BIP143 serialization checks the first response independently. This is a
candidate-filter validation; it produces no signed Bitcoin transactions.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pqsb_01"))
import kernel_parity
from pinned_source import sha256, snapshot
from persistent_nonce import PersistentWorker, build


CASES = (
    (14, 2, 1, "nonce_only"),
    (14, 2, 1, "p2wpkh"),
    (14, 3, 1, "three_blocks"),
    (14, 2, 1, "four_blocks_boundary"),
    (81, 10, 1, "p2wpkh"),
)


def run(args) -> int:
    started = time.perf_counter()
    receipt = {
        "schema": "shz-pq-gpu-04/worker-oracle/v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "runner_sha256": sha256(Path(__file__)),
        "oracle_sha256": sha256(HERE.parent / "pqsb_01" / "kernel_parity.py"),
        "transport_sha256": sha256(HERE / "persistent_nonce.py"),
        "host": {"platform": platform.platform(), "python": platform.python_version()},
        "requested_backend": args.backend, "cuda_arch": args.cuda_arch,
        "threads": args.threads, "count_per_case": args.count,
        "passed": False, "status": "started", "gpu_executed": False,
        "gpu_execution_status": "not_requested" if args.backend == "cpu" else "not_started",
        "scope": "complete finite candidate-set parity against independent Python BIP143 serialization, digest probes, and repeated-request hit-counter reset",
        "fixture_scope": "public deterministic scalars and nonce buffers; unfunded synthetic transactions",
        "full_signatures_produced": 0, "core_verified": False,
        "timing_scope": "validation overhead and public fixtures; excluded from signing throughput claims",
        "related_validation": "worker_cpu_validation.json records the earlier eight CPU protocol and timeout tests; this runner exercises the selected hardware backend",
        "cases": [], "completed_kernel_requests": 0, "kernel_nonce_evaluations": 0,
    }
    active_case = None
    try:
        with tempfile.TemporaryDirectory(prefix="pq04-worker-oracle-") as temp:
            binary = Path(temp) / "worker"
            receipt["build"] = build(args.source, args.backend, binary, cuda_arch=args.cuda_arch)

            def repeated_invoke(binary, job, nonces, probes=0, threads=2, timeout=120):
                count = len(nonces) // 32
                request_timeout = min(timeout, args.timeout_seconds)
                if args.backend == "cuda":
                    receipt["gpu_execution_status"] = "attempted_unconfirmed"
                with PersistentWorker(binary, job, max_count=count, threads=threads,
                                      timeout=request_timeout) as worker:
                    first = worker.invoke(nonces, probes=probes, timeout=request_timeout)
                    if first[2]["backend"] != args.backend:
                        raise AssertionError("completed worker backend differs from requested backend")
                    receipt["completed_kernel_requests"] += 1
                    receipt["kernel_nonce_evaluations"] += count
                    if args.backend == "cuda":
                        receipt["gpu_executed"] = True
                        receipt["gpu_execution_status"] = "completed_request_observed"
                    second = worker.invoke(nonces, probes=0, timeout=request_timeout)
                    if second[2]["backend"] != args.backend:
                        raise AssertionError("repeated worker backend differs from requested backend")
                    receipt["completed_kernel_requests"] += 1
                    receipt["kernel_nonce_evaluations"] += count
                    if first[0] != second[0] or second[1]:
                        raise AssertionError("repeated request changed the candidate set or retained probes")
                    if first[2]["request"] != 1 or second[2]["request"] != 2:
                        raise AssertionError("persistent request sequence mismatch")
                    first[2]["session_startup_seconds"] = worker.startup_seconds
                    first[2]["session_setup"] = worker.setup
                    first[2]["repeated_request"] = second[2]
                    first[2]["repeat_candidate_sets_equal"] = True
                    return first

            with snapshot(args.source) as (_, provenance):
                receipt["upstream"] = provenance
                with patch.object(kernel_parity, "invoke", repeated_invoke):
                    for case in CASES:
                        active_case = {"commitments": case[0], "positions": case[1],
                                       "pins": case[2], "output_mode": case[3]}
                        row = kernel_parity.run_case(binary, *case, args.count, args.threads)
                        receipt["cases"].append(row)
            receipt["passed"] = True
            receipt["status"] = "completed"
            if args.backend == "cuda":
                receipt["gpu_execution_status"] = "all_oracle_cases_passed"
    except Exception as error:
        receipt["status"] = "failed"
        receipt["error"] = f"{type(error).__name__}: {error}"
        receipt["failed_case"] = active_case
    finally:
        receipt["tested_nonces"] = sum(row["tested_nonce_count"] for row in receipt["cases"])
        receipt["exact_digest_comparisons"] = sum(row["exact_digest_comparisons"] for row in receipt["cases"])
        receipt["positive_candidates"] = sum(row["gate_candidate_count"] for row in receipt["cases"])
        receipt["completed_cases"] = len(receipt["cases"])
        receipt["expected_cases"] = len(CASES)
        receipt["elapsed_seconds"] = time.perf_counter() - started
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: receipt[key] for key in
                      ("passed", "requested_backend", "gpu_executed", "completed_cases",
                       "tested_nonces", "exact_digest_comparisons", "positive_candidates")}))
    return 0 if receipt["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--backend", choices=("cpu", "cuda"), default="cpu")
    parser.add_argument("--cuda-arch", choices=("default", "sm_86", "sm_120"), default="default")
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--count", type=int, default=4096)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--timeout-seconds", type=float, default=120)
    args = parser.parse_args()
    if not 4096 <= args.count <= 16384 or not 1 <= args.threads <= 64:
        parser.error("count must be 4096..16384 and threads 1..64")
    if not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0:
        parser.error("timeout-seconds must be finite and positive")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
