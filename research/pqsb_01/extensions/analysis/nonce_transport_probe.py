#!/usr/bin/env python3
"""Measure host nonce preparation and fixed-prefix SHA256 caching.

This probe uses throwaway random buffers and public hash fixtures. It executes
no CUDA/Metal/TPU kernels, produces no spend, and reports every timed layer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import statistics
import tempfile
import time


def entropy_and_file_io(batch_counts=(65536, 262144, 1048576), repeats=3):
    rows = []
    with tempfile.TemporaryDirectory(prefix="pqsb-public-nonce-probe-") as temp:
        path = Path(temp) / "random.bin"
        for count in batch_counts:
            runs = []
            for _ in range(repeats):
                start = time.perf_counter()
                data = secrets.token_bytes(32 * count)
                rng_seconds = time.perf_counter() - start
                start = time.perf_counter()
                path.write_bytes(data)
                other = path.read_bytes()
                io_seconds = time.perf_counter() - start
                if other != data:
                    raise AssertionError("file transport corrupted the input buffer")
                runs.append({"rng_seconds": rng_seconds, "file_write_read_seconds": io_seconds})
                del data, other
            med_rng = statistics.median(x["rng_seconds"] for x in runs)
            med_io = statistics.median(x["file_write_read_seconds"] for x in runs)
            rows.append({"batch_trials": count, "nonce_bytes": 32 * count, "runs": runs,
                         "median_rng_bytes_per_second": 32 * count / med_rng,
                         "median_file_write_read_bytes_per_second": 64 * count / med_io,
                         "median_rng_trials_per_second": count / med_rng,
                         "median_file_roundtrip_trials_per_second": count / med_io})
    return rows


def hash_prefix_probe(count=8192, repeats=3):
    rows = []
    # Fixtures are deterministic and contain no wallet material.
    tails = [hashlib.sha256(b"pqsb-prefix-probe" + i.to_bytes(8, "little")).digest() for i in range(count)]
    for prefix_len in (0, 256, 1984, 9984):
        prefix = bytes((i * 17 + 29) % 256 for i in range(prefix_len))
        state = hashlib.sha256(prefix)
        naive_times, cached_times = [], []
        result_hash = None
        for _ in range(repeats):
            start = time.perf_counter()
            naive = [hashlib.sha256(hashlib.sha256(prefix + tail).digest()).digest() for tail in tails]
            naive_times.append(time.perf_counter() - start)
            start = time.perf_counter()
            cached = []
            for tail in tails:
                inner = state.copy()
                inner.update(tail)
                cached.append(hashlib.sha256(inner.digest()).digest())
            cached_times.append(time.perf_counter() - start)
            if naive != cached:
                raise AssertionError("prefix-state replay changed SHA256d")
            result_hash = hashlib.sha256(b"".join(cached)).hexdigest()
        naive_median = statistics.median(naive_times)
        cached_median = statistics.median(cached_times)
        rows.append({"prefix_bytes": prefix_len, "tail_bytes": 32, "candidates": count,
                     "repetitions": repeats, "parity_comparisons": count * repeats,
                     "parity_passed": True, "digest_stream_sha256": result_hash,
                     "naive_seconds": naive_times, "cached_seconds": cached_times,
                     "median_ratio_naive_over_cached": naive_median / cached_median,
                     "scope": "Python hashlib/OpenSSL SHA256d microbenchmark; upstream solvers already cache prefixes"})
    return rows


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--receipt", type=Path, required=True)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--hash-count", type=int, default=8192)
    args = p.parse_args()
    if args.repeats < 1 or args.hash_count < 1:
        p.error("positive repetition and sample counts required")
    result = {"schema": "pqsb01-host-transport-v1", "platform": platform.platform(),
              "python": platform.python_version(), "visible_cpus": os.cpu_count(),
              "single_process": True, "gpu_executed": False, "metal_executed": False, "tpu_executed": False,
              "entropy_source": "secrets.token_bytes backed by the operating-system CSPRNG",
              "file_io_scope": "temporary file plus immediate read through page cache; no fsync or durable-storage claim",
              "entropy_and_file_io": entropy_and_file_io(repeats=args.repeats),
              "fixed_prefix_sha256d": hash_prefix_probe(args.hash_count, args.repeats)}
    result["passed"] = all(r["parity_passed"] for r in result["fixed_prefix_sha256d"])
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": result["passed"], "receipt": str(args.receipt),
                      "digest_parity_comparisons": sum(x["parity_comparisons"] for x in result["fixed_prefix_sha256d"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
