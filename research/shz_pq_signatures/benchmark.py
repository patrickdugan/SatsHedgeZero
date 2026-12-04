#!/usr/bin/env python3
"""Measure native authorization operations in separate CPU processes."""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import psutil


def measure(binary, algorithm, samples):
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen([binary, algorithm, str(samples)], stdout=output)
        watcher = psutil.Process(process.pid)
        peak = 0
        while process.poll() is None:
            try:
                memory = watcher.memory_info()
                peak = max(peak, getattr(memory, "peak_wset", memory.rss))
            except psutil.NoSuchProcess:
                break
            time.sleep(0.002)
        if process.wait():
            raise RuntimeError(f"benchmark failed for {algorithm}")
        output.seek(0)
        record = json.load(output)
    record["peak_rss_bytes_observed"] = peak or None
    for operation in ("keygen_ns", "sign_and_encode_ns", "decode_and_verify_ns"):
        values = record[operation]
        if len(values) != samples or min(values) <= 0:
            raise RuntimeError(f"invalid timings for {algorithm} {operation}")
        record[f"{operation}_median"] = statistics.median(values)
        record[f"{operation}_ops_per_second"] = 1e9 * samples / sum(values)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--lattice", action="store_true")
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve(strict=True)
    algorithms = ["bip340", "slh-dsa-shake-128s", "slh-dsa-shake-128f",
                  "slh-dsa-shake-192s", "slh-dsa-shake-256s"]
    if args.lattice:
        algorithms += ["ml-dsa-44", "ml-dsa-65"]
    report = {
        "platform": platform.platform(),
        "processor": platform.processor(),
        "logical_cpus": os.cpu_count(),
        "backend": "native CPU",
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "memory_scope": "sampled resident bytes, using OS high-water mark where available",
        "peak_vram_bytes": None,
        "cases": [measure(binary, algorithm, args.samples) for algorithm in algorithms],
    }
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
