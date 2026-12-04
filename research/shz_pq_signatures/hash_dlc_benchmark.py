#!/usr/bin/env python3
"""Measure the exact CET sizes and optionally presign each complete package."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import time

from reserve_regtest import peak_resident_bytes

COUNTS = (64, 256, 1024, 4096, 19192)


def measure_case(binary, count, jobs):
    command = [binary, "bench", str(count)]
    if jobs is not None:
        command.append(str(jobs))
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    peak = None
    while process.poll() is None:
        sampled = peak_resident_bytes(process.pid)
        if sampled is not None:
            peak = max(peak or 0, sampled)
        time.sleep(0.01)
    stdout, stderr = process.communicate()
    if process.returncode:
        raise RuntimeError(stderr.decode(errors="replace"))
    result = json.loads(stdout)
    result["peak_rss_bytes_observed"] = peak
    assert result["cets"] == count
    if jobs is not None:
        signed = result["signed_package_measurement"]
        assert signed["verified_pairs"] == count + 1
        assert signed["bytes"] == result["complete_pair_bytes_with_refund"]
    else:
        assert result["signed_package_measurement"] is None
    return result


def measure_hash_dlc(binary, jobs=None, checkpoints=None):
    binary = binary.resolve(strict=True)
    identity = {
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "platform": platform.platform(),
        "signing_workers": jobs,
    }
    cases = []
    for count in COUNTS:
        check = None if checkpoints is None else checkpoints / f"cet-{count}.json"
        if check is not None and check.exists():
            saved = json.loads(check.read_bytes())
            if saved["identity"] != identity or saved["case"]["cets"] != count:
                raise RuntimeError(f"checkpoint is from a different workload: {check}")
            case = saved["case"]
            print(f"Loaded a verified {count}-CET checkpoint", flush=True)
        else:
            print(f"Measuring {count} CETs", flush=True)
            case = measure_case(binary, count, jobs)
            if check is not None:
                draft = check.with_suffix(".tmp")
                with draft.open("x", encoding="utf-8") as stream:
                    json.dump({"identity": identity, "case": case}, stream, indent=2)
                draft.replace(check)
            print(f"Measured {count} CETs", flush=True)
        cases.append(case)
    return dict(identity, profile="SLH-DSA-SHA2-128s, four-of-five independent openings",
                fee_model="10 sat/vB, single-input estimated funding and exact CET witness",
                peak_vram_bytes=None, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--jobs", type=int, help="Presign and verify complete packages with this worker count")
    parser.add_argument("--checkpoints", type=Path, help="Store complete per-count measurements for restart")
    args = parser.parse_args()
    if args.jobs is not None and not 1 <= args.jobs <= 32:
        parser.error("--jobs must be in 1..32")
    if args.checkpoints is not None:
        args.checkpoints.mkdir(parents=True, exist_ok=True)
    report = measure_hash_dlc(args.fixture, args.jobs, args.checkpoints)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
