#!/usr/bin/env python3
"""Run one real relation proof with a deadline and measured process resources.

The expected export hash is supplied by the caller. The child writes its phase
receipt before proving; this wrapper preserves exit/timeout/RSS evidence even
when allocation fails. Linux is required for these resource accounting units.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import time


def file_digest(path: Path, maximum: int) -> tuple[str, int]:
    size = path.stat().st_size
    if size > maximum:
        raise ValueError(f"artifact exceeds bound: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest(), size


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def validate_receipt(directory: Path, export_pin: str) -> None:
    report_path = directory / "report.json"
    if report_path.stat().st_size > 1024 * 1024:
        raise ValueError("report exceeds bounded reader")
    report = json.loads(report_path.read_text(), object_pairs_hook=no_duplicate_keys)
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    if (report.get("schema") != "shz-pq-prove-01/nova-v2-initial-batch/v1"
            or report.get("status") != "proof_verified"
            or report.get("proof_verified") is not True
            or report.get("persisted_proof_verified") is not True):
        raise ValueError("report does not establish a completed persisted proof")
    if report.get("export_sha256") != export_pin:
        raise ValueError("report export hash differs from caller pin")
    for filename, hash_key, size_key, maximum in [
        ("proof.bin", "proof_sha256", "proof_bytes", 16 * 1024**2),
        ("public-inputs.bin", "public_inputs_sha256", "public_inputs_bytes", 64 * 1024),
        ("verifying-key.bin", "verifier_key_sha256", "verifier_key_bytes", 2 * 1024**3),
    ]:
        actual_hash, actual_size = file_digest(directory / filename, maximum)
        if report.get(hash_key) != actual_hash or report.get(size_key) != actual_size:
            raise ValueError(f"report/artifact hash or size mismatch: {filename}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--export", required=True, type=Path)
    parser.add_argument("--expected-export-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--memory-bytes", type=int, default=3 * 1024**3)
    parser.add_argument("--timeout-seconds", type=int, default=600)
    args = parser.parse_args()
    if not 256 * 1024**2 <= args.memory_bytes <= 16 * 1024**3:
        parser.error("memory bound must be between 256 MiB and 16 GiB")
    if not 1 <= args.timeout_seconds <= 3600:
        parser.error("timeout must be between 1 and 3600 seconds")
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        parser.error("output directory must be empty for each proof attempt")
    args.out.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve(strict=True)
    export = args.export.resolve(strict=True)
    digest, _ = file_digest(binary, 256 * 1024**2)
    export_hash, _ = file_digest(export, 1024 * 1024)
    if export_hash != args.expected_export_sha256:
        parser.error("export differs from caller SHA-256 pin")

    def limits() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (args.memory_bytes, args.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    command = [str(binary), str(export), args.expected_export_sha256,
               str(args.out.resolve()), "prove"]
    started = time.monotonic()
    with (args.out / "process.stdout.log").open("wb") as stdout, \
            (args.out / "process.stderr.log").open("wb") as stderr:
        try:
            result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    preexec_fn=limits, timeout=args.timeout_seconds,
                                    check=False)
            status = {"exit_code": result.returncode, "timed_out": False}
        except subprocess.TimeoutExpired:
            status = {"exit_code": None, "timed_out": True}
    child_wall_seconds = time.monotonic() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    status.update(success=False, artifact_receipt_validated=False, failure_reason=None)
    if status["exit_code"] == 0:
        try:
            validate_receipt(args.out, args.expected_export_sha256)
            status.update(success=True, artifact_receipt_validated=True)
        except (OSError, ValueError, TypeError) as error:
            status["failure_reason"] = f"artifact receipt validation failed: {error}"
    else:
        status["failure_reason"] = "child timed out" if status["timed_out"] else f"child exited with {status['exit_code']}"
    status.update(schema="shz-pq-prove-01/process-resources/v1",
                  wall_seconds=time.monotonic() - started,
                  child_wall_seconds=child_wall_seconds, rss_scope="child_process",
                  peak_rss_bytes=usage.ru_maxrss * 1024,
                  user_cpu_seconds=usage.ru_utime, system_cpu_seconds=usage.ru_stime,
                  address_space_limit_bytes=args.memory_bytes,
                  timeout_seconds=args.timeout_seconds,
                  binary_sha256=digest, export_sha256=args.expected_export_sha256,
                  visible_cpus=len(os.sched_getaffinity(0)),
                  rayon_num_threads=os.environ.get("RAYON_NUM_THREADS"))
    encoded = json.dumps(status, indent=2) + "\n"
    (args.out / "process-resource.json").write_text(encoded)
    print(encoded, end="")
    return 0 if status["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
