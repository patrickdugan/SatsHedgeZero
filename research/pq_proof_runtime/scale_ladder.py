#!/usr/bin/env python3
"""Independently derive an experimental verifier key, prove, and replay.

Requires two separately native-verified synthetic batches of the same shape.
No production acceptance, recursion, or quantitative PQ security claim.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time

from measure_nova import file_digest, validate_receipt
from shard_suite import (bounded, cgroup_snapshot, hex32, integer, obj,
                         replay_receipt, validate_plan, write_json)

SHAPES = (8, 16, 32)
KEY_LIMIT = 2 * 1024**3


def validate_key(report: dict, leaf: dict) -> str:
    if (report.get("schema") != "shz-pq-prove-01/nova-v2-initial-batch/v1"
            or report.get("status") != "key_derived"
            or report.get("proof_verified") is not False
            or report.get("persisted_proof_verified") is not False
            or report.get("r1cs_satisfied") is not True
            or report.get("external_native_validation_required") is not True
            or report.get("rows") != leaf["rows"]
            or report.get("export_sha256") != leaf["export_sha256"]):
        raise ValueError("independent key derivation receipt mismatch")
    integer(report.get("verifier_key_bytes"), 1, KEY_LIMIT)
    return hex32(report.get("verifier_key_sha256"))


def run(args):
    plan, leaves = validate_plan(args.plan, args.plan_sha256, allowed_shapes=SHAPES)
    rows = plan["rows_per_leaf"]
    if len(leaves) != 2 or plan["total_rows"] != 2 * rows:
        raise ValueError("require exactly two independently signed equal-shape batches")
    (target, target_dir), (reference, reference_dir) = leaves
    if target["export_sha256"] == reference["export_sha256"]:
        raise ValueError("key fixture must differ from target fixture")
    binary = args.binary.resolve(strict=True)
    if file_digest(binary, 256 * 1024**2)[0] != hex32(args.binary_sha256):
        raise ValueError("binary differs from trusted build pin")
    args.out.mkdir(parents=True, exist_ok=False)
    report = {
        "schema": "shz-pq-scale-ladder/v1", "rows": rows,
        "plan_sha256": args.plan_sha256, "binary_sha256": args.binary_sha256,
        "reference_export_sha256": reference["export_sha256"],
        "target_export_sha256": target["export_sha256"],
        "independent_fixture_key_matched": False,
        "proof_verified_and_replayed": False,
        "recursive_aggregate_verified": False, "production_qualified": False,
        "external_native_validation_required": True,
        "quantum_security_bits_established": None, "gpu_used": False,
        "address_space_limit_bytes": args.memory_bytes,
        "before_cgroup": cgroup_snapshot(), "status": "started",
    }
    started = time.monotonic()

    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (args.memory_bytes, args.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def child(stage, leaf, folder, mode, *extra):
        dest = args.out / stage
        dest.mkdir()
        with (dest / "stdout.log").open("wb") as stdout, (dest / "stderr.log").open("wb") as stderr:
            proc = subprocess.run([str(binary), str(folder / "export.json"),
                                   leaf["export_sha256"], str(dest), mode, *extra],
                                  check=False, timeout=args.timeout_seconds,
                                  preexec_fn=limits, stdout=stdout, stderr=stderr)
        report[stage + "_exit_code"] = proc.returncode
        if proc.returncode:
            raise ValueError(f"{stage} exited {proc.returncode}")
        return dest

    try:
        report["status"] = "deriving_independent_key"
        write_json(args.out / "ladder.json", report)
        reference_output = child("key", reference, reference_dir, "key")
        key_report = obj(bounded(reference_output / "report.json", 1024 * 1024))
        key_pin = validate_key(key_report, reference)
        report["reference_key_sha256"] = key_pin
        report["reference_key_peak_rss_bytes"] = key_report.get("measured_peak_rss_bytes")
        report["status"] = "proving_target"
        write_json(args.out / "ladder.json", report)
        proof_dir = args.out / "proof"
        proc = subprocess.run([sys.executable, str(Path(__file__).with_name("measure_nova.py")),
                               "--binary", str(binary), "--export", str(target_dir / "export.json"),
                               "--expected-export-sha256", target["export_sha256"],
                               "--out", str(proof_dir), "--memory-bytes", str(args.memory_bytes),
                               "--timeout-seconds", str(args.timeout_seconds)],
                              check=False, timeout=args.timeout_seconds + 90)
        report["proof_wrapper_exit_code"] = proc.returncode
        if proc.returncode:
            raise ValueError(f"proof wrapper exited {proc.returncode}")
        validate_receipt(proof_dir, target["export_sha256"])
        proof_report = obj(bounded(proof_dir / "report.json", 1024 * 1024))
        if proof_report.get("rows") != rows or proof_report.get("verifier_key_sha256") != key_pin:
            raise ValueError("target verifier key differs from independently derived reference key")
        report["independent_fixture_key_matched"] = True
        proof_pin, size = file_digest(proof_dir / "proof.bin", 16 * 1024**2)
        replay = args.out / "replay"
        replay.mkdir()
        shutil.copyfile(proof_dir / "proof.bin", replay / "proof.bin")
        report["status"] = "replaying"
        write_json(args.out / "ladder.json", report)
        with (replay / "stdout.log").open("wb") as stdout, (replay / "stderr.log").open("wb") as stderr:
            proc = subprocess.run([str(binary), str(target_dir / "export.json"),
                                   target["export_sha256"], str(replay), "verify", proof_pin, key_pin],
                                  check=False, timeout=args.timeout_seconds,
                                  preexec_fn=limits, stdout=stdout, stderr=stderr)
        report["replay_exit_code"] = proc.returncode
        if proc.returncode:
            raise ValueError(f"replay exited {proc.returncode}")
        receipt = obj(bounded(replay / "verification.json", 1024 * 1024))
        replay_receipt(receipt, target, proof_pin, key_pin=key_pin)
        if file_digest(replay / "proof.bin", 16 * 1024**2)[0] != proof_pin:
            raise ValueError("proof changed during replay")
        if file_digest(binary, 256 * 1024**2)[0] != args.binary_sha256:
            raise ValueError("binary changed")
        validate_plan(args.plan, args.plan_sha256, allowed_shapes=SHAPES)
        report.update({
            "proof_verified_and_replayed": True, "status": "verified_experimental_shape",
            "proof_sha256": proof_pin, "proof_bytes": size,
            "verifier_key_bytes": proof_report["verifier_key_bytes"],
            "constraints": proof_report["constraints"],
            "prove_seconds": proof_report["prove_seconds"],
            "setup_seconds": proof_report["setup_seconds"],
            "verify_seconds": proof_report["verify_seconds"],
            "proof_peak_rss_bytes": proof_report["measured_peak_rss_bytes"],
            "replay_wall_seconds": receipt["wall_seconds"],
            "replay_peak_rss_bytes": receipt["measured_peak_rss_bytes"],
        })
        (proof_dir / "verifying-key.bin").unlink()
        (replay / "proof.bin").unlink()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report["failed_stage"] = report["status"]
        report["status"] = "failed"
        report["failure"] = str(exc)
        raise
    finally:
        report["wall_seconds_including_key_and_replay"] = time.monotonic() - started
        report["after_cgroup"] = cgroup_snapshot()
        write_json(args.out / "ladder.json", report)
        print(json.dumps(report, indent=2), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plan", required=True, type=Path)
    ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--binary", required=True, type=Path)
    ap.add_argument("--binary-sha256", required=True)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--memory-bytes", required=True, type=int)
    ap.add_argument("--timeout-seconds", type=int, default=900)
    args = ap.parse_args()
    integer(args.memory_bytes, 256 * 1024**2, 16 * 1024**3)
    integer(args.timeout_seconds, 1, 3600)
    run(args)


if __name__ == "__main__":
    main()
