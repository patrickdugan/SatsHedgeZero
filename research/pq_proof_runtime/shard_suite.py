#!/usr/bin/env python3
"""Prove and independently replay every leaf of a pinned synthetic native plan.

This is an ordered collection of separate proofs, not recursive aggregation.
A native fixture generator establishes the plan before proving. The caller must
retain the plan and executable pins separately from the proof output directory.
No real-wallet or production authorization path is exposed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time

from measure_nova import file_digest, no_duplicate_keys, validate_receipt

SCHEMA = "shz-pq-shards/native-synthetic-plan/v1"
# Independent circuit-key hashes from the qualified baseline commit 29f99b2.
KEYS = {
    1: "08c621db47753d63eed123a22169335c07156b196c2efdc35c3a8862642e7121",
    2: "b3de95dc1af5ed6305a73276802bca0d4e54554d4286958f63bbe58d64954832",
    4: "d2da411fa273153474f6988e5e29b2277683878fca39a1826728813a4eb1edad",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"oversize {path.name}")
    return data


def obj(data: bytes) -> dict:
    value = json.loads(data, object_pairs_hook=no_duplicate_keys)
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value


def hex32(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or bytes.fromhex(value).hex() != value:
        raise ValueError("noncanonical SHA-256")
    return value


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid integer bound")
    return value


def validate_plan(directory: Path, pin: str, *, allowed_shapes=tuple(KEYS)):
    raw = bounded(directory / "plan.json", 1024 * 1024)
    if sha(raw) != hex32(pin):
        raise ValueError("plan differs from independently retained pin")
    p = obj(raw)
    if set(p) != {"schema", "fixture_keys_public", "native_manifest_digest",
                 "total_rows", "rows_per_leaf", "leaves"} or p["schema"] != SCHEMA or p["fixture_keys_public"] is not True:
        raise ValueError("invalid synthetic plan schema")
    hex32(p["native_manifest_digest"])
    total = integer(p["total_rows"], 1, 128)
    leaf_size = integer(p["rows_per_leaf"], 1, 32)
    if leaf_size not in allowed_shapes or total % leaf_size:
        raise ValueError("use equal allowed leaf shapes")
    leaves = p["leaves"]
    if not isinstance(leaves, list) or len(leaves) != total // leaf_size:
        raise ValueError("missing or extra leaves")
    prev = None
    domain = None
    seen = set()
    verified = []
    for i, leaf in enumerate(leaves):
        if not isinstance(leaf, dict) or set(leaf) != {"index", "rows", "export_sha256",
                                                     "witness_sha256", "journal_sha256"}:
            raise ValueError("invalid leaf schema")
        if integer(leaf["index"], 0, 127) != i or integer(leaf["rows"], 1, 32) != leaf_size:
            raise ValueError("reordered leaves or unexpected shape")
        for name in ("export_sha256", "witness_sha256", "journal_sha256"):
            hex32(leaf[name])
        folder = directory / f"leaf-{i:04}"
        raw_export = bounded(folder / "export.json", 1024 * 1024)
        if sha(raw_export) != leaf["export_sha256"]:
            raise ValueError("export changed")
        if file_digest(folder / "witness.bin", 32 * 1024**2)[0] != leaf["witness_sha256"]:
            raise ValueError("witness changed")
        j = bounded(folder / "journal.bin", 276)
        if len(j) != 276 or j[:8] != b"LNMJNL01" or sha(j) != leaf["journal_sha256"]:
            raise ValueError("journal changed")
        e = obj(raw_export)
        if e.get("external_verification_required") is not True or e.get("journal") != list(j):
            raise ValueError("export/journal mismatch")
        ex = e.get("expected", {})
        if (ex.get("relation_version") != "lnmarkets/sha256-transcript-accounting/v2"
                or ex.get("journal_sha256_hex") != sha(j)
                or ex.get("step_count") != leaf_size
                or int.from_bytes(j[88:92], "little") != leaf_size):
            raise ValueError("relation/row mismatch")
        ts = e.get("row_transcripts_hex")
        if not isinstance(ts, list) or len(ts) != leaf_size:
            raise ValueError("transcript count")
        if [sha(bytes.fromhex(t)) for t in ts if isinstance(t, str) and len(t) == 1200] != ex.get("row_transcript_digests_hex") or any(not isinstance(t, str) or len(t) != 1200 for t in ts):
            raise ValueError("transcript digest mismatch")
        # Journal codec: domain[8:40], batch id[48:80], old/new
        # nullifier roots[124:156]/[156:188].
        if domain is None:
            domain = j[8:40]
        if j[8:40] != domain or j[48:80] in seen or (prev is not None and prev != j[124:156]):
            raise ValueError("domain, duplicate batch or nullifier continuity mismatch")
        seen.add(j[48:80])
        prev = j[156:188]
        verified.append((leaf, folder))
    return p, verified


def replay_receipt(receipt: dict, leaf: dict, proof_pin: str, *, key_pin=None):
    expected_key = KEYS[leaf["rows"]] if key_pin is None else hex32(key_pin)
    if (receipt.get("schema") != "shz-pq-prove-01/nova-v2-retained-proof/v1"
            or receipt.get("proof_verified") is not True
            or receipt.get("verifier_key_regenerated_from_circuit") is not True
            or receipt.get("external_native_validation_required") is not True
            or receipt.get("recursive_accumulation") is not False
            or receipt.get("quantum_security_bits_established") is not None
            or receipt.get("rows") != leaf["rows"]
            or receipt.get("export_sha256") != leaf["export_sha256"]
            or receipt.get("proof_sha256") != proof_pin
            or receipt.get("verifier_key_sha256") != expected_key):
        raise ValueError("independent verification receipt mismatch")


def cgroup_snapshot():
    result = {}
    for name in ("memory.max", "memory.current", "memory.peak", "memory.events", "memory.events.local"):
        path = Path("/sys/fs/cgroup") / name
        try:
            result[name] = path.read_text().strip()
        except OSError:
            result[name] = None
    return result


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(temp, path)


def run(args):
    p, leaves = validate_plan(args.plan, args.plan_sha256)
    binary = args.binary.resolve(strict=True)
    if file_digest(binary, 256 * 1024**2)[0] != hex32(args.binary_sha256):
        raise ValueError("binary differs from trusted pin")
    args.out.mkdir(parents=True, exist_ok=False)
    report = {
        "schema": "shz-pq-shards/ordered-proof-collection/v1",
        "plan_sha256": args.plan_sha256,
        "native_manifest_digest": p["native_manifest_digest"],
        "binary_sha256": args.binary_sha256,
        "total_rows": p["total_rows"],
        "expected_leaves": len(leaves),
        "leaves": [],
        "all_leaf_proofs_verified": False,
        "recursive_aggregate_verified": False,
        "external_native_validation_required": True,
        "production_qualified": False,
        "gpu_used": False,
        "quantum_security_bits_established": None,
        "before_cgroup": cgroup_snapshot(),
        "status": "started",
    }
    started = time.monotonic()

    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (args.memory_bytes, args.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    try:
        for leaf, folder in leaves:
            i = leaf["index"]
            out = args.out / f"leaf-{i:04}"
            export = folder / "export.json"
            command = [sys.executable, str(Path(__file__).with_name("measure_nova.py")),
                       "--binary", str(binary), "--export", str(export),
                       "--expected-export-sha256", leaf["export_sha256"],
                       "--out", str(out), "--memory-bytes", str(args.memory_bytes),
                       "--timeout-seconds", str(args.timeout_seconds)]
            subprocess.run(command, check=True, timeout=args.timeout_seconds + 60)
            validate_receipt(out, leaf["export_sha256"])
            proof_report = obj(bounded(out / "report.json", 1024 * 1024))
            if proof_report.get("rows") != leaf["rows"] or proof_report.get("verifier_key_sha256") != KEYS[leaf["rows"]]:
                raise ValueError("generated key differs from independent shape pin")
            proof_pin, size = file_digest(out / "proof.bin", 16 * 1024**2)
            replay = out / "replay"
            replay.mkdir()
            shutil.copyfile(out / "proof.bin", replay / "proof.bin")
            with (replay / "stdout.log").open("wb") as stdout, (replay / "stderr.log").open("wb") as stderr:
                subprocess.run([str(binary), str(export), leaf["export_sha256"], str(replay),
                                "verify", proof_pin, KEYS[leaf["rows"]]],
                               check=True, timeout=args.timeout_seconds,
                               preexec_fn=limits, stdout=stdout, stderr=stderr)
            result = obj(bounded(replay / "verification.json", 1024 * 1024))
            replay_receipt(result, leaf, proof_pin)
            if file_digest(replay / "proof.bin", 16 * 1024**2)[0] != proof_pin:
                raise ValueError("proof changed during replay")
            report["leaves"].append({
                "index": i, "rows": leaf["rows"], "export_sha256": leaf["export_sha256"],
                "proof_sha256": proof_pin, "proof_bytes": size,
                "verifier_key_sha256": KEYS[leaf["rows"]],
                "proof_verified": True,
                "prove_seconds": proof_report["prove_seconds"],
                "verify_seconds": proof_report["verify_seconds"],
                "setup_seconds": proof_report["setup_seconds"],
                "peak_rss_bytes": proof_report["measured_peak_rss_bytes"],
                "replay_wall_seconds": result["wall_seconds"],
                "replay_peak_rss_bytes": result["measured_peak_rss_bytes"],
            })
            # Keys are regenerable and large. Retain key digest, proof and replay receipt.
            (out / "verifying-key.bin").unlink()
            (replay / "proof.bin").unlink()
            write_json(args.out / "collection.json", report)
        if file_digest(binary, 256 * 1024**2)[0] != args.binary_sha256:
            raise ValueError("binary changed")
        validate_plan(args.plan, args.plan_sha256)
        if len(report["leaves"]) != len(leaves):
            raise ValueError("incomplete proof coverage")
        report["all_leaf_proofs_verified"] = True
        report["status"] = "verified_separate_leaves"
        report["total_proof_bytes"] = sum(x["proof_bytes"] for x in report["leaves"])
        report["peak_leaf_rss_bytes"] = max(
            max(x["peak_rss_bytes"], x["replay_peak_rss_bytes"]) for x in report["leaves"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report["status"] = "failed"
        report["failure"] = str(exc)
        raise
    finally:
        report["wall_seconds_including_replay"] = time.monotonic() - started
        report["after_cgroup"] = cgroup_snapshot()
        write_json(args.out / "collection.json", report)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plan", required=True, type=Path)
    ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--binary", required=True, type=Path)
    ap.add_argument("--binary-sha256", required=True)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--memory-bytes", type=int, default=3 * 1024**3)
    ap.add_argument("--timeout-seconds", type=int, default=600)
    a = ap.parse_args()
    integer(a.memory_bytes, 256 * 1024**2, 16 * 1024**3)
    integer(a.timeout_seconds, 1, 3600)
    run(a)


if __name__ == "__main__":
    main()
