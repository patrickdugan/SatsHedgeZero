#!/usr/bin/env python3
"""Verify a Nova v2 bundle against caller-retained file and binary pins.

The caller supplies hashes from its accepted signing/proving configuration.
Proof-directory contents never establish their own trust roots. This command
executes the pinned verifier directly and performs no blockchain operation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time

SCHEMA = "lnmarkets-nova-expect/v2"
RELATION = "lnmarkets/sha256-transcript-accounting/v2"
MAX_JSON = 2 * 1024 * 1024
MAX_PROOF = 256 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex32(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("expected a canonical 32-byte hex digest")
    if bytes.fromhex(value).hex() != value:
        raise ValueError("digest must use canonical lowercase hex")
    return value


def bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds the {limit}-byte bound")
    return data


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def parse_json(data: bytes) -> dict:
    value = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def validate_inputs(expected: dict, manifest: dict, journal: bytes, proof: bytes,
                    expected_vk: str) -> None:
    if len(journal) != 276 or journal[:8] != b"LNMJNL01":
        raise ValueError("journal must be exact 276-byte LNMJNL01")
    if expected.get("schema") != SCHEMA or expected.get("relation") != RELATION:
        raise ValueError("unsupported Nova relation or expected-pin schema")
    if expected.get("nova_version") != "0.76.0":
        raise ValueError("unsupported Nova version")
    if expected.get("verifier_key_sha256") != hex32(expected_vk):
        raise ValueError("verifier key differs from operator pin")
    if expected.get("journal_sha256") != digest(journal):
        raise ValueError("journal differs from independent expectations")
    row_count = int.from_bytes(journal[88:92], "little")
    if type(expected.get("steps")) is not int or expected["steps"] != row_count or not 1 <= row_count <= 32:
        raise ValueError("step count differs from journal")
    for key in ("initial_state", "final_state"):
        values = expected.get(key)
        if not isinstance(values, list) or len(values) != 8:
            raise ValueError("expected eight canonical field elements")
        for field in values:
            hex32(field)
    if manifest.get("schema") != "lnmarkets-nova-bundle/v2" or manifest.get("claim") != expected:
        raise ValueError("bundle claim differs from independent expected pins")
    if not proof or manifest.get("proof_sha256") != digest(proof):
        raise ValueError("bundle proof digest mismatch")


def validate_result(result: dict, expected: dict, proof: bytes) -> None:
    if result.get("nova_compressed_verified") is not True:
        raise ValueError("external verifier did not verify the compressed proof")
    if result.get("independently_supplied_expectations_matched") is not True:
        raise ValueError("external verifier did not match independent expectations")
    if result.get("relation") != RELATION or result.get("nova_version") != "0.76.0":
        raise ValueError("external verifier relation/version mismatch")
    if result.get("verifier_key_sha256") != expected["verifier_key_sha256"]:
        raise ValueError("external verifier key mismatch")
    if result.get("proof_sha256") != digest(proof):
        raise ValueError("external verifier proof mismatch")
    if type(result.get("rows")) is not int or result["rows"] != expected["steps"]:
        raise ValueError("external verifier row count mismatch")
    if type(result.get("compressed_bytes")) is not int or result["compressed_bytes"] != len(proof):
        raise ValueError("external verifier proof size mismatch")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nova-bin", type=Path, required=True)
    parser.add_argument("--nova-bin-sha256", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--expect", type=Path, required=True)
    parser.add_argument("--expect-sha256", required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--journal-sha256", required=True)
    parser.add_argument("--vk-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 3600:
        raise ValueError("timeout must be in 1..3600 seconds")
    for path, pin, limit in (
        (args.nova_bin, args.nova_bin_sha256, MAX_PROOF),
        (args.expect, args.expect_sha256, MAX_JSON),
        (args.journal, args.journal_sha256, 276),
    ):
        if digest(bounded(path, limit)) != hex32(pin):
            raise ValueError("file differs from caller-retained pin")
    expected = parse_json(bounded(args.expect, MAX_JSON))
    manifest = parse_json(bounded(args.bundle / "manifest.json", MAX_JSON))
    journal = bounded(args.journal, 276)
    proof = bounded(args.bundle / "proof.bin", MAX_PROOF)
    validate_inputs(expected, manifest, journal, proof, args.vk_sha256)
    started = time.perf_counter()
    process = subprocess.run(
        [str(args.nova_bin.resolve()), "verify", "--bundle", str(args.bundle.resolve()),
         "--expect", str(args.expect.resolve())],
        check=True, capture_output=True, timeout=args.timeout,
    )
    elapsed = time.perf_counter() - started
    if len(process.stdout) > MAX_JSON:
        raise ValueError("verifier output exceeds bound")
    result = parse_json(process.stdout)
    validate_result(result, expected, proof)
    # Catch accidental concurrent mutation of the retained inputs and bundle.
    if bounded(args.bundle / "proof.bin", MAX_PROOF) != proof or parse_json(
        bounded(args.bundle / "manifest.json", MAX_JSON)
    ) != manifest or digest(bounded(args.expect, MAX_JSON)) != args.expect_sha256:
        raise ValueError("inputs changed during verification")
    report = {
        "schema": "shz-pq-prove-01/nova-external/v1",
        "relation": RELATION,
        "journal_sha256": digest(journal),
        "proof_sha256": digest(proof),
        "proof_bytes": len(proof),
        "verifier_binary_sha256": args.nova_bin_sha256,
        "verifier_key_sha256": args.vk_sha256,
        "steps": expected["steps"],
        "verify_wall_seconds": elapsed,
        "nova_compressed_verified": True,
        "post_quantum_proof": False,
        "full_signature_constraints_in_nova": False,
        "bitvm_onchain_verified": False,
        "recursive_shard_aggregate_verified": False,
        "gpu_used": False,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
