#!/usr/bin/env python3
"""Compare every CPU-kernel candidate with full-transaction Python verification.

This uses deterministic public fixtures and explicit 256-bit nonce buffers.
The CPU build compiles the same wrapper used by CUDA. GPU execution requires
a separate host run; these checks report CPU evidence only.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
from pathlib import Path
import platform
import struct
import tempfile

from accelerated_nonce import invoke, job_bytes
from nonce_reference import append_nonce, set_nonce
from pinned_source import sha256, snapshot
from run_accelerated import build


def public_nonces(label: str, count: int) -> bytes:
    if count < 2:
        raise ValueError("at least two vectors are required")
    vectors = [bytes(32), b"\xff" * 32]
    for i in range(2, count):
        vectors.append(hashlib.sha256(b"SHZ/PQSB/kernel-parity/v1/" + label.encode() + struct.pack("<I", i)).digest())
    return b"".join(vectors)


def public_lock(n: int, h: int, c: int, label: str):
    from qsb2 import p2wsh_pins, predicate

    high_window = predicate.bounds(59)[1]
    low = high_window + 1
    high = (predicate.N - 1) // 2 - high_window
    width = (high - low + 1) // n
    spread = width - 2 * high_window - 1
    if spread < 1 << 200:
        raise ValueError("fixture cells are too narrow")
    scalars = []
    for cell in range(n):
        encoded = b"SHZ/PQSB/public-key-fixture/v1/" + label.encode() + struct.pack("<I", cell)
        offset = int.from_bytes(hashlib.sha256(encoded).digest(), "big") % spread
        scalars.append(low + cell * width + offset)
    return p2wsh_pins.PinLock(scalars, 1, (59,) * h, c)


def direct_gate_hit(lock, digests: list[int]) -> bool:
    """Check gate matches with an injective assignment; pin checks are excluded."""
    options = [lock.matches(digests[i + 1], digests[i], lock.D[i]) for i in range(lock.h)]
    if any(not candidates for candidates in options):
        return False
    return any(len({index for index, _ in selection}) == lock.h for selection in itertools.product(*options))


def fixture_tx(output_mode: str, label: str):
    from qsb2.tx import Input, Tx

    tx = Tx(2, 123)
    prevout = hashlib.sha256(b"SHZ/PQSB/fake-prevout/" + label.encode()).hexdigest()
    tx.inputs.append(Input(prevout, 2, sequence=0xFFFFFFFD))
    if output_mode == "p2wpkh":
        tx.outputs.append((98_000, b"\x00\x14" + bytes(20)))
    elif output_mode == "three_blocks":
        # 120 serialized bytes here plus the 43-byte nonce output => 163 bytes.
        tx.outputs.append((0, b"\x6a\x4c\x6c" + bytes(108)))
    elif output_mode == "four_blocks_boundary":
        # 204 + 43 = 247 serialized bytes, the kernel's advertised output limit.
        tx.outputs.append((0, b"\x6a\x4c\xc0" + bytes(192)))
    elif output_mode != "nonce_only":
        raise ValueError("unknown output mode")
    nonce_index = append_nonce(tx)
    return tx, nonce_index


def run_case(binary: Path, n: int, h: int, c: int, output_mode: str, count: int, threads: int) -> dict:
    from qsb2 import predicate

    label = f"n{n}-h{h}-c{c}-{output_mode}"
    lock = public_lock(n, h, c, label)
    tx, nonce_index = fixture_tx(output_mode, label)
    amount = 100_000
    serialized_outputs = len(tx.outputs_bytes())
    samples = public_nonces(label, count)
    job = job_bytes(lock, tx, amount)
    probes = min(64, count)
    hits, actual_probes, timing = invoke(binary, job, samples, probes=probes, threads=threads)
    expected_hits = []
    expected_probes = {}
    # The reference deliberately serializes the complete BIP143 preimage at each
    # trial. It shares no hash midstates or gate-filter results with the kernel.
    for i in range(count):
        nonce = samples[32 * i:32 * (i + 1)]
        set_nonce(tx, nonce_index, nonce)
        full_digests = [tx.bip143_digest(0, lock.script[at:], amount) for at in lock.codes]
        if direct_gate_hit(lock, full_digests):
            expected_hits.append(i)
        if i < probes:
            for context, digest in enumerate(full_digests):
                expected_probes[(i, context)] = digest % predicate.N
    actual = {(i, context): digest for i, context, digest in actual_probes}
    if len(actual) != len(actual_probes):
        raise AssertionError(f"{label}: duplicated digest probe")
    if actual != expected_probes:
        mismatches = [key for key in expected_probes if actual.get(key) != expected_probes[key]]
        raise AssertionError(f"{label}: full modulo-q digest mismatch at {mismatches[:5]}")
    false_positive = sorted(set(hits) - set(expected_hits))
    false_negative = sorted(set(expected_hits) - set(hits))
    if false_positive or false_negative:
        raise AssertionError(f"{label}: candidate mismatch, FP={false_positive[:10]}, FN={false_negative[:10]}")
    if not hits:
        raise AssertionError(f"{label}: the fixture needs at least one positive candidate")
    set_nonce(tx, nonce_index, bytes(32))
    return {
        "case": label, "commitments": n, "positions": h, "pins": c, "lengths": list(lock.D),
        "tested_nonce_count": count, "zero_nonce_tested": True, "all_ff_nonce_tested": True,
        "nonces_sha256": hashlib.sha256(samples).hexdigest(), "job_sha256": hashlib.sha256(job).hexdigest(),
        "unsigned_tx_zero_nonce_hex": tx.serialize(False).hex(),
        "fixture_scalars_sha256": hashlib.sha256(b"".join(value.to_bytes(32, "big") for value in lock.s)).hexdigest(),
        "fixture_generation": "public deterministic SHA-256 labels placed inside separated scalar cells; ordinary key=1",
        "input_amount": amount, "serialized_output_bytes": serialized_outputs,
        "output_hash_sha256_blocks": (serialized_outputs + 9 + 63) // 64,
        "exact_digest_comparisons": len(expected_probes), "hash_contexts": h + 1,
        "gate_candidate_count": len(hits), "gate_candidate_indexes": hits,
        "full_candidate_sets_equal": True, "false_positives": false_positive, "false_negatives": false_negative,
        "pin_checks_included": False, "distinct_opening_assignment_required": True,
        "kernel_timing": timing,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, default=Path(__file__).parent / "receipts" / "kernel_parity.json")
    parser.add_argument("--count", type=int, default=8192)
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()
    if not 4096 <= args.count <= 16384:
        parser.error("count must be between 4096 and 16384 for these fixtures")
    if not 1 <= args.threads <= 64:
        parser.error("threads must be between 1 and 64")
    cases = (
        (14, 2, 1, "nonce_only"),
        (14, 2, 1, "p2wpkh"),
        (14, 3, 1, "three_blocks"),
        (14, 2, 1, "four_blocks_boundary"),
        (81, 10, 1, "p2wpkh"),
    )
    with tempfile.TemporaryDirectory(prefix="pqsb-kernel-parity-") as temp:
        binary = Path(temp) / "nonce_search"
        compiled = build(args.source, "cpu", binary)
        with snapshot(args.source) as (_, provenance):
            rows = [run_case(binary, *case, args.count, args.threads) for case in cases]
    receipt = {
        "schema": "shz-pqsb-01/kernel-parity/v1", "created_utc": datetime.now(timezone.utc).isoformat(),
        "upstream": provenance, "runner_sha256": sha256(Path(__file__)), "build": compiled,
        "host": {"platform": platform.platform(), "python": platform.python_version()},
        "backend": "cpu", "gpu_executed": False,
        "scope": "complete finite CPU candidate-set parity and full modulo-q BIP143 digest probes",
        "timing_scope": "public deterministic test fixtures; excluded from production signing throughput claims",
        "cases": rows, "tested_nonces": sum(row["tested_nonce_count"] for row in rows),
        "exact_digest_comparisons": sum(row["exact_digest_comparisons"] for row in rows),
        "positive_candidates": sum(row["gate_candidate_count"] for row in rows), "passed": True,
    }
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: receipt[key] for key in ("passed", "backend", "gpu_executed", "tested_nonces", "exact_digest_comparisons", "positive_candidates")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
