#!/usr/bin/env python3
"""Exercise the pinned SHRINCS reference implementation with burned counters.

All seeds in this runner are PUBLIC TEST FIXTURES and have never held funds.
The reference implementation uses experimental parameters and variable-time code.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from stateful_counter import StatefulCounter

PIN = "ab78e53e09736576adc53a76a0e6aa0efbc8b6b7"
CONTEXT = b"SatsHedgeZero/PQ-06/SHRINCS-lab/v1"


def load_reference(source: Path):
    """Execute exact pinned Git blob bytes, independently of Python bytecode caches."""
    source = Path(source).resolve()
    actual = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if actual != PIN:
        raise ValueError(f"expected SHRINCS source {PIN}; got {actual}")
    if subprocess.check_output(["git", "-C", str(source), "diff", "--no-ext-diff", "--no-textconv", "HEAD", "--"], text=True):
        raise ValueError("tracked source changes invalidate the pinned reproduction")
    module_path = source / "impl" / "shrincs.py"
    pinned_source = subprocess.check_output([
        "git", "-C", str(source), "cat-file", "blob", f"{PIN}:impl/shrincs.py"
    ])
    if module_path.read_bytes() != pinned_source:
        raise ValueError("worktree module differs from its exact pinned Git blob")
    spec = importlib.util.spec_from_file_location("shz_shrincs_reference", module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    # SourceFileLoader may trust an untracked timestamp-valid __pycache__ file.
    # Compiling the Git blob bypasses that path and fixes the receipt's provenance.
    exec(compile(pinned_source, str(module_path), "exec"), module.__dict__)
    return module, actual, hashlib.sha256(pinned_source).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    try:
        module, actual, source_file_sha256 = load_reference(args.source)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    start = time.monotonic()
    # An unbalanced depth-two tree has three leaves. Reserve one to model a crash.
    generated = module.shrincs_keygen(bytes(range(48)), bytes([module.FXMSS_SHAPE_UNBALANCED, 2]))
    if isinstance(generated, module.Err):
        raise RuntimeError("reference key generation failed")
    secret, public = generated
    keygen_seconds = time.monotonic() - start
    key_id = hashlib.sha256(public).hexdigest()
    records = []
    negative_controls = 0
    with tempfile.TemporaryDirectory(prefix="shz-shrincs-lab-") as directory:
        store = StatefulCounter.create(Path(directory) / "counter.sqlite", key_id, 3)
        burned = store.reserve(0)
        if burned != 0:
            raise RuntimeError("counter setup failed")
        floor = 1
        predecessor = bytes(32)
        for sequence, action in enumerate(["fund", "update", "splice", "force_close", "recover"]):
            counter = store.reserve(floor)
            if counter is not None:
                floor = counter + 1
            message = json.dumps({"schema": 1, "chain": "regtest-lab", "deployment": "SHZ-PQ-06",
                                  "channel": "public-fixture-01", "sequence": sequence, "action": action,
                                  "predecessor": predecessor.hex()}, sort_keys=True, separators=(",", ":")).encode()
            started = time.monotonic()
            signature = module.shrincs_sign(message, CONTEXT, secret, counter, None)
            sign_seconds = time.monotonic() - started
            if isinstance(signature, module.Err):
                raise RuntimeError("reference signing failed")
            started = time.monotonic()
            if not module.shrincs_verify(message, signature, CONTEXT, public):
                raise RuntimeError("reference signature did not verify")
            verify_seconds = time.monotonic() - started
            bad_sig = bytearray(signature)
            bad_sig[-1] ^= 1
            bad_key = bytearray(public)
            # Mutate the root selected by this signature's path.
            bad_key[16 if counter is None else 32] ^= 1
            controls = [
                module.shrincs_verify(message + b"x", signature, CONTEXT, public),
                module.shrincs_verify(message, signature, CONTEXT + b"x", public),
                module.shrincs_verify(message, bytes(bad_sig), CONTEXT, public),
                module.shrincs_verify(message, signature[:-1], CONTEXT, public),
                module.shrincs_verify(message, signature, CONTEXT, bytes(bad_key)),
            ]
            if any(controls):
                raise RuntimeError(f"negative control accepted at {action}")
            negative_controls += len(controls)
            predecessor = hashlib.sha256(message).digest()
            records.append({"action": action, "sequence": sequence, "counter": counter,
                            "path": "stateless" if counter is None else "stateful",
                            "signature_bytes": len(signature), "message_sha256": predecessor.hex(),
                            "signature_sha256": hashlib.sha256(signature).hexdigest(),
                            "sign_seconds": sign_seconds, "verify_seconds": verify_seconds})
            print(f"SHRINCS {action}: {len(signature)} bytes; verified", file=sys.stderr, flush=True)
    receipt = {"schema": "shz-pq-06-shrincs/v1", "source_commit": actual,
               "source_url": "https://github.com/SHRINCS/shrincs-bip",
               "source_file_sha256": source_file_sha256,
               "source_execution": "compile/exec of exact pinned Git blob; bytecode cache bypassed",
               "public_key_bytes": len(public), "keygen_seconds": keygen_seconds,
               "burned_crash_counter": burned, "records": records,
               "negative_controls_rejected": negative_controls,
               "scope": "real reference signatures over lab channel messages",
               "bitcoin_pq_consensus_verified": False, "lightning_interop_verified": False,
               "production_enabled": False, "public_test_seed_only": True,
               "state_rollback_requires_external_floor": True,
               "external_floor_persistence": "in-memory public-fixture harness; deployment adapter required"}
    output = json.dumps(receipt, indent=2) + "\n"
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(output)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
