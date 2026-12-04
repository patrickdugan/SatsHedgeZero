#!/usr/bin/env python3
"""Measure the pinned SHRINCS reference on experimental channel update digests."""

import argparse
import hashlib
import json
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import time
import types

REVISION = "ab78e53e09736576adc53a76a0e6aa0efbc8b6b7"
SOURCE_BLOB = "5a3a20d8479114c0fcccc290abd79563f1d0986a"
CONTEXT = b"Lightninger experimental channel authorization v1"
DEPTH = 5
STATEFUL_SLOTS = DEPTH + 1


def load_reference(repo):
    path = "impl/shrincs.py"
    source = subprocess.check_output(["git", "-C", repo, "show", f"{REVISION}:{path}"])
    blob = hashlib.sha1(f"blob {len(source)}\0".encode() + source).hexdigest()
    if blob != SOURCE_BLOB:
        raise RuntimeError("SHRINCS reference source differs from the pinned Git object")
    name = "pinned_shrincs_reference"
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source, f"{REVISION}:{path}", "exec"), module.__dict__)
    return module


def measure(reference, public, secret, revision, counter):
    record = (b"SHZ/channel-update/v1\0" + bytes([17]) * 32 + revision.to_bytes(8, "big")
              + (1_100_000 - revision).to_bytes(8, "big") + (900_000 + revision).to_bytes(8, "big"))
    message = hashlib.sha256(record).digest()
    randomness = hashlib.sha256(b"synthetic benchmark randomizer\0" + message).digest()[:16]
    start = time.perf_counter_ns()
    signature = reference.shrincs_sign(message, CONTEXT, secret, counter, randomness)
    sign_ns = time.perf_counter_ns() - start
    if isinstance(signature, reference.Err):
        raise RuntimeError(f"reference refused update {revision}: {signature}")
    start = time.perf_counter_ns()
    valid = reference.shrincs_verify(message, signature, CONTEXT, public)
    verify_ns = time.perf_counter_ns() - start
    if not valid or reference.shrincs_verify(message, signature, b"different context", public):
        raise RuntimeError("reference signature failed original-context or replay check")
    return {"bytes": len(signature), "sign_ns": sign_ns, "verify_ns": verify_ns}


def peak_rss_bytes():
    path = Path("/proc/self/status")
    if not path.is_file():
        return None
    _, marker, value = path.read_text().partition("VmHWM:")
    return 1024 * int(value.split()[0]) if marker else None


def run(reference, samples):
    structure = bytes([reference.FXMSS_SHAPE_UNBALANCED, DEPTH])
    seed = hashlib.shake_256(b"public synthetic Lightninger SHRINCS fixture").digest(48)
    start = time.perf_counter_ns()
    keypair = reference.shrincs_keygen(seed, structure)
    keygen_ns = time.perf_counter_ns() - start
    if isinstance(keypair, reference.Err):
        raise RuntimeError(f"reference did not build the fixture key: {keypair}")
    secret, public = keypair
    stateless = []
    for revision in range(samples):
        result = measure(reference, public, secret, revision, None)
        if result["bytes"] != reference.SHRINCS_SL_SIGNATURE_SIZE:
            raise RuntimeError("stateless signing took the wrong path")
        stateless.append(result)
        print(f"Verified stateless update {revision + 1}/{samples}", flush=True)
    valid_positions = [reference.shrincs_sf_leaf_select(structure, slot) for slot in range(STATEFUL_SLOTS)]
    assert all(position is not None for position in valid_positions)
    assert len(set(valid_positions)) == STATEFUL_SLOTS
    assert reference.shrincs_sf_leaf_select(structure, STATEFUL_SLOTS) is None
    first = measure(reference, public, secret, samples, 0)
    last = measure(reference, public, secret, samples + 1, STATEFUL_SLOTS - 1)
    if max(first["bytes"], last["bytes"]) >= reference.SHRINCS_SL_SIGNATURE_SIZE:
        raise RuntimeError("stateful signing unexpectedly used the stateless path")
    exhausted = measure(reference, public, secret, samples + 2, STATEFUL_SLOTS)
    if exhausted["bytes"] != reference.SHRINCS_SL_SIGNATURE_SIZE:
        raise RuntimeError("exhausted fixture failed to select the stateless fallback")
    start = time.perf_counter_ns()
    restored = reference.shrincs_keygen(seed, structure)
    restore_ns = time.perf_counter_ns() - start
    if isinstance(restored, reference.Err) or restored[1] != public:
        raise RuntimeError("seed restore produced the wrong public key")
    restore = measure(reference, public, restored[0], samples + 3, None)
    assert restore["bytes"] == reference.SHRINCS_SL_SIGNATURE_SIZE
    return {
        "revision": REVISION, "source_blob": SOURCE_BLOB,
        "platform": platform.platform(), "python": platform.python_version(),
        "timing_scope": "local CPU, pinned unoptimized Python reference, no persistence or transport",
        "update_digest_bytes": 32, "public_key_bytes": len(public),
        "keygen_ns": keygen_ns, "restore_keygen_ns": restore_ns,
        "peak_rss_bytes_observed": peak_rss_bytes(), "peak_vram_bytes": None,
        "structure": {"shape": "unbalanced", "depth": DEPTH, "usable_stateful_slots": STATEFUL_SLOTS},
        "stateless": {"cases": stateless, "median_sign_ns": statistics.median(x["sign_ns"] for x in stateless),
                      "median_verify_ns": statistics.median(x["verify_ns"] for x in stateless)},
        "stateful_first": first, "stateful_last": last,
        "stateless_after_exhaustion": exhausted, "stateless_after_seed_restore": restore,
    }


def known_answers(reference):
    """Compact checksums for independent native draft-compatibility tests."""
    seed_byte, entropy_byte = 42, 7
    message = "synthetic Lightninger SHRINCS draft verification"
    context = "Lightninger authorization v1"
    cases = []
    for shape, depth, counters in [
        (reference.FXMSS_SHAPE_UNBALANCED, 5, (0, 5, None)),
        (reference.FXMSS_SHAPE_BALANCED, 3, (3, 7)),
    ]:
        secret, public = reference.shrincs_keygen(bytes([seed_byte]) * 48, bytes([shape, depth]))
        for counter in counters:
            signature = reference.shrincs_sign(
                message.encode(), context.encode(), secret, counter, bytes([entropy_byte]) * 16,
            )
            if not reference.shrincs_verify(message.encode(), signature, context.encode(), public):
                raise RuntimeError("pinned reference failed to verify a known-answer signature")
            cases.append({
                "shape": shape, "depth": depth, "counter": counter, "public_key": public.hex(),
                "signature_bytes": len(signature), "signature_sha256": hashlib.sha256(signature).hexdigest(),
            })
    return {
        "revision": REVISION, "source_blob": SOURCE_BLOB, "seed_byte": seed_byte,
        "entropy_byte": entropy_byte, "message": message, "context": context, "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference_git_dir", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--kat", action="store_true", help="emit exact native interoperability checksums")
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    reference = load_reference(args.reference_git_dir.resolve(strict=True))
    report = known_answers(reference) if args.kat else run(reference, args.samples)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
