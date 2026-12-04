#!/usr/bin/env python3
"""Run the exact published SHRINCS+ entry using a separate RV64IM interpreter."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import tempfile


SOURCE = "https://github.com/Layr-Labs/shrincs.golf"
REVISION = "7ba1e4bbf80913d835c2c1d3d56ee5643ed823ed"
IMAGES = "submission/ShrincsGolfCandidate/Bgs4/Machine/Images.lean"
EXPECTED_PK = "0d6b5ebc1d1585a279d4fc5ba8c403d7"
EXPECTED_SIGNATURE_SHA256 = (
    "bf5c1f3fe6d07cf60f83e763d61855ec0347743d56f825feb761c55ea4e2751f"
)
EXPECTED_WORDS = {"keygen": 264, "sign": 1089, "verify": 822}
SIGNATURE_BYTES = 2998
VERIFIER_CYCLE_LIMIT = 599600
VERIFIER_COMPRESSION_LIMIT = 4121 * SIGNATURE_BYTES // 5024
EXPECTED_STATUS = {
    "keygen": 0,
    "sign": 0,
    "verify": 0,
    "verify_mutated_message": 1,
    "verify_mutated_signature": 1,
}
CASES = re.compile(
    r"^(\w+) status=(\d+) cycles=(\d+) calls=(\d+) compressions=(\d+) ms=([.\deE+-]+)$",
    flags=re.MULTILINE,
)


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def unpack_images(repo, destination):
    object_ref = f"{REVISION}:{IMAGES}"
    source = command("git", "-C", repo, "show", object_ref)
    blob = command("git", "-C", repo, "rev-parse", object_ref).strip()
    images = dict(
        re.findall(r"^def (\w+)Code : List \(BitVec 32\) := \[(.*?)^\]", source, re.M | re.S)
    )
    if images.keys() != EXPECTED_WORDS.keys():
        raise ValueError("unexpected program images")
    for name, image in images.items():
        words = re.findall(r"0x([a-f0-9]{8})#32", image)
        if len(words) != EXPECTED_WORDS[name]:
            raise ValueError(f"{name} length changed")
        (destination / f"{name}.words").write_text("\n".join(words) + "\n", encoding="ascii")
    return blob


def run_case(probe, directory):
    output = command(probe, cwd=directory)
    fields = dict(re.findall(r"^(\w+)=(\w+)$", output, re.M))
    if fields != {
        "program_bytes": "8700",
        "pk": EXPECTED_PK,
        "signature_bytes": str(SIGNATURE_BYTES),
        "signature_sha256": EXPECTED_SIGNATURE_SHA256,
    }:
        raise ValueError(f"published fixture metadata changed\n{output}")
    cases = {}
    for name, status, cycles, calls, compressions, elapsed in CASES.findall(output):
        cases[name] = {
            "status": int(status),
            "charged_cycles": int(cycles),
            "hash_calls": int(calls),
            "charged_compressions": int(compressions),
            "elapsed_ms": float(elapsed),
        }
    if {name: case["status"] for name, case in cases.items()} != EXPECTED_STATUS:
        raise ValueError(f"synthetic signature or mutation outcome changed\n{output}")
    for name in ("verify", "verify_mutated_message", "verify_mutated_signature"):
        case = cases[name]
        if (
            case["charged_cycles"] > VERIFIER_CYCLE_LIMIT
            or case["charged_compressions"] > VERIFIER_COMPRESSION_LIMIT
        ):
            raise ValueError(f"{name} exceeded a certified verification limit")
    return cases


def cpu_name():
    path = Path("/proc/cpuinfo")
    if path.is_file():
        for line in path.read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path, help="local shrincs.golf Git clone")
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    compiler = os.environ.get("CXX", "c++")
    source = Path(__file__).with_name("probe.cpp").resolve()
    with tempfile.TemporaryDirectory(prefix="shz-pq07-") as workspace:
        directory = Path(workspace)
        blob = unpack_images(args.upstream.resolve(), directory)
        probe = directory / "probe"
        command(compiler, "-O3", "-std=c++20", "-Wall", "-Wextra", source, "-lcrypto", "-o", probe)
        results = [run_case(probe, directory) for _ in range(args.samples)]

    cases = {}
    for name in EXPECTED_STATUS:
        first = results[0][name].copy()
        elapsed = [result[name]["elapsed_ms"] for result in results]
        del first["elapsed_ms"]
        for result in results[1:]:
            current = result[name].copy()
            del current["elapsed_ms"]
            if current != first:
                raise ValueError(f"{name} produced inconsistent results")
        cases[name] = {
            **first,
            "elapsed_ms_samples": elapsed,
            "elapsed_ms_median": statistics.median(elapsed),
        }
    receipt = {
        "source": SOURCE,
        "revision": REVISION,
        "image_source_blob": blob,
        "method": "Independent RV64IM subset interpreter with concrete SHA-256 oracle",
        "environment": {
            "platform": platform.platform(),
            "cpu": cpu_name(),
            "compiler": command(compiler, "--version").splitlines()[0],
            "openssl": command("openssl", "version").strip(),
        },
        "fixture": {
            "synthetic_secret_hex": bytes(range(32)).hex(),
            "message_hex": bytes(range(32, 64)).hex(),
            "public_key_hex": EXPECTED_PK,
            "signature_bytes": SIGNATURE_BYTES,
            "signature_sha256": EXPECTED_SIGNATURE_SHA256,
            "program_bytes": 8700,
        },
        "cases": cases,
    }
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
