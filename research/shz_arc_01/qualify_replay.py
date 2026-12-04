#!/usr/bin/env python3
"""Interrupt WARP after its first durable leaf, resume, and reject reordered leaves."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("reference", type=Path, help="Uninterrupted four-batch proof directory")
    parser.add_argument("output", type=Path, help="Fresh output directory")
    parser.add_argument("--workload", default="drill")
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    output = args.output.resolve()
    partial = output.with_name(output.name + ".partial")
    reordered = output.with_name(output.name + "-reordered")
    if any(p.exists() for p in (output, partial, reordered)):
        raise FileExistsError("Choose a fresh directory for the interrupted proof")

    env = dict(os.environ, SHZ_PQ_EXPERIMENT="1", SHZ_PQ_SHARD_WORKERS="2")
    prove = [binary, "prove", "warp", args.workload, "4", str(output)]

    def verify(path):
        return json.loads(subprocess.check_output([binary, "verify", "warp", args.workload, "4", str(path)], env=env))

    reference = verify(args.reference)
    with output.with_suffix(".interrupted.log").open("wb") as log:
        process = subprocess.Popen(prove, env=env, stdout=log, stderr=log)
        deadline = time.monotonic() + 180
        try:
            while not any(partial.glob("node-*-2.bin")):
                if process.poll() is not None:
                    raise RuntimeError("prover exited before saving a leaf, see the interrupted-prover log")
                if time.monotonic() >= deadline:
                    raise TimeoutError("prover checkpoint timeout, see the interrupted-prover log")
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)

    leaves = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in partial.glob("node-*-2.bin")}
    if not leaves or output.exists():
        raise RuntimeError("interruption did not preserve the expected partial state")
    replay = json.loads(subprocess.check_output(prove, env=env))
    verified = verify(output)
    if (replay["replayed_nodes"] != len(leaves) or not verified["verified"]
            or reference["tree_sha256"] != verified["tree_sha256"]):
        raise RuntimeError("replayed proof differs from the verified uninterrupted tree")

    shutil.copytree(output, reordered)
    left, right = sorted(reordered.glob("node-*-2.bin"))
    swap = reordered / "swap.bin"
    left.rename(swap)
    right.rename(left)
    swap.rename(right)
    bad = subprocess.run([binary, "verify", "warp", args.workload, "4", str(reordered)], env=env, capture_output=True, text=True)
    if bad.returncode == 0:
        raise RuntimeError("verifier accepted reordered WARP leaves")
    print(json.dumps({"interrupted_process_exit_code": process.returncode, "saved_leaves": leaves,
                      "replay": replay, "verified": verified, "swapped_children_rejected": True,
                      "reordered_verifier_error": bad.stderr.strip()}, indent=2))


if __name__ == "__main__":
    main()
