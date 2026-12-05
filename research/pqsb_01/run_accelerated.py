#!/usr/bin/env python3
"""Build and exercise PQSB-01's uniform-nonce CPU or CUDA kernel."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from accelerated_nonce import make_search
from pinned_source import sha256, snapshot
import run_reference


def build(source, backend, output, *, cuda_arch="sm_120"):
    kernel = Path(__file__).with_name("nonce_search.cu")
    compiler = shutil.which("nvcc" if backend == "cuda" else "g++")
    if compiler is None:
        raise RuntimeError(f"{backend} compiler unavailable")
    if cuda_arch not in ("sm_86", "sm_120"):
        raise ValueError("unsupported prepared CUDA architecture")
    flags = (["-O3", "-std=c++17", f"-arch={cuda_arch}"] if backend == "cuda" else
             ["-O2", "-std=gnu++17", "-x", "c++", "-DQSB_HOST_BUILD", "-pthread"])
    if backend == "cpu" and Path("/proc/cpuinfo").exists() and "sha_ni" in Path("/proc/cpuinfo").read_text().split():
        flags += ["-DQSB_X86_SHA", "-msha", "-msse4.1"]
    with snapshot(source, import_modules=False) as (app, provenance):
        cmd = [compiler, *flags, "-I", str(app / "solver"), "-o", str(output), str(kernel)]
        started = time.perf_counter()
        result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=240)
    return {"backend": backend, "upstream": provenance, "compiler": compiler,
            "compiler_version": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
            "flags": flags, "kernel_sha256": sha256(kernel), "binary_sha256": sha256(output),
            "build_seconds": time.perf_counter() - started, "compiler_stderr": result.stderr}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--receipt", type=Path, required=True)
    p.add_argument("--backend", choices=("cpu", "cuda"), default="cpu")
    p.add_argument("--level", type=int, choices=(64, 72, 80, 87, 88, 95), default=64)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--max-trials", type=int, default=2_000_000)
    p.add_argument("--timeout-seconds", type=float, default=120)
    p.add_argument("--parity-vectors", type=int, default=256)
    p.add_argument("--batch", type=int, default=65536)
    p.add_argument("--threads", type=int, default=2)
    p.add_argument("--bitcoind", type=Path)
    p.add_argument("--verifier", type=Path)
    a = p.parse_args()
    if min(a.runs, a.max_trials, a.parity_vectors, a.batch, a.threads) < 1 or a.timeout_seconds <= 0:
        p.error("budgets must be positive")
    with tempfile.TemporaryDirectory(prefix="pqsb-nonce-build-") as temp:
        binary = Path(temp) / "nonce_search"
        provenance = build(a.source, a.backend, binary)
        run_reference.search = make_search(binary, a.batch, a.threads)
        receipt = run_reference.run(a)
        receipt["schema"] = "shz-pqsb-01/accelerated-nonce/v1"
        receipt["build"] = provenance
        receipt["gpu_executed"] = a.backend == "cuda"
        receipt["device"] = None
        if a.backend == "cuda":
            receipt["device"] = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,driver_version,memory.total", "--format=csv,noheader"], text=True).strip()
        a.receipt.parent.mkdir(parents=True, exist_ok=True)
        a.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps({"passed": receipt["passed"], "backend": a.backend,
                          "runs": len(receipt["runs"]), "receipt": str(a.receipt)}))
        return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
