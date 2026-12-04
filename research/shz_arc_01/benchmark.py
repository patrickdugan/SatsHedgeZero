#!/usr/bin/env python3
"""Run the CPU comparison using separate prover and verifier processes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time

import psutil


def run(command, log, env):
    started = time.perf_counter()
    peak = 0
    with log.open("wb") as stderr, tempfile.TemporaryFile() as stdout:
        process = subprocess.Popen(command, env=env, stdout=stdout, stderr=stderr)
        watcher = psutil.Process(process.pid)
        while process.poll() is None:
            try:
                memory = watcher.memory_info()
                peak = max(peak, getattr(memory, "peak_wset", memory.rss))
            except psutil.Error:
                pass
            time.sleep(0.025)
        stdout.seek(0)
        payload = stdout.read()
    if process.returncode != 0:
        raise RuntimeError(f"exit {process.returncode}; see {log}")
    return {
        "process_wall_seconds": time.perf_counter() - started,
        "peak_rss_bytes_observed": peak or None,
        "receipt": json.loads(payload),
    }


def nova_middle_fold_rate(log, batches):
    """Use the middle 80% of the prover's observed step timestamps for long folds."""
    first, last = (batches + 9) // 10, batches * 9 // 10
    if last - first < 32:
        return None
    pattern = re.compile(r"^folded step (\d+)/(\d+) at ([\d.]+)s$")
    samples = {}
    for line in log.read_text(encoding="utf-8").splitlines():
        match = pattern.fullmatch(line.strip())
        if not match:
            continue
        i, count, t = match.groups()
        if int(count) == batches and int(i) in (first, last):
            samples[int(i)] = float(t)
    if first not in samples or last not in samples or samples[last] <= samples[first]:
        return None
    elapsed = samples[last] - samples[first]
    return {"first_completed_step": first, "last_completed_step": last, "seconds": elapsed,
            "batches_per_second": (last - first) / elapsed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--backends", nargs="+", choices=("nova", "warp", "arc"), default=("nova", "warp"))
    parser.add_argument("--counts", nargs="+", type=int, default=(2, 16, 64, 256, 1024, 4096))
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--shard-workers", type=int, choices=(1, 2), default=1)
    parser.add_argument("--larger-workload", choices=("cycle", "walk"), default="cycle")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve()
    binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    env = dict(os.environ, RAYON_NUM_THREADS=str(args.threads), CUDA_VISIBLE_DEVICES="",
               SHZ_PQ_EXPERIMENT="1", SHZ_PQ_SHARD_WORKERS=str(args.shard_workers))
    for n in args.counts:
        workload = "drill" if n == 2 else args.larger_workload
        for backend in args.backends:
            tag = f"{backend}-{workload}-{n}"
            output = args.output / tag
            result = output.with_suffix(".json")
            if result.is_file():
                previous = json.loads(result.read_bytes())
                if (previous.get("binary_sha256"), previous.get("threads")) != (binary_sha, args.threads):
                    raise RuntimeError(f"existing receipt uses another binary or thread count: {result}")
                if previous.get("shard_workers", 1) != args.shard_workers:
                    raise RuntimeError(f"existing receipt uses another shard worker count: {result}")
                continue
            receipt = {
                "platform": platform.platform(), "cpu": platform.processor(),
                "logical_cpus": psutil.cpu_count(), "host_ram_bytes": psutil.virtual_memory().total,
                "threads": args.threads, "shard_workers": args.shard_workers, "binary_sha256": binary_sha, "backend": backend,
                "workload": workload, "batches": n, "gpu_mode": "cpu-only", "peak_vram_bytes": None,
                "recursive_merge_seconds": None, "bitvm_verifier_cost": None, "dispute_cost": None,
                "collateral_sats": None,
            }
            if backend == "arc" and n != 2:
                receipt.update(status="unavailable", reason="Arc experiment casts and accumulates exactly two fresh batches")
            elif backend == "warp" and (n < 2 or n > 64 or n & (n - 1)):
                receipt.update(status="unavailable", reason="the full-opening WARP tree experiment is bounded to powers of two through 64 batches")
            else:
                if output.exists():
                    raise RuntimeError(f"choose a fresh output path for an unrecorded run: {output}")
                for operation in ("prove", "verify"):
                    receipt[operation] = run([str(binary), operation, backend, workload, str(n), str(output)], output.with_suffix(f".{operation}.log"), env)
                proof = receipt["prove"]["receipt"]
                verified = receipt["verify"]["receipt"]
                proved_hash = proof.get("fold", proof)["proof_sha256"]
                if not verified["verified"] or verified["proof_sha256"] != proved_hash:
                    raise RuntimeError("verifier did not accept the persisted proof recorded by the prover")
                if proof.get("tree_sha256") != verified.get("tree_sha256"):
                    raise RuntimeError("prover and verifier processed different WARP artifact trees")
                receipt["recursive_merge_seconds"] = proof.get("merge_compute_seconds")
                receipt["process_throughput_batches_per_second"] = n / receipt["prove"]["process_wall_seconds"]
                if backend == "nova":
                    receipt["middle_fold_rate"] = nova_middle_fold_rate(output.with_suffix(".prove.log"), n)
                receipt.update(status="verified")
            temporary = result.with_suffix(".tmp")
            temporary.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
            temporary.replace(result)
            print(f"{tag}: {receipt['status']}", flush=True)


if __name__ == "__main__":
    main()
