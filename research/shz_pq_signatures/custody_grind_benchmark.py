#!/usr/bin/env python3
"""Measure Fireblocks' three search kernels on synthetic, unfunded spend templates."""

import argparse
import hashlib
from itertools import islice
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import time

from custody_regtest import PQB_REVISION, load_upstream
from reserve_regtest import peak_resident_bytes


def packets():
    from pqb import Lock, grind
    from pqlib import make_spend_tx

    seed = hashlib.sha256(b"Lightninger SIG-06 unfunded grinder benchmark").digest()
    lock = Lock.new(seed=seed)
    template = make_spend_tx([("11" * 32, 0)], [(90_000, bytes.fromhex("0014") + bytes(20))])
    return grind.packets_for_lock(lock, template.serialize().hex(), pin_nonce=12345,
                                  prior_selections=[list(range(8))])


def gpu_identity():
    output = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=name,driver_version,memory.total", "--format=csv,noheader,nounits", "-i", "0"],
        text=True,
    )
    name, driver, mib = (part.strip() for part in output.strip().split(","))
    return {"name": name, "driver": driver, "total_device_bytes": int(mib) * (1 << 20)}


def gpu_used():
    try:
        output = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits", "-i", "0"],
            text=True, stderr=subprocess.DEVNULL, timeout=3,
        )
        return int(output.strip()) * (1 << 20)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def included_cuda(source, target):
    from pqb import grinderbin

    tree = source / "grinder"
    files = {p.name: p.read_bytes() for p in tree.iterdir() if p.suffix in (".cu", ".cuh")}
    binary = grinderbin.shipped(files, tree, "12.6")
    if binary is None:
        raise RuntimeError("the checkout has no matching pinned CUDA binary")
    target.write_bytes(binary.data)
    target.chmod(0o755)
    return grinderbin.source_digest(files)


def measure(binary, packet, work, seconds, cuda):
    from pqb import gpu

    problem = gpu.problem_from_packet(packet)
    gpu.check_problem(packet, problem)
    path = Path(gpu.write_problem(problem, str(work / "problem.json")))
    hits = work / "hits.txt"
    log_path = work / "grind.log"
    baseline = gpu_used() if cuda else None
    peak_ram = None
    peak_device = baseline
    next_sample = 0.0
    started = time.monotonic()
    with log_path.open("w", encoding="utf-8") as log:
        command = [binary, "--problem", path, "--hits", hits, "--seconds", str(seconds)]
        with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT) as child:
            while child.poll() is None:
                now = time.monotonic()
                if now - started > seconds + 120:
                    child.kill()
                    raise TimeoutError(f"{problem['track']} exceeded its local timing bound")
                resident = peak_resident_bytes(child.pid)
                if resident is not None:
                    peak_ram = max(peak_ram or 0, resident)
                if cuda and now >= next_sample:
                    used = gpu_used()
                    if used is not None:
                        peak_device = max(peak_device or 0, used)
                    next_sample = now + 0.25
                time.sleep(0.025)
    text = log_path.read_text()
    if child.returncode or "@lost " in text:
        raise RuntimeError(f"{problem['track']} kernel failed: {text[-1500:]}")
    log = [line.split(" ", 1) for line in text.splitlines() if line.startswith("@")]
    batches = [json.loads(value) for tag, value in log if tag == "@batch"]
    done, = [json.loads(value) for tag, value in log if tag == "@done"]
    setup, = [json.loads(value) for tag, value in log if tag == "@setup"]
    assert batches and done["zblocks"] == sum(batch["z"] for batch in batches)
    checker = gpu.HitChecker(packet, problem)
    with hits.open(encoding="utf-8") as stream:
        for hit in islice(stream, 16):
            checker.check(hit.strip())
    trials_per_nonce = packet["tries_per_nonce"]
    steady = batches[1:]
    steady_seconds = sum(batch["wall_ms"] for batch in steady) / 1000
    return {
        "track": problem["track"],
        "problem_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "device": setup["device"],
        "setup_seconds": setup["t_s"],
        "timed_seconds": done["elapsed_s"],
        "nonce_candidates": done["zblocks"],
        "hash_trials_per_nonce": trials_per_nonce,
        "hash_trials": trials_per_nonce * done["zblocks"],
        "hash_trials_per_second_including_setup": trials_per_nonce * done["zblocks"] / done["elapsed_s"],
        "post_first_batch_trials_per_second": (
            trials_per_nonce * sum(batch["z"] for batch in steady) / steady_seconds
            if steady_seconds else None
        ),
        "batches": len(batches),
        "hit_checks": checker.stats(),
        "peak_rss_bytes_observed": peak_ram,
        "baseline_device_vram_bytes": baseline,
        "peak_device_vram_bytes_observed": peak_device,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fireblocks_checkout", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--cpu", type=Path, help="native g++ build with -DQG_EMU")
    parser.add_argument("--cuda", action="store_true", help="use the matching upstream CUDA binary")
    parser.add_argument("--seconds", type=int, default=10)
    args = parser.parse_args()
    if not 3 <= args.seconds <= 60 or not (args.cpu or args.cuda):
        parser.error("choose --cpu, --cuda or both, with 3–60 seconds per kernel")

    source = args.fireblocks_checkout.resolve(strict=True)
    load_upstream(source)
    from pqb import metal

    report = {"fireblocks_revision": PQB_REVISION, "platform": platform.platform(),
              "requested_seconds_per_kernel": args.seconds, "runs": {}}
    work_packets = packets()
    with tempfile.TemporaryDirectory(prefix="shz-pqb-grind-") as temp:
        root = Path(temp)
        selected = []
        if args.cuda:
            binary = root / "pqb-grind"
            report["cuda_source_sha256"] = included_cuda(source, binary)
            report["gpu"] = gpu_identity()
            metal.self_test(str(binary), timeout=45)
            report["cuda_known_answer_passed"] = True
            selected.append(("cuda", binary))
        if args.cpu:
            selected.append(("cpu_emulation", args.cpu.resolve(strict=True)))
        for label, binary in selected:
            run = {"binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "tracks": []}
            report["runs"][label] = run
            for packet in work_packets:
                work = root / f"{label}-{packet['stage']}"
                work.mkdir()
                result = measure(binary, packet, work, args.seconds, label == "cuda")
                run["tracks"].append(result)
                print(f"{label} {result['track']}: {result['hash_trials']:,} hash trials", flush=True)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
