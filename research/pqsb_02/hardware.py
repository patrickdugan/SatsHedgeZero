#!/usr/bin/env python3
"""Print the deferred suite by default. Execute it only on a selected local device."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pqsb_01"))
from accelerated_nonce import make_search
from pinned_source import PIN, sha256, snapshot
from run_accelerated import build
import run_reference

BASELINE = """
import json, sys
from qsb2 import check, cli
from qsb2.tx import parse_tx
node_init = check.Node.__init__
node_call = check.Node.call
def isolated(self, port=18765, extra=()):
    node_init(self, port=port, extra=extra + ("-networkactive=0","-dnsseed=0","-discover=0"))
def record(self, method, *args):
    result = node_call(self, method, *args)
    if method == "sendrawtransaction" or method == "generateblock":
        raw = args[0] if method == "sendrawtransaction" else args[1][-1]
        tx = parse_tx(bytes.fromhex(raw))
        print("PQSB_BASELINE_ARTIFACT " + json.dumps({"txid":tx.txid(),"weight":tx.weight(),"vsize":tx.vsize()}), flush=True)
    return result
check.Node.__init__ = isolated
check.Node.call = record
check.VERIFIER, binary = sys.argv[1:3]
check.bitcoind = lambda: binary
sys.argv = ["qsb2", *sys.argv[3:]]
cli.main()
"""


def bounded(command, cwd, seconds, path):
    with path.open("x", encoding="utf-8") as out:
        proc = subprocess.Popen(command, cwd=cwd, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return proc.wait(timeout=seconds), False
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            return None, True


def device_samples(gpu, path):
    """Sample device-wide memory and power on the selected NVIDIA GPU."""
    if gpu is None:
        return None
    with path.open("x", encoding="utf-8") as output:
        return subprocess.Popen(
            ["nvidia-smi", "-i", gpu, "--query-gpu=memory.used,power.draw",
             "--format=csv,noheader,nounits", "-lms", "250"], stdout=output, stderr=subprocess.DEVNULL,
        )


def read_samples(process, path):
    if process is None:
        return None, None
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    memory, energy = [], []
    for line in path.read_text().splitlines():
        fields = line.split(",")
        if len(fields) != 2:
            continue
        try:
            memory.append(int(fields[0].strip()) * 1024 * 1024)
        except ValueError:
            pass
        try:
            energy.append(float(fields[1].strip()))
        except ValueError:
            energy.append(None)
    intervals = [(a + b) / 2 * .25 for a, b in zip(energy, energy[1:]) if a is not None and b is not None]
    return max(memory, default=None), sum(intervals) if intervals else None


def run_profile(args, arm):
    layout = arm.get("layout")

    def lock_factory(pins):
        if layout is None:
            return pins.PinLock.level(arm["level"])
        commitments, pins_count, lengths = layout
        return pins.PinLock.generate(tuple(lengths), commitments, pins_count)

    inputs = SimpleNamespace(source=args.source, level=arm["level"], runs=1, max_trials=args.max_trials,
                             timeout_seconds=args.seconds, parity_vectors=64, bitcoind=args.bitcoind, verifier=args.verifier)
    measured = run_reference.run(inputs, lock_factory=lock_factory,
                                 search_impl=make_search(args.worker, args.batch, 2))
    data = measured["runs"][0]
    if data["search"]["backend"] != args.device_backend:
        raise RuntimeError("solver receipt backend differs from the requested GPU")
    measured["gpu_executed"] = args.device_backend != "cpu"
    print(json.dumps(measured))
    return 0


def execute(args, suite, device):
    if os.name != "posix" or not args.source or not args.bitcoind or not args.verifier or not args.output:
        raise ValueError("local POSIX hardware, the pinned source and Core tools, and a fresh output directory are required")
    import resource
    if device["backend"] == "metal" and (platform.system() != "Darwin" or platform.machine() != "arm64"):
        raise ValueError("Metal arms require native Apple silicon")
    if device["backend"] == "cuda" and not shutil.which("nvidia-smi"):
        raise ValueError("CUDA arms require an accessible NVIDIA device")
    args.output.mkdir(parents=True, exist_ok=False)
    gpu = None
    if device["backend"] == "cuda":
        device_info = subprocess.check_output(["nvidia-smi", "-i", str(args.device_index),
                                               "--query-gpu=uuid,name,driver_version,memory.total",
                                               "--format=csv,noheader"], text=True)
        expected = {"rtx5080": "RTX 5080", "rtx3050": "RTX 3050"}[args.device]
        if expected not in device_info:
            raise ValueError("selected NVIDIA model was not observed")
        gpu = device_info.partition(",")[0].strip()
        if not gpu.startswith("GPU-"):
            raise ValueError("expected one selected NVIDIA GPU UUID")
        os.environ["CUDA_VISIBLE_DEVICES"] = gpu
    else:
        device_info = subprocess.check_output(["system_profiler", "SPDisplaysDataType", "-json"], text=True)
    results = []
    with snapshot(args.source, import_modules=False) as (app, provenance), tempfile.TemporaryDirectory() as temp:
        solver = app / "solver"
        worker = None
        baseline = any(a["kind"] != "uniform_nonce" for a in suite)
        modern = any(a["kind"] == "uniform_nonce" for a in suite)
        if device["backend"] == "cuda":
            cuda_arch = device["cuda_arch"]
            if modern:
                worker = Path(temp) / "nonce-worker"
                build(args.source, "cuda", worker, cuda_arch=cuda_arch)
            if baseline:
                subprocess.run(["nvcc", "-O3", "-std=c++17", f"-arch={cuda_arch}", "-o", "search", "search.cu"],
                               cwd=solver, check=True, timeout=240)
        else:
            if args.metal_worker:
                worker = args.metal_worker.resolve(strict=True)
            elif modern:
                packed, worker = Path(temp) / "nonce.air", Path(temp) / "nonce-worker"
                subprocess.run(["xcrun", "metal", "-c", "-I", str(solver), "-o", str(packed),
                                str(HERE / "metal" / "nonce.metal")], check=True, timeout=240)
                subprocess.run(["xcrun", "metallib", "-o", str(worker.with_suffix(".metallib")), str(packed)],
                               check=True, timeout=240)
                subprocess.run(["clang++", "-O2", "-std=gnu++17", "-fobjc-arc", "-pthread", "-I", str(solver),
                                "-framework", "Metal", "-framework", "Foundation", "-o", str(worker),
                                str(HERE / "metal" / "worker.mm")], check=True, timeout=240)
            if baseline:
                subprocess.run(["sh", "build.sh"], cwd=solver, check=True, timeout=240)

        for arm in suite:
            kind, level, arm_id = (arm[k] for k in ("kind", "level", "id"))
            payload = args.output / f"{arm_id}.log"
            telemetry = args.output / f"{arm_id}-gpu.csv"
            start = time.perf_counter()
            monitor = device_samples(gpu, telemetry)
            try:
                if kind == "uniform_nonce":
                    command = [sys.executable, __file__, "--worker", str(worker), "--device-backend", device["backend"],
                               "--arm", arm_id, "--source", str(args.source), "--bitcoind", str(args.bitcoind),
                               "--verifier", str(args.verifier), "--seconds", str(args.seconds),
                               "--max-trials", str(args.max_trials), "--batch", str(args.batch)]
                    code, timeout = bounded(command, HERE, args.seconds + 110, payload)
                else:
                    verb = ["legacy", "demo", "--level", str(level), "--D", "56"] if kind == "legacy_upstream" else [
                        "p2wsh", "demo", "--level", str(level), "--real"]
                    command = [sys.executable, "-c", BASELINE, str(args.verifier), str(args.bitcoind), *verb]
                    code, timeout = bounded(command, app, args.seconds, payload)
            finally:
                memory, energy = read_samples(monitor, telemetry)
            row = {"arm": arm_id, "backend": device["backend"], "wall_seconds": time.perf_counter() - start,
                   "exit_code": code, "right_censored": timeout, "stdout": payload.name,
                   "peak_device_memory_bytes": memory, "energy_sampled_device_wide_joules": energy}
            if code == 0 and kind == "uniform_nonce":
                receipt = json.loads(payload.read_text())
                trial, = receipt["runs"]
                row["right_censored"] = not trial["search"]["found"]
                row["verification_passed"] = trial.get("passed", False)
                row["search"] = trial["search"]
                for name in ("weight", "vsize", "witness_assembly_seconds", "verification_seconds"):
                    row[name] = trial.get(name)
            elif code == 0:
                output = payload.read_text()
                records = [line.removeprefix("PQSB_BASELINE_ARTIFACT ") for line in output.splitlines()
                           if line.startswith("PQSB_BASELINE_ARTIFACT ")]
                if records:
                    row.update(json.loads(records[-1]))
                row["verification_passed"] = "consensus library: yes" in output and bool(
                    re.search(r"(?:mined|spend mined with generateblock): True", output))
                tested = re.search(r"; search ([0-9.]+) s, ([0-9,]+) tries", output)
                if tested:
                    row["solver_seconds"] = float(tested[1])
                    row["solver_trials"] = int(tested[2].replace(",", ""))
            # RUSAGE_CHILDREN reports the maximum across completed child processes for this suite.
            row["process_group_cumulative_maxrss_native"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
            results.append(row)
            (args.output / "manifest.json").write_text(json.dumps({
                "device": args.device, "device_info": device_info, "source": provenance, "trials": results,
                "bitcoind_sha256": sha256(args.bitcoind), "verifier_sha256": sha256(args.verifier),
                "worker_sha256": sha256(worker) if worker else None,
                "paid_compute": False,
            }, indent=2) + "\n")
    return all(row["right_censored"] or row.get("verification_passed") is True for row in results)


def main():
    manifest = json.loads((HERE / "hardware_manifest.json").read_text())
    if manifest["upstream"] != PIN:
        raise RuntimeError("manifest source differs from the reviewed pin")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", choices=tuple(manifest["devices"]))
    parser.add_argument("--device-index", type=int, default=0)
    parser.add_argument("--arm", action="append", choices=[arm["id"] for arm in manifest["arms"]])
    parser.add_argument("--execute-local-gpu", action="store_true")
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--max-trials", type=int, default=200_000_000)
    parser.add_argument("--batch", type=int, default=65536)
    for path in ("source", "bitcoind", "verifier", "output", "metal-worker", "worker"):
        parser.add_argument("--" + path, type=Path)
    parser.add_argument("--device-backend", choices=["cpu", "cuda", "metal"])
    args = parser.parse_args()
    if min(args.seconds, args.max_trials, args.batch) < 1 or args.device_index < 0:
        parser.error("positive budgets required")
    for path in ("source", "bitcoind", "verifier", "output"):
        val = getattr(args, path)
        if val is not None:
            setattr(args, path, val.resolve())
    suite = [a for a in manifest["arms"] if not args.arm or a["id"] in args.arm]
    if args.worker:
        arm, = suite
        return run_profile(args, arm)
    if not args.execute_local_gpu:
        print(json.dumps({"gpu_executed": False, "selected_device": args.device,
                          "suite": suite, "devices": manifest["devices"]}, indent=2))
        return 0
    if args.device is None:
        parser.error("an explicit local GPU is required")
    return 0 if execute(args, suite, manifest["devices"][args.device]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
