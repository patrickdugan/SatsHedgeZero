#!/usr/bin/env python3
"""Bounded, local stage benchmarks for the pinned Fireblocks PQB grinder.

Synthetic problems exercise the published stage shapes. A stage benchmark does
not produce or verify a complete Bitcoin spend. This module performs no network
operations and imports upstream Python modules only after checking the checkout.
"""
from __future__ import annotations

import argparse
import atexit
import hashlib
import io
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time

UPSTREAM_SHA = "e99da3d2ed5d7e248bfdadb6f935ca837214572d"
SHAPES = {
    "pin": {"kind": "pin", "K": 12, "npts": 2, "nenc": 3, "H": 1},
    "round0": {"kind": "round", "K": 16, "npts": 4, "nenc": 3, "H": 1,
               "t": 8, "n_slots": 109},
    "round1": {"kind": "round", "K": 16, "npts": 4, "nenc": 1, "H": 1,
               "t": 9, "n_slots": 101},
}


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def check_checkout(path):
    path = Path(path).resolve()
    got = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"],
                                  text=True).strip()
    if got != UPSTREAM_SHA:
        raise ValueError(f"PQB checkout must be {UPSTREAM_SHA}; found {got}")
    dirty = subprocess.check_output(
        ["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no",
         "--", "grinder", "pqb/src"], text=True)
    if dirty:
        raise ValueError("Pinned PQB source has tracked changes; baseline requires clean source")
    return path


def import_upstream(path):
    path = check_checkout(path)
    # Import only bytes committed at the pin. A clean worktree alone leaves
    # untracked Python files and timestamp-valid .pyc files eligible for import.
    snapshot = tempfile.TemporaryDirectory(prefix="pqb-pinned-python-")
    atexit.register(snapshot.cleanup)
    base = Path(snapshot.name)
    archive = subprocess.check_output(
        ["git", "-C", str(path), "archive", "--format=tar", UPSTREAM_SHA, "pqb/src"])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as entries:
        for entry in entries:
            target = (base / entry.name).resolve()
            if not target.is_relative_to(base) or "__pycache__" in target.parts or target.suffix == ".pyc":
                raise ValueError("Pinned Python archive has an invalid member")
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif entry.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with entries.extractfile(entry) as source:
                    target.write_bytes(source.read())
            else:
                raise ValueError("Pinned Python archive contains a link or special file")
    src = base / "pqb" / "src"
    research = src / "pqb" / "_research"
    roots = {"pqb", "test_framework"} | {p.stem for p in research.glob("*.py")
                                          if p.stem != "__init__"}
    conflicts = sorted(name for name in sys.modules if name.split(".", 1)[0] in roots)
    if conflicts:
        raise ValueError("PQB/reference modules were already imported; run this CLI in a fresh Python process")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(src))
    import pqb
    if not Path(pqb.__file__).resolve().is_relative_to(src):
        raise ValueError("Python imported PQB outside the pinned source archive")
    # The atexit callback owns the temporary directory through process exit.
    return pqb


def trials_per_z(problem, *, full_gate=True):
    track = problem.get("track")
    if track not in SHAPES:
        raise ValueError(f"Unsupported PQB track: {track!r}")
    for key, value in SHAPES[track].items():
        if problem.get(key) != value or type(problem.get(key)) is not type(value):
            raise ValueError(f"Wrong {track} shape at {key}: {problem.get(key)!r}")
    gate = problem.get("gate_bits")
    if type(gate) is not int or not 1 <= gate <= 24:
        raise ValueError("Gate must have 1..24 bits")
    if full_gate and gate != 24:
        raise ValueError("Performance baseline requires the upstream 24-bit reporting gate")
    return math.prod(problem[k] for k in ("K", "npts", "nenc", "H"))


def _nonnegative_number(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid {name}: {value!r}")
    return value


def parse_telemetry(text, problem, backend):
    """Use wall intervals across streams for throughput; GPU events can overlap."""
    mult = trials_per_z(problem)
    batches, setup, done = [], None, None
    for line in text.splitlines():
        if not line.startswith("@"):
            continue
        tag, _, body = line.partition(" ")
        if tag not in {"@setup", "@batch", "@done", "@lost"}:
            continue
        rec = json.loads(body)
        if not isinstance(rec, dict):
            raise ValueError(f"Malformed {tag} record")
        if tag == "@lost":
            raise ValueError("Upstream reported lost work; run cannot support throughput claims")
        if tag == "@setup":
            if setup is not None:
                raise ValueError("Duplicate setup record")
            setup = rec
            _nonnegative_number(rec.get("t_s"), "setup time")
        elif tag == "@done":
            if done is not None:
                raise ValueError("Duplicate completion record")
            done = rec
        else:
            if done is not None:
                raise ValueError("Batch follows completion")
            if type(rec.get("z")) is not int or rec["z"] <= 0:
                raise ValueError("Batch z count must be a positive integer")
            for key in ("gpu_ms", "wall_ms", "hits"):
                _nonnegative_number(rec.get(key), key)
            if type(rec["hits"]) is not int:
                raise ValueError("Hit count must be an integer")
            if ("lo" in rec) != ("hi" in rec):
                raise ValueError("Incomplete queue range")
            if "lo" in rec and not (type(rec["lo"]) is int and type(rec["hi"]) is int
                                     and 0 <= rec["lo"] < rec["hi"]):
                raise ValueError("Invalid queue range")
            batches.append(rec)
    if setup is None or done is None or not batches:
        raise ValueError("Run is missing setup, completed batches, or final completion")
    is_cpu = setup.get("device") == "cpu-emulation"
    if backend not in {"cpu", "cuda"} or is_cpu != (backend == "cpu"):
        raise ValueError("Observed device disagrees with requested backend")
    if not setup.get("device"):
        raise ValueError("Missing device name")
    z = sum(b["z"] for b in batches)
    if type(done.get("zblocks")) is not int or done["zblocks"] != z:
        raise ValueError("Final z count disagrees with completed batches")
    _nonnegative_number(done.get("elapsed_s"), "elapsed time")
    wall_s = sum(b["wall_ms"] for b in batches) / 1000
    if wall_s <= 0:
        raise ValueError("Completed batches have zero wall time")
    steady = batches[1:]
    steady_s = sum(b["wall_ms"] for b in steady) / 1000
    return {
        "device": setup["device"], "setup_s": setup["t_s"],
        "zblocks": z, "trials_per_z": mult, "predicate_trials": z * mult,
        "completed_batches": len(batches), "batch_wall_s": wall_s,
        "including_warmup_trials_per_s": z * mult / wall_s,
        "steady_trials_per_s": (sum(b["z"] for b in steady) * mult / steady_s
                                  if steady and steady_s > 0 else None),
        "steady_definition": "Completed batches after the first; sum of host completion intervals",
        "upstream_event_duration_sum_s": sum(b["gpu_ms"] for b in batches) / 1000,
        "event_note": ("CPU emulator wall intervals" if is_cpu else
                       "CUDA event durations overlap across streams; their sum is not throughput time"),
        "reported_gate_hits": sum(b["hits"] for b in batches),
        "upstream_elapsed_s": done["elapsed_s"],
        "kernel_registers": setup.get("regs"), "kernel_local_bytes": setup.get("local_bytes"),
    }


def run_child(command, timeout, stdout_path, stderr_path):
    """Terminate only this invocation's process group when its wall budget expires."""
    start = time.monotonic()
    with Path(stdout_path).open("w") as out, Path(stderr_path).open("w") as err:
        proc = subprocess.Popen(command, stdout=out, stderr=err, start_new_session=True)
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
    return {"returncode": proc.returncode, "timed_out": timed_out,
            "process_wall_s": time.monotonic() - start}


def build(args):
    upstream = check_checkout(args.upstream)
    binary = Path(args.binary).resolve()
    binary.parent.mkdir(parents=True, exist_ok=True)
    macros = [f"-DQG_ZB={args.zb}", f"-DQG_TPB={args.tpb}", f"-DQG_LANES={args.lanes}"]
    src = upstream / "grinder" / "grind.cu"
    if args.backend == "cpu":
        command = ["g++", "-O2", "-std=c++17", "-DQG_EMU", "-pthread", *macros,
                   "-x", "c++", str(src), "-o", str(binary)]
    else:
        command = ["nvcc", "-O3", "-std=c++17", "-arch=sm_120", *macros,
                   "-Xptxas=-v", str(src), "-o", str(binary)]
    if shutil.which(command[0]) is None:
        raise ValueError(f"Compiler unavailable: {command[0]}")
    result = run_child(command, args.timeout, str(binary) + ".build.stdout.txt",
                       str(binary) + ".build.stderr.txt")
    result.update({"upstream_sha": UPSTREAM_SHA, "backend": args.backend, "command": command,
                   "macros": {"QG_ZB": args.zb, "QG_TPB": args.tpb, "QG_LANES": args.lanes},
                   "status": "built" if result["returncode"] == 0 else "build_failed"})
    if result["returncode"] == 0:
        result["binary_sha256"] = sha256(binary)
    Path(str(binary) + ".build.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    return 0 if result["returncode"] == 0 else 1


def synthetic_packets():
    from pqb import Lock, grind
    from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness
    lock = Lock.new("PQB")
    tx = CTransaction()
    tx.version = 2
    tx.vin.append(CTxIn(COutPoint(int.from_bytes(secrets.token_bytes(32), "big"), 0),
                            b"", 0xFFFFFFFF))
    tx.vout.append(CTxOut(90000, bytes.fromhex("0014") + secrets.token_bytes(20)))
    tx.wit.vtxinwit = [CTxInWitness()]
    pin = secrets.randbelow(grind.PIN_NONCE_SPACE)
    selected = sorted(secrets.SystemRandom().sample(range(109), 8))
    packets = grind.packets_for_lock(lock, tx.serialize().hex(), pin_nonce=pin,
                                     prior_selections=[selected])
    return lock, packets


def checked_binary(args):
    binary = Path(args.binary).resolve()
    metadata = json.loads(Path(str(binary) + ".build.json").read_text())
    if (metadata.get("upstream_sha") != UPSTREAM_SHA or metadata.get("status") != "built"
            or metadata.get("backend") != args.backend or metadata.get("binary_sha256") != sha256(binary)):
        raise ValueError("Binary differs from the successful build receipt; rerun the build subcommand")
    return binary, metadata


def kat(args):
    import_upstream(args.upstream)
    from pqb import fleet, gpu
    binary, metadata = checked_binary(args)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    records = []
    for index, known in enumerate(fleet.grinder_kat()):
        with tempfile.TemporaryDirectory(prefix="pqb-local-kat-") as tmp:
            d = Path(tmp)
            problem = gpu.write_problem(known["prob"], str(d / "P.json"))
            (d / "queue.txt").write_text(f'{known["lo"]} {known["hi"]}\n')
            cmd = [str(binary), "--problem", problem, "--hits", str(d / "hits.txt"),
                   "--seconds", "1", "--queue", str(d / "queue.txt"),
                   "--done", str(d / "done.txt")]
            result = run_child(cmd, args.timeout, out / f"kat{index}.stdout.txt",
                               out / f"kat{index}.stderr.txt")
            hits = (d / "hits.txt").read_text().splitlines() if (d / "hits.txt").exists() else []
            seen = {gpu.parse_hit(known["packet"], line) for line in hits if line.strip()}
            expected = known["want"]
            raw = (out / f"kat{index}.stdout.txt").read_text()
            ok = (result["returncode"] == 0 and seen == expected and "@lost " not in raw)
            result.update({"track": known["prob"]["track"], "status": "passed" if ok else "failed",
                           "gate_bits": fleet.KAT_GATE, "expected_hits": len(expected),
                           "observed_unique_hits": len(seen), "missing": len(expected - seen),
                           "unexpected": len(seen - expected)})
            records.append(result)
    receipt = {"upstream_sha": UPSTREAM_SHA, "backend": args.backend,
               "binary_sha256": metadata["binary_sha256"], "scope": "upstream exact-hit round KATs",
               "completed_bitcoin_spends": 0, "records": records,
               "status": "passed" if all(r["status"] == "passed" for r in records) else "failed"}
    (out / "kat_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))
    return 0 if receipt["status"] == "passed" else 1


def bench(args):
    import_upstream(args.upstream)
    from pqb import gpu, grind, fleet, PqbError
    binary, build_receipt = checked_binary(args)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    raw_path = out / "raw_runs.jsonl"
    if raw_path.exists():
        raise ValueError("Output already has raw_runs.jsonl; use a fresh run directory")
    records = []
    deadline = time.monotonic() + args.wall_budget
    lock = None
    for repeat in range(args.repeats):
        lock, packets = synthetic_packets()
        for packet in packets:
            problem = gpu.problem_from_packet(packet)
            track = problem["track"]
            if track not in args.tracks:
                continue
            multiplier = trials_per_z(problem)
            if packet["tries_per_nonce"] != multiplier:
                raise ValueError("Packet and problem disagree on predicate trials per z")
            if time.monotonic() >= deadline:
                break
            run_id = f"{repeat:03d}-{track}"
            row = {"run_id": run_id, "upstream_sha": UPSTREAM_SHA, "backend": args.backend,
                   "binary_sha256": build_receipt["binary_sha256"], "build_macros": build_receipt["macros"],
                   "track": track, "gate_bits": problem["gate_bits"], "packet_sha256": packet.digest,
                   "scope": "synthetic full-parameter stage throughput", "completed_bitcoin_spends": 0,
                   "round_search": "random with replacement" if track != "pin" else "random starting nonce"}
            with tempfile.TemporaryDirectory(prefix="pqb-local-bench-") as tmp:
                d = Path(tmp)
                public_path = gpu.write_problem(problem, str(d / "P.json"))
                row["problem_sha256"] = sha256(public_path)
                cmd = [str(binary), "--problem", public_path, "--hits", str(d / "hits.txt"),
                       "--seconds", str(args.seconds)]
                row.update(run_child(cmd, min(args.timeout, deadline - time.monotonic()),
                                     out / f"{run_id}.stdout.txt", out / f"{run_id}.stderr.txt"))
                row["status"] = "timed_out" if row["timed_out"] else "process_failed"
                row["timing_note"] = "--seconds includes setup and can overrun by submitted batches; outer wall cap enforced"
                if row["returncode"] == 0:
                    try:
                        row.update(parse_telemetry((out / f"{run_id}.stdout.txt").read_text(),
                                                   problem, args.backend))
                        checker = gpu.HitChecker(packet, problem)
                        count = 0
                        for line in (d / "hits.txt").read_text().splitlines():
                            if line.strip():
                                checker.check(line)
                                count += 1
                        if count != row["reported_gate_hits"]:
                            raise ValueError("Flushed hit file disagrees with telemetry hit count")
                        row["verified_gate_hits"] = count
                        row["full_stage_solutions"] = checker.full
                        row["canonical_hit_checks"] = checker.canonical
                        if checker.best is not None:
                            proof = grind.verify(lock, packet, {"packet_sha256": packet.digest,
                                                 "stage": packet["stage"], "solution": checker.best.as_dict()})
                            row["best_hit_rederived_with_lock"] = True
                            row["best_hit_valid_der"] = proof["valid_der"]
                        row["status"] = "completed"
                    except (ValueError, OSError, RuntimeError, PqbError) as exc:
                        row["status"] = "verification_failed"
                        row["error"] = str(exc)
            records.append(row)
            with raw_path.open("a") as f:
                f.write(json.dumps(row, sort_keys=True) + "\n")
            print(json.dumps({k: row.get(k) for k in ("run_id", "status", "zblocks", "steady_trials_per_s")}))
        if time.monotonic() >= deadline:
            break
    rates = {}
    for track in SHAPES:
        measured = [r["steady_trials_per_s"] for r in records if r["track"] == track
                    and r["status"] == "completed" and r.get("steady_trials_per_s")]
        if measured:
            rates[track] = statistics.median(measured)
    receipt = {"upstream_sha": UPSTREAM_SHA, "backend": args.backend,
               "scope": "stage throughput; synthetic transaction inputs and unsolved prior-stage choices",
               "completed_bitcoin_spends": 0, "core_verified_spends": 0,
               "records": len(records), "completed": sum(r["status"] == "completed" for r in records),
               "timed_out": sum(r["timed_out"] for r in records), "median_steady_trials_per_s": rates}
    if lock is not None:
        receipt["upstream_security_metadata"] = {
            "config": lock.config.id,
            "nullfail_dependence": lock.config.nullfail_dependence,
            "reported_security": lock.config.security,
            "scope": "Declarations from upstream config; throughput execution does not audit these assumptions",
        }
    if set(rates) == set(SHAPES) and lock is not None:
        models = fleet.stage_models(lock, rates=rates)
        receipt["projected_hours_enumerating_rounds"] = fleet.expected_hours(models)
        receipt["projection_assumptions"] = (
            "Upstream probability model, full enumeration with empty-round re-pins, measured random-stage rates "
            "assumed representative of queue mode; excludes setup, host verification, transaction assembly.")
    (out / "bench_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))
    return 0 if records and all(r["status"] == "completed" for r in records) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("build", "kat", "bench"):
        p = commands.add_parser(action)
        p.add_argument("--upstream", required=True, type=Path)
        p.add_argument("--binary", required=True, type=Path)
        p.add_argument("--backend", choices=("cpu", "cuda"), default="cpu")
        p.add_argument("--timeout", type=float, default=120)
        if action == "build":
            p.add_argument("--zb", type=int, choices=(2, 4, 8), default=4)
            p.add_argument("--tpb", type=int, choices=(64, 128, 256), default=128)
            p.add_argument("--lanes", type=int, choices=(8192, 16384, 32768, 65536), default=65536)
        else:
            p.add_argument("--out", required=True, type=Path)
        if action == "bench":
            p.add_argument("--seconds", type=float, default=10)
            p.add_argument("--wall-budget", type=float, default=600)
            p.add_argument("--repeats", type=int, default=1)
            p.add_argument("--tracks", nargs="+", choices=tuple(SHAPES), default=list(SHAPES))
    args = parser.parse_args()
    try:
        if not math.isfinite(args.timeout) or not 0 < args.timeout <= 1800:
            raise ValueError("Timeout must be positive and at most 1800 seconds")
        if args.action == "bench" and not (0 < args.seconds <= 600 and
                                            0 < args.wall_budget <= 7200 and 1 <= args.repeats <= 100):
            raise ValueError("Use 0..600 seconds per process, up to 7200 seconds total, and 1..100 repeats")
        return {"build": build, "kat": kat, "bench": bench}[args.action](args)
    except (ValueError, OSError, ImportError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"status": "blocked", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
