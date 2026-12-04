#!/usr/bin/env python3
"""Run pinned PQB construction and offline regressions from a clean git archive.

Smoke mode omits the long upstream spend-size search and 24-row regression.
Both modes retain partial structured results and logs when their deadline expires.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

PIN = "e99da3d2ed5d7e248bfdadb6f935ca837214572d"
SOURCE = "https://github.com/fireblocks-labs/pqb"
WORKER = Path(__file__).with_name("pqb_worker.py")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_snapshot(source: Path, destination: Path) -> dict:
    revision = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN:
        raise ValueError(f"source revision mismatch: expected {PIN}, found {revision}")
    archive_path = destination.parent / "pqb-source.tar"
    with archive_path.open("wb") as archive:
        subprocess.run(["git", "--no-replace-objects", "-C", str(source), "archive", "--format=tar", PIN, "pqb"],
                       stdout=archive, check=True, timeout=60)
    with tarfile.open(archive_path) as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts
            if (not parts or parts[0] != "pqb" or ".." in parts
                    or member.issym() or member.islnk()
                    or (not member.isdir() and not member.isfile())
                    or member.name.endswith((".pyc", ".pyo")) or "__pycache__" in parts):
                raise ValueError(f"unsupported source archive entry: {member.name}")
        archive.extractall(destination, filter="data")
    files = sorted(path for path in destination.rglob("*") if path.is_file())
    manifest = "".join(f"{p.relative_to(destination).as_posix()}\0{sha256_file(p)}\n" for p in files).encode()
    return {"source_commit": revision, "archive_sha256": sha256_file(archive_path),
            "source_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "tracked_files_extracted": len(files), "extraction": "git archive pinned commit",
            "working_tree_files_executed": False, "upstream_bytecode_cache_files_executed": False}


def stage_dependencies(source: Path, destination: Path) -> dict:
    """Copy the explicitly supplied dependency tree without importable bytecode."""
    if not source.is_dir():
        raise ValueError(f"dependency directory does not exist: {source}")
    files = list(source.rglob("*"))
    if any(path.is_symlink() for path in files):
        raise ValueError("dependency tree must contain regular files and directories")
    excluded = sum(path.is_file() and (path.suffix in (".pyc", ".pyo")
                       or "__pycache__" in path.relative_to(source).parts) for path in files)
    shutil.copytree(source, destination,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
    files = sorted(path for path in destination.rglob("*") if path.is_file())
    manifest = "".join(f"{p.relative_to(destination).as_posix()}\0{sha256_file(p)}\n" for p in files).encode()
    return {"manifest_sha256": hashlib.sha256(manifest).hexdigest(), "files_staged": len(files),
            "bytecode_files_excluded": excluded, "bytecode_cache_files_executed": False,
            "site_pth_files_processed": False}


def terminate_group(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def run_worker(command: list[str], cwd: Path, env: dict, log_path: Path, timeout_seconds: float) -> dict:
    started = time.monotonic()
    timed_out = interrupted = False
    with log_path.open("wb") as log:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=log,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            terminate_group(process)
        except KeyboardInterrupt:
            interrupted = True
            terminate_group(process)
    return {"returncode": 124 if timed_out else 130 if interrupted else process.returncode,
            "worker_returncode": process.returncode, "timed_out": timed_out,
            "interrupted": interrupted, "timeout_seconds": timeout_seconds,
            "elapsed_seconds": time.monotonic() - started,
            "test_log": log_path.read_text(errors="replace"), "log_sha256": sha256_file(log_path)}


def run(args) -> dict:
    with tempfile.TemporaryDirectory(prefix="shz-pqb-lab-") as scratch:
        scratch_path = Path(scratch)
        snapshot = scratch_path / "snapshot"
        snapshot.mkdir()
        provenance = extract_snapshot(args.source.resolve(), snapshot)
        dependency = scratch_path / "python-deps"
        dependency_provenance = stage_dependencies(args.python_deps.resolve(), dependency)
        partial = scratch_path / "partial.json"
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("PQB_", "PYTHON", "VAST_", "AWS_", "GOOGLE_"))}
        env.update(PQB_HOME=str(scratch_path / "lab-home"), PQB_VAULT="",
                   PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
        env["PYTHONPATH"] = os.pathsep.join([str(snapshot / "pqb" / "src"), str(dependency)])
        command = [sys.executable, "-I", "-S", "-B", "-u", str(WORKER.resolve()),
                   "--snapshot", str(snapshot), "--partial", str(partial), "--mode", args.mode,
                   "--python-deps", str(dependency)]
        result = run_worker(command, snapshot / "pqb" / "tests", env,
                            scratch_path / "test.log", args.timeout_seconds)
        details = json.loads(partial.read_text()) if partial.exists() else {"phase": "worker-startup"}
    counts = details.get("unittest", {})
    tests_run, skipped = counts.get("tests_run", 0), counts.get("tests_skipped", 0)
    passed = (result["returncode"] == 0 and details.get("construction", {}).get("complete") is True
              and counts.get("complete") is True and counts.get("successful") is True
              and counts.get("tests_passed", 0) > 0)
    return {"schema": "shz-pq-03-pqb-reproduction/v2", "source_url": SOURCE,
            **provenance, "isolated_dependencies": dependency_provenance,
            "worker_sha256": sha256_file(WORKER), "runner_sha256": sha256_file(Path(__file__)),
            "mode": args.mode, **result, "passed": passed, "tests_run": tests_run,
            "tests_skipped": skipped, "tests_completed": counts.get("tests_completed", 0),
            "tests_passed": counts.get("tests_passed", 0), "gpu_grinding_performed": False,
            "funds_used": False, "broadcast_performed": False, "production_enabled": False,
            "scope": "pinned offline construction, linked Core fixture checks, and guard regressions",
            "details": details}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--python-deps", type=Path, required=True, help="directory with coincurve==21.0.0")
    parser.add_argument("--mode", choices=("smoke", "full"), default="smoke")
    parser.add_argument("--timeout-seconds", type=float, default=180)
    args = parser.parse_args()
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be positive")
    receipt = run(args)
    output = json.dumps(receipt, indent=2) + "\n"
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(output)
    print(output)
    return receipt["returncode"] if receipt["returncode"] else (0 if receipt["passed"] else 1)


if __name__ == "__main__":
    raise SystemExit(main())
