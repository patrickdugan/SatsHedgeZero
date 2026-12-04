#!/usr/bin/env python3
"""Build and replay upstream PQSB tests from its pinned Git archive."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from pinned_source import sha256, snapshot


def execute(command, cwd, timeout, env):
    started = time.perf_counter()
    try:
        run = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                             text=True, timeout=timeout)
        return {"command": command, "returncode": run.returncode,
                "seconds": time.perf_counter() - started,
                "stdout": run.stdout, "stderr": run.stderr, "timed_out": False}
    except subprocess.TimeoutExpired as exc:
        decode = lambda b: b.decode(errors="replace") if isinstance(b, bytes) else b or ""
        return {"command": command, "returncode": 124,
                "seconds": time.perf_counter() - started,
                "stdout": decode(exc.stdout), "stderr": decode(exc.stderr), "timed_out": True}


def run(args):
    receipt = {"schema": "shz-pqsb-01/upstream-replay/v1", "steps": [],
               "created_utc": datetime.now(timezone.utc).isoformat(), "mainnet_actions": False,
               "runner_sha256": sha256(Path(__file__)), "regtest_requested": bool(args.bitcoind)}
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1")
    env.pop("PYTHONPATH", None)
    with snapshot(args.source, import_modules=False, extra_paths=(
            "pqai-btc-everything/implementation-main/mainnet",
            "pqai-btc-everything/implementation-main/qsb2/p2wsh.py")) as (app, provenance):
        receipt["source"] = provenance
        if args.verifier:
            verifier = app / "verifier/target/release/qsb_verify"
            verifier.parent.mkdir(parents=True)
            shutil.copy2(args.verifier, verifier)
            receipt["provided_verifier_sha256"] = sha256(verifier)
        if args.bitcoind:
            binary = args.bitcoind.resolve(strict=True)
            if binary.name != "bitcoind":
                raise ValueError("upstream discovers BITCOIN_BIN/bitcoind; supply that exact executable")
            env["BITCOIN_BIN"] = str(binary.parent)
            receipt["bitcoind_sha256"] = sha256(binary)
        commands = [(["sh", "solver/build.sh"], app, 240)]
        if not args.verifier:
            commands.append((["cargo", "build", "--locked", "--release"], app / "verifier", 600))
        commands += [([sys.executable, "-B", "tests/run.py", *(["--regtest"] if args.bitcoind else [])], app, 480),
                     ([sys.executable, "-B", "tests/pins.py"], app, 240),
                     ([sys.executable, "-B", "tests/scan.py", *([] if args.bitcoind else ["--no-regtest"])], app, 240)]
        for command, cwd, timeout in commands:
            step = execute(command, cwd, timeout, env)
            step["ok_records"] = len(re.findall(r"^\s*ok\s", step["stdout"], re.M))
            step["fail_records"] = len(re.findall(r"^\s*FAIL\s", step["stdout"], re.M))
            step["skip_records"] = len(re.findall(r"^\s*skip\s", step["stdout"], re.M))
            receipt["steps"].append(step)
            if step["returncode"] or step["fail_records"]:
                break
        receipt["binaries"] = {str(p.relative_to(app)): sha256(p)
                               for p in (app / "solver").glob("search*") if p.is_file() and p.suffix == ""}
        v = app / "verifier/target/release/qsb_verify"
        if v.exists():
            receipt["binaries"][str(v.relative_to(app))] = sha256(v)
    receipt["passed"] = len(receipt["steps"]) == len(commands) and all(
        s["returncode"] == 0 and s["fail_records"] == 0 and s["skip_records"] == 0 for s in receipt["steps"])
    receipt["ok_records"] = sum(s["ok_records"] for s in receipt["steps"])
    receipt["skip_records"] = sum(s["skip_records"] for s in receipt["steps"])
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--receipt", type=Path, required=True)
    p.add_argument("--bitcoind", type=Path)
    p.add_argument("--verifier", type=Path)
    a = p.parse_args()
    r = run(a)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(r, indent=2) + "\n")
    print(json.dumps({k: r[k] for k in ("passed", "ok_records", "skip_records")}))
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
