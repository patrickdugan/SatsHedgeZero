#!/usr/bin/env python3
"""Run the local SHZ-CHAR-01 gates and retain exact command/result receipts."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

def source_snapshot():
    paths = {ROOT / "Cargo.toml", ROOT / "Cargo.lock", Path(__file__).resolve()}
    for directory in ["crates/shz-char", "crates/shz-dex", "crates/shz-venue", "bins/shz-char-router"]:
        paths.add(ROOT / directory / "Cargo.toml")
        paths.update((ROOT / directory).rglob("*.rs"))
    for extension in ("*.py", "*.lean"):
        paths.update(HERE.rglob(extension))
    return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(paths) if ".lake" not in path.parts}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lean", required=True)
    parser.add_argument("--output", type=Path, default=HERE / "receipts" / "local-checks.json")
    args = parser.parse_args()
    commands = [
        ["cargo", "test", "--locked", "-p", "shz-char", "-p", "shz-dex", "-p", "shz-char-router", "-p", "shz-venue", "--features", "shz-dex/char-regtest,shz-char-router/mock-regtest,shz-venue/char-ordering"],
        ["cargo", "check", "--locked", "-p", "shz-venue", "--no-default-features"],
        ["cargo", "check", "--locked", "-p", "shz-char-router", "--no-default-features"],
        ["cargo", "clippy", "--locked", "-p", "shz-char", "-p", "shz-dex", "-p", "shz-char-router", "-p", "shz-venue", "--all-targets", "--features", "shz-dex/char-regtest,shz-char-router/mock-regtest,shz-venue/char-ordering", "--", "-D", "warnings"],
        [sys.executable, "research/shz_char_01/model/run.py"],
        [sys.executable, "research/shz_char_01/formal/check.py", "--lean", args.lean],
        [sys.executable, "research/shz_char_01/canonical_check.py"],
    ]
    results = []
    before = source_snapshot()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for command in commands:
        start = time.monotonic()
        completed = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=900)
        summary = [line for line in completed.stdout.splitlines() if "test result:" in line or "passed" in line.lower() or "error" in line.lower()]
        result = {"command": command, "exit_code": completed.returncode, "elapsed_seconds": round(time.monotonic() - start, 4),
                  "output_sha256": hashlib.sha256(completed.stdout.encode()).hexdigest(), "summary": summary,
                  "output_tail": completed.stdout[-12000:] if completed.returncode else completed.stdout[-1500:]}
        counts = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;", completed.stdout)
        if counts:
            result["test_totals"] = dict(zip(("passed", "failed", "ignored"),
                                             (sum(int(row[i]) for row in counts) for i in range(3))))
        results.append(result)
        print(json.dumps({"command": command[:6], "exit_code": completed.returncode, "elapsed_seconds": result["elapsed_seconds"], "summary": summary[-10:]}), flush=True)
    hashes = source_snapshot()
    stable_sources = before == hashes
    receipt = {"schema": "shz-char-local-checks-v1", "source_files": hashes,
               "source_files_stable_during_checks": stable_sources,
               "checkout_parent": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
               "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
               "checks": results, "passed": stable_sources and all(x["exit_code"] == 0 for x in results),
               "native_node_execution": "recorded separately by upstream/qualify_native.py",
               "scope": "local private-regtest integration and abstract models; no production deployment or external operator independence"}
    args.output.write_text(json.dumps(receipt, indent=2) + "\n")
    return 0 if receipt["passed"] else 1
if __name__ == "__main__":
    raise SystemExit(main())
