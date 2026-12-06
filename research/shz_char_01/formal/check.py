#!/usr/bin/env python3
"""Kernel-check this module and reject undeclared proof dependencies."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone


def without_comments(source: str) -> str:
    """Strip nested Lean block comments and line comments for the token audit."""
    out: list[str] = []
    depth = 0
    index = 0
    while index < len(source):
        if source.startswith("/-", index):
            depth += 1
            index += 2
        elif depth and source.startswith("-/", index):
            depth -= 1
            index += 2
        elif depth:
            index += 1
        elif source.startswith("--", index):
            end = source.find("\n", index)
            index = len(source) if end < 0 else end
        else:
            out.append(source[index])
            index += 1
    if depth:
        raise ValueError("unterminated Lean comment")
    return "".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default=shutil.which("lean"))
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("receipt.json"))
    parser.add_argument("--source", type=Path, default=Path(__file__).with_name("CharIntegration.lean"))
    parser.add_argument("--namespace", default="CharIntegration")
    args = parser.parse_args()
    if not args.lean:
        parser.error("Lean is required; install the version in lean-toolchain")
    source_path = args.source.resolve()
    if not re.fullmatch(r"[A-Za-z0-9_.]+", args.namespace):
        parser.error("expected a Lean namespace name")
    source = source_path.read_text()
    clean = without_comments(source)
    forbidden = re.findall(r"\b(?:sorry|admit|axiom)\b", clean)
    if forbidden:
        raise SystemExit(f"proof audit failed: {forbidden}")
    names = re.findall(r"^theorem\s+(\w+)\b", clean, re.MULTILINE)
    if not names:
        raise SystemExit("proof audit found no theorems")
    version = subprocess.run([args.lean, "--version"], check=True, text=True, capture_output=True).stdout.strip()
    if "version 4.19.0," not in version:
        raise SystemExit(f"expected pinned Lean 4.19.0; received {version}")
    audit_source = source + "\n" + "\n".join(f"#print axioms {args.namespace}.{name}" for name in names) + "\n"
    with tempfile.TemporaryDirectory(prefix="shz-char-lean-") as directory:
        path = Path(directory) / "Audit.lean"
        path.write_text(audit_source)
        checked = subprocess.run([args.lean, str(path)], text=True, capture_output=True, cwd=source_path.parent)
    if checked.returncode:
        raise SystemExit(checked.stdout + checked.stderr)
    permitted = {"propext", "Classical.choice", "Quot.sound"}
    audited: dict[str, list[str]] = {}
    for name in names:
        qualified = re.escape(f"{args.namespace}.{name}")
        pattern = rf"'{qualified}' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)"
        matched = re.search(pattern, checked.stdout)
        if not matched:
            raise SystemExit(f"missing kernel dependency output for {name}:\n{checked.stdout}")
        axioms = sorted(x.strip() for x in (matched.group(1) or "").split(",") if x.strip())
        if set(axioms) - permitted:
            raise SystemExit(f"unexpected axiom in {name}: {axioms}")
        audited[name] = axioms
    receipt = {
        "schema": "shz-char-lean-receipt/v1",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "toolchain": "leanprover/lean4:v4.19.0",
        "compiler": version,
        "source": source_path.name,
        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "checker_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "kernel_check": "passed",
        "theorem_count": len(names),
        "forbidden_tokens": forbidden,
        "theorem_axioms": audited,
        "scope": "Abstract fixed-electorate and state-transition theorems; Rust, signatures, PureSign, storage and native consensus are outside the formal refinement boundary.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"kernel_check": "passed", "theorem_count": len(names), "receipt": str(args.output)}))


if __name__ == "__main__":
    main()
