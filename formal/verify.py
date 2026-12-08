#!/usr/bin/env python3
"""Build the pinned Lean models, audit their dependencies, and check source pins."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
VERSION = "version 4.19.0,"
LEAN_COMMIT = "commit 6caaee842e94"
ALLOWED_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lean_code(text: str) -> str:
    """Replace Lean comments and strings with whitespace, preserving line breaks."""
    out = list(text)
    i = 0
    depth = 0
    while i < len(text):
        if depth:
            if text.startswith("/-", i):
                out[i:i + 2] = "  "
                depth += 1
                i += 2
            elif text.startswith("-/", i):
                out[i:i + 2] = "  "
                depth -= 1
                i += 2
            else:
                if text[i] != "\n":
                    out[i] = " "
                i += 1
        elif text.startswith("/-", i):
            out[i:i + 2] = "  "
            depth = 1
            i += 2
        elif text.startswith("--", i):
            while i < len(text) and text[i] != "\n":
                out[i] = " "
                i += 1
        elif text[i] == '"':
            out[i] = " "
            i += 1
            while i < len(text):
                char = text[i]
                if char != "\n":
                    out[i] = " "
                i += 1
                if char == "\\" and i < len(text):
                    out[i] = " "
                    i += 1
                elif char == '"':
                    break
        else:
            i += 1
    if depth:
        raise ValueError("Unclosed Lean block comment")
    return "".join(out)


def source_inventory(root: Path = ROOT) -> dict:
    repo = root.parent
    manifest = json.loads((root / "source-map.json").read_text())
    models = sorted(str(p.relative_to(root)) for p in (root / "SatsHedgeZero").rglob("*.lean"))
    if sorted(manifest["models"]) != models:
        raise ValueError("Every model must appear in source-map.json")
    imports = re.findall(r"^import (SatsHedgeZero\.[\w.]+)\s*$", lean_code((root / "SatsHedgeZero.lean").read_text()), re.M)
    if sorted(name.replace(".", "/") + ".lean" for name in imports) != models:
        raise ValueError("SatsHedgeZero.lean must import every model exactly once")
    source_hashes = {}
    for model, entry in manifest["models"].items():
        if not entry.get("sources") or not entry.get("claims") or not entry.get("limits"):
            raise ValueError(f"Incomplete claim/source/scope mapping: {model}")
        for source in entry["sources"]:
            path = (repo / source["path"]).resolve()
            if not path.is_relative_to(repo.resolve()):
                raise ValueError("Source pin is outside the repository")
            actual = sha256(path)
            if actual != source["sha256"]:
                raise ValueError(f"Source drift: {source['path']}; review its model and update its source pin")
            source_hashes[source["path"]] = actual
    source_theorems = {}
    for model in models:
        code = lean_code((root / model).read_text())
        match = re.search(r"\b(sorry|sorryAx|admit|axiom|native_decide|unsafe|partial)\b", code)
        if match:
            raise ValueError(f"Forbidden Lean token {match[0]} in {model}")
        namespace = model.removesuffix(".lean").replace("/", ".")
        namespaces = re.findall(r"(?m)^\s*namespace\s+([\w.]+)\s*$", code)
        endings = re.findall(r"(?m)^\s*end(?:\s+([\w.]+))?\s*$", code)
        if namespaces != [namespace] or endings != [namespace]:
            raise ValueError(f"Model must use its single named module namespace: {model}")
        names = re.findall(r"(?m)^\s*theorem\s+([\w']+)(?=\s|[:({])", code)
        if len(names) != len(re.findall(r"(?m)^\s*theorem\s+", code)) or len(names) != len(set(names)):
            raise ValueError(f"Unrecognized or duplicate theorem declaration in {model}")
        source_theorems[model] = [f"{namespace}.{name}" for name in names]
    tracked_inputs = [*models, "SatsHedgeZero.lean", "Audit.lean", "lakefile.toml", "lean-toolchain", "source-map.json", "verify.py"]
    return {
        "models": models,
        "source_theorem_count": sum(len(names) for names in source_theorems.values()),
        "source_theorems": source_theorems,
        "model_and_gate_sha256": {path: sha256(root / path) for path in sorted(tracked_inputs)},
        "rust_source_sha256": source_hashes,
        "assurance": manifest["assurance"],
    }


def check_source_rejections() -> list[dict]:
    """Exercise drift and coverage gates on isolated copies of the real inputs."""
    manifest = json.loads((ROOT / "source-map.json").read_text())
    sources = {source["path"] for entry in manifest["models"].values() for source in entry["sources"]}
    first_model = sorted(manifest["models"])[0]
    reports = []
    cases = {
        "rust_source_drift": "Source drift",
        "unmapped_model": "Every model must appear",
        "commented_out_import": "must import every model",
        "wrong_model_namespace": "single named module namespace",
        "explicit_unsafe_compiler_name": "Forbidden Lean token unsafe",
    }
    with tempfile.TemporaryDirectory(prefix="shz-source-audit-") as directory:
        for label, expected in cases.items():
            repo = Path(directory) / label
            root = repo / "formal"
            shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".lake", "artifacts", "receipts", "__pycache__"))
            for source in sources:
                target = repo / source
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / source, target)
            source_inventory(root)
            if label == "rust_source_drift":
                target = repo / sorted(sources)[0]
                target.write_bytes(target.read_bytes() + b"\n")
            elif label == "unmapped_model":
                (root / "SatsHedgeZero" / "Unmapped.lean").write_text("import Std\n")
            elif label == "commented_out_import":
                target = root / "SatsHedgeZero.lean"
                lines = target.read_text().splitlines()
                lines[0] = "/- " + lines[0] + " -/"
                target.write_text("\n".join(lines) + "\n")
            elif label == "wrong_model_namespace":
                target = root / first_model
                target.write_text(target.read_text().replace("namespace SatsHedgeZero.", "namespace Unchecked.", 1))
            else:
                target = root / first_model
                target.write_text(target.read_text() + "\nunsafe def hidden._cstage1 : Nat := 0\n")
            try:
                source_inventory(root)
            except ValueError as error:
                if expected not in str(error):
                    raise RuntimeError(f"Unexpected rejection for {label}: {error}") from error
            else:
                raise RuntimeError(f"Source audit accepted corruption: {label}")
            reports.append({"case": label, "rejected": True})
    return reports


def command(argv: list[str], env: dict, *, expect_success: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(argv, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=600)
    if expect_success and result.returncode:
        raise RuntimeError(result.stdout)
    return result


def check_audit_rejections(lake: str, env: dict) -> list[dict]:
    """Compile corrupted declarations against the same dependency auditor."""
    auditor = (ROOT / "Audit.lean").read_text().split("open Lean Elab Command", 1)[1]
    canaries = {
        "proof_placeholder": ("set_option warningAsError false in\ntheorem bad : False := by sorry\n", "Disallowed axiom sorryAx"),
        "custom_axiom": ("axiom granted : False\n", "Project axiom"),
        "external_axiom_dependency": (
            "end SatsHedgeZero.AuditCanary\naxiom OutsideAssumption : False\n"
            "namespace SatsHedgeZero.AuditCanary\ntheorem bad : False := OutsideAssumption\n", "Disallowed axiom"),
        "native_evaluation_axiom": ("theorem bad : (1 : Nat) = 1 := by native_decide\n", "Disallowed axiom Lean.ofReduceBool"),
        "unsafe_definition": ("unsafe def bad : Nat := 0\n", "Unsafe project declaration"),
    }
    reports = []
    with tempfile.TemporaryDirectory(prefix="shz-lean-audit-") as directory:
        for label, (body, expected) in canaries.items():
            path = Path(directory) / f"{label}.lean"
            path.write_text("import Lean\nimport SatsHedgeZero\nnamespace SatsHedgeZero.AuditCanary\n"
                            + body + "end SatsHedgeZero.AuditCanary\nopen Lean Elab Command\n" + auditor)
            result = command([lake, "env", "lean", "-DwarningAsError=true", str(path)], env,
                             expect_success=False)
            if result.returncode == 0 or expected not in result.stdout:
                raise RuntimeError(f"Audit rejection test {label} failed:\n{result.stdout}")
            reports.append({"case": label, "rejected": True})
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean-bin", help="Pinned Lean executable; its sibling lake is used")
    parser.add_argument("--receipt", type=Path, default=ROOT / "artifacts" / "lean-verification.json")
    parser.add_argument("--check-audit-rejections", action="store_true")
    args = parser.parse_args()
    try:
        lean = args.lean_bin or shutil.which("lean")
        if not lean:
            raise ValueError("Install the pinned toolchain or pass --lean-bin /path/to/lean")
        lean = str(Path(lean).absolute())
        lake = str(Path(lean).with_name("lake"))
        env = dict(os.environ)
        env["PATH"] = str(Path(lean).parent) + os.pathsep + env.get("PATH", "")
        version = command([lean, "--version"], env).stdout.strip()
        if VERSION not in version or LEAN_COMMIT not in version:
            raise ValueError(f"Wrong Lean compiler: {version}")
        if (ROOT / "lean-toolchain").read_text().strip() != "leanprover/lean4:v4.19.0":
            raise ValueError("Unexpected lean-toolchain pin")
        inventory = source_inventory()
        print(f"Checking {len(inventory['models'])} models with {version}", flush=True)
        build = command([lake, "--wfail", "build"], env)
        audit = command([lake, "env", "lean", "-DwarningAsError=true", "Audit.lean"], env)
        rows = [json.loads(line.split("SHZ_THEOREM ", 1)[1]) for line in audit.stdout.splitlines()
                if "SHZ_THEOREM " in line]
        summary = re.search(r"SHZ_AUDIT declarations=(\d+) theorems=(\d+) compilerCopies=(\d+)", audit.stdout)
        if not summary or len(rows) != int(summary[2]) or not rows:
            raise ValueError("Incomplete Lean dependency audit output")
        if any(set(row["axioms"]) - ALLOWED_AXIOMS for row in rows):
            raise ValueError("Unexpected theorem axiom dependency")
        audited_names = {row["declaration"] for row in rows}
        expected_names = {name for names in inventory["source_theorems"].values() for name in names}
        missing = expected_names - audited_names
        if missing:
            raise ValueError(f"Source theorems missing from the dependency audit: {sorted(missing)}")
        rejections = (check_source_rejections() + check_audit_rejections(lake, env)
                      if args.check_audit_rejections else [])
        receipt = {
            "schema": "satshedgezero-lean-verification/v1",
            "status": "passed",
            "toolchain": version,
            **inventory,
            "audited_declarations": int(summary[1]),
            "audited_theorems_including_generated": int(summary[2]),
            "excluded_lean_compiler_runtime_copies": int(summary[3]),
            "allowed_logical_axioms": sorted(ALLOWED_AXIOMS),
            "theorems": rows,
            "audit_rejection_checks": rejections,
            "commands": ["lake --wfail build", "lake env lean -DwarningAsError=true Audit.lean"],
        }
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        log_dir = ROOT / "artifacts"
        log_dir.mkdir(exist_ok=True)
        (log_dir / "build.log").write_text(build.stdout)
        (log_dir / "axioms.log").write_text(audit.stdout)
        print(f"PASS: {inventory['source_theorem_count']} source theorems; "
              f"{summary[1]} declarations audited; {len(rejections)} corruption checks rejected")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
