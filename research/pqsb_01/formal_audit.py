#!/usr/bin/env python3
"""Pin and audit PQSB's Lean sources, optionally replaying both builds.

A source scan provides provenance and finds obvious placeholders. A successful
Lean build and the accompanying axiom prints have separate receipt fields.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time


UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
PROJECTS = ("pqsb-lean", "Paper/introspection-lean")
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
PQSB_THEOREMS = (
    "PQSB.card_accSet", "PQSB.theta_alpha", "PQSB.signer_correct",
    "PQSB.distPred_of_ECV_fixed_r", "PQSB.lemma1_secp", "PQSB.shared_bound",
    "PQSB.legacy_search_bound", "PQSB.legacy_target_124",
    "PQSB.card_picks_isSome", "PQSB.arrangementCount_eq",
    "PQSB.relaxed_alpha_pinned", "PQSB.segwit_forgery_88",
    "PQSB.segwit_forgery_91", "PQSB.pinOps_le_iff",
)


def strip_comments_strings(source: str) -> str:
    """Preserve line positions while removing nested Lean comments and strings."""
    out, i, depth = [], 0, 0
    string = False
    while i < len(source):
        ch = source[i]
        if depth:
            if source.startswith("/-", i):
                out.extend("  "); depth += 1; i += 2; continue
            if source.startswith("-/", i):
                out.extend("  "); depth -= 1; i += 2; continue
            out.append("\n" if ch == "\n" else " "); i += 1; continue
        if string:
            if ch == "\\" and i + 1 < len(source):
                out.extend("  "); i += 2; continue
            if ch == '"':
                string = False
            out.append("\n" if ch == "\n" else " "); i += 1; continue
        if source.startswith("--", i):
            end = source.find("\n", i)
            if end < 0:
                out.extend(" " * (len(source) - i)); break
            out.extend(" " * (end - i)); i = end; continue
        if source.startswith("/-", i):
            out.extend("  "); depth = 1; i += 2; continue
        if ch == '"':
            string = True; out.append(" "); i += 1; continue
        out.append(ch); i += 1
    return "".join(out)


def git(source: Path, *args: str) -> bytes:
    return subprocess.run(["git", "--no-replace-objects", "-C", str(source), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def verify_pinned_files(source: Path) -> list[tuple[str, bytes]]:
    head = git(source, "rev-parse", "HEAD").decode().strip()
    if head != UPSTREAM_COMMIT:
        raise ValueError(f"Expected upstream {UPSTREAM_COMMIT}, found {head}")
    paths = git(source, "ls-tree", "-r", "--name-only", "HEAD", "--", *PROJECTS)
    verified = []
    for path in paths.decode().splitlines():
        blob = git(source, "show", f"{UPSTREAM_COMMIT}:{path}")
        if (source / path).read_bytes() != blob:
            raise ValueError(f"Upstream worktree differs from the pinned Git object: {path}")
        verified.append((path, blob))
    return verified


def verify_archive(source: Path, extracted: Path) -> dict:
    """Compare the complete formal archive with raw pinned tree object IDs."""
    tree = git(source, "ls-tree", "-rz", UPSTREAM_COMMIT, "--", *PROJECTS)
    expected = {}
    for record in tree.split(b"\0"):
        if not record:
            continue
        metadata, filename = record.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"Unsupported formal source object: {filename.decode()}")
        expected[filename.decode()] = oid
    actual = {p.relative_to(extracted).as_posix(): p for p in extracted.rglob("*") if p.is_file()}
    if actual.keys() != expected.keys():
        raise ValueError("Formal archive file set differs from pinned tree (export attributes)")
    for name, oid in expected.items():
        data = actual[name].read_bytes()
        actual_oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if actual_oid != oid:
            raise ValueError(f"Formal archive bytes differ from pinned Git blob: {name}")
    manifest = "".join(f"{name}\0{oid}\n" for name, oid in sorted(expected.items())).encode()
    return {"git_blob_files_verified": len(expected),
            "git_blob_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "local_export_attributes_checked": True}


def scan(source: Path) -> dict:
    files = verify_pinned_files(source)
    result = {"source_files_verified": len(files), "lean_files": 0,
              "theorem_keywords": 0, "findings": [], "projects": []}
    for path, content in files:
        if not path.endswith(".lean"):
            continue
        result["lean_files"] += 1
        clean = strip_comments_strings(content.decode())
        result["theorem_keywords"] += len(re.findall(r"\btheorem\b", clean))
        for match in re.finditer(r"\b(sorry|admit|axiom|native_decide|unsafe)\b", clean):
            result["findings"].append({"file": path,
                                       "line": clean[:match.start()].count("\n") + 1,
                                       "token": match.group()})
    for relative in PROJECTS:
        project = source / relative
        manifest = project / "lake-manifest.json"
        data = json.loads(manifest.read_text())
        result["projects"].append({
            "path": relative, "toolchain": (project / "lean-toolchain").read_text().strip(),
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
            "dependencies": [{"name": p["name"], "url": p["url"], "rev": p["rev"]}
                             for p in data["packages"]],
        })
    result["status"] = "findings" if result["findings"] else "source_scan_clean"
    result["proves_security"] = False
    return result


def audited_axioms(output: str) -> dict:
    groups = re.findall(r"depends on axioms:\s*\[([^\]]*)\]", output, re.S)
    found = {x.strip() for group in groups for x in group.split(",") if x.strip()}
    empty = len(re.findall(r"does not depend on any axioms", output))
    return {"axiom_prints": len(groups) + empty, "axioms": sorted(found),
            "unexpected_axioms": sorted(found - ALLOWED_AXIOMS)}


def execute(command: list[str], cwd: Path, deadline: float) -> dict:
    started = time.monotonic()
    remaining = max(0.01, deadline - started)
    process = subprocess.Popen(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    try:
        output, _ = process.communicate(timeout=remaining)
        return {"command": command, "returncode": process.returncode,
                "elapsed_seconds": round(time.monotonic() - started, 4),
                "output": output, "status": "passed" if process.returncode == 0 else "failed"}
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        output, _ = process.communicate()
        return {"command": command, "status": "timed_out", "output": output,
                "elapsed_seconds": round(time.monotonic() - started, 4)}


def build(source: Path, timeout_seconds: int, build_parent: Path | None = None,
          dependency_cache: Path | None = None) -> dict:
    lake = shutil.which("lake")
    lean = shutil.which("lean")
    if lake is None or lean is None:
        return {"status": "unavailable", "reason": "lean and lake must be installed on PATH",
                "lean_path": lean, "lake_path": lake, "projects": []}
    deadline = time.monotonic() + timeout_seconds
    results = []
    archive = git(source, "archive", "--format=tar", UPSTREAM_COMMIT, "--", *PROJECTS)
    parent = build_parent or source.parent
    parent.mkdir(parents=True, exist_ok=True)
    shared_packages = {}
    with tempfile.TemporaryDirectory(prefix="pqsb-formal-", dir=parent) as directory:
        root = Path(directory)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
            for member in tree.getmembers():
                path = Path(member.name)
                if (path.is_absolute() or ".." in path.parts or member.issym() or member.islnk()
                        or not (member.isfile() or member.isdir())):
                    raise ValueError(f"Unsupported formal archive member: {member.name}")
            tree.extractall(root, filter="data")
        extraction = verify_archive(source, root)
        for relative in PROJECTS:
            project = root / relative
            manifest = project / "lake-manifest.json"
            original_manifest = manifest.read_bytes()
            dependencies = json.loads(original_manifest)["packages"]
            packages = project / ".lake" / "packages"
            packages.mkdir(parents=True, exist_ok=True)
            shared_names = []
            for dependency in dependencies:
                key = (dependency["name"], dependency["url"], dependency["rev"])
                cached = dependency_cache / dependency["name"] if dependency_cache else None
                if key not in shared_packages and cached and cached.is_dir():
                    if git(cached, "rev-parse", "HEAD").decode().strip() != dependency["rev"]:
                        raise ValueError(f"Dependency cache revision mismatch: {dependency['name']}")
                    if git(cached, "diff", "--name-only", "HEAD").strip():
                        raise ValueError(f"Tracked dependency cache changes: {dependency['name']}")
                    shared_packages[key] = cached.resolve()
                if key in shared_packages:
                    (packages / dependency["name"]).symlink_to(shared_packages[key], target_is_directory=True)
                    shared_names.append(dependency["name"])
            commands = [[lean, "--version"],
                        [lake, "exe", "cache", "get"], [lake, "build"]]
            record = {"project": relative, "commands": [], "status": "pending",
                      "shared_pinned_dependencies": shared_names}
            for command in commands:
                print(f"[formal] {relative}: {' '.join(command)}", flush=True)
                step = execute(command, project, deadline)
                if command == commands[0] and "version 4.36.0," not in step["output"]:
                    step["status"] = "toolchain_mismatch"
                record["commands"].append(step)
                if step["status"] != "passed":
                    record["status"] = step["status"]
                    break
            if record["status"] == "pending":
                if relative == "pqsb-lean":
                    audit_file = project / "PQSB01Audit.lean"
                    audit_file.write_text("import PQSB\n" + "\n".join(
                        f"#print axioms {name}" for name in PQSB_THEOREMS) + "\n")
                    expected_prints = len(PQSB_THEOREMS)
                else:
                    audit_file = project / "Audit.lean"
                    expected_prints = len(re.findall(r"^#print axioms", audit_file.read_text(), re.M))
                step = execute([lake, "env", "lean", audit_file.name], project, deadline)
                record["commands"].append(step)
                record["axiom_audit"] = audited_axioms(step["output"])
                audit = record["axiom_audit"]
                record["status"] = ("passed" if step["status"] == "passed"
                                    and audit["axiom_prints"] == expected_prints
                                    and not audit["unexpected_axioms"] else "failed")
            record["manifest_unchanged"] = manifest.read_bytes() == original_manifest
            if not record["manifest_unchanged"]:
                record["status"] = "manifest_changed"
            results.append(record)
            for dependency in dependencies:
                folder = packages / dependency["name"]
                if not folder.is_dir():
                    continue
                try:
                    dependency_head = git(folder, "rev-parse", "HEAD").decode().strip()
                except subprocess.CalledProcessError:
                    continue
                if dependency_head == dependency["rev"]:
                    key = (dependency["name"], dependency["url"], dependency["rev"])
                    shared_packages[key] = folder.resolve()
    complete = all(x["status"] == "passed" for x in results)
    return {"status": "passed" if complete else "incomplete",
            "projects": results, "archive_sha256": hashlib.sha256(archive).hexdigest(),
            "extraction": extraction,
            "dependency_cache_reused": dependency_cache is not None,
            "scope": ("Both pinned projects built; selected theorem dependencies printed."
                      if complete else "One or more build or axiom-inspection commands did not pass.")
                     + " Results depend on the mathematical hypotheses, Lean kernel, and imported dependency artifacts."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--require-build", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    parser.add_argument("--build-parent", type=Path,
                        help="Filesystem for isolated builds; defaults to the source's parent directory")
    parser.add_argument("--dependency-cache", type=Path,
                        help="Optional previously downloaded packages, each checked against its pinned revision")
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    receipt = {"schema": "pqsb01-formal-audit-v1", "upstream_commit": UPSTREAM_COMMIT,
               "recorded_at": datetime.now(timezone.utc).isoformat(),
               "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "scan": scan(args.source.resolve())}
    receipt["build"] = (build(args.source.resolve(), args.timeout_seconds, args.build_parent, args.dependency_cache)
                        if args.build or args.require_build else {"status": "not_requested"})
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"scan": receipt["scan"]["status"], "build": receipt["build"]["status"],
                      "receipt": str(args.receipt)}))
    return int(bool(receipt["scan"]["findings"]) or
               (args.require_build and receipt["build"]["status"] != "passed"))


if __name__ == "__main__":
    raise SystemExit(main())
