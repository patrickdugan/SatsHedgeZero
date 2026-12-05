#!/usr/bin/env python3
"""Finite replay and Lean audit of the legacy retained-boundary recurrence.

The finite domain is extraction patterns, not arbitrary Script byte strings.
Each Boolean says whether one final variable ROLL extracts a witness item.
Appendix D.3 supplies the map from accepted Script traces to these patterns.
This runner checks the arithmetic independently and records that proof boundary.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys
import time


UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"


@dataclass(frozen=True)
class Outcome:
    accepted: bool
    reason: str
    index_rejection_offset: int | None
    extracted: int
    opening_checks: int


def run_boundary(pattern: tuple[bool, ...], *, index_guard: bool = True,
                 key_guard: bool = True) -> Outcome:
    """Replay integer depths with deliberately permissive cryptographic checks.

    Guarded index fetches must lie below the retained signature. The first
    crossing fetches that signature or its immediate checked neighbor. At the
    final key fetch exactly one extraction supplies the retained DER signature.
    All remaining byte and hash checks are omitted from this abstraction.
    """
    t = len(pattern)
    r = 0
    openings = 0
    for j, extracted_witness in enumerate(pattern):
        offset = t - j - r
        if index_guard and offset <= 0:
            assert offset in (0, -1), "first crossing exceeds a two-step decrease"
            return Outcome(False, "overlong_index", offset, r, openings)
        opening_offset = 2 * t - 1 - 2 * j - r
        if index_guard:
            assert opening_offset > 0
        openings += 1
        r += int(extracted_witness)
    if key_guard and r == 1:
        # t key ROLLs: offsets t-r, t-r-1, ..., 1-r.
        assert (t - r) - (t - 1) == 0
        return Outcome(False, "der_signature_as_public_key", None, r, openings)
    return Outcome(True, "passed_boundary_guards", None, r, openings)


def exhaustive_patterns(max_t: int) -> dict:
    if not 1 <= max_t <= 20:
        raise ValueError("max_t must be in 1..20")
    totals = Counter()
    families = []
    for t in range(1, max_t + 1):
        counts = Counter()
        for pattern in itertools.product((False, True), repeat=t):
            outcome = run_boundary(pattern)
            if outcome.accepted != (not any(pattern)):
                raise AssertionError((pattern, outcome))
            counts[outcome.reason] += 1
            totals[outcome.reason] += 1
            totals["patterns"] += 1
        families.append({"selectors": t, "patterns": 2 ** t, "outcomes": dict(counts)})

    # These controls show that both guard obligations matter in the abstraction.
    without_index = run_boundary((True, True), index_guard=False)
    without_keys = run_boundary((False, False, True), key_guard=False)
    assert without_index.accepted and without_index.extracted == 2
    assert without_keys.accepted and without_keys.extracted == 1
    return {"domain": "all Boolean witness-extraction patterns for t=1..max_t",
            "max_t": max_t, "totals": dict(totals), "families": families,
            "negative_controls": {
                "omit_index_guard": {"pattern": [True, True], **asdict(without_index)},
                "omit_key_guard": {"pattern": [False, False, True], **asdict(without_keys)}},
            "scope": "arithmetic recurrence; no bytecode or arbitrary-witness completeness claim"}


def production_depths(source: Path, research: Path) -> dict:
    loader_path = research / "pinned_source.py"
    if not loader_path.is_file():
        raise ValueError("supply --research with the reviewed research/pqsb_01 directory")
    spec = importlib.util.spec_from_file_location("pqsb01_boundary_pinned_source", loader_path)
    if spec is None or spec.loader is None:
        raise ValueError("cannot load the reviewed pinned-source helper")
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    if loader.PIN != UPSTREAM_COMMIT:
        raise ValueError("pinned-source helper uses a different upstream revision")
    rows = []
    fixed_fetch_checks = 0
    with loader.snapshot(source) as (app, provenance):
        from qsb2.legacy_four import LEVELS, Lock
        source_hash = hashlib.sha256((app / "qsb2/legacy_four.py").read_bytes()).hexdigest()
        for level in sorted(LEVELS):
            lock = Lock.level(level)
            U = 2 * lock.K + sum(lock.Ns)
            slots = []
            for i, t in enumerate(lock.t, start=1):
                previous = sum(lock.t[:i - 1])
                zeta = U + 2 + 3 * (i - 1) - previous
                assert lock.consts[("H", i)] == zeta
                assert zeta >= 274 and t <= 5
                assert zeta + 1 > 2 + t
                assert zeta + 3 > 4 + t
                assert zeta + t + 3 > 2 * t + 4
                for j in range(t):
                    assert lock.consts[("idx", i, j)] == zeta + t - j
                    assert lock.consts[("open", i, j)] == zeta + 2 * t + 1 - 2 * j
                    fixed_fetch_checks += 2
                slots.append({"slot": i, "selectors": t, "zeta": zeta,
                              "fixed_index_depths": [zeta + t - j for j in range(t)],
                              "fixed_opening_depths": [zeta + 2 * t + 1 - 2 * j for j in range(t)]})
            rows.append({"level": level, "slots": slots})
    return {"upstream_commit": UPSTREAM_COMMIT, "legacy_source_sha256": source_hash,
            "source": provenance,
            "source_loader_sha256": hashlib.sha256(loader_path.read_bytes()).hexdigest(),
            "parameter_sets": len(rows), "fixed_fetch_equalities_checked": fixed_fetch_checks,
            "rows": rows, "scope": "generated fixed depths and integer size inequalities"}


def compile_proof(lean: str, proof: Path) -> dict:
    version = subprocess.run([lean, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    if "version 4.36.0," not in version:
        raise ValueError(f"expected Lean 4.36.0: {version}")
    result = subprocess.run([lean, str(proof)], capture_output=True, text=True, timeout=120)
    output = result.stdout + result.stderr
    reports = re.findall(r"'([^']+)' depends on axioms:\s*\[([^\]]*)\]", output)
    unexpected = sorted({x.strip() for _, group in reports for x in group.split(",")
                         if x.strip() not in {"propext", "Quot.sound", "Classical.choice"}})
    passed = result.returncode == 0 and len(reports) == 4 and not unexpected and "warning:" not in output
    receipt = {"status": "passed" if passed else "failed", "version": version,
               "compiler_sha256": hashlib.sha256(Path(lean).read_bytes()).hexdigest(),
               "proof_sha256": hashlib.sha256(proof.read_bytes()).hexdigest(),
               "returncode": result.returncode, "axiom_reports": [
                   {"theorem": name, "axioms": [x.strip() for x in group.split(",")]} for name, group in reports],
               "unexpected_axioms": unexpected, "output": output,
               "scope": "four theorem dependencies; compiler imports use the installed standard library"}
    if not passed:
        raise RuntimeError(json.dumps(receipt))
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--lean", required=True)
    parser.add_argument("--research", type=Path, default=Path(__file__).resolve().parents[2],
                        help="reviewed research/pqsb_01 directory containing pinned_source.py")
    parser.add_argument("--max-t", type=int, default=16)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    receipt = {"schema": "pqsb01.legacy-boundary.v1",
               "recorded_utc": datetime.now(timezone.utc).isoformat(),
               "evidence_origin": "executed in this task",
               "patterns": exhaustive_patterns(args.max_t),
               "production_depths": production_depths(args.source.resolve(), args.research.resolve()),
               "lean": compile_proof(args.lean, Path(__file__).with_name("LegacyBoundary.lean")),
               "full_script_conformance_proved": False,
               "quantum_security_proved": False}
    receipt["elapsed_seconds"] = round(time.monotonic() - started, 6)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"status": "passed", "patterns": receipt["patterns"]["totals"]["patterns"],
                      "fixed_fetch_equalities": receipt["production_depths"]["fixed_fetch_equalities_checked"],
                      "audited_theorems": len(receipt["lean"]["axiom_reports"]),
                      "receipt": str(args.receipt)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
