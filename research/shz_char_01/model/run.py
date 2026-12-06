#!/usr/bin/env python3
"""Run finite quorum enumeration and the deterministic abstract failure model."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import platform
import time
import unittest

from test_reference import SafetyModelTests, enumerate_quorums


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("receipt.json"))
    args = parser.parse_args()
    started = time.perf_counter()
    counts = enumerate_quorums()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SafetyModelTests)
    names = [test.id() for test in suite]
    output = io.StringIO()
    result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    here = Path(__file__).resolve().parent
    receipt = {
        "schema": "shz-char-finite-model-receipt/v1",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "source_sha256": {name: hashlib.sha256((here / name).read_bytes()).hexdigest()
                          for name in ("reference.py", "test_reference.py", "run.py")},
        "quorum_enumeration": counts,
        "tests_run": result.testsRun,
        "tests": names,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "success": result.wasSuccessful(),
        "elapsed_seconds": time.perf_counter() - started,
        "scope": "Abstract arithmetic and application transition model. Signature flags are assumptions. This does not execute native Char, Rust, network faults, Bitcoin regtest, or real storage crashes.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(output.getvalue(), end="")
    print(json.dumps(counts, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
