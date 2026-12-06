#!/usr/bin/env python3
"""Run and independently check the bounded Rust latency experiment."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import shutil
import subprocess
import tempfile


def check_distribution(values: list[float], reported: dict):
    ordered = sorted(values)
    assert reported["samples"] == len(ordered)
    for label, quantile in (("p50_ms", .5), ("p95_ms", .95), ("p99_ms", .99)):
        expected = ordered[math.ceil(len(ordered) * quantile) - 1]
        assert abs(expected - reported[label]) < 1e-7, (label, expected, reported[label])
    assert abs(reported["min_ms"] - ordered[0]) < 1e-7
    assert abs(reported["max_ms"] - ordered[-1]) < 1e-7


def validate(receipt: dict, samples: int):
    assert receipt["success"] is True and receipt["native_char_executed"] is False
    assert receipt["total_measured_samples"] == samples * 20
    assert len(receipt["rows"]) == 20
    modes = {"single_router", "static_application_quorum", "durable_shadow", "char_gated_mock_native"}
    scenarios = 0
    for window in (100, 250, 500, 1000, 2000):
        arms = [arm for arm in receipt["rows"] if arm["window_ms"] == window]
        assert {arm["mode"] for arm in arms} == modes
        for arm in arms:
            for field in ("trace_commitment", "final_clock_us", "risk_root", "batches_root", "clearing_root"):
                assert arm[field] == arms[0][field]
            values = arm["samples_ms"]
            assert len(values) == samples and all(math.isfinite(value) and value >= 0 for value in values)
            check_distribution(values, arm["measured"])
            assert len(arm["modeled_scenarios"]) == 6
            for scenario in arm["modeled_scenarios"]:
                delay = scenario["one_way_delay_ms"]
                hops = scenario["control_message_hops"]
                tail_hops = scenario["tail_every_20th_sample_extra_hops"]
                assert delay in (10, 25, 100) and tail_hops in (0, 4)
                assert hops == (1 if arm["mode"] in ("single_router", "durable_shadow") else 3)
                modeled = []
                for index, local in enumerate(values):
                    phase = (index * 65537 + 17) % (window * 1000)
                    wait = (window * 1000 - phase) / 1000
                    extra = tail_hops * delay if index % 20 == 19 else 0
                    modeled.append(local + wait + hops * delay + extra)
                check_distribution(modeled, scenario["modeled_ms"])
                scenarios += 1
    return scenarios


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "receipts/local-latency.json")
    args = parser.parse_args()
    if not 100 <= args.samples <= 1000:
        parser.error("samples must be in 100..1000")
    with tempfile.TemporaryDirectory(prefix="shz-char-latency-") as temporary:
        stable = Path(temporary) / "shz_char_latency"
        shutil.copyfile(args.binary.resolve(), stable)
        stable.chmod(0o500)
        raw = Path(temporary) / "receipt.json"
        subprocess.run([str(stable), "--samples", str(args.samples), "--output", str(raw)],
                       check=True, capture_output=True, text=True, timeout=600)
        receipt = json.loads(raw.read_text())
        scenarios = validate(receipt, args.samples)
        receipt["binary_sha256"] = hashlib.sha256(stable.read_bytes()).hexdigest()
    repo = Path(__file__).resolve().parents[2]
    sources = [repo / "bins/shz-char-router/examples/latency.rs", repo / "Cargo.lock"]
    sources += sorted((repo / "crates/shz-char/src").glob("*.rs"))
    sources += sorted((repo / "crates/shz-dex/src/routing").glob("*.rs"))
    receipt.update({"runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "source_sha256": {str(path.relative_to(repo)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources},
                    "source_hash_scope": "Source hashes describe the checkout observed when this receipt was written. The executable hash identifies the exact tested binary; freeze the checkout during build and measurement to bind both observations.",
                    "checked_at_utc": datetime.now(timezone.utc).isoformat(),
                    "independently_checked_measured_distributions": 20,
                    "independently_checked_modeled_distributions": scenarios})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"success": True, "measured_samples": receipt["total_measured_samples"],
                      "checked_modeled_scenarios": scenarios, "receipt": str(args.output),
                      "local_p50_ranges_ms": {
                          mode: [min(row["measured"]["p50_ms"] for row in receipt["rows"] if row["mode"] == mode),
                                 max(row["measured"]["p50_ms"] for row in receipt["rows"] if row["mode"] == mode)]
                          for mode in ("single_router", "static_application_quorum", "durable_shadow", "char_gated_mock_native")}}))


if __name__ == "__main__":
    main()
