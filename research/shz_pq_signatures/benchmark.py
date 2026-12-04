#!/usr/bin/env python3
"""Measure native authorization operations in separate CPU processes."""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import psutil

from custody_regtest import measure_custody
from hash_dlc_benchmark import measure_hash_dlc
from oracle_benchmark import qualify as qualify_oracle
from pq_channel_regtest import scenario as channel_scenario
from reserve_regtest import qualify as qualify_reserve


def capture(command, env=None):
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(command, stdout=output, env=env)
        peak = 0
        try:
            watcher = psutil.Process(process.pid)
            while process.poll() is None:
                memory = watcher.memory_info()
                peak = max(peak, getattr(memory, "peak_wset", memory.rss))
                time.sleep(0.002)
        except psutil.NoSuchProcess:
            pass
        if process.wait():
            output.seek(0)
            raise RuntimeError(f"benchmark failed: {output.read().decode(errors='replace')}")
        output.seek(0)
        return output.read(), peak or None


def summarize(record, name, operations, samples, peak):
    record["peak_rss_bytes_observed"] = peak
    for operation in operations:
        values = record[operation]
        if len(values) != samples or min(values) <= 0:
            raise RuntimeError(f"invalid timings for {name} {operation}")
        record[f"{operation}_median"] = statistics.median(values)
        record[f"{operation}_ops_per_second"] = 1e9 * samples / sum(values)
    return record


def measure(binary, algorithm, samples):
    output, peak = capture([binary, algorithm, str(samples)])
    operations = ("keygen_ns", "sign_and_encode_ns", "decode_and_verify_ns")
    return summarize(json.loads(output), algorithm, operations, samples, peak)


def measure_orders(binary, profile):
    env = dict(os.environ, SHZ_PQ_ADMISSION_PROFILE=profile)
    command = [binary, "--ignored", "--exact", "pq_orders::measure_durable_order_admission",
               "--nocapture", "--test-threads=1"]
    output, peak = capture(command, env)
    marker = b"SHZ_PQ_ADMISSION "
    line, = (line.partition(marker)[2] for line in output.splitlines() if marker in line)
    record = json.loads(line)
    if record["profile"] != profile or record["samples"] != 2 * record["matched_rounds"]:
        raise RuntimeError(f"unexpected coverage for {profile}")
    return summarize(record, profile, ("admission_ns", "execution_ns"), record["samples"], peak)


def measure_order_amortization(binary, samples):
    output, peak = capture([binary, str(samples)])
    result = json.loads(output)
    if len(result["samples"]) != samples or any(
        [row["orders"] for row in trial["merkle_batches"]] != [1, 8, 32, 256]
        or [row["profile"] for row in trial["sessions"]] != ["SlhDsaShake128f", "SlhDsaShake128s"]
        for trial in result["samples"]
    ):
        raise RuntimeError("unexpected order authorization benchmark coverage")
    result["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    result["peak_rss_bytes_observed"] = peak
    return result


def measure_shrincs(binary, samples):
    with tempfile.TemporaryDirectory(prefix="shz-shrincs-reservations-") as tmp:
        primary, secondary = Path(tmp) / "primary", Path(tmp) / "secondary"
        primary.mkdir()
        secondary.mkdir()
        output, peak = capture([binary, primary, secondary, str(samples)])
    result = json.loads(output)
    trials = result["samples"]
    if len(trials) != samples or any(
        [row["slot"] for row in trial["stateful"]] != list(range(result["stateful_budget"]))
        or trial["exhausted_stateless"]["signature_bytes"] != 5777
        or trial["seed_backup_stateless"]["signature_bytes"] != 5777
        for trial in trials
    ):
        raise RuntimeError("unexpected SHRINCS lifecycle benchmark coverage")
    result["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    result["peak_rss_bytes_observed"] = peak
    result["replica_environment"] = "two synthetic files on the same test filesystem"
    for phase, rows in {
        "stateful": [row for trial in trials for row in trial["stateful"]],
        "exhausted_stateless": [trial["exhausted_stateless"] for trial in trials],
        "seed_backup_stateless": [trial["seed_backup_stateless"] for trial in trials],
    }.items():
        summary = {name: [row[name] for row in rows] for name in ("sign_and_encode_ns", "decode_and_verify_ns")}
        result[f"{phase}_summary"] = summarize(summary, phase, tuple(summary), len(rows), peak)
    return result


def measure_shrimps(binary, samples):
    with tempfile.TemporaryDirectory(prefix="shz-shrimps-devices-") as tmp:
        output, peak = capture([binary, "bench", tmp, str(samples)])
    result = json.loads(output)
    rows = result["trials"]
    expected = [("compact", 2564), ("compact", 2564), ("fallback", 4052)]
    if len(rows) != samples or any(
        [(op["mode"], op["signature_bytes"]) for op in row["operations"]] != expected
        for row in rows
    ):
        raise RuntimeError("unexpected SHRIMPS device benchmark coverage")
    result["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    result["peak_rss_bytes_observed"] = peak
    result["replica_environment"] = "synthetic device state and issuer replicas on one filesystem"
    for mode, size in (("compact", 2564), ("fallback", 4052)):
        group = [op for row in rows for op in row["operations"] if op["mode"] == mode]
        timings = {key: [op[key] for op in group] for key in ("sign_ns", "verify_ns")}
        timings["signature_bytes"] = size
        result[mode + "_summary"] = summarize(timings, mode, ("sign_ns", "verify_ns"), len(group), peak)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--lattice", action="store_true")
    parser.add_argument("--shrincs-recovery", type=Path, help="compiled native shrincs_recovery_bench example")
    parser.add_argument("--shrimps-probe", type=Path, help="compiled native Go SHRIMPS probe")
    parser.add_argument("--order-test", type=Path, help="compiled hft06_tiered_durable test binary")
    parser.add_argument("--order-amortization", type=Path, help="compiled order_amortization_bench example")
    parser.add_argument("--oracle-member", type=Path, help="compiled shz-pq-oracle-member binary")
    parser.add_argument("--oracle-relay", type=Path, help="compiled shz-pq-oracle-relay binary")
    parser.add_argument("--reserve-core", type=Path, help="pinned experimental bitcoind binary")
    parser.add_argument("--reserve-fixture", type=Path, help="compiled pq_reserve_fixture example")
    parser.add_argument("--hash-dlc-fixture", type=Path, help="compiled hash_dlc_lab example")
    parser.add_argument("--channel-core", type=Path, help="pinned experimental bitcoind binary")
    parser.add_argument("--channel-fixture", type=Path, help="compiled pq_channel_lab example")
    parser.add_argument("--custody-core", type=Path, help="stock bitcoind for the strict-regtest experiment")
    parser.add_argument("--custody-source", type=Path, help="clean checkout of the pinned Fireblocks source")
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    if (args.oracle_member is None) != (args.oracle_relay is None):
        parser.error("--oracle-member and --oracle-relay must be supplied together")
    if (args.reserve_core is None) != (args.reserve_fixture is None):
        parser.error("--reserve-core and --reserve-fixture must be supplied together")
    if (args.channel_core is None) != (args.channel_fixture is None):
        parser.error("--channel-core and --channel-fixture must be supplied together")
    if (args.custody_core is None) != (args.custody_source is None):
        parser.error("--custody-core and --custody-source must be supplied together")
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve(strict=True)
    algorithms = ["bip340", "slh-dsa-shake-128s", "slh-dsa-shake-128f",
                  "slh-dsa-shake-192s", "slh-dsa-shake-256s"]
    if args.lattice:
        algorithms += ["ml-dsa-44", "ml-dsa-65"]
    report = {
        "platform": platform.platform(),
        "processor": platform.processor(),
        "logical_cpus": os.cpu_count(),
        "backend": "native CPU",
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "memory_scope": "sampled resident bytes, using OS high-water mark where available",
        "peak_vram_bytes": None,
        "cases": [measure(binary, algorithm, args.samples) for algorithm in algorithms],
    }
    if args.shrincs_recovery:
        report["shrincs_recovery"] = measure_shrincs(args.shrincs_recovery.resolve(strict=True), args.samples)
    if args.order_amortization:
        report["order_amortization"] = measure_order_amortization(
            args.order_amortization.resolve(strict=True), args.samples
        )
    if args.shrimps_probe:
        report["shrimps_devices"] = measure_shrimps(args.shrimps_probe.resolve(strict=True), args.samples)
    if args.order_test:
        orders = args.order_test.resolve(strict=True)
        report["order_admission"] = {
            "binary_sha256": hashlib.sha256(orders.read_bytes()).hexdigest(),
            "engine": "durable HFT-06, matched synthetic perpetuals",
            "cases": [measure_orders(orders, profile) for profile in ("legacy", "hybrid")],
        }
    if args.oracle_member:
        with tempfile.TemporaryDirectory(prefix="shz-oracle-quorum-") as directory:
            report["oracle_quorum"] = qualify_oracle(
                Path(directory), args.oracle_member.resolve(strict=True),
                args.oracle_relay.resolve(strict=True), args.samples,
            )
    if args.reserve_core:
        report["reserve_regtest"] = qualify_reserve(
            args.reserve_core.resolve(strict=True), args.reserve_fixture.resolve(strict=True),
        )
    if args.hash_dlc_fixture:
        report["hash_dlc"] = measure_hash_dlc(args.hash_dlc_fixture)
    if args.channel_core:
        report["pq_channel_regtest"] = qualify_reserve(
            args.channel_core.resolve(strict=True), args.channel_fixture.resolve(strict=True),
            scenario=channel_scenario,
        )
    if args.custody_core:
        report["current_custody"] = measure_custody(args.custody_core, args.custody_source)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
