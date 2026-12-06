#!/usr/bin/env python3
"""Run isolated loopback-netem cells sequentially and retain failed cells."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

WINDOWS = (25, 50, 100, 250, 500)
DELAYS = (10, 25, 100)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("char-source", "bitcoind", "router", "fixture", "receipts"):
        parser.add_argument(f"--{name}", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--batch-rpc-reads", action="store_true")
    parser.add_argument("--follower-local-wake", action="store_true")
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("repetitions must be positive")
    args.receipts.mkdir(parents=True, exist_ok=True)
    cells = []
    for delay in DELAYS:
        for window in WINDOWS:
            for repetition in range(args.repetitions):
                label = f"{window}ms-{delay}ms-{repetition}"
                report = args.receipts / f"{label}.json"
                if report.exists():
                    parser.error(f"receipt already exists: {report}")
                command = [
                    "unshare", "-Urn", "--", "bash", "-eu", "-c",
                    'ip link set lo up; tc qdisc add dev lo root netem delay "$1"; shift; exec "$@"',
                    "netem", f"{delay}ms", sys.executable, str(Path(__file__).with_name("native_windows.py")),
                    "--char-source", str(args.char_source), "--bitcoind", str(args.bitcoind),
                    "--router", str(args.router), "--fixture", str(args.fixture),
                    "--window-ms", str(window), "--output", str(report),
                ]
                if args.batch_rpc_reads:
                    command.append("--batch-rpc-reads")
                if args.follower_local_wake:
                    command.append("--follower-local-wake")
                with (args.receipts / f"{label}.log").open("w") as log:
                    status = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT).returncode
                row = {"window_ms": window, "loopback_packet_delay_ms": delay,
                       "repetition": repetition, "exit_code": status,
                       "batch_rpc_reads": args.batch_rpc_reads,
                       "follower_local_wake": args.follower_local_wake}
                if report.exists():
                    result = json.loads(report.read_text())
                    row.update(receipt=report.name, complete=result["qualified"],
                               ballot_timings_ms=[{k:v for k,v in b.items() if k.endswith("_ms")}
                                                  for b in result["ballots"]],
                               trading=result.get("trading"), failure=result.get("failure"))
                else:
                    row["complete"] = False
                cells.append(row)
                print(json.dumps(row), flush=True)
                (args.receipts / "summary.json").write_text(json.dumps(cells, indent=2) + "\n")
    return 0 if all(cell["complete"] for cell in cells) else 1


if __name__ == "__main__":
    sys.exit(main())
