#!/usr/bin/env python3
"""Exercise the compiled JSON-lines service with five separate local signer processes."""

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
import time


class Client:
    def __init__(self, binary: Path, folder: Path, index: int | None, restart: bool = False,
                 mock: bool = True, minimum_tip: Path | None = None):
        self.folder, self.index = folder, index
        label = "coordinator" if index is None else f"replica-{index}"
        config = "config.json" if index is None else f"signer-{index}.json"
        self.tip_path = minimum_tip if minimum_tip is not None else folder / f"{label}.tip.json"
        args = [str(binary), "--config", str(folder / config), "--journal", str(folder / f"{label}.wal")]
        if mock:
            args.append("--mock-regtest")
        if restart or minimum_tip is not None:
            args += ["--minimum-tip", str(self.tip_path)]
        self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.next_id = 1

    def call(self, action: str, *, expect_error: bool = False, **payload):
        request = {"id": self.next_id, "action": action, **payload}
        self.next_id += 1
        self.process.stdin.write(json.dumps(request, separators=(",", ":")) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"CLI stopped: {self.process.stderr.read()}")
        response = json.loads(line)
        if response.get("ok") is expect_error:
            raise AssertionError(response)
        return response.get("error") if expect_error else response["result"]

    def pin_demo_tips(self):
        """Same-directory pins are test fixtures; deployment pins need separate storage."""
        status = self.call("status")
        self.tip_path.write_text(json.dumps(status["journal_tip"]) + "\n")
        if self.index is not None:
            (self.folder / f"signer-{self.index}.tip.json").write_text(json.dumps(status["signer_tip"]) + "\n")
            config_path = self.folder / f"signer-{self.index}.json"
            config = json.loads(config_path.read_text())
            config["signer"]["minimum_tip_file"] = f"signer-{self.index}.tip.json"
            config_path.write_text(json.dumps(config) + "\n")
        return status

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        error = self.process.stderr.read()
        if self.process.returncode:
            raise RuntimeError(error)


def distribution(values: list[float]):
    values = sorted(values)
    return {name: values[max(0, math.ceil(len(values) * quantile) - 1)] for name, quantile in (("p50_ms", .5), ("p95_ms", .95), ("p99_ms", .99))}


def exercise(binary: Path, folder: Path, rounds: int):
    subprocess.run([str(binary), "--make-regtest-demo", str(folder)], check=True, capture_output=True, text=True)
    coordinator = Client(binary, folder, None)
    replicas = [Client(binary, folder, index) for index in range(5)]
    checks: list[str] = []
    timings: list[dict] = []
    clock = 1_000_000
    total = 0
    try:
        initial = coordinator.call("status")
        assert initial["ordering_config_hash"] != initial["config_hash"]
        assert all(replica.call("status")["ordering_config_hash"] == initial["ordering_config_hash"] for replica in replicas)
        checks.append("full_gate_configuration_is_bound_separately_from_router_hash")
        coordinator.call("pending_ingress", expect_error=True)
        checks.append("unconfigured_ingress_policy_rejected")
        coordinator.call("request_attestation", expect_error=True)
        checks.append("mock_mode_cannot_request_native_attestation")
        for window_ms in (100, 250, 500, 1000, 2000):
            samples = {name: [] for name in ("propose", "five_serial_votes", "six_serial_applies")}
            for _ in range(rounds):
                encoded = coordinator.call("encode_command", command={"event": {"Process": {"now": clock}}, "admin_signature": None, "mark_packet": None}, logical_time_us=clock)["command"]
                commands = {"commands": [encoded]}
                started = time.perf_counter()
                response = coordinator.call("propose", commands=commands, window=[clock, clock + window_ms * 1000])
                proposal = response["proposal"]
                samples["propose"].append((time.perf_counter() - started) * 1000)
                started = time.perf_counter()
                votes = [replica.call("vote", proposal=proposal, commands=commands)["vote"] for replica in replicas]
                samples["five_serial_votes"].append((time.perf_counter() - started) * 1000)
                certificate = {"proposal": response["digest"], "votes": votes[:4]}
                if total == 0:
                    duplicate = {**certificate, "votes": [votes[0], votes[0], votes[1], votes[2]]}
                    coordinator.call("apply", proposal=proposal, commands=commands, certificate=duplicate, expect_error=True)
                    checks.append("duplicate_voter_rejected")
                    coordinator.call("apply", proposal=proposal, commands=commands, certificate={**certificate, "votes": votes[:3]}, expect_error=True)
                    checks.append("minority_certificate_rejected")
                    changed = json.loads(json.dumps(proposal))
                    changed["context"]["parent"] = [9] * 32
                    replicas[0].call("vote", proposal=changed, commands=commands, expect_error=True)
                    checks.append("vote_requires_matching_local_replay")
                started = time.perf_counter()
                applied = [client.call("apply", proposal=proposal, commands=commands, certificate=certificate) for client in [coordinator, *replicas]]
                samples["six_serial_applies"].append((time.perf_counter() - started) * 1000)
                assert all(receipt["journal_tip"] == applied[0]["journal_tip"] for receipt in applied)
                total += 1
                clock += window_ms * 1000
            timings.append({"logical_window_ms": window_ms, "rounds": rounds,
                            **{name: distribution(values) for name, values in samples.items()}})
        checks.append("six_replicas_have_identical_journal_tips")
        status = replicas[0].pin_demo_tips()
        replicas[0].close()
        replicas[0] = Client(binary, folder, 0, restart=True)
        restored = replicas[0].call("status")
        assert restored["journal_tip"] == status["journal_tip"]
        assert restored["signer_tip"] == status["signer_tip"]
        assert restored["gate"]["next_ballot"] == total + 1
        checks.append("pinned_router_and_signer_restart")
        coordinator.call("freeze", reason="private CLI failure drill")
        coordinator.call("propose", commands=commands, window=[proposal["window_start_us"], proposal["window_end_us"]], expect_error=True)
        checks.append("frozen_gate_rejects_new_proposal")
        return {"schema": "shz-char-cli-demo-receipt/v1", "checked_at_utc": datetime.now(timezone.utc).isoformat(),
                "mode": "mock_regtest", "native_char_executed": False, "application_signers": 5,
                "router_processes": 6, "ordered_batches": total, "checks": checks, "timings": timings,
                "success": True, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "scope": "Local subprocess replay of Process clock commands with real BIP340 application votes and fsync. Serial local timings exclude native quorum, network delay, matching and settlement. Demo keys are public and pins use test-local storage."}
    finally:
        coordinator.close()
        for replica in replicas:
            replica.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "receipts/cli-demo.json")
    args = parser.parse_args()
    if not 1 <= args.rounds <= 1000:
        parser.error("rounds must be in 1..1000")
    with tempfile.TemporaryDirectory(prefix="shz-char-cli-") as directory:
        stable_binary = Path(directory) / "shz-char-router"
        shutil.copyfile(args.binary.resolve(), stable_binary)
        stable_binary.chmod(0o500)
        receipt = exercise(stable_binary, Path(directory) / "demo", args.rounds)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"success": True, "ordered_batches": receipt["ordered_batches"], "checks": len(receipt["checks"]), "receipt": str(args.output)}))


if __name__ == "__main__":
    main()
