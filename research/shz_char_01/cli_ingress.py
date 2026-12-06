#!/usr/bin/env python3
"""Exercise gateway cut admission through six real JSON-lines CLI processes."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from cli_demo import Client


def exercise(binary: Path, generator: Path, folder: Path):
    subprocess.run([str(binary), "--make-regtest-demo", str(folder)], check=True, capture_output=True, text=True, timeout=15)
    generated = subprocess.run([str(generator), str(folder / "config.json")], check=True, capture_output=True, text=True, timeout=15)
    fixture = json.loads(generated.stdout)
    for name in ["config.json", *(f"signer-{index}.json" for index in range(5))]:
        path = folder / name
        config = json.loads(path.read_text())
        config["gate"]["ingress_policy"] = fixture["policy"]
        path.write_text(json.dumps(config) + "\n")
    coordinator = Client(binary, folder, None)
    replicas = [Client(binary, folder, index) for index in range(5)]
    checks = []
    certificates = []
    def certify(command, now):
        commands = {"commands": [command]}
        prepared = coordinator.call("propose", commands=commands, window=[now, now + 1])
        votes = [replica.call("vote", commands=commands, proposal=prepared["proposal"])["vote"] for replica in replicas]
        certificate = {"proposal": prepared["digest"], "votes": votes[:4]}
        receipts = [client.call("apply", commands=commands, proposal=prepared["proposal"], certificate=certificate)
                    for client in [coordinator, *replicas]]
        assert all(receipt["journal_tip"] == receipts[0]["journal_tip"] for receipt in receipts)
        certificates.append({"proposal": prepared["proposal"], "certificate": certificate,
                             "outcomes": receipts[0]["receipt"]["outcomes"]})
        return receipts[0]["receipt"]
    try:
        candidates = fixture["candidates"]
        now = fixture["cutoff_us"]
        for authenticated, candidate in zip(fixture["authenticated_commands"], candidates):
            result = coordinator.call("ingress_payload", command=authenticated)
            assert result["payload"] == candidate["payload"]
            assert result["intent"] == candidate["receipts"][0]["intent"]
        checks.append("cli_payload_matches_receipt_bound_signed_submission")
        missing = json.loads(json.dumps(candidates))
        missing[0]["receipts"].pop()
        coordinator.call("ingress_cut", candidates=missing, cutoff_us=now, expect_error=True)
        checks.append("missing_gateway_threshold_rejected")
        invalid = json.loads(json.dumps(candidates))
        invalid[0]["receipts"][0]["signature"]["s"][0] ^= 1
        coordinator.call("ingress_cut", candidates=invalid, cutoff_us=now, expect_error=True)
        checks.append("invalid_gateway_signature_rejected")
        first = coordinator.call("ingress_command", payload=candidates[0]["payload"], logical_time_us=now + 1)["command"]
        coordinator.call("propose", commands={"commands": [first]}, window=[now + 1, now + 2], expect_error=True)
        checks.append("unadmitted_submission_rejected")
        cut = coordinator.call("ingress_cut", candidates=list(reversed(candidates)), cutoff_us=now)
        assert cut["cut"]["intents"][0]["intent"] == candidates[0]["receipts"][0]["intent"]
        assert certify(cut["command"], now)["outcomes"][0]["accepted"] is True
        expected = coordinator.call("pending_ingress")["pending"]
        assert len(expected) == 2 and expected[0]["payload"] == candidates[0]["payload"]
        assert all(replica.call("pending_ingress")["pending"] == expected for replica in replicas)
        checks.append("certified_cut_created_identical_ordered_payload_queues")
        replicas[0].pin_demo_tips()
        replicas[0].close()
        replicas[0] = Client(binary, folder, 0, restart=True)
        assert replicas[0].call("pending_ingress")["pending"] == expected
        checks.append("pinned_restart_retained_pending_payload_queue")
        later = coordinator.call("ingress_command", payload=candidates[1]["payload"], logical_time_us=now + 1)["command"]
        coordinator.call("propose", commands={"commands": [later]}, window=[now + 1, now + 2], expect_error=True)
        checks.append("later_payload_cannot_overtake_admitted_head")
        for index, candidate in enumerate(candidates):
            time_us = now + index + 1
            command = coordinator.call("ingress_command", payload=candidate["payload"], logical_time_us=time_us)["command"]
            receipt = certify(command, time_us)
            assert receipt["outcomes"][0]["accepted"] is False
            assert len(coordinator.call("pending_ingress")["pending"]) == 1 - index
        checks.append("ordered_admission_preserved_trader_allocation_rejections")
        assert all(replica.call("pending_ingress")["pending"] == [] for replica in replicas)
        checks.append("all_six_replicas_drained_the_same_queue")
        return {"schema": "shz-char-cli-ingress-receipt/v1", "success": True,
                "checked_at_utc": datetime.now(timezone.utc).isoformat(), "mode": "mock_regtest",
                "native_char_executed": False, "router_processes": 6, "application_signers": 5,
                "gateways": 2, "gateway_receipts_per_intent": 2, "admitted_intents": 2,
                "ordered_batches": 3, "checks": checks, "certificates": certificates,
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "fixture_generator_sha256": hashlib.sha256(generator.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "scope": "Six local mock-native CLI replicas, genuine BIP340 gateway/application/trader signatures, certified cut, pinned queue restart and ordered draining. Signed trader fixtures use an unallocated channel and retain deterministic business rejections. Funded matching and native Char are exercised separately."}
    finally:
        coordinator.close()
        for replica in replicas:
            replica.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--fixture-generator", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "receipts/cli-ingress.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="shz-char-ingress-cli-") as temporary:
        paths = []
        for name, original in (("router", args.binary), ("fixture", args.fixture_generator)):
            stable = Path(temporary) / name
            shutil.copyfile(original.resolve(), stable)
            stable.chmod(0o500)
            paths.append(stable)
        receipt = exercise(*paths, Path(temporary) / "demo")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"success": True, "checks": len(receipt["checks"]), "ordered_batches": 3, "receipt": str(args.output)}))


if __name__ == "__main__":
    main()
