#!/usr/bin/env python3
"""Apply real native Char evidence through six isolated router CLI processes.

The calling regtest runner owns the node and creates five funded stake anchors.
This helper uses public deterministic application keys from the demo generator,
then selects native mode for every running service. It never selects the mock
evidence path. Its explicit reorg drill affects only the supplied private node.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cli_demo import Client
from qualify_native import Rpc, save


def domain_hash(preimage_hex: str) -> list[int]:
    preimage = bytes.fromhex(preimage_hex)
    if not 1 <= len(preimage) <= 256:
        raise ValueError("domain preimage must contain 1..256 bytes")
    prefix = bytes([len(preimage)]) if len(preimage) < 253 else b"\xfd" + len(preimage).to_bytes(2, "little")
    return list(hashlib.sha256(prefix + preimage).digest()[::-1])


def exercise(binary: Path, folder: Path, rpc: Rpc, address: str, cookie: Path,
             domain: str, anchors: list[str]):
    if len(anchors) != 5 or len(set(anchors)) != 5 or any(len(bytes.fromhex(a)) != 32 for a in anchors):
        raise ValueError("exactly five unique 32-byte anchor identifiers are required")
    chain = rpc.call("getblockchaininfo")
    if chain["chain"] != "regtest":
        raise ValueError("qualification requires private regtest")
    if rpc.call("getdomaininfo", [domain])["next_ballot"] != 0:
        raise ValueError("qualification requires a fresh native domain")
    block_hash = chain["bestblockhash"]
    anchor = {"height": chain["blocks"], "block_hash": list(bytes.fromhex(block_hash))}
    domain_digest = domain_hash(domain)
    subprocess.run([str(binary), "--make-regtest-demo", str(folder)], check=True, capture_output=True, text=True, timeout=15)
    # Scaffold keys are [20;32]..[24;32]. They are public test identities and
    # distinct from the native bond control keys stored in the temporary wallet.
    for label in ["config", *(f"signer-{index}" for index in range(5))]:
        path = folder / f"{label}.json"
        config = json.loads(path.read_text())
        electorate = config["gate"]["electorate"]
        electorate["domain"] = domain_digest
        electorate["anchor"] = anchor
        for index, member in enumerate(electorate["members"]):
            member["anchor"] = list(bytes.fromhex(anchors[index]))
            member["weight"] = 10_000_000
        config["gate"].update(mode="native", first_ballot=0)
        config["native"] = {"address": address, "cookie_file": str(cookie.resolve()),
                            "domain_preimage_hex": domain, "timeout_ms": 60_000}
        if config["signer"]:
            index = int(label.rsplit("-", 1)[1])
            config["signer"]["identity"]["domain"] = domain_digest
            config["signer"]["identity"]["operator_anchor"] = list(bytes.fromhex(anchors[index]))
        path.write_text(json.dumps(config) + "\n")

    clients: list[Client] = []
    trace: list[dict] = []
    checks: list[str] = []
    def call(client: Client, action: str, **payload):
        result = client.call(action, **payload)
        trace.append({"replica": client.index, "action": action,
                      "request": payload, "result": result})
        return result
    try:
        coordinator = Client(binary, folder, None, mock=False)
        clients.append(coordinator)
        replicas = [Client(binary, folder, index, mock=False) for index in range(5)]
        clients.extend(replicas)
        statuses = [call(client, "status") for client in clients]
        assert all(status["gate"]["mode"] == "native" for status in statuses)
        assert all(status["gate"]["next_ballot"] == 0 for status in statuses)
        checks.append("all_six_services_selected_native_mode")
        ordered = []
        parent = [0] * 32
        for ballot in range(2):
            now = 1_000_000 + ballot * 100_000
            command = call(coordinator, "encode_command",
                           command={"event": {"Process": {"now": now}},
                                    "admin_signature": None, "mark_packet": None},
                           logical_time_us=now)["command"]
            commands = {"commands": [command]}
            prepared = call(coordinator, "propose", commands=commands, window=[now, now + 100_000])
            proposal = prepared["proposal"]
            assert proposal["context"]["anchor"] == anchor
            assert proposal["context"]["ballot"] == ballot
            assert proposal["context"]["parent"] == parent
            votes = [call(replica, "vote", proposal=proposal, commands=commands)["vote"] for replica in replicas]
            certificate = {"proposal": prepared["digest"], "votes": votes[:4]}
            if ballot == 0:
                call(coordinator, "apply", proposal=proposal, commands=commands,
                     certificate={**certificate, "votes": votes[:3]}, expect_error=True)
                checks.append("native_mode_rejected_minority_application_certificate")
            published = call(coordinator, "publish", proposal=proposal, commands=commands)
            assert published["published"] is True and published["provisional"] is True
            assert published["attestation_requested"] is True
            # Publish issues exactly one async wake after staging. An additional
            # wake could fill the following native ballot before its app payload.
            deadline = time.monotonic() + 120
            while True:
                resolutions = call(coordinator, "poll", start=ballot, end=ballot)["resolutions"]
                if any("UnsafeSkip" in resolution for resolution in resolutions):
                    raise RuntimeError("native legacy ImpossibleRoll halted qualification")
                decisions = [resolution["Decision"] for resolution in resolutions if "Decision" in resolution]
                if decisions:
                    decision = decisions[0]
                    assert decision["payload"] == prepared["digest"]
                    assert len(decision["proofs"]) >= 4
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("native decision was unresolved after 120 seconds")
                time.sleep(0.1)
            receipts = [call(client, "apply", proposal=proposal, commands=commands, certificate=certificate) for client in clients]
            assert all(receipt["receipt"]["proposal"] == prepared["digest"] for receipt in receipts)
            assert all(receipt["receipt"]["outcomes"][0]["accepted"] is True for receipt in receipts)
            assert all(receipt["journal_tip"] == receipts[0]["journal_tip"] for receipt in receipts)
            parent = prepared["digest"]
            ordered.append({"ballot": ballot, "proposal": proposal, "commands": commands,
                            "certificate": certificate, "native_decision": decision,
                            "accepted_journal_tip": receipts[0]["journal_tip"]})
        checks.extend(["five_durable_application_signers_replayed_both_router_commands",
                       "native_char_resolved_two_consecutive_exact_router_proposal_digests",
                       "both_native_batches_applied_to_six_identical_router_wals"])
        repeated = call(coordinator, "apply", proposal=proposal, commands=commands, certificate=certificate)
        assert repeated["receipt"]["replayed"] is True
        assert repeated["journal_tip"] == receipts[0]["journal_tip"]
        checks.append("native_replay_is_idempotent")
        pinned = replicas[0].pin_demo_tips()
        replicas[0].close()
        restarted = Client(binary, folder, 0, restart=True, mock=False)
        clients[1] = restarted
        replicas[0] = restarted
        restored = call(restarted, "status")
        assert restored["journal_tip"] == pinned["journal_tip"]
        assert restored["signer_tip"] == pinned["signer_tip"]
        assert restored["gate"]["next_ballot"] == 2
        checks.append("native_router_and_signer_reopened_at_independently_supplied_tips")
        # A native historical context disappears. The next consumption check
        # must persist a freeze before another ordered effect can be authorized.
        rpc.call("invalidateblock", [block_hash])
        try:
            call(coordinator, "apply", proposal=proposal, commands=commands,
                 certificate=certificate, expect_error=True)
            frozen = call(coordinator, "status")
            assert frozen["gate"]["frozen"] is not None
            assert frozen["gate"]["next_ballot"] == 2
            assert frozen["gate"]["parent"] == prepared["digest"]
            checks.append("real_bitcoin_reorg_froze_native_consumption_and_preserved_cursor")
        finally:
            rpc.call("reconsiderblock", [block_hash])
        call(coordinator, "propose", commands=commands,
             window=[proposal["window_start_us"], proposal["window_end_us"]], expect_error=True)
        checks.append("canonical_chain_restoration_kept_the_gate_frozen")
        return {"schema": "shz-char-native-router-qualification/v1", "qualified": True,
                "checked_at_utc": datetime.now(timezone.utc).isoformat(),
                "upstream_revision": statuses[0]["upstream_revision"],
                "mode": "native", "mock_evidence_used": False,
                "router_processes": 6, "application_signers": 5,
                "application_certificate_votes": 4, "native_proofs": len(decision["proofs"]),
                "native_stake_total_sats": 50_000_000, "ordered_batches": 2, "batches": ordered,
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "checks": checks, "proposal": proposal, "commands": commands,
                "certificate": certificate, "native_decision": decision,
                "accepted_journal_tip": receipts[0]["journal_tip"], "trace": trace,
                "rpc_evidence": rpc.evidence,
                "scope": "One isolated Char node controls five native bonds. Six local router processes consume two consecutive actual native decisions and four BIP340 application votes per batch. Each Process command advances the router clock. Native signing uses a controlled daily background cadence and one explicit wake per staged payload. Pins are separate test files; this run does not establish operator independence, matching throughput, custody settlement, WAN liveness or production readiness."}
    finally:
        errors = []
        for client in clients:
            try:
                client.close()
            except Exception as error:
                errors.append(type(error).__name__)
        if errors and sys.exc_info()[0] is None:
            raise RuntimeError(f"router cleanup failed: {errors}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("--domain-preimage-hex", required=True)
    parser.add_argument("--anchors", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    host, port = args.rpc.rsplit(":", 1)
    if host != "127.0.0.1":
        parser.error("qualification helper requires the local private regtest runner")
    rpc = Rpc(int(port), args.cookie.resolve())
    anchors = json.loads(args.anchors.read_text())
    with tempfile.TemporaryDirectory(prefix="shz-char-native-router-") as temporary:
        stable_binary = Path(temporary) / "shz-char-router"
        shutil.copyfile(args.binary.resolve(), stable_binary)
        stable_binary.chmod(0o500)
        receipt = exercise(stable_binary, Path(temporary) / "configs", rpc, args.rpc,
                           args.cookie, args.domain_preimage_hex, anchors)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    save(args.output, receipt)
    print(json.dumps({"qualified": True, "checks": len(receipt["checks"]), "output": str(args.output)}))


if __name__ == "__main__":
    main()
