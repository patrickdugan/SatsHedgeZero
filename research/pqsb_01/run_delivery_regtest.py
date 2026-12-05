#!/usr/bin/env python3
"""Exercise exact-byte delivery, reorg recovery and reserve rollover on regtest."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest
from nonce_reference import search
from pinned_source import sha256, snapshot
from reserve_delivery import DeliveryStore
from run_custody_regtest import key_identity, validate_adapter
from run_reference import free_port


def save_test_secret(path: Path, value: dict) -> None:
    """Persist an ephemeral regtest secret for reopen tests; never put it in receipts."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(value, handle)
        handle.flush()
        os.fsync(handle.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class LostReply:
    """Forward the real send, then emulate a broken connection before its response."""
    def __init__(self, node):
        self.node, self.accepted_txid, self.sends = node, None, 0

    def call(self, method, *params):
        result = self.node.call(method, *params)
        if method == "sendrawtransaction":
            self.sends += 1
            self.accepted_txid = result
            raise TimeoutError("regtest fault injection: reply lost after Core accepted the bytes")
        return result


def run(args) -> dict:
    result = {
        "schema": "pqsb01-delivery-regtest-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "passed": False, "network": "private_regtest", "mainnet_actions": False,
        "gpu_executed": False, "level": 64,
        "scope": "Real signatures and Core RPC; one send response is deliberately lost. "
                 "Temporary plaintext test keys exercise reopening, not production key protection.",
        "source_sha256": {name: sha256(Path(__file__).with_name(name)) for name in
            ("run_delivery_regtest.py", "reserve_delivery.py", "custody.py",
             "run_custody_regtest.py", "nonce_reference.py", "pinned_source.py")},
    }
    with snapshot(args.source) as (_app, provenance):
        result["upstream"] = provenance
        from qsb2 import check, p2wsh_pins as pins
        from qsb2.tx import Input, Tx, parse_tx, p2wsh_address
        check.VERIFIER = str(args.verifier.resolve(strict=True))
        check.bitcoind = lambda: str(args.bitcoind.resolve(strict=True))
        result["binaries"] = {"verifier": sha256(args.verifier), "bitcoind": sha256(args.bitcoind)}
        node = check.Node(port=free_port(), extra=("-connect=0", "-dnsseed=0", "-discover=0"))
        try:
            if node.call("getblockchaininfo")["chain"] != "regtest":
                raise CustodyError("private regtest required")
            result["core"] = {"version": node.call("getnetworkinfo")["subversion"],
                              "connections": node.call("getnetworkinfo")["connections"]}
            if result["core"]["connections"]:
                raise CustodyError("isolated regtest required")
            genesis = node.call("getblockhash", 0)
            with tempfile.TemporaryDirectory(prefix="pqsb-delivery-real-") as temp:
                folder = Path(temp)
                locks = [pins.PinLock.level(64) for _ in range(3)]
                identities = [key_identity(lock) for lock in locks]
                if len(set(identities)) != len(identities):
                    raise CustodyError("rollovers require distinct one-time pools")
                for i, lock in enumerate(locks):
                    save_test_secret(folder / f"test-key-{i}.json", pins.to_json(lock, "regtest"))
                scripts = [b"\x00\x20" + hashlib.sha256(lock.script).digest() for lock in locks]
                fundid = node.call("sendtoaddress", p2wsh_address("regtest", locks[0].script), 0.001)
                funding = parse_tx(bytes.fromhex(node.call("gettransaction", fundid)["hex"]))
                vout = next(i for i, (_, spk) in enumerate(funding.outputs) if spk == scripts[0])
                amount = funding.outputs[vout][0]
                node.call("generatetoaddress", 1, node.addr)
                fence = IndependentFence.create(folder / "independent" / "fence.sqlite")
                calls = [0, 0]
                validations, searches = [], []

                def prepare(i: int, parentid: str, parentvout: int, value: int,
                            outputs: list[tuple[int, bytes]]):
                    # Read saved bytes on each preparation; the second reserve survives object loss.
                    lock = pins.from_json(json.loads((folder / f"test-key-{i}.json").read_text()))
                    if key_identity(lock) != identities[i]:
                        raise CustodyError("restored secret pool changed identity")
                    binding = VaultBinding(identities[i], parentid, parentvout,
                        hashlib.sha256(lock.script).hexdigest(), genesis,
                        digest(b"SHZ/PQSB01/DeliveryRegtest/v1"))
                    vault = VaultStore.create(folder / f"vault-{i}.sqlite", fence, binding)
                    tx = Tx(2, 0)
                    tx.inputs.append(Input(parentid, parentvout, sequence=0xfffffffd))
                    tx.outputs = outputs
                    template = tx.serialize(False)

                    def sign(plan):
                        calls[i] += 1
                        if not fence.status(binding)["claimed"]:
                            raise AssertionError("signer called before one-use claim")
                        candidate = parse_tx(plan)
                        selected, timing = search(lock, candidate, value,
                            max_trials=args.max_trials, timeout_seconds=args.timeout_seconds)
                        searches.append(timing)
                        if selected is None:
                            raise CustodyError("bounded search exhausted; key remains reserved")
                        candidate.inputs[0].witness = lock.witness(candidate, value, selected)
                        return candidate.serialize()

                    def validate(plan, raw):
                        validations.append(validate_adapter(lock, template, plan, raw, binding, value, scripts[i]))
                        return True

                    vault.generate_once(template, sign, validate)
                    raw = vault.release("broadcaster")
                    txid = parse_tx(raw).txid()
                    queue = DeliveryStore.create(folder / f"delivery-{i}.sqlite", vault, expected_txid=txid)
                    return vault, queue, binding, raw, txid

                # This conventional key controls only the fee reserve; the main reserve remains PQSB.
                anchor_address = node.call("getnewaddress")
                anchor_script = node.spk(anchor_address)
                vault, queue, binding, parent, parentid = prepare(0, fundid, vout, amount,
                    [(amount - 10_000, scripts[1]), (8_000, anchor_script)])
                ambiguous = LostReply(node)
                try:
                    queue.broadcast(ambiguous)
                except (CustodyError, TimeoutError, RuntimeError):
                    pass
                unknown = queue.status()
                if ambiguous.accepted_txid != parentid or unknown["state"] != "unknown":
                    raise AssertionError("lost reply did not leave a recoverable unknown delivery")
                reopened_vault = VaultStore(folder / "vault-0.sqlite",
                    IndependentFence(folder / "independent" / "fence.sqlite"), binding)
                queue = DeliveryStore(folder / "delivery-0.sqlite", reopened_vault)
                found = queue.reconcile(node)
                if found["state"] != "mempool":
                    raise AssertionError("restart did not find the accepted parent in the mempool")

                # A separate child raises the package fee with the exact same PQSB parent.
                child_to = node.call("getnewaddress")
                unsigned = node.call("createrawtransaction", [{"txid": parentid, "vout": 1}],
                                     {child_to: 0.00002})
                signed = node.call("signrawtransactionwithwallet", unsigned,
                    [{"txid": parentid, "vout": 1, "scriptPubKey": anchor_script.hex(), "amount": 0.00008}])
                if not signed["complete"]:
                    raise AssertionError("fee child did not sign")
                child_verdict = node.call("testmempoolaccept", [signed["hex"]])[0]
                if not child_verdict["allowed"]:
                    raise AssertionError("fee child failed node policy")
                childid = node.call("sendrawtransaction", signed["hex"])
                child = parse_tx(bytes.fromhex(signed["hex"]))
                parent_vsize = parse_tx(parent).vsize()
                package_rate = 8_000_000 // (parent_vsize + child.vsize())
                if package_rate < 5000:
                    raise AssertionError("fee child missed the 5 sat/vB package target")
                original_block = node.call("generatetoaddress", 1, node.addr)[0]
                original_height = node.call("getblockcount")
                confirmed = queue.reconcile(node)
                if confirmed["state"] != "confirmed":
                    raise AssertionError("delivery did not observe its confirmation")

                # Replace the tip with an empty block at exactly the same height.
                node.call("invalidateblock", original_block)
                replacement = node.call("generateblock", node.addr, [])
                replacement_block = replacement["hash"]
                if node.call("getblockcount") != original_height or replacement_block == original_block:
                    raise AssertionError("reorg fixture failed to replace an equal-height tip")
                detached = queue.reconcile(node)
                if detached["state"] == "confirmed":
                    raise AssertionError("stale confirmation survived a same-height reorg")
                identical = reopened_vault.release("broadcaster") == parent
                if not identical or not fence.status(binding)["claimed"] or calls[0] != 1:
                    raise AssertionError("reorg changed the one-use signing decision")
                queue.broadcast(node)
                node.call("generatetoaddress", 1, node.addr)
                reconfirmed = queue.reconcile(node)
                if reconfirmed["state"] != "confirmed":
                    raise AssertionError("original parent did not confirm again")

                # A fresh pool, restored from its private test file, signs the next reserve spend.
                locks.clear()
                second_vault, second_queue, second_binding, second_raw, secondid = prepare(
                    1, parentid, 0, amount - 10_000, [(amount - 12_000, scripts[2])])
                second_queue.broadcast(node)
                node.call("generatetoaddress", 1, node.addr)
                second_status = second_queue.reconcile(node)
                next_coin = node.call("gettxout", secondid, 0)
                second_fence = fence.status(second_binding)
                result.update({"signer_calls_per_pool": calls, "searches": searches,
                    "adapter_validations": validations,
                    "lost_reply": {"real_sends": ambiguous.sends, "state_after_timeout": unknown["state"],
                                   "state_after_reopen": found["state"]},
                    "parent_txid": parentid, "parent_artifact_sha256": digest(parent),
                    "same_height_reorg": {"height": original_height, "old_block": original_block,
                        "replacement_block": replacement_block, "detached_state": detached["state"],
                        "identical_parent_bytes": identical, "reconfirmed": reconfirmed["state"]},
                    "cpfp": {"child_txid": childid, "parent_vbytes": parent_vsize,
                        "child_vbytes": child.vsize(), "parent_fee_sats": 2000, "child_fee_sats": 6000,
                        "package_sats_per_kvb_floor": package_rate, "mempool_accepted": child_verdict["allowed"],
                        "parent_replaced": False, "conventional_fee_output_sats": 8000},
                    "second_rollover": {"txid": secondid, "state": second_status["state"],
                        "funded_sats": round(next_coin["value"] * 100_000_000),
                        "funded_script_matches_fresh_pool": next_coin["scriptPubKey"]["hex"] == scripts[2].hex(),
                        "secret_restored_from_private_file": True, "new_key_claimed": second_fence["claimed"]},
                    "final_parent_delivery": queue.status(), "final_second_delivery": second_queue.status(),
                    "test_secret_modes": [oct((folder / f"test-key-{i}.json").stat().st_mode & 0o777) for i in range(3)],
                    "private_keys_in_receipt": False})
                result["passed"] = (calls == [1, 1] and second_status["state"] == "confirmed"
                    and result["second_rollover"]["funded_sats"] == amount - 12_000
                    and result["second_rollover"]["funded_script_matches_fresh_pool"]
                    and all(mode == "0o600" for mode in result["test_secret_modes"]))
        finally:
            node.stop()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bitcoind", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--max-trials", type=int, default=2_000_000)
    parser.add_argument("--timeout-seconds", type=float, default=120)
    args = parser.parse_args()
    if args.max_trials < 1 or args.timeout_seconds <= 0:
        parser.error("positive search budgets required")
    result = run(args)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"passed": result["passed"], "receipt": str(args.receipt),
                      "signer_calls_per_pool": result["signer_calls_per_pool"]}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
