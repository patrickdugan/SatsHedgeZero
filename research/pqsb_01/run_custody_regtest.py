#!/usr/bin/env python3
"""Exercise durable one-use custody around a real PQSB spend on private regtest."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest
from nonce_reference import search
from pinned_source import sha256, snapshot
from run_reference import free_port


def key_identity(lock) -> str:
    """Bind the entire one-time commitment pool, independent of order/co-sign key."""
    return digest(b"SHZ/PQSB01/OneTimePool/v1\0" + len(lock.coms).to_bytes(4, "big")
                  + b"".join(sorted(lock.coms)))


def validate_frozen_template(exact_template: bytes, raw: bytes):
    """Require canonical bytes and one appended zero-value 32-byte nonce output."""
    from qsb2.tx import parse_tx
    if type(raw) is not bytes or not 0 < len(raw) <= 4_000_000:
        raise CustodyError("invalid serialized artifact")
    base, actual = parse_tx(exact_template), parse_tx(raw)
    if base.serialize(False) != exact_template or any(x.witness for x in base.inputs):
        raise CustodyError("template must have canonical unsigned serialization")
    if len(base.inputs) != 1 or base.inputs[0].script_sig:
        raise CustodyError("adapter expects one native P2WSH input")
    if actual.serialize() != raw or len(actual.outputs) != len(base.outputs) + 1:
        raise CustodyError("artifact encoding or output count changed")
    value, nonce_script = actual.outputs[-1]
    if value != 0 or len(nonce_script) != 34 or nonce_script[:2] != b"\x6a\x20":
        raise CustodyError("artifact requires its final 32-byte OP_RETURN nonce")
    nonce_output = actual.outputs.pop()
    try:
        if actual.serialize(False) != exact_template:
            raise CustodyError("artifact changed its frozen transaction template")
    finally:
        actual.outputs.append(nonce_output)
    return actual


def validate_adapter(lock, expected_template: bytes, template: bytes, raw: bytes,
                     binding: VaultBinding, funding_amount: int, funding_spk: bytes) -> dict:
    """Check the real signature, binding, exact template and exposed arrangement set."""
    from qsb2 import check, model, p2wsh_pins as pins
    from qsb2.script import hash160
    if template != expected_template:
        raise CustodyError("caller substituted a withdrawal template")
    tx = validate_frozen_template(template, raw)
    inp = tx.inputs[0]
    if ((inp.txid, inp.vout) != (binding.funding_txid, binding.funding_vout)
            or hashlib.sha256(lock.script).hexdigest() != binding.witness_script_sha256
            or key_identity(lock) != binding.key_id
            or funding_spk != b"\x00\x20" + hashlib.sha256(lock.script).digest()):
        raise CustodyError("adapter funding or key binding mismatch")
    if not inp.witness or inp.witness[-1] != lock.script:
        raise CustodyError("artifact supplies a different witness script")
    good, reason, peak = model.run(lock.script, inp.witness[:-1], tx, 0, funding_amount, legacy=False)
    relay_errors = model.p2wsh_relay_rules(inp.witness)
    consensus = check.consensus_output(raw.hex(), funding_spk, funding_amount)
    if not good or consensus is not True or relay_errors:
        raise CustodyError(f"artifact verification failed: {reason}, consensus={consensus}, relay={relay_errors}")
    # Recount using the released values rather than trusting the signer's lock.left.
    committed = {c: i for i, c in enumerate(lock.coms)}
    gates, tags = [], []
    at = 1
    if inp.witness[0][-1:] != b"\x01":
        raise CustodyError("adapter requires SIGHASH_ALL for its co-signature")
    for position in reversed(range(lock.h)):
        if position < lock.k:
            tags.append(committed[hashlib.new("ripemd160", inp.witness[at]).digest()])
            at += 1
        short_sig, _key_a, opening, _key_b, _index = inp.witness[at:at + 5]
        if short_sig[-1:] != b"\x01" or opening[-1:] != b"\x01":
            raise CustodyError("adapter requires SIGHASH_ALL for each puzzle signature")
        gates.append(committed[hash160(opening)])
        at += 5
    if at != len(inp.witness) - 1:
        raise CustodyError("unexpected witness fields")
    arrangements = pins.arrangements(lock.n, lock.h, lock.k, gates, tags)
    if arrangements > lock.cutoff:
        raise CustodyError("released arrangement count exceeds the selected bound")
    fee = funding_amount - sum(value for value, _ in tx.outputs)
    if fee <= 0:
        raise CustodyError("withdrawal plan has no fee")
    return {"model_accepted": good, "consensus_library_accepted": consensus,
            "relay_model_errors": relay_errors, "model_peak_stack": peak,
            "independent_arrangements": arrangements, "arrangement_cutoff": lock.cutoff,
            "template_sha256": digest(template), "artifact_sha256": digest(raw),
            "fee_sats": fee, "vsize": tx.vsize(), "txid": tx.txid(),
            "nonce_bytes": len(tx.outputs[-1][1]) - 2,
            "nonce_output_is_only_unsigned_template_change": True}


def run(args) -> dict:
    receipt = {"schema": "pqsb01-custody-regtest-v1", "created_utc": datetime.now(timezone.utc).isoformat(),
               "passed": False, "network": "private_regtest", "mainnet_actions": False,
               "gpu_executed": False, "cryptographic_signature_generated": True,
               "source_sha256": {name: sha256(Path(__file__).with_name(name)) for name in
                    ["run_custody_regtest.py", "custody.py", "nonce_reference.py", "pinned_source.py"]}}
    with snapshot(args.source) as (_app, provenance):
        receipt["upstream"] = provenance
        from qsb2 import check, p2wsh_pins as pins
        from qsb2.tx import Input, Tx, parse_tx, p2wsh_address
        check.VERIFIER = str(args.verifier.resolve())
        check.bitcoind = lambda: str(args.bitcoind.resolve())
        receipt["consensus_library_sha256"] = sha256(args.verifier)
        receipt["bitcoind_sha256"] = sha256(args.bitcoind)
        node = None
        try:
            node = check.Node(port=free_port(), extra=("-connect=0", "-dnsseed=0", "-discover=0"))
            info = node.call("getblockchaininfo")
            receipt["core"] = {"chain": info["chain"], "version": node.call("getnetworkinfo")["subversion"],
                               "peer_connections": node.call("getnetworkinfo")["connections"]}
            if info["chain"] != "regtest" or receipt["core"]["peer_connections"] != 0:
                raise CustodyError("isolated regtest node required")
            lock, next_lock = pins.PinLock.level(64), pins.PinLock.level(64)
            if key_identity(lock) == key_identity(next_lock):
                raise CustodyError("rollover requires an independent one-time pool")
            funding_id = node.call("sendtoaddress", p2wsh_address("regtest", lock.script), 0.001)
            funding = parse_tx(bytes.fromhex(node.call("gettransaction", funding_id)["hex"]))
            funding_spk = b"\x00\x20" + hashlib.sha256(lock.script).digest()
            vout = next(i for i, (_, script) in enumerate(funding.outputs) if script == funding_spk)
            amount = funding.outputs[vout][0]
            node.call("generatetoaddress", 1, node.addr)
            rollover_spk = b"\x00\x20" + hashlib.sha256(next_lock.script).digest()
            tx = Tx(2, 0)
            tx.inputs.append(Input(funding_id, vout, sequence=0xfffffffd))
            tx.outputs.append((amount - 2000, rollover_spk))
            exact_template = tx.serialize(False)
            binding = VaultBinding(key_identity(lock), funding_id, vout,
                hashlib.sha256(lock.script).hexdigest(), node.call("getblockhash", 0),
                digest(b"SHZ/PQSB01/RegtestCustodyDeployment/v1"))
            with tempfile.TemporaryDirectory(prefix="pqsb-custody-real-") as tmp:
                root = Path(tmp)
                fence = IndependentFence.create(root / "independent" / "fence.sqlite")
                store = VaultStore.create(root / "vault.sqlite", fence, binding)
                signer_calls = 0
                validations = []

                def sign_once(plan):
                    nonlocal signer_calls
                    signer_calls += 1
                    if not fence.status(binding)["claimed"]:
                        raise AssertionError("solver invoked before durable key reservation")
                    candidate = parse_tx(plan)
                    selected, timing = search(lock, candidate, amount,
                                             max_trials=args.max_trials, timeout_seconds=args.timeout_seconds)
                    receipt["search"] = timing
                    if selected is None:
                        raise CustodyError("bounded puzzle search exhausted; reservation remains")
                    candidate.inputs[0].witness = lock.witness(candidate, amount, selected)
                    return candidate.serialize()

                def validate(plan, raw):
                    result = validate_adapter(lock, exact_template, plan, raw, binding, amount, funding_spk)
                    validations.append(result)
                    return True

                artifact_hash = store.generate_once(exact_template, sign_once, validate)
                receipt["reservation_preceded_solver"] = signer_calls == 1
                receipt["adapter"] = validations[-1]
                counterparty_copy = store.release("counterparty")
                receipt["first_exposure_before_broadcast"] = fence.status(binding)["first_audience"] == "counterparty"
                blocked = []
                replacement = parse_tx(exact_template)
                replacement.outputs[0] = (replacement.outputs[0][0] - 1, rollover_spk)
                for name, plan in [("RBF_fee_change", replacement.serialize(False)),
                                   ("same_template_new_search", exact_template)]:
                    try:
                        store.generate_once(plan, sign_once, validate)
                    except CustodyError:
                        blocked.append(name)
                broadcaster_copy = store.release("broadcaster")
                if broadcaster_copy != counterparty_copy:
                    raise AssertionError("disclosure changed cached bytes")
                mempool = node.call("testmempoolaccept", [broadcaster_copy.hex()])[0]
                receipt["mempool"] = mempool
                if not mempool["allowed"]:
                    raise CustodyError("Core rejected custody transaction")
                txid = node.call("sendrawtransaction", broadcaster_copy.hex())
                block = node.call("generatetoaddress", 1, node.addr)[0]
                confirmed = node.call("getrawtransaction", txid, True, block)
                height = node.call("getblockcount")
                store.observe_confirmation(artifact_hash, height)
                reopened = VaultStore(root / "vault.sqlite", IndependentFence(root / "independent" / "fence.sqlite"), binding)
                reopened_copy = reopened.release("broadcaster")
                next_utxo = node.call("gettxout", txid, 0)
                receipt.update({"signer_calls": signer_calls, "adapter_validations": len(validations),
                    "rejected_new_signing": blocked, "counterparty_and_broadcaster_bytes_equal": True,
                    "reopened_store_replays_exact_bytes": reopened_copy == broadcaster_copy,
                    "transaction_hex": broadcaster_copy.hex(), "funding_transaction_hex": funding.serialize().hex(),
                    "confirmation_block": block, "confirmations": confirmed["confirmations"],
                    "final_state": reopened.status(), "independent_fence": fence.status(binding),
                    "rollover": {"fresh_key_id": key_identity(next_lock),
                        "script_sha256": hashlib.sha256(next_lock.script).hexdigest(),
                        "utxo_script_matches": next_utxo["scriptPubKey"]["hex"] == rollover_spk.hex(),
                        "value_sats": round(next_utxo["value"] * 100_000_000),
                        "same_key_reused": False, "second_spend_attempted": False}})
                receipt["passed"] = (confirmed["confirmations"] >= 1 and len(blocked) == 2
                    and signer_calls == 1 and len(validations) == 1 and reopened_copy == broadcaster_copy
                    and receipt["rollover"]["utxo_script_matches"]
                    and receipt["rollover"]["value_sats"] == amount - 2000)
        finally:
            if node:
                node.stop()
    return receipt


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
                      "signer_calls": result["signer_calls"], "confirmations": result["confirmations"]}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
