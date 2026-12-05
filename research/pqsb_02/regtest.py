#!/usr/bin/env python3
"""Synthetic Lightninger settlement into a fresh one-use reserve on private stock regtest."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1] / "pqsb_01"
sys.path.insert(0, str(SOURCE))
from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest, required_child_fee
from nonce_reference import search
from pinned_source import sha256, snapshot
from reserve_manager import Registry
from run_custody_regtest import key_identity, validate_adapter
from run_reference import free_port, mutate_spend

COIN = Decimal(100_000_000)
ARCHIVE = "274d126e3adf810108e3ee8afd91f71db33923d3"


def sats(value):
    exact = Decimal(str(value)) * COIN
    if exact != exact.to_integral_value():
        raise ValueError("nonintegral Core amount")
    return int(exact)


def invoke(args, request, failure=None, mode=None):
    command = [args.lab, args.verifier] + ([mode] if mode else [])
    call = subprocess.run(command, input=json.dumps(request), text=True,
                          capture_output=True, timeout=30)
    if failure:
        if call.returncode != 1 or failure not in call.stderr:
            raise RuntimeError(f"expected {failure}; got {call.returncode}: {call.stderr}")
        return
    call.check_returncode()
    return json.loads(call.stdout)


def rejects(operation, expected):
    try:
        operation()
    except CustodyError as exc:
        if expected in str(exc):
            return
        raise
    raise AssertionError(f"expected custody rejection: {expected}")


def classical_round_trip(node, addr):
    """Baseline P2WPKH ECDSA withdrawal with Core wallet signing and standard relay."""
    source = node.call("getnewaddress", "", "bech32")
    funding = node.call("sendtoaddress", source, 0.001)
    target = node.call("decoderawtransaction", node.call("gettransaction", funding)["hex"])
    vout, = [v["n"] for v in target["vout"] if v["scriptPubKey"].get("address") == source]
    node.call("generatetoaddress", 1, node.addr)
    raw = node.call("createrawtransaction", [{"txid": funding, "vout": vout}], [{addr: 0.00098}])
    signed = node.call("signrawtransactionwithwallet", raw)
    assert signed["complete"]
    verdict, = node.call("testmempoolaccept", [signed["hex"]])
    assert verdict["allowed"]
    txid = node.call("sendrawtransaction", signed["hex"])
    block, = node.call("generatetoaddress", 1, node.addr)
    found = node.call("getrawtransaction", txid, True, block)
    assert found["confirmations"] == 1
    return {"txid": txid, "weight": found["weight"], "vbytes": found["vsize"], "fee_sats": 2_000}


def legacy_archive(args, app, request):
    from qsb2.tx import parse_tx

    root = app / "mainnet"
    prev = parse_tx(bytes.fromhex((root / "legacy-124-1-funding.hex").read_text()))
    raw = bytes.fromhex((root / "legacy-124-1-spend.hex").read_text())
    spend = parse_tx(raw)
    txid = spend.txid()
    [inp] = spend.inputs
    assert prev.txid() == inp.txid and inp.script_sig and not inp.witness
    value, script = prev.outputs[inp.vout]
    inp.script_sig = b""
    fixture = {key: request[key] for key in ("pqsb", "chain", "network_active", "genesis")}
    fixture.update(funding_txid=inp.txid, funding_vout=inp.vout, funding_sats=value,
                   funding_script=script.hex(), template=spend.serialize(False).hex(), artifact=raw.hex())
    result = invoke(args, fixture, mode="--legacy")
    assert result == {"verified": True, "scheme": "pqsb_legacy", "nonstandard": True,
                      "broadcast": False, "hybrid_policy_checked": True}
    mutated = parse_tx(raw)
    mutated.locktime ^= 1
    invoke(args, dict(fixture, artifact=mutated.serialize().hex()), failure="Rejected", mode="--legacy")
    return dict(result, txid=txid, changed_locktime_rejected=True)


def run(args):
    with snapshot(args.source) as (app, provenance), tempfile.TemporaryDirectory(prefix="pqsb02-") as tmp:
        from qsb2 import check, p2wsh_pins as pins
        from qsb2.tx import parse_tx, p2wsh_address

        check.VERIFIER = str(args.verifier)
        check.bitcoind = lambda: str(args.bitcoind)
        node = check.Node(port=free_port(), extra=("-networkactive=0", "-connect=0", "-dnsseed=0", "-discover=0"))
        try:
            network = node.call("getnetworkinfo")
            chain = node.call("getblockchaininfo")["chain"]
            assert chain == "regtest" and network["networkactive"] is False and network["connections"] == 0
            genesis = node.call("getblockhash", 0)
            funded_lock, successor_lock = (pins.PinLock.level(64) for _ in range(2))
            assert set(funded_lock.coms).isdisjoint(successor_lock.coms)
            source_pool, next_pool = map(key_identity, (funded_lock, successor_lock))
            source_addr = p2wsh_address(chain, funded_lock.script)
            source_spk, next_spk = (b"\x00\x20" + hashlib.sha256(lock.script).digest()
                                    for lock in (funded_lock, successor_lock))
            payout_addr = node.call("getnewaddress", "", "bech32")
            funding_id = node.call("sendtoaddress", source_addr, 0.001)
            transaction = parse_tx(bytes.fromhex(node.call("gettransaction", funding_id)["hex"]))
            index, = [i for i, (_, script) in enumerate(transaction.outputs) if script == source_spk]
            node.call("generatetoaddress", 1, node.addr)
            funded = node.call("gettxout", funding_id, index, False)
            assert funded["confirmations"] == 1 and funded["scriptPubKey"]["hex"] == source_spk.hex()
            value = sats(funded["value"])
            request = {"pqsb": {"enabled": True}, "chain": chain,
                       "network_active": network["networkactive"], "genesis": genesis,
                       "height": node.call("getblockcount"), "funding_confirmations": funded["confirmations"],
                       "funding_txid": funding_id,
                       "funding_vout": index, "funding_sats": value, "funding_script": source_spk.hex(),
                       "pool": source_pool, "next_pool": next_pool, "next_script": next_spk.hex(),
                       "payout_script": node.spk(payout_addr).hex(), "parent_fee_sats": 2_500}
            controls = [
                ("disabled_configuration", {"pqsb": {}}, "Disabled"),
                ("unconfirmed_funding", {"funding_confirmations": 0}, "Terms"),
                ("invalid_destination", {"payout_script": "6a"}, "Terms"),
                ("fee_pressure_preflight", {"parent_fee_sats": 500}, "Terms"),
                ("same_pool_rollover", {"next_pool": source_pool}, "Reserve"),
                ("network_enabled", {"network_active": True}, "Network"),
            ]
            for _, changed, expected in controls:
                invoke(args, dict(request, **changed), failure=expected)
            instruction = invoke(args, request)
            assert instruction["classical_oracle_fixture_verified"] and instruction["synthetic_proof_signature_verified"]
            assert instruction["independent_approval_members"] == [0, 1, 3] and not instruction["zk_proof_verified"]
            plan = bytes.fromhex(instruction.pop("template_hex"))
            assert digest(plan) == instruction["template_sha256"]
            root = Path(tmp)
            fence = IndependentFence.create(root / "independent" / "one-use.sqlite")
            registry = Registry.create(root / "ledger", fence)
            binding = VaultBinding(source_pool, funding_id, index, digest(funded_lock.script), genesis, instruction["deployment"])
            vault, _, _ = registry.enroll(binding, value, source_spk)
            rejects(lambda: registry.enroll(binding, value, source_spk), "already enrolled")
            stale = root / "stale.sqlite"
            shutil.copyfile(vault.path, stale)
            signer_calls, measurements, checked = 0, {}, {}

            def sign(template):
                nonlocal signer_calls
                signer_calls += 1
                assert fence.status(binding)["claimed"]
                tx = parse_tx(template)
                selected, metrics = search(funded_lock, tx, value, args.max_trials, args.timeout_seconds)
                measurements.update(metrics)
                if selected is None:
                    raise CustodyError("CPU puzzle budget exhausted; the reserve remains claimed")
                start = time.perf_counter()
                tx.inputs[0].witness = funded_lock.witness(tx, value, selected)
                measurements["assemble_seconds"] = time.perf_counter() - start
                return tx.serialize()

            def validate(template, raw):
                started = time.perf_counter()
                checked.update(validate_adapter(funded_lock, plan, template, raw, binding, value, source_spk))
                native = invoke(args, dict(request, artifact=raw.hex()))
                assert native["statement_sha256"] == instruction["statement_sha256"]
                checked["rust_artifact"] = native["artifact"]
                checked["bitvm3_companion"] = native["bitvm3_companion"]
                assert checked["bitvm3_companion"]["changed_final_txid_rejected"]
                assert native["artifact"]["txid"] == checked["txid"]
                assert bytes(native["artifact"]["sha256"]).hex() == digest(raw)
                measurements["adapter_seconds"] = time.perf_counter() - started
                return True

            artifact_id = registry.authorize(source_pool, plan, instruction, sign, validate)
            assert artifact_id == checked["artifact_sha256"]
            rolled_back = VaultStore(stale, fence, binding)
            rejects(lambda: rolled_back.status(), "rollback")
            rejects(lambda: rolled_back.generate_once(plan, sign, validate), "reserved")
            rejects(lambda: registry.authorize(source_pool, plan, instruction, sign, validate), "reserved")
            raw = vault.release("broadcaster")
            assert fence.status(binding)["first_audience"] == "broadcaster"
            tx = parse_tx(raw)
            mutated = []
            for name, bad, amount in mutate_spend(funded_lock, tx, value):
                assert check.consensus_output(bad.serialize().hex(), source_spk, amount) is False, name
                if name == "payment_minus_one_sat":
                    invoke(args, dict(request, artifact=bad.serialize().hex()), failure="Artifact")
                mutated.append(name)
            replacement = parse_tx(plan)
            replacement.outputs[0] = (replacement.outputs[0][0] - 1, replacement.outputs[0][1])
            new_template = replacement.serialize(False)
            changed = dict(instruction, template_sha256=digest(new_template),
                           payout_sats=instruction["payout_sats"] - 1, fee_sats=instruction["fee_sats"] + 1)
            rejects(lambda: registry.authorize(source_pool, new_template, changed, sign, validate), "another settlement")
            verdict, = node.call("testmempoolaccept", [raw.hex()])
            assert verdict["allowed"]
            txid = node.call("sendrawtransaction", raw.hex())
            assert txid == checked["rust_artifact"]["txid"]
            block, = node.call("generatetoaddress", 1, node.addr)
            height = node.call("getblockcount")
            vault.observe_confirmation(artifact_id, height)
            chain_tx = node.call("getrawtransaction", txid, True, block)
            assert chain_tx["confirmations"] == 1 and chain_tx["hash"] == checked["rust_artifact"]["wtxid"]
            node.call("invalidateblock", block)
            assert node.call("gettxout", funding_id, index, False)
            assert node.call("gettxout", txid, 1, False) is None
            vault.observe_reorg()
            assert vault.status()["confirmed_height"] is None and fence.status(binding)["claimed"]
            reopened, _, pinned = Registry(root / "ledger", IndependentFence(fence.path)).open(source_pool)
            assert pinned == (instruction["statement_sha256"], instruction["template_sha256"])
            replay = reopened.release("broadcaster")
            assert replay == raw and signer_calls == 1
            assert node.call("sendrawtransaction", replay.hex()) == txid
            final_block, = node.call("generatetoaddress", 1, node.call("getnewaddress"))
            assert final_block != block
            assert node.call("getrawtransaction", txid, True, final_block)["hex"] == raw.hex()
            reopened.observe_confirmation(artifact_id, node.call("getblockcount"))
            paid, remaining = (node.call("gettxout", txid, i, False) for i in (0, 1))
            assert paid["scriptPubKey"]["hex"] == request["payout_script"] and sats(paid["value"]) == instruction["payout_sats"]
            assert remaining["scriptPubKey"]["hex"] == next_spk.hex() and sats(remaining["value"]) == instruction["rollover_sats"]
            assert node.call("gettxout", funding_id, index, False) is None
            next_binding = VaultBinding(next_pool, txid, 1, digest(successor_lock.script), genesis, instruction["deployment"])
            next_vault, next_record, _ = registry.enroll(next_binding, sats(remaining["value"]), next_spk)
            assert not next_vault.status()["key_burned"]
            return {"schema": "shz-pqsb02-regtest-v1", "pqsb01_commit": ARCHIVE, "upstream": provenance,
                    "chain": chain, "node": network["subversion"], "bitcoind_sha256": sha256(args.bitcoind),
                    "verifier_sha256": sha256(args.verifier), "lab_sha256": sha256(args.lab),
                    "funding": {"pool": source_pool, "txid": funding_id, "vout": index, "sats": value,
                                "raw_hex": transaction.serialize().hex()},
                    "instruction": dict(instruction, template_hex=plan.hex()), "search": measurements,
                    "artifact": dict(checked, raw_hex=raw.hex()),
                    "confirmation": {"txid": txid, "block_before_reorg": block, "block": final_block, "height": height},
                    "onchain_mutations_rejected_with_repaired_cosignature": mutated,
                    "preflight_controls_rejected": [name for name, _, _ in controls],
                    "duplicate_enrollment_rejected": True, "rollback_rejected": True,
                    "parent_fee_replacement_rejected": True,
                    "estimated_cpfp_fee_sats_at_5sat_vb_for_110vb_child": required_child_fee(
                        verdict["vsize"], instruction["fee_sats"], 110, 5_000),
                    "reorg_kept_fence_and_replayed_identical_bytes": True, "signer_calls": signer_calls,
                    "rollover_reconciled": next_record, "classical_regression": classical_round_trip(node, payout_addr),
                    "legacy_archive_offline": legacy_archive(args, app, request),
                    "production_ready": False, "gpu_executed": False, "paid_compute": False}
        finally:
            node.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "bitcoind", "verifier", "lab", "receipt"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--max-trials", type=int, default=2_000_000)
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    args = parser.parse_args()
    for name in ("source", "bitcoind", "verifier", "lab"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.max_trials < 1 or args.timeout_seconds <= 0 or args.receipt.exists():
        parser.error("positive search budgets and a fresh receipt path are required")
    result = run(args)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open("x", encoding="utf-8") as receipt:
        json.dump(result, receipt, indent=2)
        receipt.write("\n")


if __name__ == "__main__":
    main()
