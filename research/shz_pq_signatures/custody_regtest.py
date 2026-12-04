#!/usr/bin/env python3
"""Verify pinned public custody fixtures offline and rehearse funding on stock regtest."""

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from reserve_regtest import RpcError, qualify

PQB_REVISION = "e99da3d2ed5d7e248bfdadb6f935ca837214572d"
CONSENSUS_FLAGS = [
    "P2SH", "DERSIG", "NULLDUMMY", "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY", "WITNESS", "TAPROOT",
]
ARCHIVED = {
    "PQB": "0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757",
    "QSB": "305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07",
}
COIN = Decimal(100_000_000)


def load_upstream(source):
    revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if revision != PQB_REVISION:
        raise ValueError(f"expected Fireblocks source {PQB_REVISION}, got {revision}")
    subprocess.run(["git", "-C", source, "diff", "--quiet", "HEAD", "--"], check=True)
    sys.path.insert(0, str(source / "pqb/src"))
    sys.path.insert(0, str(source / "pqb/tests"))


def archived_inputs(source):
    # These published bytes enter only the local Script interpreter. Regtest never sees them.
    from pqb.oracle import Oracle
    from test_framework.messages import CTransaction, tx_from_hex

    fixture_dir = source / "explorer/test/fixtures"
    fixtures = {path.stem.removeprefix("main-"): tx_from_hex(path.read_text().strip())
                for path in fixture_dir.glob("main-*.hex")}
    if any(tx.txid_hex != name for name, tx in fixtures.items()):
        raise ValueError("an archived transaction does not match its filename")
    oracle = Oracle.detect()
    if oracle.sxlab_origin != "included" or not oracle.can_verify_script:
        raise RuntimeError("the archived comparison needs the checksum-recorded bundled Core interpreter")
    result = {}
    for profile, txid in ARCHIVED.items():
        spend = fixtures[txid]
        prevouts = [fixtures[f"{item.prevout.hash:064x}"].vout[item.prevout.n] for item in spend.vin]
        inputs = [{"amount": out.nValue, "spk": bytes(out.scriptPubKey).hex()} for out in prevouts]
        index, = [i for i, out in enumerate(prevouts) if len(out.scriptPubKey) > 4000]

        def verify(transaction, input_index, *, consensus=True):
            job = {"cmd": "verify", "tx": transaction.serialize().hex(), "nIn": input_index, "spent": inputs}
            if consensus:
                job["flags"] = CONSENSUS_FLAGS
            return oracle.verify_job(job)

        for i in range(len(spend.vin)):
            verdict = verify(spend, i)
            assert verdict["ok"], (profile, i, verdict)
        standard = verify(spend, index, consensus=False)
        assert not standard["ok"], standard

        candidates = {}
        changed_value = CTransaction(spend)
        changed_value.vout[0].nValue -= 1
        candidates["changed_payout_and_fee"] = changed_value
        changed_destination = CTransaction(spend)
        destination = bytes(changed_destination.vout[0].scriptPubKey)
        changed_destination.vout[0].scriptPubKey = destination[:-1] + bytes([destination[-1] ^ 1])
        candidates["changed_destination"] = changed_destination
        changed_locktime = CTransaction(spend)
        changed_locktime.nLockTime ^= 1
        candidates["changed_locktime"] = changed_locktime
        changed_sequence = CTransaction(spend)
        changed_sequence.vin[index].nSequence ^= 1
        candidates["changed_sequence"] = changed_sequence
        changed_prevout = CTransaction(spend)
        changed_prevout.vin[index].prevout.hash ^= 1
        candidates["changed_funding_outpoint"] = changed_prevout
        failed = {}
        for name, changed in candidates.items():
            verdict = verify(changed, index)
            assert not verdict["ok"], (profile, name, verdict)
            failed[name] = verdict["error"]
        result[profile] = {
            "spending_txid": txid,
            "custody_input_index": index,
            "lock_script_bytes": len(prevouts[index].scriptPubKey),
            "unlock_script_bytes": len(spend.vin[index].scriptSig),
            "custody_input_segwit_witness": not spend.wit.vtxinwit[index].is_null()
            if index < len(spend.wit.vtxinwit) else False,
            "transaction_weight": spend.get_weight(),
            "transaction_vsize": spend.get_vsize(),
            "original_transaction_fee_sats": sum(o.nValue for o in prevouts) - sum(o.nValue for o in spend.vout),
            "verified_inputs": len(spend.vin),
            "standard_script_flags_reject": standard["error"],
            "mutations_rejected": failed,
        }
    return {"interpreter_core_revision": "4519933391dd23dbf1a4eceec6dd53d2e9e71cc3",
            "interpreter_binary_sha256": hashlib.sha256(Path(oracle.sxlab_path).read_bytes()).hexdigest(),
            "flags": CONSENSUS_FLAGS, "cases": result}


def regtest(call, _binary, experimental):
    from pqb import Lock, Node, Spend
    from pqb.cli import _build_funding_tx
    from pqb.node import _coerce
    from rehearsal import lock as rehearsal_lock
    from test_framework.messages import CTransaction

    assert not experimental
    assert call("getblockchaininfo")["chain"] == "regtest"
    assert not call("getnetworkinfo")["networkactive"]
    call("createwallet", "reserve")
    miner = call("getnewaddress", "", "bech32", wallet=True)
    destination = bytes.fromhex(call("validateaddress", miner)["scriptPubKey"])
    call("generatetoaddress", 110, miner)

    class LocalNode(Node):
        def call(self, method, *params, wallet=None):
            return call(method, *map(_coerce, params), wallet=wallet is not None)

    node = LocalNode(wallet="reserve")

    def mined(raw, txid):
        block = call("generateblock", miner, [raw])["hash"]
        actual = call("getrawtransaction", txid, True, block)
        assert actual["confirmations"] == 1
        return {"txid": txid, "block": block, "height": call("getblockcount"),
                "vsize": actual["vsize"], "weight": actual["weight"]}

    def rejection(raw, expected):
        try:
            call("generateblock", miner, [raw])
        except RpcError as error:
            assert expected in str(error), error
            return error.args[0]["message"]
        raise RuntimeError("an invalid custody spend reached a block")

    results = {}
    for name, constructor in [("rehearsal", rehearsal_lock), ("full_puzzle", Lock.new)]:
        seed = hashlib.sha256(f"Lightninger SIG-06 synthetic fixture {name}".encode()).digest()
        lock = constructor(seed=seed)
        lock.assert_fundable("regtest")
        coins = 100_000
        raw = _build_funding_tx(node, lock, coins, 5)
        decoded = call("decoderawtransaction", raw)
        input_coins = sum(call("gettxout", i["txid"], i["vout"])["value"] for i in decoded["vin"])
        fee_sats = int((input_coins - sum(o["value"] for o in decoded["vout"])) * COIN)
        output, = [o for o in decoded["vout"] if o["scriptPubKey"]["hex"] == lock.scriptpubkey_hex]
        assert output["value"] * COIN == coins
        policy, = call("testmempoolaccept", [raw])
        assert not policy["allowed"] and "scriptpubkey" in policy["reject-reason"], policy
        funding = mined(raw, decoded["txid"])
        funding["fee_sats"] = fee_sats
        funding_ref = {"txid": funding["txid"], "vout": output["n"], "amount": coins, "network": "regtest"}
        spend = Spend.assemble(lock, funding_ref, [(coins - 5000, destination)])
        verdict, = call("testmempoolaccept", [spend.raw_hex])
        assert not verdict["allowed"], verdict
        record = {"locking_script_bytes": len(lock.script), "funding": funding,
                  "funding_policy_reject": policy["reject-reason"], "spend_policy_reject": verdict["reject-reason"],
                  "unlock_script_bytes": len(spend.tx.vin[0].scriptSig)}
        if lock.puzzles_elided:
            altered = CTransaction(spend.tx)
            altered.vout[0].nValue -= 1
            record["existing_witness_rejects_fee_change"] = rejection(altered.serialize().hex(), "Script")
            record["confirmed_spend"] = mined(spend.raw_hex, spend.txid)
            record["confirmed_spend"]["fee_sats"] = coins - sum(o.nValue for o in spend.tx.vout)
            assert call("gettxout", funding["txid"], output["n"]) is None
        else:
            record["unsolved_spend_consensus_reject"] = rejection(spend.raw_hex, "Non-canonical DER")
            assert call("gettxout", funding["txid"], output["n"]) is not None
        results[name] = record
    assert results["rehearsal"]["locking_script_bytes"] == results["full_puzzle"]["locking_script_bytes"]
    return {"chain": "offline regtest", "strict_relay": True, "cases": results}


def measure_custody(bitcoind, source):
    source = source.resolve(strict=True)
    load_upstream(source)
    archived = archived_inputs(source)
    rehearsal = qualify(bitcoind.resolve(strict=True), None, False, scenario=regtest, strict_relay=True)
    return {"fireblocks_revision": PQB_REVISION, "archive": archived, "regtest": rehearsal}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fireblocks_checkout", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    report = measure_custody(args.bitcoind, args.fireblocks_checkout)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print("Verified the pinned PQB and QSB inputs offline and mined an isolated PQB rehearsal")


if __name__ == "__main__":
    main()
