#!/usr/bin/env python3
"""Open, update, close, and contest PQ channels on an isolated patched regtest."""

import argparse
from decimal import Decimal
import json
from pathlib import Path
import subprocess

from hash_dlc_regtest import state
from reserve_regtest import PATCH_REVISION, qualify

COIN = Decimal(100_000_000)


def invoke(binary, body):
    call = subprocess.run([binary], input=json.dumps(body).encode(), capture_output=True, timeout=180)
    if call.returncode:
        raise RuntimeError(call.stderr.decode(errors="replace"))
    return json.loads(call.stdout)


def scenario(rpc, binary, experimental):
    assert experimental
    assert state(rpc) == {"chain": "regtest", "network_active": False, "p2mr": False, "pqsig": False}
    rpc("createwallet", "reserve")
    miner = rpc("getnewaddress", "", "bech32", wallet=True)
    rpc("generatetoaddress", 432, miner)
    active = state(rpc)
    assert active == {"chain": "regtest", "network_active": False, "p2mr": True, "pqsig": True}
    request = dict(active, genesis=rpc("getblockhash", 0))
    open_offer = invoke(binary, request)
    targets = open_offer["outputs"]
    funded = rpc("walletcreatefundedpsbt", [],
                 [{out["address"]: str(Decimal(out["value_sats"]) / COIN)} for out in targets],
                 0, {"fee_rate": 3, "replaceable": False}, True, wallet=True)
    signed = rpc("walletprocesspsbt", funded["psbt"], wallet=True)
    raw = rpc("finalizepsbt", signed["psbt"])["hex"]
    funding = rpc("decoderawtransaction", raw)
    prevouts = []
    for target in targets:
        output, = [vout for vout in funding["vout"] if vout["scriptPubKey"]["hex"] == target["script_pubkey"]]
        assert output["value"] * COIN == target["value_sats"]
        assert rpc("gettxout", funding["txid"], output["n"]) is None
        prevouts.append({"txid": funding["txid"], "vout": output["n"], "value_sats": target["value_sats"],
                         "script_pubkey": target["script_pubkey"]})
    archive = invoke(binary, dict(request, prevouts=prevouts))
    assert len(archive["initial_signatures"]) == len(targets) == 3
    assert rpc("sendrawtransaction", raw) == funding["txid"]
    funding_block, = rpc("generatetoaddress", 1, miner)
    funding_height = rpc("getblockcount")

    paths = invoke(binary, dict(request, prevouts=prevouts, **archive))
    assert paths["updated_channels"] == 3
    rejected = {}
    confirmed = {}

    def check_failure(name, contains):
        verdict, = rpc("testmempoolaccept", [paths[name]["hex"]])
        assert not verdict["allowed"] and contains in verdict["reject-reason"], (name, verdict)
        rejected[name] = verdict["reject-reason"]

    def mine_paths(names):
        for name in names:
            verdict, = rpc("testmempoolaccept", [paths[name]["hex"]])
            assert verdict["allowed"] and verdict["vsize"] == paths[name]["vsize"], (name, verdict)
            assert rpc("sendrawtransaction", paths[name]["hex"]) == paths[name]["txid"]
        block, = rpc("generatetoaddress", 1, miner)
        height = rpc("getblockcount")
        for name in names:
            tx = rpc("getrawtransaction", paths[name]["txid"], True, block)
            assert tx["confirmations"] == 1 and tx["vsize"] == paths[name]["vsize"]
            confirmed[name] = {"txid": tx["txid"], "block": block, "height": height,
                               "vsize": tx["vsize"], "weight": tx["weight"]}
        return height

    check_failure("changed_balance", "Invalid post-quantum signature")
    close_height = mine_paths(("cooperative", "unilateral", "stale"))
    check_failure("delayed", "non-BIP68-final")
    check_failure("wrong_opening", "OP_EQUALVERIFY")
    penalty_height = mine_paths(("remote", "penalty"))
    assert penalty_height == close_height + 1
    assert rpc("gettxout", paths["stale"]["txid"], 0) is None
    while rpc("getblockcount") < close_height + open_offer["contest_delay"] - 1:
        rpc("generatetoaddress", 1, miner)
    delayed_height = mine_paths(("delayed",))
    assert delayed_height == close_height + open_offer["contest_delay"]
    return {
        "chain": "offline regtest", "patch_revision": PATCH_REVISION,
        "funding": {"txid": funding["txid"], "block": funding_block, "height": funding_height,
                    "outputs": len(targets), "vsize": funding["vsize"]},
        "initial_signatures_verified_before_funding": True,
        "update_verified_after_funding": paths["updated_channels"],
        "contest_delay": open_offer["contest_delay"],
        "confirmed": confirmed, "rejections": rejected,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    report = qualify(args.bitcoind.resolve(strict=True), args.fixture.resolve(strict=True), scenario=scenario)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    print(f"Verified {report['update_verified_after_funding']} channel updates and {len(report['confirmed'])} regtest spends")


if __name__ == "__main__":
    main()
