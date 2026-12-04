#!/usr/bin/env python3
"""Qualify a complete Hash Discreet Contract package on isolated regtest."""

import argparse
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import time

from reserve_regtest import PATCH_REVISION, qualify

COIN = Decimal(100_000_000)


def invoke(binary, request):
    process = subprocess.run([binary, "regtest"], input=json.dumps(request).encode(),
                             capture_output=True, timeout=180)
    if process.returncode:
        raise RuntimeError(process.stderr.decode(errors="replace"))
    return json.loads(process.stdout)


def state(call):
    deployments = call("getdeploymentinfo")["deployments"]
    return {
        "chain": call("getblockchaininfo")["chain"],
        "network_active": call("getnetworkinfo")["networkactive"],
        "p2mr": deployments["p2mr"]["active"],
        "pqsig": deployments["pqsig"]["active"],
    }


def scenario(call, binary, experimental):
    assert experimental
    assert state(call) == {"chain": "regtest", "network_active": False, "p2mr": False, "pqsig": False}
    call("createwallet", "reserve")
    miner = call("getnewaddress", "", "bech32", wallet=True)
    destinations = [call("getnewaddress", "", "bech32", wallet=True) for _ in range(2)]
    call("generatetoaddress", 432, miner)
    active = state(call)
    assert active == {"chain": "regtest", "network_active": False, "p2mr": True, "pqsig": True}
    request = {"node": active, "payout_scripts": [call("validateaddress", dst)["scriptPubKey"] for dst in destinations]}
    provision = invoke(binary, request)
    targets = provision["outputs"]
    funding = call("walletcreatefundedpsbt", [],
                   [{out["address"]: str(Decimal(out["value_sats"]) / COIN)} for out in targets],
                   0, {"fee_rate": 3, "replaceable": False}, True, wallet=True)
    partial = call("walletprocesspsbt", funding["psbt"], wallet=True)
    signed = call("finalizepsbt", partial["psbt"])
    assert signed["complete"]
    funding_tx = call("decoderawtransaction", signed["hex"])
    prevouts = []
    for target in targets:
        payout, = [item for item in funding_tx["vout"] if item["scriptPubKey"]["hex"] == target["script_pubkey"]]
        assert payout["value"] * COIN == target["value_sats"]
        assert call("gettxout", funding_tx["txid"], payout["n"]) is None
        prevouts.append({"txid": funding_tx["txid"], "vout": payout["n"],
                         "value_sats": target["value_sats"], "script_pubkey": target["script_pubkey"]})

    start = time.perf_counter_ns()
    spends = invoke(binary, dict(request, prevouts=prevouts))
    package_preparation_ns = time.perf_counter_ns() - start
    assert spends["verified_cet_pairs"] == 20 and spends["verified_refund_pairs"] == 5
    assert call("sendrawtransaction", signed["hex"]) == funding_tx["txid"]
    funding_block, = call("generatetoaddress", 1, miner)
    funding_height = call("getblockcount")
    early = {}
    for path in ("cet", "refund"):
        rejected, = call("testmempoolaccept", [spends[path]["hex"]])
        assert not rejected["allowed"] and "non-final" in rejected["reject-reason"], rejected
        early[path] = rejected["reject-reason"]

    confirmed = {}
    for group, trial_heights in [(("rollover", "net"), None), (("cet",), provision["cet_height"]),
                                  (("refund",), provision["refund_height"])]:
        if trial_heights is not None:
            while call("getblockcount") < trial_heights:
                call("generatetoaddress", 1, miner)
        if group == ("cet",):
            mutations = {}
            for name, bad in spends["invalid"].items():
                rejected, = call("testmempoolaccept", [bad["hex"]])
                assert not rejected["allowed"], (name, rejected)
                mutations[name] = rejected["reject-reason"]
        for path in group:
            result, = call("testmempoolaccept", [spends[path]["hex"]])
            assert result["allowed"] and result["vsize"] == spends[path]["vsize"], result
            assert result["fees"]["base"] * COIN == (50_000 if path == "net" else 25_000)
            assert call("sendrawtransaction", spends[path]["hex"]) == spends[path]["txid"]
        block, = call("generatetoaddress", 1, miner)
        confirmed_height = call("getblockcount")
        if trial_heights is not None:
            assert confirmed_height == trial_heights + 1
        for path in group:
            tx = call("getrawtransaction", spends[path]["txid"], True, block)
            assert tx["confirmations"] == 1 and tx["weight"] == spends[path]["weight"]
            if path == "rollover":
                assert tx["vout"][0]["scriptPubKey"]["hex"] == provision["successor"]["script_pubkey"]
                assert tx["vout"][0]["value"] * COIN == provision["successor"]["value_sats"]
            if path == "net":
                assert len(tx["vin"]) == 2 and len(tx["vout"]) == 2
                assert sum(out["value"] for out in tx["vout"]) * COIN == 80_000_000
            confirmed[path] = {
                "txid": tx["txid"], "block": block, "height": confirmed_height,
                "blocks_after_funding": confirmed_height - funding_height,
                "vsize": tx["vsize"], "weight": tx["weight"], "witness_bytes": spends[path]["witness_bytes"],
                "fee_sats": 50_000 if path == "net" else 25_000,
            }
    return {
        "chain": "offline regtest", "patch_revision": PATCH_REVISION,
        "funding": {"height": funding_height, "block": funding_block, "txid": funding_tx["txid"],
                    "weight": funding_tx["weight"], "vsize": funding_tx["vsize"],
                    "outputs": len(targets), "fee_sats": int(Decimal(funding["fee"]) * COIN)},
        "synthetic_package_fully_verified_before_funding": True,
        "verified_cet_pairs": spends["verified_cet_pairs"], "verified_refund_pairs": spends["verified_refund_pairs"],
        "invalid_packages_rejected": spends["invalid_packages_rejected"],
        "package_preparation_ns": package_preparation_ns,
        "confirmed": confirmed, "early_spends_rejected": early, "altered_spends_rejected": mutations,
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
    print(f"Confirmed {len(report['confirmed'])} Hash DLC paths and rejected {len(report['altered_spends_rejected'])} mutations")


if __name__ == "__main__":
    main()
