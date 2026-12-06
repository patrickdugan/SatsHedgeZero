#!/usr/bin/env python3
"""Re-evaluate the committed Stage 6 transaction against its recorded prevouts."""

import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import subprocess


def load(path):
    return json.loads(path.read_bytes(), parse_float=Decimal)


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def sats(value):
    amount = value * 100_000_000
    if amount != int(amount):
        raise ValueError("prevout amount has a fractional satoshi")
    return str(int(amount))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("core_source", type=Path)
    parser.add_argument("script_audit", type=Path)
    parser.add_argument("nova_verifier", type=Path)
    args = parser.parse_args()
    regtest = load(args.bundle / "regtest.json")
    delivery = load(args.bundle / "delivery.json")
    proof = (args.bundle / "settlement.proof.bin").read_bytes()
    proof_digest = sha256(proof).hexdigest()
    source_sha = output("git", "-C", args.core_source, "rev-parse", "HEAD")
    if (source_sha != regtest["source_revision"] or
            output("git", "-C", args.core_source, "status", "--porcelain", "--untracked-files=no")):
        raise ValueError("Core source differs from the recorded private fork")

    nova = json.loads(output(args.nova_verifier, "verify", args.bundle))
    if (nova["proof_sha256"] != proof_digest or proof_digest != regtest["proof_sha256"] or
            not nova["raw_spend_statement_binding_verified"]):
        raise ValueError("Nova proof or exact-spend binding differs from the record")

    prevouts = []
    for coin in regtest["funded_prevouts"]:
        prevouts.extend([coin["scriptPubKey"]["hex"], sats(coin["value"])])
    core = json.loads(output(args.script_audit, delivery["raw_hex"], *prevouts, proof_digest))
    if ((core["txid"], core["wtxid"]) != (delivery["txid"], delivery["wtxid"]) or
            regtest["confirmed"]["hex"] != delivery["raw_hex"] or
            regtest["reconfirmed"]["hex"] != delivery["raw_hex"]):
        raise ValueError("audited transaction differs from the mined transaction")

    print(json.dumps({
        "schema": "shz-char-02/exact-spend-activation-audit/v1",
        "core_source_revision": source_sha,
        "core_script_audit_sha256": sha256(args.script_audit.read_bytes()).hexdigest(),
        "captured_regtest_block": regtest["confirmed"]["blockhash"],
        "captured_alternate_regtest_block": regtest["reconfirmed"]["blockhash"],
        "assertion_input": regtest["confirmed"]["vin"][2]["txid"] + ":" +
            str(regtest["confirmed"]["vin"][2]["vout"]),
        "assertion_prevout_script_pubkey": prevouts[4],
        "assertion_tapleaf_script": regtest["confirmed"]["vin"][2]["txinwitness"][2],
        "assertion_control_block": regtest["confirmed"]["vin"][2]["txinwitness"][3],
        "recorded_statement_sha256": regtest["statement_sha256"],
        "native_proof_verification": nova,
        "core_script_verification": core,
        "permissionless_bitvm_nova_verified": False,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
