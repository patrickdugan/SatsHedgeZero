#!/usr/bin/env python3
"""Reproduce PQSB uniform-nonce spends, including Core regtest when supplied."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import socket
import time

from pinned_source import APP, PIN, sha256, snapshot
from nonce_reference import digest_parity, search


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def mutate_spend(lock, tx, amount):
    """Repair the ordinary ECDSA cosignature so controls exercise PQSB gates."""
    from qsb2 import ecc
    from qsb2.tx import parse_tx
    variants = []
    for name in ("payment_minus_one_sat", "nonce_bit_flip", "nonce_removed", "sequence_changed",
                 "locktime_changed", "prevout_changed", "input_amount_changed"):
        bad = parse_tx(tx.serialize())
        a = amount
        if name == "payment_minus_one_sat":
            value, spk = bad.outputs[0]
            bad.outputs[0] = (value - 1, spk)
        elif name == "nonce_bit_flip":
            value, script = bad.outputs[-1]
            bad.outputs[-1] = (value, script[:-1] + bytes([script[-1] ^ 1]))
        elif name == "nonce_removed":
            bad.outputs.pop()
        elif name == "sequence_changed":
            bad.inputs[0].sequence -= 1
        elif name == "locktime_changed":
            bad.locktime += 1
        elif name == "prevout_changed":
            bad.inputs[0].vout += 1
        elif name == "input_amount_changed":
            a -= 1
        z = lock.digests(bad, a)[-1]
        bad.inputs[0].witness[0] = ecc.der(*ecc.sign(lock.key, z))
        variants.append((name, bad, a))
    return variants


def run(args, *, lock_factory=None, search_impl=None):
    receipt = {
        "schema": "shz-pqsb-01/reference/v1", "created_utc": datetime.now(timezone.utc).isoformat(),
        "host": {"platform": platform.platform(), "python": platform.python_version(),
                 "logical_cpus": os.cpu_count()},
        "runner_sha256": sha256(Path(__file__)),
        "nonce_module_sha256": sha256(Path(__file__).with_name("nonce_reference.py")),
        "level": args.level, "runs": [], "mainnet_actions": False,
        "production_enabled": False, "gpu_executed": False,
        "scope": "one-use SegWit PQSB construction and mutation checks; finite experimental evidence",
    }
    with snapshot(args.source) as (app, provenance):
        receipt["upstream"] = provenance
        from qsb2 import check, ecc, model, p2wsh_pins as pins
        from qsb2.tx import Tx, Input, parse_tx, p2wsh_address
        if args.verifier:
            check.VERIFIER = str(args.verifier.resolve())
            receipt["consensus_library"] = {"binary_sha256": sha256(args.verifier),
                "source": f"{PIN}/{APP}/verifier", "flags": "VERIFY_ALL_PRE_TAPROOT"}
        else:
            receipt["consensus_library"] = {"status": "not_run", "reason": "no verifier binary supplied"}
        node = None
        if args.bitcoind:
            os.environ["BITCOIN_BIN"] = str(args.bitcoind.resolve().parent)
            check.bitcoind = lambda: str(args.bitcoind.resolve())
            node = check.Node(port=free_port(), extra=("-networkactive=0", "-connect=0", "-dnsseed=0"))
            receipt["core"] = {"binary_sha256": sha256(args.bitcoind),
                               "version": node.call("getnetworkinfo")["subversion"],
                               "chain": node.call("getblockchaininfo")["chain"],
                               "peer_connections": node.call("getnetworkinfo")["connections"]}
            if receipt["core"]["chain"] != "regtest":
                raise RuntimeError("private regtest is required")
        else:
            receipt["core"] = {"status": "not_run", "reason": "no bitcoind binary supplied"}
        try:
            for run_index in range(args.runs):
                lock = pins.PinLock.level(args.level) if lock_factory is None else lock_factory(pins)
                amount = 100_000
                outpoint, dest = ("ab" * 32, 0), b"\x00\x14" + bytes(20)
                spk = b"\x00\x20" + hashlib.sha256(lock.script).digest()
                if node:
                    fund_id = node.call("sendtoaddress", p2wsh_address("regtest", lock.script), 0.001)
                    fund = parse_tx(bytes.fromhex(node.call("gettransaction", fund_id)["hex"]))
                    vout = next(i for i, item in enumerate(fund.outputs) if item[1] == spk)
                    outpoint = (fund_id, vout)
                    amount = fund.outputs[vout][0]
                    node.call("generatetoaddress", 1, node.addr)
                    dest = node.spk(node.call("getnewaddress"))
                tx = Tx(2, 0)
                tx.inputs.append(Input(*outpoint, sequence=0xfffffffd))
                tx.outputs.append((amount - 2_000, dest))
                parity = digest_parity(lock, tx, amount, args.parity_vectors)
                solver = search if search_impl is None else search_impl
                solution, timing = solver(lock, tx, amount, args.max_trials, args.timeout_seconds)
                entry = {"run": run_index, "parameters": {"commitments": lock.n, "positions": lock.h,
                         "pins": lock.k, "limits": list(lock.D), "script_bytes": len(lock.script),
                         "counted_operations": lock.ops(), "classical_forgery_target_bits": -math.log2(lock.forgery_bound()),
                         "expected_trials_model": lock.owner_tries(), "kept_fraction_is_empirical": True},
                         "digest_parity": parity, "search": timing}
                receipt["runs"].append(entry)
                if solution is None:
                    entry["passed"] = False
                    continue
                assembled = time.perf_counter()
                tx.inputs[0].witness = lock.witness(tx, amount, solution)
                entry["witness_assembly_seconds"] = time.perf_counter() - assembled
                verify_started = time.perf_counter()
                good, why, peak = model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)
                c = check.consensus_output(tx.serialize().hex(), spk, amount)
                relay = model.p2wsh_relay_rules(tx.inputs[0].witness)
                entry["verification_seconds"] = time.perf_counter() - verify_started
                entry.update(model_accepted=good, model_reason=why, model_peak_stack=peak,
                             consensus_library_accepted=c, model_relay_errors=relay,
                             arrangements=lock.left, txid=tx.txid(), transaction_hex=tx.serialize().hex(),
                             input_amount=amount, funding_script=spk.hex(), vsize=tx.vsize(), weight=tx.weight())
                mutations = []
                for name, bad, bad_amount in mutate_spend(lock, tx, amount):
                    accepted, reason, _ = model.run(lock.script, bad.inputs[0].witness[:-1], bad, 0, bad_amount, legacy=False)
                    core_accept = check.consensus_output(bad.serialize().hex(), spk, bad_amount)
                    control = {"name": name, "ordinary_cosignature_repaired": True,
                               "model_rejected": not accepted, "model_reason": reason,
                               "consensus_library_rejected": None if core_accept is None else not core_accept}
                    if node and name in ("payment_minus_one_sat", "nonce_bit_flip", "nonce_removed"):
                        verdict = node.call("testmempoolaccept", [bad.serialize().hex()])[0]
                        control["mempool_rejected"] = not verdict["allowed"]
                        control["mempool_reason"] = verdict.get("reject-reason")
                    mutations.append(control)
                entry["mutations"] = mutations
                entry["passed"] = good and c is not False and not relay and all(
                    m["model_rejected"] and m["consensus_library_rejected"] is not False
                    and m.get("mempool_rejected", True) for m in mutations)
                if node:
                    verdict = node.call("testmempoolaccept", [tx.serialize().hex()])[0]
                    entry["mempool"] = verdict
                    entry["passed"] &= verdict["allowed"]
                    if verdict["allowed"]:
                        node.call("sendrawtransaction", tx.serialize().hex())
                        block = node.call("generatetoaddress", 1, node.addr)[0]
                        confirmed = node.call("getrawtransaction", tx.txid(), True, block)
                        entry["confirmations"] = confirmed["confirmations"]
                        entry["mined_in_private_regtest"] = entry["confirmations"] >= 1
                        entry["passed"] &= entry["mined_in_private_regtest"]
        finally:
            if node:
                node.stop()
    receipt["passed"] = len(receipt["runs"]) == args.runs and all(x.get("passed", False) for x in receipt["runs"])
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--receipt", type=Path, required=True)
    p.add_argument("--level", type=int, choices=(64, 72, 80, 87, 88, 95), default=64)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--max-trials", type=int, default=2_000_000)
    p.add_argument("--timeout-seconds", type=float, default=120)
    p.add_argument("--parity-vectors", type=int, default=256)
    p.add_argument("--bitcoind", type=Path)
    p.add_argument("--verifier", type=Path)
    a = p.parse_args()
    if a.runs < 1 or a.parity_vectors < 1 or a.max_trials < 1 or a.timeout_seconds <= 0:
        p.error("budgets must be positive")
    r = run(a)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(r, indent=2) + "\n")
    print(json.dumps({"passed": r["passed"], "runs": len(r["runs"]), "receipt": str(a.receipt)}))
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
