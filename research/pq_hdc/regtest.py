#!/usr/bin/env python3
"""Execute PQ-04 P2WSH hash-quorum CETs and refund on isolated Bitcoin regtest.

The Rust fixture owns all oracle checks and BIP143 transaction construction.
This harness gives Bitcoin Core the serialized transactions, including attacks
that deliberately bypass the Rust constructor. It never connects to a live chain.
"""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def varint(data, offset):
    first = data[offset]
    if first < 253:
        return first, offset + 1
    length = {253: 2, 254: 4, 255: 8}[first]
    return int.from_bytes(data[offset + 1:offset + 1 + length], "little"), offset + 1 + length


def enc_varint(value):
    if value < 253:
        return bytes([value])
    if value <= 65535:
        return b"\xfd" + value.to_bytes(2, "little")
    return b"\xfe" + value.to_bytes(4, "little")


def parse_witness(raw_hex):
    data = bytes.fromhex(raw_hex)
    assert data[4:6] == b"\x00\x01"
    count, offset = varint(data, 6)
    assert count == 1
    offset += 36
    size, offset = varint(data, offset)
    offset += size + 4
    outputs, offset = varint(data, offset)
    first_output_script = None
    for _ in range(outputs):
        offset += 8
        size, offset = varint(data, offset)
        if first_output_script is None:
            first_output_script = offset
        offset += size
    witness_start = offset
    count, offset = varint(data, offset)
    items = []
    for _ in range(count):
        size, offset = varint(data, offset)
        items.append(data[offset:offset + size])
        offset += size
    assert offset + 4 == len(data)
    return data, witness_start, items, offset, first_output_script


def replace_witness(raw_hex, edit):
    data, start, items, end, _ = parse_witness(raw_hex)
    edit(items)
    witness = enc_varint(len(items)) + b"".join(enc_varint(len(x)) + x for x in items)
    return (data[:start] + witness + data[end:]).hex()


def run(args):
    bitcoind = Path(args.bitcoind).resolve()
    bitcoin_cli = bitcoind.with_name("bitcoin-cli")
    fixture_binary = Path(args.fixture_binary).resolve()
    if not bitcoind.is_file() or not bitcoin_cli.is_file() or not fixture_binary.is_file():
        raise RuntimeError("Bitcoin Core binaries and built Rust fixture are required")
    core_version = subprocess.check_output([str(bitcoind), "--version"], text=True).splitlines()[0]
    if "v31.1" not in core_version:
        raise RuntimeError(f"expected pinned Bitcoin Core 31.1, got {core_version}")
    with tempfile.TemporaryDirectory(prefix="shz-pq04-regtest-") as temp_dir:
        datadir = Path(temp_dir)
        rpc_port, p2p_port = free_port(), free_port()
        while rpc_port == p2p_port:
            p2p_port = free_port()
        base_cli = [str(bitcoin_cli), f"-datadir={datadir}", "-regtest", f"-rpcport={rpc_port}"]

        def rpc(method, *values, wallet=False):
            cmd = base_cli + (["-rpcwallet=pq04"] if wallet else []) + [method]
            cmd.extend(value if isinstance(value, str) else json.dumps(value) for value in values)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode:
                raise RuntimeError(f"{method}: {result.stderr.strip()}")
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError:
                return result.stdout.strip()

        with (datadir / "daemon.log").open("wb") as log:
            daemon = subprocess.Popen([
                str(bitcoind), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=0",
                "-dnsseed=0", "-discover=0", "-connect=0", "-txindex=1", "-fallbackfee=0.0002",
                f"-rpcport={rpc_port}", f"-port={p2p_port}", "-printtoconsole=1",
            ], stdout=log, stderr=subprocess.STDOUT)
            fixture = None
            try:
                deadline = time.monotonic() + 30
                while True:
                    try:
                        info = rpc("getblockchaininfo")
                        break
                    except RuntimeError:
                        if daemon.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError((datadir / "daemon.log").read_text()[-4000:])
                        time.sleep(0.1)
                assert info["chain"] == "regtest"
                rpc("createwallet", "pq04")
                mine_address = rpc("getnewaddress", "", "bech32", wallet=True)
                rpc("generatetoaddress", 101, mine_address)
                fixture = subprocess.Popen([str(fixture_binary)], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
                setup = json.loads(fixture.stdout.readline())
                assert setup["network"] == "regtest" and setup["cet_count"] == 4
                script = bytes.fromhex(setup["witness_script_hex"])
                assert setup["script_pubkey_hex"] == "0020" + hashlib.sha256(script).hexdigest()
                address = rpc("decodescript", setup["witness_script_hex"])["segwit"]["address"]

                def request(value):
                    fixture.stdin.write(json.dumps(value) + "\n")
                    fixture.stdin.flush()
                    response = json.loads(fixture.stdout.readline())
                    if "error" in response:
                        raise RuntimeError(f"Rust fixture: {response['error']}")
                    return response

                cases = [(f"cet_branch_{i}", "cet", price, [0, 2, 4])
                    for i, price in enumerate(setup["range_prices"])]
                cases.extend([("cet_other_quorum", "cet", 9, [1, 2, 3]),
                    ("cet_all_five", "cet", 9, [0, 1, 2, 3, 4]),
                    ("unilateral_presigned_refund", "refund", None, None)])
                prepared = {}
                for name, kind, price, signers in cases:
                    funding_txid = rpc("sendtoaddress", address, setup["funding_sats"] / 100_000_000, wallet=True)
                    decoded = rpc("getrawtransaction", funding_txid, True)
                    vout = next(o["n"] for o in decoded["vout"] if o["scriptPubKey"]["hex"] == setup["script_pubkey_hex"])
                    request({"txid": funding_txid, "vout": vout, "kind": "presign"})
                    prepared[name] = {"funding_txid": funding_txid, "vout": vout}
                offline_receipt = request({"kind": "seal"})
                assert offline_receipt["funding_signers_offline"] is True
                for name, kind, price, signers in cases:
                    response = request({"txid": prepared[name]["funding_txid"],
                        "vout": prepared[name]["vout"], "kind": kind,
                        "price_usd": price, "signers": signers})
                    assert response["funding_signers_offline"] is True
                    prepared[name].update(response)
                rpc("generatetoaddress", 1, mine_address)
                attacks = []

                def reject(name, rawtx, reason_contains=None):
                    result = rpc("testmempoolaccept", [rawtx])[0]
                    if result.get("allowed") is not False:
                        raise AssertionError(f"{name} unexpectedly accepted: {result}")
                    reason = result.get("reject-reason", result.get("package-error", ""))
                    if reason_contains and reason_contains not in reason:
                        raise AssertionError(f"{name} rejected for unexpected reason: {result}")
                    attacks.append({"case": name, "rejected": True, "reason": reason})

                reject("cet_before_maturity", prepared["cet_branch_0"]["rawtx"], "non-final")
                reject("refund_before_expiry", prepared["unilateral_presigned_refund"]["rawtx"], "non-final")
                rpc("generatetoaddress", setup["maturity_height"] - rpc("getblockcount"), mine_address)
                raw = prepared["cet_branch_0"]["rawtx"]
                reject("only_two_valid_hash_openings", replace_witness(raw, lambda w: w.__setitem__(0, b"")))
                reject("same_opening_counted_twice", replace_witness(raw, lambda w: w.__setitem__(2, w[0])))
                wrong_openings = parse_witness(prepared["cet_branch_1"]["rawtx"])[2][:5]
                reject("openings_for_different_outcome", replace_witness(raw, lambda w: w.__setitem__(slice(0, 5), wrong_openings)))
                reject("missing_counterparty_signature", replace_witness(raw, lambda w: w.__setitem__(6, b"")))
                data, _, _, _, script_offset = parse_witness(raw)
                redirected = bytearray(data)
                redirected[script_offset + 2] ^= 1
                reject("redirected_payout", redirected.hex())

                accepted = []
                for name, kind, _, _ in cases:
                    if kind == "refund":
                        continue
                    rawtx = prepared[name]["rawtx"]
                    verdict = rpc("testmempoolaccept", [rawtx])[0]
                    if not verdict.get("allowed"):
                        raise AssertionError(f"valid {name} rejected: {verdict}")
                    txid = rpc("sendrawtransaction", rawtx)
                    decoded = rpc("decoderawtransaction", rawtx)
                    accepted.append({"case": name, "txid": txid, "vsize": decoded["vsize"],
                        "weight": decoded["weight"], "fee_sats": 10_000,
                        "funding_txid": prepared[name]["funding_txid"]})
                rpc("generatetoaddress", 1, mine_address)
                reject("refund_still_immature_after_cet_window", prepared["unilateral_presigned_refund"]["rawtx"], "non-final")
                rpc("generatetoaddress", setup["refund_height"] - rpc("getblockcount"), mine_address)
                refund_raw = prepared["unilateral_presigned_refund"]["rawtx"]
                verdict = rpc("testmempoolaccept", [refund_raw])[0]
                if not verdict.get("allowed"):
                    raise AssertionError(f"mature refund rejected: {verdict}")
                refund_txid = rpc("sendrawtransaction", refund_raw)
                decoded = rpc("decoderawtransaction", refund_raw)
                accepted.append({"case": "unilateral_presigned_refund", "txid": refund_txid,
                    "vsize": decoded["vsize"], "weight": decoded["weight"], "fee_sats": 10_000,
                    "funding_txid": prepared["unilateral_presigned_refund"]["funding_txid"]})
                rpc("generatetoaddress", 1, mine_address)
                for item in accepted:
                    tx = rpc("getrawtransaction", item["txid"], True)
                    assert tx["confirmations"] >= 1
                    item["block_hash"] = tx["blockhash"]
                    item["confirmations"] = tx["confirmations"]
                reject("replay_spent_funding_outpoint", prepared["cet_branch_0"]["rawtx"])
                receipt = {"schema": "shz-pq04-regtest-receipt/v1", "bitcoin_core": core_version,
                    "network": "regtest", "setup": setup, "accepted": accepted, "rejections": attacks,
                    "passed": True, "consensus_script_execution": True,
                    "oracle_hybrid_signatures_verified": True, "pq_transaction_authorization": False,
                    "presigning_ceremony": offline_receipt,
                    "production_ready": False, "final_height": rpc("getblockcount")}
                output = Path(args.output)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(receipt, indent=2) + "\n")
                print(json.dumps({"receipt": str(output), "confirmed_spends": len(accepted),
                    "rejected_adversarial_cases": len(attacks), "passed": True}))
            finally:
                if fixture is not None:
                    if fixture.stdin:
                        fixture.stdin.close()
                    try:
                        fixture.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        fixture.kill()
                        fixture.wait()
                try:
                    rpc("stop")
                    daemon.wait(timeout=10)
                except (RuntimeError, subprocess.TimeoutExpired):
                    daemon.kill()
                    daemon.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoind", required=True)
    parser.add_argument("--fixture-binary", default="target/debug/examples/regtest_fixture")
    parser.add_argument("--output", default="evidence/pq04_regtest.json")
    run(parser.parse_args())
