#!/usr/bin/env python3
"""Qualify native reserve witnesses against a fresh, offline Bitcoin Core regtest."""

import argparse
import base64
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import platform
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

PATCH_REVISION = "486de726b3e60d3f075b860e0c6fe84af09d02df"
OPENER = build_opener(ProxyHandler({}))
FEE_SATS = 20_000
FUNDING_SATS = 100_000_000


class RpcError(RuntimeError):
    pass


def rpc(port, cookie, method, *params, wallet=False):
    request = Request(
        f"http://127.0.0.1:{port}/" + ("wallet/reserve" if wallet else ""),
        json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": "sig03"}).encode(),
        {"Authorization": "Basic " + base64.b64encode(cookie).decode(), "Content-Type": "application/json"},
    )
    try:
        response = OPENER.open(request, timeout=30)
    except HTTPError as exc:
        response = exc
    with response:
        payload = json.loads(response.read(), parse_float=Decimal)
    if payload.get("error"):
        raise RpcError(payload["error"])
    return payload["result"]


def local_port():
    with socket.socket() as token:
        token.bind(("127.0.0.1", 0))
        return token.getsockname()[1]


def wait_rpc(process, port, cookie_path):
    for _ in range(300):
        if process.poll() is not None:
            raise RuntimeError(f"Bitcoin Core exited with {process.returncode}")
        if cookie_path.is_file():
            try:
                cookie = cookie_path.read_bytes().strip()
                rpc(port, cookie, "getblockchaininfo")
                return cookie
            except (URLError, RpcError, OSError, ValueError):
                pass
        time.sleep(0.1)
    raise TimeoutError("Bitcoin Core RPC startup timed out")


def fixture(binary, request, rejection=None):
    proc = subprocess.run([binary], input=json.dumps(request).encode(), capture_output=True, timeout=60)
    if rejection is not None:
        if proc.returncode != 1 or rejection not in proc.stderr.decode(errors="replace"):
            raise RuntimeError((proc.returncode, proc.stderr.decode(errors="replace")))
        return None
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode(errors="replace"))
    return json.loads(proc.stdout)


def run_chain(call, binary, experimental):
    def state():
        deployments = call("getdeploymentinfo")["deployments"]
        return {
            "chain": call("getblockchaininfo")["chain"],
            "network_active": call("getnetworkinfo")["networkactive"],
            "p2mr": deployments.get("p2mr", {}).get("active", False),
            "pqsig": deployments.get("pqsig", {}).get("active", False),
        }

    pre_activation = state()
    assert pre_activation == {"chain": "regtest", "network_active": False, "p2mr": False, "pqsig": False}
    fixture(binary, {"operation": "provision", "profile": "p2mr", "node": pre_activation},
            rejection="experimental P2MR")
    call("createwallet", "reserve")
    miner = call("getnewaddress", "", "bech32", wallet=True)
    destination = call("validateaddress", miner)["scriptPubKey"]
    call("generatetoaddress", 432 if experimental else 110, miner)
    post_activation = state()
    assert post_activation == {"chain": "regtest", "network_active": False, "p2mr": experimental, "pqsig": experimental}
    activation_height_checked = call("getblockcount")

    def mempool(hex_tx):
        return call("testmempoolaccept", [hex_tx])[0]

    requests = {}
    csv_delay = 0
    profiles = ("p2tr", "p2wsh", "p2mr") if experimental else ("p2tr", "p2wsh")
    for profile in profiles:
        provision = fixture(binary, {"operation": "provision", "profile": profile, "node": post_activation})
        assert provision["address"].startswith("bcrt1")
        assert call("validateaddress", provision["address"])["scriptPubKey"] == provision["script_pubkey"]
        csv_delay = max(csv_delay, provision["recovery_blocks"])
        for path in ("primary", "recovery"):
            txid = call("sendtoaddress", provision["address"], 1, wallet=True)
            raw = call("getrawtransaction", txid, True)
            vout, = [vout["n"] for vout in raw["vout"] if vout["scriptPubKey"]["hex"] == provision["script_pubkey"]]
            requests[(profile, path)] = {
                "operation": "spend", "profile": profile, "node": post_activation,
                "txid": txid, "vout": vout, "path": path, "destination": destination,
                "input_sats": FUNDING_SATS, "output_sats": FUNDING_SATS - FEE_SATS,
            }
    funding_block, = call("generatetoaddress", 1, miner)
    funding_height = call("getblockcount")
    spends = {case: fixture(binary, request) for case, request in requests.items()}
    premature = {}
    for (profile, path), spend in spends.items():
        if path == "recovery":
            rejected = mempool(spend["hex"])
            assert not rejected["allowed"] and "non-BIP68-final" in rejected["reject-reason"], rejected
            premature[profile] = rejected["reject-reason"]

    cases = []
    for path in ("primary", "recovery"):
        if path == "recovery":
            remaining = max(0, csv_delay - 2)
            if remaining:
                call("generatetoaddress", remaining, miner)
        accepted = []
        for profile in profiles:
            spend = spends[(profile, path)]
            result = mempool(spend["hex"])
            assert result["allowed"] and result["vsize"] == spend["vsize"], result
            assert result["fees"]["base"] * 100_000_000 == FEE_SATS
            negatives = {}
            for mutation in ("changed_output", "changed_signature", "changed_control"):
                if spend[mutation] is not None:
                    rejected = mempool(spend[mutation])
                    assert not rejected["allowed"], (profile, path, mutation)
                    negatives[mutation] = {
                        "reason": rejected["reject-reason"], "details": rejected.get("reject-details"),
                    }
            assert call("sendrawtransaction", spend["hex"]) == spend["txid"]
            accepted.append((profile, spend, negatives))
        block, = call("generatetoaddress", 1, miner)
        blocks_after_funding = call("getblockcount") - funding_height
        assert blocks_after_funding == (csv_delay if path == "recovery" else 1)
        for profile, spend, negatives in accepted:
            confirmed = call("getrawtransaction", spend["txid"], True, block)
            assert confirmed["confirmations"] == 1 and confirmed["weight"] == spend["weight"]
            assert confirmed["vout"][0]["value"] * 100_000_000 == FUNDING_SATS - FEE_SATS
            cases.append({
                "profile": profile, "path": path, "txid": spend["txid"], "block": block, "fee_sats": FEE_SATS,
                "vsize": confirmed["vsize"], "weight": confirmed["weight"], "witness_bytes": spend["witness_bytes"],
                "estimated_witness_upper_bound": spend["estimated_witness_upper_bound"],
                "blocks_after_funding": blocks_after_funding, "sign_ns": spend["sign_ns"], "verify_ns": spend["verify_ns"],
                "signer_peak_rss_bytes": spend["signer_peak_rss_bytes"], "negative_mempool_checks": negatives,
            })
    return {
        "chain": "offline regtest", "patch_revision": PATCH_REVISION if experimental else None,
        "pre_activation_gate_rejected": True, "activation_checked_at_height": activation_height_checked,
        "funding_block": funding_block, "recovery_blocks": csv_delay, "premature_recovery": premature,
        "cases": cases,
    }


def peak_resident_bytes(pid):
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return None
    _, marker, remaining = status.partition("VmHWM:")
    return int(remaining.split()[0]) * 1024 if marker else None


def qualify(core, fixture_binary, experimental=True, *, scenario=run_chain, strict_relay=False):
    with tempfile.TemporaryDirectory(prefix="shz-pq-reserve-") as directory:
        datadir = Path(directory)
        port = local_port()
        args = [
            core, "-regtest", f"-datadir={datadir}", "-networkactive=0", "-listen=0", "-listenonion=0",
            "-dnsseed=0", "-discover=0", "-server=1", "-rpcbind=127.0.0.1", f"-rpcport={port}",
            "-fallbackfee=0.0002",
        ]
        if experimental:
            args.extend(["-vbparams=p2mr:0:9223372036854775807", "-vbparams=pqsig:0:9223372036854775807"])
        if strict_relay:
            args.append("-acceptnonstdtxn=0")
        with (datadir / "stdout.log").open("w+") as log:
            process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
            cookie = None
            try:
                cookie = wait_rpc(process, port, datadir / "regtest/.cookie")

                def call(method, *params, **kw):
                    return rpc(port, cookie, method, *params, **kw)

                report = scenario(call, fixture_binary, experimental)
                report["core_peak_rss_bytes"] = peak_resident_bytes(process.pid)
            except Exception:
                log.seek(0)
                print(log.read()[-3500:])
                raise
            finally:
                if cookie is not None and process.poll() is None:
                    try:
                        rpc(port, cookie, "stop")
                    except (OSError, RpcError):
                        pass
                if process.poll() is None:
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.terminate()
                        process.wait(timeout=10)
    report["platform"] = platform.platform()
    report["peak_vram_bytes"] = None
    report["core_binary_sha256"] = hashlib.sha256(core.read_bytes()).hexdigest()
    if fixture_binary is not None:
        report["signer_binary_sha256"] = hashlib.sha256(fixture_binary.read_bytes()).hexdigest()
    report["core_version"] = subprocess.check_output([core, "--version"], text=True).splitlines()[0]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--stock", action="store_true", help="run only the current-consensus P2TR and P2WSH paths")
    args = parser.parse_args()
    report = qualify(args.bitcoind.resolve(strict=True), args.fixture.resolve(strict=True), not args.stock)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    print(f"Confirmed {len(report['cases'])} independent reserve spends on {report['chain']}")


if __name__ == "__main__":
    main()
