#!/usr/bin/env python3
"""Build-independent native qualification against a pinned private Char regtest.

The caller supplies locally built upstream binaries and the Rust native_probe.
All coins and five anchors are created on an isolated throwaway regtest chain.
Receipts contain public RPC evidence; RPC cookie and wallet files stay temporary.
"""
from __future__ import annotations
import argparse
import base64
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

REVISION = "36a0fa8a88cf4373d00f4a7973d19b223bed6952"
GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def save(path: Path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, default=str) + "\n")
    temporary.replace(path)


class Rpc:
    def __init__(self, port: int, cookie: Path):
        self.url = f"http://127.0.0.1:{port}/"
        self.cookie = cookie
        self.sequence = 0
        self.evidence = []
        self.timeout = 15

    def call(self, method: str, params=None):
        self.sequence += 1
        params = [] if params is None else params
        authorization = base64.b64encode(self.cookie.read_bytes().strip()).decode()
        request = urllib.request.Request(self.url, json.dumps({
            "jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params,
        }).encode(), headers={"Authorization": "Basic " + authorization,
                             "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            data = json.loads(response.read(16 * 1024 * 1024 + 1), parse_float=Decimal)
        if data.get("error"):
            error = data["error"]
            raise RuntimeError(f"{method}: RPC error {error.get('code')}: {error.get('message')}")
        if data.get("id") != self.sequence:
            raise RuntimeError("RPC reply identity mismatch")
        result = data["result"]
        self.evidence.append({"method": method, "params": params, "result": result})
        return result


def wait_until(predicate, seconds: int, label: str):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, RuntimeError) as error:
            last = type(error).__name__
        time.sleep(0.2)
    raise RuntimeError(f"timeout waiting for {label}; last error type={last}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--char-source", type=Path, required=True)
    parser.add_argument("--bitcoind", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--router-binary", type=Path)
    parser.add_argument("--domain-preimage-hex", default=b"SHZ-CHAR-01/native/qualification/v1".hex())
    parser.add_argument("--receipts", type=Path, required=True)
    args = parser.parse_args()
    args.receipts.mkdir(parents=True, exist_ok=True)
    actual = subprocess.check_output(["git", "-C", str(args.char_source), "rev-parse", "HEAD"], text=True).strip()
    if actual != REVISION:
        raise SystemExit("upstream revision mismatch")
    if subprocess.check_output(["git", "-C", str(args.char_source), "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise SystemExit("upstream tracked source differs from revision")
    provenance = {
        "upstream_revision": actual,
        "bitcoind_sha256": hashlib.sha256(args.bitcoind.read_bytes()).hexdigest(),
        "genesis": GENESIS,
        "local_anchors": 5,
        "local_operators": 1,
        "stake_sats_per_anchor": 10_000_000,
        "qualified": False,
        "native_qualified": False,
        "router_requested": args.router_binary is not None,
        "router_qualified": False,
    }
    process = None
    rpc = None
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="shz-char-private-regtest-") as temporary:
        datadir = Path(temporary)
        # Cargo may rebuild target/debug concurrently. Every process in this run
        # executes a fixed copied artifact; receipts hash that exact file.
        probe_binary = datadir / "native_probe"
        shutil.copy2(args.probe.resolve(), probe_binary)
        provenance["probe_sha256"] = hashlib.sha256(probe_binary.read_bytes()).hexdigest()
        router_binary = None
        if args.router_binary:
            router_binary = datadir / "shz-char-router"
            shutil.copy2(args.router_binary.resolve(), router_binary)
            provenance["router_sha256"] = hashlib.sha256(router_binary.read_bytes()).hexdigest()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        flags = ["-regtest", f"-datadir={datadir}", "-server=1", "-daemon=0", "-listen=0",
                 "-discover=0", "-dnsseed=0", "-connect=0", "-networkactive=0",
                 "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}",
                 "-charenable=1", "-charpeertarget=0", "-charbatchverifyminconnseconds=0",
                 "-charattestintervalms=86400000", "-charprocessintervalms=50",
                 "-charstakeepochlength=18", "-charstakeactivationlag=2", "-fallbackfee=0.00001"]
        provenance["node_flags"] = [flag for flag in flags if not flag.startswith(("-datadir=", "-rpcport="))]
        try:
            with (datadir / "stdout.log").open("wb") as output:
                process = subprocess.Popen([str(args.bitcoind.resolve()), *flags], stdout=output, stderr=subprocess.STDOUT)
            rpc = Rpc(port, datadir / "regtest" / ".cookie")
            info = wait_until(lambda: rpc.call("getblockchaininfo"), 45, "node startup")
            if info["chain"] != "regtest" or rpc.call("getblockhash", [0]) != GENESIS:
                raise RuntimeError("private regtest identity check failed")
            rpc.call("createwallet", ["qualification"])
            address = rpc.call("getnewaddress")
            rpc.call("generatetoaddress", [101, address])
            # The Char wallet RPC does not wait for tip notifications itself.
            wait_until(lambda: Decimal(rpc.call("getbalance")) >= Decimal("2.5"),
                       15, "mature wallet balance")
            anchors = []
            for _ in range(5):
                anchor = rpc.call("walletcreatetaprootoutputforcharbond")
                anchors.append(anchor["txid"])
                rpc.call("fundcharstake", [anchor["txid"], 0.1])
            if len(set(anchors)) != 5:
                raise RuntimeError("duplicate native anchor")
            rpc.call("generatetoaddress", [1, address])
            height = rpc.call("getblockcount")
            activation = ((height + 17) // 18) * 18 + 36
            rpc.call("generatetoaddress", [activation - height, address])
            tip = rpc.call("getbestblockhash")
            def active_snapshot():
                result = rpc.call("getcharstakesnapshotinfo", [tip])
                return result if result.get("active") and Decimal(result["total_weight"]) == Decimal("0.5") else None
            snapshot = wait_until(active_snapshot, 60, "five active stake anchors")
            stakes = [rpc.call("explaincharbondstake", [anchor, tip]) for anchor in anchors]
            if any(not stake["included"] or stake["locally_ignored"] for stake in stakes):
                raise RuntimeError("an enrolled anchor is inactive or ignored")
            anchors_file = datadir / "anchors.json"
            save(anchors_file, anchors)
            domain = args.domain_preimage_hex
            result = subprocess.run([str(probe_binary), f"127.0.0.1:{port}", str(rpc.cookie), domain, str(anchors_file)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, text=True)
            if result.returncode:
                (args.receipts / "native-probe-error.txt").write_text(result.stderr)
                raise RuntimeError(f"Rust native probe failed with exit {result.returncode}")
            receipt = json.loads(result.stdout, parse_float=Decimal)
            if receipt.get("qualified") is not True:
                raise RuntimeError("Rust probe did not qualify")
            save(args.receipts / "native-observation.json", receipt)
            provenance.update(native_qualified=True, anchor_height=activation, anchor_hash=tip,
                              native_proofs=len(receipt["observation"]["decision"]["proofs"]),
                              native_endorsed_sats=receipt["observation"]["endorsed_weight"])
            if args.router_binary:
                helper = Path(__file__).with_name("qualify_router.py")
                output = args.receipts / "native-router.json"
                result = subprocess.run([sys.executable, str(helper), "--rpc", f"127.0.0.1:{port}",
                                         "--cookie", str(rpc.cookie), "--domain-preimage-hex",
                                         b"SHZ-CHAR-01/native/router-qualification/v1".hex(),
                                         "--anchors", str(anchors_file), "--binary", str(router_binary),
                                         "--output", str(output.resolve())],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=240, text=True)
                if result.returncode:
                    (args.receipts / "native-router-error.txt").write_text(result.stderr)
                    raise RuntimeError(f"native router qualification failed with exit {result.returncode}")
                router_receipt = json.loads(output.read_text())
                if router_receipt.get("qualified") is not True:
                    raise RuntimeError("router helper did not qualify")
                if router_receipt.get("binary_sha256") != provenance["router_sha256"]:
                    raise RuntimeError("router artifact hash changed during qualification")
                provenance["router_qualified"] = True
            provenance["qualified"] = True
        except Exception as error:
            provenance["qualified"] = False
            provenance["failure"] = str(error)
            raise
        finally:
            if rpc:
                save(args.receipts / "regtest-setup-rpc.json", rpc.evidence)
                try:
                    rpc.call("stop")
                except Exception:
                    pass
            if process:
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            provenance["elapsed_seconds"] = round(time.monotonic() - started, 3)
            save(args.receipts / "qualification.json", provenance)
            # Node console output contains paths and public diagnostics, never the
            # RPC cookie. Wallet data and the cookie are deleted with the tempdir.
            if (datadir / "stdout.log").exists():
                shutil.copyfile(datadir / "stdout.log", args.receipts / "node-console.log")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
