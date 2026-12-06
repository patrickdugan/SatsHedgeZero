#!/usr/bin/env python3
"""Drive signed windows through five private, separately funded Char nodes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from decimal import Decimal
import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

BASELINE = Path(__file__).resolve().parents[1] / "shz_char_01"
sys.path[:0] = [str(BASELINE), str(BASELINE / "upstream")]
from cli_demo import Client, distribution
from qualify_native import GENESIS, REVISION, Rpc, save, wait_until
from qualify_router import domain_hash


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*argv):
    return subprocess.check_output(argv, text=True, stderr=subprocess.PIPE, timeout=30)


class Node:
    def __init__(self, binary, folder, rpc_port, p2p_port):
        folder.mkdir()
        self.rpc = Rpc(rpc_port, folder / "regtest" / ".cookie")
        self.rpc_address = f"127.0.0.1:{rpc_port}"
        self.p2p_address = f"127.0.0.1:{p2p_port}"
        self.flags = [
            "-regtest", "-server=1", "-daemon=0", "-listen=1", "-listenonion=0",
            "-discover=0", "-dnsseed=0", "-fixedseeds=0", "-connect=0",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            f"-bind={self.p2p_address}", f"-port={p2p_port}", f"-rpcport={rpc_port}",
            "-charenable=1", "-charpeertarget=0", "-charbatchverifyminconnseconds=0",
            "-charattestintervalms=86400000", "-charprocessintervalms=50",
            "-charstakeepochlength=18", "-charstakeactivationlag=2",
            "-fallbackfee=0.00001", "-par=1",
        ]
        self.console = folder / "console.log"
        with self.console.open("wb") as log:
            self.process = subprocess.Popen(
                [str(binary), f"-datadir={folder}", *self.flags],
                stdout=log, stderr=subprocess.STDOUT,
            )

    def call(self, method, args=None):
        return self.rpc.call(method, args)

    def close(self):
        if self.process.poll() is None:
            try:
                self.call("stop")
            except (OSError, RuntimeError):
                self.process.terminate()
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def setup(nodes, pool):
    def wallet(node):
        result = wait_until(lambda: node.call("getblockchaininfo"), 45, "node startup")
        require(result["chain"] == "regtest" and node.call("getblockhash", [0]) == GENESIS,
                "private regtest required")
        node.call("createwallet", ["operator"])
        return node.call("getnewaddress")

    addresses = list(pool.map(wallet, nodes))
    for index, node in enumerate(nodes):
        for peer in nodes[index + 1:]:
            node.call("addnode", [peer.p2p_address, "onetry"])
    peers = wait_until(lambda: ready_peers(nodes), 30, "four P2P peers per node")
    miner = nodes[0]
    miner.call("generatetoaddress", [101, addresses[0]])
    funding = [miner.call("sendtoaddress", [address, 3.0]) for address in addresses[1:]]
    [funded] = miner.call("generatetoaddress", [1, addresses[0]])
    wait_until(lambda: all(node.call("getbestblockhash") == funded for node in nodes),
               60, "funded node tips")
    wait_until(lambda: all(Decimal(node.call("getbalance")) >= Decimal("2.5") for node in nodes),
               30, "confirmed balance in all five wallets")
    anchors = [node.call("walletcreatetaprootoutputforcharbond")["txid"] for node in nodes]
    require(len(set(anchors)) == 5, "duplicate anchor")
    stakes = [node.call("fundcharstake", [anchor, 0.1])["txid"]
              for node, anchor in zip(nodes, anchors)]
    expected_mempool = set(anchors + stakes)
    wait_until(lambda: expected_mempool.issubset(miner.call("getrawmempool")),
               45, "native bond and stake propagation to miner")
    miner.call("generatetoaddress", [1, addresses[0]])
    height = miner.call("getblockcount")
    activation = ((height + 17) // 18) * 18 + 36
    anchor = miner.call("generatetoaddress", [activation - height, addresses[0]])[-1]
    wait_until(lambda: all(node.call("getbestblockhash") == anchor for node in nodes),
               60, "activation tip on every node")

    def stake_snapshot(node):
        def active():
            result = node.call("getcharstakesnapshotinfo", [anchor])
            return result if result.get("active") and Decimal(result["total_weight"]) == Decimal("0.5") else None
        return wait_until(active, 60, "all five bonds active in snapshot")

    snapshots = list(pool.map(stake_snapshot, nodes))
    return {
        "funding_transactions": funding, "anchors": anchors, "stake_transactions": stakes,
        "anchor": {"height": activation, "block_hash": list(bytes.fromhex(anchor))},
        "native_snapshots": snapshots,
        "peer_counts": peers,
    }


def ready_peers(nodes):
    counts = [len(node.call("getpeerinfo")) for node in nodes]
    return counts if counts == [4] * 5 else None


def run_windows(args, root, nodes, receipt, pool):
    folder = root / "routers"
    pins = root / "recovery-pins"
    pins.mkdir()
    domain = f"SHZ-CHAR-02/native/signed-window/{args.window_ms}".encode().hex()
    receipt["domain_preimage_hex"] = domain
    run(str(args.router), "--make-regtest-demo", str(folder))
    fixture = json.loads(run(str(args.fixture), str(folder / "config.json"), str(args.window_ms * 1000)))
    anchors = receipt["network"]["anchors"]
    for index, node in enumerate(nodes):
        path = folder / f"signer-{index}.json"
        config = json.loads(path.read_text())
        config["registry"]["allocations"] = fixture["allocations"]
        config["lanes"] = fixture["lanes"]
        gate = config["gate"]
        gate["electorate"]["domain"] = domain_hash(domain)
        gate["electorate"]["anchor"] = receipt["network"]["anchor"]
        for member, bond in zip(gate["electorate"]["members"], anchors):
            member["anchor"] = list(bytes.fromhex(bond))
            member["weight"] = 10_000_000
        gate.update(mode="native", first_ballot=0, ingress_policy=fixture["policy"],
                    certified_window={"version": "v1", "interval_us": args.window_ms * 1000,
                                      "max_pending_perps": 32, "max_cut_intents": 8})
        config["native"] = {"address": node.rpc_address, "cookie_file": str(node.rpc.cookie),
                            "domain_preimage_hex": domain, "timeout_ms": 30_000 if args.settle else 5_000,
                            "batch_rpc_reads": args.batch_rpc_reads}
        identity = config["signer"]["identity"]
        identity["domain"] = domain_hash(domain)
        identity["operator_anchor"] = list(bytes.fromhex(anchors[index]))
        path.write_text(json.dumps(config) + "\n")

    with ExitStack() as services:
        clients = []
        for index in range(5):
            client = Client(args.router, folder, index, mock=False)
            client.tip_path = pins / f"router-{index}.json"
            clients.append(client)
            services.callback(client.close)
        opening = [client.call("status") for client in clients]
        require(all(s["gate"]["next_ballot"] == 0 for s in opening), "router already operated")
        for client in clients:
            require(client.call("schedule_domain", info="SHZ-CHAR-02 private signed workload")["scheduled"],
                    "domain scheduling failed")
        jobs = workload_jobs(args, fixture, clients[0])
        for ballot, (now, workload) in enumerate(jobs):
            infos = wait_until(lambda: aligned_domain(nodes, domain, ballot), 30, "common native cursor")
            leaders = [i for i, info in enumerate(infos) if info["is_next_leader_mine"]]
            require(len(leaders) == 1, "expected a unique native leader")
            leader = leaders[0]
            entry = {"ballot": ballot, "leader": leader, "cutoff_us": now}
            receipt["ballots"].append(entry)
            start = time.perf_counter()
            commands = (clients[leader].call("plan_window", **workload)
                        if "candidates" in workload else workload)
            prepared = clients[leader].call("propose", commands=commands, window=[now, now + 1])
            entry["plan_and_propose_ms"] = elapsed_ms(start)
            proposal = prepared["proposal"]
            payload = {"proposal": proposal, "commands": commands}
            start = time.perf_counter()
            votes = list(pool.map(lambda c: c.call("vote", **payload)["vote"], clients))
            entry["five_concurrent_app_votes_ms"] = elapsed_ms(start)
            votes.sort(key=lambda vote: vote["anchor"])
            certificate = {"proposal": prepared["digest"], "votes": votes[:4]}
            entry.update(proposal=proposal, commands=commands, certificate=certificate)
            start = time.perf_counter()
            if args.settle and ballot == 0:
                # The snapshot permits explicit bootstrap staging only at ballot
                # zero. Later custody rounds still use normal leader publication.
                digest = bytes(prepared["digest"]).hex()
                for node in nodes:
                    require(node.call("addreferendumvote", [[{domain: digest}], "init"])[domain],
                            "explicit native settlement staging rejected")
                entry["staged_native_attestations"] = list(pool.map(lambda n: n.call("attestbonds"), nodes))
            else:
                require(clients[leader].call("publish", **payload)["published"], "native publish failed")
                observers = [i for i in range(5) if i != leader]
                # An unsolicited wake can advance another tracked native ballot.
                digest = bytes(prepared["digest"]).hex()
                if args.follower_local_wake:
                    # One worker per follower. Do not wake a follower based on
                    # another node's view. Store partial diagnostics on failure.
                    traces = {str(i): {} for i in observers}
                    entry["native_phase_trace"] = {
                        "leader_publish_return_ms": elapsed_ms(start),
                        "followers": traces,
                    }
                    def wake(i):
                        return follower_wake(
                            nodes[i], clients[i], domain, ballot, prepared["digest"],
                            infos[leader]["next_leader_bond"],
                            bytes(proposal["context"]["anchor"]["block_hash"]).hex(),
                            start, traces[str(i)],
                        )
                    list(pool.map(wake, observers))
                else:
                    wait_until(lambda: any(leader_seen(nodes[i], infos[leader]["next_leader_bond"], digest)
                                           for i in (observers if args.settle else observers[:1])),
                               30, "leader vote propagation")
                    followers = [client for i, client in enumerate(clients) if i != leader]
                    list(pool.map(lambda c: c.call("request_attestation"), followers))
            decisions = list(pool.map(lambda c: wait_until(
                lambda: decision(c, ballot, prepared["digest"]), 75 if args.settle else 30,
                "exact native decision"), clients))
            entry["native_publish_to_all_rolls_ms"] = elapsed_ms(start)
            entry["native_rolls"] = decisions
            require(all(item["payload"] == decisions[leader]["payload"] for item in decisions),
                    "native decision mismatch")
            start = time.perf_counter()
            applied = list(pool.map(lambda c: c.call("apply", certificate=certificate, **payload), clients))
            entry["five_concurrent_native_verify_and_wal_ms"] = elapsed_ms(start)
            entry["physical_tips"] = [x["journal_tip"] for x in applied]
            entry["logical_tip"] = applied[0]["receipt"]["logical_tip"]
            entry["outcomes"] = applied[0]["receipt"]["outcomes"]
            # Independent nodes may supply different valid native quorum subsets.
            # Their physical WAL bytes can differ even when the execution agrees.
            for replica in applied:
                view = replica["receipt"]
                require(view["logical_tip"] == entry["logical_tip"] and view["outcomes"] == entry["outcomes"]
                        and view["proposal"] == prepared["digest"] and view["ballot"] == ballot,
                        "replicas diverged in logical state")
        outcomes = [entry["outcomes"] for entry in receipt["ballots"][1:3]]
        accepted = sum(o["accepted"] and o["detail"].startswith("due:") for seq in outcomes for o in seq)
        fills = sum(o["detail"].startswith("Some(Filled(") for seq in outcomes for o in seq)
        cancellations = sum(o["detail"].startswith("Some(Cancelled(") for seq in outcomes for o in seq)
        require((accepted, fills, cancellations) == (4, 1, 1), "signed workload did not execute")
        receipt["trading"] = {"accepted_signed_orders": accepted, "fills": fills, "cancellations": cancellations}
        if args.settle:
            settlements = [client.call("batch", sequence=1) for client in clients]
            require(all(batch == settlements[0] for batch in settlements)
                    and settlements[0]["batch"]["phase"] == "Committed"
                    and settlements[0]["acknowledgement"]["disposition"] == "Commit",
                    "replicated owner approvals and channel acknowledgements did not commit")
            receipt["committed_batch"] = settlements[0]
        for index, client in enumerate(clients):
            pinned = client.call("status")
            save(client.tip_path, pinned["journal_tip"])
            signer_pin = pins / f"signer-{index}.json"
            save(signer_pin, pinned["signer_tip"])
            path = folder / f"signer-{index}.json"
            cfg = json.loads(path.read_text())
            cfg["signer"]["minimum_tip_file"] = str(signer_pin)
            path.write_text(json.dumps(cfg) + "\n")
            client.close()
            recovered = Client(args.router, folder, index, restart=False, mock=False,
                               minimum_tip=client.tip_path)
            services.callback(recovered.close)
            require(recovered.call("status") == pinned, "recovered state differs from pinned state")
            receipt["reopened"].append({"node": index, "router": pinned["journal_tip"], "signer": pinned["signer_tip"]})


def aligned_domain(nodes, domain, ballot):
    infos = [node.call("getdomaininfo", [domain]) for node in nodes]
    return infos if all(x["next_ballot"] == ballot for x in infos) else None


def workload_jobs(args, fixture, client):
    yield fixture["mark"]["logical_time_us"], {"commands": [fixture["mark"]]}
    for window in fixture["windows"]:
        yield window["cutoff_us"], window
    if not args.settle:
        return

    def encode(event, now):
        command = client.call("encode_command", logical_time_us=now, command={
            "event": event, "admin_signature": None, "mark_packet": None,
        })["command"]
        return {"commands": [command]}

    def sign(owner, digest):
        return json.loads(run(str(args.fixture), "sign", str(owner), bytes(digest).hex()))

    now = fixture["windows"][-1]["cutoff_us"] + 1
    yield now, encode("Seal", now)
    batch = client.call("batch", sequence=1)["batch"]
    require(batch["phase"] == "Sealed" and batch["leg_count"] == 1, "expected one sealed fill")
    approvals = [{"channel": a["channel"], "signature": sign(a["channel"]["txid"][0], a["approval_message"])}
                 for a in batch["accounts"]]
    yield now + 1, encode({"Prepare": {"sequence": 1, "approvals": approvals}}, now + 1)
    require(client.call("batch", sequence=1)["batch"]["phase"] == "Prepared", "approval did not prepare")

    channels = []
    for account in batch["accounts"]:
        outpoint = account["channel"]
        owner = outpoint["txid"][0]
        previous = client.call("account", channel=outpoint)["head"]
        next_head = {"revision": previous["revision"] + 1, "commitment": previous["commitment"] + 1,
                     "state": [owner + 60] * 32}
        ack = {"channel": outpoint, "previous": previous, "next": next_head, "evidence": [owner + 70] * 32,
               "fee_evidence": [0] * 32, "signatures": [{"r_x": [0] * 32, "s": [0] * 32}] * 3}
        digest = client.call("ack_message", sequence=1, disposition="Commit", ack=ack)["message"]
        ack["signatures"] = [sign(n, digest) for n in (owner, owner + 30, owner + 40)]
        channels.append(ack)
    yield now + 2, encode({"Resolve": {"bundle": {
        "sequence": 1, "batch": batch["digest"], "disposition": "Commit", "channels": channels,
    }}}, now + 2)


def elapsed_ms(start):
    return round((time.perf_counter() - start) * 1000, 3)


def leader_seen(node, anchor, digest, *, domain_key=None, block_hash=None):
    bonds = node.call("getallcharbonds")
    latest = next((b.get("attestations", {}).get("ballot_number") for b in bonds if b["txid"] == anchor), None)
    if latest is None:
        return False
    for ballot in range(latest, max(-1, latest - 3), -1):
        attestation = node.call("getattestationforbondatballot", [anchor, ballot])
        if block_hash is not None and attestation.get("block_hash") != block_hash:
            continue
        if any(entry.get("value") == digest
               and (domain_key is None or entry.get("key") == domain_key)
               for entry in attestation.get("entries", [])):
            return True
    return False


def follower_wake(node, client, domain, ballot, digest, leader_bond,
                  block_hash, started, trace):
    """Experiment only: confirm each follower's own view before one wake.

    The RPC is not an atomic compare-and-wake. A cursor race after the last
    read remains possible; never retry an ambiguous wake or advance the app.
    """
    domain_key = bytes(domain_hash(domain)).hex()
    digest_hex = bytes(digest).hex()
    deadline = time.monotonic() + 30
    def inspect():
        info = node.call("getdomaininfo", [domain])
        cursor = info["next_ballot"]
        if cursor > ballot:
            if decision(client, ballot, digest) is None:
                raise ValueError("advanced native cursor lacks exact decision")
            return "already_decided"
        if cursor != ballot:
            return None
        if leader_seen(node, leader_bond, digest_hex, domain_key=domain_key,
                       block_hash=block_hash):
            # Check the cursor again after the independent attestation reads.
            if node.call("getdomaininfo", [domain])["next_ballot"] != ballot:
                return None
            return "ready"
        return None
    try:
        while time.monotonic() < deadline:
            state = inspect()
            if state == "already_decided":
                trace["disposition"] = state
                trace["ready_ms"] = elapsed_ms(started)
                return
            if state == "ready":
                trace["ready_ms"] = elapsed_ms(started)
                trace["disposition"] = "wake_attempted"
                client.call("request_attestation")
                trace["wake_return_ms"] = elapsed_ms(started)
                trace["disposition"] = "wake_returned"
                return
            time.sleep(0.2)
        raise RuntimeError("follower did not observe exact leader vote before deadline")
    except Exception as error:
        trace["failure_type"] = type(error).__name__
        trace["failure_ms"] = elapsed_ms(started)
        raise


def decision(client, ballot, digest):
    for row in client.call("poll", start=ballot, end=ballot)["resolutions"]:
        if "UnsafeSkip" in row:
            raise ValueError("legacy impossible roll cannot advance the router")
        if "Decision" in row:
            item = row["Decision"]
            if item["payload"] != digest:
                raise ValueError("decided payload differs from signed proposal")
            return item
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("char-source", "bitcoind", "router", "fixture", "output"):
        parser.add_argument(f"--{name}", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--window-ms", type=int, choices=[25, 50, 100, 250, 500], default=100)
    parser.add_argument("--settle", action="store_true", help="certify fixture owner approvals and channel heads")
    parser.add_argument("--batch-rpc-reads", action="store_true",
                        help="enable bounded read-only JSON-RPC batch transport in router processes")
    parser.add_argument("--follower-local-wake", action="store_true",
                        help="wait for each follower's exact leader vote before one asynchronous wake")
    args = parser.parse_args()
    require({link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))} == {"lo"},
            "run only in an isolated loopback network namespace")
    require(run("git", "-C", str(args.char_source), "rev-parse", "HEAD").strip() == REVISION,
            "unexpected upstream commit")
    require(not run("git", "-C", str(args.char_source), "status", "--porcelain", "--untracked-files=no").strip(),
            "upstream source changes")
    receipt = {
        "schema": "shz-char-02-native-window/v1", "upstream_revision": REVISION,
        "genesis": GENESIS, "window_ms": args.window_ms, "signed_settlement_requested": args.settle,
        "single_host": True, "native_nodes": 5, "batch_rpc_reads": args.batch_rpc_reads,
        "follower_local_wake": args.follower_local_wake,
        "distinct_administrative_operators": False, "network_qdisc": run("tc", "qdisc", "show", "dev", "lo").strip(),
        "sha256": {name: sha(getattr(args, name)) for name in ("bitcoind", "router", "fixture")},
        "runner_sha256": sha(Path(__file__)), "ballots": [], "reopened": [], "qualified": False,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="shz-char02-private-") as directory, ThreadPoolExecutor(5) as pool:
        root = Path(directory)
        nodes = []
        try:
            with ExitStack() as reservations:
                ports = []
                for _ in range(10):
                    sock = reservations.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", 0))
                    ports.append(sock.getsockname()[1])
            for i in range(5):
                nodes.append(Node(args.bitcoind, root / f"node-{i}", *ports[2*i:2*i+2]))
                if args.settle:
                    nodes[-1].rpc.timeout = 90
            receipt["network"] = setup(nodes, pool)
            run_windows(args, root, nodes, receipt, pool)
            rows = receipt["ballots"][1:3]
            receipt["distributions_ms"] = {key: distribution([row[key] for row in rows])
                for key in rows[0] if key.endswith("_ms")}
            receipt["qualified"] = True
        except Exception as error:
            receipt["failure"] = str(error)
            raise
        finally:
            for node in nodes:
                node.close()
            receipt["native_rpc"] = [node.rpc.evidence for node in nodes]
            save(args.output, receipt)
    print(json.dumps({"receipt": str(args.output), "qualified": receipt["qualified"], "trading": receipt["trading"]}))


if __name__ == "__main__":
    main()
