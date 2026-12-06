#!/usr/bin/env python3
"""Reproduce upstream skip and null-fill and verify a durable application halt."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from native_windows import (
    Client, GENESIS, Node, REVISION, domain_hash, require, run, save, setup, sha, wait_until,
)


def drill(nodes, root, args, network, case, pool, state):
    wallet = nodes[0]
    folder = root / case
    domain = f"SHZ-CHAR-02/fault/{case}".encode().hex()
    run(str(args.router), "--make-regtest-demo", str(folder))
    path = folder / "config.json"
    cfg = json.loads(path.read_text())
    cfg["gate"].update(mode="native", first_ballot=0)
    e = cfg["gate"]["electorate"]
    e.update(domain=domain_hash(domain), anchor=network["anchor"])
    for member, anchor in zip(e["members"], network["anchors"]):
        member.update(anchor=list(bytes.fromhex(anchor)), weight=10_000_000)
    cfg["native"] = {"address": wallet.rpc_address, "cookie_file": str(wallet.rpc.cookie),
                     "domain_preimage_hex": domain, "timeout_ms": 5000}
    save(path, cfg)
    client = Client(args.router, folder, None, mock=False)
    try:
        before = client.call("status")
        require(before["gate"]["next_ballot"] == 0 and not before["gate"]["frozen"], "unexpected initial gate")
        state.update(domain_preimage_hex=domain, before=before)
        for node in nodes:
            require(node.call("domain_registry", ["schedule", domain, "private CHAR fault drill"])["success"],
                    "domain scheduling failed")
        if case == "quorum":
            seed_application_ballot(args, folder, cfg, client, nodes, domain, pool, state)
            return
        cursor = 0
        if case == "impossible":
            for index, node in enumerate(nodes):
                vote = "abcd" if index < 3 else "bcde"
                require(node.call("addreferendumvote", [[{domain: vote}], "init"])[domain],
                        "split vote staging rejected")
        else:
            cursor = seed_application_ballot(args, folder, cfg, client, nodes, domain, pool)
            before = client.call("status")
            state["before"] = before
            # DEFAULT_SECONDS_TO_WAIT_FOR_NEXT_BALLOT is 20 for this revision.
            # Seed the local trackers before crossing the threshold with no proposal.
            time.sleep(22)
        list(pool.map(lambda n: n.call("attestbonds", [True]), nodes))
        expected = "impossible" if case == "impossible" else "decision"

        def resolved():
            [row] = wallet.call("getreferendumresolution", [domain, cursor, cursor, 2])
            if not row["found"]:
                return None
            if row["resolution_type"] != expected:
                raise ValueError(f"expected {expected}; received {row['resolution_type']}")
            if case == "null":
                require(row["decision_roll"]["data"] == "", "native decision was not null-fill")
            return row

        state["raw_native_roll"] = wait_until(resolved, 30, case)
        now = 2_000_100
        cmd = client.call("encode_command", logical_time_us=now, command={
            "event": {"Process": {"now": now}}, "admin_signature": None, "mark_packet": None,
        })["command"]
        state["proposal_error"] = client.call("propose", commands={"commands": [cmd]}, window=[now, now + 1],
                                              expect_error=True)
        after = client.call("status")
        state["after"] = after
        require(after["gate"]["frozen"] and after["gate"]["logical_tip"] == before["gate"]["logical_tip"]
                and after["gate"]["next_ballot"] == cursor and after["gate"]["parent"] == before["gate"]["parent"],
                "native fault changed the application cursor or failed to persist the freeze")
        limit = root / f"{case}-pinned.json"
        save(limit, after["journal_tip"])
        client.close()
        recovered = Client(args.router, folder, None, mock=False, minimum_tip=limit)
        try:
            state["replayed"] = recovered.call("status")
            require(state["replayed"] == after, "pinned replay changed the fault outcome")
            if args.exit_cli is not None:
                state["exit_during_halt"] = exit_during_halt(args, nodes, recovered, after)
        finally:
            recovered.close()
    finally:
        client.close()


def seed_application_ballot(args, folder, config, coordinator, nodes, domain, pool, recovery=None):
    with ExitStack() as services:
        clients = []
        for i, node in enumerate(nodes):
            path = folder / f"signer-{i}.json"
            signer = json.loads(path.read_text())["signer"]
            cfg = json.loads(json.dumps(config))
            cfg["signer"] = signer
            cfg["native"].update(address=node.rpc_address, cookie_file=str(node.rpc.cookie))
            member = cfg["gate"]["electorate"]["members"][i]
            signer["identity"].update(domain=domain_hash(domain), operator_anchor=member["anchor"])
            save(path, cfg)
            client = Client(args.router, folder, i, mock=False)
            services.callback(client.close)
            clients.append(client)
        now = 2_000_000
        command = coordinator.call("encode_command", logical_time_us=now, command={
            "event": {"Process": {"now": now}}, "admin_signature": None, "mark_packet": None,
        })["command"]
        commands = {"commands": [command]}
        prepared = coordinator.call("propose", commands=commands, window=[now, now + 1])
        payload = {"proposal": prepared["proposal"], "commands": commands}
        digest = bytes(prepared["digest"]).hex()
        active = 5 if recovery is None else 3
        if recovery is not None:
            for node in nodes[active:]:
                node.call("setnetworkactive", [False])
            wait_until(lambda: all(node.call("getconnectioncount") == 0 for node in nodes[active:]),
                       15, "two native peers offline")
        votes = list(pool.map(lambda c: c.call("vote", **payload)["vote"], clients[:active]))
        for node in nodes[:active]:
            require(node.call("addreferendumvote", [[{domain: digest}], "init"])[domain],
                    "seed proposal staging rejected")
        if recovery is None:
            list(pool.map(lambda n: n.call("attestbonds", [True]), nodes[:active]))
        else:
            recovery["first_three_attestations"] = list(pool.map(lambda n: n.call("attestbonds"), nodes[:active]))
        if recovery is not None:
            anchors = [bytes(m["anchor"]).hex() for m in config["gate"]["electorate"]["members"]]
            require(all(any(row["bond_id"] == bond for row in signed)
                        for bond, signed in zip(anchors, recovery["first_three_attestations"])),
                    "three local native attestations were not returned")
            [unresolved] = nodes[0].call("getreferendumresolution", [domain, 0, 0, 2])
            require(not unresolved["found"], "three of five bonds authorized a native roll")
            minority = {"proposal": prepared["digest"], "votes": sorted(votes, key=lambda v: v["anchor"])}
            recovery["minority_rejection"] = coordinator.call(
                "apply", certificate=minority, **payload, expect_error=True,
            )
            require(coordinator.call("status") == recovery["before"], "minority changed the application WAL")
            restarted = nodes[3]
            restarted.call("setnetworkactive", [True])
            for node in nodes[:3]:
                restarted.call("addnode", [node.p2p_address, "onetry"])
            wait_until(lambda: restarted.call("getconnectioncount") >= 3, 15, "fourth native peer joins majority")
            votes.append(clients[3].call("vote", **payload)["vote"])
            require(restarted.call("addreferendumvote", [[{domain: digest}], "init"])[domain],
                    "fourth native vote staging rejected")
            recovery["fourth_attestation"] = restarted.call("attestbonds")
            active = 4
            recovery["unresolved_with_two_offline"] = unresolved
        votes.sort(key=lambda vote: vote["anchor"])
        certificate = {"proposal": prepared["digest"], "votes": votes[:4]}
        wait_until(lambda: all(n.call("getdomaininfo", [domain])["next_ballot"] == 1 for n in nodes[:active]),
                   30, "seed proposal resolution")
        applied = coordinator.call("apply", certificate=certificate, **payload)
        if recovery is not None:
            recovery.update(online_after_recovery=active, certificate=certificate, applied=applied,
                            raw_roll=nodes[0].call("getreferendumresolution", [domain, 0, 0, 2])[0])
            require(applied["receipt"]["ballot"] == 0, "recovery advanced a different ballot")
    return 1


def exit_during_halt(args, nodes, client, frozen):
    for node in nodes:
        node.call("setnetworkactive", [False])
    wait_until(lambda: all(node.call("getconnectioncount") == 0 for node in nodes),
               15, "native committee disconnection")
    result = {"native_peer_connections": 0, "during": {}}
    for command in ("dlc-oracle-regtest", "mnr03-regtest"):
        with tempfile.TemporaryFile(mode="w+") as output:
            process = subprocess.Popen([str(args.exit_cli), command, str(args.core)],
                                       stdout=output, stderr=subprocess.PIPE, text=True)
            try:
                result["during"][command] = client.call("status")
                require(result["during"][command] == frozen, "cursor changed during independent exit")
                _, error = process.communicate(timeout=180)
                require(process.returncode == 0, f"{command} failed: {error}")
                output.seek(0)
                result[command] = json.load(output)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    result["after"] = client.call("status")
    require(result["after"] == frozen, "exit changed the application cursor")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("char-source", "bitcoind", "router", "output"):
        parser.add_argument("--" + flag, type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--case", choices=["impossible", "null", "both", "quorum"], default="both")
    for flag in ("exit-cli", "core"):
        parser.add_argument("--" + flag, type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    if (args.exit_cli is None) != (args.core is None) or (args.exit_cli is not None and args.case not in {"impossible", "null"}):
        parser.error("paired --exit-cli and --core require an impossible or null case")
    require({link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))} == {"lo"},
            "run only in an isolated loopback network namespace")
    require(run("git", "-C", str(args.char_source), "rev-parse", "HEAD").strip() == REVISION
            and not run("git", "-C", str(args.char_source), "status", "--porcelain", "--untracked-files=no").strip(),
            "unexpected upstream source")
    receipt = {
        "schema": "shz-char-02-native-halt/v1", "upstream_revision": REVISION, "genesis": GENESIS,
        "bitcoind_sha256": sha(args.bitcoind), "router_sha256": sha(args.router),
        "runner_sha256": sha(Path(__file__)), "passed": False, "cases": {},
    }
    if args.exit_cli is not None:
        receipt["exit_executable_sha256"] = {"core": sha(args.core), "shz_cli": sha(args.exit_cli)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="shz-char02-fault-") as folder, ThreadPoolExecutor(5) as pool:
        root = Path(folder)
        nodes = []
        try:
            with ExitStack() as sockets:
                ports = []
                for _ in range(10):
                    sock = sockets.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", 0))
                    ports.append(sock.getsockname()[1])
            for i in range(5):
                nodes.append(Node(args.bitcoind, root / f"node-{i}", *ports[2*i:2*i+2]))
                nodes[-1].rpc.timeout = 90
            receipt["network"] = setup(nodes, pool)
            for case in ("impossible", "null") if args.case == "both" else (args.case,):
                state = {}
                receipt["cases"][case] = state
                drill(nodes, root, args, receipt["network"], case, pool, state)
            receipt["passed"] = True
        except Exception as error:
            receipt["failure"] = str(error)
            raise
        finally:
            for node in nodes:
                node.close()
            save(args.output, receipt)
    print(json.dumps({"passed": receipt["passed"], "cases": list(receipt["cases"])}))


if __name__ == "__main__":
    main()
