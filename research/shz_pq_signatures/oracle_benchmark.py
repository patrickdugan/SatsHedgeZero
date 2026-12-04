#!/usr/bin/env python3
"""Replay the archived public FROST fixture through three independent PQ signers."""

import argparse
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "ops/public-relay/fixture_frost_packet.json"


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def run(binary, *args, rejection=None):
    start = time.perf_counter_ns()
    proc = subprocess.run([binary, *map(str, args)], capture_output=True, check=False)
    elapsed = time.perf_counter_ns() - start
    if rejection is not None:
        if proc.returncode != 1 or rejection not in proc.stderr.decode():
            raise AssertionError((args, proc.returncode, proc.stderr))
    else:
        proc.check_returncode()
    return proc.stdout.rstrip(b"\r\n"), elapsed


def qualify(root, member, relay, rounds):
    def artifact(name, data):
        file = root / name
        file.write_bytes(encode(data))
        return file

    def prepare_epoch(epoch, revoked, mode):
        keys = []
        for idx in range(1, 6):
            # Public, synthetic seeds. Every member and epoch has a distinct key.
            seeds[idx].write_bytes(hashlib.shake_256(f"fixture member {idx} epoch {epoch}".encode()).digest(48))
            public, _ = run(member, "public-key", "11", epoch, seeds[idx])
            keys.append(public.decode())
        return artifact(
            f"roster-{epoch}.json",
            {"deployment": [91] * 32, "epoch": epoch, "members": keys, "revoked": revoked, "mark_mode": mode},
        )

    def check(name, binary, *args, rejection):
        run(binary, *args, rejection=rejection)
        negatives.append(name)

    def signed(idx, roster, statement):
        raw, elapsed = run(member, "vote", roster, idx, journals[idx], seeds[idx], statement)
        target = root / f"vote-{idx}.json"
        target.write_bytes(raw)
        return target, elapsed

    def collect(roster, statement, ids):
        start = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda idx: signed(idx, roster, statement), ids))
        elapsed = time.perf_counter_ns() - start
        return [p for p, _ in results], [n for _, n in results], elapsed

    data = json.loads(FIXTURE.read_bytes())
    frost = artifact("frost.json", data["packet"])
    body = data["packet"]["body"]
    statement = artifact("mark.json", {"kind": "mark", "body": body})
    anchor = artifact(
        "anchor.json", {"seq": body["seq"] - 1, "slot_us": body["slot_us"] - 1,
                        "digest": list(bytes.fromhex(body["previous"]))},
    )
    seeds = {i: root / f"seed-{i}.bin" for i in range(1, 6)}
    journals = {i: root / f"journal-{i}" for i in range(1, 6)}
    roster1 = prepare_epoch(1, [False] * 5, {"mode": "frost_and_pq", "group_key": list(bytes.fromhex(data["pubkey"]))})
    seed1 = seeds[1].read_bytes()
    for idx, journal in journals.items():
        run(member, "init", roster1, idx, journal)
    negatives = []
    samples = {k: [] for k in ("member_vote_process_ns", "three_parallel_vote_processes_ns",
                               "assemble_process_ns", "verify_mark_process_ns")}
    for _ in range(rounds):
        votes, individual, parallel = collect(roster1, statement, [3, 1, 2])
        encoded, assembly = run(relay, "assemble", roster1, statement, *votes, frost)
        packet = root / "hybrid.json"
        packet.write_bytes(encoded)
        checked, verification = run(relay, "verify-mark", roster1, packet, anchor)
        cursor = json.loads(checked)
        assert cursor == {"seq": body["seq"], "slot_us": body["slot_us"],
                          "digest": list(bytes.fromhex(data["packet"]["digest"]))}
        samples["member_vote_process_ns"].extend(individual)
        samples["three_parallel_vote_processes_ns"].append(parallel)
        samples["assemble_process_ns"].append(assembly)
        samples["verify_mark_process_ns"].append(verification)

    hybrid_json_bytes = packet.stat().st_size
    decoded = json.loads(packet.read_bytes())
    signature_wire_bytes = sum(len(v["envelope"]) // 2 for v in decoded["quorum"]["votes"])
    checkpoint = artifact("new-anchor.json", cursor)
    check("replayed mark", relay, "verify-mark", roster1, packet, checkpoint, rejection="does not advance")
    check("duplicate vote", relay, "assemble", roster1, statement, votes[0], votes[1], votes[1], frost,
          rejection="three distinct")
    check("hybrid without FROST at assembly", relay, "assemble", roster1, statement, *votes, rejection="pinned mark mode")
    stripped = copy.deepcopy(decoded)
    del stripped["frost_signature"]
    check("hybrid downgrade", relay, "verify-mark", roster1, artifact("stripped.json", stripped), anchor,
          rejection="pinned mark mode")
    broken = copy.deepcopy(decoded)
    broken["frost_signature"] = "00" * 64
    check("invalid FROST signature", relay, "verify-mark", roster1, artifact("bad-frost.json", broken), anchor,
          rejection="legacy group signature rejected")
    broken = copy.deepcopy(decoded)
    tip = broken["quorum"]["votes"][0]["envelope"]
    broken["quorum"]["votes"][0]["envelope"] = tip[:-1] + ("1" if tip[-1] == "0" else "0")
    check("invalid SLH-DSA signature", relay, "verify-mark", roster1, artifact("bad-slh.json", broken), anchor,
          rejection="signature rejected")
    changed = artifact("conflict.json", {"kind": "mark", "body": dict(body, median_e8=body["median_e8"] + 1,
                                                                       slot_us=body["slot_us"] + 1)})
    check("mark equivocation after member restart with same sequence and changed time", member, "vote", roster1, 1,
          journals[1], seeds[1], changed, rejection="conflicting statement")

    event = {"event": [7] * 32, "maturity_us": 600, "commitment": [9] * 32}
    announced = artifact("announcement.json", dict(event, kind="event_commitment"))
    votes, _, _ = collect(roster1, announced, [1, 2, 3])
    ann = artifact("announcement-cert.json", json.loads(run(relay, "assemble", roster1, announced, *votes)[0]))

    roster2 = prepare_epoch(2, [False, True, False, False, False], {"mode": "pq"})
    check("old certificate under rotated roster", relay, "verify-mark", roster2, packet, anchor, rejection="pinned mark mode")
    check("revoked member", member, "vote", roster2, 2, journals[2], seeds[2], statement, rejection="active member IDs")
    check("conflicting mark across rotation", member, "vote", roster2, 1, journals[1], seeds[1], changed,
          rejection="conflicting statement")
    (root / "old-seed.bin").write_bytes(seed1)
    check("signer rollback", member, "vote", roster1, 1, journals[1], root / "old-seed.bin", statement,
          rejection="older epoch")
    votes, _, _ = collect(roster2, statement, [1, 3, 4])
    encoded, _ = run(relay, "assemble", roster2, statement, *votes)
    pq_packet = root / "pq.json"
    pq_packet.write_bytes(encoded)
    assert json.loads(run(relay, "verify-mark", roster2, pq_packet, anchor)[0]) == cursor
    check("classical signature forbidden in PQ-only epoch", relay, "assemble", roster2, statement, *votes, frost,
          rejection="pinned mark mode")
    check("PQ-only envelope under hybrid pin", relay, "verify-mark", roster1, pq_packet, anchor,
          rejection="pinned mark mode")

    hold_body = dict(body, seq=body["seq"] + 1, previous=data["packet"]["digest"],
                     slot_us=body["slot_us"] + body["interval_ms"] * 1000, status="HOLD")
    del hold_body["median_e8"]
    hold = artifact("hold.json", {"kind": "mark", "body": hold_body})
    invalid = artifact("float.json", {"kind": "mark", "body": dict(hold_body, audit_deviation_bps=0.5)})
    check("float outside canonical mark profile", member, "vote", roster2, 1, journals[1], seeds[1], invalid,
          rejection="malformed oracle statement")
    votes, _, _ = collect(roster2, hold, [1, 3, 4])
    hold_packet = artifact("hold-cert.json", json.loads(run(relay, "assemble", roster2, hold, *votes)[0]))
    next_cursor = json.loads(run(relay, "verify-mark", roster2, hold_packet, checkpoint)[0])
    assert next_cursor["seq"] == hold_body["seq"] and next_cursor["slot_us"] == hold_body["slot_us"]
    check("missing preceding mark", relay, "verify-mark", roster2, hold_packet, anchor, rejection="does not advance")

    attested = artifact("attestation.json", dict(event, kind="event_attestation", outcome_e8=body["median_e8"]))
    votes, _, _ = collect(roster2, attested, [1, 3, 4])
    att = artifact("attestation-cert.json", json.loads(run(relay, "assemble", roster2, attested, *votes)[0]))
    result, _ = run(relay, "verify-attestation", roster1, ann, roster2, att, 600)
    assert int(result) == body["median_e8"]
    check("before maturity", relay, "verify-attestation", roster1, ann, roster2, att, 599,
          rejection="does not match the event commitment or maturity")
    clone = artifact("torn", {})  # Replace with a copy to keep the journal that passed verification.
    clone.write_bytes(journals[1].read_bytes()[:-1])
    check("torn journal", member, "vote", roster2, 1, clone, seeds[1], statement, rejection="journal is torn")

    return {
        "classification": "offline archived public relay fixture and synthetic PQ keys; no provider access or deployment",
        "fixture_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
        "member_binary_sha256": hashlib.sha256(member.read_bytes()).hexdigest(),
        "relay_binary_sha256": hashlib.sha256(relay.read_bytes()).hexdigest(),
        "platform": platform.platform(), "processor": platform.processor(),
        "profile": "slh-dsa-shake-128f", "rounds": rounds,
        "hybrid_packet_json_bytes": hybrid_json_bytes, "pq_packet_json_bytes": pq_packet.stat().st_size,
        "encoded_slh_envelopes_binary_bytes": signature_wire_bytes,
        "legacy_packet_json_bytes": frost.stat().st_size,
        "timing_scope": "fresh OS processes; includes file parsing, key restoration and vote journal lookups; first round also syncs decisions",
        "samples_ns": samples, "median_ns": {name: statistics.median(values) for name, values in samples.items()},
        "verified": ["archived FROST plus three independent signatures", "three independent signatures after roster rotation",
                     "contiguous PQ HOLD mark",
                     "event announcement and mature attestation across roster rotation"],
        "rejected": negatives,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("member", type=Path)
    parser.add_argument("relay", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    with tempfile.TemporaryDirectory(prefix="shz-oracle-quorum-") as directory:
        receipt = qualify(Path(directory), args.member.resolve(strict=True), args.relay.resolve(strict=True), args.rounds)
    with args.receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, indent=2) + "\n")
    print(f"{len(receipt['verified'])} verified and {len(receipt['rejected'])} rejected scenarios")


if __name__ == "__main__":
    main()
