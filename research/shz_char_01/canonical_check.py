#!/usr/bin/env python3
"""Independent Python encoding, hash and BIP340 verification for the Rust fixture."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path


P = (1 << 256) - (1 << 32) - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def tagged(tag: str, payload: bytes) -> bytes:
    prefix = sha256(tag.encode()).digest()
    return sha256(prefix + prefix + payload).digest()


def le(value: int, size: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << (size * 8):
        raise ValueError("unsigned integer out of range")
    return value.to_bytes(size, "little")


def h(value: list[int]) -> bytes:
    result = bytes(value)
    if len(result) != 32:
        raise ValueError("expected 32-byte hash")
    return result


def command_bytes(command: dict) -> bytes:
    payload = bytes(command["payload"])
    return le(command["kind"], 2) + le(command["logical_time_us"], 8) + le(len(payload), 4) + payload


def batch_bytes(batch: dict) -> bytes:
    return le(1, 2) + le(len(batch["commands"]), 4) + b"".join(command_bytes(command) for command in batch["commands"])


def commands_root(batch: dict) -> bytes:
    return tagged("SHZ/CHAR/ORDERED-COMMANDS/V1", le(len(batch["commands"]), 4) +
                  b"".join(tagged("SHZ/CHAR/COMMAND/V1", command_bytes(command)) for command in batch["commands"]))


def electorate_bytes(electorate: dict) -> bytes:
    members = sorted(electorate["members"], key=lambda member: member["anchor"])
    return (h(electorate["network"]) + h(electorate["venue"]) + h(electorate["domain"]) +
            le(electorate["anchor"]["height"], 8) + h(electorate["anchor"]["block_hash"]) + le(len(members), 4) +
            b"".join(h(member["anchor"]) + h(member["operator"]) + le(member["weight"], 8) for member in members))


def context_bytes(context: dict) -> bytes:
    return (h(context["network"]) + h(context["venue"]) + h(context["domain"]) + le(context["ballot"], 8) +
            h(context["snapshot"]) + le(context["anchor"]["height"], 8) + h(context["anchor"]["block_hash"]) +
            h(context["parent"]) + h(context["config"]) + h(context["execution_policy"]) + h(context["tariff"]))


def proposal_bytes(proposal: dict) -> bytes:
    prefix = (le(proposal["version"], 2) + context_bytes(proposal["context"]) +
              le(proposal["window_start_us"], 8) + le(proposal["window_end_us"], 8) + le(proposal["command_count"], 4))
    roots = b"".join(h(proposal[name]) for name in ("commands_root", "availability_root", "pre_state", "post_state",
                                                       "mark_root", "risk_root", "batch_root", "clearing_root"))
    checkpoints = b"".join(le(proposal[name]["records"], 8) + h(proposal[name]["digest"])
                            for name in ("journal_before", "journal_after"))
    return prefix + roots + checkpoints


def add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def multiply(scalar: int, point):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def bip340_verify(key: bytes, message: bytes, signature: bytes) -> bool:
    if len(key) != 32 or len(message) != 32 or len(signature) != 64:
        return False
    x = int.from_bytes(key, "big")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if x >= P or r >= P or s >= N:
        return False
    square = (pow(x, 3, P) + 7) % P
    y = pow(square, (P + 1) // 4, P)
    if y * y % P != square:
        return False
    if y & 1:
        y = P - y
    challenge = int.from_bytes(tagged("BIP0340/challenge", signature[:32] + key + message), "big") % N
    point = add(multiply(s, G), multiply((N - challenge) % N, (x, y)))
    return point is not None and point[0] == r and not point[1] & 1


def check_fixture(fixture: dict):
    electorate, batch, proposal, certificate = (fixture[key] for key in ("electorate", "batch", "proposal", "certificate"))
    encodings = {"electorate_hex": electorate_bytes(electorate), "batch_hex": batch_bytes(batch), "proposal_hex": proposal_bytes(proposal)}
    for name, encoding in encodings.items():
        assert encoding.hex() == fixture["encoding"][name], name
    vote_bytes = b"".join(h(vote["anchor"]) + h(vote["signature"]["r_x"]) + h(vote["signature"]["s"])
                           for vote in sorted(certificate["votes"], key=lambda vote: vote["anchor"]))
    hashes = {
        "electorate": tagged("SHZ/CHAR/APPLICATION-ELECTORATE/V1", encodings["electorate_hex"]),
        "commands_root": commands_root(batch),
        "availability_root": tagged("SHZ/CHAR/AVAILABLE-BATCH/V1", encodings["batch_hex"]),
        "proposal": tagged("SHZ/CHAR/APPLICATION-PROPOSAL/V1", encodings["proposal_hex"]),
        "certificate": tagged("SHZ/CHAR/APPLICATION-CERTIFICATE/V1", h(certificate["proposal"]) + le(len(certificate["votes"]), 4) + vote_bytes),
    }
    for name, value in hashes.items():
        assert value.hex() == fixture["hashes"][name], name
    assert hashes["electorate"] == h(proposal["context"]["snapshot"])
    assert hashes["commands_root"] == h(proposal["commands_root"])
    assert hashes["availability_root"] == h(proposal["availability_root"])
    assert hashes["proposal"] == h(certificate["proposal"])
    by_anchor = {h(member["anchor"]): member for member in electorate["members"]}
    signatures = 0
    for vote in certificate["votes"]:
        anchor = h(vote["anchor"])
        key = h(by_anchor[anchor]["operator"])
        message = tagged("SHZ/CHAR/APPLICATION-VOTE/V1", anchor + hashes["proposal"])
        signature = h(vote["signature"]["r_x"]) + h(vote["signature"]["s"])
        assert bip340_verify(key, message, signature)
        altered = signature[:-1] + bytes([signature[-1] ^ 1])
        assert not bip340_verify(key, message, altered)
        signatures += 1
    reversed_batch = {"commands": list(reversed(batch["commands"]))}
    assert commands_root(reversed_batch) != hashes["commands_root"]
    return {"encodings_checked": len(encodings), "hashes_checked": len(hashes), "signature_checks": signatures,
            "mutated_signatures_rejected": signatures, "command_reordering_changes_root": True,
            "proposal_bytes": len(encodings["proposal_hex"]), "success": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    here = Path(__file__).resolve().parent
    parser.add_argument("--fixture", type=Path, default=here / "fixtures/canonical_v1.json")
    parser.add_argument("--output", type=Path, default=here / "receipts/canonical-python.json")
    args = parser.parse_args()
    data = args.fixture.read_bytes()
    receipt = check_fixture(json.loads(data))
    receipt.update({"schema": "shz-char-python-canonical-receipt/v1", "checked_at_utc": datetime.now(timezone.utc).isoformat(),
                    "fixture_sha256": sha256(data).hexdigest(), "checker_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
                    "scope": "Independent Python canonical encoding, SHA256 and BIP340 verification of the public Rust-generated fixture. PureSign and Bitcoin consensus are outside this check."})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
