#!/usr/bin/env python3
"""Exhaust small witness domains for PQSB's generated selection/pin Script.

The expected result comes from a separate index-driven pool specification.
The tested bytecode comes from the pinned upstream generator with gates=False.
This is finite interpreter evidence for that projection of the Script.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib
import itertools
import json
from pathlib import Path
import time

from pinned_source import snapshot

UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
IMPLEMENTATION = "pqai-btc-everything/implementation-app"


def pool_spec(n: int, k: int, indices: tuple[int, ...], opened: tuple[int, ...],
              tags: tuple[int, ...]) -> bool:
    """Direct semantics of deleting the indexed entry and its pin neighbour."""
    if len(indices) != len(opened) or len(tags) != k:
        return False
    remaining = list(range(n))
    for position, (depth, opening) in enumerate(zip(indices, opened)):
        if not 0 <= depth < len(remaining):
            return False
        selected = remaining.pop(depth)
        if selected != opening:
            return False
        if position < k:
            neighbour = depth + position
            if not 0 <= neighbour < len(remaining):
                return False
            if remaining.pop(neighbour) != tags[position]:
                return False
    return True


def canonical_indices(n: int, k: int, opened: tuple[int, ...]) -> tuple[int, ...]:
    """Choose the entry's current index; use an invalid index after a conflict."""
    pool, indices = list(range(n)), []
    for position, entry in enumerate(opened):
        depth = pool.index(entry) if entry in pool else n + 1
        indices.append(depth)
        if 0 <= depth < len(pool):
            pool.pop(depth)
            if position < k and depth + position < len(pool):
                pool.pop(depth + position)
    return tuple(indices)


def fixture_bytes(n: int) -> tuple[list[bytes], list[bytes]]:
    openings = [hashlib.sha256(f"PQSB01 public selection fixture {i}".encode()).digest()
                for i in range(n)]
    tags = [hashlib.sha256(value).digest() for value in openings]
    tags.append(hashlib.sha256(b"PQSB01 unrelated tag").digest())
    return openings, tags


def run(source: Path, core_verifier: Path | None = None) -> dict:
    started = time.monotonic()
    receipt = {"schema": "pqsb01-selection-conformance-v1", "upstream_commit": UPSTREAM_COMMIT,
               "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "recorded_at": datetime.now(timezone.utc).isoformat(),
               "scope": "Selection and pin Script generated with gates=False; fixed collision-free public inputs.",
               "proof_status": "finite_computation", "families": [], "mismatches": [],
               "core": {"status": "not_requested", "accepted_samples": 0, "rejected_samples": 0},
               "mutation_control": {"tested": 0, "detected": 0}}
    if core_verifier:
        if not core_verifier.is_file():
            raise ValueError(f"Core-linked verifier binary missing: {core_verifier}")
        receipt["core"].update(status="sampled", binary_sha256=hashlib.sha256(core_verifier.read_bytes()).hexdigest())
    with snapshot(source) as (_, provenance):
        receipt["source"] = provenance
        receipt["source_loader_sha256"] = hashlib.sha256(Path(__file__).with_name("pinned_source.py").read_bytes()).hexdigest()
        pins = importlib.import_module("qsb2.p2wsh_pins")
        model = importlib.import_module("qsb2.model")
        script_module = importlib.import_module("qsb2.script")
        tx_module = importlib.import_module("qsb2.tx")
        check = importlib.import_module("qsb2.check")
        if core_verifier:
            check.VERIFIER = str(core_verifier.resolve())
        tx = tx_module.Tx(2, 0)
        tx.inputs.append(tx_module.Input("aa" * 32, 0, 0xFFFFFFFD))
        tx.outputs.append((99000, b"\x00\x14" + bytes(20)))

        def family(n: int, h: int, k: int, exhaustive_indices: bool) -> None:
            openings, tag_values = fixture_bytes(n)
            commitments = [script_module.hash160(value) for value in openings]
            if len(set(openings)) != n or len(set(commitments)) != n or len(set(tag_values)) != n + 1:
                raise AssertionError("The finite fixture must be collision-free")
            script = pins.script_of(commitments, bytes(33), (59,) * h, k, gates=False)
            mutated_script = pins.script_of(list(reversed(commitments)), bytes(33), (59,) * h, k, gates=False)
            counts = {"n": n, "h": h, "pins": k,
                      "domain": ("all opening identities, all tags and all index tuples"
                                 if exhaustive_indices else "all opening identities and tags at canonical indices; all single-index mutations of accepts"),
                      "index_values": list(range(-1, n + 3)), "opening_values": list(range(n)),
                      "tag_values": list(range(n + 1)), "cases": 0, "accepted": 0,
                      "model_mismatches": 0, "max_stack": 0, "script_bytes": len(script),
                      "script_sha256": hashlib.sha256(script).hexdigest()}

            def one(indices: tuple[int, ...], opened: tuple[int, ...], shown: tuple[int, ...], mutate: bool = True) -> bool:
                expected = pool_spec(n, k, indices, opened, shown)
                groups = [([tag_values[shown[i]]] if i < k else []) +
                          [openings[opened[i]], script_module.encode_num(indices[i])]
                          for i in range(h)]
                witness = [item for group in reversed(groups) for item in group]
                observed, reason, peak = model.run(script, witness, tx, 0, 100000, legacy=False)
                counts["cases"] += 1
                counts["accepted"] += observed
                counts["max_stack"] = max(counts["max_stack"], peak)
                if observed != expected:
                    counts["model_mismatches"] += 1
                    if len(receipt["mismatches"]) < 20:
                        receipt["mismatches"].append({"n": n, "h": h, "pins": k, "indices": indices,
                                                      "opened": opened, "tags": shown, "expected": expected,
                                                      "observed": observed, "reason": reason})
                if expected and mutate and receipt["mutation_control"]["tested"] < 12:
                    altered = model.run(mutated_script, witness, tx, 0, 100000, legacy=False)[0]
                    receipt["mutation_control"]["tested"] += 1
                    receipt["mutation_control"]["detected"] += not altered
                core = receipt["core"]
                core_key = "accepted_samples" if expected else "rejected_samples"
                sample = expected and core[core_key] < 24
                sample |= (not expected and core[core_key] < 64 and counts["cases"] % 97 == 0)
                if core_verifier and sample:
                    previous = tx.inputs[0].witness
                    tx.inputs[0].witness = witness + [script]
                    core_accepts = check.consensus_output(tx.serialize().hex(),
                        b"\x00\x20" + hashlib.sha256(script).digest(), 100000)
                    tx.inputs[0].witness = previous
                    core[core_key] += 1
                    if core_accepts != expected:
                        receipt["mismatches"].append({"layer": "Core-linked verifier", "n": n,
                                                      "indices": indices, "opened": opened,
                                                      "tags": shown, "expected": expected,
                                                      "observed": core_accepts})
                return expected

            for opened in itertools.product(range(n), repeat=h):
                indices_domain = (itertools.product(range(-1, n + 3), repeat=h) if exhaustive_indices
                                  else [canonical_indices(n, k, opened)])
                for indices in indices_domain:
                    for shown in itertools.product(range(n + 1), repeat=k):
                        accepted = one(indices, opened, shown)
                        if accepted and not exhaustive_indices:
                            for position in range(h):
                                for bad in range(-1, n + 3):
                                    changed = list(indices); changed[position] = bad
                                    one(tuple(changed), opened, shown, mutate=False)
            receipt["families"].append(counts)

        family(3, 1, 1, True)
        family(4, 2, 1, True)
        family(5, 2, 2, True)
        family(6, 3, 2, False)
    receipt["total_cases"] = sum(x["cases"] for x in receipt["families"])
    receipt["total_accepted"] = sum(x["accepted"] for x in receipt["families"])
    control = receipt["mutation_control"]
    receipt["status"] = "passed" if not receipt["mismatches"] and control["tested"] == control["detected"] and control["tested"] > 0 else "failed"
    receipt["elapsed_seconds"] = round(time.monotonic() - started, 4)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--core-verifier", type=Path)
    args = parser.parse_args()
    receipt = run(args.source.resolve(), args.core_verifier)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({key: receipt[key] for key in ("status", "total_cases", "total_accepted", "core", "mutation_control")}))
    return int(receipt["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
