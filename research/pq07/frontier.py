#!/usr/bin/env python3
"""Compare measurement rows within an authorization model and node width."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median


def describe(profile):
    mode = profile["mode"]
    samples = profile["samples"]
    row = {
        "signature_bytes": profile["signature_bytes"],
        "verify_median_ns": median(x["verify"]["elapsed_ns"] for x in samples),
        "sign_with_reservation_median_ns": median(
            x["sign"]["elapsed_ns"] + x.get("reserve", {}).get("elapsed_ns", 0)
            for x in samples
        ),
    }
    if mode == "stateless-forest":
        row.update(height=profile["height"], trees=profile["trees"])
        row["coverage_exponent_q16"] = next(
            x["exponent"]
            for x in profile["coverage_exponent_by_prior_signature_count"]
            if x["prior_signatures"] == 16
        )
    else:
        row["radix_bits"] = profile["radix_bits"]
    if mode == "fixed-root":
        row["depth"] = profile["tree_depth"]
    if mode == "rolling-channel":
        row["bilateral_amortized_ns"] = 2 * (
            profile["keygen"]["elapsed_ns"]
            + sum(sample["total_one_party_ns"] for sample in samples)
        ) / len(samples)
    return row


def dominates(left, right):
    def objectives(row):
        return (
            row["signature_bytes"],
            row["sign_with_reservation_median_ns"],
            row["verify_median_ns"],
            -row.get("coverage_exponent_q16", 0),
        )

    a, b = objectives(left), objectives(right)
    return a != b and all(x <= y for x, y in zip(a, b, strict=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    receipt = json.loads(args.receipt.read_text(encoding="utf-8-sig"))
    groups = defaultdict(list)
    for profile in receipt["profiles"]:
        mode = profile["mode"]
        if mode == "SLH-DSA-SHA2-128s":
            continue
        key = (mode, profile["node_bytes"], profile.get("budget", 0))
        groups[key].append(describe(profile))
    result = [
        {
            "mode": mode,
            "node_bytes": width,
            "enforced_budget": budget or None,
            "frontier": [row for row in rows if not any(dominates(other, row) for other in rows)],
            "dominated": [row for row in rows if any(dominates(other, row) for other in rows)],
        }
        for (mode, width, budget), rows in sorted(groups.items())
    ]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
