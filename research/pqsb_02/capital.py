#!/usr/bin/env python3
"""Sensitivity analysis for the fee, reserve inventory and settlement-delay bounds."""
import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
from statistics import median

SOURCE = Path(__file__).resolve().parents[1] / "pqsb_01" / "receipts"


def confirmation_quantile(blocks, probability, mean_block_seconds=600):
    # Poisson arrivals with constant hash rate. The kth arrival has an Erlang distribution.
    def cdf(time):
        x = time / mean_block_seconds
        return 1 - math.exp(-x) * sum(x**j / math.factorial(j) for j in range(blocks))

    left, right = 0, mean_block_seconds * (10 + blocks)
    while cdf(right) < probability:
        right *= 2
    while right - left > 0.01:
        middle = (left + right) / 2
        if cdf(middle) < probability:
            left = middle
        else:
            right = middle
    return right


def evaluate(profile, rate, withdrawals, shards, branches, reserve, fee_rate, blocks, presign_age, payout, child_vbytes):
    theta = Fraction(int(profile["theta_numerator"]), int(profile["theta_denominator"]))
    vbytes = profile["resources"]["spend_vbytes_upper_p2wpkh_uniform_nonce"]
    # One additional P2WSH rollover output contributes 43 base bytes in this two-output profile.
    vbytes += 43
    signing_mean = float(1 / theta) / rate
    signing_tail = math.ceil(math.log1p(-0.995) / math.log1p(-float(theta))) / rate
    confirmation_tail = confirmation_quantile(blocks, 0.995)
    upper99 = signing_tail + confirmation_tail
    parallel = max(1, math.ceil(withdrawals * upper99 / 86_400))
    utilization = withdrawals * signing_mean / 86_400
    # Distinct required liquidity shards each need at least one funded pool. An independent
    # pre-funded alternative consumes a whole pool even if never selected.
    pools = max(shards, parallel) * branches
    parent_fee = vbytes * fee_rate
    goal = fee_rate * 2
    cpfp = max(child_vbytes, (vbytes + child_vbytes) * goal - parent_fee)
    return {
        "classical_one_disclosure_bits": profile["forgery_target_classical_bits"],
        "sanity_target_85_met_exactly": Fraction(int(profile["alpha_numerator"]), int(profile["alpha_denominator"])) <= Fraction(1, 2**85),
        "mean_sign_s_estimated": signing_mean, "p99_5_sign_s_estimated": signing_tail,
        "p99_5_confirmation_s_estimated": confirmation_tail, "p99_combined_s_upper_estimate": upper99,
        "nominal_serial_utilization": utilization,
        "single_worker_stable_in_model": utilization < 1,
        "inventory_pools_estimated": pools, "locked_sats_estimated": pools * reserve,
        "base_only_fragmentation_unused_sats": max(0, shards - 1) * reserve,
        "vbytes_upper": vbytes, "parent_fee_sats": parent_fee, "required_cpfp_child_fee_sats": cpfp,
        "payout_covers_cpfp_and_294_sat_output": payout >= cpfp + 294,
        "rollover_sats_before_any_child": reserve - payout - parent_fee,
        "exposure_s_p99_5_model": presign_age + confirmation_tail,
        "rtx5080_trials_per_second": None,
    }


def frontier(rows):
    def metrics(row):
        return (-row["classical_one_disclosure_bits"], row["locked_sats_estimated"],
                row["p99_combined_s_upper_estimate"], row["parent_fee_sats"])

    def dominates(a, b):
        return a != b and all(x <= y for x, y in zip(a, b))

    return [row["profile"] for row in rows if not any(dominates(metrics(other), metrics(row)) for other in rows)]


def build():
    files = ["parameter_frontier.json", "nonce_accelerated_cpu.json", "legacy124_cpu.json", "custody_regtest.json"]
    raw = {name: (SOURCE / name).read_bytes() for name in files}
    parameters, samples, legacy, custody = (json.loads(raw[name]) for name in files)
    rate = median(r["search"]["trials_per_second"] for r in samples["runs"])
    profiles = dict(parameters["published"], **parameters["research_candidates"])
    scenarios = []
    for withdrawals, shards, branches, fee, blocks, age in [(24, 2, 1, 2, 1, 0),
                                                            (240, 4, 1, 5, 2, 0),
                                                            (24, 2, 3, 5, 2, 86_400)]:
        rows = [dict(profile=name, **evaluate(profile, rate, withdrawals, shards, branches, 100_000,
                                             fee, blocks, age, 10_000, 110))
                for name, profile in profiles.items()]
        scenarios.append({
            "assumptions": {"withdrawals_per_day": withdrawals, "liquidity_shards": shards,
                            "independent_prefunded_choices": branches, "reserve_sats": 100_000,
                            "target_sat_vbyte": fee, "confirmations": blocks, "already_shared_s": age,
                            "payout_sats": 10_000, "child_vbytes": 110},
            "rows": rows, "nondominated_profiles": frontier(rows),
        })
    return {
        "schema": "shz-pqsb02-capital-v1",
        "source_receipt_sha256": {k: hashlib.sha256(v).hexdigest() for k, v in raw.items()},
        "observations": {
            "level64_cpu_rates": [r["search"]["trials_per_second"] for r in samples["runs"]],
            "median_level64_cpu_rate_used_for_sensitivity": rate,
            "legacy124_cpu_sample_seconds": legacy["solver_search_seconds"],
            "legacy124_cpu_sample_trials": legacy["trials"],
            "legacy_relay": "nonstandard; no standard CPFP or latency comparison assumed",
            "observed_prior_rollover_vbytes": custody["adapter"]["vsize"],
        },
        "model": "Transport and queue delay excluded. Projected rates borrow the level-64 CPU median across layouts. Lower bound on pool inventory, with neither correlated congestion nor extra solver capacity guaranteed.",
        "scenarios": scenarios,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    with args.receipt.open("x", encoding="utf-8") as out:
        json.dump(build(), out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
