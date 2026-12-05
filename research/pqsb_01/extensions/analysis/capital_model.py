#!/usr/bin/env python3
"""Exact classical exposure accounting and PQSB parameter/traffic projections.

The cryptographic input is a per-target, per-trial classical bound alpha. A
query in this model evaluates one target's forgery test. Hash preimages against
many commitments have a separate multi-target bound. This file never signs a
transaction or reads a wallet secret.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import sys

UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
SATOSHIS_PER_BTC = 100_000_000


def rational(value: Fraction | int) -> dict:
    value = Fraction(value)
    return {"numerator": str(value.numerator), "denominator": str(value.denominator),
            "approximation": float(value)}


@dataclass(frozen=True)
class Exposure:
    name: str
    value_sats: int
    alpha: Fraction

    def __post_init__(self):
        if self.value_sats < 0 or not 0 < self.alpha <= 1:
            raise ValueError("value must be nonnegative and alpha must lie in (0,1]")


def allocated_classical_bound(exposures: list[Exposure], allocations: list[Fraction | int]) -> dict:
    """Union/expected-loss upper bounds for a declared global query allocation.

    These use only a per-trial upper bound, so they need no independence between
    the success events. An actual-success estimate requires additional premises.
    """
    if len(exposures) != len(allocations):
        raise ValueError("one query allocation is required per exposure")
    budget = [Fraction(q) for q in allocations]
    if any(q < 0 for q in budget):
        raise ValueError("query allocations must be nonnegative")
    probabilities = [min(Fraction(1), q * e.alpha) for e, q in zip(exposures, budget)]
    return {
        "queries_total": rational(sum(budget)),
        "probability_any_upper": rational(min(Fraction(1), sum(probabilities))),
        "expected_direct_loss_sats_upper": rational(sum(e.value_sats * p for e, p in zip(exposures, probabilities))),
        "per_target": [{"name": e.name, "queries": rational(q), "probability_upper": rational(p)}
                       for e, q, p in zip(exposures, budget, probabilities)],
    }


def worst_classical_bound(exposures: list[Exposure], total_queries: Fraction | int) -> dict:
    """Maximize union and expected-loss *bounds* over a shared query budget.

    The expected-loss objective is sum value_i*min(1,q_i*alpha_i). Its continuous
    relaxation is a fractional knapsack: allocate to descending value_i*alpha_i
    until q_i=1/alpha_i. Fractional allocations enlarge the feasible attacker set
    and therefore preserve an upper bound for integer-query attackers.
    """
    q = Fraction(total_queries)
    if q < 0:
        raise ValueError("query budget must be nonnegative")
    order = sorted(range(len(exposures)), key=lambda i: exposures[i].value_sats * exposures[i].alpha,
                   reverse=True)
    allocations = [Fraction(0) for _ in exposures]
    remaining = q
    for i in order:
        allocations[i] = min(remaining, 1 / exposures[i].alpha)
        remaining -= allocations[i]
        if not remaining:
            break
    loss_result = allocated_classical_bound(exposures, allocations)
    any_upper = min(Fraction(1), q * max((e.alpha for e in exposures), default=Fraction(0)))
    return {
        "query_budget_total": rational(q),
        "query_unit": "one target-specific forgery-test evaluation",
        "probability_any_upper": rational(any_upper),
        "expected_direct_loss_sats_upper": loss_result["expected_direct_loss_sats_upper"],
        "loss_maximizing_allocation": loss_result["per_target"],
        "unused_relaxed_queries": rational(remaining),
        "optimizer": "continuous capped linear bound; allocations maximize expected-loss bound",
    }


def rest_commitment_bound(hash_queries: int, commitments_and_links: int, hash_bits: int = 160) -> dict:
    """Paper's conservative classical Q*E*2^(1-b) commitment bound.

    E counts all eligible committed targets/links across the wallet. This term
    isolates the commitment attack; it is not a full end-to-end security proof.
    """
    if hash_queries < 0 or commitments_and_links < 1 or hash_bits < 2:
        raise ValueError("invalid query, target or hash-bit input")
    alpha = Fraction(commitments_and_links, 1 << (hash_bits - 1))
    return {"hash_queries": str(hash_queries), "total_commitment_targets": commitments_and_links,
            "probability_upper": rational(min(Fraction(1), hash_queries * alpha)),
            "work_exponent_for_bound_to_reach_one": hash_bits - 1 - math.log2(commitments_and_links),
            "scope": "classical commitment term under the paper's random-oracle/hash assumptions"}


def equal_shard_values(total_sats: int, count: int) -> list[int]:
    if total_sats < 0 or count < 1:
        raise ValueError("nonnegative value and positive count required")
    value, remainder = divmod(total_sats, count)
    return [value + int(i < remainder) for i in range(count)]


def fee_sats(vbytes: int, sat_per_vbyte: Fraction | int) -> int:
    rate = Fraction(sat_per_vbyte)
    if vbytes < 0 or rate < 0:
        raise ValueError("size and feerate must be nonnegative")
    return math.ceil(vbytes * rate)


def liquidity(arrivals_per_hour: Fraction | int, average_value_sats: int,
              mean_confirmation_seconds: Fraction | int, mean_signing_seconds: Fraction | int,
              workers: int = 1) -> dict:
    """Little's-law mean occupancy, conditional on a stable service queue."""
    lam = Fraction(arrivals_per_hour, 3600)
    confirmation = Fraction(mean_confirmation_seconds)
    signing = Fraction(mean_signing_seconds)
    if min(lam, confirmation, signing) < 0 or average_value_sats < 0 or workers < 1 or signing == 0:
        raise ValueError("invalid arrival, amount, delay, service or worker input")
    capacity = Fraction(workers, signing)
    utilization = lam / capacity
    return {"arrivals_per_hour": rational(lam * 3600), "workers": workers,
            "signing_capacity_per_hour": rational(capacity * 3600),
            "signing_utilization": rational(utilization), "stable_service_condition": utilization < 1,
            "mean_inflight_outputs": rational(lam * confirmation),
            "mean_inflight_value_sats": rational(lam * confirmation * average_value_sats),
            "scope": "steady-state means; queueing, block-delay tails and safety stock require additional models"}


def nonce_traffic(expected_trials: Fraction | int, kernel_rate: int,
                  rng_bytes_per_second: int, transfer_bytes_per_second: int,
                  file_roundtrip_bytes_per_second: int | None = None,
                  batch: int = 1 << 20, startup_seconds: Fraction = Fraction(0)) -> dict:
    """Input-traffic model for the existing host-generated 32-byte nonce path.

    The actual path currently executes batches in sequence. A fully overlapped
    stage model is retained as an optimistic floor for a future pipeline.
    """
    trials = Fraction(expected_trials)
    if trials < 0 or min(kernel_rate, rng_bytes_per_second, transfer_bytes_per_second, batch) <= 0:
        raise ValueError("positive rates/batch and nonnegative trial count required")
    if file_roundtrip_bytes_per_second is not None and file_roundtrip_bytes_per_second <= 0:
        raise ValueError("file roundtrip rate must be positive")
    if startup_seconds < 0:
        raise ValueError("startup time must be nonnegative")
    stages = {"kernel": trials / kernel_rate, "os_rng": trials * 32 / rng_bytes_per_second,
              "host_to_device": trials * 32 / transfer_bytes_per_second}
    if file_roundtrip_bytes_per_second is not None:
        stages["file_write_plus_read"] = trials * 64 / file_roundtrip_bytes_per_second
    startup = trials / batch * startup_seconds
    return {"expected_trials": rational(trials), "expected_nonce_bytes": rational(trials * 32),
            "batch_nonce_bytes": batch * 32,
            "stage_seconds": {k: rational(v) for k, v in stages.items()},
            "amortized_startup_seconds": rational(startup),
            "serial_stage_seconds": rational(sum(stages.values()) + startup),
            "fully_overlapped_stage_floor_seconds": rational(max(stages.values(), default=Fraction(0))),
            "omitted": ["job construction", "pin filtering", "full witness assembly", "consensus checks", "final-batch overshoot"],
            "status": "scenario calculation with supplied rates; no device execution implied"}


def load_frontier(research: Path):
    filename = research / "parameter_frontier.py"
    spec = importlib.util.spec_from_file_location("pqsb_capital_frontier", filename)
    if spec is None or spec.loader is None:
        raise ValueError("cannot load the existing exact parameter calculator")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if module.UPSTREAM_COMMIT != UPSTREAM_COMMIT:
        raise ValueError("parameter calculator pin mismatch")
    return module


def parameter_comparison(research: Path, upstream: Path) -> dict:
    # Import only the reviewed helper. It executes a verified Git archive of
    # upstream, checks every extracted blob, and rejects prior qsb2 imports.
    spec = importlib.util.spec_from_file_location("pqsb_capital_pinned_source", research / "pinned_source.py")
    if spec is None or spec.loader is None:
        raise ValueError("cannot load pinned_source.py")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    if source.PIN != UPSTREAM_COMMIT:
        raise ValueError("source helper pin mismatch")
    with source.snapshot(upstream) as (_, provenance):
        return _parameter_comparison_loaded(research, provenance)


def _parameter_comparison_loaded(research: Path, provenance: dict) -> dict:
    f = load_frontier(research)
    from qsb2 import estimates, legacy_four, p2wsh_pins, predicate
    checks = []
    for length in range(54, 60):
        for label, a, b in [("exact", f.exact_probability(length), predicate.p_exact(length)),
                            ("distance", f.distance_probability(length), predicate.p_upto(length)),
                            ("exceptional", f.exceptional_probability(length), predicate.delta(length))]:
            error = abs(float(a) - b) / b
            if error > 1e-12:
                raise AssertionError((length, label, error))
            checks.append({"length": length, "term": label, "relative_error": error})
    rows = []
    for level, (lengths, n, c) in sorted(p2wsh_pins.LEVELS.items()):
        h = len(lengths)
        kept = Fraction(str(p2wsh_pins.KEPT[n, h, c]))
        layout = f.Layout(n, h, c, lengths)
        alpha, theta, _ = f.model(layout, kept)
        trials = 1 / theta
        resource = f.resources(layout)
        rows.append({"mode": "segwit", "level_name": level, "lengths": list(lengths),
                     "alpha": rational(alpha), "classical_target_bits": -f.log2_fraction(alpha),
                     "ideal_grover_query_exponent": -f.log2_fraction(alpha) / 2,
                     "expected_trials": rational(trials), "kept": float(kept),
                     "resources": resource,
                     "projected_seconds_from_upstream_fixed_nonce_rates": {
                         "rtx5090": float(trials / int(estimates.P2WSH_GPU)),
                         "m3_gpu": float(trials / int(estimates.P2WSH_M3)),
                         "x86_4cores": float(trials / int(estimates.P2WSH_X86_CPU))},
                     "projection_nonce_mode": "upstream_locktime_sequence",
                     "timing_status": "projection from upstream rates; transfer to random-256-bit-nonce path unmeasured",
                     "expected_random_nonce_input_bytes": rational(32 * trials)})
    for level, (lengths, subsets, count, scalar_counts) in sorted(legacy_four.LEVELS.items()):
        alpha = math.prod(f.distance_probability(d) + f.exceptional_probability(d) for d in lengths)
        success = [float(n * f.exact_probability(d)) for n, d in zip(scalar_counts, lengths)]
        used = [0, subsets[0], subsets[0] + subsets[1]]
        possibilities = [math.comb(count - g, t) for g, t in zip(used, subsets)]
        completed = [-math.expm1(m * math.log1p(-p)) for m, p in zip(possibilities, success[1:])]
        trials = [1 / (success[0] * math.prod(completed))]
        trials.extend(1 / (success[i] * math.prod(completed[i:])) for i in (1, 2, 3))
        # These fields suffice to call the source's mathematical methods; no key is generated.
        oracle = object.__new__(legacy_four.Lock)
        oracle.D, oracle.t, oracle.K, oracle.Ns = lengths, subsets, count, scalar_counts
        source = oracle.figures()
        error = max(abs(a - b) / b for a, b in zip(trials, source["tries"]))
        if error > 1e-12 or abs(float(alpha) - oracle.forgery_bound()) / float(alpha) > 1e-12:
            raise AssertionError((level, error))
        checks.append({"legacy_level": level, "relative_work_error": error})
        rows.append({"mode": "legacy", "level_name": level, "lengths": list(lengths),
                     "alpha": rational(alpha), "classical_target_bits": -f.log2_fraction(alpha),
                     "ideal_grover_query_exponent": -f.log2_fraction(alpha) / 2,
                     "expected_trials_by_component": trials, "log2_expected_trials": math.log2(sum(trials)),
                     "script_bytes": 447 + subsets[0] + 31 * count + 21 * sum(scalar_counts),
                     "counted_operations": 21 + sum(22 + 9 * t for t in subsets) + subsets[0],
                     "projected_seconds_from_upstream_fixed_nonce_rates": {
                         "rtx5090": sum(q / rate for q, rate in zip(trials, estimates.FOUR_GPU)),
                         "m3_gpu": sum(q / rate for q, rate in zip(trials, estimates.FOUR_M3_METAL)),
                         "x86_4cores": sum(q / rate for q, rate in zip(trials, estimates.FOUR_X86_CPU))},
                     "projection_nonce_mode": "upstream_locktime_sequence",
                     "timing_status": "projection from upstream component rates at level 124; other layouts extrapolate",
                     "work_model": "independent subset trials with restart probabilities; exact probability inputs, floating expected work"})
    return {"schema": "pqsb01-parameter-comparison-v1", "upstream_commit": provenance["commit"],
            "upstream_source": provenance,
            "frontier_source_sha256": hashlib.sha256((research / "parameter_frontier.py").read_bytes()).hexdigest(),
            "checks": checks, "checks_passed": True, "rows": rows,
            "quantum_scope": "half-exponent is generic Grover search arithmetic, with no circuit cost or QROM proof",
            "m3_projection_rate": int(estimates.P2WSH_M3),
            "earlier_frontier_m3_projection_rate": 52_000_000,
            "earlier_frontier_m3_rate_difference_note": "upstream estimates.py uses 51.2M/s; this report uses that exact reported rate"}


def make_capital_scenarios(comparison: dict) -> dict:
    alpha = next(r for r in comparison["rows"] if r["mode"] == "segwit" and r["level_name"] == 80)["alpha"]
    alpha = Fraction(int(alpha["numerator"]), int(alpha["denominator"]))
    reserve = 100 * SATOSHIS_PER_BTC
    hypothetical_rate, disclosure_seconds = 10**18, 600
    rows = []
    for count in (1, 10, 100, 1000):
        exposures = [Exposure(f"vault-{i}", value, alpha)
                     for i, value in enumerate(equal_shard_values(reserve, count))]
        bound = worst_classical_bound(exposures, hypothetical_rate * disclosure_seconds)
        rows.append({"outputs": count, "largest_output_sats": max(e.value_sats for e in exposures),
                     "probability_any_upper": bound["probability_any_upper"],
                     "expected_direct_loss_sats_upper": bound["expected_direct_loss_sats_upper"],
                     "lock_and_full_withdraw_fee_sats_at_5sat_vb": count * fee_sats(122 + 1103, 5),
                     "single_success_loss_cap_sats": max(e.value_sats for e in exposures),
                     "at_rest_commitment_term": rest_commitment_bound(1, count * 1000)})
    hetero = [Exposure("large-80", 10 * SATOSHIS_PER_BTC, Fraction(1, 1 << 80)),
              Exposure("small-72", SATOSHIS_PER_BTC // 100, Fraction(1, 1 << 72)),
              Exposure("small-64", SATOSHIS_PER_BTC // 100, Fraction(1, 1 << 64))]
    return {"schema": "pqsb01-capital-v1", "reserve_sats": reserve,
            "assumptions": {"all_outputs_disclosed": True, "global_target_specific_trials_per_second": hypothetical_rate,
                            "attacker_rate_status": "hypothetical input, not Bitcoin mining hashrate or measured capability",
                            "exposure_seconds": disclosure_seconds, "confirmation_deadline_guaranteed": False,
                            "per_target_alpha": rational(alpha), "one_disclosure_per_output": True,
                            "funding_vbytes": 122, "withdraw_vbytes": 1103,
                            "fee_scope": "one P2WPKH-funded P2WSH output, then one full P2WPKH withdrawal plus 32-byte nonce; conservative sizes",
                            "fees_per_shard": "separate funding transactions; batched funding can share overhead"},
            "equal_shard_scenarios": rows,
            "heterogeneous_example": worst_classical_bound(hetero, hypothetical_rate * disclosure_seconds),
            "liquidity_example": liquidity(6, SATOSHIS_PER_BTC, 1200, 73),
            "mining_reward_cost": "no BTC attack-price claim; opportunity cost requires hardware convertibility and attacker utility assumptions",
            "scope": "cryptographic per-trial inputs conditional on commitment and script premises; direct theft only, excluding systemic market loss"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parents[1] / "results")
    args = parser.parse_args()
    comparison = parameter_comparison(args.research.resolve(), args.upstream.resolve())
    capital = make_capital_scenarios(comparison)
    rates = {"rng_bytes_per_second": 1_000_000_000, "transfer_bytes_per_second": 16_000_000_000,
             "file_roundtrip_bytes_per_second": 8_000_000_000}
    traffic = []
    for row in comparison["rows"]:
        if row["mode"] == "segwit":
            value = row["expected_trials"]
            item = nonce_traffic(Fraction(int(value["numerator"]), int(value["denominator"])),
                                 kernel_rate=4_050_000_000, **rates)
            item["level_name"] = row["level_name"]
            traffic.append(item)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, data in [("parameters_comparison.json", comparison), ("capital_scenarios.json", capital),
                       ("kernels_traffic_scenarios.json", {"schema": "pqsb01-traffic-v1", "rates": rates,
                        "rate_status": "illustrative inputs, no device measurement", "rows": traffic})]:
        (args.output_dir / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"checks": len(comparison["checks"]), "parameter_rows": len(comparison["rows"]),
                      "capital_scenarios": len(capital["equal_shard_scenarios"]), "output_dir": str(args.output_dir)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
