#!/usr/bin/env python3
"""Screen PQSB signing budgets with explicit source and rate provenance.

Runnable single-position-pin rows reuse PQSB-01's exact rational model, including
its chained exceptional-predicate term. Announced multi-position-pin rows carry
the rounded figures from the December 5 Delving post. Each family keeps its own
identity. The fixed-gap screen is conditional arithmetic, with no claim that its
projected target corresponds to a realizable Script layout or a security theorem.
"""
from __future__ import annotations

import argparse
import json
import math
from fractions import Fraction
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pqsb_01"))
import parameter_frontier as exact

UPSTREAM_SHA = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
UPSTREAM_BASE = f"https://github.com/EspressoSystems/PQSB/blob/{UPSTREAM_SHA}/"
PINS_URL = UPSTREAM_BASE + "pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py"
CUDA_DOC_URL = UPSTREAM_BASE + "pqai-btc-everything/implementation-app/docs/opt-cuda.md"
ANNOUNCEMENT_URL = "https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228"
REPORTED_5090_RATE = 4_050_000_000.0


def finite_positive(value: float, name: str) -> float:
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive")
    return value


def expected_seconds(log2_trials: float, candidates_per_second: float) -> float:
    rate = finite_positive(candidates_per_second, "candidate rate")
    if not math.isfinite(log2_trials) or log2_trials < 0:
        raise ValueError("log2 trials must be finite and nonnegative")
    return 2.0 ** (log2_trials - math.log2(rate))


def completion_probability(log2_trials: float, completed_trials: int) -> float:
    """Geometric first-hit probability under independent equal-probability trials."""
    if not math.isfinite(log2_trials) or log2_trials < 0:
        raise ValueError("log2 trials must be finite and nonnegative")
    if isinstance(completed_trials, bool) or not isinstance(completed_trials, int) or completed_trials < 0:
        raise ValueError("completed trials must be a nonnegative integer")
    if completed_trials == 0:
        return 0.0
    p = 2.0 ** -log2_trials
    if p == 1.0:
        return 1.0
    return -math.expm1(completed_trials * math.log1p(-p))


def fixed_gap_screen(advantage_bits: float, rate: float, seconds: float,
                     target_bits: float) -> dict:
    """Hold log2(theta/alpha) and the trial rate fixed for a budget calculation.

    Write b=-log2(alpha), A=log2(theta/alpha), W=1/theta. Then log2(W)=b-A.
    An expected one hit in R*t trials gives b=A+log2(R*t). Extrapolating A into
    a new parameter regime requires fresh bounds and a valid Script layout.
    """
    rate = finite_positive(rate, "candidate rate")
    seconds = finite_positive(seconds, "budget seconds")
    if not math.isfinite(advantage_bits) or not math.isfinite(target_bits):
        raise ValueError("bit values must be finite")
    budget_bits = math.log2(rate) + math.log2(seconds)
    required_advantage = target_bits - budget_bits
    return {
        "model": "fixed_selection_gap_and_rate",
        "budget_seconds": seconds,
        "log2_trial_budget": budget_bits,
        "held_selection_advantage_bits": advantage_bits,
        "expected_one_hit_target_bits": advantage_bits + budget_bits,
        "requested_target_bits": target_bits,
        "required_selection_advantage_bits": required_advantage,
        "additional_advantage_bits_required": max(0.0, required_advantage - advantage_bits),
        "scope": "conditional screen; existence and security of a corresponding construction remain open",
    }


def runnable_profiles() -> list[dict]:
    configurations = [
        (64, 79, 9, 4, (58,) + (59,) * 8, Fraction(952, 1000)),
        (72, 79, 9, 4, (57,) + (59,) * 8, Fraction(952, 1000)),
        (80, 79, 9, 4, (56,) + (59,) * 8, Fraction(952, 1000)),
        (87, 88, 8, 6, (55,) + (59,) * 7, Fraction(947, 1000)),
        (88, 79, 9, 4, (55,) + (59,) * 8, Fraction(952, 1000)),
        (95, 88, 8, 6, (55, 58) + (59,) * 6, Fraction(947, 1000)),
    ]
    rows = []
    for level, n, h, c, lengths, kept in configurations:
        layout = exact.Layout(n, h, c, lengths)
        alpha, theta, exceptional = exact.model(layout, kept)
        bits = -exact.log2_fraction(alpha)
        work = -exact.log2_fraction(theta)
        rows.append({
            "id": f"runnable_single_position_pins_{level}",
            "family": "single_position_pins",
            "availability_at_pinned_commit": "runnable",
            "source_url": PINS_URL,
            "source_commit": UPSTREAM_SHA,
            "nominal_level_bits": level,
            "n": n, "h": h, "pins": c, "lengths": list(lengths),
            "release_arrangement_cutoff": layout.mu,
            "retained_fraction_estimate": float(kept),
            "per_query_bound_bits": bits,
            "meets_exact_nominal_threshold": alpha <= Fraction(1, 1 << level),
            "exceptional_term_bits": -exact.log2_fraction(exceptional),
            "expected_trials_log2": work,
            "effective_selection_gap_bits": bits - work,
            "probability_basis": "exact alpha and theta; empirical retained fraction from pinned upstream",
            "script_bytes": exact.script_bytes(layout),
            "counted_operations": exact.operations(layout),
            "measured_here": False,
        })
    return rows


def announced_profiles() -> list[dict]:
    rows = []
    for level, work, cutoff in ((80, 28.73, 1), (88, 36.73, 1),
                                (95, 44.15, 2), (96, 44.73, 1)):
        rows.append({
            "id": f"announced_multi_position_pins_{level}",
            "family": "multi_position_pins",
            "availability_at_pinned_commit": "announced_layout_source_absent",
            "source_url": ANNOUNCEMENT_URL,
            "source_commit": None,
            "source_observed_date": "2026-12-06",
            "nominal_level_bits": level,
            "n": 105, "h": 8, "pins": 3,
            "release_arrangement_cutoff": cutoff,
            "per_query_bound_bits": float(level),
            "meets_exact_nominal_threshold": None,
            "exceptional_term_bits": None,
            "expected_trials_log2": work,
            "effective_selection_gap_bits": level - work,
            "probability_basis": "rounded author figures; full announced implementation awaits reproduction",
            "script_bytes": 2526, "counted_operations": 201,
            "measured_here": False,
        })
    return rows


def build_report(rate: float = REPORTED_5090_RATE, *, rate_label: str | None = None,
                 budgets: tuple[float, ...] = (60.0, 7200.0),
                 targets: tuple[float, ...] = (96.0, 128.0)) -> dict:
    rate = finite_positive(rate, "candidate rate")
    if rate_label is None and rate != REPORTED_5090_RATE:
        raise ValueError("a custom rate requires rate_label describing its provenance")
    label = rate_label or "reported upstream RTX 5090 locktime candidate rate"
    budgets = tuple(finite_positive(x, "budget seconds") for x in budgets)
    if not budgets or not targets or any(not math.isfinite(x) or x < 0 for x in targets):
        raise ValueError("provide budgets and finite nonnegative target bits")
    rows = runnable_profiles() + announced_profiles()
    for row in rows:
        row["projected_search_seconds"] = expected_seconds(row["expected_trials_log2"], rate)
        row["budget_completion_projection"] = [
            {"seconds": seconds,
             "completed_trials_assumed": math.floor(rate * seconds),
             "independent_trial_hit_probability": completion_probability(
                 row["expected_trials_log2"], math.floor(rate * seconds))}
            for seconds in budgets
        ]
    # The announced 88-bit row provides the fixed-gap example. Its displayed
    # values define the screen, and make no claim about a realizable 128-bit row.
    announced_88 = next(x for x in rows if x["id"] == "announced_multi_position_pins_88")
    gap = announced_88["effective_selection_gap_bits"]
    return {
        "schema": "pq_gpu_04.frontier.v1",
        "kind": "source_derived_arithmetic_and_conditional_projection",
        "measured_gpu_results": [],
        "rate": {"candidates_per_second": rate, "label": label,
                 "source_url": CUDA_DOC_URL if rate_label is None else None,
                 "kind": "borrowed_upstream_report" if rate_label is None else "caller_supplied",
                 "rtx5080_measured_by_this_program": False},
        "scope": {
            "trial": "one candidate transaction against the declared distance and pin model",
            "bound": "classical one-disclosure fresh-query term, with generic security terms separate",
            "signing_model": "independent trials and listed retained-fraction estimates",
            "timing": "search-only; setup, entropy generation, transfers and verification excluded",
            "nonce_caveat": "OP_RETURN OS-random 256-bit worker changes hashOutputs each trial; measure its own rate",
            "threshold_caveat": "rounded level names can sit below the exact integer threshold",
        },
        "profiles": rows,
        "fixed_gap_anchor": announced_88["id"],
        "fixed_gap_screens": [fixed_gap_screen(gap, rate, seconds, target)
                              for seconds in budgets for target in targets],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidates-per-second", type=float, default=REPORTED_5090_RATE)
    parser.add_argument("--rate-label")
    parser.add_argument("--budget-seconds", type=float, action="append")
    parser.add_argument("--target-bits", type=float, action="append")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = build_report(args.candidates_per_second, rate_label=args.rate_label,
                              budgets=tuple(args.budget_seconds or [60, 7200]),
                              targets=tuple(args.target_bits or [96, 128]))
    except ValueError as exc:
        parser.error(str(exc))
    encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
