#!/usr/bin/env python3
"""Reproduce and explore PQSB SegWit parameters using exact integer arithmetic.

The algebra follows EspressoSystems/PQSB at UPSTREAM_COMMIT. This tool counts
the paper's model. Script conformance, the random-oracle assumptions and the
one-disclosure security game remain premises of that model.
"""
from __future__ import annotations

import argparse
import csv
import functools
import hashlib
import itertools
import json
import math
import random
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

UPSTREAM_COMMIT = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
R_X = 0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63


def log2_fraction(value: Fraction) -> float:
    if value <= 0:
        raise ValueError("a positive fraction is required")
    return math.log2(value.numerator) - math.log2(value.denominator)


def der_count(length: int, limit: int = Q) -> int:
    """Number of integers 0 < x < limit with this strict DER payload length."""
    if length < 1:
        return 0
    low = 1 if length == 1 else 1 << (8 * length - 9)
    high = min((1 << (8 * length - 1)) - 1, limit - 1)
    return max(0, high - low + 1)


def bounds(length: int) -> tuple[int, int]:
    if not 30 <= length <= 59:
        raise ValueError("this exploration supports total DER lengths 30 through 59")
    payload = length - 28
    return 1 << (8 * payload - 9), (1 << (8 * payload - 1)) - 1


@functools.lru_cache(None)
def distance_probability(length: int) -> Fraction:
    return Fraction(4 * bounds(length)[1], Q)


@functools.lru_cache(None)
def exact_probability(length: int) -> Fraction:
    low, high = bounds(length)
    return Fraction(4 * (high - low + 1), Q)


@functools.lru_cache(None)
def exceptional_probability(length: int) -> Fraction:
    """Lemma 1 correction, including every signature hash-type byte."""
    bounds(length)
    # Q - R_X has a 33-byte DER payload. The other numerator is counted below.
    exceptional_payload = length - 7 - 33
    extra_limit = (1 << (8 * exceptional_payload - 1)) - 1 if exceptional_payload >= 1 else 0
    all_pairs = sum(
        der_count(a) * der_count(b)
        for a in range(1, 34) for b in range(1, 34) if a + b <= length - 7
    )
    four_point_pairs = sum(
        der_count(a, P - Q) * der_count(b)
        for a in range(1, 34) for b in range(1, 34) if a + b <= length - 7
    )
    return Fraction(4 * extra_limit, Q) + Fraction(256 * (16 * all_pairs + 48 * four_point_pairs), Q * Q)


def falling(n: int, k: int) -> int:
    if not 0 <= k <= n:
        return 0
    return math.prod(range(n - k + 1, n + 1))


@dataclass(frozen=True)
class Layout:
    n: int
    h: int
    c: int
    lengths: tuple[int, ...]

    def __post_init__(self) -> None:
        if not 1 <= self.h <= self.n or not 0 <= self.c <= self.h:
            raise ValueError("invalid pool, position, or pin count")
        if len(self.lengths) != self.h or self.n < self.h + self.c:
            raise ValueError("a layout needs one length per position and enough commitments")
        for length in self.lengths:
            bounds(length)
        if any(x <= 0 for x in choice_factors(self.n, self.h, self.c)):
            raise ValueError("a pinned position has no admissible choice")

    @property
    def mu(self) -> int:
        return math.factorial(self.h - self.c)


def choice_factors(n: int, h: int, c: int) -> tuple[int, ...]:
    return tuple(n - 3 * i + 2 for i in range(1, c + 1)) + tuple(
        n - c - pos + 1 for pos in range(c + 1, h + 1)
    )


def assignment_count(layout: Layout) -> int:
    return math.prod(choice_factors(layout.n, layout.h, layout.c))


def operations(layout: Layout) -> int:
    return 16 * layout.h + 6 * layout.c + (layout.n - layout.h - layout.c + 1) // 2 + int(layout.c == 0)


def number_push_bytes(value: int) -> int:
    if 0 <= value <= 16:
        return 1
    return 1 + (value.bit_length() + 1 + 7) // 8


def script_bytes(layout: Layout) -> int:
    """Byte count from stack positions and opcode lengths, without executing Script."""
    below = []
    for pos in reversed(range(layout.h)):
        if pos < layout.c:
            below.append(("tag", pos))
        below.extend((item, pos) for item in ("T", "A", "opening", "B", "index"))
    pool, top, size = layout.n, 0, 21 * layout.n

    def depth(item: tuple[str, int]) -> int:
        return top + pool + len(below) - 1 - below.index(item)

    for pos in range(layout.h):
        size += number_push_bytes(depth(("index", pos))) + 1
        if pos >= layout.c:
            below.remove(("index", pos))
        size += 1
        pool -= 1
        top = 1
        size += number_push_bytes(depth(("opening", pos))) + 3
        top = 0
        if pos < layout.c:
            size += number_push_bytes(depth(("index", pos))) + 1
            below.remove(("index", pos))
            if pos:
                size += number_push_bytes(pos) + 1
            size += 1
            pool -= 1
            top = 1
            size += number_push_bytes(depth(("tag", pos))) + 3
            below.remove(("tag", pos))
            top = 0
    size += (pool + 1) // 2
    size += sum(13 + number_push_bytes(length) for length in layout.lengths)
    return size + 35  # compressed ordinary key push and CHECKSIG


def resources(layout: Layout) -> dict:
    script = script_bytes(layout)
    # Upper bounds: final signature 73 bytes, openings 60, compressed keys 33.
    item_sizes = [73]
    for i, length in enumerate(layout.lengths):
        if i < layout.c:
            item_sizes.append(32)
        item_sizes.extend((length, 33, 60, 33, 1 if layout.n <= 128 else 2))
    varint = lambda size: 1 if size < 253 else 3
    witness = 2 + varint(len(item_sizes) + 1) + sum(varint(x) + x for x in item_sizes) + varint(script) + script
    base = 82  # one input, one P2WPKH output, empty scriptSig
    max_radius = bounds(max(layout.lengths))[1]
    cell_width = (((Q - 1) // 2 - max_radius) - (max_radius + 1) + 1) // layout.n
    cell_spread = cell_width - 2 * max_radius - 1
    return {
        "counted_operations": operations(layout),
        "script_bytes": script,
        "witness_items_before_script": len(item_sizes),
        "largest_witness_item_bytes": max(item_sizes),
        "signature_checks": 4 * layout.h + 1,
        "spend_vbytes_upper_p2wpkh_no_nonce": (4 * base + witness + 3) // 4,
        "spend_vbytes_upper_p2wpkh_uniform_nonce": (4 * (base + 43) + witness + 3) // 4,
        "uniform_nonce_output_bytes": 43,
        "packing_condition": 4 * layout.n * (max_radius + 1) < Q,
        "upstream_keygen_spread_at_least_2_pow_200": cell_spread >= 1 << 200,
        "passes_counted_resource_limits": operations(layout) <= 201 and script <= 3600 and len(item_sizes) <= 100 and max(item_sizes) <= 80,
    }


@functools.lru_cache(None)
def length_terms(lengths: tuple[int, ...]) -> tuple[Fraction, Fraction, Fraction]:
    """Distance product, chained exceptional term, exact-length signer product."""
    product = Fraction(1)
    exceptional = Fraction(0)
    h = len(lengths)
    for pos, length in enumerate(lengths, 1):
        exceptional += falling(h, pos) * product * exceptional_probability(length)
        product *= distance_probability(length)
    signer = math.prod(exact_probability(length) for length in lengths)
    return product, exceptional, signer


def model(layout: Layout, kept: Fraction = Fraction(1)) -> tuple[Fraction, Fraction, Fraction]:
    if not 0 < kept <= 1:
        raise ValueError("kept must be in (0, 1]")
    product, exceptional, signer = length_terms(layout.lengths)
    alpha = layout.mu * product + exceptional
    theta = kept * assignment_count(layout) * signer
    return alpha, theta, exceptional


def report(layout: Layout, kept: Fraction = Fraction(1), kept_source: str = "optimistic f=1; empirical f unknown") -> dict:
    alpha, theta, exceptional = model(layout, kept)
    trials = 1 / theta
    return {
        "n": layout.n, "h": layout.h, "c": layout.c, "lengths": list(layout.lengths),
        "mu": layout.mu, "W": assignment_count(layout),
        "alpha_numerator": str(alpha.numerator), "alpha_denominator": str(alpha.denominator),
        "theta_numerator": str(theta.numerator), "theta_denominator": str(theta.denominator),
        "forgery_target_classical_bits": -log2_fraction(alpha),
        "exceptional_term_bits": -log2_fraction(exceptional),
        "expected_nonce_log2": log2_fraction(trials), "kept_fraction": float(kept), "kept_source": kept_source,
        "selection_advantage_log2": log2_fraction(theta / alpha),
        "projected_seconds_at_upstream_rtx5090_rate": float(trials / 4_050_000_000),
        "projected_seconds_at_upstream_m3_rate": float(trials / 52_000_000),
        "rtx5080_rate": None,
        "resources": resources(layout),
    }


def pool_tags(n: int, c: int, gates: tuple[int, ...]) -> tuple[int, ...] | None:
    """Execute the abstract pool rule for a proposed order of gate entries."""
    remaining = list(range(n))
    tags = []
    for pos, gate in enumerate(gates):
        if gate not in remaining:
            return None
        at = remaining.index(gate)
        remaining.pop(at)
        if pos < c:
            if at + pos >= len(remaining):
                return None
            tag = remaining.pop(at + pos)
            if tag in gates[pos + 1:]:
                return None
            tags.append(tag)
    return tuple(tags)


def arrangement_count(n: int, h: int, c: int, gates: tuple[int, ...], tags: tuple[int, ...]) -> int:
    """Count every compatible pinned prefix; unpinned suffix orders contribute a factorial."""
    all_gates, all_tags = frozenset(gates), frozenset(tags)

    @functools.lru_cache(None)
    def prefixes(used: frozenset[int], removed_tags: frozenset[int]) -> int:
        pos = len(used)
        if pos == c:
            return math.factorial(h - c)
        remaining = [entry for entry in range(n) if entry not in used and entry not in removed_tags]
        total = 0
        for gate in all_gates - used:
            at = remaining.index(gate)
            after = remaining[:at] + remaining[at + 1:]
            if at + pos < len(after) and after[at + pos] in all_tags - removed_tags:
                total += prefixes(used | {gate}, removed_tags | {after[at + pos]})
        return total

    return prefixes(frozenset(), frozenset())


def sample_kept(n: int, h: int, c: int, samples: int, seed: int) -> dict:
    if samples <= 0:
        raise ValueError("a positive sample count is required")
    Layout(n, h, c, (59,) * h)
    rng = random.Random(seed)
    cutoff, accepted, draws, histogram = math.factorial(h - c), 0, 0, {}
    while accepted < samples:
        gates = tuple(rng.sample(range(n), h))
        draws += 1
        tags = pool_tags(n, c, gates)
        if tags is None:
            continue
        count = arrangement_count(n, h, c, gates, tags)
        histogram[count] = histogram.get(count, 0) + 1
        accepted += 1
    kept = sum(count for arrangements, count in histogram.items() if arrangements <= cutoff)
    estimate = kept / samples
    # A one-sided Hoeffding bound for this layout, 99% confidence under IID sampling.
    lower = max(0.0, estimate - math.sqrt(math.log(100) / (2 * samples)))
    return {"samples": samples, "seed": seed, "proposal_draws": draws, "kept": kept,
            "estimate": estimate, "one_sided_99pct_hoeffding_lower": lower,
            "confidence_scope": "one layout under IID uniform assignment sampling; per-layout bound",
            "histogram": {str(key): value for key, value in sorted(histogram.items())}}


def disclosed_assignments(n: int, h: int, c: int, openings: set[int], tags: set[int]) -> int:
    """Exhaustive toy exposure count. An unused disclosed opening can supply a tag."""
    known_tags = tags | openings
    total = 0
    for gates in itertools.permutations(sorted(openings), h):
        used_tags = pool_tags(n, c, gates)
        if used_tags is not None and set(used_tags) <= known_tags:
            total += 1
    return total


def exposure_toy() -> dict:
    n, h, c = 14, 3, 2
    candidates = []
    for gates in itertools.permutations(range(n), h):
        tags = pool_tags(n, c, gates)
        if tags is not None and arrangement_count(n, h, c, gates, tags) == math.factorial(h - c):
            candidates.append((gates, tags))
    rng = random.Random(2601206)
    rng.shuffle(candidates)
    openings, tags, rows = set(), set(), []
    for gates, pin_tags in candidates:
        if set(gates) <= openings:
            continue
        openings.update(gates)
        tags.update(pin_tags)
        rows.append({"disclosure": len(rows) + 1, "released_gates": list(gates), "released_tags": list(pin_tags),
                     "known_openings": sorted(openings), "known_tags": sorted(tags | openings),
                     "compatible_order_count": disclosed_assignments(n, h, c, openings, tags)})
        if len(rows) == 5:
            break
    return {"n": n, "h": h, "c": c, "mu_per_release": 1, "rows": rows,
            "scope": "exact abstract pool-rule counts on a finite toy; no multi-use PQSB security theorem"}


PUBLISHED = {
    "paper_80": (Layout(79, 9, 4, (56,) + (59,) * 8), Fraction(95, 100), "paper sampling estimate f=0.95"),
    "paper_88": (Layout(79, 9, 4, (55,) + (59,) * 8), Fraction(95, 100), "paper sampling estimate f=0.95"),
    "paper_91": (Layout(110, 8, 4, (54,) + (59,) * 7), Fraction(98, 100), "paper sampling estimate f=0.98"),
    "upstream_87": (Layout(88, 8, 6, (55,) + (59,) * 7), Fraction(947, 1000), "upstream KEPT estimate f=0.947"),
    "upstream_95": (Layout(88, 8, 6, (55, 58) + (59,) * 6), Fraction(947, 1000), "upstream KEPT estimate f=0.947"),
}

RESEARCH_CANDIDATES = {
    "five_pins_85": Layout(99, 8, 5, (55,) + (59,) * 7),
    "five_pins_93": Layout(99, 8, 5, (54,) + (59,) * 7),
    "reordered_95": Layout(88, 8, 6, (54,) + (59,) * 7),
}


def frontier_search() -> tuple[list[dict], dict, dict]:
    """Exhaustive optimistic frontier in the declared finite domain.

    For a fixed (h,c,lengths), W increases with N and alpha stays fixed.
    Under the optimistic f=1 model only the largest feasible N survives.
    """
    candidates = []
    virtual_count, evaluated, layouts = 0, 0, {}
    for h in range(7, 11):
        vectors = list(itertools.combinations_with_replacement(range(54, 60), h))
        for c in range(1, min(h, 6) + 1):
            allowed = []
            for n in range(h + c, 128):
                if any(x <= 0 for x in choice_factors(n, h, c)):
                    continue
                layout = Layout(n, h, c, (59,) * h)
                res = resources(layout)
                if res["passes_counted_resource_limits"] and res["packing_condition"] and res["upstream_keygen_spread_at_least_2_pow_200"]:
                    allowed.append(n)
            if not allowed:
                continue
            n = max(allowed)
            layouts[f"{n}/{h}/{c}"] = {"n": n, "h": h, "c": c, "W": assignment_count(Layout(n, h, c, (59,) * h)), "mu": math.factorial(h - c)}
            virtual_count += len(allowed) * len(vectors)
            for lengths in vectors:
                layout = Layout(n, h, c, lengths)
                alpha, theta, _ = model(layout)
                candidates.append((alpha, 1 / theta, layout))
                evaluated += 1
    # Exact Fraction comparisons keep almost-equal exceptional terms distinct.
    candidates.sort(key=lambda item: (item[0], item[1], item[2].n))
    pareto, best_work = [], None
    for alpha, trials, layout in candidates:
        if best_work is None or trials < best_work:
            pareto.append(report(layout))
            best_work = trials
    target_winners = {}
    for target in (80, 87, 88, 91, 95, 96, 100, 124):
        possible = [candidate for candidate in candidates if candidate[0] <= Fraction(1, 1 << target)]
        if possible:
            winner = min(possible, key=lambda item: (item[1], item[0]))[2]
            target_winners[str(target)] = report(winner)
        else:
            target_winners[str(target)] = None
    domain = {"positions": [7, 10], "pins": [1, 6], "commitments": ["h+c", 127],
              "lengths": [54, 59], "length_order": "nondecreasing; shortest position first",
              "arrangement_cutoff": "factorial(h-c)", "kept_fraction_for_search": 1,
              "counted_valid_domain_points": virtual_count, "evaluated_after_monotone_N_pruning": evaluated,
              "maximal_N_layouts": list(layouts.values()), "pareto_points": len(pareto),
              "scope": "optimistic algebraic envelope over this finite domain; runtime frontier depends on empirical f"}
    return pareto, domain, target_winners


def upstream_crosscheck(upstream: Path) -> dict:
    from pinned_source import snapshot
    with snapshot(upstream) as (_, provenance):
        if provenance["commit"] != UPSTREAM_COMMIT:
            raise ValueError("parameter and source pins differ")
        result = _upstream_crosscheck_loaded()
        result["source"] = provenance
        return result


def _upstream_crosscheck_loaded() -> dict:
    from qsb2 import p2wsh_pins, predicate, script  # type: ignore
    checks = []
    for length in range(54, 60):
        for name, ours, theirs in (
            ("p_upto", distance_probability(length), predicate.p_upto(length)),
            ("p_exact", exact_probability(length), predicate.p_exact(length)),
            ("delta", exceptional_probability(length), predicate.delta(length)),
        ):
            if not math.isclose(float(ours), theirs, rel_tol=2e-15):
                raise AssertionError((name, length, float(ours), theirs))
            checks.append(f"{name}({length})")
    parameters = dict(PUBLISHED)
    parameters.update({name: (layout, Fraction(1), "candidate") for name, layout in RESEARCH_CANDIDATES.items()})
    for name, (layout, kept, _) in parameters.items():
        coms = [hashlib.sha256(str(i).encode()).digest()[:20] for i in range(layout.n)]
        raw = p2wsh_pins.script_of(coms, b"\x02" + bytes(32), layout.lengths, layout.c)
        if script_bytes(layout) != len(raw) or operations(layout) != script.count_ops(raw):
            raise AssertionError(f"resource mismatch: {name}")
        # Directly evaluate upstream methods on a public parameter-only fixture.
        fixture = object.__new__(p2wsh_pins.PinLock)
        fixture.n, fixture.h, fixture.k = layout.n, layout.h, layout.c
        fixture.D, fixture.cutoff = layout.lengths, layout.mu
        alpha, theta, _ = model(layout, kept)
        if not math.isclose(float(alpha), fixture.forgery_bound(), rel_tol=2e-15):
            raise AssertionError(f"forgery mismatch: {name}")
        if not math.isclose(float(1 / theta), fixture.owner_tries(float(kept)), rel_tol=2e-15):
            raise AssertionError(f"work mismatch: {name}")
        checks.append(name)
    for n, h, c in ((9, 3, 1), (14, 3, 2), (79, 9, 4), (88, 8, 6), (110, 8, 4)):
        rng, done = random.Random(n * 100 + h * 10 + c), 0
        while done < 100:
            gates = tuple(rng.sample(range(n), h))
            tags = pool_tags(n, c, gates)
            if tags is None:
                continue
            if arrangement_count(n, h, c, gates, tags) != p2wsh_pins.arrangements(n, h, c, gates, tags):
                raise AssertionError(("arrangements", n, h, c, gates, tags))
            done += 1
        checks.append(f"arrangements {n}/{h}/{c}: {done} assignments")
    return {"status": "passed", "commit": UPSTREAM_COMMIT, "checks": checks}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).parent / "receipts")
    parser.add_argument("--upstream", type=Path)
    parser.add_argument("--samples", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=20261205)
    args = parser.parse_args()
    pareto, domain, winners = frontier_search()
    samples = {}
    published = {}
    for name, (layout, kept, origin) in PUBLISHED.items():
        key = f"{layout.n}/{layout.h}/{layout.c}"
        if key not in samples:
            samples[key] = sample_kept(layout.n, layout.h, layout.c, args.samples, args.seed)
        published[name] = report(layout, kept, origin)
        published[name]["independent_kept_sample"] = samples[key]
    research = {}
    for name, layout in RESEARCH_CANDIDATES.items():
        key = f"{layout.n}/{layout.h}/{layout.c}"
        if key not in samples:
            samples[key] = sample_kept(layout.n, layout.h, layout.c, args.samples, args.seed)
        kept = Fraction(samples[key]["kept"], samples[key]["samples"])
        research[name] = report(layout, kept, "independent finite-sample f estimate")
        research[name]["independent_kept_sample"] = samples[key]
        research[name]["status"] = "parameter candidate; source arithmetic checked; real-length signing and full security review pending"
    receipt = {
        "schema": "pqsb-01-parameter-frontier-v1", "upstream_commit": UPSTREAM_COMMIT,
        "arithmetic": "exact integers and fractions; logarithms and seconds are display approximations",
        "security_scope": "one disclosed signature; conditional random-oracle and Script-conformance model",
        "timing_scope": "projections from upstream reported candidate rates; no local GPU timing",
        "published": published, "search_domain": domain, "optimistic_target_winners": winners,
        "research_candidates": research,
        "optimistic_frontier": pareto, "multi_disclosure_toy": exposure_toy(),
        "upstream_crosscheck": upstream_crosscheck(args.upstream) if args.upstream else {"status": "not requested"},
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / "parameter_frontier.json"
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    columns = ["n", "h", "c", "lengths", "mu", "W", "forgery_target_classical_bits", "expected_nonce_log2", "selection_advantage_log2", "kept_fraction", "kept_source"]
    with (args.output_dir / "parameter_frontier.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in pareto:
            writer.writerow({key: row[key] for key in columns})
    print(json.dumps({"published": {name: {k: row[k] for k in ("forgery_target_classical_bits", "expected_nonce_log2")} for name, row in published.items()},
                      "domain_points": domain["counted_valid_domain_points"], "pareto_points": len(pareto),
                      "upstream_crosscheck": receipt["upstream_crosscheck"]["status"], "output": str(output)}))


if __name__ == "__main__":
    main()
