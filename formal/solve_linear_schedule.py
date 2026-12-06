#!/usr/bin/env python3
"""Untrusted SciPy/HiGHS witness generator for SHZ-LEAN-14's integer model.

Input: JSON from build_linear_schedule_model. Output: LinearScheduleCertificate.
The Rust verifier must rebuild the expected model and check the output.
Floating point can fail to produce a witness; it cannot authorize acceptance.
"""
import argparse
from fractions import Fraction
import json
import math
from pathlib import Path
import time

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, linprog, milp
from scipy.sparse import coo_matrix, csr_matrix, vstack

I128_MIN = -(1 << 127)
I128_MAX = (1 << 127) - 1
FLOAT_LIMIT = (1 << 53) - 1
MAX_NODES = 8191
MAX_DEPTH = 128


def checked(n):
    if not I128_MIN <= n <= I128_MAX:
        raise ArithmeticError("signed i128 overflow")
    return n


def integer(n):
    if type(n) is not int:
        raise ValueError("integer JSON required")
    return checked(n)


def parse(model):
    cost = [integer(n) for n in model["objective"]]
    upper = [integer(n) for n in model["cycle_upper_bounds"]]
    rows = []
    if len(upper) > len(cost) or any(n < 0 for n in cost + upper):
        raise ValueError("invalid model shape or sign")
    for row in model["rows"]:
        terms = [(integer(j), integer(a)) for j, a in row["terms"]]
        if any(not 0 <= j < len(cost) for j, _ in terms):
            raise ValueError("invalid column")
        rows.append((terms, integer(row["rhs"])))
    for n in cost + upper + [b for _, b in rows] + [a for terms, _ in rows for _, a in terms]:
        if abs(n) > FLOAT_LIMIT:
            raise ValueError("outside exact binary64 integer input range; use an exact external solver")
    return cost, upper, rows


def matrix(rows, n):
    i, j, a = [], [], []
    for r, (terms, _) in enumerate(rows):
        for col, coeff in terms:
            i.append(r)
            j.append(col)
            a.append(coeff)
    return coo_matrix((a, (i, j)), shape=(len(rows), n), dtype=float).tocsr()


def primal_cost(cost, rows, x):
    if len(x) != len(cost) or any(v < 0 for v in x):
        raise ValueError("invalid primal")
    for terms, b in rows:
        lhs = 0
        for j, a in terms:
            lhs = checked(lhs + checked(a * x[j]))
        if lhs < b:
            raise ValueError("rounded primal violates an exact row")
    total = 0
    for c, v in zip(cost, x):
        total = checked(total + checked(c * v))
    return total


def exact_dual(cost, rows, y, d):
    if len(y) != len(rows) or d < 0 or any(v < 0 for v in y):
        raise ValueError("invalid dual")
    col = [0] * len(cost)
    rhs = 0
    for (terms, b), w in zip(rows, y):
        if not w:
            continue
        rhs = checked(rhs + checked(b * w))
        for j, a in terms:
            col[j] = checked(col[j] + checked(a * w))
    if any(a > checked(d * c) for a, c in zip(col, cost)):
        raise ValueError("rationalized dual violates an exact column")
    return rhs


def rationalize(cost, rows, values, incumbent=None):
    """Find a common integer denominator, validating every trial exactly."""
    if values is None or any(not math.isfinite(float(v)) for v in values):
        return None
    for limit in (1, 100, 10_000, 1_000_000, 1_000_000_000):
        try:
            fs = [Fraction(max(0.0, float(v))).limit_denominator(limit) for v in values]
            d = 1
            for f in fs:
                d = checked(math.lcm(d, f.denominator))
            y = [checked(f.numerator * (d // f.denominator)) for f in fs]
            if incumbent is None:
                if exact_dual(cost, rows, y, 0) > 0:
                    return {"Infeasible": {"multipliers": y}}
            else:
                rhs = exact_dual(cost, rows, y, d)
                if -((-rhs) // d) >= incumbent:
                    return {"Bound": {"denominator": d, "multipliers": y}}
        except (ArithmeticError, ValueError):
            continue
    return None


def solve(model, seconds=60.0):
    cost, upper, rows = parse(model)
    deadline = time.monotonic() + seconds

    def options():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("proof generation time budget exhausted")
        return {"time_limit": left}

    n = len(cost)
    if n == 0:
        primal_cost(cost, rows, [])
        return {"primal": [], "proof": [{"Bound": {"denominator": 1, "multipliers": [0] * len(rows)}}]}
    a = matrix(rows, n)
    b = np.array([v for _, v in rows], dtype=float)
    c = np.array(cost, dtype=float)
    m = milp(c, integrality=np.ones(n), bounds=Bounds(np.zeros(n), np.full(n, np.inf)),
             constraints=LinearConstraint(a, b, np.full(len(rows), np.inf)),
             options={**options(), "mip_rel_gap": 0.0})
    if m.x is None or not m.success:
        raise ValueError(f"integer incumbent unavailable: {m.message}")
    x = [checked(round(float(v))) for v in m.x]
    if any(abs(float(v) - z) > 1e-4 for v, z in zip(m.x, x)):
        raise ValueError("nonintegral incumbent")
    incumbent = primal_cost(cost, rows, x)
    proof = []

    def visit(local, depth):
        if depth > MAX_DEPTH or len(proof) >= MAX_NODES:
            raise ValueError("proof tree budget exhausted")
        aa = matrix(local, n)
        bb = np.array([v for _, v in local], dtype=float)
        lp = linprog(c, A_ub=-aa, b_ub=-bb, bounds=(0, None), method="highs", options=options())
        if lp.status == 2:
            f = linprog(np.zeros(len(local)), A_ub=vstack([aa.T, csr_matrix(-bb.reshape(1, -1))]),
                        b_ub=np.r_[np.zeros(n), -1.0], bounds=(0, None), method="highs", options=options())
            witness = rationalize(cost, local, f.x) if f.success else None
        elif lp.success:
            witness = rationalize(cost, local, -lp.ineqlin.marginals, incumbent)
        else:
            raise ValueError(f"LP unavailable: {lp.message}")
        if witness is not None:
            proof.append(witness)
            return
        if not lp.success:
            raise ValueError("could not rationalize Farkas ray")
        choices = [(abs(float(lp.x[j]) - round(float(lp.x[j]))), j) for j in range(len(upper))
                   if 0 <= math.floor(lp.x[j]) < upper[j]]
        if not choices or max(choices)[0] < 1e-7:
            raise ValueError("dual gap remains without a fractional cycle variable")
        _, j = max(choices)
        k = math.floor(lp.x[j])
        proof.append({"Split": {"variable": j, "floor": k}})
        visit(local + [([(j, -1)], -k)], depth + 1)
        visit(local + [([(j, 1)], k + 1)], depth + 1)

    visit(rows, 0)
    return {"primal": x, "proof": proof}


def self_test():
    def model(c, u, rows):
        return {"objective": c, "cycle_upper_bounds": u,
                "rows": [{"terms": a, "rhs": b} for a, b in rows]}
    n = 10**12
    cases = [
        (model([1], [2], [([(0, 2)], 3), ([(0, -1)], -2)]), 2),
        (model([0, 1], [1], [([(0, 2), (1, 1)], 1), ([(0, -2), (1, 1)], -1), ([(0, -1)], -1)]), 1),
        (model([0, 1], [2*n], [([(0, 1)], n), ([(0, -1)], -2*n), ([(0, 1), (1, 1)], 2*n), ([(1, 1)], n)]), n),
    ]
    for m, expected in cases:
        cert = solve(m)
        c, _, rows = parse(m)
        assert primal_cost(c, rows, cert["primal"]) == expected
        print(f"objective={expected}, proof_nodes={len(cert['proof'])}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if args.model is None or args.output is None or not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("model, output and positive finite --seconds required")
    certificate = solve(json.loads(args.model.read_text()), args.seconds)
    args.output.write_text(json.dumps(certificate, indent=2) + "\n")


if __name__ == "__main__":
    main()
