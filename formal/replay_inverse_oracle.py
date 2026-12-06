#!/usr/bin/env python3
"""Verify every frozen full-width fixture using independent Python integers."""
from pathlib import Path
import csv
from fractions import Fraction

M = (1 << 64) - 1
path = Path(__file__).resolve().parent.parent / "crates/shz-margin/tests/fixtures/inverse_full_width.tsv"
count = wide = borrow = beyond = 0
with path.open() as f:
    for row in csv.DictReader(f, delimiter="\t"):
        qty, e, p, lm, sm = (int(row[k]) for k in
                              ("qty", "entry", "price", "long_margin", "short_margin"))
        q = qty * 100_000_000
        assert 0 < e <= M and 0 < qty <= M and 0 < lm and 0 < sm and lm + sm <= M
        pnl = round(Fraction(q * (p - e), e * p)) if p else -(lm + sm)
        paid = max(0, min(lm + sm, lm + pnl)) if p else 0
        down = e * q // (q + lm * e)
        if sm * e >= q:
            up = "covered"
        else:
            d = q - sm * e
            v = -(-(e * q) // d)
            up = str(v) if v <= M else "beyond"
        assert (pnl, paid, down, up) == (int(row["pnl"]), int(row["long_payout"]),
                                         int(row["long_breakpoint"]), row["short_breakpoint"]), row
        count += 1
        beyond += up == "beyond"
        if p:
            lo, hi = sorted((e, p))
            wide += q * (hi - lo) >= (1 << 128)
            borrow += (q % lo) * hi < (q % hi) * lo
assert count >= 2000 and wide > 0 and borrow > 0 and beyond > 0
print(f"PASS {count} fixtures; wide numerators {wide}; borrow cases {borrow}; beyond-u64 short {beyond}")
