"""Self-contained RegVM-06 (SatsHedgeZero PQ-DLC) & RegVM-07 (Lightninger Delegation) adapter."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import unittest


FEE_DEFAULT = 1_000
STANDARD_MAX_WEIGHT = 400_000
BLOCK_MAX_WEIGHT = 4_000_000


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def inverse_perp_payouts(
    entry_price: int, settle_price: int, notional_usd: int,
    margin_long: int, margin_short: int, fee: int = FEE_DEFAULT,
) -> tuple[int, int]:
    """Exact shz-margin inverse perpetual bounded payout (conserves collateral)."""
    total_dist = margin_long + margin_short - fee
    if total_dist <= 0:
        raise ValueError("collateral must exceed fee")
    if settle_price <= 0:
        return 0, total_dist
    num = notional_usd * 100_000_000 * (settle_price - entry_price)
    den = entry_price * settle_price
    pnl = (num + den // 2) // den if num >= 0 else -(((-num) + den // 2) // den)
    lp = max(0, min(total_dist, margin_long + pnl))
    sp = total_dist - lp
    return lp, sp


def verify_threshold_oracle_quorum(
    attestations: list[tuple[int, int, bytes]],
    expected_commitments: dict[tuple[int, int], bytes],
    threshold: int = 2,
) -> tuple[bool, int | None]:
    """Check `t`-of-`n` PQ oracle hash commitments without elliptic curves."""
    counts: dict[int, set[int]] = {}
    for oracle_id, price, secret in attestations:
        comm = expected_commitments.get((oracle_id, price))
        if comm is not None and sha256(secret).digest() == comm:
            counts.setdefault(price, set()).add(oracle_id)
    for price, signers in counts.items():
        if len(signers) >= threshold:
            return True, price
    return False, None


def detect_oracle_equivocation(
    oracle_id: int,
    price_a: int, secret_a: bytes,
    price_b: int, secret_b: bytes,
    expected_commitments: dict[tuple[int, int], bytes],
) -> bool:
    """Permissionless PQ equivocation check (mirrors REGVM-06 OracleEquivocationSlashLeaf)."""
    if price_a == price_b:
        return False
    ca = expected_commitments.get((oracle_id, price_a))
    cb = expected_commitments.get((oracle_id, price_b))
    return (
        ca is not None and cb is not None
        and sha256(secret_a).digest() == ca
        and sha256(secret_b).digest() == cb
    )


@dataclass(frozen=True)
class DelegationBatchEstimate:
    inputs: int
    unamortized_wu: int
    deleg_d1_wu: int
    deleg_d2_blinded_wu: int
    savings_factor_d1: float
    fits_std_d1: bool
    unamortized_fits_block: bool


def estimate_delegated_batch(
    n_inputs: int, source_witness_bytes: int = 8_222, n_outputs: int = 2
) -> DelegationBatchEstimate:
    """Exact SegWit weight calculation matching REGVM-07 delegation.py measurements."""
    base = 4 + len(compact_size(n_inputs)) + 41 * n_inputs + len(compact_size(n_outputs)) + 43 * n_outputs + 4
    unamort_wu = 4 * base + 2 + n_inputs * source_witness_bytes
    d1_wu = 4 * base + 2 + source_witness_bytes + (n_inputs - 1) * 37
    d2_wu = 4 * base + 2 + (source_witness_bytes + 32) + (n_inputs - 1) * 69
    return DelegationBatchEstimate(
        inputs=n_inputs,
        unamortized_wu=unamort_wu,
        deleg_d1_wu=d1_wu,
        deleg_d2_blinded_wu=d2_wu,
        savings_factor_d1=round(unamort_wu / d1_wu, 2),
        fits_std_d1=d1_wu <= STANDARD_MAX_WEIGHT,
        unamortized_fits_block=unamort_wu <= BLOCK_MAX_WEIGHT,
    )


class TestRegVMSatsHedgeZeroAdapter(unittest.TestCase):
    def test_inverse_perp_conservation_across_prices(self) -> None:
        ml, ms = 833_333, 833_333
        for p in (0, 25_000, 40_000, 60_000, 70_000, 120_000, 500_000):
            lp, sp = inverse_perp_payouts(60_000, p, 1_000, ml, ms, FEE_DEFAULT)
            self.assertGreaterEqual(lp, 0)
            self.assertGreaterEqual(sp, 0)
            self.assertEqual(lp + sp + FEE_DEFAULT, ml + ms)

    def test_2of3_oracle_quorum_and_equivocation_slash(self) -> None:
        s0_60 = sha256(b"o0-60k").digest()
        s0_70 = sha256(b"o0-70k").digest()
        s2_70 = sha256(b"o2-70k").digest()
        comms = {
            (0, 60_000): sha256(s0_60).digest(),
            (0, 70_000): sha256(s0_70).digest(),
            (2, 70_000): sha256(s2_70).digest(),
        }
        ok1, _ = verify_threshold_oracle_quorum([(0, 70_000, s0_70)], comms, threshold=2)
        self.assertFalse(ok1)
        ok2, price = verify_threshold_oracle_quorum([(0, 70_000, s0_70), (2, 70_000, s2_70)], comms, threshold=2)
        self.assertTrue(ok2)
        self.assertEqual(price, 70_000)
        self.assertTrue(detect_oracle_equivocation(0, 60_000, s0_60, 70_000, s0_70, comms))
        self.assertFalse(detect_oracle_equivocation(0, 60_000, s0_60, 60_000, s0_60, comms))

    def test_delegation_1024_matches_regvm07_receipt(self) -> None:
        est = estimate_delegated_batch(1024, source_witness_bytes=8_222)
        self.assertFalse(est.unamortized_fits_block)
        self.assertTrue(est.fits_std_d1)
        self.assertEqual(est.savings_factor_d1, 40.05)
        self.assertEqual((est.deleg_d1_wu + 3) // 4, 53_601)


if __name__ == "__main__":
    unittest.main()
