//! Exact inverse arithmetic over the full validated u64 contract domain.
//! q = USD quantity * 100_000_000, at most 91 bits. Price inputs are positive.
//! The rare wide-product path splits two reciprocals using quotient/remainder;
//! it performs only u128 arithmetic. See formal/SatsHedgeZero/InverseArithmetic.lean.

use crate::ShortLiquidationPrice;

/// Return (floor magnitude, remainder, denominator) for q*(hi-lo)/(lo*hi).
/// The denominator and each fractional cross-product fit u128.
pub(super) fn magnitude_parts(q: u128, lo: u64, hi: u64) -> (u128, u128, u128) {
    debug_assert!(lo > 0 && lo <= hi);
    let l = u128::from(lo);
    let h = u128::from(hi);
    let den = l * h;
    if let Some(num) = q.checked_mul(h - l) {
        return (num / den, num % den, den);
    }
    let a = q / l;
    let b = q / h;
    let x = (q % l) * h;
    let y = (q % h) * l;
    if x >= y {
        (a - b, x - y, den)
    } else {
        // The exact difference is nonnegative. A negative fractional
        // difference therefore implies at least one whole unit to borrow.
        (a - b - 1, den - (y - x), den)
    }
}

pub(super) fn round_parts(whole: u128, rem: u128, den: u128) -> u128 {
    debug_assert!(rem < den);
    // Compare 2*rem with den without overflowing or saturating.
    let complement = den - rem;
    if rem > complement || (rem == complement && whole & 1 == 1) {
        whole + 1
    } else {
        whole
    }
}

pub(super) fn long_breakpoint(q: u128, entry: u64, margin: u64) -> u64 {
    let p = u128::from(entry);
    if let (Some(num), Some(den)) =
        (p.checked_mul(q), q.checked_add(u128::from(margin) * p))
    {
        // q = margin = 0 is outside valid v0 contracts.
        if let Some(price) = num.checked_div(den) {
            return price as u64; // num/den <= entry
        }
    }
    // Largest integer price for which unrounded inverse loss >= margin.
    // Zero is the conventional lower sentinel. Midpoint is always positive.
    let (mut lo, mut hi) = (0u64, entry);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if magnitude_parts(q, mid, entry).0 >= u128::from(margin) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

pub(super) fn short_breakpoint(q: u128, entry: u64, margin: u64) -> ShortLiquidationPrice {
    use ShortLiquidationPrice::{BeyondU64, Covered, WithinU64};
    let p = u128::from(entry);
    let mp = u128::from(margin) * p;
    if mp >= q {
        return Covered;
    }
    if let Some(num) = p.checked_mul(q) {
        return match u64::try_from(num.div_ceil(q - mp)) {
            Ok(price) => WithinU64(price),
            Err(_) => BeyondU64,
        };
    }
    if magnitude_parts(q, entry, u64::MAX).0 < u128::from(margin) {
        return BeyondU64;
    }
    // First representable price at which the exact gain reaches margin.
    let (mut lo, mut hi) = (entry, u64::MAX);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if magnitude_parts(q, entry, mid).0 >= u128::from(margin) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    WithinU64(lo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CollateralAsset, InverseContractSpec, ZeroFeePolicy, SATS_PER_BTC};

    // Frozen independently calculated arbitrary-precision fixtures.
    #[test]
    fn full_width_inverse_oracle() {
        let mut count = 0;
        let mut previous = None;
        for row in include_str!("../tests/fixtures/inverse_full_width.tsv").lines().skip(1) {
            let f: Vec<&str> = row.split('\t').collect();
            let qty: u64 = f[0].parse().unwrap();
            let entry: u64 = f[1].parse().unwrap();
            let price: u64 = f[2].parse().unwrap();
            let lm: u64 = f[3].parse().unwrap();
            let sm: u64 = f[4].parse().unwrap();
            let spec = InverseContractSpec {
                usd_notional: qty, entry_price_usd: entry, long_margin_sats: lm,
                short_margin_sats: sm, collateral: CollateralAsset::VanillaBtc,
                fee_policy: ZeroFeePolicy::ZERO,
            };
            spec.validate_v0().unwrap();
            let pnl: i128 = f[5].parse().unwrap();
            let long: u64 = f[6].parse().unwrap();
            let down: u64 = f[7].parse().unwrap();
            let up = match f[8] {
                "covered" => ShortLiquidationPrice::Covered,
                "beyond" => ShortLiquidationPrice::BeyondU64,
                s => ShortLiquidationPrice::WithinU64(s.parse().unwrap()),
            };
            assert_eq!(spec.unclamped_long_pnl_sats(price), pnl, "{row}");
            let payout = spec.payout_at_price(price);
            assert_eq!(payout.long_sats, long, "{row}");
            assert_eq!(payout.total_sats(), lm + sm, "{row}");
            assert_eq!(payout.protocol_fee_sats, 0);
            assert_eq!(spec.long_liquidation_price_usd(), down, "{row}");
            assert_eq!(spec.short_liquidation_classification(), up, "{row}");
            let option = match up { ShortLiquidationPrice::WithinU64(p) => Some(p), _ => None };
            assert_eq!(spec.short_liquidation_price_usd(), option, "{row}");
            if let Some((prev_key, prev_price, prev_long)) = previous
                && prev_key == (qty, entry, lm, sm)
                && prev_price <= price
            {
                assert!(prev_long <= long, "{row}");
            }
            previous = Some(((qty, entry, lm, sm), price, long));
            count += 1;
        }
        assert!(count >= 2000);
    }

    #[test]
    fn half_even_handles_full_width_remainders() {
        assert_eq!(round_parts(0, 1, 2), 0);
        assert_eq!(round_parts(1, 1, 2), 2);
        assert_eq!(round_parts(2, 1, 2), 2);
        assert_eq!(round_parts(2, u128::MAX - 1, u128::MAX), 3);
        let d = u128::MAX - 1;
        assert_eq!(round_parts(4, d / 2, d), 4);
        assert_eq!(round_parts(5, d / 2, d), 6);
        assert_eq!(round_parts(4, d / 2 + 1, d), 5);
    }

    #[test]
    fn original_wide_witnesses_are_exact() {
        let q = u128::from(u64::MAX) * SATS_PER_BTC;
        let (a, r, d) = magnitude_parts(q, 1, u64::MAX);
        assert_eq!(a, q - SATS_PER_BTC);
        assert_eq!(r, 0);
        assert_eq!(d, u128::from(u64::MAX));
        assert_eq!(long_breakpoint(q, u64::MAX, 1), 18_446_743_889_242_112_722);
        assert_eq!(short_breakpoint(100 * SATS_PER_BTC, 9_999_999_999, 1),
            ShortLiquidationPrice::BeyondU64);
        // Threshold exactly at u64::MAX, not classified as beyond.
        assert_eq!(short_breakpoint(u128::from(u64::MAX), 1, u64::MAX - 1),
            ShortLiquidationPrice::WithinU64(u64::MAX));
    }
}
