//! Exhaustive finite-domain correspondence tests for the dyadic CET model.
use shz_margin::{
    CollateralAsset, InverseContractSpec, ZeroFeePolicy, compress_cet_ranges,
    decompose_price_bits, lookup_cet_for_price,
};

#[test]
fn exhaustive_cet_partition_and_monotone_payout() {
    let mut seed = 0x53485a03_u64;
    let mut next = || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let mut specs = vec![
        (1000, 100_000, 100_000, 100_000),
        (1, 100, 1, 1),
        (u64::MAX, 1, 1, 1),
        (u64::MAX, u64::MAX, 1, 1),
        (u64::MAX, u64::MAX, u64::MAX - 1, 1),
        (100, 9_999_999_999, 1, 1),
        (1, 1, 50_000_000, 50_000_000),
        (1_000_000, 1024, 10_000_000, 20_000_000),
    ];
    for i in 0..24 {
        let q = if i % 2 == 0 { next().max(1) } else { next() % 10_000 + 1 };
        let e = if i % 2 == 0 { next().max(1) } else { next() % 4096 + 1 };
        let l = next().clamp(1, u64::MAX - 1);
        let s = next().clamp(1, u64::MAX - l);
        specs.push((q, e, l, s));
    }
    let mut checked = 0;
    for (q, e, l, s) in specs {
        let spec = InverseContractSpec {
            usd_notional: q,
            entry_price_usd: e,
            long_margin_sats: l,
            short_margin_sats: s,
            collateral: CollateralAsset::VanillaBtc,
            fee_policy: ZeroFeePolicy::ZERO,
        };
        spec.validate_v0().unwrap();
        for bits in [4, 8, 12] {
            let max = (1u64 << bits) - 1;
            for tol in [0, 1, 250, u64::MAX] {
                let cets = compress_cet_ranges(&spec, bits, tol).unwrap();
                assert!(cets.len() >= 2);
                assert_eq!(cets[0].min_price_usd, 0);
                assert_eq!(cets.last().unwrap().max_price_usd, max);
                for w in cets.windows(2) {
                    assert_eq!(w[0].max_price_usd + 1, w[1].min_price_usd);
                }
                let mut last = 0;
                for p in 0..=max {
                    let actual = spec.payout_at_price(p);
                    assert!(last <= actual.long_sats);
                    last = actual.long_sats;
                    let cet = lookup_cet_for_price(&cets, p, bits).unwrap();
                    let price_bits = decompose_price_bits(p, bits);
                    assert!(!cet.prefix_bits.is_empty());
                    assert_eq!(cet.prefix_bits, price_bits[..cet.prefix_bits.len()]);
                    assert!(cet.matches_price(p, bits));
                    assert!(actual.long_sats.abs_diff(cet.payout.long_sats) <= tol);
                    assert!(actual.short_sats.abs_diff(cet.payout.short_sats) <= tol);
                    assert_eq!(cet.payout.total_sats(), l + s);
                    assert_eq!(cet.payout.protocol_fee_sats, 0);
                    checked += 1;
                }
                assert_eq!(lookup_cet_for_price(&cets, u64::MAX, bits),
                    lookup_cet_for_price(&cets, max, bits));
            }
        }
    }
    assert_eq!(checked, 559_104);
    println!("CET exhaustive price comparisons: {checked}");
}
