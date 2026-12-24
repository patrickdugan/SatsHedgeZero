//! `shz-pq-proving-economics` — `LIGHTNINGER-PQ-02` Proving Economics & Distributed Qualification.
//!
//! Imports `shz-pq-proof-settlement` (`LIGHTNINGER-PQ-01` @ `72390d40`) completely unmodified so
//! settlement predicates, authorization predicates, oracle predicates, Bitcoin settlement rules,
//! and R1CS constraints remain byte-for-byte identical.
//!
//! # Security & Custody Boundary
//! - `#![forbid(unsafe_code)]`, pure CPU (`0 MiB` GPU VRAM), MIT licensed.
//! - Bitcoin custody enforcement remains **unqualified** (`custody_authorized = false`,
//!   `bitvm3_onchain_verified = false`, `stock_consensus_verifies_whir_proof = false`).
#![forbid(unsafe_code)]

pub mod batch_bundle;
pub mod espresso_release;

use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::replay::{SyntheticContractCase, fixed_synthetic_contracts};

/// Exact pinned LIGHTNINGER-PQ-01 baseline commit extended without predicate changes.
pub const PQ01_PINNED_COMMIT: &str = "72390d4004d141d9fa4d2bf202cbd76fea62317c";
pub const PQ01_QUALIFICATION_DOC_URL: &str = "https://github.com/patrickdugan/SatsHedgeZero/blob/72390d4004d141d9fa4d2bf202cbd76fea62317c/docs/LIGHTNINGER_PQ_01_QUALIFICATION.md";
pub const GPU_REF_PINNED_COMMIT: &str = "c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92";

/// Relation ID for `K = 8` fixed-size batch proofs (exact same per-contract R1CS constraints as K=1 and K=4).
pub const REL_PQ_PROOF_SETTLEMENT_K8_ID: &str = "shz/pq-proof-settlement-k8/v1";

/// Fixed deterministic 8-contract corpus (`C1..C8`):
/// - `C1..C5` are byte-for-byte identical to `LIGHTNINGER-PQ-01::fixed_synthetic_contracts()`.
/// - `C6..C8` add 3 fixed inverse BTC/USD contracts to enable matched `N=8` scaling across
///   `8 x K=1` (serial / W=2 / W=4 / W=8), `2 x K=4` (serial / W=2), and `1 x K=8`.
pub fn fixed_eight_synthetic_contracts() -> Vec<SyntheticContractCase> {
    let mut cases = fixed_synthetic_contracts();
    cases.extend([
        SyntheticContractCase {
            case_id: "C6_PERP_20X_LONG_SCALP",
            description: "$2,000 20x/20x BTC/USD perp @ $100,000 -> $102,500 (Long scalp)",
            usd_notional: 2_000,
            entry_price_usd: 100_000,
            long_leverage_bps: 200_000,
            short_leverage_bps: 200_000,
            settlement_price_usd: 102_500,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C7_PERP_3X_SHORT_SWING",
            description: "$600 3x/3x BTC/USD perp @ $100,000 -> $88,000 (Short swing)",
            usd_notional: 600,
            entry_price_usd: 100_000,
            long_leverage_bps: 30_000,
            short_leverage_bps: 30_000,
            settlement_price_usd: 88_000,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C8_SATSHEDGE_2X_NEUTRAL",
            description: "$1,000 2x/2x BTC/USD hedge @ $100,000 -> $100,500 (Near-par close)",
            usd_notional: 1_000,
            entry_price_usd: 100_000,
            long_leverage_bps: 20_000,
            short_leverage_bps: 20_000,
            settlement_price_usd: 100_500,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
    ]);
    cases
}

/// Pinned RTX 5080 Blackwell (`sm_120`, CUDA 12.8) GPU reference record from `SatsHedgeZero@c6e99c5a`
/// (`evidence/whir_production_vs_flock_benchmark.json`) on `ESPQGCSTMTv1` (`967,365` constraints).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedGpuEspressoRef {
    pub profile_id: &'static str,
    pub soundness_assumption: &'static str,
    pub expected_vk_sha256: &'static str,
    pub num_cons: usize,
    pub gpu_cold_setup_ms: f64,
    pub gpu_warm_prove_median_ms: f64,
    pub gpu_warm_prove_min_ms: f64,
    pub gpu_peak_vram_mib: f64,
    pub gpu_peak_rss_mib: f64,
    pub gpu_proof_bytes: usize,
    pub cpu_verifier_cold_total_ms: f64,
    pub cpu_verifier_warm_verify_median_ms: f64,
}

pub const PINNED_GPU_ESPRESSO_REFS: [PinnedGpuEspressoRef; 3] = [
    PinnedGpuEspressoRef {
        profile_id: "r1_f6_4_p16",
        soundness_assumption: "JohnsonBound",
        expected_vk_sha256: "45a20fa9fa62520d8846a8188bf466dee2ca7908938dfa6e6780c2c23fa9daf2",
        num_cons: 967_365,
        gpu_cold_setup_ms: 21_599.38,
        gpu_warm_prove_median_ms: 12_097.81,
        gpu_warm_prove_min_ms: 11_467.62,
        gpu_peak_vram_mib: 580.87,
        gpu_peak_rss_mib: 3_219.24,
        gpu_proof_bytes: 1_192_292,
        cpu_verifier_cold_total_ms: 11_510.27,
        cpu_verifier_warm_verify_median_ms: 40.84,
    },
    PinnedGpuEspressoRef {
        profile_id: "r2_f6_4_p24",
        soundness_assumption: "JohnsonBound",
        expected_vk_sha256: "a9c2ca5cbeeaedd881172a4d6a9ba20fab7c63dc016a2802caf836e952d64a29",
        num_cons: 967_365,
        gpu_cold_setup_ms: 23_054.28,
        gpu_warm_prove_median_ms: 13_644.60,
        gpu_warm_prove_min_ms: 12_172.77,
        gpu_peak_vram_mib: 1_158.87,
        gpu_peak_rss_mib: 3_950.68,
        gpu_proof_bytes: 724_972,
        cpu_verifier_cold_total_ms: 15_535.03,
        cpu_verifier_warm_verify_median_ms: 47.52,
    },
    PinnedGpuEspressoRef {
        profile_id: "r2_f6_4_p24_unique",
        soundness_assumption: "UniqueDecoding",
        expected_vk_sha256: "68703f51904d803568333437b969fce0ae6a1699dccfd5c676e56433960ab376",
        num_cons: 967_365,
        gpu_cold_setup_ms: 23_556.04,
        gpu_warm_prove_median_ms: 13_813.74,
        gpu_warm_prove_min_ms: 11_100.98,
        gpu_peak_vram_mib: 1_158.87,
        gpu_peak_rss_mib: 3_931.71,
        gpu_proof_bytes: 1_246_524,
        cpu_verifier_cold_total_ms: 17_500.00,
        cpu_verifier_warm_verify_median_ms: 50.50,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::espresso_release::{
        espresso_record_sha256, espresso_release_r1cs, parse_espresso_record,
    };
    use shz_pq_proof_settlement::replay::fixed_synthetic_contracts;
    use spartan_whir::validate_satisfaction;

    #[test]
    fn pq02_eight_contracts_preserve_pq01_c1_to_c5_and_canonical_espresso_967k_r1cs() {
        let c5 = fixed_synthetic_contracts();
        let c8 = fixed_eight_synthetic_contracts();
        assert_eq!(c8.len(), 8);
        for i in 0..5 {
            assert_eq!(c8[i].case_id, c5[i].case_id);
            assert_eq!(c8[i].usd_notional, c5[i].usd_notional);
            assert_eq!(c8[i].settlement_price_usd, c5[i].settlement_price_usd);
        }

        // Verify canonical ESPQGCSTMTv1 fixture matches c6e99c5a byte-for-byte
        let fx_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("canonical_shz_pqgc05.bin");
        let raw = std::fs::read(&fx_path).expect("read canonical_shz_pqgc05.bin");
        assert_eq!(raw.len(), 2383);
        assert_eq!(
            hex::encode(espresso_record_sha256(&raw)),
            "8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3"
        );
        let rec = parse_espresso_record(&raw).expect("parse ESPQGCSTMTv1");
        assert_eq!(rec.sha256_blocks, 30);
        let (shape, wit, pub_in) = espresso_release_r1cs(&rec);
        assert_eq!(shape.num_cons, 967_365);
        assert_eq!(shape.num_vars, 942_275);
        validate_satisfaction(&shape, &wit, &pub_in).expect("ESPQGCSTMTv1 must satisfy R1CS");
    }
}

