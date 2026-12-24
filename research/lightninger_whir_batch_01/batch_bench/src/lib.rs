//! `shz-whir-batch-01` — `LIGHTNINGER-WHIR-BATCH-01` Qualification Crate.
//!
//! Ports the TradeLayer (`TL-QPROOF-WHIR-04` @ `ee560bca`) batching benchmark methodology
//! to SatsHedgeZero/Lightninger's existing PQ settlement-proof path (`LIGHTNINGER-PQ-01` @
//! `72390d40` / `LIGHTNINGER-PQ-02` @ `3d99cefd`) WITHOUT replacing SatsHedgeZero's inverse
//! BTC/USD payoff + four-predicate settlement circuit or relaxing soundness parameters.
#![forbid(unsafe_code)]

pub mod batch_protocol;
pub mod queue_sim;

use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::replay::{SyntheticContractCase, fixed_synthetic_contracts};

/// Exact pinned commits across all repositories referenced in `LIGHTNINGER-WHIR-BATCH-01`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Batch01PinnedRefs {
    pub satshedgezero_main_baseline: &'static str,
    pub satshedgezero_pq01_commit: &'static str,
    pub satshedgezero_pq02_commit: &'static str,
    pub satshedgezero_tl_batch_circuit_commit: &'static str,
    pub satshedgezero_whir_gpu_ref_commit: &'static str,
    pub tradelayer_batch_report_commit: &'static str,
    pub spartan_whir_commit: &'static str,
    pub plonky3_commit: &'static str,
}

pub const BATCH01_PINNED_REFS: Batch01PinnedRefs = Batch01PinnedRefs {
    satshedgezero_main_baseline: "9e96ed39a5e96ffdb0e067a49f6c3435b56753d0",
    satshedgezero_pq01_commit: "72390d4004d141d9fa4d2bf202cbd76fea62317c",
    satshedgezero_pq02_commit: "3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8",
    satshedgezero_tl_batch_circuit_commit: "7b76304ebc2544f067276e1df1f0ea700fe5efc3",
    satshedgezero_whir_gpu_ref_commit: "c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92",
    tradelayer_batch_report_commit: "ee560bcafac80fc380d2c49e88c6aa982e4f585b",
    spartan_whir_commit: "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
    plonky3_commit: "458ef546a251ab4d9d73c453d24a414334786ca0",
};

pub fn batch_relation_id(capacity: usize) -> String {
    format!("shz/pq-proof-settlement-k{capacity}/v1")
}

/// Deterministic 16-channel independent synthetic corpus (`CH01..CH16`).
/// `CH01..CH05` preserve `LIGHTNINGER-PQ-01::fixed_synthetic_contracts()` identically.
pub fn fixed_sixteen_independent_channels() -> Vec<SyntheticContractCase> {
    let mut cases = fixed_synthetic_contracts();
    let extras: [(&'static str, &'static str, u64, u32, u32, u64); 11] = [
        ("CH06_PERP_20X_LONG_SCALP", "$2,000 20x/20x @ 100k -> 102.5k", 2_000, 200_000, 200_000, 102_500),
        ("CH07_PERP_3X_SHORT_SWING", "$600 3x/3x @ 100k -> 88k", 600, 30_000, 30_000, 88_000),
        ("CH08_SATSHEDGE_2X_NEUTRAL", "$1,000 2x/2x @ 100k -> 100.5k", 1_000, 20_000, 20_000, 100_500),
        ("CH09_PERP_10X_SHORT_WIN", "$1,000 10x/10x @ 100k -> 96k", 1_000, 100_000, 100_000, 96_000),
        ("CH10_PERP_5X_LONG_WIN", "$500 5x/5x @ 100k -> 109k", 500, 50_000, 50_000, 109_000),
        ("CH11_SATSHEDGE_1X_DOWN", "$1,500 2x/1x @ 100k -> 89k", 1_500, 20_000, 10_000, 89_000),
        ("CH12_PERP_10X_SMALL_UP", "$800 10x/10x @ 100k -> 101.8k", 800, 100_000, 100_000, 101_800),
        ("CH13_PERP_4X_SHORT_WIN", "$1,200 4x/4x @ 100k -> 93.5k", 1_200, 40_000, 40_000, 93_500),
        ("CH14_PERP_8X_LONG_WIN", "$1,600 8x/8x @ 100k -> 106.2k", 1_600, 80_000, 80_000, 106_200),
        ("CH15_PERP_10X_SHORT_LIQ", "$1,000 10x/10x @ 100k -> 114k", 1_000, 100_000, 100_000, 114_000),
        ("CH16_SATSHEDGE_3X_UP", "$900 3x/3x @ 100k -> 107.5k", 900, 30_000, 30_000, 107_500),
    ];
    for (id, desc, usd, ll, sl, settle) in extras {
        cases.push(SyntheticContractCase {
            case_id: id,
            description: desc,
            usd_notional: usd,
            entry_price_usd: 100_000,
            long_leverage_bps: ll,
            short_leverage_bps: sl,
            settlement_price_usd: settle,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        });
    }
    cases
}

/// Deterministic 16-step sequential price trajectory for Topology B (16 sequential updates/settlements
/// within ONE single channel `CH_SEQ_01`, `seq 0 -> 16`, chaining state & nullifier roots).
pub const SEQUENTIAL_CHANNEL_PRICES_16: [u64; 16] = [
    101_000, 102_200, 100_800, 99_400, 98_100, 99_700, 101_500, 103_400,
    104_900, 103_200, 101_900, 97_600, 96_200, 98_800, 102_600, 105_300,
];
