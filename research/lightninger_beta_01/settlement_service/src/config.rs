//! Pinned, fail-closed beta service configuration for `LIGHTNINGER-BETA-01`.
//!
//! Enforces:
//! - Test-only network (`regtest` or `testnet4` ONLY; hard reject of `mainnet` / unknown)
//! - Explicit separate-approval lock on Testnet4 live broadcast (`testnet4_deployment_approved == false`)
//! - Preserved strict WHIR soundness (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100 b`)
//! - Preserved `ML-DSA-44` PQ participant & 3/5 PQ oracle authorization
//! - Mandatory single-settlement fallback (`K = 1` present in `allowed_rungs`)
//! - Bounded queues, bounded `K <= 8` RAM ceiling, bounded value/fee test caps
//! - Mandatory separate pure-CPU independent verifier (`shz-batch01-verifier`)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::statement::SettlementNetwork;

pub const BETA01_CONFIG_SCHEMA: &str = "lightninger-beta-01/service-config/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerMode {
    /// Single-settlement fallback (`K = 1`, `P = 1`, zero batch wait).
    K1Single,
    /// Independent parallel `K = 1` workers (`P = 2` or `P = 4`, independent channels only;
    /// sequential single-channel updates automatically route through the causal sequential lane).
    IndependentWorkers,
    /// Work-conserving SPARK-aligned adaptive ladder (`{1, 2, 4, 8}`, `W = 250–500 ms` idle window)
    /// with separate independent and sequential per-channel lanes.
    AdaptiveLadder,
}

impl SchedulerMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K1Single => "k1_single",
            Self::IndependentWorkers => "independent_workers",
            Self::AdaptiveLadder => "adaptive_ladder",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BetaServiceConfig {
    pub schema: String,
    pub service_id: String,
    pub network: String,
    /// Hard safety interlock: Testnet4 live network broadcast requires a separate human approval
    /// and is disallowed during BETA-01 qualification.
    pub testnet4_deployment_approved: bool,
    pub listen_addr: String,
    pub scheduler_mode: SchedulerMode,
    /// Pinned WHIR profile — MUST remain `r1_f6_4_p16` (`L1 >= 100 b`, `JohnsonBound`).
    pub whir_profile_id: String,
    pub strict_interactive_soundness: bool,
    pub require_pq_mldsa44_auth: bool,
    pub require_independent_verifier: bool,
    pub require_da_fsync: bool,
    /// Work-conserving idle window in milliseconds (`0` for `k1_single` / `independent_workers`;
    /// `250..=500` ms recommended for `adaptive_ladder`).
    pub idle_window_ms: u64,
    /// Allowed batch capacities. MUST include `1` (single-settlement fallback) and NEVER exceed `8`.
    pub allowed_rungs: Vec<usize>,
    /// Independent parallel worker pool count (`1..=4`, used in `independent_workers` mode).
    pub independent_workers_p: usize,
    /// Rayon threads per worker process (`1..=16`).
    pub threads_per_worker: usize,
    /// Hard bounded admission queue depth (returns HTTP `429 BACKPRESSURE_QUEUE_FULL` when reached).
    pub max_queue_depth: usize,
    /// Hard ceiling on simultaneously queued/in-flight sequential steps per single channel.
    pub max_sequential_queue_per_channel: usize,
    /// Hard ceiling on concurrent in-flight proving batches.
    pub max_in_flight_batches: usize,
    /// Memory ceiling (MiB) across active prover + verifier processes; caps/downgrades rung selection.
    pub max_rss_mib_ceiling: u64,
    /// Test-only collateral / settlement value cap in satoshis (blocks real-value / large funds).
    pub max_settlement_value_sats: u64,
    /// Maximum allowed L1 settlement fee per contract in satoshis.
    pub max_fee_sats: u64,
    /// Optional pinned expected VK SHA-256 hex keyed by capacity `K` (`"1"`, `"2"`, `"4"`, `"8"`).
    #[serde(default)]
    pub pinned_vk_sha256_by_k: BTreeMap<String, String>,
    /// Explicitly refuse GPU execution in BETA-01 CPU-first profile.
    pub cpu_only_zero_gpu_vram: bool,
}

impl BetaServiceConfig {
    pub fn regtest_default(mode: SchedulerMode, listen_addr: &str) -> Self {
        let mut pinned_vks = BTreeMap::new();
        // Exact verified VK SHA-256 pins from WHIR-BATCH-01 @ c5671a89006cada8dfc0e0eb56a875d52d5598ec
        pinned_vks.insert(
            "1".into(),
            "630df71ad5281a1160f317519e87c8a72eba5f36ff99162b02c5eb44e8bf401e".into(),
        );
        pinned_vks.insert(
            "2".into(),
            "ef2a280bdc82fcb716a3aad5064ccea5a0ee6d5ed2c56bec8e3dad0a9b3149fd".into(),
        );
        pinned_vks.insert(
            "4".into(),
            "4e3554bee164d02d2f77fbd2998b2bbd497f03a98bb16bc3b43bc2be5e09b67f".into(),
        );
        pinned_vks.insert(
            "8".into(),
            "92eab159acb79fb2f2cac13c6bd82adeecb8e3a38d77b6da982aef50302dd375".into(),
        );

        let (idle_window_ms, allowed_rungs, p, threads) = match mode {
            SchedulerMode::K1Single => (0, vec![1], 1, 16),
            SchedulerMode::IndependentWorkers => (0, vec![1], 2, 8),
            SchedulerMode::AdaptiveLadder => (250, vec![1, 2, 4, 8], 1, 16),
        };

        Self {
            schema: BETA01_CONFIG_SCHEMA.to_owned(),
            service_id: format!("lightninger-beta01-regtest-{}", mode.as_str()),
            network: "regtest".to_owned(),
            testnet4_deployment_approved: false,
            listen_addr: listen_addr.to_owned(),
            scheduler_mode: mode,
            whir_profile_id: "r1_f6_4_p16".to_owned(),
            strict_interactive_soundness: true,
            require_pq_mldsa44_auth: true,
            require_independent_verifier: true,
            require_da_fsync: true,
            idle_window_ms,
            allowed_rungs,
            independent_workers_p: p,
            threads_per_worker: threads,
            max_queue_depth: 16,
            max_sequential_queue_per_channel: 8,
            max_in_flight_batches: p,
            max_rss_mib_ceiling: 10_240,
            max_settlement_value_sats: 10_000_000, // 0.10 tBTC test cap
            max_fee_sats: 10_000,
            pinned_vk_sha256_by_k: pinned_vks,
            cpu_only_zero_gpu_vram: true,
        }
    }

    pub fn parsed_network(&self) -> Result<SettlementNetwork, String> {
        match self.network.as_str() {
            "regtest" => Ok(SettlementNetwork::Regtest),
            "testnet4" => Ok(SettlementNetwork::Testnet4),
            other => Err(format!(
                "FORBIDDEN_NETWORK: '{other}' is disallowed (mainnet/public-funds prohibited; only 'regtest' or 'testnet4' allowed)"
            )),
        }
    }

    /// Strict fail-closed configuration audit. Refuses startup on ANY violation.
    pub fn validate_fail_closed(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != BETA01_CONFIG_SCHEMA {
            errs.push(format!("unexpected config schema '{}'", self.schema));
        }
        match self.parsed_network() {
            Ok(SettlementNetwork::Testnet4) => {
                // Separate approval required before live Testnet4 execution
                if self.testnet4_deployment_approved {
                    errs.push(
                        "TESTNET4_APPROVAL_GATE: testnet4_deployment_approved=true is blocked in BETA-01 qualification build (requires separate deployment approval)".into(),
                    );
                }
            }
            Ok(SettlementNetwork::Regtest) => {}
            Err(e) => errs.push(e),
        }
        if self.whir_profile_id != "r1_f6_4_p16" {
            errs.push(format!(
                "SOUNDNESS_RELAXATION_BLOCKED: whir_profile_id='{}' rejected; BETA-01 pins 'r1_f6_4_p16' (JohnsonBound, L1 >= 100b)",
                self.whir_profile_id
            ));
        }
        if !self.strict_interactive_soundness {
            errs.push("SOUNDNESS_RELAXATION_BLOCKED: strict_interactive_soundness must be true".into());
        }
        if !self.require_pq_mldsa44_auth {
            errs.push("PQ_AUTH_REQUIRED: require_pq_mldsa44_auth must be true".into());
        }
        if !self.require_independent_verifier {
            errs.push("INDEPENDENT_VERIFIER_REQUIRED: require_independent_verifier must be true".into());
        }
        if !self.require_da_fsync {
            errs.push("DA_DURABILITY_REQUIRED: require_da_fsync must be true".into());
        }
        if !self.cpu_only_zero_gpu_vram {
            errs.push("CPU_FIRST_POLICY: cpu_only_zero_gpu_vram must be true for BETA-01".into());
        }
        if self.allowed_rungs.is_empty() || !self.allowed_rungs.contains(&1) {
            errs.push("FALLBACK_REQUIRED: allowed_rungs must include K=1 single-settlement fallback".into());
        }
        for &k in &self.allowed_rungs {
            if ![1, 2, 4, 8].contains(&k) {
                errs.push(format!(
                    "UNSAFE_OR_DOMINATED_RUNG: K={k} rejected (BETA-01 permits only SPARK-aligned rungs {{1, 2, 4, 8}} <= 8 to respect host RAM/VRAM ceiling)"
                ));
            }
        }
        if self.idle_window_ms > 1_000 {
            errs.push(format!(
                "UNBOUNDED_WINDOW: idle_window_ms={} exceeds 1000 ms ceiling",
                self.idle_window_ms
            ));
        }
        if self.independent_workers_p == 0 || self.independent_workers_p > 4 {
            errs.push(format!(
                "INVALID_WORKERS: independent_workers_p={} must be in 1..=4",
                self.independent_workers_p
            ));
        }
        if self.threads_per_worker == 0 || self.threads_per_worker > 16 {
            errs.push(format!(
                "INVALID_THREADS: threads_per_worker={} must be in 1..=16",
                self.threads_per_worker
            ));
        }
        if self.max_queue_depth == 0 || self.max_queue_depth > 256 {
            errs.push(format!(
                "UNBOUNDED_QUEUE: max_queue_depth={} must be in 1..=256",
                self.max_queue_depth
            ));
        }
        if self.max_sequential_queue_per_channel == 0
            || self.max_sequential_queue_per_channel > self.max_queue_depth
        {
            errs.push("INVALID_SEQ_QUEUE_BOUND: max_sequential_queue_per_channel out of bounds".into());
        }
        if self.max_in_flight_batches == 0 || self.max_in_flight_batches > 4 {
            errs.push("INVALID_IN_FLIGHT_BOUND: max_in_flight_batches must be in 1..=4".into());
        }
        if self.max_rss_mib_ceiling < 1_536 || self.max_rss_mib_ceiling > 16_384 {
            errs.push(format!(
                "INVALID_RSS_CEILING: max_rss_mib_ceiling={} must be in 1536..=16384 MiB",
                self.max_rss_mib_ceiling
            ));
        }
        if self.max_settlement_value_sats == 0 || self.max_settlement_value_sats > 50_000_000 {
            errs.push(format!(
                "REAL_VALUE_CEILING_EXCEEDED: max_settlement_value_sats={} exceeds 0.50 tBTC test-only cap",
                self.max_settlement_value_sats
            ));
        }
        if self.max_fee_sats == 0 || self.max_fee_sats > 50_000 {
            errs.push(format!(
                "FEE_CEILING_EXCEEDED: max_fee_sats={} exceeds 50,000 sat test cap",
                self.max_fee_sats
            ));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Returns the highest rung `K` allowed by `max_rss_mib_ceiling` (always falls back to `1`).
    pub fn max_rss_safe_rung(&self) -> usize {
        // Measured peak RSS (prover + warm verifier) from WHIR-BATCH-01 @ c5671a8:
        // K=1: 1,242 MiB | K=2: 2,427 MiB | K=4: 4,831 MiB | K=8: 9,406 MiB
        let est_rss = |k: usize| -> u64 {
            match k {
                1 => 1_350,
                2 => 2_600,
                4 => 5_100,
                8 => 9_800,
                _ => u64::MAX,
            }
        };
        let mut sorted = self.allowed_rungs.clone();
        sorted.sort_unstable();
        sorted
            .into_iter()
            .filter(|&k| est_rss(k) <= self.max_rss_mib_ceiling)
            .last()
            .unwrap_or(1)
    }
}
