//! Pinned, fail-closed Release Candidate configuration for `LIGHTNINGER-BETA-02`.
//!
//! Enforces:
//! - Test-only network (`regtest` or `testnet4` ONLY; hard reject of `mainnet` / unknown)
//! - Explicit separate-approval broadcast lock on Testnet4
//!   (`testnet4_broadcast_enabled == false && testnet4_deployment_approved == false`)
//! - Preserved strict WHIR soundness (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100 b`)
//! - Preserved `ML-DSA-44` PQ participant & 3/5 PQ oracle authorization
//! - Mandatory separate pure-CPU independent verifier (`shz-batch01-verifier`) & fsync'd DA store
//! - Hard zero-runtime-swap RSS admission gate (`total_prewarm_rss_mib <= max_rss_mib_ceiling`)
//! - Mandatory 64-hex pinned VK SHA-256 digests for every allowed rung
//! - Bounded queues, bounded `K <= 8` rungs with mandatory `K = 1` fallback, and test-only value/fee caps

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::statement::SettlementNetwork;

use crate::{
    PINNED_VK_SHA256_K1, PINNED_VK_SHA256_K2, PINNED_VK_SHA256_K4, PINNED_VK_SHA256_K8,
    profiles::{OperationalProfile, estimated_rung_rss_mib, total_prewarm_rss_mib},
};

pub const RC02_CONFIG_SCHEMA: &str = "lightninger-beta-02-rc/service-config/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcServiceConfig {
    pub schema: String,
    pub service_id: String,
    pub network: String,
    /// Hard safety interlock: Testnet4 live broadcast is disabled in BETA-02 RC pending separate approval.
    pub testnet4_broadcast_enabled: bool,
    /// Hard safety interlock: Testnet4 deployment approval must remain false in BETA-02 RC.
    pub testnet4_deployment_approved: bool,
    pub listen_addr: String,
    pub profile: OperationalProfile,
    /// Pinned WHIR profile — MUST remain `r1_f6_4_p16` (`L1 >= 100 b`, `JohnsonBound`).
    pub whir_profile_id: String,
    pub strict_interactive_soundness: bool,
    pub require_pq_mldsa44_auth: bool,
    pub require_independent_verifier: bool,
    pub require_da_fsync: bool,
    pub cpu_only_zero_gpu_vram: bool,
    /// Hard zero-swap invariant: all configured rungs/workers MUST be pre-warmed within `max_rss_mib_ceiling`
    /// at startup so `runtime_cold_rung_swaps == 0`.
    pub enforce_zero_runtime_swap: bool,
    /// Work-conserving idle window in milliseconds (`0` for `latency_first` / `fallback_single`;
    /// `250..=500` ms recommended for `bandwidth_first`).
    pub idle_window_ms: u64,
    /// Allowed batch capacities. MUST include `1` (single-settlement fallback) and be a subset of `{1, 2, 4, 8}`.
    pub allowed_rungs: Vec<usize>,
    /// Independent parallel worker pool count (`1..=4`, used in `latency_first` mode).
    pub independent_workers_p: usize,
    /// Rayon threads per worker process (`1..=16`).
    pub threads_per_worker: usize,
    /// Hard bounded admission queue depth (returns HTTP `429 BACKPRESSURE_QUEUE_FULL` when reached).
    pub max_queue_depth: usize,
    /// Hard ceiling on simultaneously queued/in-flight sequential steps per single channel.
    pub max_sequential_queue_per_channel: usize,
    /// Hard ceiling on concurrent in-flight proving batches.
    pub max_in_flight_batches: usize,
    /// Memory ceiling (MiB) across pre-warmed prover + verifier processes (`1536..=24576`).
    pub max_rss_mib_ceiling: u64,
    /// Test-only collateral / settlement value cap in satoshis (`1..=50_000_000`).
    pub max_settlement_value_sats: u64,
    /// Maximum allowed L1 settlement fee per contract in satoshis (`1..=50_000`).
    pub max_fee_sats: u64,
    /// Pinned expected 64-hex VK SHA-256 digests keyed by capacity `K` (`"1"`, `"2"`, `"4"`, `"8"`).
    #[serde(default)]
    pub pinned_vk_sha256_by_k: BTreeMap<String, String>,
}

impl RcServiceConfig {
    /// Exact verified VK SHA-256 pins from `WHIR-BATCH-01 @ c5671a8` (`r1_f6_4_p16`).
    pub fn default_pinned_vk_sha256_by_k() -> BTreeMap<String, String> {
        let mut pinned_vks = BTreeMap::new();
        pinned_vks.insert("1".into(), PINNED_VK_SHA256_K1.into());
        pinned_vks.insert("2".into(), PINNED_VK_SHA256_K2.into());
        pinned_vks.insert("4".into(), PINNED_VK_SHA256_K4.into());
        pinned_vks.insert("8".into(), PINNED_VK_SHA256_K8.into());
        pinned_vks
    }

    pub fn regtest_preset(profile: OperationalProfile, listen_addr: &str) -> Self {
        let (idle_window_ms, allowed_rungs, p, threads, max_in_flight, rss_ceiling, queue_depth) =
            match profile {
                OperationalProfile::LatencyFirst => (0, vec![1], 2, 8, 2, 4_096, 32),
                OperationalProfile::BandwidthFirst => (250, vec![1, 2, 4], 1, 16, 1, 10_240, 32),
                OperationalProfile::FallbackSingle => (0, vec![1], 1, 16, 1, 2_048, 16),
            };

        Self {
            schema: RC02_CONFIG_SCHEMA.to_owned(),
            service_id: format!("lightninger-beta02-rc-regtest-{}", profile.as_str()),
            network: "regtest".to_owned(),
            testnet4_broadcast_enabled: false,
            testnet4_deployment_approved: false,
            listen_addr: listen_addr.to_owned(),
            profile,
            whir_profile_id: "r1_f6_4_p16".to_owned(),
            strict_interactive_soundness: true,
            require_pq_mldsa44_auth: true,
            require_independent_verifier: true,
            require_da_fsync: true,
            cpu_only_zero_gpu_vram: true,
            enforce_zero_runtime_swap: true,
            idle_window_ms,
            allowed_rungs,
            independent_workers_p: p,
            threads_per_worker: threads,
            max_queue_depth: queue_depth,
            max_sequential_queue_per_channel: 8,
            max_in_flight_batches: max_in_flight,
            max_rss_mib_ceiling: rss_ceiling,
            max_settlement_value_sats: 10_000_000,
            max_fee_sats: 10_000,
            pinned_vk_sha256_by_k: Self::default_pinned_vk_sha256_by_k(),
        }
    }

    pub fn testnet4_preset(profile: OperationalProfile, listen_addr: &str) -> Self {
        let mut cfg = Self::regtest_preset(profile, listen_addr);
        cfg.service_id = format!("lightninger-beta02-rc-testnet4-{}", profile.as_str());
        cfg.network = "testnet4".to_owned();
        cfg.testnet4_broadcast_enabled = false;
        cfg.testnet4_deployment_approved = false;
        cfg.max_settlement_value_sats = 5_000_000;
        cfg
    }

    /// Derive a minimal-footprint `FallbackSingle` emergency rollback configuration from `self`.
    pub fn emergency_fallback_from(&self) -> Self {
        let mut pinned = self.pinned_vk_sha256_by_k.clone();
        pinned
            .entry("1".to_owned())
            .or_insert_with(|| PINNED_VK_SHA256_K1.to_owned());

        let max_queue_depth = self.max_queue_depth.clamp(1, 32);
        let max_sequential_queue_per_channel =
            self.max_sequential_queue_per_channel.clamp(1, max_queue_depth);

        Self {
            schema: RC02_CONFIG_SCHEMA.to_owned(),
            service_id: format!("{}-emergency-fallback", self.service_id),
            network: self.network.clone(),
            testnet4_broadcast_enabled: false,
            testnet4_deployment_approved: false,
            listen_addr: self.listen_addr.clone(),
            profile: OperationalProfile::FallbackSingle,
            whir_profile_id: "r1_f6_4_p16".to_owned(),
            strict_interactive_soundness: true,
            require_pq_mldsa44_auth: true,
            require_independent_verifier: true,
            require_da_fsync: true,
            cpu_only_zero_gpu_vram: true,
            enforce_zero_runtime_swap: true,
            idle_window_ms: 0,
            allowed_rungs: vec![1],
            independent_workers_p: 1,
            threads_per_worker: 16,
            max_queue_depth,
            max_sequential_queue_per_channel,
            max_in_flight_batches: 1,
            max_rss_mib_ceiling: 2_048,
            max_settlement_value_sats: self.max_settlement_value_sats.clamp(1, 50_000_000),
            max_fee_sats: self.max_fee_sats.clamp(1, 50_000),
            pinned_vk_sha256_by_k: pinned,
        }
    }

    /// Apply a CLI `--profile` override while preserving network, caps, and VK pins.
    /// If `self.profile == profile`, returns `self.clone()` verbatim without masking violations.
    pub fn with_profile_override(&self, profile: OperationalProfile) -> Self {
        if self.profile == profile {
            return self.clone();
        }
        match profile {
            OperationalProfile::FallbackSingle => self.emergency_fallback_from(),
            OperationalProfile::LatencyFirst => {
                let mut cfg = self.clone();
                cfg.profile = OperationalProfile::LatencyFirst;
                cfg.allowed_rungs = vec![1];
                cfg.independent_workers_p = 2;
                cfg.threads_per_worker = 8;
                cfg.idle_window_ms = 0;
                cfg.max_in_flight_batches = 2;
                cfg.max_rss_mib_ceiling = cfg.max_rss_mib_ceiling.max(4_096);
                cfg
            }
            OperationalProfile::BandwidthFirst => {
                let mut cfg = self.clone();
                cfg.profile = OperationalProfile::BandwidthFirst;
                cfg.allowed_rungs = vec![1, 2, 4];
                cfg.independent_workers_p = 1;
                cfg.threads_per_worker = 16;
                cfg.idle_window_ms = 250;
                cfg.max_in_flight_batches = 1;
                cfg.max_rss_mib_ceiling = cfg.max_rss_mib_ceiling.max(10_240);
                cfg
            }
        }
    }

    pub fn prewarm_rss_mib(&self) -> u64 {
        total_prewarm_rss_mib(self.profile, &self.allowed_rungs, self.independent_workers_p)
    }

    pub fn max_rss_safe_rung(&self) -> usize {
        let mut sorted = self.allowed_rungs.clone();
        sorted.sort_unstable();
        sorted
            .into_iter()
            .filter(|&k| estimated_rung_rss_mib(k) <= self.max_rss_mib_ceiling)
            .last()
            .unwrap_or(1)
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
        if self.schema != RC02_CONFIG_SCHEMA {
            errs.push(format!(
                "INVALID_SCHEMA: unexpected config schema '{}' (expected '{}')",
                self.schema, RC02_CONFIG_SCHEMA
            ));
        }

        // 1 & 2. Network and Testnet4 broadcast/approval hard locks
        match self.parsed_network() {
            Ok(SettlementNetwork::Testnet4) => {
                if self.testnet4_broadcast_enabled || self.testnet4_deployment_approved {
                    errs.push(
                        "TESTNET4_BROADCAST_LOCKED: testnet4_broadcast_enabled and testnet4_deployment_approved must both be false (live Testnet4 broadcast requires separate human approval)".into(),
                    );
                }
            }
            Ok(SettlementNetwork::Regtest) => {
                if self.testnet4_broadcast_enabled || self.testnet4_deployment_approved {
                    errs.push(
                        "TESTNET4_BROADCAST_LOCKED: testnet4 broadcast/approval flags must remain false".into(),
                    );
                }
            }
            Err(e) => errs.push(e),
        }

        // 3. Strict cryptographic, verifier, DA, CPU-only, and zero-swap policy pins
        if self.whir_profile_id != "r1_f6_4_p16" {
            errs.push(format!(
                "SOUNDNESS_RELAXATION_BLOCKED: whir_profile_id='{}' rejected; BETA-02 RC pins 'r1_f6_4_p16' (JohnsonBound, L1 >= 100b)",
                self.whir_profile_id
            ));
        }
        if !self.strict_interactive_soundness {
            errs.push(
                "SOUNDNESS_RELAXATION_BLOCKED: strict_interactive_soundness must be true".into(),
            );
        }
        if !self.require_pq_mldsa44_auth {
            errs.push("PQ_AUTH_REQUIRED: require_pq_mldsa44_auth must be true".into());
        }
        if !self.require_independent_verifier {
            errs.push(
                "INDEPENDENT_VERIFIER_REQUIRED: require_independent_verifier must be true".into(),
            );
        }
        if !self.require_da_fsync {
            errs.push("DA_DURABILITY_REQUIRED: require_da_fsync must be true".into());
        }
        if !self.cpu_only_zero_gpu_vram {
            errs.push("CPU_FIRST_POLICY: cpu_only_zero_gpu_vram must be true for BETA-02 RC".into());
        }
        if !self.enforce_zero_runtime_swap {
            errs.push(
                "ZERO_SWAP_REQUIRED: enforce_zero_runtime_swap must be true for BETA-02 RC".into(),
            );
        }

        // 4. Allowed rungs: must include K=1 fallback and only subset of {1, 2, 4, 8}
        if self.allowed_rungs.is_empty() || !self.allowed_rungs.contains(&1) {
            errs.push(
                "FALLBACK_REQUIRED: allowed_rungs must include K=1 single-settlement fallback"
                    .into(),
            );
        }
        for &k in &self.allowed_rungs {
            if ![1, 2, 4, 8].contains(&k) {
                errs.push(format!(
                    "UNSAFE_OR_DOMINATED_RUNG: K={k} rejected (BETA-02 RC permits only subset of {{1, 2, 4, 8}})"
                ));
            }
        }

        // 5. ZERO-SWAP RSS CHECK
        let needed =
            total_prewarm_rss_mib(self.profile, &self.allowed_rungs, self.independent_workers_p);
        if needed > self.max_rss_mib_ceiling {
            errs.push(format!(
                "ZERO_SWAP_RSS_EXCEEDED: pre-warming profile requires {needed} MiB > max_rss_mib_ceiling={}",
                self.max_rss_mib_ceiling
            ));
        }

        // 6. Pinned 64-hex VK SHA-256 verification for every rung in allowed_rungs
        for &k in &self.allowed_rungs {
            let key = k.to_string();
            match self.pinned_vk_sha256_by_k.get(&key) {
                Some(pin)
                    if pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()) => {}
                Some(bad) => {
                    errs.push(format!(
                        "MISSING_VK_PIN: rung K={k} has invalid VK SHA-256 pin '{bad}' (expected 64-char hex digest)"
                    ));
                }
                None => {
                    errs.push(format!(
                        "MISSING_VK_PIN: rung K={k} has no pinned 64-hex VK SHA-256 entry in pinned_vk_sha256_by_k"
                    ));
                }
            }
        }

        // 7. Bounded queues, workers, RSS ceiling, and test-only value/fee caps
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
            errs.push(
                "INVALID_SEQ_QUEUE_BOUND: max_sequential_queue_per_channel out of bounds".into(),
            );
        }
        if self.max_in_flight_batches == 0 || self.max_in_flight_batches > 4 {
            errs.push("INVALID_IN_FLIGHT_BOUND: max_in_flight_batches must be in 1..=4".into());
        }
        if self.max_rss_mib_ceiling < 1_536 || self.max_rss_mib_ceiling > 24_576 {
            errs.push(format!(
                "INVALID_RSS_CEILING: max_rss_mib_ceiling={} must be in 1536..=24576 MiB",
                self.max_rss_mib_ceiling
            ));
        }
        if self.max_settlement_value_sats == 0 || self.max_settlement_value_sats > 50_000_000 {
            errs.push(format!(
                "REAL_VALUE_CEILING_EXCEEDED: max_settlement_value_sats={} must be in 1..=50_000_000",
                self.max_settlement_value_sats
            ));
        }
        if self.max_fee_sats == 0 || self.max_fee_sats > 50_000 {
            errs.push(format!(
                "FEE_CEILING_EXCEEDED: max_fee_sats={} must be in 1..=50_000",
                self.max_fee_sats
            ));
        }

        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_emergency_fallback_validate_cleanly() {
        for p in [
            OperationalProfile::LatencyFirst,
            OperationalProfile::BandwidthFirst,
            OperationalProfile::FallbackSingle,
        ] {
            let reg = RcServiceConfig::regtest_preset(p, "127.0.0.1:18449");
            assert!(reg.validate_fail_closed().is_ok(), "regtest {p} failed");

            let t4 = RcServiceConfig::testnet4_preset(p, "127.0.0.1:18451");
            assert!(t4.validate_fail_closed().is_ok(), "testnet4 {p} failed");
            assert!(!t4.testnet4_broadcast_enabled);
            assert!(!t4.testnet4_deployment_approved);

            let fb = reg.emergency_fallback_from();
            assert_eq!(fb.profile, OperationalProfile::FallbackSingle);
            assert_eq!(fb.allowed_rungs, vec![1]);
            assert_eq!(fb.independent_workers_p, 1);
            assert_eq!(fb.threads_per_worker, 16);
            assert_eq!(fb.idle_window_ms, 0);
            assert_eq!(fb.max_rss_mib_ceiling, 2_048);
            assert!(fb.validate_fail_closed().is_ok());
        }
    }

    #[test]
    fn rejects_zero_swap_rss_overflow_and_policy_violations() {
        // [1, 2, 4, 8] under 10240 MiB fails closed with ZERO_SWAP_RSS_EXCEEDED
        let mut bw =
            RcServiceConfig::regtest_preset(OperationalProfile::BandwidthFirst, "127.0.0.1:18450");
        bw.allowed_rungs = vec![1, 2, 4, 8];
        let errs = bw.validate_fail_closed().unwrap_err();
        assert!(
            errs.iter().any(|e| e.starts_with("ZERO_SWAP_RSS_EXCEEDED:")),
            "expected ZERO_SWAP_RSS_EXCEEDED, got {errs:?}"
        );

        // Mainnet rejected
        let mut mn =
            RcServiceConfig::regtest_preset(OperationalProfile::LatencyFirst, "127.0.0.1:18449");
        mn.network = "mainnet".into();
        let errs = mn.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("FORBIDDEN_NETWORK")));

        // Testnet4 broadcast locked
        let mut t4 =
            RcServiceConfig::testnet4_preset(OperationalProfile::LatencyFirst, "127.0.0.1:18451");
        t4.testnet4_broadcast_enabled = true;
        let errs = t4.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("TESTNET4_BROADCAST_LOCKED")));

        // Missing VK pin rejected
        let mut no_vk =
            RcServiceConfig::regtest_preset(OperationalProfile::BandwidthFirst, "127.0.0.1:18450");
        no_vk.pinned_vk_sha256_by_k.remove("4");
        let errs = no_vk.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("MISSING_VK_PIN")));
    }
}
