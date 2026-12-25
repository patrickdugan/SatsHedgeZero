//! `shz-beta-02-rc` — `LIGHTNINGER-BETA-02` Unified Release Candidate Crate.
//!
//! Built directly from `BETA-01 @ beb17f46c56cefab8d509496a1dad2bb52f80f50` (and
//! `WHIR-BATCH-01 @ c5671a89006cada8dfc0e0eb56a875d52d5598ec`), preserving unmodified
//! `shz-pq-proof-settlement`, `shz-batch01-worker`, and `shz-batch01-verifier` (`0` CUDA DLLs,
//! `#![forbid(unsafe_code)]`, `r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100 b`, `ML-DSA-44` + 3/5 PQ oracle).
#![forbid(unsafe_code)]

pub mod assurance;
pub mod config;
pub mod http_api;
pub mod payout_ledger;
pub mod profiles;
pub mod scheduler;
pub mod wal;

use std::process::Command;

use serde::{Deserialize, Serialize};
use shz_whir_batch_01::BATCH01_PINNED_REFS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rc02PinnedRefs {
    pub satshedgezero_main_baseline: &'static str,
    pub satshedgezero_pq01_commit: &'static str,
    pub satshedgezero_pq02_commit: &'static str,
    pub satshedgezero_whir_batch01_commit: &'static str,
    pub satshedgezero_beta01_commit: &'static str,
    pub satshedgezero_tl_batch_circuit_commit: &'static str,
    pub satshedgezero_whir_gpu_ref_commit: &'static str,
    pub tradelayer_batch_report_commit: &'static str,
    pub spartan_whir_commit: &'static str,
    pub plonky3_commit: &'static str,
}

pub const RC02_PINNED_REFS: Rc02PinnedRefs = Rc02PinnedRefs {
    satshedgezero_main_baseline: BATCH01_PINNED_REFS.satshedgezero_main_baseline,
    satshedgezero_pq01_commit: BATCH01_PINNED_REFS.satshedgezero_pq01_commit,
    satshedgezero_pq02_commit: BATCH01_PINNED_REFS.satshedgezero_pq02_commit,
    satshedgezero_whir_batch01_commit: "c5671a89006cada8dfc0e0eb56a875d52d5598ec",
    satshedgezero_beta01_commit: "beb17f46c56cefab8d509496a1dad2bb52f80f50",
    satshedgezero_tl_batch_circuit_commit: BATCH01_PINNED_REFS.satshedgezero_tl_batch_circuit_commit,
    satshedgezero_whir_gpu_ref_commit: BATCH01_PINNED_REFS.satshedgezero_whir_gpu_ref_commit,
    tradelayer_batch_report_commit: BATCH01_PINNED_REFS.tradelayer_batch_report_commit,
    spartan_whir_commit: BATCH01_PINNED_REFS.spartan_whir_commit,
    plonky3_commit: BATCH01_PINNED_REFS.plonky3_commit,
};

/// Exact verified VK SHA-256 digests from `WHIR-BATCH-01 @ c5671a8` (`r1_f6_4_p16`).
pub const PINNED_VK_SHA256_K1: &str =
    "630df71ad5281a1160f317519e87c8a72eba5f36ff99162b02c5eb44e8bf401e";
pub const PINNED_VK_SHA256_K2: &str =
    "ef2a280bdc82fcb716a3aad5064ccea5a0ee6d5ed2c56bec8e3dad0a9b3149fd";
pub const PINNED_VK_SHA256_K4: &str =
    "4e3554bee164d02d2f77fbd2998b2bbd497f03a98bb16bc3b43bc2be5e09b67f";
pub const PINNED_VK_SHA256_K8: &str =
    "92eab159acb79fb2f2cac13c6bd82adeecb8e3a38d77b6da982aef50302dd375";

/// Explicit custody & PQ-vs-L1 enforcement separation carried across all RC status/receipt/audit outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcCustodyBoundary {
    pub pq_application_auth_suite: &'static str,
    pub whir_soundness_profile: &'static str,
    pub whir_layer1_interactive_min_bits: f64,
    pub whir_layer2_rom_pow_min_bits: f64,
    pub whir_layer3_quantum_bht_bits: f64,
    pub offchain_whir_is_not_bitcoin_consensus: bool,
    pub stock_consensus_verifies_whir_proof: bool,
    pub stock_consensus_verifies_pq_signatures: bool,
    pub bitvm3_onchain_verified: bool,
    pub custody_authorized: bool,
    pub output_binding_under_ecc_compromise_solved: bool,
    pub whir_poseidon2_meets_128bit_pq_collision_bound: bool,
    pub relies_on_optimistic_challenger_liveness: bool,
    pub mainnet_allowed: bool,
    pub real_value_use_authorized: bool,
    pub testnet4_broadcast_disabled_pending_approval: bool,
}

impl Default for RcCustodyBoundary {
    fn default() -> Self {
        Self {
            pq_application_auth_suite: "ML-DSA-44 (NIST FIPS 204) + 3-of-5 PQ Oracle Quorum",
            whir_soundness_profile: "r1_f6_4_p16 (JohnsonBound, folding 6/4, 16b PoW)",
            whir_layer1_interactive_min_bits: 100.36,
            whir_layer2_rom_pow_min_bits: 113.60,
            whir_layer3_quantum_bht_bits: 81.25,
            offchain_whir_is_not_bitcoin_consensus: true,
            stock_consensus_verifies_whir_proof: false,
            stock_consensus_verifies_pq_signatures: false,
            bitvm3_onchain_verified: false,
            custody_authorized: false,
            output_binding_under_ecc_compromise_solved: false,
            whir_poseidon2_meets_128bit_pq_collision_bound: false,
            relies_on_optimistic_challenger_liveness: true,
            mainnet_allowed: false,
            real_value_use_authorized: false,
            testnet4_broadcast_disabled_pending_approval: true,
        }
    }
}

/// Out-of-band OS kernel CPU-seconds & Peak Working Set MiB sample (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ProcessResourceSample {
    pub cpu_seconds: f64,
    pub peak_rss_mib: f64,
}

pub fn query_process_resources(pid: u32) -> ProcessResourceSample {
    #[cfg(windows)]
    {
        let script = format!(
            "$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ Write-Output ('{{0:F6}},{{1:F3}}' -f ([double]$p.CPU), ($p.PeakWorkingSet64 / 1MB)) }}"
        );
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = txt.trim().split(',').collect();
            if parts.len() == 2
                && let (Ok(cpu), Ok(rss)) = (parts[0].parse::<f64>(), parts[1].parse::<f64>())
            {
                return ProcessResourceSample {
                    cpu_seconds: cpu,
                    peak_rss_mib: rss,
                };
            }
        }
        ProcessResourceSample::default()
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        ProcessResourceSample::default()
    }
}

pub fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
