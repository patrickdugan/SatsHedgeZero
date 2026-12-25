//! Frozen `LIGHTNINGER-BETA-02` Performance Comparison & Full-Process-Tree Memory
//! Qualification Harness for `LIGHTNINGER-BETA-03`.
//!
//! Re-executes the EXACT frozen 12-arm `LIGHTNINGER-BETA-02` live regtest frontier
//! (`4` arrival schedules: `low_sparse_8tx`, `moderate_steady_12tx`,
//! `bursty_12tx_8x10cps`, and `mixed_8ind_plus_4seq`; seeds `1..=12`; identical
//! `fixed_sixteen_independent_channels()` and `SEQUENTIAL_CHANNEL_PRICES_16` workloads)
//! against an isolated Bitcoin Core regtest daemon (`-regtest -acceptnonstdtxn=0 -connect=0`),
//! unmodified `shz-batch01-worker`, and unmodified pure-CPU `shz-batch01-verifier`
//! (`0` CUDA DLLs, `0 MiB` GPU VRAM, `r1_f6_4_p16`, `L1 >= 100.36 b`, `ML-DSA-44` +
//! `3-of-5` PQ oracle quorum, `runtime_cold_rung_swaps == 0`).
//!
//! Key `BETA-03` telemetry upgrades over `BETA-02`:
//! - Complete live OS process-tree memory profiling (`ProcessTreeMemoryProfile`) capturing
//!   both resident Peak Working Set (`WorkingSet64` / `PeakWorkingSet64`) AND virtual
//!   Private Commit (`PrivateMemorySize64`) across **service + all prover workers +
//!   all warm verifiers + isolated `bitcoind`**, sampled mid-run AND post-drain BEFORE
//!   graceful shutdown.
//! - Direct head-to-head `latency_first` vs `bandwidth_first` comparison across all 4
//!   frozen workloads (including both `P=2` and `P=4` on bursty traffic).
//! - Automated apples-to-apples delta comparison against pinned `BETA-02`
//!   `rc02_live_frontier.csv` receipts.
//!
//! Trust boundary preserved: `custody_authorized = false`, `mainnet_allowed = false`,
//! `stock_consensus_verifies_whir_proof = false`,
//! `testnet4_broadcast_disabled_pending_approval = true`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as FmtWrite,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use shz_beta_02_rc::{
    config::RcServiceConfig,
    http_api::{RcHttpServer, http_request},
    payout_ledger::recompute_ledger_from_receipts,
    profiles::OperationalProfile,
    scheduler::{RcServiceEngine, RegtestRpcTarget, SubmitSettlementRequest},
};
use shz_dlc::BtcOutPoint;
use shz_pq_proof_settlement::{
    bitcoin_settlement::p2wsh_single_key_spk,
    oracle_evidence::SyntheticPqOracleQuorum,
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent},
    replay::SyntheticContractCase,
    state_validity::compute_net_payout_allocation,
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::REL_PQ_PROOF_SETTLEMENT_K1_ID,
};
use shz_whir_batch_01::{
    SEQUENTIAL_CHANNEL_PRICES_16,
    batch_protocol::{ActiveSettlementItem, BatchTopology},
    fixed_sixteen_independent_channels,
};

use crate::{
    BETA03_PINNED_REFS, Beta03PinnedRefs, Beta03ReleaseBoundary, query_host_memory_headroom_mib,
};

pub const BETA03_PERF_SUITE_SCHEMA: &str = "lightninger-beta-03/frozen-perf-suite/v1";
pub const BETA03_PERF_CLASSIFICATION: &str = "ACTUAL_LIVE_BETA03_FROZEN_REGTEST";
pub const BETA03_FROZEN_WORKLOAD_SOURCE: &str = "LIGHTNINGER-BETA-02 @ 5a582f435108f3509ae14d2f73bb73d5804de43b (rc02_live_frontier.csv, 12 arms, 4 arrival schedules)";

/// Complete live OS process-tree memory footprint across the service process,
/// all spawned `shz-batch01-worker` provers, all spawned `shz-batch01-verifier`
/// warm verifiers, and the isolated `bitcoind` regtest daemon.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessTreeMemoryProfile {
    pub service_peak_rss_mib: f64,
    pub service_private_commit_mib: f64,
    pub workers_combined_rss_mib: f64,
    pub workers_combined_commit_mib: f64,
    pub verifiers_combined_rss_mib: f64,
    pub verifiers_combined_commit_mib: f64,
    pub bitcoind_rss_mib: f64,
    pub bitcoind_private_commit_mib: f64,
    pub full_process_tree_rss_mib: f64,
    pub full_process_tree_commit_mib: f64,
    pub worker_process_count: usize,
    pub verifier_process_count: usize,
}

impl ProcessTreeMemoryProfile {
    /// Builds a `ProcessTreeMemoryProfile` from per-role measurements and computes exact
    /// additive full-tree RSS and virtual private commit totals.
    #[allow(clippy::too_many_arguments)]
    pub fn from_components(
        service_peak_rss_mib: f64,
        service_private_commit_mib: f64,
        workers_combined_rss_mib: f64,
        workers_combined_commit_mib: f64,
        verifiers_combined_rss_mib: f64,
        verifiers_combined_commit_mib: f64,
        bitcoind_rss_mib: f64,
        bitcoind_private_commit_mib: f64,
        worker_process_count: usize,
        verifier_process_count: usize,
    ) -> Self {
        let full_process_tree_rss_mib = service_peak_rss_mib
            + workers_combined_rss_mib
            + verifiers_combined_rss_mib
            + bitcoind_rss_mib;
        let full_process_tree_commit_mib = service_private_commit_mib
            + workers_combined_commit_mib
            + verifiers_combined_commit_mib
            + bitcoind_private_commit_mib;
        Self {
            service_peak_rss_mib,
            service_private_commit_mib,
            workers_combined_rss_mib,
            workers_combined_commit_mib,
            verifiers_combined_rss_mib,
            verifiers_combined_commit_mib,
            bitcoind_rss_mib,
            bitcoind_private_commit_mib,
            full_process_tree_rss_mib,
            full_process_tree_commit_mib,
            worker_process_count,
            verifier_process_count,
        }
    }

    /// Merges two live snapshots (e.g., mid-run active proving and post-drain pre-shutdown)
    /// using the component-wise high-water mark while preserving exact additive tree totals.
    pub fn merge_high_water(&self, other: &Self) -> Self {
        Self::from_components(
            self.service_peak_rss_mib.max(other.service_peak_rss_mib),
            self.service_private_commit_mib
                .max(other.service_private_commit_mib),
            self.workers_combined_rss_mib
                .max(other.workers_combined_rss_mib),
            self.workers_combined_commit_mib
                .max(other.workers_combined_commit_mib),
            self.verifiers_combined_rss_mib
                .max(other.verifiers_combined_rss_mib),
            self.verifiers_combined_commit_mib
                .max(other.verifiers_combined_commit_mib),
            self.bitcoind_rss_mib.max(other.bitcoind_rss_mib),
            self.bitcoind_private_commit_mib
                .max(other.bitcoind_private_commit_mib),
            self.worker_process_count.max(other.worker_process_count),
            self.verifier_process_count
                .max(other.verifier_process_count),
        )
    }

    /// Checks that `full_process_tree_rss_mib` and `full_process_tree_commit_mib` exactly equal
    /// the sum of their four constituent roles within floating-point rounding epsilon.
    pub fn summation_invariant_holds(&self) -> bool {
        let expected_rss = self.service_peak_rss_mib
            + self.workers_combined_rss_mib
            + self.verifiers_combined_rss_mib
            + self.bitcoind_rss_mib;
        let expected_commit = self.service_private_commit_mib
            + self.workers_combined_commit_mib
            + self.verifiers_combined_commit_mib
            + self.bitcoind_private_commit_mib;
        (self.full_process_tree_rss_mib - expected_rss).abs() <= 1e-6
            && (self.full_process_tree_commit_mib - expected_commit).abs() <= 1e-6
    }
}

/// Measured live result for a single arm of the frozen 12-arm `BETA-02` frontier matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenPerfArmResult {
    pub run_id: String,
    pub classification: &'static str,
    pub workload_label: String,
    pub operational_profile: String,
    pub workers_p: usize,
    pub threads_per_worker: usize,
    pub prewarmed_rungs: Vec<usize>,
    pub runtime_cold_rung_swaps: u64,
    pub settlements: usize,
    pub batches_committed: usize,
    pub mean_fill: f64,
    pub cold_boot_ms: f64,
    pub live_wall_secs: f64,
    pub live_verified_throughput_cps: f64,
    pub finality_p50_ms: f64,
    pub finality_p95_ms: f64,
    pub finality_max_ms: f64,
    pub whir_bytes_per_settlement: f64,
    pub total_bytes_per_settlement: f64,
    pub l1_anchors_confirmed: u64,
    pub l1_vbytes_per_settlement: f64,
    pub engine_reported_peak_rss_mib: f64,
    pub full_process_memory: ProcessTreeMemoryProfile,
    pub measured_cpu_seconds: f64,
    pub measured_cpu_hours: f64,
    pub cpu_hours_per_1k_settlements: f64,
    pub payout_ledger_digest_sha256: String,
    pub conservation_exact: bool,
    pub cold_replay_all_passed: bool,
    pub gpu_vram_mib: f64,
}

/// Head-to-head comparison row contrasting `latency_first` vs `bandwidth_first`
/// under an identical frozen arrival schedule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileHeadToHeadRow {
    pub workload_label: String,
    pub latency_first_run_id: String,
    pub bandwidth_first_run_id: String,
    pub latency_p50_ms: f64,
    pub bandwidth_p50_ms: f64,
    pub latency_p95_ms: f64,
    pub bandwidth_p95_ms: f64,
    pub latency_cps: f64,
    pub bandwidth_cps: f64,
    pub latency_whir_kb: f64,
    pub bandwidth_whir_kb: f64,
    pub whir_bandwidth_reduction_x: f64,
    pub latency_l1_anchors: u64,
    pub bandwidth_l1_anchors: u64,
    pub l1_anchor_reduction_x: f64,
    pub latency_full_tree_rss_mib: f64,
    pub bandwidth_full_tree_rss_mib: f64,
    pub latency_full_tree_commit_mib: f64,
    pub bandwidth_full_tree_commit_mib: f64,
}

/// Side-by-side comparison of each `BETA-03` frozen arm against its pinned `BETA-02`
/// baseline row from `rc02_live_frontier.csv`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beta02BaselineDelta {
    pub run_id: String,
    pub beta02_p50_ms: f64,
    pub beta03_p50_ms: f64,
    pub beta02_cps: f64,
    pub beta03_cps: f64,
    pub beta02_whir_bytes: f64,
    pub beta03_whir_bytes: f64,
    pub beta02_l1_anchors: u64,
    pub beta03_l1_anchors: u64,
    pub beta02_peak_rss_mib: f64,
    pub beta03_full_tree_rss_mib: f64,
    pub beta03_full_tree_commit_mib: f64,
}

/// Complete receipt emitted by `run_frozen_beta02_perf_comparison`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenPerfSuiteReceipt {
    pub schema: &'static str,
    pub classification: &'static str,
    pub frozen_workload_source: &'static str,
    pub bitcoin_core_version: String,
    pub verifychain_level4: String,
    pub all_runs_zero_runtime_swap: bool,
    pub all_runs_conservation_exact: bool,
    pub all_runs_cold_replay_passed: bool,
    pub gpu_vram_used_mib: f64,
    pub total_wall_secs: f64,
    pub arms: Vec<FrozenPerfArmResult>,
    pub head_to_head_latency_vs_bandwidth: Vec<ProfileHeadToHeadRow>,
    pub delta_vs_beta02_pinned: Vec<Beta02BaselineDelta>,
    pub pinned_refs: Beta03PinnedRefs,
    pub boundary: Beta03ReleaseBoundary,
}

/// Parsed row from `research/lightninger_beta_02/receipts/rc02_live_frontier.csv`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beta02CsvRow {
    pub run_id: String,
    pub classification: String,
    pub workload_label: String,
    pub operational_profile: String,
    pub workers_p: usize,
    pub threads_per_worker: usize,
    pub prewarmed_rungs: Vec<usize>,
    pub runtime_cold_rung_swaps: u64,
    pub settlements: usize,
    pub batches_committed: usize,
    pub mean_fill: f64,
    pub cold_boot_ms: f64,
    pub live_wall_secs: f64,
    pub live_verified_throughput_cps: f64,
    pub finality_p50_ms: f64,
    pub finality_p95_ms: f64,
    pub finality_max_ms: f64,
    pub whir_bytes_per_settlement: f64,
    pub total_bytes_per_settlement: f64,
    pub l1_anchors_confirmed: u64,
    pub l1_vbytes_per_settlement: f64,
    pub peak_combined_rss_mib: f64,
    pub measured_cpu_seconds: f64,
    pub measured_cpu_hours: f64,
    pub cpu_hours_per_1k_settlements: f64,
    pub conservation_exact: bool,
    pub cold_replay_passed: bool,
}

/// Single OS process snapshot row used to aggregate `ProcessTreeMemoryProfile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawProcessSample {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub working_set_mib: f64,
    pub peak_rss_mib: f64,
    pub private_commit_mib: f64,
}

/// Exact frozen arm specification inherited from `LIGHTNINGER-BETA-02` (`shz_rc_qual.rs`).
#[derive(Debug, Clone)]
pub struct FrozenFrontierSpec {
    pub run_id: &'static str,
    pub workload_label: &'static str,
    pub profile: OperationalProfile,
    pub p_workers: usize,
    pub threads: usize,
    pub rungs: Vec<usize>,
    pub rss_ceiling: u64,
    pub offsets_ms: Vec<u64>,
    pub mixed_topology: bool,
    pub seed: u8,
}

/// Exact frozen `BETA-02` sparse low-traffic arrival schedule (`8` settlements, `3,500 ms` cadence).
pub fn frozen_low_offsets_ms() -> Vec<u64> {
    (0..8).map(|i| i * 3_500).collect()
}

/// Exact frozen `BETA-02` moderate steady-state arrival schedule (`12` settlements, `2,200 ms` cadence).
pub fn frozen_mod_offsets_ms() -> Vec<u64> {
    (0..12).map(|i| i * 2_200).collect()
}

/// Exact frozen `BETA-02` bursty arrival schedule (`12` settlements with an `8 x 10 cps` burst).
pub fn frozen_burst_offsets_ms() -> Vec<u64> {
    vec![
        0, 3_000, 6_000, 6_100, 6_200, 6_300, 6_400, 6_500, 6_600, 6_700, 11_000, 14_000,
    ]
}

/// Exact frozen `BETA-02` mixed-topology arrival schedule (`8` independent + `4` sequential).
pub fn frozen_mixed_offsets_ms() -> Vec<u64> {
    vec![
        0, 150, 300, 450, 2_500, 2_600, 2_700, 2_800, 5_500, 8_000, 8_100, 8_200,
    ]
}

/// Returns the exact 12 frozen `LIGHTNINGER-BETA-02` frontier arms (seeds `1..=12`).
pub fn frozen_beta02_frontier_specs() -> Vec<FrozenFrontierSpec> {
    let low_offsets_ms = frozen_low_offsets_ms();
    let mod_offsets_ms = frozen_mod_offsets_ms();
    let burst_offsets_ms = frozen_burst_offsets_ms();
    let mixed_offsets_ms = frozen_mixed_offsets_ms();

    vec![
        FrozenFrontierSpec {
            run_id: "LOW_FALLBACK_K1",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: low_offsets_ms.clone(),
            mixed_topology: false,
            seed: 1,
        },
        FrozenFrontierSpec {
            run_id: "LOW_LATENCY_P2",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: low_offsets_ms.clone(),
            mixed_topology: false,
            seed: 2,
        },
        FrozenFrontierSpec {
            run_id: "LOW_BANDWIDTH_K124",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: low_offsets_ms,
            mixed_topology: false,
            seed: 3,
        },
        FrozenFrontierSpec {
            run_id: "MOD_FALLBACK_K1",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: mod_offsets_ms.clone(),
            mixed_topology: false,
            seed: 4,
        },
        FrozenFrontierSpec {
            run_id: "MOD_LATENCY_P2",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: mod_offsets_ms.clone(),
            mixed_topology: false,
            seed: 5,
        },
        FrozenFrontierSpec {
            run_id: "MOD_BANDWIDTH_K124",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: mod_offsets_ms,
            mixed_topology: false,
            seed: 6,
        },
        FrozenFrontierSpec {
            run_id: "BURST_FALLBACK_K1",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 7,
        },
        FrozenFrontierSpec {
            run_id: "BURST_LATENCY_P2",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 8,
        },
        FrozenFrontierSpec {
            run_id: "BURST_LATENCY_P4",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 4,
            threads: 4,
            rungs: vec![1],
            rss_ceiling: 6_144,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 9,
        },
        FrozenFrontierSpec {
            run_id: "BURST_BANDWIDTH_K124",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: burst_offsets_ms,
            mixed_topology: false,
            seed: 10,
        },
        FrozenFrontierSpec {
            run_id: "MIXED_LATENCY_P2",
            workload_label: "mixed_8ind_plus_4seq",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: mixed_offsets_ms.clone(),
            mixed_topology: true,
            seed: 11,
        },
        FrozenFrontierSpec {
            run_id: "MIXED_BANDWIDTH_K124",
            workload_label: "mixed_8ind_plus_4seq",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: mixed_offsets_ms,
            mixed_topology: true,
            seed: 12,
        },
    ]
}

/// Parses CSV lines emitted by our Windows `Win32_Process` + `Get-Process` sampler
/// (`pid,parent_pid,name,working_set_mib,peak_rss_mib,private_commit_mib`).
pub fn parse_process_tree_output_lines(stdout: &str) -> Vec<RawProcessSample> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').collect();
        if parts.len() == 6
            && let (Ok(pid), Ok(parent_pid), Ok(ws), Ok(peak), Ok(priv_m)) = (
                parts[0].trim().parse::<u32>(),
                parts[1].trim().parse::<u32>(),
                parts[3].trim().parse::<f64>(),
                parts[4].trim().parse::<f64>(),
                parts[5].trim().parse::<f64>(),
            )
        {
            out.push(RawProcessSample {
                pid,
                parent_pid,
                name: parts[2].trim().to_owned(),
                working_set_mib: ws,
                peak_rss_mib: peak,
                private_commit_mib: priv_m,
            });
        }
    }
    out
}

/// Aggregates deduplicated OS process samples into a `ProcessTreeMemoryProfile` covering
/// `self_pid`, `bitcoind_pid`, and all live worker/verifier children of `self_pid`.
pub fn aggregate_process_tree_samples(
    self_pid: u32,
    bitcoind_pid: u32,
    rows: &[RawProcessSample],
) -> ProcessTreeMemoryProfile {
    let mut seen_pids = BTreeSet::new();
    let mut service_peak_rss_mib = 0.0;
    let mut service_private_commit_mib = 0.0;
    let mut workers_combined_rss_mib = 0.0;
    let mut workers_combined_commit_mib = 0.0;
    let mut verifiers_combined_rss_mib = 0.0;
    let mut verifiers_combined_commit_mib = 0.0;
    let mut bitcoind_rss_mib = 0.0;
    let mut bitcoind_private_commit_mib = 0.0;
    let mut worker_process_count = 0usize;
    let mut verifier_process_count = 0usize;

    for row in rows {
        if !seen_pids.insert(row.pid) {
            continue;
        }
        let rss = row.peak_rss_mib.max(row.working_set_mib);
        if row.pid == self_pid {
            service_peak_rss_mib = rss;
            service_private_commit_mib = row.private_commit_mib;
        } else if bitcoind_pid != 0 && row.pid == bitcoind_pid {
            bitcoind_rss_mib = rss;
            bitcoind_private_commit_mib = row.private_commit_mib;
        } else if row.parent_pid == self_pid {
            let lower = row.name.to_ascii_lowercase();
            if lower.contains("worker") {
                workers_combined_rss_mib += rss;
                workers_combined_commit_mib += row.private_commit_mib;
                worker_process_count += 1;
            } else if lower.contains("verifier") {
                verifiers_combined_rss_mib += rss;
                verifiers_combined_commit_mib += row.private_commit_mib;
                verifier_process_count += 1;
            }
        }
    }

    ProcessTreeMemoryProfile::from_components(
        service_peak_rss_mib,
        service_private_commit_mib,
        workers_combined_rss_mib,
        workers_combined_commit_mib,
        verifiers_combined_rss_mib,
        verifiers_combined_commit_mib,
        bitcoind_rss_mib,
        bitcoind_private_commit_mib,
        worker_process_count,
        verifier_process_count,
    )
}

/// Inspects the live OS process tree (`self_pid`, `bitcoind_pid`, and all child processes with
/// `ParentProcessId == self_pid`) cleanly with `#![forbid(unsafe_code)]`, collecting
/// `WorkingSet64`, `PeakWorkingSet64`, and `PrivateMemorySize64` for every process in the tree.
pub fn sample_live_process_tree_memory(
    self_pid: u32,
    bitcoind_pid: u32,
) -> ProcessTreeMemoryProfile {
    #[cfg(windows)]
    {
        let filter = if bitcoind_pid != 0 {
            format!(
                "ProcessId={self_pid} OR ProcessId={bitcoind_pid} OR ParentProcessId={self_pid}"
            )
        } else {
            format!("ProcessId={self_pid} OR ParentProcessId={self_pid}")
        };
        let script = format!(
            "$ci = [System.Globalization.CultureInfo]::InvariantCulture; \
             $cim = Get-CimInstance Win32_Process -Filter '{filter}' -ErrorAction SilentlyContinue; \
             foreach ($c in $cim) {{ \
               $id = [int]$c.ProcessId; \
               if ($id -eq $PID) {{ continue }}; \
               $gp = Get-Process -Id $id -ErrorAction SilentlyContinue; \
               if ($gp) {{ \
                 $ws = [double]$gp.WorkingSet64 / 1MB; \
                 $peak = [double]$gp.PeakWorkingSet64 / 1MB; \
                 $priv = [double]$gp.PrivateMemorySize64 / 1MB; \
                 Write-Output ([string]::Format($ci, '{{0}},{{1}},{{2}},{{3:F3}},{{4:F3}},{{5:F3}}', [object[]]@($id, $c.ParentProcessId, $c.Name, $ws, $peak, $priv))) \
               }} else {{ \
                 $ws = [double]$c.WorkingSetSize / 1MB; \
                 $peak = [double]$c.PeakWorkingSetSize / 1024.0; \
                 $priv = [double]$c.PrivatePageCount / 1MB; \
                 Write-Output ([string]::Format($ci, '{{0}},{{1}},{{2}},{{3:F3}},{{4:F3}},{{5:F3}}', [object[]]@($id, $c.ParentProcessId, $c.Name, $ws, $peak, $priv))) \
               }} \
             }}"
        );
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let rows = parse_process_tree_output_lines(&stdout);
            return aggregate_process_tree_samples(self_pid, bitcoind_pid, &rows);
        }
        ProcessTreeMemoryProfile::default()
    }
    #[cfg(not(windows))]
    {
        let _ = (self_pid, bitcoind_pid);
        ProcessTreeMemoryProfile::default()
    }
}

fn split_csv_row(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    fields.push(std::mem::take(&mut cur));
                }
                '"' if cur.is_empty() => {
                    in_quotes = true;
                }
                other => cur.push(other),
            }
        }
    }
    if in_quotes {
        return Err(format!("unterminated quoted CSV field in line: {line}"));
    }
    fields.push(cur);
    Ok(fields)
}

/// Parses the contents of a `LIGHTNINGER-BETA-02` `rc02_live_frontier.csv` string fail-closed.
pub fn parse_beta02_frontier_csv_str(content: &str) -> Result<BTreeMap<String, Beta02CsvRow>, String> {
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let header = lines
        .next()
        .ok_or_else(|| "BETA02_CSV_EMPTY: frontier CSV has no header".to_owned())?;
    let header_cols = split_csv_row(header)?;
    if header_cols.len() != 27 || header_cols[0] != "run_id" {
        return Err(format!(
            "BETA02_CSV_INVALID_HEADER: expected 27 columns starting with 'run_id', got {} columns (first='{}')",
            header_cols.len(),
            header_cols.first().map(String::as_str).unwrap_or("")
        ));
    }

    let mut out = BTreeMap::new();
    for (idx, line) in lines.enumerate() {
        let row_num = idx + 2;
        let cols = split_csv_row(line)?;
        if cols.len() != 27 {
            return Err(format!(
                "BETA02_CSV_MALFORMED_ROW (line {row_num}): expected 27 columns, got {}",
                cols.len()
            ));
        }

        let parse_usize = |col: usize, name: &str| -> Result<usize, String> {
            cols[col].trim().parse::<usize>().map_err(|e| {
                format!(
                    "BETA02_CSV_PARSE_ERROR (line {row_num}, col {name}='{}'): {e}",
                    cols[col]
                )
            })
        };
        let parse_u64 = |col: usize, name: &str| -> Result<u64, String> {
            cols[col].trim().parse::<u64>().map_err(|e| {
                format!(
                    "BETA02_CSV_PARSE_ERROR (line {row_num}, col {name}='{}'): {e}",
                    cols[col]
                )
            })
        };
        let parse_f64 = |col: usize, name: &str| -> Result<f64, String> {
            cols[col].trim().parse::<f64>().map_err(|e| {
                format!(
                    "BETA02_CSV_PARSE_ERROR (line {row_num}, col {name}='{}'): {e}",
                    cols[col]
                )
            })
        };
        let parse_bool = |col: usize, name: &str| -> Result<bool, String> {
            cols[col].trim().parse::<bool>().map_err(|e| {
                format!(
                    "BETA02_CSV_PARSE_ERROR (line {row_num}, col {name}='{}'): {e}",
                    cols[col]
                )
            })
        };

        let rungs_raw = cols[6].trim();
        let mut prewarmed_rungs = Vec::new();
        for tok in rungs_raw.split('|') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let k = t.parse::<usize>().map_err(|e| {
                format!(
                    "BETA02_CSV_PARSE_ERROR (line {row_num}, col prewarmed_rungs='{rungs_raw}'): {e}"
                )
            })?;
            prewarmed_rungs.push(k);
        }
        if prewarmed_rungs.is_empty() {
            return Err(format!(
                "BETA02_CSV_PARSE_ERROR (line {row_num}): empty prewarmed_rungs"
            ));
        }

        let run_id = cols[0].trim().to_owned();
        if run_id.is_empty() {
            return Err(format!("BETA02_CSV_PARSE_ERROR (line {row_num}): empty run_id"));
        }

        let row = Beta02CsvRow {
            run_id: run_id.clone(),
            classification: cols[1].trim().to_owned(),
            workload_label: cols[2].trim().to_owned(),
            operational_profile: cols[3].trim().to_owned(),
            workers_p: parse_usize(4, "workers_p")?,
            threads_per_worker: parse_usize(5, "threads_per_worker")?,
            prewarmed_rungs,
            runtime_cold_rung_swaps: parse_u64(7, "runtime_cold_rung_swaps")?,
            settlements: parse_usize(8, "settlements")?,
            batches_committed: parse_usize(9, "batches_committed")?,
            mean_fill: parse_f64(10, "mean_fill")?,
            cold_boot_ms: parse_f64(11, "cold_boot_ms")?,
            live_wall_secs: parse_f64(12, "live_wall_secs")?,
            live_verified_throughput_cps: parse_f64(13, "live_verified_throughput_cps")?,
            finality_p50_ms: parse_f64(14, "finality_p50_ms")?,
            finality_p95_ms: parse_f64(15, "finality_p95_ms")?,
            finality_max_ms: parse_f64(16, "finality_max_ms")?,
            whir_bytes_per_settlement: parse_f64(17, "whir_bytes_per_settlement")?,
            total_bytes_per_settlement: parse_f64(18, "total_bytes_per_settlement")?,
            l1_anchors_confirmed: parse_u64(19, "l1_anchors_confirmed")?,
            l1_vbytes_per_settlement: parse_f64(20, "l1_vbytes_per_settlement")?,
            peak_combined_rss_mib: parse_f64(21, "peak_combined_rss_mib")?,
            measured_cpu_seconds: parse_f64(22, "measured_cpu_seconds")?,
            measured_cpu_hours: parse_f64(23, "measured_cpu_hours")?,
            cpu_hours_per_1k_settlements: parse_f64(24, "cpu_hours_per_1k_settlements")?,
            conservation_exact: parse_bool(25, "conservation_exact")?,
            cold_replay_passed: parse_bool(26, "cold_replay_passed")?,
        };

        if out.insert(run_id.clone(), row).is_some() {
            return Err(format!(
                "BETA02_CSV_DUPLICATE_RUN_ID (line {row_num}): duplicate run_id '{run_id}'"
            ));
        }
    }

    if out.is_empty() {
        return Err("BETA02_CSV_EMPTY: no data rows found".to_owned());
    }
    Ok(out)
}

/// Reads and parses `research/lightninger_beta_02/receipts/rc02_live_frontier.csv` fail-closed.
pub fn parse_beta02_frontier_csv(path: &Path) -> Result<BTreeMap<String, Beta02CsvRow>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("read BETA-02 frontier CSV '{}': {e}", path.display()))?;
    parse_beta02_frontier_csv_str(&content)
}

/// Computes head-to-head `latency_first` vs `bandwidth_first` comparison rows across all 4 frozen
/// workloads (`low_sparse_8tx`, `moderate_steady_12tx`, `bursty_12tx_8x10cps` for both `P=2` and
/// `P=4`, and `mixed_8ind_plus_4seq`).
pub fn build_head_to_head_rows(arms: &[FrozenPerfArmResult]) -> Vec<ProfileHeadToHeadRow> {
    let by_id: BTreeMap<&str, &FrozenPerfArmResult> =
        arms.iter().map(|a| (a.run_id.as_str(), a)).collect();

    const PAIRS: [(&str, &str); 5] = [
        ("LOW_LATENCY_P2", "LOW_BANDWIDTH_K124"),
        ("MOD_LATENCY_P2", "MOD_BANDWIDTH_K124"),
        ("BURST_LATENCY_P2", "BURST_BANDWIDTH_K124"),
        ("BURST_LATENCY_P4", "BURST_BANDWIDTH_K124"),
        ("MIXED_LATENCY_P2", "MIXED_BANDWIDTH_K124"),
    ];

    let mut rows = Vec::with_capacity(PAIRS.len());
    for (lat_id, bw_id) in PAIRS {
        if let (Some(lat), Some(bw)) = (by_id.get(lat_id), by_id.get(bw_id)) {
            let latency_whir_kb = lat.whir_bytes_per_settlement / 1024.0;
            let bandwidth_whir_kb = bw.whir_bytes_per_settlement / 1024.0;
            let whir_bandwidth_reduction_x = if bw.whir_bytes_per_settlement > 0.0 {
                lat.whir_bytes_per_settlement / bw.whir_bytes_per_settlement
            } else {
                0.0
            };
            let l1_anchor_reduction_x = if bw.l1_anchors_confirmed > 0 {
                lat.l1_anchors_confirmed as f64 / bw.l1_anchors_confirmed as f64
            } else {
                0.0
            };
            rows.push(ProfileHeadToHeadRow {
                workload_label: lat.workload_label.clone(),
                latency_first_run_id: lat.run_id.clone(),
                bandwidth_first_run_id: bw.run_id.clone(),
                latency_p50_ms: lat.finality_p50_ms,
                bandwidth_p50_ms: bw.finality_p50_ms,
                latency_p95_ms: lat.finality_p95_ms,
                bandwidth_p95_ms: bw.finality_p95_ms,
                latency_cps: lat.live_verified_throughput_cps,
                bandwidth_cps: bw.live_verified_throughput_cps,
                latency_whir_kb,
                bandwidth_whir_kb,
                whir_bandwidth_reduction_x,
                latency_l1_anchors: lat.l1_anchors_confirmed,
                bandwidth_l1_anchors: bw.l1_anchors_confirmed,
                l1_anchor_reduction_x,
                latency_full_tree_rss_mib: lat.full_process_memory.full_process_tree_rss_mib,
                bandwidth_full_tree_rss_mib: bw.full_process_memory.full_process_tree_rss_mib,
                latency_full_tree_commit_mib: lat.full_process_memory.full_process_tree_commit_mib,
                bandwidth_full_tree_commit_mib: bw.full_process_memory.full_process_tree_commit_mib,
            });
        }
    }
    rows
}

/// Builds apples-to-apples delta rows comparing each `BETA-03` arm against its pinned `BETA-02`
/// baseline entry, failing closed if any executed `run_id` is absent from the baseline CSV.
pub fn build_beta02_deltas(
    arms: &[FrozenPerfArmResult],
    beta02_rows: &BTreeMap<String, Beta02CsvRow>,
) -> Result<Vec<Beta02BaselineDelta>, String> {
    let mut deltas = Vec::with_capacity(arms.len());
    for arm in arms {
        let base = beta02_rows.get(&arm.run_id).ok_or_else(|| {
            format!(
                "MISSING_BETA02_BASELINE_ROW: run_id '{}' not found in pinned BETA-02 CSV",
                arm.run_id
            )
        })?;
        deltas.push(Beta02BaselineDelta {
            run_id: arm.run_id.clone(),
            beta02_p50_ms: base.finality_p50_ms,
            beta03_p50_ms: arm.finality_p50_ms,
            beta02_cps: base.live_verified_throughput_cps,
            beta03_cps: arm.live_verified_throughput_cps,
            beta02_whir_bytes: base.whir_bytes_per_settlement,
            beta03_whir_bytes: arm.whir_bytes_per_settlement,
            beta02_l1_anchors: base.l1_anchors_confirmed,
            beta03_l1_anchors: arm.l1_anchors_confirmed,
            beta02_peak_rss_mib: base.peak_combined_rss_mib,
            beta03_full_tree_rss_mib: arm.full_process_memory.full_process_tree_rss_mib,
            beta03_full_tree_commit_mib: arm.full_process_memory.full_process_tree_commit_mib,
        });
    }
    Ok(deltas)
}

/// Formats the complete `BETA-03` frozen frontier CSV including full-process-tree memory columns
/// (`service_rss_mib`, `workers_rss_mib`, `verifiers_rss_mib`, `bitcoind_rss_mib`,
/// `full_process_tree_rss_mib`, `full_process_tree_commit_mib`, and per-role commits/counts).
pub fn format_beta03_frontier_csv(arms: &[FrozenPerfArmResult]) -> String {
    let mut csv = String::from(
        "run_id,classification,workload_label,operational_profile,workers_p,threads_per_worker,\
         prewarmed_rungs,runtime_cold_rung_swaps,settlements,batches_committed,mean_fill,\
         cold_boot_ms,live_wall_secs,live_verified_throughput_cps,finality_p50_ms,finality_p95_ms,\
         finality_max_ms,whir_bytes_per_settlement,total_bytes_per_settlement,l1_anchors_confirmed,\
         l1_vbytes_per_settlement,engine_reported_peak_rss_mib,service_rss_mib,\
         service_private_commit_mib,workers_rss_mib,workers_combined_commit_mib,verifiers_rss_mib,\
         verifiers_combined_commit_mib,bitcoind_rss_mib,bitcoind_private_commit_mib,\
         full_process_tree_rss_mib,full_process_tree_commit_mib,worker_process_count,\
         verifier_process_count,measured_cpu_seconds,measured_cpu_hours,\
         cpu_hours_per_1k_settlements,payout_ledger_digest_sha256,conservation_exact,\
         cold_replay_all_passed,gpu_vram_mib\n",
    );
    for a in arms {
        let rungs_str = a
            .prewarmed_rungs
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let m = &a.full_process_memory;
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},\"{}\",{},{},{},{:.2},{:.1},{:.2},{:.4},{:.1},{:.1},{:.1},{:.1},{:.1},{},{:.2},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{},{},{:.2},{:.6},{:.4},{},{},{},{:.1}",
            a.run_id,
            a.classification,
            a.workload_label,
            a.operational_profile,
            a.workers_p,
            a.threads_per_worker,
            rungs_str,
            a.runtime_cold_rung_swaps,
            a.settlements,
            a.batches_committed,
            a.mean_fill,
            a.cold_boot_ms,
            a.live_wall_secs,
            a.live_verified_throughput_cps,
            a.finality_p50_ms,
            a.finality_p95_ms,
            a.finality_max_ms,
            a.whir_bytes_per_settlement,
            a.total_bytes_per_settlement,
            a.l1_anchors_confirmed,
            a.l1_vbytes_per_settlement,
            a.engine_reported_peak_rss_mib,
            m.service_peak_rss_mib,
            m.service_private_commit_mib,
            m.workers_combined_rss_mib,
            m.workers_combined_commit_mib,
            m.verifiers_combined_rss_mib,
            m.verifiers_combined_commit_mib,
            m.bitcoind_rss_mib,
            m.bitcoind_private_commit_mib,
            m.full_process_tree_rss_mib,
            m.full_process_tree_commit_mib,
            m.worker_process_count,
            m.verifier_process_count,
            a.measured_cpu_seconds,
            a.measured_cpu_hours,
            a.cpu_hours_per_1k_settlements,
            a.payout_ledger_digest_sha256,
            a.conservation_exact,
            a.cold_replay_all_passed,
            a.gpu_vram_mib,
        );
    }
    csv
}

/// Strictly classifies external host OS OOM / commit-exhaustion aborts eligible for clean retry
/// (never matches cryptographic verification errors, VK pin mismatches, or config rejections).
fn is_external_oom_abort(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("eof while parsing")
        || lower.contains("out of memory")
        || lower.contains("os error 1455")
        || lower.contains("paging file")
        || lower.contains("memory allocation of")
}

/// Waits up to 180 s for shared-host virtual commit headroom before launching heavy pre-warmed
/// prover/verifier pools (`crate::query_host_memory_headroom_mib`).
fn wait_for_commit_headroom_mib(label: &str, min_free_mib: u64) {
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut warned = false;
    while Instant::now() < deadline {
        match query_host_memory_headroom_mib() {
            Some((_, _, free_commit_mib, _)) if free_commit_mib >= min_free_mib => return,
            Some((_, _, free_commit_mib, _)) => {
                if !warned {
                    eprintln!(
                        "    [pace] waiting for host virtual commit headroom before {label}: \
                         {free_commit_mib} MiB free < {min_free_mib} MiB needed..."
                    );
                    warned = true;
                }
                thread::sleep(Duration::from_secs(5));
            }
            None => return,
        }
    }
}

/// RAII wrapper around an isolated Bitcoin Core regtest daemon for the frozen frontier suite.
/// Guarantees graceful `bitcoin-cli stop`, forced kill fallback, and `datadir` removal on `Drop`.
struct OwnedPerfRegtestNode {
    child: Child,
    rpc_target: RegtestRpcTarget,
    core_version: String,
    stopped: bool,
}

impl OwnedPerfRegtestNode {
    fn spawn(bitcoind_path: &Path, work_dir: &Path) -> Result<Self, String> {
        let cli_path = bitcoind_path
            .parent()
            .ok_or_else(|| format!("bitcoind path has no parent: {}", bitcoind_path.display()))?
            .join(if cfg!(windows) {
                "bitcoin-cli.exe"
            } else {
                "bitcoin-cli"
            });
        if !cli_path.exists() {
            return Err(format!(
                "bitcoin-cli not found alongside bitcoind at {}",
                cli_path.display()
            ));
        }

        let ver_out = Command::new(bitcoind_path)
            .args(["-nosettings", "-version"])
            .output()
            .map_err(|e| format!("query bitcoind -version: {e}"))?;
        let core_version = String::from_utf8_lossy(&ver_out.stdout)
            .lines()
            .next()
            .unwrap_or("Bitcoin Core")
            .trim()
            .to_owned();

        let rpc_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("allocate rpc_port: {e}"))?
            .local_addr()
            .map_err(|e| format!("rpc local_addr: {e}"))?
            .port();
        let p2p_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("allocate p2p_port: {e}"))?
            .local_addr()
            .map_err(|e| format!("p2p local_addr: {e}"))?
            .port();

        let datadir = work_dir.join(format!(
            "beta03-perf-regtest-{}-{}",
            std::process::id(),
            rpc_port
        ));
        fs::create_dir_all(&datadir)
            .map_err(|e| format!("create regtest datadir '{}': {e}", datadir.display()))?;

        let child = Command::new(bitcoind_path)
            .args([
                "-regtest",
                &format!("-datadir={}", datadir.display()),
                "-server=1",
                "-txindex=1",
                "-acceptnonstdtxn=0",
                "-fallbackfee=0.0001",
                "-rpcuser=shzbeta03",
                "-rpcpassword=shzbeta03pass",
                &format!("-rpcport={rpc_port}"),
                &format!("-port={p2p_port}"),
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_dir_all(&datadir);
                format!("spawn isolated perf bitcoind: {e}")
            })?;

        let mut node = Self {
            child,
            rpc_target: RegtestRpcTarget {
                bitcoin_cli_path: cli_path,
                datadir,
                rpc_port,
                rpc_user: "shzbeta03".to_owned(),
                rpc_password: "shzbeta03pass".to_owned(),
                miner_addr: String::new(),
            },
            core_version,
            stopped: false,
        };

        let mut ready = false;
        for _ in 0..100 {
            if node.cli(&["getblockchaininfo"]).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }
        if !ready {
            return Err("isolated perf bitcoind RPC failed to become ready within 12s".to_owned());
        }

        let _ = node.cli(&["createwallet", "miner"])?;
        let miner_addr = node.cli(&["getnewaddress"])?;
        let _ = node.cli(&["generatetoaddress", "140", &miner_addr])?;
        node.rpc_target.miner_addr = miner_addr;
        Ok(node)
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn cli(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.rpc_target.bitcoin_cli_path)
            .args([
                "-regtest",
                &format!("-datadir={}", self.rpc_target.datadir.display()),
                &format!("-rpcport={}", self.rpc_target.rpc_port),
                &format!("-rpcuser={}", self.rpc_target.rpc_user),
                &format!("-rpcpassword={}", self.rpc_target.rpc_password),
            ])
            .args(args)
            .output()
            .map_err(|e| format!("spawn bitcoin-cli {:?}: {e}", args))?;
        if !out.status.success() {
            return Err(format!(
                "bitcoin-cli {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn verifychain_level4(&self) -> Result<String, String> {
        self.cli(&["verifychain", "4", "0"])
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.cli(&["stop"]);
        for _ in 0..40 {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.rpc_target.datadir);
    }
}

impl Drop for OwnedPerfRegtestNode {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// RAII temp-directory guard ensuring per-arm staging directories are immediately cleaned on
/// normal exit, retry, or error.
struct PerArmTempDirGuard {
    path: PathBuf,
}

impl PerArmTempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for PerArmTempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Constructs independent-channel settlement items bit-for-bit identical to
/// `LIGHTNINGER-BETA-02`'s `build_independent_items` in `shz_rc_qual.rs`.
#[allow(clippy::too_many_arguments)]
fn build_independent_items(
    cases: &[SyntheticContractCase],
    seed_offset: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> Result<Vec<ActiveSettlementItem>, String> {
    let mut out = Vec::with_capacity(cases.len());
    for (idx, case) in cases.iter().enumerate() {
        let spec = case.spec();
        let funded_sats = spec.total_collateral_sats();
        let funding_op = BtcOutPoint {
            txid: sha256(format!("rc02-funding-{seed_offset}-{idx}-{}", case.case_id).as_bytes()),
            vout: 0,
        };
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            1,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            long_spk,
            short_spk,
            anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-RC02-IND-{seed_offset:02}-{idx:02}-{}", case.case_id),
            1_803_000_000 + (seed_offset as u64) * 10_000 + (idx as u64) * 60,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .map_err(|e| format!("build independent intent {seed_offset}/{idx}: {e}"))?;
        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [seed_offset.wrapping_add(idx as u8); 32],
        )
        .map_err(|e| format!("cosign independent intent {seed_offset}/{idx}: {e}"))?;
        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-rc02-{seed_offset}-{idx}").as_bytes()),
            )
            .map_err(|e| format!("oracle attest independent {seed_offset}/{idx}: {e}"))?;
        let alloc = compute_net_payout_allocation(
            &spec,
            case.settlement_price_usd,
            case.fee_sats,
            case.anchor_sats,
        )
        .map_err(|e| format!("payout allocation independent {seed_offset}/{idx}: {e}"))?;
        let cid = intent.contract_id();
        let old_state = derive_initial_state_root(&cid, funded_sats);
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            1,
            case.settlement_price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            case.fee_sats,
            case.anchor_sats,
        );
        let old_null = derive_initial_nullifier_root(&intent.genesis_hash);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, 1);
        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            case.anchor_sats,
            &intent.anchor_spk_sha256,
            case.fee_sats,
            case.dispute_csv_blocks,
        );
        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: 1,
            old_seq: 0,
            new_seq: 1,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: funding_op,
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: case.settlement_price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: case.anchor_sats,
            fee_sats: case.fee_sats,
            max_fee_sats: case.max_fee_sats,
            dispute_csv_blocks: case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"pending"),
            oracle_policy_id: pq_quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };
        out.push(ActiveSettlementItem {
            case_id: format!("RC{seed_offset:02}_{}", case.case_id),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        });
    }
    Ok(out)
}

/// Constructs causally chained sequential single-channel settlement items bit-for-bit identical
/// to `LIGHTNINGER-BETA-02`'s `build_sequential_chain` in `shz_rc_qual.rs`.
#[allow(clippy::too_many_arguments)]
fn build_sequential_chain(
    channel_tag: &str,
    base_case: &SyntheticContractCase,
    funding_op: BtcOutPoint,
    steps: usize,
    seed_base: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> Result<Vec<ActiveSettlementItem>, String> {
    let spec = base_case.spec();
    let funded_sats = spec.total_collateral_sats();
    let mut out = Vec::with_capacity(steps);
    let mut running_state: Option<[u8; 32]> = None;
    let mut running_null: Option<[u8; 32]> = None;

    for idx in 0..steps {
        let new_seq = (idx + 1) as u64;
        let old_seq = idx as u64;
        let price_usd = SEQUENTIAL_CHANNEL_PRICES_16[idx % SEQUENTIAL_CHANNEL_PRICES_16.len()];
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            new_seq,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            long_spk,
            short_spk,
            anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-RC02-SEQ-{channel_tag}-S{new_seq:02}"),
            1_804_000_000 + (seed_base as u64) * 5_000 + new_seq * 60,
            base_case.max_fee_sats,
            base_case.anchor_sats,
            base_case.dispute_csv_blocks,
            600,
        )
        .map_err(|e| format!("build sequential intent {channel_tag}/s{new_seq}: {e}"))?;
        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [seed_base.wrapping_add(idx as u8); 32],
        )
        .map_err(|e| format!("cosign sequential intent {channel_tag}/s{new_seq}: {e}"))?;
        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 2, 4],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                price_usd,
                sha256(format!("vwap-rc02-{channel_tag}-s{new_seq}").as_bytes()),
            )
            .map_err(|e| format!("oracle attest sequential {channel_tag}/s{new_seq}: {e}"))?;
        let alloc = compute_net_payout_allocation(
            &spec,
            price_usd,
            base_case.fee_sats,
            base_case.anchor_sats,
        )
        .map_err(|e| format!("payout allocation sequential {channel_tag}/s{new_seq}: {e}"))?;
        let cid = intent.contract_id();
        let old_state =
            running_state.unwrap_or_else(|| derive_initial_state_root(&cid, funded_sats));
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            new_seq,
            price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            base_case.fee_sats,
            base_case.anchor_sats,
        );
        let old_null =
            running_null.unwrap_or_else(|| derive_initial_nullifier_root(&intent.genesis_hash));
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, new_seq);
        running_state = Some(new_state);
        running_null = Some(new_null);

        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            base_case.anchor_sats,
            &intent.anchor_spk_sha256,
            base_case.fee_sats,
            base_case.dispute_csv_blocks,
        );
        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: 1,
            old_seq,
            new_seq,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: funding_op.clone(),
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: base_case.anchor_sats,
            fee_sats: base_case.fee_sats,
            max_fee_sats: base_case.max_fee_sats,
            dispute_csv_blocks: base_case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"pending"),
            oracle_policy_id: pq_quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };
        out.push(ActiveSettlementItem {
            case_id: format!("{channel_tag}_S{new_seq:02}"),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_schedule_requests_for_arm(
    spec: &FrozenFrontierSpec,
    cases16: &[SyntheticContractCase],
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> Result<Vec<SubmitSettlementRequest>, String> {
    if spec.mixed_topology {
        let ind8 = build_independent_items(
            &cases16[..8],
            spec.seed,
            long_pq,
            short_pq,
            pq_quorum,
            long_spk,
            short_spk,
            anchor_spk,
        )?;
        let seq_op = BtcOutPoint {
            txid: sha256(format!("rc02-mixed-seq-{}", spec.seed).as_bytes()),
            vout: 0,
        };
        let seq4 = build_sequential_chain(
            &format!("MIXSEQ{}", spec.seed),
            &cases16[0],
            seq_op,
            4,
            140 + spec.seed * 8,
            long_pq,
            short_pq,
            pq_quorum,
            long_spk,
            short_spk,
            anchor_spk,
        )?;
        let mut reqs = Vec::with_capacity(12);
        for item in &ind8[0..4] {
            reqs.push(SubmitSettlementRequest {
                topology: BatchTopology::IndependentChannels,
                item: item.clone(),
            });
        }
        for item in &seq4[0..4] {
            reqs.push(SubmitSettlementRequest {
                topology: BatchTopology::SequentialSingleChannel,
                item: item.clone(),
            });
        }
        for item in &ind8[4..8] {
            reqs.push(SubmitSettlementRequest {
                topology: BatchTopology::IndependentChannels,
                item: item.clone(),
            });
        }
        Ok(reqs)
    } else {
        let items = build_independent_items(
            &cases16[..spec.offsets_ms.len()],
            spec.seed,
            long_pq,
            short_pq,
            pq_quorum,
            long_spk,
            short_spk,
            anchor_spk,
        )?;
        Ok(items
            .into_iter()
            .map(|item| SubmitSettlementRequest {
                topology: BatchTopology::IndependentChannels,
                item,
            })
            .collect())
    }
}

/// Runs the complete frozen 12-arm `LIGHTNINGER-BETA-02` performance qualification suite on an
/// isolated Bitcoin Core regtest daemon, measuring full-process-tree memory (`service + workers +
/// verifiers + bitcoind`), computing `latency_first` vs `bandwidth_first` head-to-head reductions,
/// diffing against `beta02_frontier_csv`, and exporting `out_csv`.
pub fn run_frozen_beta02_perf_comparison(
    bitcoind_path: &Path,
    worker_bin: &Path,
    verifier_bin: &Path,
    beta02_frontier_csv: &Path,
    work_dir: &Path,
    out_csv: &Path,
) -> Result<FrozenPerfSuiteReceipt, String> {
    if !bitcoind_path.exists() {
        return Err(format!(
            "BITCOIND_NOT_FOUND: '{}'",
            bitcoind_path.display()
        ));
    }
    if !worker_bin.exists() {
        return Err(format!("WORKER_BIN_NOT_FOUND: '{}'", worker_bin.display()));
    }
    if !verifier_bin.exists() {
        return Err(format!(
            "VERIFIER_BIN_NOT_FOUND: '{}'",
            verifier_bin.display()
        ));
    }

    // Fail-fast parse of pinned BETA-02 frontier baseline CSV before booting regtest or provers
    let beta02_rows = parse_beta02_frontier_csv(beta02_frontier_csv)?;
    let frontier_specs = frozen_beta02_frontier_specs();
    for spec in &frontier_specs {
        if !beta02_rows.contains_key(spec.run_id) {
            return Err(format!(
                "MISSING_BETA02_BASELINE_ROW: pinned CSV '{}' lacks required run_id '{}'",
                beta02_frontier_csv.display(),
                spec.run_id
            ));
        }
    }

    fs::create_dir_all(work_dir)
        .map_err(|e| format!("create work_dir '{}': {e}", work_dir.display()))?;
    if let Some(parent) = out_csv.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create out_csv parent '{}': {e}", parent.display()))?;
    }

    let t_all = Instant::now();
    let regtest = OwnedPerfRegtestNode::spawn(bitcoind_path, work_dir)?;
    let bitcoind_pid = regtest.pid();
    let self_pid = std::process::id();

    let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x41; 32])
        .map_err(|e| format!("generate long ML-DSA-44 keypair: {e}"))?;
    let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x42; 32])
        .map_err(|e| format!("generate short ML-DSA-44 keypair: {e}"))?;
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, PqSuite::MlDsa44, 3, 5, 53)
            .map_err(|e| format!("generate 3-of-5 ML-DSA-44 oracle quorum: {e}"))?;
    let (long_spk, _) = p2wsh_single_key_spk(&[0xD1; 32]);
    let (short_spk, _) = p2wsh_single_key_spk(&[0xD2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xD3; 32]);
    let cases16 = fixed_sixteen_independent_channels();

    let mut arms = Vec::with_capacity(frontier_specs.len());

    for spec in &frontier_specs {
        let mut cfg = RcServiceConfig::regtest_preset(spec.profile, "127.0.0.1:0");
        cfg.service_id = format!("beta03-perf-{}", spec.run_id.to_lowercase());
        cfg.independent_workers_p = spec.p_workers;
        cfg.threads_per_worker = spec.threads;
        cfg.max_in_flight_batches = spec.p_workers;
        cfg.allowed_rungs = spec.rungs.clone();
        cfg.max_rss_mib_ceiling = spec.rss_ceiling;
        cfg.max_queue_depth = 32;
        cfg.validate_fail_closed().map_err(|errs| {
            format!(
                "CONFIG_VALIDATION_FAILED on {}: {}",
                spec.run_id,
                errs.join("; ")
            )
        })?;

        let schedule_reqs = build_schedule_requests_for_arm(
            spec,
            &cases16,
            &long_pq,
            &short_pq,
            &pq_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        )?;

        let need_commit_mib: u64 = if spec.profile == OperationalProfile::BandwidthFirst {
            8_800
        } else if spec.p_workers >= 4 {
            5_500
        } else {
            3_000
        };

        let mut arm_result: Option<FrozenPerfArmResult> = None;
        for attempt in 1..=3usize {
            wait_for_commit_headroom_mib(spec.run_id, need_commit_mib);
            let run_dir = work_dir.join(format!("beta03_{}_try{}", spec.run_id, attempt));
            let _ = fs::remove_dir_all(&run_dir);
            let _cleanup_guard = PerArmTempDirGuard::new(run_dir.clone());

            let t_boot = Instant::now();
            let engine = match RcServiceEngine::start(
                cfg.clone(),
                &run_dir,
                worker_bin.to_path_buf(),
                verifier_bin.to_path_buf(),
                Some(regtest.rpc_target.clone()),
                true,
            ) {
                Ok(e) => e,
                Err(err) if attempt < 3 && is_external_oom_abort(&err) => {
                    eprintln!(
                        "    [retry {attempt}/3] {} engine start external OS OOM abort: {err}",
                        spec.run_id
                    );
                    drop(_cleanup_guard);
                    thread::sleep(Duration::from_secs(10));
                    continue;
                }
                Err(err) => {
                    return Err(format!("start RcServiceEngine on {}: {err}", spec.run_id));
                }
            };
            let server = match RcHttpServer::start("127.0.0.1:0", Arc::clone(&engine)) {
                Ok(s) => s,
                Err(e) => {
                    engine.shutdown_gracefully();
                    return Err(format!("start RcHttpServer on {}: {e}", spec.run_id));
                }
            };
            let cold_boot_ms = t_boot.elapsed().as_secs_f64() * 1000.0;
            let addr = server.bound_addr.clone();

            // Background mid-run process-tree sampler: captures peak private commit & RSS during
            // active proving without adding jitter to frozen millisecond arrival offsets.
            let mid_cancel = Arc::new(AtomicBool::new(false));
            let mid_cancel_bg = Arc::clone(&mid_cancel);
            let mid_delay_ms = spec.offsets_ms[spec.offsets_ms.len() / 2].saturating_add(1_500);
            let mid_handle = thread::spawn(move || -> Option<ProcessTreeMemoryProfile> {
                let start = Instant::now();
                while (start.elapsed().as_millis() as u64) < mid_delay_ms {
                    if mid_cancel_bg.load(Ordering::SeqCst) {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                if mid_cancel_bg.load(Ordering::SeqCst) {
                    return None;
                }
                Some(sample_live_process_tree_memory(self_pid, bitcoind_pid))
            });

            let t_run = Instant::now();
            for (idx, req) in schedule_reqs.iter().enumerate() {
                let target_ms = spec.offsets_ms[idx];
                while (t_run.elapsed().as_millis() as u64) < target_ms {
                    thread::sleep(Duration::from_millis(10));
                }
                let body = match serde_json::to_vec(req) {
                    Ok(b) => b,
                    Err(e) => {
                        mid_cancel.store(true, Ordering::SeqCst);
                        let _ = mid_handle.join();
                        server.stop();
                        engine.shutdown_gracefully();
                        return Err(format!("serialize submit req on {}: {e}", spec.run_id));
                    }
                };
                let (code, resp) = match http_request(&addr, "POST", "/submit", Some(&body)) {
                    Ok(r) => r,
                    Err(e) => {
                        mid_cancel.store(true, Ordering::SeqCst);
                        let _ = mid_handle.join();
                        server.stop();
                        engine.shutdown_gracefully();
                        return Err(format!("HTTP POST /submit on {}: {e}", spec.run_id));
                    }
                };
                if code != 202 {
                    mid_cancel.store(true, Ordering::SeqCst);
                    let _ = mid_handle.join();
                    server.stop();
                    engine.shutdown_gracefully();
                    return Err(format!(
                        "SUBMIT_REJECTED on {} idx={idx}: HTTP {code} {resp}",
                        spec.run_id
                    ));
                }
            }

            let drained = engine.wait_until_drained(Duration::from_secs(240));
            let live_wall_secs = t_run.elapsed().as_secs_f64();

            mid_cancel.store(true, Ordering::SeqCst);
            let mid_mem = mid_handle.join().ok().flatten();

            if !drained {
                server.stop();
                engine.shutdown_gracefully();
                return Err(format!(
                    "DRAIN_TIMEOUT on {} after 240s (live_wall_secs={live_wall_secs:.2})",
                    spec.run_id
                ));
            }

            // CRITICAL: Sample full live OS process tree (service + all workers + all verifiers +
            // isolated bitcoind) AFTER draining and BEFORE stopping the server or shutting down
            // workers, then merge with mid-run high-water snapshot.
            let post_drain_mem = sample_live_process_tree_memory(self_pid, bitcoind_pid);
            let full_process_memory = match mid_mem {
                Some(mid) => mid.merge_high_water(&post_drain_mem),
                None => post_drain_mem,
            };

            // Light arms (P <= 2, K = 1) execute live HTTP POST /verify-replay; heavy arms
            // (P >= 4 or BandwidthFirst K = 1/2/4) run post-shutdown cold replay to avoid
            // stacking cold verifier commit atop 4.9-9.0 GiB pre-warmed worker pools.
            let run_live_http_replay =
                spec.profile != OperationalProfile::BandwidthFirst && spec.p_workers <= 2;
            let live_replay_res = if run_live_http_replay {
                match http_request(&addr, "POST", "/verify-replay", Some(b"{}")) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        server.stop();
                        engine.shutdown_gracefully();
                        return Err(format!("HTTP POST /verify-replay on {}: {e}", spec.run_id));
                    }
                }
            } else {
                None
            };

            let pre_shut = engine.status_snapshot(true);
            let engine_reported_peak_rss_mib = pre_shut["performance_live_actual"]
                ["peak_combined_rss_mib"]
                .as_f64()
                .unwrap_or(0.0);
            let wal_ledger = engine.payout_ledger_snapshot();

            server.stop();
            engine.shutdown_gracefully();
            let final_snap = engine.status_snapshot(false);

            let committed_n = final_snap["counters"]["committed_settlements_total"]
                .as_u64()
                .ok_or_else(|| {
                    format!("missing committed_settlements_total on {}", spec.run_id)
                })? as usize;
            if committed_n != schedule_reqs.len() {
                let wal_txt = fs::read_to_string(run_dir.join("wal.jsonl")).unwrap_or_default();
                let external_oom = is_external_oom_abort(&wal_txt);
                eprintln!(
                    "    [diag] {} (attempt {attempt}/3): committed={committed_n} != expected={}, \
                     external_oom={external_oom}, counters={}",
                    spec.run_id,
                    schedule_reqs.len(),
                    final_snap["counters"]
                );
                if external_oom && attempt < 3 {
                    drop(_cleanup_guard);
                    thread::sleep(Duration::from_secs(12));
                    continue;
                }
                return Err(format!(
                    "COMMIT_COUNT_MISMATCH on {}: committed={committed_n} != expected={}",
                    spec.run_id,
                    schedule_reqs.len()
                ));
            }

            if let Some((aud_code, aud_body)) = live_replay_res {
                if aud_code != 200 && is_external_oom_abort(&aud_body) && attempt < 3 {
                    eprintln!(
                        "    [retry {attempt}/3] {} live cold replay external OS OOM: {aud_body}",
                        spec.run_id
                    );
                    drop(_cleanup_guard);
                    thread::sleep(Duration::from_secs(12));
                    continue;
                }
                if aud_code != 200 {
                    return Err(format!(
                        "LIVE_COLD_REPLAY_FAILED on {}: HTTP {aud_code} {aud_body}",
                        spec.run_id
                    ));
                }
                let aud_val: Value = serde_json::from_str(&aud_body)
                    .map_err(|e| format!("parse /verify-replay JSON on {}: {e}", spec.run_id))?;
                if aud_val["all_passed"].as_bool() != Some(true) {
                    return Err(format!(
                        "LIVE_COLD_REPLAY_REJECTED on {}: {aud_val}",
                        spec.run_id
                    ));
                }
            } else {
                let aud_val = match engine.cold_replay_audit(None) {
                    Ok(v) => v,
                    Err(e) if is_external_oom_abort(&e) && attempt < 3 => {
                        eprintln!(
                            "    [retry {attempt}/3] {} post-shutdown cold replay external OS OOM: {e}",
                            spec.run_id
                        );
                        drop(_cleanup_guard);
                        thread::sleep(Duration::from_secs(12));
                        continue;
                    }
                    Err(e) => {
                        return Err(format!("POST_SHUTDOWN_COLD_REPLAY_FAILED on {}: {e}", spec.run_id));
                    }
                };
                if aud_val["all_passed"].as_bool() != Some(true) {
                    return Err(format!(
                        "POST_SHUTDOWN_COLD_REPLAY_REJECTED on {}: {aud_val}",
                        spec.run_id
                    ));
                }
            }

            // Hard zero-runtime-swap invariant
            let swaps = final_snap["runtime_cold_rung_swaps"]
                .as_u64()
                .unwrap_or(u64::MAX);
            if swaps != 0 {
                return Err(format!(
                    "ZERO_SWAP_INVARIANT_VIOLATED on {}: runtime_cold_rung_swaps={swaps}",
                    spec.run_id
                ));
            }

            // Independent receipt-only payout ledger conservation & digest reproducibility check
            let recomputed_ledger = recompute_ledger_from_receipts(&run_dir)
                .map_err(|e| format!("recompute_ledger_from_receipts on {}: {e}", spec.run_id))?;
            if wal_ledger.ledger_digest_sha256 != recomputed_ledger.ledger_digest_sha256 {
                return Err(format!(
                    "PAYOUT_LEDGER_DIGEST_MISMATCH on {}: wal={} != recomputed={}",
                    spec.run_id,
                    wal_ledger.ledger_digest_sha256,
                    recomputed_ledger.ledger_digest_sha256
                ));
            }
            if !recomputed_ledger.conservation_exact {
                return Err(format!(
                    "CONSERVATION_VIOLATED on {}: max_abs_delta={}",
                    spec.run_id, recomputed_ledger.max_abs_conservation_delta_sats
                ));
            }

            let batches_committed = final_snap["counters"]["committed_batches_total"]
                .as_u64()
                .ok_or_else(|| format!("missing committed_batches_total on {}", spec.run_id))?
                as usize;
            let finality_p50_ms = final_snap["performance_live_actual"]["finality_ms"]["p50_ms"]
                .as_f64()
                .ok_or_else(|| format!("missing finality p50_ms on {}", spec.run_id))?;
            let finality_p95_ms = final_snap["performance_live_actual"]["finality_ms"]["p95_ms"]
                .as_f64()
                .ok_or_else(|| format!("missing finality p95_ms on {}", spec.run_id))?;
            let finality_max_ms = final_snap["performance_live_actual"]["finality_ms"]["max_ms"]
                .as_f64()
                .ok_or_else(|| format!("missing finality max_ms on {}", spec.run_id))?;
            let whir_bytes_per_settlement = final_snap["performance_live_actual"]
                ["whir_bytes_per_settlement_mean"]
                .as_f64()
                .ok_or_else(|| {
                    format!("missing whir_bytes_per_settlement_mean on {}", spec.run_id)
                })?;
            let measured_cpu_seconds = final_snap["performance_live_actual"]
                ["cumulative_cpu_seconds"]
                .as_f64()
                .ok_or_else(|| format!("missing cumulative_cpu_seconds on {}", spec.run_id))?;
            let l1_anchors_confirmed = final_snap["counters"]["l1_anchors_confirmed_total"]
                .as_u64()
                .ok_or_else(|| format!("missing l1_anchors_confirmed_total on {}", spec.run_id))?;

            let measured_cpu_hours = measured_cpu_seconds / 3600.0;
            let cpu_hours_per_1k_settlements = (measured_cpu_hours / committed_n as f64) * 1000.0;
            let live_verified_throughput_cps = committed_n as f64 / live_wall_secs;
            let mean_fill = committed_n as f64 / batches_committed.max(1) as f64;
            let total_bytes_per_settlement = whir_bytes_per_settlement + 12_100.0;
            let l1_vbytes_per_settlement =
                (l1_anchors_confirmed as f64 * 173.0) / committed_n as f64;

            eprintln!(
                "    {:22} | {:20} | {:15} | swaps=0 | b={:2} | wall={:5.1}s | cps={:.3} | \
                 p50={:7.1}ms p95={:7.1}ms | {:6.1}KB/s | TreeRSS={:6.1}MiB Commit={:6.1}MiB (w={} v={}) | CPU={:5.1}s",
                spec.run_id,
                spec.workload_label,
                spec.profile.as_str(),
                batches_committed,
                live_wall_secs,
                live_verified_throughput_cps,
                finality_p50_ms,
                finality_p95_ms,
                whir_bytes_per_settlement / 1024.0,
                full_process_memory.full_process_tree_rss_mib,
                full_process_memory.full_process_tree_commit_mib,
                full_process_memory.worker_process_count,
                full_process_memory.verifier_process_count,
                measured_cpu_seconds,
            );

            arm_result = Some(FrozenPerfArmResult {
                run_id: spec.run_id.to_owned(),
                classification: BETA03_PERF_CLASSIFICATION,
                workload_label: spec.workload_label.to_owned(),
                operational_profile: spec.profile.as_str().to_owned(),
                workers_p: spec.p_workers,
                threads_per_worker: spec.threads,
                prewarmed_rungs: spec.rungs.clone(),
                runtime_cold_rung_swaps: swaps,
                settlements: committed_n,
                batches_committed,
                mean_fill,
                cold_boot_ms,
                live_wall_secs,
                live_verified_throughput_cps,
                finality_p50_ms,
                finality_p95_ms,
                finality_max_ms,
                whir_bytes_per_settlement,
                total_bytes_per_settlement,
                l1_anchors_confirmed,
                l1_vbytes_per_settlement,
                engine_reported_peak_rss_mib,
                full_process_memory,
                measured_cpu_seconds,
                measured_cpu_hours,
                cpu_hours_per_1k_settlements,
                payout_ledger_digest_sha256: recomputed_ledger.ledger_digest_sha256,
                conservation_exact: recomputed_ledger.conservation_exact,
                cold_replay_all_passed: true,
                gpu_vram_mib: 0.0,
            });
            break;
        }

        let arm = arm_result
            .ok_or_else(|| format!("frontier arm {} failed after 3 attempts", spec.run_id))?;
        arms.push(arm);
    }

    let verifychain_level4 = regtest.verifychain_level4()?;
    if verifychain_level4 != "true" {
        return Err(format!(
            "VERIFYCHAIN_LEVEL4_FAILED: expected 'true', got '{verifychain_level4}'"
        ));
    }
    let bitcoin_core_version = regtest.core_version.clone();

    let head_to_head_latency_vs_bandwidth = build_head_to_head_rows(&arms);
    let delta_vs_beta02_pinned = build_beta02_deltas(&arms, &beta02_rows)?;

    let csv_out = format_beta03_frontier_csv(&arms);
    fs::write(out_csv, csv_out)
        .map_err(|e| format!("write BETA-03 frontier CSV '{}': {e}", out_csv.display()))?;

    let all_runs_zero_runtime_swap = arms.iter().all(|a| a.runtime_cold_rung_swaps == 0);
    let all_runs_conservation_exact = arms.iter().all(|a| a.conservation_exact);
    let all_runs_cold_replay_passed = arms.iter().all(|a| a.cold_replay_all_passed);

    drop(regtest);

    Ok(FrozenPerfSuiteReceipt {
        schema: BETA03_PERF_SUITE_SCHEMA,
        classification: BETA03_PERF_CLASSIFICATION,
        frozen_workload_source: BETA03_FROZEN_WORKLOAD_SOURCE,
        bitcoin_core_version,
        verifychain_level4,
        all_runs_zero_runtime_swap,
        all_runs_conservation_exact,
        all_runs_cold_replay_passed,
        gpu_vram_used_mib: 0.0,
        total_wall_secs: t_all.elapsed().as_secs_f64(),
        arms,
        head_to_head_latency_vs_bandwidth,
        delta_vs_beta02_pinned,
        pinned_refs: BETA03_PINNED_REFS,
        boundary: Beta03ReleaseBoundary::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_BETA02_CSV: &str = "\
run_id,classification,workload_label,operational_profile,workers_p,threads_per_worker,prewarmed_rungs,runtime_cold_rung_swaps,settlements,batches_committed,mean_fill,cold_boot_ms,live_wall_secs,live_verified_throughput_cps,finality_p50_ms,finality_p95_ms,finality_max_ms,whir_bytes_per_settlement,total_bytes_per_settlement,l1_anchors_confirmed,l1_vbytes_per_settlement,peak_combined_rss_mib,measured_cpu_seconds,measured_cpu_hours,cpu_hours_per_1k_settlements,conservation_exact,cold_replay_passed
LOW_FALLBACK_K1,ACTUAL_LIVE_RC_REGTEST,low_sparse_8tx,fallback_single,1,16,\"1\",0,8,8,1.00,6855.1,45.80,0.1747,6283.0,21240.0,21240.0,1021713.0,1033813.0,8,173.00,1257.3,151.02,0.041949,5.2436,true,true
LOW_LATENCY_P2,ACTUAL_LIVE_RC_REGTEST,low_sparse_8tx,latency_first,2,8,\"1\",0,8,8,1.00,14810.7,29.99,0.2668,5646.0,6486.0,6486.0,1020713.0,1032813.0,8,173.00,2464.1,158.05,0.043902,5.4877,true,true
LOW_BANDWIDTH_K124,ACTUAL_LIVE_RC_REGTEST,low_sparse_8tx,bandwidth_first,1,16,\"1|2|4\",0,8,7,1.14,45662.6,32.49,0.2463,6263.5,11424.0,11424.0,903041.0,915141.0,7,151.38,6131.3,215.34,0.059818,7.4772,true,true
MOD_FALLBACK_K1,ACTUAL_LIVE_RC_REGTEST,moderate_steady_12tx,fallback_single,1,16,\"1\",0,12,12,1.00,7143.5,49.47,0.2425,12310.5,25224.0,25224.0,1020773.0,1032873.0,12,173.00,1267.2,210.48,0.058468,4.8723,true,true
MOD_LATENCY_P2,ACTUAL_LIVE_RC_REGTEST,moderate_steady_12tx,latency_first,2,8,\"1\",0,12,12,1.00,15021.2,42.99,0.2792,13550.5,18720.0,18720.0,1021023.7,1033123.7,12,173.00,2475.2,220.48,0.061246,5.1038,true,true
MOD_BANDWIDTH_K124,ACTUAL_LIVE_RC_REGTEST,moderate_steady_12tx,bandwidth_first,1,16,\"1|2|4\",0,12,5,2.40,53104.3,48.17,0.2491,20261.5,27973.0,27973.0,460189.0,472289.0,5,72.08,8501.0,289.67,0.080464,6.7054,true,true
BURST_FALLBACK_K1,ACTUAL_LIVE_RC_REGTEST,bursty_12tx_8x10cps,fallback_single,1,16,\"1\",0,12,12,1.00,7018.8,56.69,0.2117,24134.5,42633.0,42633.0,1020991.7,1033091.7,12,173.00,1266.7,222.88,0.061910,5.1591,true,true
BURST_LATENCY_P2,ACTUAL_LIVE_RC_REGTEST,bursty_12tx_8x10cps,latency_first,2,8,\"1\",0,12,12,1.00,15401.6,45.21,0.2654,20408.5,32150.0,32150.0,1020519.7,1032619.7,12,173.00,2477.8,223.16,0.061988,5.1657,true,true
BURST_LATENCY_P4,ACTUAL_LIVE_RC_REGTEST,bursty_12tx_8x10cps,latency_first,4,4,\"1\",0,12,12,1.00,31546.4,39.31,0.3053,21200.5,28957.0,28957.0,1021367.7,1033467.7,12,173.00,4900.3,240.19,0.066719,5.5599,true,true
BURST_BANDWIDTH_K124,ACTUAL_LIVE_RC_REGTEST,bursty_12tx_8x10cps,bandwidth_first,1,16,\"1|2|4\",0,12,5,2.40,54746.9,42.54,0.2821,21897.5,31487.0,31487.0,460858.3,472958.3,5,72.08,8496.7,283.31,0.078698,6.5582,true,true
MIXED_LATENCY_P2,ACTUAL_LIVE_RC_REGTEST,mixed_8ind_plus_4seq,latency_first,2,8,\"1\",0,12,12,1.00,15744.2,49.69,0.2415,18805.5,46837.0,46837.0,1021055.7,1033155.7,12,173.00,2479.0,230.44,0.064010,5.3342,true,true
MIXED_BANDWIDTH_K124,ACTUAL_LIVE_RC_REGTEST,mixed_8ind_plus_4seq,bandwidth_first,1,16,\"1|2|4\",0,12,4,3.00,59553.3,43.16,0.2780,23180.5,40611.0,40611.0,382263.7,394363.7,4,57.67,7901.7,294.62,0.081840,6.8200,true,true
";

    fn mock_arm_from_b02(row: &Beta02CsvRow, bitcoind_rss: f64, commit_extra: f64) -> FrozenPerfArmResult {
        let workers_rss = row.peak_combined_rss_mib * 0.90;
        let verifiers_rss = row.peak_combined_rss_mib * 0.08;
        let service_rss = row.peak_combined_rss_mib * 0.02;
        let mem = ProcessTreeMemoryProfile::from_components(
            service_rss,
            service_rss + 12.0,
            workers_rss,
            workers_rss + commit_extra,
            verifiers_rss,
            verifiers_rss + 8.0,
            bitcoind_rss,
            bitcoind_rss + 24.0,
            if row.operational_profile == "bandwidth_first" {
                row.prewarmed_rungs.len()
            } else {
                row.workers_p
            },
            if row.operational_profile == "bandwidth_first" {
                row.prewarmed_rungs.len()
            } else {
                row.workers_p
            },
        );
        FrozenPerfArmResult {
            run_id: row.run_id.clone(),
            classification: BETA03_PERF_CLASSIFICATION,
            workload_label: row.workload_label.clone(),
            operational_profile: row.operational_profile.clone(),
            workers_p: row.workers_p,
            threads_per_worker: row.threads_per_worker,
            prewarmed_rungs: row.prewarmed_rungs.clone(),
            runtime_cold_rung_swaps: 0,
            settlements: row.settlements,
            batches_committed: row.batches_committed,
            mean_fill: row.mean_fill,
            cold_boot_ms: row.cold_boot_ms,
            live_wall_secs: row.live_wall_secs,
            live_verified_throughput_cps: row.live_verified_throughput_cps,
            finality_p50_ms: row.finality_p50_ms,
            finality_p95_ms: row.finality_p95_ms,
            finality_max_ms: row.finality_max_ms,
            whir_bytes_per_settlement: row.whir_bytes_per_settlement,
            total_bytes_per_settlement: row.total_bytes_per_settlement,
            l1_anchors_confirmed: row.l1_anchors_confirmed,
            l1_vbytes_per_settlement: row.l1_vbytes_per_settlement,
            engine_reported_peak_rss_mib: row.peak_combined_rss_mib,
            full_process_memory: mem,
            measured_cpu_seconds: row.measured_cpu_seconds,
            measured_cpu_hours: row.measured_cpu_hours,
            cpu_hours_per_1k_settlements: row.cpu_hours_per_1k_settlements,
            payout_ledger_digest_sha256: "a".repeat(64),
            conservation_exact: true,
            cold_replay_all_passed: true,
            gpu_vram_mib: 0.0,
        }
    }

    #[test]
    fn frozen_beta02_offsets_and_specs_exact_match() {
        assert_eq!(
            frozen_low_offsets_ms(),
            vec![0, 3_500, 7_000, 10_500, 14_000, 17_500, 21_000, 24_500]
        );
        assert_eq!(
            frozen_mod_offsets_ms(),
            vec![
                0, 2_200, 4_400, 6_600, 8_800, 11_000, 13_200, 15_400, 17_600, 19_800, 22_000,
                24_200
            ]
        );
        assert_eq!(
            frozen_burst_offsets_ms(),
            vec![
                0, 3_000, 6_000, 6_100, 6_200, 6_300, 6_400, 6_500, 6_600, 6_700, 11_000, 14_000
            ]
        );
        assert_eq!(
            frozen_mixed_offsets_ms(),
            vec![
                0, 150, 300, 450, 2_500, 2_600, 2_700, 2_800, 5_500, 8_000, 8_100, 8_200
            ]
        );

        let specs = frozen_beta02_frontier_specs();
        assert_eq!(specs.len(), 12);
        let expected_ids = [
            "LOW_FALLBACK_K1",
            "LOW_LATENCY_P2",
            "LOW_BANDWIDTH_K124",
            "MOD_FALLBACK_K1",
            "MOD_LATENCY_P2",
            "MOD_BANDWIDTH_K124",
            "BURST_FALLBACK_K1",
            "BURST_LATENCY_P2",
            "BURST_LATENCY_P4",
            "BURST_BANDWIDTH_K124",
            "MIXED_LATENCY_P2",
            "MIXED_BANDWIDTH_K124",
        ];
        for (idx, (spec, exp_id)) in specs.iter().zip(expected_ids.iter()).enumerate() {
            assert_eq!(spec.run_id, *exp_id);
            assert_eq!(spec.seed, (idx + 1) as u8);
            let mut cfg = RcServiceConfig::regtest_preset(spec.profile, "127.0.0.1:0");
            cfg.independent_workers_p = spec.p_workers;
            cfg.threads_per_worker = spec.threads;
            cfg.max_in_flight_batches = spec.p_workers;
            cfg.allowed_rungs = spec.rungs.clone();
            cfg.max_rss_mib_ceiling = spec.rss_ceiling;
            cfg.max_queue_depth = 32;
            assert!(
                cfg.validate_fail_closed().is_ok(),
                "frozen arm {} failed config validation",
                spec.run_id
            );
        }
        assert!(specs[10].mixed_topology);
        assert!(specs[11].mixed_topology);
        assert!(specs[..10].iter().all(|s| !s.mixed_topology));
        assert_eq!(fixed_sixteen_independent_channels().len(), 16);
    }

    #[test]
    fn parse_beta02_frontier_csv_parses_pinned_rows_and_fails_closed() {
        let parsed = parse_beta02_frontier_csv_str(SAMPLE_BETA02_CSV).unwrap();
        assert_eq!(parsed.len(), 12);

        let low_fb = &parsed["LOW_FALLBACK_K1"];
        assert_eq!(low_fb.prewarmed_rungs, vec![1]);
        assert_eq!(low_fb.settlements, 8);
        assert!((low_fb.finality_p50_ms - 6283.0).abs() < 1e-6);

        let burst_p4 = &parsed["BURST_LATENCY_P4"];
        assert_eq!(burst_p4.workers_p, 4);
        assert_eq!(burst_p4.threads_per_worker, 4);
        assert!((burst_p4.live_verified_throughput_cps - 0.3053).abs() < 1e-6);
        assert!((burst_p4.peak_combined_rss_mib - 4900.3).abs() < 1e-6);

        let mixed_bw = &parsed["MIXED_BANDWIDTH_K124"];
        assert_eq!(mixed_bw.prewarmed_rungs, vec![1, 2, 4]);
        assert_eq!(mixed_bw.l1_anchors_confirmed, 4);
        assert_eq!(mixed_bw.runtime_cold_rung_swaps, 0);
        assert!(mixed_bw.conservation_exact);
        assert!(mixed_bw.cold_replay_passed);

        // Verify the committed repository BETA-02 receipt file parses cleanly
        let repo_csv = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../lightninger_beta_02/receipts/rc02_live_frontier.csv");
        let repo_rows = parse_beta02_frontier_csv(&repo_csv).unwrap();
        assert_eq!(repo_rows.len(), 12);
        for spec in frozen_beta02_frontier_specs() {
            let r = &repo_rows[spec.run_id];
            assert_eq!(r.runtime_cold_rung_swaps, 0);
            assert!(r.conservation_exact);
            assert!(r.cold_replay_passed);
        }

        // Fail-closed negative cases
        assert!(parse_beta02_frontier_csv_str("").is_err());
        assert!(parse_beta02_frontier_csv_str("bad_header,x\n1,2\n").is_err());
        assert!(
            parse_beta02_frontier_csv_str(
                "run_id,classification,workload_label,operational_profile,workers_p,threads_per_worker,prewarmed_rungs,runtime_cold_rung_swaps,settlements,batches_committed,mean_fill,cold_boot_ms,live_wall_secs,live_verified_throughput_cps,finality_p50_ms,finality_p95_ms,finality_max_ms,whir_bytes_per_settlement,total_bytes_per_settlement,l1_anchors_confirmed,l1_vbytes_per_settlement,peak_combined_rss_mib,measured_cpu_seconds,measured_cpu_hours,cpu_hours_per_1k_settlements,conservation_exact,cold_replay_passed\nTRUNCATED,ONLY,THREE\n"
            )
            .is_err()
        );
        // Duplicate run_id must fail closed
        let dup = format!(
            "{SAMPLE_BETA02_CSV}LOW_FALLBACK_K1,ACTUAL_LIVE_RC_REGTEST,low_sparse_8tx,fallback_single,1,16,\"1\",0,8,8,1.00,6855.1,45.80,0.1747,6283.0,21240.0,21240.0,1021713.0,1033813.0,8,173.00,1257.3,151.02,0.041949,5.2436,true,true\n"
        );
        assert!(parse_beta02_frontier_csv_str(&dup).is_err());
    }

    #[test]
    fn head_to_head_reduction_math_beta02_delta_and_csv_export() {
        let b02 = parse_beta02_frontier_csv_str(SAMPLE_BETA02_CSV).unwrap();
        let specs = frozen_beta02_frontier_specs();
        let arms: Vec<FrozenPerfArmResult> = specs
            .iter()
            .map(|s| mock_arm_from_b02(&b02[s.run_id], 85.0, 220.0))
            .collect();

        let h2h = build_head_to_head_rows(&arms);
        assert_eq!(h2h.len(), 5);
        assert_eq!(h2h[0].workload_label, "low_sparse_8tx");
        assert_eq!(h2h[1].workload_label, "moderate_steady_12tx");
        assert_eq!(h2h[2].workload_label, "bursty_12tx_8x10cps");
        assert_eq!(h2h[2].latency_first_run_id, "BURST_LATENCY_P2");
        assert_eq!(h2h[3].workload_label, "bursty_12tx_8x10cps");
        assert_eq!(h2h[3].latency_first_run_id, "BURST_LATENCY_P4");
        assert_eq!(h2h[4].workload_label, "mixed_8ind_plus_4seq");

        // Verify exact reduction math on mixed workload (1021055.7 / 382263.7, 12 / 4 = 3.0x)
        let mixed = &h2h[4];
        assert!((mixed.latency_whir_kb - (1021055.7 / 1024.0)).abs() < 1e-6);
        assert!((mixed.bandwidth_whir_kb - (382263.7 / 1024.0)).abs() < 1e-6);
        assert!((mixed.whir_bandwidth_reduction_x - (1021055.7 / 382263.7)).abs() < 1e-6);
        assert!((mixed.l1_anchor_reduction_x - 3.0).abs() < 1e-6);
        assert!(mixed.bandwidth_full_tree_rss_mib > mixed.latency_full_tree_rss_mib);
        assert!(mixed.bandwidth_full_tree_commit_mib > mixed.bandwidth_full_tree_rss_mib);

        // Verify exact delta building & fail-closed missing baseline error
        let deltas = build_beta02_deltas(&arms, &b02).unwrap();
        assert_eq!(deltas.len(), 12);
        assert!((deltas[0].beta03_full_tree_rss_mib - (deltas[0].beta02_peak_rss_mib + 85.0)).abs() < 1e-6);
        let mut missing_b02 = b02.clone();
        missing_b02.remove("BURST_LATENCY_P4");
        assert!(build_beta02_deltas(&arms, &missing_b02).is_err());

        // Verify exported CSV header carries all required full-process-tree columns
        let csv = format_beta03_frontier_csv(&arms);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 13);
        let header = lines[0];
        assert!(!header.contains(' '), "CSV header should not contain spaces");
        assert_eq!(header.split(',').count(), 41);
        assert_eq!(lines[1].split(',').count(), 41);
        for col in [
            "service_rss_mib",
            "workers_rss_mib",
            "verifiers_rss_mib",
            "bitcoind_rss_mib",
            "full_process_tree_rss_mib",
            "full_process_tree_commit_mib",
        ] {
            assert!(header.contains(col), "CSV header missing required column '{col}'");
        }
    }

    #[test]
    fn process_tree_memory_profile_summation_invariants_and_parser() {
        // Simulate BandwidthFirst K=1/2/4 process tree:
        // self (PID 1000), bitcoind child (PID 1001), 3 workers, 3 verifiers, plus an unrelated
        // bitcoin-cli child (PID 1099) and a duplicate PID line.
        let sample_stdout = "\
1000,500,shz-beta03.exe,42.500,55.250,68.000
1001,1000,bitcoind.exe,78.000,84.500,112.250
1010,1000,shz-batch01-worker.exe,1100.000,1240.000,1410.000
1011,1000,shz-batch01-worker.exe,2250.000,2430.000,2720.000
1012,1000,shz-batch01-worker.exe,4600.000,4830.000,5310.000
1012,1000,shz-batch01-worker.exe,4600.000,4830.000,5310.000
1020,1000,shz-batch01-verifier.exe,28.000,32.500,44.000
1021,1000,shz-batch01-verifier.exe,30.000,34.500,48.000
1022,1000,shz-batch01-verifier.exe,33.000,38.000,52.000
1099,1000,bitcoin-cli.exe,12.000,14.000,16.000
";
        let rows = parse_process_tree_output_lines(sample_stdout);
        assert_eq!(rows.len(), 10);

        let prof = aggregate_process_tree_samples(1000, 1001, &rows);
        assert_eq!(prof.worker_process_count, 3);
        assert_eq!(prof.verifier_process_count, 3);
        assert!((prof.service_peak_rss_mib - 55.25).abs() < 1e-6);
        assert!((prof.service_private_commit_mib - 68.0).abs() < 1e-6);
        assert!((prof.bitcoind_rss_mib - 84.5).abs() < 1e-6);
        assert!((prof.bitcoind_private_commit_mib - 112.25).abs() < 1e-6);
        assert!((prof.workers_combined_rss_mib - 8500.0).abs() < 1e-6);
        assert!((prof.workers_combined_commit_mib - 9440.0).abs() < 1e-6);
        assert!((prof.verifiers_combined_rss_mib - 105.0).abs() < 1e-6);
        assert!((prof.verifiers_combined_commit_mib - 144.0).abs() < 1e-6);
        assert!((prof.full_process_tree_rss_mib - 8744.75).abs() < 1e-6);
        assert!((prof.full_process_tree_commit_mib - 9764.25).abs() < 1e-6);
        assert!(prof.summation_invariant_holds());

        // High-water merge preserves exact additive totals when mid-run commit spikes
        let mid_spike = ProcessTreeMemoryProfile::from_components(
            50.0, 72.0, 8400.0, 9950.0, 100.0, 150.0, 80.0, 110.0, 3, 3,
        );
        let merged = mid_spike.merge_high_water(&prof);
        assert!(merged.summation_invariant_holds());
        assert!((merged.workers_combined_rss_mib - 8500.0).abs() < 1e-6);
        assert!((merged.workers_combined_commit_mib - 9950.0).abs() < 1e-6);
        assert!((merged.full_process_tree_rss_mib - 8744.75).abs() < 1e-6);
        assert!((merged.full_process_tree_commit_mib - (72.0 + 9950.0 + 150.0 + 112.25)).abs() < 1e-6);

        // Tampered total must fail summation invariant check
        let mut tampered = merged;
        tampered.full_process_tree_commit_mib += 1.0;
        assert!(!tampered.summation_invariant_holds());
    }

    #[test]
    fn external_oom_classifier_is_strict() {
        assert!(is_external_oom_abort("EOF while parsing a value at line 1 column 0"));
        assert!(is_external_oom_abort("fatal runtime error: out of memory"));
        assert!(is_external_oom_abort("The paging file is too small (os error 1455)"));
        assert!(!is_external_oom_abort("VK_PIN_MISMATCH K=4"));
        assert!(!is_external_oom_abort("ATOMIC_VERIFY_REJECT: invalid WHIR proof"));
        assert!(!is_external_oom_abort("ZERO_SWAP_RSS_EXCEEDED"));
    }
}
