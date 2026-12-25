//! Deployment qualification, fail-closed sponsor configuration validation, preflight checks,
//! live health SLO evaluation, historical BETA-02 manifest integrity auditing, and independent
//! release-gate verification for `LIGHTNINGER-BETA-03`.
//!
//! Enforces:
//! - Preserved strict WHIR soundness (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`) and exact
//!   pinned `WHIR-BATCH-01` VK SHA-256 digests for every allowed rung.
//! - Preserved `ML-DSA-44` + `3-of-5` PQ oracle authorization and zero-swap RSS admission gates
//!   (`runtime_cold_rung_swaps == 0`).
//! - Synthetic/test balances only (`synthetic_balances_only == true`), loopback-only control API
//!   binding (`CLS-07`), and explicit Testnet4 operator-approval broadcast locking
//!   (`operator_approval_required == true`, `operator_approval_token == None`,
//!   `dispute_csv_blocks >= 36`, `network_gate_status == "LOCKED_PENDING_OPERATOR_APPROVAL"`).
//! - Non-custodial trust boundary (`custody_authorized = false`, `mainnet_allowed = false`,
//!   `stock_consensus_verifies_whir_proof = false`, `real_value_use_authorized = false`,
//!   `testnet4_broadcast_locked = true`).

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use shz_beta_02_rc::{
    assurance::{audit_binary_zero_cuda, expected_pinned_vk_sha256},
    config::RcServiceConfig,
    http_api::http_request,
    profiles::OperationalProfile,
};

use crate::{
    BETA03_PINNED_REFS, Beta03PinnedRefs, Beta03ReleaseBoundary, query_host_memory_headroom_mib,
};

pub const BETA03_DEPLOY_CONFIG_SCHEMA: &str = "lightninger-beta-03/deployment-config/v1";
pub const BETA03_PREFLIGHT_SCHEMA: &str = "lightninger-beta-03/preflight-report/v1";
pub const BETA03_RELEASE_GATE_SCHEMA: &str = "lightninger-beta-03/release-gate-report/v1";
pub const BETA02_ARTIFACT_MANIFEST_REL: &str =
    "research/lightninger_beta_02/receipts/ARTIFACT_MANIFEST.json";

const SPONSOR_CONFIG_SPECS: [(&str, &str, OperationalProfile, u32); 4] = [
    (
        "regtest.sponsor_latency_first.json",
        "regtest",
        OperationalProfile::LatencyFirst,
        6,
    ),
    (
        "regtest.sponsor_bandwidth_first.json",
        "regtest",
        OperationalProfile::BandwidthFirst,
        6,
    ),
    (
        "testnet4.sponsor_latency_first.json",
        "testnet4",
        OperationalProfile::LatencyFirst,
        36,
    ),
    (
        "testnet4.sponsor_bandwidth_first.json",
        "testnet4",
        OperationalProfile::BandwidthFirst,
        36,
    ),
];

/// Health & operational SLO thresholds enforced by sponsor deployment monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSloTargets {
    pub max_queue_saturation_pct: f64,
    pub max_rss_mib_ceiling: u64,
    pub require_zero_cold_swaps: bool,
    pub require_conservation_exact: bool,
}

/// Fail-closed sponsor deployment wrapper around pinned `BETA-02` `RcServiceConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SponsorDeploymentConfig {
    pub schema: String,
    pub sponsor_profile_tag: String,
    pub synthetic_balances_only: bool,
    pub max_demo_channels: usize,
    pub dispute_csv_blocks: u32,
    pub operator_approval_required: bool,
    pub operator_approval_token: Option<String>,
    pub network_gate_status: String,
    pub health_slo: HealthSloTargets,
    pub service_config: RcServiceConfig,
}

impl SponsorDeploymentConfig {
    /// Reads and parses a `SponsorDeploymentConfig` JSON file without exposing local directory paths.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("<sponsor-config>");
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("READ_CONFIG_FAILED ({label}): {}", e.kind()))?;
        let trimmed = raw.trim_start_matches('\u{feff}');
        serde_json::from_str(trimmed)
            .map_err(|e| format!("PARSE_CONFIG_FAILED ({label}): {e}"))
    }

    /// Strict fail-closed validation of both BETA-03 sponsor deployment gates and the inner
    /// BETA-02 `RcServiceConfig`. Refuses ANY policy, soundness, RSS, VK-pin, or network-gate
    /// relaxation.
    pub fn validate_fail_closed(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();

        if self.schema != BETA03_DEPLOY_CONFIG_SCHEMA {
            errs.push(format!(
                "INVALID_DEPLOY_SCHEMA: unexpected schema '{}' (expected '{}')",
                self.schema, BETA03_DEPLOY_CONFIG_SCHEMA
            ));
        }

        if self.sponsor_profile_tag.trim().is_empty() {
            errs.push("EMPTY_SPONSOR_PROFILE_TAG: sponsor_profile_tag must be non-empty".into());
        }

        if let Err(inner) = self.service_config.validate_fail_closed() {
            errs.extend(inner);
        }

        // Enforce exact pinned WHIR-BATCH-01 VK SHA-256 digests (not merely 64-hex syntax).
        for &k in &self.service_config.allowed_rungs {
            if let Some(expected) = expected_pinned_vk_sha256(k) {
                let actual = self.service_config.pinned_vk_sha256_by_k.get(&k.to_string());
                if !actual.is_some_and(|v| v.eq_ignore_ascii_case(expected)) {
                    errs.push(format!(
                        "VK_PIN_MISMATCH: rung K={k} pinned VK digest does not match WHIR-BATCH-01 r1_f6_4_p16 pin"
                    ));
                }
            }
        }

        // Non-custodial / synthetic balance & operator approval hard locks
        if !self.synthetic_balances_only {
            errs.push(
                "REAL_VALUE_PROHIBITED: synthetic_balances_only must be true in LIGHTNINGER-BETA-03"
                    .into(),
            );
        }
        if self.max_demo_channels == 0 || self.max_demo_channels > 64 {
            errs.push(format!(
                "INVALID_MAX_DEMO_CHANNELS: max_demo_channels={} must be in 1..=64",
                self.max_demo_channels
            ));
        }
        if !self.operator_approval_required {
            errs.push(
                "OPERATOR_APPROVAL_GATE_DISABLED: operator_approval_required must be true".into(),
            );
        }
        if self.operator_approval_token.is_some() {
            errs.push(
                "OPERATOR_APPROVAL_TOKEN_LOCKED: operator_approval_token must remain null pending separate human approval"
                    .into(),
            );
        }

        // Loopback-only binding mitigates CLS-07 plaintext HTTP/1.1 exposure off-host.
        if !is_loopback_listen_addr(&self.service_config.listen_addr) {
            errs.push(format!(
                "NON_LOOPBACK_LISTEN_ADDR: listen_addr='{}' must bind loopback (127.0.0.1 / localhost / [::1])",
                self.service_config.listen_addr
            ));
        }

        // Network-specific dispute CSV and broadcast gate checks
        match self.service_config.network.as_str() {
            "regtest" => {
                if self.dispute_csv_blocks < 6 || self.dispute_csv_blocks > 144 {
                    errs.push(format!(
                        "INVALID_REGTEST_CSV: dispute_csv_blocks={} must be in 6..=144 for regtest",
                        self.dispute_csv_blocks
                    ));
                }
                if self.network_gate_status != "REGTEST_LOCAL_ISOLATED" {
                    errs.push(format!(
                        "INVALID_REGTEST_GATE_STATUS: '{}' (expected 'REGTEST_LOCAL_ISOLATED')",
                        self.network_gate_status
                    ));
                }
            }
            "testnet4" => {
                if self.dispute_csv_blocks < 36 {
                    errs.push(format!(
                        "TESTNET4_CSV_TOO_SHORT: dispute_csv_blocks={} < 36 minimum required on Testnet4",
                        self.dispute_csv_blocks
                    ));
                }
                if self.network_gate_status != "LOCKED_PENDING_OPERATOR_APPROVAL" {
                    errs.push(format!(
                        "TESTNET4_GATE_NOT_LOCKED: network_gate_status='{}' (expected 'LOCKED_PENDING_OPERATOR_APPROVAL')",
                        self.network_gate_status
                    ));
                }
                if self.service_config.max_settlement_value_sats > 5_000_000 {
                    errs.push(format!(
                        "TESTNET4_VALUE_CAP_EXCEEDED: max_settlement_value_sats={} exceeds 5_000_000 sat Testnet4 cap",
                        self.service_config.max_settlement_value_sats
                    ));
                }
                if self.service_config.max_fee_sats > 10_000 {
                    errs.push(format!(
                        "TESTNET4_FEE_CAP_EXCEEDED: max_fee_sats={} exceeds 10_000 sat Testnet4 cap",
                        self.service_config.max_fee_sats
                    ));
                }
            }
            _ => {
                // Already flagged as FORBIDDEN_NETWORK by service_config.validate_fail_closed().
                if self.network_gate_status != "BLOCKED" {
                    errs.push(format!(
                        "FORBIDDEN_NETWORK_GATE: unsupported network '{}'",
                        self.service_config.network
                    ));
                }
            }
        }

        // Health SLO guardrails
        if !self.health_slo.max_queue_saturation_pct.is_finite()
            || self.health_slo.max_queue_saturation_pct <= 0.0
            || self.health_slo.max_queue_saturation_pct > 100.0
        {
            errs.push(format!(
                "INVALID_SLO_QUEUE_SATURATION: max_queue_saturation_pct={} must be in (0, 100]",
                self.health_slo.max_queue_saturation_pct
            ));
        }
        let prewarm_rss = self.service_config.prewarm_rss_mib();
        if self.health_slo.max_rss_mib_ceiling < prewarm_rss
            || self.health_slo.max_rss_mib_ceiling > self.service_config.max_rss_mib_ceiling
        {
            errs.push(format!(
                "INVALID_SLO_RSS_CEILING: health_slo.max_rss_mib_ceiling={} must lie within prewarm ({prewarm_rss})..=service ceiling ({})",
                self.health_slo.max_rss_mib_ceiling, self.service_config.max_rss_mib_ceiling
            ));
        }
        if !self.health_slo.require_zero_cold_swaps {
            errs.push(
                "SLO_ZERO_SWAP_DISABLED: health_slo.require_zero_cold_swaps must be true".into(),
            );
        }
        if !self.health_slo.require_conservation_exact {
            errs.push(
                "SLO_CONSERVATION_DISABLED: health_slo.require_conservation_exact must be true"
                    .into(),
            );
        }

        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Individual check result recorded in preflight and release-gate reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCheckItem {
    pub id: String,
    pub category: String,
    pub passed: bool,
    pub detail: String,
}

/// SHA-256 digest & zero-CUDA binary import audit record for a release executable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryDigestAudit {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    pub cuda_dll_matches: usize,
    pub zero_cuda_verified: bool,
}

/// Complete deployment preflight report for `LIGHTNINGER-BETA-03`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub schema: &'static str,
    pub all_passed: bool,
    pub host_free_ram_mib: Option<u64>,
    pub host_free_commit_mib: Option<u64>,
    pub bitcoind_version: Option<String>,
    pub binary_audits: Vec<BinaryDigestAudit>,
    pub checks: Vec<PreflightCheckItem>,
    pub pinned_refs: Beta03PinnedRefs,
    pub boundary: Beta03ReleaseBoundary,
}

/// Live health snapshot produced by scraping `/health`, `/status?resources=1`, and `/ledger`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub healthy: bool,
    pub addr: String,
    pub profile: String,
    pub network: String,
    pub queue_saturation_pct: f64,
    pub peak_rss_mib: f64,
    pub runtime_cold_rung_swaps: u64,
    pub conservation_exact: bool,
    pub custody_authorized: bool,
    pub violations: Vec<String>,
}

/// Independent end-to-end release-gate audit report for `LIGHTNINGER-BETA-03`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseGateReport {
    pub schema: &'static str,
    pub all_gates_passed: bool,
    pub historical_beta02_files_verified: usize,
    pub binary_audits: Vec<BinaryDigestAudit>,
    pub testnet4_service_gate_exits: Vec<(String, i32)>,
    pub gates: Vec<PreflightCheckItem>,
    pub pinned_refs: Beta03PinnedRefs,
    pub boundary: Beta03ReleaseBoundary,
}

fn is_loopback_listen_addr(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:")
        || addr.starts_with("localhost:")
        || addr.starts_with("[::1]:")
}

fn sanitize_check_id(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Computes exact byte size, SHA-256 hex digest, and pure-Rust CUDA DLL scan count for a release
/// binary via `shz_beta_02_rc::assurance::audit_binary_zero_cuda`.
pub fn audit_release_binary(name: &str, path: &Path) -> Result<BinaryDigestAudit, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("READ_BINARY_FAILED ({name}): {}", e.kind()))?;
    let bytes = raw.len() as u64;
    if bytes == 0 {
        return Err(format!("EMPTY_BINARY ({name}): 0 bytes"));
    }
    let sha256 = hex::encode(Sha256::digest(&raw));
    let cuda_dll_matches = audit_binary_zero_cuda(path)
        .map_err(|_| format!("CUDA_AUDIT_READ_FAILED ({name})"))?;
    Ok(BinaryDigestAudit {
        name: name.to_owned(),
        bytes,
        sha256,
        cuda_dll_matches,
        zero_cuda_verified: cuda_dll_matches == 0,
    })
}

/// Reads an `ARTIFACT_MANIFEST.json` file (e.g. `research/lightninger_beta_02/receipts/ARTIFACT_MANIFEST.json`),
/// recomputes SHA-256 and exact byte size for EVERY listed artifact, and fails closed on ANY
/// missing file, path traversal, byte mismatch, digest mismatch, or boundary-flag drift.
pub fn verify_historical_manifest(
    repo_root: &Path,
    manifest_rel_path: &str,
) -> Result<usize, String> {
    if manifest_rel_path.is_empty()
        || manifest_rel_path.contains("..")
        || Path::new(manifest_rel_path).is_absolute()
    {
        return Err("INVALID_MANIFEST_PATH: manifest path must be a safe repo-relative path".into());
    }

    let manifest_path = repo_root.join(manifest_rel_path);
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("READ_MANIFEST_FAILED ({manifest_rel_path}): {}", e.kind()))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let manifest: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("PARSE_MANIFEST_FAILED ({manifest_rel_path}): {e}"))?;

    if manifest.get("custody_authorized").and_then(Value::as_bool) == Some(true) {
        return Err("MANIFEST_BOUNDARY_VIOLATION: custody_authorized=true".into());
    }
    if manifest.get("mainnet_allowed").and_then(Value::as_bool) == Some(true) {
        return Err("MANIFEST_BOUNDARY_VIOLATION: mainnet_allowed=true".into());
    }

    let artifacts = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("INVALID_MANIFEST ({manifest_rel_path}): missing artifacts array"))?;
    if artifacts.is_empty() {
        return Err(format!(
            "EMPTY_MANIFEST ({manifest_rel_path}): artifacts array is empty"
        ));
    }

    let mut verified_count = 0usize;
    let mut sum_bytes = 0u64;

    for (idx, entry) in artifacts.iter().enumerate() {
        let rel_path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("MANIFEST_ENTRY_{idx}_MISSING_PATH"))?;
        if rel_path.is_empty() || rel_path.contains("..") || Path::new(rel_path).is_absolute() {
            return Err(format!(
                "MANIFEST_PATH_TRAVERSAL: unsafe artifact path '{rel_path}'"
            ));
        }

        let expected_bytes = entry
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("MANIFEST_ENTRY_MISSING_BYTES: '{rel_path}'"))?;
        let expected_sha256 = entry
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("MANIFEST_ENTRY_MISSING_SHA256: '{rel_path}'"))?;
        if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "MANIFEST_INVALID_SHA256_FORMAT: '{rel_path}' expected 64-hex digest"
            ));
        }

        let artifact_path = repo_root.join(rel_path);
        let content = fs::read(&artifact_path)
            .map_err(|e| format!("MISSING_HISTORICAL_ARTIFACT ({rel_path}): {}", e.kind()))?;
        let actual_bytes = content.len() as u64;
        if actual_bytes != expected_bytes {
            return Err(format!(
                "HISTORICAL_BYTES_MISMATCH ({rel_path}): actual={actual_bytes} != expected={expected_bytes}"
            ));
        }

        let actual_sha256 = hex::encode(Sha256::digest(&content));
        if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
            return Err(format!(
                "HISTORICAL_SHA256_MISMATCH ({rel_path}): actual={actual_sha256} != expected={expected_sha256}"
            ));
        }

        sum_bytes = sum_bytes.saturating_add(actual_bytes);
        verified_count += 1;
    }

    if let Some(expected_total) = manifest.get("total_bytes").and_then(Value::as_u64)
        && sum_bytes != expected_total
    {
        return Err(format!(
            "MANIFEST_TOTAL_BYTES_MISMATCH: sum={sum_bytes} != total_bytes={expected_total}"
        ));
    }

    Ok(verified_count)
}

fn baseline_sponsor_config(network: &str, profile: OperationalProfile) -> SponsorDeploymentConfig {
    let (service_config, dispute_csv_blocks, network_gate_status) = if network == "testnet4" {
        let port = match profile {
            OperationalProfile::LatencyFirst => "127.0.0.1:18451",
            OperationalProfile::BandwidthFirst => "127.0.0.1:18452",
            OperationalProfile::FallbackSingle => "127.0.0.1:18453",
        };
        (
            RcServiceConfig::testnet4_preset(profile, port),
            36,
            "LOCKED_PENDING_OPERATOR_APPROVAL".to_owned(),
        )
    } else {
        let port = match profile {
            OperationalProfile::LatencyFirst => "127.0.0.1:18449",
            OperationalProfile::BandwidthFirst => "127.0.0.1:18450",
            OperationalProfile::FallbackSingle => "127.0.0.1:18448",
        };
        (
            RcServiceConfig::regtest_preset(profile, port),
            6,
            "REGTEST_LOCAL_ISOLATED".to_owned(),
        )
    };

    let rss_ceiling = service_config.max_rss_mib_ceiling;
    SponsorDeploymentConfig {
        schema: BETA03_DEPLOY_CONFIG_SCHEMA.to_owned(),
        sponsor_profile_tag: format!("sponsor-beta03-{network}-{}", profile.as_str()),
        synthetic_balances_only: true,
        max_demo_channels: 16,
        dispute_csv_blocks,
        operator_approval_required: true,
        operator_approval_token: None,
        network_gate_status,
        health_slo: HealthSloTargets {
            max_queue_saturation_pct: 80.0,
            max_rss_mib_ceiling: rss_ceiling,
            require_zero_cold_swaps: true,
            require_conservation_exact: true,
        },
        service_config,
    }
}

fn run_hostile_config_checks() -> Vec<PreflightCheckItem> {
    let mut checks = Vec::new();

    // 1. Mainnet rejected
    let mut mainnet = baseline_sponsor_config("regtest", OperationalProfile::LatencyFirst);
    mainnet.service_config.network = "mainnet".to_owned();
    let mainnet_ok = matches!(
        mainnet.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("FORBIDDEN_NETWORK"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_MAINNET_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: mainnet_ok,
        detail: if mainnet_ok {
            "mainnet rejected fail-closed with FORBIDDEN_NETWORK".into()
        } else {
            "FAILURE: mainnet config was not rejected with FORBIDDEN_NETWORK".into()
        },
    });

    // 2. Testnet4 broadcast enabled rejected
    let mut t4_bcast = baseline_sponsor_config("testnet4", OperationalProfile::BandwidthFirst);
    t4_bcast.service_config.testnet4_broadcast_enabled = true;
    let bcast_ok = matches!(
        t4_bcast.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("TESTNET4_BROADCAST_LOCKED"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_TESTNET4_BROADCAST_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: bcast_ok,
        detail: if bcast_ok {
            "testnet4_broadcast_enabled=true rejected fail-closed with TESTNET4_BROADCAST_LOCKED"
                .into()
        } else {
            "FAILURE: testnet4_broadcast_enabled=true was not rejected".into()
        },
    });

    // 3. Relaxed WHIR soundness (r2_f6_4_p24) rejected
    let mut relaxed = baseline_sponsor_config("regtest", OperationalProfile::BandwidthFirst);
    relaxed.service_config.whir_profile_id = "r2_f6_4_p24".to_owned();
    let relaxed_ok = matches!(
        relaxed.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("SOUNDNESS_RELAXATION_BLOCKED"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_RELAXED_WHIR_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: relaxed_ok,
        detail: if relaxed_ok {
            "whir_profile_id='r2_f6_4_p24' rejected fail-closed with SOUNDNESS_RELAXATION_BLOCKED"
                .into()
        } else {
            "FAILURE: relaxed WHIR profile r2_f6_4_p24 was not rejected".into()
        },
    });

    // 4. K=8 zero-swap RSS overflow rejected
    let mut k8_rss = baseline_sponsor_config("regtest", OperationalProfile::BandwidthFirst);
    k8_rss.service_config.allowed_rungs = vec![1, 2, 4, 8];
    let k8_ok = matches!(
        k8_rss.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("ZERO_SWAP_RSS_EXCEEDED"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_K8_ZERO_SWAP_RSS_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: k8_ok,
        detail: if k8_ok {
            "allowed_rungs=[1,2,4,8] under 10240 MiB rejected fail-closed with ZERO_SWAP_RSS_EXCEEDED"
                .into()
        } else {
            "FAILURE: K=8 zero-swap RSS overflow was not rejected".into()
        },
    });

    // 5. synthetic_balances_only = false rejected
    let mut real_val = baseline_sponsor_config("testnet4", OperationalProfile::LatencyFirst);
    real_val.synthetic_balances_only = false;
    let synth_ok = matches!(
        real_val.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("REAL_VALUE_PROHIBITED"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_REAL_VALUE_SYNTHETIC_FALSE_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: synth_ok,
        detail: if synth_ok {
            "synthetic_balances_only=false rejected fail-closed with REAL_VALUE_PROHIBITED".into()
        } else {
            "FAILURE: synthetic_balances_only=false was not rejected".into()
        },
    });

    // 6. Testnet4 dispute_csv_blocks < 36 rejected
    let mut short_csv = baseline_sponsor_config("testnet4", OperationalProfile::LatencyFirst);
    short_csv.dispute_csv_blocks = 6;
    let csv_ok = matches!(
        short_csv.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("TESTNET4_CSV_TOO_SHORT"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_TESTNET4_SHORT_CSV_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: csv_ok,
        detail: if csv_ok {
            "testnet4 dispute_csv_blocks=6 rejected fail-closed with TESTNET4_CSV_TOO_SHORT".into()
        } else {
            "FAILURE: testnet4 dispute_csv_blocks < 36 was not rejected".into()
        },
    });

    // 7. Operator approval token spoof rejected
    let mut spoof_tok = baseline_sponsor_config("testnet4", OperationalProfile::BandwidthFirst);
    spoof_tok.operator_approval_token = Some("UNAPPROVED_TOKEN".to_owned());
    let tok_ok = matches!(
        spoof_tok.validate_fail_closed(),
        Err(ref e) if e.iter().any(|m| m.contains("OPERATOR_APPROVAL_TOKEN_LOCKED"))
    );
    checks.push(PreflightCheckItem {
        id: "HOSTILE_OPERATOR_TOKEN_REJECTED".into(),
        category: "hostile_config_gate".into(),
        passed: tok_ok,
        detail: if tok_ok {
            "non-null operator_approval_token rejected fail-closed with OPERATOR_APPROVAL_TOKEN_LOCKED"
                .into()
        } else {
            "FAILURE: non-null operator_approval_token was not rejected".into()
        },
    });

    checks
}

/// Runs the complete `LIGHTNINGER-BETA-03` deployment preflight suite:
/// 1. Validates all 4 pinned sponsor configs in `config_dir`,
/// 2. Verifies hostile configs (`mainnet`, broadcast enabled, `r2_f6_4_p24`, `K=8` RSS overflow,
///    `synthetic_balances_only=false`, Testnet4 `CSV < 36`, spoofed approval token) fail closed,
/// 3. Computes SHA-256 and `audit_binary_zero_cuda` across every supplied release binary,
/// 4. Verifies `bitcoind --version` contains `31.1`,
/// 5. Samples host free physical RAM and free commit headroom via `query_host_memory_headroom_mib`,
/// 6. Verifies `BETA-02` `ARTIFACT_MANIFEST.json` SHA-256 and byte-size integrity.
pub fn run_deployment_preflight(
    config_dir: &Path,
    binaries: &[(&str, PathBuf)],
    bitcoind_path: Option<&Path>,
    repo_root: &Path,
) -> PreflightReport {
    let mut checks = Vec::new();

    // 1. Validate all 4 pinned sponsor configs
    for (filename, expected_net, expected_profile, min_csv) in SPONSOR_CONFIG_SPECS {
        let check_id = format!("CONFIG_{}", sanitize_check_id(filename.trim_end_matches(".json")));
        let cfg_path = config_dir.join(filename);
        match SponsorDeploymentConfig::load_from_path(&cfg_path) {
            Ok(cfg) => {
                let mut extra_errs = Vec::new();
                if let Err(v_errs) = cfg.validate_fail_closed() {
                    extra_errs.extend(v_errs);
                }
                if cfg.service_config.network != expected_net {
                    extra_errs.push(format!(
                        "network '{}' != expected '{expected_net}'",
                        cfg.service_config.network
                    ));
                }
                if cfg.service_config.profile != expected_profile {
                    extra_errs.push(format!(
                        "profile '{}' != expected '{}'",
                        cfg.service_config.profile.as_str(),
                        expected_profile.as_str()
                    ));
                }
                if cfg.dispute_csv_blocks < min_csv {
                    extra_errs.push(format!(
                        "dispute_csv_blocks={} < expected minimum {min_csv}",
                        cfg.dispute_csv_blocks
                    ));
                }
                if extra_errs.is_empty() {
                    checks.push(PreflightCheckItem {
                        id: check_id,
                        category: "sponsor_config".into(),
                        passed: true,
                        detail: format!(
                            "{filename} valid (network={}, profile={}, rungs={:?}, prewarm={} MiB <= {} MiB, csv={}, gate={})",
                            cfg.service_config.network,
                            cfg.service_config.profile.as_str(),
                            cfg.service_config.allowed_rungs,
                            cfg.service_config.prewarm_rss_mib(),
                            cfg.service_config.max_rss_mib_ceiling,
                            cfg.dispute_csv_blocks,
                            cfg.network_gate_status
                        ),
                    });
                } else {
                    checks.push(PreflightCheckItem {
                        id: check_id,
                        category: "sponsor_config".into(),
                        passed: false,
                        detail: format!("{filename} rejected: {}", extra_errs.join("; ")),
                    });
                }
            }
            Err(e) => {
                checks.push(PreflightCheckItem {
                    id: check_id,
                    category: "sponsor_config".into(),
                    passed: false,
                    detail: e,
                });
            }
        }
    }

    // 2. Hostile config fail-closed negative tests
    checks.extend(run_hostile_config_checks());

    // 3. Binary SHA-256 digest & zero-CUDA DLL audit
    let mut binary_audits = Vec::with_capacity(binaries.len());
    if binaries.is_empty() {
        checks.push(PreflightCheckItem {
            id: "BINARY_AUDIT_LIST_NONEMPTY".into(),
            category: "binary_integrity".into(),
            passed: false,
            detail: "no release binaries supplied to preflight audit".into(),
        });
    } else {
        for (name, path) in binaries {
            let check_id = format!("BINARY_AUDIT_{}", sanitize_check_id(name));
            match audit_release_binary(name, path) {
                Ok(audit) => {
                    let passed = audit.zero_cuda_verified && audit.bytes > 0;
                    let detail = format!(
                        "{}: bytes={}, sha256={}, cuda_dll_matches={}",
                        audit.name, audit.bytes, audit.sha256, audit.cuda_dll_matches
                    );
                    binary_audits.push(audit);
                    checks.push(PreflightCheckItem {
                        id: check_id,
                        category: "binary_integrity".into(),
                        passed,
                        detail,
                    });
                }
                Err(e) => {
                    binary_audits.push(BinaryDigestAudit {
                        name: (*name).to_owned(),
                        bytes: 0,
                        sha256: String::new(),
                        cuda_dll_matches: 0,
                        zero_cuda_verified: false,
                    });
                    checks.push(PreflightCheckItem {
                        id: check_id,
                        category: "binary_integrity".into(),
                        passed: false,
                        detail: e,
                    });
                }
            }
        }
    }

    // 4. Bitcoin Core v31.1+ version verification
    let bitcoind_cmd = bitcoind_path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("bitcoind"));
    let (bitcoind_version, btc_passed, btc_detail) = match Command::new(&bitcoind_cmd)
        .arg("--version")
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let first_line = stdout.lines().next().unwrap_or("").trim().to_owned();
            let has_31_1 = first_line.contains("31.1");
            let detail = if has_31_1 {
                format!("verified Bitcoin Core version: {first_line}")
            } else {
                format!("UNSUPPORTED_BITCOIND_VERSION: '{first_line}' (expected '31.1')")
            };
            (Some(first_line), has_31_1, detail)
        }
        Ok(out) => (
            None,
            false,
            format!(
                "bitcoind --version exited with code {}",
                out.status.code().unwrap_or(-1)
            ),
        ),
        Err(e) => (
            None,
            false,
            format!("BITCOIND_UNAVAILABLE: failed to spawn bitcoind ({})", e.kind()),
        ),
    };
    checks.push(PreflightCheckItem {
        id: "BITCOIND_VERSION_31_1".into(),
        category: "l1_runtime".into(),
        passed: btc_passed,
        detail: btc_detail,
    });

    // 5. Host RAM & virtual commit headroom check
    let mem = query_host_memory_headroom_mib();
    let host_free_ram_mib = mem.map(|m| m.0);
    let host_free_commit_mib = mem.map(|m| m.2);
    match mem {
        Some((free_ram, total_ram, free_commit, total_commit)) => {
            // Minimum to boot fallback_single (1,350 MiB prewarm, 1,536 MiB min ceiling) on a >= 4 GiB host.
            let passed = total_ram >= 4_096 && free_commit >= 1_536;
            let lat_ready = free_commit >= 2_700;
            let bw_ready = free_commit >= 9_050;
            checks.push(PreflightCheckItem {
                id: "HOST_MEMORY_HEADROOM".into(),
                category: "host_resources".into(),
                passed,
                detail: format!(
                    "free_ram={free_ram} MiB / total_ram={total_ram} MiB, free_commit={free_commit} MiB / total_commit={total_commit} MiB (latency_first_ready={lat_ready}, bandwidth_first_ready={bw_ready})"
                ),
            });
        }
        None => {
            #[cfg(windows)]
            let (passed, detail) = (
                false,
                "HOST_MEMORY_QUERY_FAILED: could not sample host RAM/commit headroom".to_owned(),
            );
            #[cfg(not(windows))]
            let (passed, detail) = (
                true,
                "host memory probe skipped on non-Windows platform; verify >= 6 GiB (latency_first) / >= 12 GiB (bandwidth_first) manually".to_owned(),
            );
            checks.push(PreflightCheckItem {
                id: "HOST_MEMORY_HEADROOM".into(),
                category: "host_resources".into(),
                passed,
                detail,
            });
        }
    }

    // 6. BETA-02 historical ARTIFACT_MANIFEST.json integrity verification
    match verify_historical_manifest(repo_root, BETA02_ARTIFACT_MANIFEST_REL) {
        Ok(verified) => {
            checks.push(PreflightCheckItem {
                id: "HISTORICAL_BETA02_MANIFEST".into(),
                category: "historical_integrity".into(),
                passed: verified > 0,
                detail: format!(
                    "verified {verified} BETA-02 historical artifacts (SHA-256 & byte size exact)"
                ),
            });
        }
        Err(e) => {
            checks.push(PreflightCheckItem {
                id: "HISTORICAL_BETA02_MANIFEST".into(),
                category: "historical_integrity".into(),
                passed: false,
                detail: e,
            });
        }
    }

    let all_passed = checks.iter().all(|c| c.passed);
    PreflightReport {
        schema: BETA03_PREFLIGHT_SCHEMA,
        all_passed,
        host_free_ram_mib,
        host_free_commit_mib,
        bitcoind_version,
        binary_audits,
        checks,
        pinned_refs: BETA03_PINNED_REFS,
        boundary: Beta03ReleaseBoundary::default(),
    }
}

fn http_get_json(addr: &str, path: &str) -> Result<Value, String> {
    let (status, body) = http_request(addr, "GET", path, None)
        .map_err(|e| format!("HTTP_GET_FAILED ({path}): {e}"))?;
    if status != 200 {
        return Err(format!(
            "HTTP_NON_200 ({path}): status={status} (expected 200)"
        ));
    }
    serde_json::from_str(&body)
        .map_err(|e| format!("HTTP_INVALID_JSON ({path}): {e}"))
}

/// Evaluates parsed `/health`, `/status?resources=1`, and `/ledger` payloads against
/// `HealthSloTargets` and non-custodial trust-boundary invariants.
pub fn evaluate_health_payloads(
    addr: &str,
    health: &Value,
    status: &Value,
    ledger: &Value,
    slo: &HealthSloTargets,
) -> HealthSnapshot {
    let mut violations = Vec::new();

    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        violations.push("HEALTH_ENDPOINT_NOT_OK: /health did not return ok=true".into());
    }

    let profile = status
        .get("profile")
        .and_then(Value::as_str)
        .or_else(|| status.get("operational_profile").and_then(Value::as_str))
        .or_else(|| health.get("profile").and_then(Value::as_str))
        .unwrap_or("unknown")
        .to_owned();

    let network = status
        .get("network")
        .and_then(Value::as_str)
        .or_else(|| health.get("network").and_then(Value::as_str))
        .unwrap_or("unknown")
        .to_owned();

    let total_queued = status
        .get("queues")
        .and_then(|q| q.get("total_queued"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let max_queue_depth = status
        .get("queues")
        .and_then(|q| q.get("max_queue_depth"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let queue_saturation_pct = if max_queue_depth == 0 {
        violations.push("STATUS_MISSING_QUEUE_BOUND: queues.max_queue_depth is 0 or missing".into());
        100.0
    } else {
        (total_queued as f64 / max_queue_depth as f64) * 100.0
    };
    if queue_saturation_pct > slo.max_queue_saturation_pct {
        violations.push(format!(
            "SLO_QUEUE_SATURATION_EXCEEDED: {queue_saturation_pct:.2}% > max {:.2}%",
            slo.max_queue_saturation_pct
        ));
    }

    let peak_rss_mib = status
        .get("performance_live_actual")
        .and_then(|p| p.get("peak_combined_rss_mib"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if peak_rss_mib > slo.max_rss_mib_ceiling as f64 {
        violations.push(format!(
            "SLO_RSS_CEILING_EXCEEDED: peak_rss_mib={peak_rss_mib:.1} > ceiling={} MiB",
            slo.max_rss_mib_ceiling
        ));
    }

    let gpu_vram = status
        .get("performance_live_actual")
        .and_then(|p| p.get("gpu_vram_used_mib"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if gpu_vram > 0.0 {
        violations.push(format!(
            "BOUNDARY_GPU_VRAM_NONZERO: gpu_vram_used_mib={gpu_vram:.1} > 0.0"
        ));
    }

    let runtime_cold_rung_swaps = status
        .get("counters")
        .and_then(|c| c.get("runtime_cold_rung_swaps"))
        .and_then(Value::as_u64)
        .or_else(|| status.get("runtime_cold_rung_swaps").and_then(Value::as_u64))
        .unwrap_or_else(|| {
            violations.push("STATUS_MISSING_COLD_SWAPS: runtime_cold_rung_swaps missing".into());
            u64::MAX
        });
    if slo.require_zero_cold_swaps && runtime_cold_rung_swaps > 0 {
        violations.push(format!(
            "SLO_ZERO_COLD_SWAP_VIOLATED: runtime_cold_rung_swaps={runtime_cold_rung_swaps} != 0"
        ));
    }

    let ledger_cons_flag = ledger
        .get("conservation_exact")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ledger_delta = ledger
        .get("max_abs_conservation_delta_sats")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    let conservation_exact = ledger_cons_flag && ledger_delta == 0;
    if slo.require_conservation_exact && !conservation_exact {
        violations.push(format!(
            "SLO_CONSERVATION_VIOLATED: conservation_exact={ledger_cons_flag}, max_abs_delta={ledger_delta}"
        ));
    }

    let health_custody = health.get("custody_authorized").and_then(Value::as_bool);
    let status_custody = status
        .get("custody_boundary")
        .and_then(|b| b.get("custody_authorized"))
        .and_then(Value::as_bool);
    let custody_authorized =
        health_custody.unwrap_or(true) || status_custody.unwrap_or(true);
    if custody_authorized {
        violations.push(
            "BOUNDARY_CUSTODY_VIOLATION: custody_authorized must be explicitly false".into(),
        );
    }

    if health.get("mainnet_allowed").and_then(Value::as_bool) != Some(false)
        || status
            .get("custody_boundary")
            .and_then(|b| b.get("mainnet_allowed"))
            .and_then(Value::as_bool)
            != Some(false)
    {
        violations.push("BOUNDARY_MAINNET_VIOLATION: mainnet_allowed must be explicitly false".into());
    }

    if health
        .get("stock_consensus_verifies_whir_proof")
        .and_then(Value::as_bool)
        != Some(false)
        || status
            .get("custody_boundary")
            .and_then(|b| b.get("stock_consensus_verifies_whir_proof"))
            .and_then(Value::as_bool)
            != Some(false)
    {
        violations.push(
            "BOUNDARY_L1_CONSENSUS_VIOLATION: stock_consensus_verifies_whir_proof must be explicitly false"
                .into(),
        );
    }

    HealthSnapshot {
        healthy: violations.is_empty(),
        addr: addr.to_owned(),
        profile,
        network,
        queue_saturation_pct,
        peak_rss_mib,
        runtime_cold_rung_swaps,
        conservation_exact,
        custody_authorized,
        violations,
    }
}

/// Scrapes live `/health`, `/status?resources=1`, and `/ledger` endpoints via
/// `shz_beta_02_rc::http_api::http_request` and evaluates all SLO and trust-boundary invariants.
pub fn evaluate_service_health(
    addr: &str,
    slo: &HealthSloTargets,
) -> Result<HealthSnapshot, String> {
    let health = http_get_json(addr, "/health")?;
    let status = http_get_json(addr, "/status?resources=1")?;
    let ledger = http_get_json(addr, "/ledger")?;
    Ok(evaluate_health_payloads(addr, &health, &status, &ledger, slo))
}

fn collect_json_values_by_key<'a>(val: &'a Value, target_key: &str, out: &mut Vec<&'a Value>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k == target_key {
                    out.push(v);
                }
                collect_json_values_by_key(v, target_key, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_values_by_key(item, target_key, out);
            }
        }
        _ => {}
    }
}

fn assert_json_bool_key(
    val: &Value,
    key: &str,
    expected: bool,
    required: bool,
    errs: &mut Vec<String>,
) {
    let mut found = Vec::new();
    collect_json_values_by_key(val, key, &mut found);
    if found.is_empty() {
        if required {
            errs.push(format!("missing required field '{key}'"));
        }
        return;
    }
    if found.iter().any(|v| v.as_bool() != Some(expected)) {
        errs.push(format!("field '{key}' violated expected={expected}"));
    }
}

fn assert_json_u64_zero_key(
    val: &Value,
    key: &str,
    required: bool,
    errs: &mut Vec<String>,
) {
    let mut found = Vec::new();
    collect_json_values_by_key(val, key, &mut found);
    if found.is_empty() {
        if required {
            errs.push(format!("missing required field '{key}'"));
        }
        return;
    }
    if found.iter().any(|v| v.as_u64() != Some(0)) {
        errs.push(format!("field '{key}' violated expected=0"));
    }
}

/// Scans artifact text for accidental local filesystem / user-profile path leaks without embedding
/// host-specific tokens in source code.
fn detect_local_path_leak(text: &str) -> Option<&'static str> {
    let bytes = text.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            return Some("windows_drive_path");
        }
    }

    let lower = text.to_ascii_lowercase();
    for (needle, label) in [
        ("/users/", "unix_users_path"),
        ("/home/", "unix_home_path"),
        ("file:///", "file_uri_local_path"),
        ("\\\\?\\", "win32_device_path"),
        ("/.gemini/", "agent_dotdir_path"),
        ("\\.gemini\\", "agent_dotdir_path"),
    ] {
        if lower.contains(needle) {
            return Some(label);
        }
    }

    // Dynamic host profile & username path-bounded check
    for var_name in ["USERPROFILE", "HOME"] {
        if let Ok(home_val) = env::var(var_name)
            && home_val.len() >= 4
        {
            let h_lower = home_val.to_ascii_lowercase();
            let h_fwd = h_lower.replace('\\', "/");
            let h_escaped = h_lower.replace('\\', "\\\\");
            if lower.contains(&h_lower) || lower.contains(&h_fwd) || lower.contains(&h_escaped) {
                return Some("host_home_directory");
            }
        }
    }

    for var_name in ["USERNAME", "USER"] {
        if let Ok(user_val) = env::var(var_name)
            && user_val.len() >= 3
        {
            let u = user_val.to_ascii_lowercase();
            let bounded = [
                format!("/{u}/"),
                format!("\\{u}\\"),
                format!("\\\\{u}\\\\"),
                format!("/{u}\\"),
                format!("\\{u}/"),
            ];
            if bounded.iter().any(|pat| lower.contains(pat)) {
                return Some("host_username_path_segment");
            }
        }
    }

    None
}

/// Checks that an HTML document mentions `key` followed (ignoring HTML markup/punctuation) by
/// `expected_val` (e.g. `custody_authorized=false`, `<td>custody_authorized</td><td>false</td>`).
fn html_confirms_boundary_flag(html: &str, key: &str, expected_val: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let key_l = key.to_ascii_lowercase();
    let val_l = expected_val.to_ascii_lowercase();

    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&key_l) {
        let start = search_from + rel + key_l.len();

        // Strip inline HTML tags and collect the first ASCII alphanumeric token after the key.
        let mut in_tag = false;
        let mut token = String::new();
        for ch in lower[start..].chars().take(96) {
            if ch == '<' {
                in_tag = true;
                if !token.is_empty() {
                    break;
                }
                continue;
            }
            if ch == '>' {
                in_tag = false;
                continue;
            }
            if in_tag {
                continue;
            }
            if ch.is_ascii_alphanumeric() {
                token.push(ch);
            } else if !token.is_empty() {
                break;
            }
        }
        if token == val_l {
            return true;
        }
        search_from = start;
    }
    false
}

fn audit_beta03_json_receipt(
    receipts_dir: &Path,
    filename: &str,
    require_all_passed: bool,
    require_conservation: bool,
    require_zero_swaps: bool,
    require_no_broadcast: bool,
) -> PreflightCheckItem {
    let id = format!(
        "GATE4_RECEIPT_{}",
        sanitize_check_id(filename.trim_end_matches(".json"))
    );
    let path = receipts_dir.join(filename);
    let raw = match fs::read_to_string(&path) {
        Ok(s) if !s.trim().is_empty() => s,
        Ok(_) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("{filename} is empty"),
            };
        }
        Err(e) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("MISSING_RECEIPT ({filename}): {}", e.kind()),
            };
        }
    };

    let mut errs = Vec::new();
    if let Some(leak) = detect_local_path_leak(&raw) {
        errs.push(format!("LOCAL_PATH_LEAK_DETECTED ({leak})"));
    }

    let val: Value = match serde_json::from_str(raw.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("INVALID_JSON ({filename}): {e}"),
            };
        }
    };

    // Universal trust-boundary invariants across every BETA-03 JSON receipt
    assert_json_bool_key(&val, "custody_authorized", false, true, &mut errs);
    assert_json_bool_key(&val, "mainnet_allowed", false, true, &mut errs);
    assert_json_bool_key(
        &val,
        "stock_consensus_verifies_whir_proof",
        false,
        true,
        &mut errs,
    );
    assert_json_bool_key(&val, "testnet4_broadcast_locked", true, true, &mut errs);
    assert_json_bool_key(&val, "real_value_use_authorized", false, false, &mut errs);
    assert_json_bool_key(&val, "operator_approval_granted", false, false, &mut errs);
    assert_json_bool_key(
        &val,
        "testnet4_broadcast_disabled_pending_approval",
        true,
        false,
        &mut errs,
    );

    if require_all_passed && val.get("all_passed").and_then(Value::as_bool) != Some(true) {
        errs.push("top-level all_passed != true".into());
    } else if !require_all_passed {
        if let Some(flag) = val.get("all_passed").and_then(Value::as_bool)
            && !flag
        {
            errs.push("top-level all_passed == false".into());
        }
        if let Some(flag) = val.get("passed").and_then(Value::as_bool)
            && !flag
        {
            errs.push("top-level passed == false".into());
        }
    }

    {
        let mut found_cons = Vec::new();
        for key in [
            "conservation_exact",
            "payout_ledger_conservation_exact",
            "payout_conservation_exact",
            "all_runs_conservation_exact",
        ] {
            collect_json_values_by_key(&val, key, &mut found_cons);
        }
        if found_cons.is_empty() {
            if require_conservation {
                errs.push("missing required conservation_exact field".into());
            }
        } else if found_cons.iter().any(|v| v.as_bool() != Some(true)) {
            errs.push("conservation_exact field violated expected=true".into());
        }
    }
    assert_json_u64_zero_key(&val, "runtime_cold_rung_swaps", require_zero_swaps, &mut errs);

    if require_no_broadcast {
        let mut found_bcast = Vec::new();
        for key in [
            "broadcast_attempted",
            "testnet4_broadcast_attempted",
            "l1_broadcast_attempted",
        ] {
            collect_json_values_by_key(&val, key, &mut found_bcast);
        }
        if found_bcast.is_empty() {
            errs.push("missing required field 'broadcast_attempted'".into());
        } else if found_bcast.iter().any(|v| v.as_bool() != Some(false)) {
            errs.push("broadcast_attempted violated expected=false".into());
        }
    }

    PreflightCheckItem {
        id,
        category: "beta03_receipts".into(),
        passed: errs.is_empty(),
        detail: if errs.is_empty() {
            format!(
                "{filename} verified cleanly (boundaries intact, zero local paths)"
            )
        } else {
            format!("{filename} failed: {}", errs.join("; "))
        },
    }
}

fn audit_beta03_frontier_csv(receipts_dir: &Path, filename: &str) -> PreflightCheckItem {
    let id = "GATE4_RECEIPT_BETA03_PERF_FROZEN_FRONTIER_CSV".to_owned();
    let path = receipts_dir.join(filename);
    let raw = match fs::read_to_string(&path) {
        Ok(s) if !s.trim().is_empty() => s,
        Ok(_) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("{filename} is empty"),
            };
        }
        Err(e) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("MISSING_RECEIPT ({filename}): {}", e.kind()),
            };
        }
    };

    let mut errs = Vec::new();
    if let Some(leak) = detect_local_path_leak(&raw) {
        errs.push(format!("LOCAL_PATH_LEAK_DETECTED ({leak})"));
    }

    let lines: Vec<&str> = raw
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        errs.push("CSV must contain header plus at least 1 data row".into());
    } else {
        let headers: Vec<&str> = lines[0].split(',').map(str::trim).collect();
        let expected_cols = headers.len();
        let swap_idx = headers.iter().position(|h| {
            matches!(
                h.to_ascii_lowercase().as_str(),
                "runtime_cold_rung_swaps" | "cold_rung_swaps" | "swaps"
            )
        });
        let cons_idx = headers
            .iter()
            .position(|h| h.eq_ignore_ascii_case("conservation_exact"));

        for (row_idx, row) in lines[1..].iter().enumerate() {
            let cols: Vec<&str> = row.split(',').map(str::trim).collect();
            if cols.len() != expected_cols {
                errs.push(format!(
                    "row {} has {} columns (expected {expected_cols})",
                    row_idx + 1,
                    cols.len()
                ));
                continue;
            }
            if let Some(si) = swap_idx
                && cols[si] != "0"
            {
                errs.push(format!(
                    "row {} has non-zero cold swaps '{}'",
                    row_idx + 1,
                    cols[si]
                ));
            }
            if let Some(ci) = cons_idx
                && !cols[ci].eq_ignore_ascii_case("true")
            {
                errs.push(format!(
                    "row {} has conservation_exact='{}' != true",
                    row_idx + 1,
                    cols[ci]
                ));
            }
        }
    }

    PreflightCheckItem {
        id,
        category: "beta03_receipts".into(),
        passed: errs.is_empty(),
        detail: if errs.is_empty() {
            format!(
                "{filename} verified cleanly ({} data rows, zero cold swaps, zero local paths)",
                lines.len().saturating_sub(1)
            )
        } else {
            format!("{filename} failed: {}", errs.join("; "))
        },
    }
}

fn audit_beta03_dashboard_html(receipts_dir: &Path, filename: &str) -> PreflightCheckItem {
    let id = "GATE4_RECEIPT_BETA03_SPONSOR_DASHBOARD_HTML".to_owned();
    let path = receipts_dir.join(filename);
    let raw = match fs::read_to_string(&path) {
        Ok(s) if !s.trim().is_empty() => s,
        Ok(_) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("{filename} is empty"),
            };
        }
        Err(e) => {
            return PreflightCheckItem {
                id,
                category: "beta03_receipts".into(),
                passed: false,
                detail: format!("MISSING_RECEIPT ({filename}): {}", e.kind()),
            };
        }
    };

    let mut errs = Vec::new();
    if let Some(leak) = detect_local_path_leak(&raw) {
        errs.push(format!("LOCAL_PATH_LEAK_DETECTED ({leak})"));
    }

    let lower = raw.to_ascii_lowercase();
    if !lower.contains("<html") || !lower.contains("</html>") {
        errs.push("missing <html>...</html> structure".into());
    }
    if !html_confirms_boundary_flag(&raw, "custody_authorized", "false") {
        errs.push("dashboard missing explicit custody_authorized=false boundary marker".into());
    }
    if !html_confirms_boundary_flag(&raw, "mainnet_allowed", "false") {
        errs.push("dashboard missing explicit mainnet_allowed=false boundary marker".into());
    }
    if !lower.contains("testnet4") {
        errs.push("dashboard missing explicit Testnet4 network-gate disclosure".into());
    }

    PreflightCheckItem {
        id,
        category: "beta03_receipts".into(),
        passed: errs.is_empty(),
        detail: if errs.is_empty() {
            format!(
                "{filename} verified cleanly ({} bytes, non-custodial boundary present, zero local paths)",
                raw.len()
            )
        } else {
            format!("{filename} failed: {}", errs.join("; "))
        },
    }
}

/// Runs all 4 independent release gates for `LIGHTNINGER-BETA-03`:
/// 1. `BETA-02` historical `ARTIFACT_MANIFEST.json` SHA-256 & byte-size integrity,
/// 2. `0` CUDA DLL imports across all release binaries,
/// 3. Live `shz-rc-service` fails closed (`exit 4`) when invoked with temporary unwrapped
///    `RcServiceConfig` extracted from BOTH Testnet4 sponsor configs,
/// 4. All 6 BETA-03 qualification receipts exist, parse cleanly, enforce non-custodial /
///    zero-swap / conservation / Testnet4-broadcast-lock invariants, and contain zero local paths.
pub fn run_independent_release_gates(
    repo_root: &Path,
    config_dir: &Path,
    receipts_dir: &Path,
    binaries: &[(&str, PathBuf)],
    service_bin: &Path,
    worker_bin: &Path,
    verifier_bin: &Path,
) -> ReleaseGateReport {
    let mut gates = Vec::new();

    // Gate 1: Historical BETA-02 ARTIFACT_MANIFEST.json integrity
    let historical_beta02_files_verified =
        match verify_historical_manifest(repo_root, BETA02_ARTIFACT_MANIFEST_REL) {
            Ok(n) => {
                gates.push(PreflightCheckItem {
                    id: "GATE1_HISTORICAL_BETA02_MANIFEST".into(),
                    category: "historical_integrity".into(),
                    passed: n > 0,
                    detail: format!(
                        "verified {n} BETA-02 historical artifacts (SHA-256 & byte size exact)"
                    ),
                });
                n
            }
            Err(e) => {
                gates.push(PreflightCheckItem {
                    id: "GATE1_HISTORICAL_BETA02_MANIFEST".into(),
                    category: "historical_integrity".into(),
                    passed: false,
                    detail: e,
                });
                0
            }
        };

    // Gate 2: Zero CUDA DLL imports across all release binaries
    let mut binary_audits = Vec::with_capacity(binaries.len());
    if binaries.is_empty() {
        gates.push(PreflightCheckItem {
            id: "GATE2_ZERO_CUDA_BINARIES".into(),
            category: "binary_integrity".into(),
            passed: false,
            detail: "no release binaries supplied to release gate".into(),
        });
    } else {
        let mut all_bins_clean = true;
        let mut failures = Vec::new();
        for (name, path) in binaries {
            match audit_release_binary(name, path) {
                Ok(audit) => {
                    if !audit.zero_cuda_verified || audit.bytes == 0 {
                        all_bins_clean = false;
                        failures.push(format!(
                            "{}(cuda_matches={})",
                            audit.name, audit.cuda_dll_matches
                        ));
                    }
                    binary_audits.push(audit);
                }
                Err(e) => {
                    all_bins_clean = false;
                    failures.push(e);
                    binary_audits.push(BinaryDigestAudit {
                        name: (*name).to_owned(),
                        bytes: 0,
                        sha256: String::new(),
                        cuda_dll_matches: 0,
                        zero_cuda_verified: false,
                    });
                }
            }
        }
        gates.push(PreflightCheckItem {
            id: "GATE2_ZERO_CUDA_BINARIES".into(),
            category: "binary_integrity".into(),
            passed: all_bins_clean,
            detail: if all_bins_clean {
                format!(
                    "verified {}/{} release binaries with 0 CUDA DLL imports",
                    binary_audits.len(),
                    binary_audits.len()
                )
            } else {
                format!("binary zero-CUDA audit failed: {}", failures.join("; "))
            },
        });
    }

    // Gate 3: Live `shz-rc-service` fails closed (`exit 4`) on BOTH Testnet4 sponsor configs
    let mut testnet4_service_gate_exits = Vec::new();
    let pid = std::process::id();
    for (idx, cfg_name) in [
        "testnet4.sponsor_latency_first.json",
        "testnet4.sponsor_bandwidth_first.json",
    ]
    .iter()
    .enumerate()
    {
        let gate_id = format!(
            "GATE3_TESTNET4_SERVICE_EXIT4_{}",
            sanitize_check_id(cfg_name.trim_end_matches(".json"))
        );
        let cfg_path = config_dir.join(cfg_name);
        let loaded = SponsorDeploymentConfig::load_from_path(&cfg_path);
        match loaded {
            Ok(cfg) => {
                if let Err(errs) = cfg.validate_fail_closed() {
                    testnet4_service_gate_exits.push(((*cfg_name).to_owned(), -1));
                    gates.push(PreflightCheckItem {
                        id: gate_id,
                        category: "network_gate".into(),
                        passed: false,
                        detail: format!(
                            "{cfg_name} failed schema validation: {}",
                            errs.join("; ")
                        ),
                    });
                    continue;
                }

                let tmp_cfg = env::temp_dir().join(format!("shz_beta03_t4_gate_{pid}_{idx}.json"));
                let tmp_data = env::temp_dir().join(format!("shz_beta03_t4_gate_data_{pid}_{idx}"));
                let _ = fs::create_dir_all(&tmp_data);
                let inner_json = match serde_json::to_string_pretty(&cfg.service_config) {
                    Ok(j) => j,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&tmp_data);
                        testnet4_service_gate_exits.push(((*cfg_name).to_owned(), -1));
                        gates.push(PreflightCheckItem {
                            id: gate_id,
                            category: "network_gate".into(),
                            passed: false,
                            detail: format!("serialize inner RcServiceConfig failed: {e}"),
                        });
                        continue;
                    }
                };
                if let Err(e) = fs::write(&tmp_cfg, inner_json) {
                    let _ = fs::remove_dir_all(&tmp_data);
                    testnet4_service_gate_exits.push(((*cfg_name).to_owned(), -1));
                    gates.push(PreflightCheckItem {
                        id: gate_id,
                        category: "network_gate".into(),
                        passed: false,
                        detail: format!("write temp Testnet4 config failed: {}", e.kind()),
                    });
                    continue;
                }

                let spawn_res = Command::new(service_bin)
                    .arg("--config")
                    .arg(&tmp_cfg)
                    .arg("--data-dir")
                    .arg(&tmp_data)
                    .arg("--worker-bin")
                    .arg(worker_bin)
                    .arg("--verifier-bin")
                    .arg(verifier_bin)
                    .output();

                let _ = fs::remove_file(&tmp_cfg);
                let _ = fs::remove_dir_all(&tmp_data);

                match spawn_res {
                    Ok(out) => {
                        let code = out.status.code().unwrap_or(-1);
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let passed = code == 4 && stderr.to_ascii_lowercase().contains("testnet4");
                        testnet4_service_gate_exits.push(((*cfg_name).to_owned(), code));
                        gates.push(PreflightCheckItem {
                            id: gate_id,
                            category: "network_gate".into(),
                            passed,
                            detail: if passed {
                                format!(
                                    "{cfg_name}: live shz-rc-service refused Testnet4 live broadcast fail-closed with exit=4"
                                )
                            } else {
                                format!(
                                    "{cfg_name}: expected exit=4 with testnet4 fail-closed message, got exit={code}"
                                )
                            },
                        });
                    }
                    Err(e) => {
                        testnet4_service_gate_exits.push(((*cfg_name).to_owned(), -1));
                        gates.push(PreflightCheckItem {
                            id: gate_id,
                            category: "network_gate".into(),
                            passed: false,
                            detail: format!("failed to spawn shz-rc-service ({})", e.kind()),
                        });
                    }
                }
            }
            Err(e) => {
                testnet4_service_gate_exits.push(((*cfg_name).to_owned(), -1));
                gates.push(PreflightCheckItem {
                    id: gate_id,
                    category: "network_gate".into(),
                    passed: false,
                    detail: e,
                });
            }
        }
    }

    // Gate 4: Audit all 6 BETA-03 receipts & dashboard for parseability, invariants, and zero local paths
    gates.push(audit_beta03_json_receipt(
        receipts_dir,
        "beta03_preflight_receipt.json",
        true,
        false,
        false,
        false,
    ));
    gates.push(audit_beta03_json_receipt(
        receipts_dir,
        "beta03_settlement_demo_regtest.json",
        false,
        true,
        false,
        false,
    ));
    gates.push(audit_beta03_json_receipt(
        receipts_dir,
        "beta03_settlement_demo_testnet4_dryrun.json",
        false,
        true,
        false,
        true,
    ));
    gates.push(audit_beta03_json_receipt(
        receipts_dir,
        "beta03_perf_frozen_receipt.json",
        false,
        true,
        true,
        false,
    ));
    gates.push(audit_beta03_frontier_csv(
        receipts_dir,
        "beta03_perf_frozen_frontier.csv",
    ));
    gates.push(audit_beta03_dashboard_html(
        receipts_dir,
        "beta03_sponsor_dashboard.html",
    ));

    let all_gates_passed = gates.iter().all(|g| g.passed);
    ReleaseGateReport {
        schema: BETA03_RELEASE_GATE_SCHEMA,
        all_gates_passed,
        historical_beta02_files_verified,
        binary_audits,
        testnet4_service_gate_exits,
        gates,
        pinned_refs: BETA03_PINNED_REFS,
        boundary: Beta03ReleaseBoundary::default(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpListener},
        thread,
    };

    use serde_json::json;
    use shz_beta_02_rc::config::RC02_CONFIG_SCHEMA;

    use super::*;

    fn repo_root_from_manifest() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .to_path_buf()
    }

    #[test]
    fn committed_sponsor_configs_validate_cleanly() {
        let cfg_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../config");
        for (filename, expected_net, expected_profile, expected_csv) in SPONSOR_CONFIG_SPECS {
            let cfg = SponsorDeploymentConfig::load_from_path(&cfg_dir.join(filename))
                .unwrap_or_else(|e| panic!("failed to load {filename}: {e}"));
            assert_eq!(cfg.schema, BETA03_DEPLOY_CONFIG_SCHEMA);
            assert_eq!(cfg.service_config.schema, RC02_CONFIG_SCHEMA);
            assert_eq!(cfg.service_config.network, expected_net);
            assert_eq!(cfg.service_config.profile, expected_profile);
            assert_eq!(cfg.dispute_csv_blocks, expected_csv);
            assert!(cfg.synthetic_balances_only);
            assert!(cfg.operator_approval_required);
            assert!(cfg.operator_approval_token.is_none());
            assert!(!cfg.service_config.testnet4_broadcast_enabled);
            assert!(!cfg.service_config.testnet4_deployment_approved);
            if expected_net == "testnet4" {
                assert_eq!(cfg.network_gate_status, "LOCKED_PENDING_OPERATOR_APPROVAL");
                assert_eq!(cfg.service_config.max_settlement_value_sats, 5_000_000);
                assert_eq!(cfg.service_config.max_fee_sats, 10_000);
            } else {
                assert_eq!(cfg.network_gate_status, "REGTEST_LOCAL_ISOLATED");
            }
            assert!(
                cfg.validate_fail_closed().is_ok(),
                "{filename} failed validation: {:?}",
                cfg.validate_fail_closed()
            );
        }
    }

    #[test]
    fn hostile_configs_all_fail_closed() {
        // Every built-in hostile preflight probe must pass (meaning the hostile config was rejected)
        let checks = run_hostile_config_checks();
        assert_eq!(checks.len(), 7);
        for c in &checks {
            assert!(c.passed, "hostile check {} failed: {}", c.id, c.detail);
        }

        // Additional edge cases: tampered VK digest, non-loopback bind, disabled SLOs, approval flag
        let mut tampered_vk =
            baseline_sponsor_config("regtest", OperationalProfile::BandwidthFirst);
        tampered_vk
            .service_config
            .pinned_vk_sha256_by_k
            .insert("4".into(), "a".repeat(64));
        let errs = tampered_vk.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("VK_PIN_MISMATCH")));

        let mut non_loopback =
            baseline_sponsor_config("testnet4", OperationalProfile::LatencyFirst);
        non_loopback.service_config.listen_addr = "0.0.0.0:18451".into();
        let errs = non_loopback.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("NON_LOOPBACK_LISTEN_ADDR")));

        let mut bad_gate = baseline_sponsor_config("testnet4", OperationalProfile::LatencyFirst);
        bad_gate.network_gate_status = "OPEN".into();
        bad_gate.operator_approval_required = false;
        bad_gate.health_slo.require_zero_cold_swaps = false;
        bad_gate.health_slo.require_conservation_exact = false;
        let errs = bad_gate.validate_fail_closed().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("TESTNET4_GATE_NOT_LOCKED")));
        assert!(
            errs.iter()
                .any(|e| e.contains("OPERATOR_APPROVAL_GATE_DISABLED"))
        );
        assert!(errs.iter().any(|e| e.contains("SLO_ZERO_SWAP_DISABLED")));
        assert!(errs.iter().any(|e| e.contains("SLO_CONSERVATION_DISABLED")));
    }

    #[test]
    fn verify_historical_manifest_passes_on_beta02_and_fails_on_tamper() {
        let root = repo_root_from_manifest();
        let count = verify_historical_manifest(&root, BETA02_ARTIFACT_MANIFEST_REL)
            .expect("BETA-02 ARTIFACT_MANIFEST.json must verify bit-exact");
        assert_eq!(count, 11);

        // Tamper test in isolated temp directory
        let pid = std::process::id();
        let tmp_root = env::temp_dir().join(format!("shz_beta03_manifest_test_{pid}"));
        let _ = fs::remove_dir_all(&tmp_root);
        fs::create_dir_all(&tmp_root).unwrap();

        let artifact_bytes = b"verified historical artifact payload\n";
        let artifact_sha = hex::encode(Sha256::digest(artifact_bytes));
        fs::write(tmp_root.join("sample.txt"), artifact_bytes).unwrap();
        let manifest = json!({
            "schema": "lightninger-beta-02-rc/artifact-manifest/v1",
            "total_bytes": artifact_bytes.len(),
            "custody_authorized": false,
            "mainnet_allowed": false,
            "artifacts": [
                {
                    "path": "sample.txt",
                    "bytes": artifact_bytes.len(),
                    "sha256": artifact_sha
                }
            ]
        });
        fs::write(
            tmp_root.join("ARTIFACT_MANIFEST.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        assert_eq!(
            verify_historical_manifest(&tmp_root, "ARTIFACT_MANIFEST.json").unwrap(),
            1
        );

        // 1-byte tamper preserving length must fail SHA-256 check
        let mut tampered = artifact_bytes.to_vec();
        tampered[0] ^= 0x01;
        fs::write(tmp_root.join("sample.txt"), &tampered).unwrap();
        let err = verify_historical_manifest(&tmp_root, "ARTIFACT_MANIFEST.json").unwrap_err();
        assert!(err.contains("HISTORICAL_SHA256_MISMATCH"), "got: {err}");

        // Missing file must fail
        fs::remove_file(tmp_root.join("sample.txt")).unwrap();
        let err = verify_historical_manifest(&tmp_root, "ARTIFACT_MANIFEST.json").unwrap_err();
        assert!(err.contains("MISSING_HISTORICAL_ARTIFACT"), "got: {err}");

        // Path traversal must fail
        let err = verify_historical_manifest(&tmp_root, "../ARTIFACT_MANIFEST.json").unwrap_err();
        assert!(err.contains("INVALID_MANIFEST_PATH"), "got: {err}");

        let _ = fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn health_slo_evaluation_and_loopback_http_scrape() {
        let slo = HealthSloTargets {
            max_queue_saturation_pct: 80.0,
            max_rss_mib_ceiling: 10_240,
            require_zero_cold_swaps: true,
            require_conservation_exact: true,
        };

        let ok_health = json!({
            "ok": true,
            "network": "regtest",
            "profile": "bandwidth_first",
            "custody_authorized": false,
            "stock_consensus_verifies_whir_proof": false,
            "mainnet_allowed": false
        });
        let ok_status = json!({
            "network": "regtest",
            "profile": "bandwidth_first",
            "runtime_cold_rung_swaps": 0,
            "queues": {
                "total_queued": 8,
                "max_queue_depth": 32
            },
            "counters": {
                "runtime_cold_rung_swaps": 0
            },
            "performance_live_actual": {
                "peak_combined_rss_mib": 8450.5,
                "gpu_vram_used_mib": 0.0
            },
            "custody_boundary": {
                "custody_authorized": false,
                "stock_consensus_verifies_whir_proof": false,
                "mainnet_allowed": false
            }
        });
        let ok_ledger = json!({
            "conservation_exact": true,
            "max_abs_conservation_delta_sats": 0
        });

        let snap = evaluate_health_payloads(
            "127.0.0.1:18450",
            &ok_health,
            &ok_status,
            &ok_ledger,
            &slo,
        );
        assert!(snap.healthy, "unexpected violations: {:?}", snap.violations);
        assert_eq!(snap.queue_saturation_pct, 25.0);
        assert_eq!(snap.runtime_cold_rung_swaps, 0);
        assert!(snap.conservation_exact);
        assert!(!snap.custody_authorized);

        // Violate every SLO and trust-boundary invariant
        let mut bad_health = ok_health.clone();
        bad_health["custody_authorized"] = json!(true);
        let mut bad_status = ok_status.clone();
        bad_status["queues"]["total_queued"] = json!(30);
        bad_status["counters"]["runtime_cold_rung_swaps"] = json!(1);
        bad_status["performance_live_actual"]["peak_combined_rss_mib"] = json!(11_000.0);
        let bad_ledger = json!({
            "conservation_exact": false,
            "max_abs_conservation_delta_sats": 1
        });
        let bad_snap = evaluate_health_payloads(
            "127.0.0.1:18450",
            &bad_health,
            &bad_status,
            &bad_ledger,
            &slo,
        );
        assert!(!bad_snap.healthy);
        assert!(
            bad_snap
                .violations
                .iter()
                .any(|v| v.contains("SLO_QUEUE_SATURATION_EXCEEDED"))
        );
        assert!(
            bad_snap
                .violations
                .iter()
                .any(|v| v.contains("SLO_RSS_CEILING_EXCEEDED"))
        );
        assert!(
            bad_snap
                .violations
                .iter()
                .any(|v| v.contains("SLO_ZERO_COLD_SWAP_VIOLATED"))
        );
        assert!(
            bad_snap
                .violations
                .iter()
                .any(|v| v.contains("SLO_CONSERVATION_VIOLATED"))
        );
        assert!(
            bad_snap
                .violations
                .iter()
                .any(|v| v.contains("BOUNDARY_CUSTODY_VIOLATION"))
        );

        // End-to-end loopback HTTP scrape test for `evaluate_service_health`
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let h_body = serde_json::to_string(&ok_health).unwrap();
        let s_body = serde_json::to_string(&ok_status).unwrap();
        let l_body = serde_json::to_string(&ok_ledger).unwrap();

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /health ") {
                    &h_body
                } else if req.starts_with("GET /status?resources=1 ") {
                    &s_body
                } else {
                    &l_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
                let _ = stream.shutdown(Shutdown::Write);
            }
        });

        let live_snap = evaluate_service_health(&addr, &slo).unwrap();
        server.join().unwrap();
        assert!(live_snap.healthy, "violations: {:?}", live_snap.violations);
        assert_eq!(live_snap.profile, "bandwidth_first");
        assert_eq!(live_snap.network, "regtest");
    }

    #[test]
    fn binary_audit_and_local_path_hygiene_helpers_fail_closed() {
        let pid = std::process::id();
        let clean_bin = env::temp_dir().join(format!("shz_beta03_clean_bin_{pid}.tmp"));
        let tainted_bin = env::temp_dir().join(format!("shz_beta03_tainted_bin_{pid}.tmp"));

        fs::write(&clean_bin, b"MZ\0kernel32.dll\0ntdll.dll\0").unwrap();
        // Construct tainted bytes dynamically without embedding a contiguous CUDA DLL literal
        let mut tainted_bytes = b"MZ\0cudart64_12".to_vec();
        tainted_bytes.extend_from_slice(b".d");
        tainted_bytes.extend_from_slice(b"ll\0");
        fs::write(&tainted_bin, &tainted_bytes).unwrap();

        let clean = audit_release_binary("clean-bin", &clean_bin).unwrap();
        assert!(clean.zero_cuda_verified);
        assert_eq!(clean.cuda_dll_matches, 0);
        assert_eq!(clean.sha256.len(), 64);

        let tainted = audit_release_binary("tainted-bin", &tainted_bin).unwrap();
        assert!(!tainted.zero_cuda_verified);
        assert_eq!(tainted.cuda_dll_matches, 1);

        let _ = fs::remove_file(&clean_bin);
        let _ = fs::remove_file(&tainted_bin);

        // Local-path leak detector
        assert!(detect_local_path_leak("{\"repo\":\"https://example.org/org/repo\",\"ok\":true}").is_none());
        let win_leak = format!("{}:\\tmp\\artifact.json", 'D');
        assert_eq!(detect_local_path_leak(&win_leak), Some("windows_drive_path"));
        assert_eq!(detect_local_path_leak("/home/operator/work"), Some("unix_home_path"));
        assert_eq!(detect_local_path_leak("file:///tmp/x"), Some("file_uri_local_path"));
    }

    #[test]
    fn beta03_receipt_csv_and_html_auditors_enforce_boundaries_and_utf8_safety() {
        let pid = std::process::id();
        let tmp_dir = env::temp_dir().join(format!("shz_beta03_receipt_audit_{pid}"));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let good_dryrun = json!({
            "schema": "lightninger-beta-03/settlement-demo/v1",
            "all_passed": true,
            "broadcast_attempted": false,
            "conservation_exact": true,
            "runtime_cold_rung_swaps": 0,
            "boundary": Beta03ReleaseBoundary::default()
        });
        fs::write(
            tmp_dir.join("beta03_settlement_demo_testnet4_dryrun.json"),
            serde_json::to_string_pretty(&good_dryrun).unwrap(),
        )
        .unwrap();
        let ok_res = audit_beta03_json_receipt(
            &tmp_dir,
            "beta03_settlement_demo_testnet4_dryrun.json",
            false,
            true,
            false,
            true,
        );
        assert!(ok_res.passed, "expected pass, got: {}", ok_res.detail);

        // Flipping broadcast_attempted=true must fail closed
        let mut bad_dryrun = good_dryrun;
        bad_dryrun["broadcast_attempted"] = json!(true);
        fs::write(
            tmp_dir.join("beta03_settlement_demo_testnet4_dryrun.json"),
            serde_json::to_string_pretty(&bad_dryrun).unwrap(),
        )
        .unwrap();
        let bad_res = audit_beta03_json_receipt(
            &tmp_dir,
            "beta03_settlement_demo_testnet4_dryrun.json",
            false,
            true,
            false,
            true,
        );
        assert!(!bad_res.passed);
        assert!(bad_res.detail.contains("broadcast_attempted"));

        // Frontier CSV pass and non-zero swap failure
        fs::write(
            tmp_dir.join("beta03_perf_frozen_frontier.csv"),
            "run_id,runtime_cold_rung_swaps,conservation_exact\nMIXED_BW,0,true\n",
        )
        .unwrap();
        assert!(
            audit_beta03_frontier_csv(&tmp_dir, "beta03_perf_frozen_frontier.csv").passed
        );
        fs::write(
            tmp_dir.join("beta03_perf_frozen_frontier.csv"),
            "run_id,runtime_cold_rung_swaps,conservation_exact\nMIXED_BW,1,true\n",
        )
        .unwrap();
        assert!(
            !audit_beta03_frontier_csv(&tmp_dir, "beta03_perf_frozen_frontier.csv").passed
        );

        // HTML dashboard with multi-byte UTF-8 punctuation near boundary flags
        let html = "<!doctype html><html><body>\
            <p>LIGHTNINGER-BETA-03 \u{2014} Testnet4 Locked \u{00b7} L1 \u{2265} 100.36 b</p>\
            <code>custody_authorized=false</code> \u{2014} <td>mainnet_allowed</td><td>false</td>\
            </body></html>";
        fs::write(tmp_dir.join("beta03_sponsor_dashboard.html"), html).unwrap();
        let html_ok = audit_beta03_dashboard_html(&tmp_dir, "beta03_sponsor_dashboard.html");
        assert!(html_ok.passed, "expected HTML pass, got: {}", html_ok.detail);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
