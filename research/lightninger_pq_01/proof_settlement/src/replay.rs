//! Deterministic fixed synthetic contracts, serialized `ProofSettlementBundle`
//! replay, independent four-predicate + WHIR verification pipeline, and
//! benchmark statistics (`p50`, `p95`, `mean`, `min`, `max`, Peak RSS).

use serde::{Deserialize, Serialize};
use shz_margin::InverseContractSpec;

use crate::{
    bitcoin_settlement::{
        BitcoinSettlementEvidence, BitcoinSettlementVerdict, verify_bitcoin_settlement_predicate,
    },
    oracle_evidence::{
        OracleEvidenceVerdict, OraclePolicyV1, PqOracleAttestationV1,
        verify_oracle_evidence_predicate,
    },
    pq_auth::{
        ParticipantAuthEvidence, ParticipantAuthVerdict, verify_participant_auth_predicate,
    },
    state_validity::{StateValidityVerdict, verify_state_validity_predicate},
    statement::{SettlementIntentV1, SettlementStatementV1},
    whir_circuit::{WhirVerificationOutcome, verify_settlement_whir_cold},
    whir_envelope::VerifyExitCode,
};

/// Fixed deterministic synthetic contract specification used identically across
/// baseline DLC/adaptor runs and proof-settlement runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticContractCase {
    pub case_id: &'static str,
    pub description: &'static str,
    pub usd_notional: u64,
    pub entry_price_usd: u64,
    pub long_leverage_bps: u32,
    pub short_leverage_bps: u32,
    pub settlement_price_usd: u64,
    pub fee_sats: u64,
    pub max_fee_sats: u64,
    pub anchor_sats: u64,
    pub dispute_csv_blocks: u16,
    pub cet_max_error_sats: u64,
}

impl SyntheticContractCase {
    pub fn spec(&self) -> InverseContractSpec {
        InverseContractSpec::from_leverages_v0(
            self.usd_notional,
            self.entry_price_usd,
            self.long_leverage_bps,
            self.short_leverage_bps,
        )
        .expect("valid fixed synthetic contract spec")
    }
}

/// Five fixed synthetic BTC/USD inverse contracts spanning symmetric leverage,
/// covered 1x synthetic-USD (`SatsHedge`), short win, liquidation clamping, and
/// the canonical `shz-espresso-01` `$100` fixture.
pub fn fixed_synthetic_contracts() -> Vec<SyntheticContractCase> {
    vec![
        SyntheticContractCase {
            case_id: "C1_PERP_10X_LONG_WIN",
            description: "$1,000 10x/10x BTC/USD perp @ $100,000 -> $104,000 (Long wins)",
            usd_notional: 1_000,
            entry_price_usd: 100_000,
            long_leverage_bps: 100_000,
            short_leverage_bps: 100_000,
            settlement_price_usd: 104_000,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C2_SATSHEDGE_1X_COVERED",
            description: "$2,000 2x Long / 1x Covered SatsHedge Short @ $100,000 -> $115,000",
            usd_notional: 2_000,
            entry_price_usd: 100_000,
            long_leverage_bps: 20_000,
            short_leverage_bps: 10_000,
            settlement_price_usd: 115_000,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C3_PERP_5X_SHORT_WIN",
            description: "$500 5x/5x BTC/USD perp @ $100,000 -> $92,000 (Short wins)",
            usd_notional: 500,
            entry_price_usd: 100_000,
            long_leverage_bps: 50_000,
            short_leverage_bps: 50_000,
            settlement_price_usd: 92_000,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C4_PERP_10X_LIQ_CLAMP",
            description: "$1,000 10x/10x BTC/USD perp @ $100,000 -> $85,000 (Long liquidated -> 0 sats clamp)",
            usd_notional: 1_000,
            entry_price_usd: 100_000,
            long_leverage_bps: 100_000,
            short_leverage_bps: 100_000,
            settlement_price_usd: 85_000,
            fee_sats: 1_500,
            max_fee_sats: 3_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 250,
        },
        SyntheticContractCase {
            case_id: "C5_SHZ_ESPRESSO_CANONICAL",
            description: "$100 2x Long / 1x Covered Short @ $100,000 -> $110,000 (canonical shz-espresso-01 fixture)",
            usd_notional: 100,
            entry_price_usd: 100_000,
            long_leverage_bps: 20_000,
            short_leverage_bps: 10_000,
            settlement_price_usd: 110_000,
            fee_sats: 2_500,
            max_fee_sats: 5_000,
            anchor_sats: 330,
            dispute_csv_blocks: 6,
            cet_max_error_sats: 50,
        },
    ]
}

/// Complete self-contained proof-settlement artifact verified out-of-process by `shz-pq-verifier`.
/// Data-availability rule: all fields MUST be present; missing/empty proof or evidence fails closed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofSettlementBundleV1 {
    pub schema: String,
    pub case_id: String,
    pub intent: SettlementIntentV1,
    pub statement: SettlementStatementV1,
    pub auth_evidence: Option<ParticipantAuthEvidence>,
    pub oracle_policy: OraclePolicyV1,
    pub oracle_attestation: Option<PqOracleAttestationV1>,
    pub conflicting_oracle_observations: Vec<PqOracleAttestationV1>,
    pub bitcoin_evidence: BitcoinSettlementEvidence,
    /// Hex-encoded `SHZW01` wire envelope (or `None` to test data-availability fail-closed!).
    pub whir_envelope_hex: Option<String>,
    pub expected_vk_sha256: String,
    pub require_hybrid_auth: bool,
    pub strict_interactive_soundness: bool,
}

pub const PROOF_SETTLEMENT_BUNDLE_SCHEMA: &str = "lightninger-pq-01/proof-settlement-bundle/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FourPredicateVerificationReport {
    pub schema: String,
    pub case_id: String,
    pub accepted: bool,
    pub exit_code: i32,
    pub status: String,
    pub state_validity: Option<StateValidityVerdict>,
    pub participant_authorization: Option<ParticipantAuthVerdict>,
    pub oracle_evidence: Option<OracleEvidenceVerdict>,
    pub bitcoin_settlement: Option<BitcoinSettlementVerdict>,
    pub whir_verification: Option<WhirVerificationOutcome>,
    pub rejection_reason: Option<String>,
    pub boundary_flags: crate::QualificationBoundaryFlags,
}

/// Independently verify ALL FOUR explicit predicates + Spartan-WHIR proof + 4-layer soundness
/// release gate from scratch with zero trusted booleans from the prover.
pub fn verify_proof_settlement_bundle(
    bundle: &ProofSettlementBundleV1,
    vk_bytes: &[u8],
) -> FourPredicateVerificationReport {
    let make_reject = |code: VerifyExitCode, reason: String| FourPredicateVerificationReport {
        schema: PROOF_SETTLEMENT_BUNDLE_SCHEMA.to_owned(),
        case_id: bundle.case_id.clone(),
        accepted: false,
        exit_code: code.as_i32(),
        status: code.status_str().to_owned(),
        state_validity: None,
        participant_authorization: None,
        oracle_evidence: None,
        bitcoin_settlement: None,
        whir_verification: None,
        rejection_reason: Some(reason),
        boundary_flags: crate::QualificationBoundaryFlags::default_research_boundary(false),
    };

    if bundle.schema != PROOF_SETTLEMENT_BUNDLE_SCHEMA {
        return make_reject(
            VerifyExitCode::ParserRejected,
            format!("unexpected bundle schema '{}'", bundle.schema),
        );
    }

    // Fail-closed data availability checks: NEVER accept missing proof/auth/oracle data!
    let Some(auth) = &bundle.auth_evidence else {
        return make_reject(
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing participant PQ authorization evidence".into(),
        );
    };
    let Some(oracle_att) = &bundle.oracle_attestation else {
        return make_reject(
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing PQ oracle attestation evidence".into(),
        );
    };
    let Some(env_hex) = &bundle.whir_envelope_hex else {
        return make_reject(
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope".into(),
        );
    };
    let env_bytes = match hex::decode(env_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return make_reject(
                VerifyExitCode::ParserRejected,
                "DATA_UNAVAILABLE: empty or invalid whir_envelope_hex".into(),
            );
        }
    };

    // Predicate 1: State Validity (exact inverse math, zero-fee conservation, state/nullifier chain)
    let p1 = match verify_state_validity_predicate(&bundle.intent, &bundle.statement) {
        Ok(v) => v,
        Err(e) => {
            return make_reject(
                VerifyExitCode::StatementRejected,
                format!("Predicate 1 (state_validity) failed: {e}"),
            );
        }
    };

    // Predicate 2: Participant Authorization (FIPS 204/205 PQ auth, no classical downgrade)
    let p2 = match verify_participant_auth_predicate(
        &bundle.intent,
        auth,
        &bundle.statement.auth_commitment_digest,
        bundle.require_hybrid_auth,
    ) {
        Ok(v) => v,
        Err(e) => {
            return make_reject(
                VerifyExitCode::CryptoRejected,
                format!("Predicate 2 (participant_authorization) failed: {e}"),
            );
        }
    };

    // Predicate 3: Oracle Evidence (PQ t-of-n quorum + equivocation guard)
    let p3 = match verify_oracle_evidence_predicate(
        &bundle.oracle_policy,
        oracle_att,
        &bundle.intent.event_id,
        bundle.intent.maturity_unix,
        bundle.statement.settlement_price_usd,
        &bundle.statement.oracle_evidence_digest,
        &bundle.conflicting_oracle_observations,
    ) {
        Ok(v) => v,
        Err(e) => {
            return make_reject(
                VerifyExitCode::CryptoRejected,
                format!("Predicate 3 (oracle_evidence) failed: {e}"),
            );
        }
    };

    // Predicate 4: Bitcoin Settlement Template & OP_RETURN Anchor
    let p4 = match verify_bitcoin_settlement_predicate(
        &bundle.intent,
        &bundle.statement,
        &bundle.bitcoin_evidence,
    ) {
        Ok(v) => v,
        Err(e) => {
            return make_reject(
                VerifyExitCode::StatementRejected,
                format!("Predicate 4 (bitcoin_settlement) failed: {e}"),
            );
        }
    };

    // Spartan-WHIR Cryptographic Proof + 4-Layer Soundness Gate
    let whir = match verify_settlement_whir_cold(
        &env_bytes,
        vk_bytes,
        Some(&bundle.expected_vk_sha256),
        std::slice::from_ref(&bundle.statement),
        bundle.strict_interactive_soundness,
    ) {
        Ok(w) => w,
        Err((code, msg)) => {
            return make_reject(code, format!("WHIR proof verification failed: {msg}"));
        }
    };

    FourPredicateVerificationReport {
        schema: PROOF_SETTLEMENT_BUNDLE_SCHEMA.to_owned(),
        case_id: bundle.case_id.clone(),
        accepted: true,
        exit_code: VerifyExitCode::Accepted.as_i32(),
        status: VerifyExitCode::Accepted.status_str().to_owned(),
        state_validity: Some(p1),
        participant_authorization: Some(p2),
        oracle_evidence: Some(p3),
        bitcoin_settlement: Some(p4),
        whir_verification: Some(whir),
        rejection_reason: None,
        boundary_flags: crate::QualificationBoundaryFlags::default_research_boundary(true),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencySummary {
    pub samples: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

impl LatencySummary {
    pub fn from_samples(raw: &[f64]) -> Self {
        assert!(!raw.is_empty(), "at least one latency sample required");
        let mut s = raw.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let n = s.len();
        let mean_ms = s.iter().sum::<f64>() / (n as f64);
        let pct = |p: f64| -> f64 {
            let idx = ((n - 1) as f64 * p).ceil() as usize;
            s[idx.min(n - 1)]
        };
        let p50_ms = if n % 2 == 1 {
            s[n / 2]
        } else {
            0.5 * (s[n / 2 - 1] + s[n / 2])
        };
        Self {
            samples: n,
            min_ms: s[0],
            p50_ms,
            p95_ms: pct(0.95),
            max_ms: s[n - 1],
            mean_ms,
        }
    }
}

/// Safe, `#![forbid(unsafe_code)]` current-process peak RSS reader in MiB
/// (Linux `/proc/self/status` `VmHWM`; Windows PowerShell `PeakWorkingSet64`).
pub fn current_process_peak_rss_mib() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = std::fs::read_to_string("/proc/self/status") {
            for line in txt.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
                        return Some(kb / 1024.0);
                    }
                }
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let pid = std::process::id();
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).PeakWorkingSet64"),
            ])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let bytes = s.trim().parse::<f64>().ok()?;
        Some(bytes / (1024.0 * 1024.0))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}
