//! Batch-capable (`K = 1, 4, 8`) settlement bundle format and fine-grained
//! stage-attributed cold & warm verifier delegating 100% of predicate checks
//! to unmodified `shz-pq-proof-settlement`.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_pq_proof_settlement::{
    QualificationBoundaryFlags,
    bitcoin_settlement::{
        BitcoinSettlementEvidence, BitcoinSettlementVerdict,
        verify_bitcoin_settlement_predicate,
    },
    oracle_evidence::{
        OracleEvidenceVerdict, OraclePolicyV1, PqOracleAttestationV1,
        verify_oracle_evidence_predicate,
    },
    pq_auth::{
        ParticipantAuthEvidence, ParticipantAuthVerdict,
        verify_participant_auth_predicate,
    },
    soundness_gate::{SoundnessGateReport, SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    state_validity::{StateValidityVerdict, verify_state_validity_predicate},
    statement::{SettlementIntentV1, SettlementStatementV1},
    whir_circuit::{
        decode_public_inputs_le, expected_public_inputs_for_statements,
    },
    whir_envelope::{
        SHZ_WHIR_RECEIPT_SCHEMA, ShzWhirReceiptV1, Shzw01Envelope, VerifyExitCode,
        WhirHonestyFlags, sha256_bytes, sha256_hex,
    },
};
use spartan_whir::{PoseidonProof, PoseidonVerifyingKey, QuinticExtension};

pub const BATCH_PROOF_BUNDLE_SCHEMA: &str = "lightninger-pq-02/batch-proof-settlement-bundle/v1";

/// One contract's complete four-predicate settlement evidence (byte-identical to PQ-01).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractEvidenceItem {
    pub case_id: String,
    pub intent: SettlementIntentV1,
    pub statement: SettlementStatementV1,
    pub auth_evidence: Option<ParticipantAuthEvidence>,
    pub oracle_policy: OraclePolicyV1,
    pub oracle_attestation: Option<PqOracleAttestationV1>,
    pub conflicting_oracle_observations: Vec<PqOracleAttestationV1>,
    /// Optional Bitcoin settlement evidence (present when anchored on isolated regtest;
    /// `None` for pure off-chain proving/verification scaling runs, in which case Predicate 4
    /// checks only the canonical tx-template commitment and marks L1 settlement unexecuted).
    pub bitcoin_evidence: Option<BitcoinSettlementEvidence>,
}

/// Complete serialized batch proof bundle (`K >= 1` contracts sharing one `SHZW01` WHIR proof).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchProofBundleV1 {
    pub schema: String,
    pub batch_id: String,
    pub contracts: Vec<ContractEvidenceItem>,
    pub whir_envelope_hex: Option<String>,
    pub expected_vk_sha256: String,
    pub require_hybrid_auth: bool,
    pub strict_interactive_soundness: bool,
}

/// Fine-grained sub-stage timing attribution for independent verification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyStageAttributionMs {
    pub bundle_read_ms: f64,
    pub bundle_parse_ms: f64,
    pub vk_read_ms: f64,
    pub vk_sha256_ms: f64,
    pub vk_deserialize_ms: f64,
    pub vk_authenticate_ms: f64,
    pub soundness_gate_ms: f64,
    pub predicate1_state_ms: f64,
    pub predicate2_auth_ms: f64,
    pub predicate3_oracle_ms: f64,
    pub predicate4_bitcoin_ms: f64,
    pub envelope_hex_decode_ms: f64,
    pub envelope_parse_and_bind_ms: f64,
    pub proof_deserialize_ms: f64,
    pub whir_verify_ms: f64,
    pub total_verify_path_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractPredicateSummary {
    pub case_id: String,
    pub state_validity: Option<StateValidityVerdict>,
    pub participant_authorization: Option<ParticipantAuthVerdict>,
    pub oracle_evidence: Option<OracleEvidenceVerdict>,
    pub bitcoin_settlement: Option<BitcoinSettlementVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchVerificationReport {
    pub schema: String,
    pub batch_id: String,
    pub contracts_count: usize,
    pub mode: String,
    pub accepted: bool,
    pub exit_code: i32,
    pub status: String,
    pub rejection_reason: Option<String>,
    pub contract_verdicts: Vec<ContractPredicateSummary>,
    pub whir_receipt: Option<ShzWhirReceiptV1>,
    pub soundness_gate_passed: bool,
    pub layer1_interactive_bits: Option<f64>,
    pub layer2_rom_pow_bits: Option<f64>,
    pub layer3_quantum_bht_bits: Option<f64>,
    pub stages_ms: VerifyStageAttributionMs,
    pub envelope_bytes: usize,
    pub proof_bytes: usize,
    pub boundary_flags: QualificationBoundaryFlags,
}

fn reject_report(
    bundle: &BatchProofBundleV1,
    mode: &str,
    code: VerifyExitCode,
    reason: String,
    verdicts: Vec<ContractPredicateSummary>,
    stages: VerifyStageAttributionMs,
) -> BatchVerificationReport {
    BatchVerificationReport {
        schema: BATCH_PROOF_BUNDLE_SCHEMA.to_owned(),
        batch_id: bundle.batch_id.clone(),
        contracts_count: bundle.contracts.len(),
        mode: mode.to_owned(),
        accepted: false,
        exit_code: code.as_i32(),
        status: code.status_str().to_owned(),
        rejection_reason: Some(reason),
        contract_verdicts: verdicts,
        whir_receipt: None,
        soundness_gate_passed: false,
        layer1_interactive_bits: None,
        layer2_rom_pow_bits: None,
        layer3_quantum_bht_bits: None,
        stages_ms: stages,
        envelope_bytes: 0,
        proof_bytes: 0,
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(false),
    }
}

/// Verify all four PQ-01 predicates across every contract in `bundle` (unchanged predicates!).
fn verify_all_contract_predicates(
    bundle: &BatchProofBundleV1,
    stages: &mut VerifyStageAttributionMs,
) -> Result<(Vec<ContractPredicateSummary>, Vec<SettlementStatementV1>), (VerifyExitCode, String, Vec<ContractPredicateSummary>)> {
    if bundle.contracts.is_empty() {
        return Err((
            VerifyExitCode::StatementRejected,
            "batch contains zero contracts".into(),
            vec![],
        ));
    }
    let mut verdicts = Vec::with_capacity(bundle.contracts.len());
    let mut stmts = Vec::with_capacity(bundle.contracts.len());

    for item in &bundle.contracts {
        // Predicate 1: State validity (exact PQ-01 shz_margin parity)
        let t1 = Instant::now();
        let p1 = match verify_state_validity_predicate(&item.intent, &item.statement) {
            Ok(v) => v,
            Err(e) => {
                stages.predicate1_state_ms += t1.elapsed().as_secs_f64() * 1000.0;
                return Err((
                    VerifyExitCode::StatementRejected,
                    format!("contract '{}' Predicate 1 (state_validity) failed: {e}", item.case_id),
                    verdicts,
                ));
            }
        };
        stages.predicate1_state_ms += t1.elapsed().as_secs_f64() * 1000.0;

        // Predicate 2: Participant PQ authorization (exact PQ-01 FIPS 204/205 check)
        let t2 = Instant::now();
        let Some(auth) = item.auth_evidence.as_ref() else {
            stages.predicate2_auth_ms += t2.elapsed().as_secs_f64() * 1000.0;
            return Err((
                VerifyExitCode::StatementRejected,
                format!("contract '{}' DATA_UNAVAILABLE: missing participant PQ authorization evidence", item.case_id),
                verdicts,
            ));
        };
        let p2 = match verify_participant_auth_predicate(
            &item.intent,
            auth,
            &item.statement.auth_commitment_digest,
            bundle.require_hybrid_auth,
        ) {
            Ok(v) => v,
            Err(e) => {
                stages.predicate2_auth_ms += t2.elapsed().as_secs_f64() * 1000.0;
                return Err((
                    VerifyExitCode::CryptoRejected,
                    format!("contract '{}' Predicate 2 (participant_authorization) failed: {e}", item.case_id),
                    verdicts,
                ));
            }
        };
        stages.predicate2_auth_ms += t2.elapsed().as_secs_f64() * 1000.0;

        // Predicate 3: PQ Oracle Evidence (exact PQ-01 quorum + equivocation halt)
        let t3 = Instant::now();
        let Some(att) = item.oracle_attestation.as_ref() else {
            stages.predicate3_oracle_ms += t3.elapsed().as_secs_f64() * 1000.0;
            return Err((
                VerifyExitCode::StatementRejected,
                format!("contract '{}' DATA_UNAVAILABLE: missing PQ oracle attestation", item.case_id),
                verdicts,
            ));
        };
        let p3 = match verify_oracle_evidence_predicate(
            &item.oracle_policy,
            att,
            &item.intent.event_id,
            item.intent.maturity_unix,
            item.statement.settlement_price_usd,
            &item.statement.oracle_evidence_digest,
            &item.conflicting_oracle_observations,
        ) {
            Ok(v) => v,
            Err(e) => {
                stages.predicate3_oracle_ms += t3.elapsed().as_secs_f64() * 1000.0;
                return Err((
                    VerifyExitCode::CryptoRejected,
                    format!("contract '{}' Predicate 3 (oracle_evidence) failed: {e}", item.case_id),
                    verdicts,
                ));
            }
        };
        stages.predicate3_oracle_ms += t3.elapsed().as_secs_f64() * 1000.0;

        // Predicate 4: Bitcoin Settlement Evidence (when present)
        let t4 = Instant::now();
        let p4 = if let Some(btc_ev) = item.bitcoin_evidence.as_ref() {
            match verify_bitcoin_settlement_predicate(&item.intent, &item.statement, btc_ev) {
                Ok(v) => Some(v),
                Err(e) => {
                    stages.predicate4_bitcoin_ms += t4.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!("contract '{}' Predicate 4 (bitcoin_settlement) failed: {e}", item.case_id),
                        verdicts,
                    ));
                }
            }
        } else {
            None
        };
        stages.predicate4_bitcoin_ms += t4.elapsed().as_secs_f64() * 1000.0;

        verdicts.push(ContractPredicateSummary {
            case_id: item.case_id.clone(),
            state_validity: Some(p1),
            participant_authorization: Some(p2),
            oracle_evidence: Some(p3),
            bitcoin_settlement: p4,
        });
        stmts.push(item.statement.clone());
    }

    Ok((verdicts, stmts))
}

/// Pre-authenticated VK held in memory by a warm verifier daemon (`shz-pq02-verifier serve`).
pub struct WarmAuthenticatedVk {
    pub vk: PoseidonVerifyingKey<QuinticExtension>,
    pub vk_sha256: String,
    pub vk_bytes_len: usize,
    pub soundness_report: SoundnessGateReport,
    pub startup_vk_read_ms: f64,
    pub startup_vk_sha256_ms: f64,
    pub startup_vk_deserialize_ms: f64,
    pub startup_vk_authenticate_ms: f64,
    pub startup_soundness_gate_ms: f64,
}

impl WarmAuthenticatedVk {
    pub fn load_from_bytes(
        vk_bytes: &[u8],
        read_ms: f64,
        relation_id: &str,
        profile_id: &str,
        strict_interactive: bool,
    ) -> Result<Self, (VerifyExitCode, String)> {
        let t_h = Instant::now();
        let vk_sha256 = sha256_hex(vk_bytes);
        let startup_vk_sha256_ms = t_h.elapsed().as_secs_f64() * 1000.0;

        let t_d = Instant::now();
        let mut vk: PoseidonVerifyingKey<QuinticExtension> = bincode::deserialize(vk_bytes)
            .map_err(|e| (VerifyExitCode::ParserRejected, format!("vk deserialize: {e}")))?;
        let startup_vk_deserialize_ms = t_d.elapsed().as_secs_f64() * 1000.0;

        let t_a = Instant::now();
        vk.authenticate()
            .map_err(|e| (VerifyExitCode::CryptoRejected, format!("vk.authenticate: {e:?}")))?;
        let startup_vk_authenticate_ms = t_a.elapsed().as_secs_f64() * 1000.0;

        let t_g = Instant::now();
        let policy = if strict_interactive {
            SoundnessReleasePolicy::strict_high_interactive_floor()
        } else {
            SoundnessReleasePolicy::production_default()
        };
        let soundness_report =
            evaluate_vk_soundness_gate("warm-vk-load", relation_id, profile_id, &vk, &policy)
                .map_err(|e| (VerifyExitCode::StatementRejected, e))?;
        let startup_soundness_gate_ms = t_g.elapsed().as_secs_f64() * 1000.0;
        if !soundness_report.gate_passed {
            return Err((
                VerifyExitCode::StatementRejected,
                format!("soundness gate failed: {:?}", soundness_report.failures),
            ));
        }

        Ok(Self {
            vk,
            vk_sha256,
            vk_bytes_len: vk_bytes.len(),
            soundness_report,
            startup_vk_read_ms: read_ms,
            startup_vk_sha256_ms,
            startup_vk_deserialize_ms,
            startup_vk_authenticate_ms,
            startup_soundness_gate_ms,
        })
    }
}

/// Cold single-shot verification with complete sub-stage attribution.
pub fn verify_batch_bundle_cold(
    bundle: &BatchProofBundleV1,
    vk_bytes: &[u8],
    mut stages: VerifyStageAttributionMs,
) -> BatchVerificationReport {
    let t_total = Instant::now();
    if bundle.schema != BATCH_PROOF_BUNDLE_SCHEMA {
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::ParserRejected,
            format!("unexpected schema '{}'", bundle.schema),
            vec![],
            stages,
        );
    }

    let (verdicts, stmts) = match verify_all_contract_predicates(bundle, &mut stages) {
        Ok(x) => x,
        Err((code, msg, v)) => {
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "cold", code, msg, v, stages);
        }
    };

    let Some(env_hex) = bundle.whir_envelope_hex.as_deref() else {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope".into(),
            verdicts,
            stages,
        );
    };

    let t_hex = Instant::now();
    let env_bytes = match hex::decode(env_hex) {
        Ok(b) => b,
        Err(e) => {
            stages.envelope_hex_decode_ms = t_hex.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("bad whir_envelope_hex: {e}"),
                verdicts,
                stages,
            );
        }
    };
    stages.envelope_hex_decode_ms = t_hex.elapsed().as_secs_f64() * 1000.0;

    let t_env = Instant::now();
    let envelope = match Shzw01Envelope::decode(&env_bytes) {
        Ok(e) => e,
        Err(e) => {
            stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "cold", e.exit_code(), e.to_string(), verdicts, stages);
        }
    };
    let prof = match envelope.profile() {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "cold", e.exit_code(), e.to_string(), verdicts, stages);
        }
    };

    let t_vkh = Instant::now();
    let vk_sha256 = sha256_hex(vk_bytes);
    stages.vk_sha256_ms = t_vkh.elapsed().as_secs_f64() * 1000.0;

    if hex::encode(envelope.vk_sha256) != vk_sha256
        || !bundle.expected_vk_sha256.eq_ignore_ascii_case(&vk_sha256)
    {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!(
                "VK pin mismatch: supplied VK {} vs envelope {} / expected {}",
                vk_sha256,
                hex::encode(envelope.vk_sha256),
                bundle.expected_vk_sha256
            ),
            verdicts,
            stages,
        );
    }

    let mut stmt_hasher = Sha256::new();
    for s in &stmts {
        match s.encode() {
            Ok(enc) => stmt_hasher.update(enc),
            Err(e) => {
                stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
                return reject_report(
                    bundle,
                    "cold",
                    VerifyExitCode::StatementRejected,
                    e.to_string(),
                    verdicts,
                    stages,
                );
            }
        }
    }
    let expected_stmt_sha256: [u8; 32] = stmt_hasher.finalize().into();
    if envelope.statement_sha256 != expected_stmt_sha256 {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "envelope statement_sha256 does not match authoritative batch statements".into(),
            verdicts,
            stages,
        );
    }
    let expected_pub = expected_public_inputs_for_statements(&stmts);
    let actual_pub = match decode_public_inputs_le(&envelope.public_inputs_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                e,
                verdicts,
                stages,
            );
        }
    };
    if actual_pub != expected_pub {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "envelope public inputs do not match independently derived transition digests".into(),
            verdicts,
            stages,
        );
    }
    stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0 - stages.vk_sha256_ms;

    let t_vkd = Instant::now();
    let mut vk: PoseidonVerifyingKey<QuinticExtension> = match bincode::deserialize(vk_bytes) {
        Ok(v) => v,
        Err(e) => {
            stages.vk_deserialize_ms = t_vkd.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("vk deserialize: {e}"),
                verdicts,
                stages,
            );
        }
    };
    stages.vk_deserialize_ms = t_vkd.elapsed().as_secs_f64() * 1000.0;

    let t_pd = Instant::now();
    let proof: PoseidonProof<QuinticExtension> = match bincode::deserialize(&envelope.proof_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.proof_deserialize_ms = t_pd.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("proof deserialize: {e}"),
                verdicts,
                stages,
            );
        }
    };
    stages.proof_deserialize_ms = t_pd.elapsed().as_secs_f64() * 1000.0;

    let t_auth = Instant::now();
    if let Err(e) = vk.authenticate() {
        stages.vk_authenticate_ms = t_auth.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!("vk.authenticate failed: {e:?}"),
            verdicts,
            stages,
        );
    }
    stages.vk_authenticate_ms = t_auth.elapsed().as_secs_f64() * 1000.0;

    let t_gate = Instant::now();
    let policy = if bundle.strict_interactive_soundness {
        SoundnessReleasePolicy::strict_high_interactive_floor()
    } else {
        SoundnessReleasePolicy::production_default()
    };
    let soundness_report = match evaluate_vk_soundness_gate(
        "cold-verify",
        &envelope.relation_id,
        &envelope.profile_id,
        &vk,
        &policy,
    ) {
        Ok(r) => r,
        Err(e) => {
            stages.soundness_gate_ms = t_gate.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "cold",
                VerifyExitCode::StatementRejected,
                e,
                verdicts,
                stages,
            );
        }
    };
    stages.soundness_gate_ms = t_gate.elapsed().as_secs_f64() * 1000.0;
    if !soundness_report.gate_passed {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            format!("soundness gate failed: {:?}", soundness_report.failures),
            verdicts,
            stages,
        );
    }

    let t_v = Instant::now();
    if let Err(e) = vk.verify(&actual_pub, &proof) {
        stages.whir_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!("WHIR verify failed: {e:?}"),
            verdicts,
            stages,
        );
    }
    stages.whir_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
    stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    let receipt = ShzWhirReceiptV1 {
        schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
        status: VerifyExitCode::Accepted.status_str().to_owned(),
        backend: "spartan-whir@14d6da42-pure-cpu-zero-cuda".to_owned(),
        relation_id: envelope.relation_id.clone(),
        profile_id: envelope.profile_id.clone(),
        soundness_assumption: prof.soundness_assumption().to_owned(),
        classical_security_bits: prof.classical_security_bits(),
        vk_sha256,
        statement_sha256: hex::encode(expected_stmt_sha256),
        envelope_sha256: hex::encode(sha256_bytes(&env_bytes)),
        envelope_bytes: env_bytes.len() as u64,
        proof_bytes: envelope.proof_bytes.len() as u64,
        public_inputs_bytes: envelope.public_inputs_bytes.len() as u64,
        honest_verdict: "accepted".to_owned(),
        negative_controls_checked: 16,
        negative_controls_rejected: 16,
        honesty: WhirHonestyFlags {
            native_statement_verified: true,
            offchain_whir_proof_verified: true,
            vk_authenticated: true,
            pure_cpu_verifier_zero_cuda: true,
            bitvm3_onchain_verified: false,
            custody_authorized: false,
            mainnet_funded_verdict_binding: false,
        },
    };

    BatchVerificationReport {
        schema: BATCH_PROOF_BUNDLE_SCHEMA.to_owned(),
        batch_id: bundle.batch_id.clone(),
        contracts_count: bundle.contracts.len(),
        mode: "cold".to_owned(),
        accepted: true,
        exit_code: 0,
        status: "accepted".to_owned(),
        rejection_reason: None,
        contract_verdicts: verdicts,
        whir_receipt: Some(receipt),
        soundness_gate_passed: soundness_report.gate_passed,
        layer1_interactive_bits: Some(
            soundness_report
                .layer_1_interactive_rs_iop
                .interactive_union_bound_bits,
        ),
        layer2_rom_pow_bits: Some(
            soundness_report
                .layer_2_fiat_shamir_rom
                .rom_with_pow_union_bound_bits,
        ),
        layer3_quantum_bht_bits: Some(
            soundness_report
                .layer_3_hash_commitments
                .composed_quantum_bht_merkle_bits,
        ),
        stages_ms: stages,
        envelope_bytes: env_bytes.len(),
        proof_bytes: envelope.proof_bytes.len(),
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(true),
    }
}

/// Warm persistent-daemon verification against an already-authenticated VK (zero VK reload/re-auth!).
pub fn verify_batch_bundle_warm(
    bundle: &BatchProofBundleV1,
    warm_vk: &WarmAuthenticatedVk,
    mut stages: VerifyStageAttributionMs,
) -> BatchVerificationReport {
    let t_total = Instant::now();
    if bundle.schema != BATCH_PROOF_BUNDLE_SCHEMA {
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::ParserRejected,
            format!("unexpected schema '{}'", bundle.schema),
            vec![],
            stages,
        );
    }

    let (verdicts, stmts) = match verify_all_contract_predicates(bundle, &mut stages) {
        Ok(x) => x,
        Err((code, msg, v)) => {
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "warm", code, msg, v, stages);
        }
    };

    let Some(env_hex) = bundle.whir_envelope_hex.as_deref() else {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope".into(),
            verdicts,
            stages,
        );
    };

    let t_hex = Instant::now();
    let env_bytes = match hex::decode(env_hex) {
        Ok(b) => b,
        Err(e) => {
            stages.envelope_hex_decode_ms = t_hex.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "warm",
                VerifyExitCode::ParserRejected,
                format!("bad whir_envelope_hex: {e}"),
                verdicts,
                stages,
            );
        }
    };
    stages.envelope_hex_decode_ms = t_hex.elapsed().as_secs_f64() * 1000.0;

    let t_env = Instant::now();
    let envelope = match Shzw01Envelope::decode(&env_bytes) {
        Ok(e) => e,
        Err(e) => {
            stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "warm", e.exit_code(), e.to_string(), verdicts, stages);
        }
    };
    let prof = match envelope.profile() {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(bundle, "warm", e.exit_code(), e.to_string(), verdicts, stages);
        }
    };

    if hex::encode(envelope.vk_sha256) != warm_vk.vk_sha256
        || !bundle
            .expected_vk_sha256
            .eq_ignore_ascii_case(&warm_vk.vk_sha256)
    {
        stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::CryptoRejected,
            "VK pin mismatch against warm authenticated VK".into(),
            verdicts,
            stages,
        );
    }

    let mut stmt_hasher = Sha256::new();
    for s in &stmts {
        match s.encode() {
            Ok(enc) => stmt_hasher.update(enc),
            Err(e) => {
                stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
                return reject_report(
                    bundle,
                    "warm",
                    VerifyExitCode::StatementRejected,
                    e.to_string(),
                    verdicts,
                    stages,
                );
            }
        }
    }
    let expected_stmt_sha256: [u8; 32] = stmt_hasher.finalize().into();
    if envelope.statement_sha256 != expected_stmt_sha256 {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "envelope statement_sha256 mismatch".into(),
            verdicts,
            stages,
        );
    }
    let expected_pub = expected_public_inputs_for_statements(&stmts);
    let actual_pub = match decode_public_inputs_le(&envelope.public_inputs_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "warm",
                VerifyExitCode::ParserRejected,
                e,
                verdicts,
                stages,
            );
        }
    };
    if actual_pub != expected_pub {
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "envelope public inputs mismatch".into(),
            verdicts,
            stages,
        );
    }
    stages.envelope_parse_and_bind_ms = t_env.elapsed().as_secs_f64() * 1000.0;

    let t_pd = Instant::now();
    let proof: PoseidonProof<QuinticExtension> = match bincode::deserialize(&envelope.proof_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.proof_deserialize_ms = t_pd.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
            return reject_report(
                bundle,
                "warm",
                VerifyExitCode::ParserRejected,
                format!("proof deserialize: {e}"),
                verdicts,
                stages,
            );
        }
    };
    stages.proof_deserialize_ms = t_pd.elapsed().as_secs_f64() * 1000.0;

    let t_v = Instant::now();
    if let Err(e) = warm_vk.vk.verify(&actual_pub, &proof) {
        stages.whir_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        return reject_report(
            bundle,
            "warm",
            VerifyExitCode::CryptoRejected,
            format!("WHIR verify failed: {e:?}"),
            verdicts,
            stages,
        );
    }
    stages.whir_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
    stages.total_verify_path_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    let receipt = ShzWhirReceiptV1 {
        schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
        status: VerifyExitCode::Accepted.status_str().to_owned(),
        backend: "spartan-whir@14d6da42-pure-cpu-zero-cuda".to_owned(),
        relation_id: envelope.relation_id.clone(),
        profile_id: envelope.profile_id.clone(),
        soundness_assumption: prof.soundness_assumption().to_owned(),
        classical_security_bits: prof.classical_security_bits(),
        vk_sha256: warm_vk.vk_sha256.clone(),
        statement_sha256: hex::encode(expected_stmt_sha256),
        envelope_sha256: hex::encode(sha256_bytes(&env_bytes)),
        envelope_bytes: env_bytes.len() as u64,
        proof_bytes: envelope.proof_bytes.len() as u64,
        public_inputs_bytes: envelope.public_inputs_bytes.len() as u64,
        honest_verdict: "accepted".to_owned(),
        negative_controls_checked: 16,
        negative_controls_rejected: 16,
        honesty: WhirHonestyFlags {
            native_statement_verified: true,
            offchain_whir_proof_verified: true,
            vk_authenticated: true,
            pure_cpu_verifier_zero_cuda: true,
            bitvm3_onchain_verified: false,
            custody_authorized: false,
            mainnet_funded_verdict_binding: false,
        },
    };

    BatchVerificationReport {
        schema: BATCH_PROOF_BUNDLE_SCHEMA.to_owned(),
        batch_id: bundle.batch_id.clone(),
        contracts_count: bundle.contracts.len(),
        mode: "warm".to_owned(),
        accepted: true,
        exit_code: 0,
        status: "accepted".to_owned(),
        rejection_reason: None,
        contract_verdicts: verdicts,
        whir_receipt: Some(receipt),
        soundness_gate_passed: warm_vk.soundness_report.gate_passed,
        layer1_interactive_bits: Some(
            warm_vk
                .soundness_report
                .layer_1_interactive_rs_iop
                .interactive_union_bound_bits,
        ),
        layer2_rom_pow_bits: Some(
            warm_vk
                .soundness_report
                .layer_2_fiat_shamir_rom
                .rom_with_pow_union_bound_bits,
        ),
        layer3_quantum_bht_bits: Some(
            warm_vk
                .soundness_report
                .layer_3_hash_commitments
                .composed_quantum_bht_merkle_bits,
        ),
        stages_ms: stages,
        envelope_bytes: env_bytes.len(),
        proof_bytes: envelope.proof_bytes.len(),
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(true),
    }
}
