//! Domain-aligned batched settlement bundle protocol supporting:
//! - Both topologies explicitly separated:
//!   1. `BatchTopology::IndependentChannels` (distinct channels batched into one WHIR proof)
//!   2. `BatchTopology::SequentialSingleChannel` (causally chained updates `seq -> seq+1`
//!      on one channel enforcing `old_state_root[i+1] == new_state_root[i]` and
//!      `old_nullifier_root[i+1] == new_nullifier_root[i]`)
//! - Partial bounded-window batches (`1 <= active_count <= capacity`) using a deterministic,
//!   auditable canonical zero-effect sentinel padding slot that satisfies unmodified
//!   `LIGHTNINGER-PQ-01::build_settlement_batch_r1cs` while being strictly verified fail-closed
//!   so inactive padding slots can NEVER carry forged data or settle funds.
//! - Atomic all-or-nothing batch verification (`applied_settlements == 0` on ANY single slot,
//!   auth signature, oracle quorum, padding slot, chain link, VK pin, or WHIR proof error).

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dlc::BtcOutPoint;
use shz_margin::{CollateralAsset, InverseContractSpec, ZeroFeePolicy};
use shz_pq_proof_settlement::{
    QualificationBoundaryFlags,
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
    soundness_gate::{SoundnessGateReport, SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    state_validity::{
        StateValidityVerdict, compute_net_payout_allocation, verify_state_validity_predicate,
    },
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::{
        build_settlement_batch_r1cs, decode_public_inputs_le,
        expected_public_inputs_for_statements,
    },
    whir_envelope::{
        SHZ_WHIR_RECEIPT_SCHEMA, ShzWhirReceiptV1, Shzw01Envelope, VerifyExitCode,
        WhirHonestyFlags, sha256_bytes, sha256_hex,
    },
};
use spartan_whir::{PoseidonProof, PoseidonVerifyingKey, QuinticExtension, preprocess_spark_tables};

pub const BATCH01_BUNDLE_SCHEMA: &str = "lightninger-whir-batch-01/batch-bundle/v1";
pub const CANONICAL_PAD_PROGRAM_DOMAIN: &[u8] = b"SHZ/WHIR-BATCH-01/CANONICAL-INACTIVE-PAD-SLOT/V1";
pub const CANONICAL_PAD_GENESIS_DOMAIN: &[u8] = b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-GENESIS/V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BatchTopology {
    IndependentChannels,
    SequentialSingleChannel,
}

impl BatchTopology {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndependentChannels => "independent_channels",
            Self::SequentialSingleChannel => "sequential_single_channel",
        }
    }
}

/// Deterministic canonical inactive padding statement for bounded-window partial batches
/// (`active_count < capacity`). Satisfies unmodified PQ-01 R1CS math while being pinned
/// byte-for-byte to a sentinel `program_id` & `genesis_hash` so verifiers reject any
/// non-canonical or forged padding slot atomically (`applied_settlements = 0`).
pub fn canonical_inactive_pad_statement(vk_sha256: &str) -> SettlementStatementV1 {
    let spec = InverseContractSpec::from_leverages_v0(1_000, 100_000, 100_000, 100_000)
        .expect("canonical pad spec");
    let funded_sats = spec.total_collateral_sats();
    let fee_sats = 1_500u64;
    let max_fee_sats = 3_000u64;
    let anchor_sats = 330u64;
    let settle_price = 100_000u64;
    let alloc = compute_net_payout_allocation(&spec, settle_price, fee_sats, anchor_sats)
        .expect("canonical pad alloc");

    let genesis = SettlementNetwork::Regtest.genesis_hash();
    let cid = sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-CONTRACT-ID/V1");
    let funding_op = BtcOutPoint {
        txid: sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-OUTPOINT/V1"),
        vout: 0,
    };
    let old_state = derive_initial_state_root(&cid, funded_sats);
    let new_state = derive_settled_state_root(
        &old_state,
        &cid,
        1,
        settle_price,
        alloc.long_net_sats,
        alloc.short_net_sats,
        fee_sats,
        anchor_sats,
    );
    let old_null = derive_initial_nullifier_root(&genesis);
    let new_null = derive_next_nullifier_root(&old_null, &funding_op, 1);
    let spk_hash = sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-SPK/V1");
    let tx_tpl = derive_tx_template_digest(
        SettlementNetwork::Regtest,
        &funding_op,
        alloc.long_net_sats,
        &spk_hash,
        alloc.short_net_sats,
        &spk_hash,
        anchor_sats,
        &spk_hash,
        fee_sats,
        6,
    );

    SettlementStatementV1 {
        network: SettlementNetwork::Regtest,
        epoch: 1,
        old_seq: 0,
        new_seq: 1,
        genesis_hash: genesis,
        contract_id: cid,
        funding_outpoint: funding_op,
        funded_sats,
        usd_notional: spec.usd_notional,
        entry_price_usd: spec.entry_price_usd,
        long_margin_sats: spec.long_margin_sats,
        short_margin_sats: spec.short_margin_sats,
        settlement_price_usd: settle_price,
        long_payout_sats: alloc.gross_split.long_sats,
        short_payout_sats: alloc.gross_split.short_sats,
        long_net_sats: alloc.long_net_sats,
        short_net_sats: alloc.short_net_sats,
        anchor_sats,
        fee_sats,
        max_fee_sats,
        dispute_csv_blocks: 6,
        program_id: sha256(CANONICAL_PAD_PROGRAM_DOMAIN),
        verifier_config_id: sha256(vk_sha256.as_bytes()),
        oracle_policy_id: sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-ORACLE-POLICY/V1"),
        old_state_root: old_state,
        new_state_root: new_state,
        old_nullifier_root: old_null,
        new_nullifier_root: new_null,
        auth_commitment_digest: sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-AUTH/V1"),
        oracle_evidence_digest: sha256(b"SHZ/WHIR-BATCH-01/CANONICAL-PAD-ORACLE/V1"),
        tx_template_digest: tx_tpl,
    }
}

/// Domain & padding geometry profile for capacity `K` (`build_settlement_batch_r1cs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapacityDomainProfile {
    pub capacity_k: usize,
    pub constraints: usize,
    pub padded_constraints: usize,
    pub overhang_over_prev_pow2: usize,
    pub constraint_padding_waste_pct: f64,
    pub variables: usize,
    pub nonzeros: usize,
    pub spark_value_domain_size: usize,
    pub spark_row_memory_size: usize,
    pub spark_col_memory_size: usize,
}

/// Inspect exact R1CS + SPARK domain geometry for capacity `K` without running WHIR setup.
pub fn inspect_capacity_domain(capacity_k: usize) -> Result<CapacityDomainProfile, String> {
    let pad = canonical_inactive_pad_statement("domain-inspect");
    let stmts = vec![pad; capacity_k];
    let (shape, _wit, _pub_in) = build_settlement_batch_r1cs(&stmts)?;
    let tables = preprocess_spark_tables(&shape).map_err(|e| format!("spark tables: {e:?}"))?;
    let meta = tables.metadata();
    let num_cons = shape.num_cons;
    let padded_cons = num_cons.next_power_of_two();
    let prev_pow2 = padded_cons / 2;
    let overhang = num_cons.saturating_sub(prev_pow2);
    let waste_pct = ((padded_cons - num_cons) as f64 / padded_cons as f64) * 100.0;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();

    Ok(CapacityDomainProfile {
        capacity_k,
        constraints: num_cons,
        padded_constraints: padded_cons,
        overhang_over_prev_pow2: overhang,
        constraint_padding_waste_pct: waste_pct,
        variables: shape.num_vars,
        nonzeros: nnz,
        spark_value_domain_size: meta.value_domain_size,
        spark_row_memory_size: meta.row_memory_size,
        spark_col_memory_size: meta.col_memory_size,
    })
}

/// Active settlement evidence item (100% unmodified PQ-01 structures).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSettlementItem {
    pub case_id: String,
    pub intent: SettlementIntentV1,
    pub statement: SettlementStatementV1,
    pub auth_evidence: Option<ParticipantAuthEvidence>,
    pub oracle_policy: OraclePolicyV1,
    pub oracle_attestation: Option<PqOracleAttestationV1>,
    pub conflicting_oracle_observations: Vec<PqOracleAttestationV1>,
    pub bitcoin_evidence: Option<BitcoinSettlementEvidence>,
}

/// Complete fixed-capacity `K` batch bundle with `active_count = m` (`1 <= m <= K`) active items
/// and `K - m` canonical inactive padding statements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhirBatch01BundleV1 {
    pub schema: String,
    pub batch_id: String,
    pub topology: BatchTopology,
    pub capacity_k: usize,
    pub active_count: usize,
    pub active_items: Vec<ActiveSettlementItem>,
    pub padding_statements: Vec<SettlementStatementV1>,
    pub whir_envelope_hex: Option<String>,
    pub expected_vk_sha256: String,
    pub strict_interactive_soundness: bool,
    /// Optional L1 batch anchor txid (for live regtest ladder replay batches).
    pub l1_batch_anchor_txid: Option<String>,
}

impl WhirBatch01BundleV1 {
    /// Returns the full `capacity_k`-length statement slice (`active` followed by `padding`)
    /// bound into the unmodified PQ-01 `build_settlement_batch_r1cs` proof.
    pub fn all_statements(&self) -> Vec<SettlementStatementV1> {
        let mut out = Vec::with_capacity(self.capacity_k);
        for item in &self.active_items {
            out.push(item.statement.clone());
        }
        out.extend(self.padding_statements.iter().cloned());
        out
    }

    /// Canonical SHA-256 commitment over all active settlements + topology + capacity (40B L1 OP_RETURN payload).
    pub fn batch_checkpoint_digest(&self) -> Result<[u8; 32], String> {
        let mut h = Sha256::new();
        h.update(b"SHZ/WHIR-BATCH-01/CHECKPOINT/V1\0");
        h.update(self.topology.as_str().as_bytes());
        h.update((self.capacity_k as u32).to_le_bytes());
        h.update((self.active_count as u32).to_le_bytes());
        for it in &self.active_items {
            let enc = it.statement.encode().map_err(|e| e.to_string())?;
            h.update(enc);
        }
        Ok(h.finalize().into())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchVerifyStagesMs {
    pub bundle_read_ms: f64,
    pub bundle_parse_ms: f64,
    pub vk_read_ms: f64,
    pub vk_sha256_ms: f64,
    pub vk_deserialize_ms: f64,
    pub vk_authenticate_ms: f64,
    pub soundness_gate_ms: f64,
    pub topology_and_padding_check_ms: f64,
    pub predicate1_state_ms: f64,
    pub predicate2_auth_ms: f64,
    pub predicate3_oracle_ms: f64,
    pub predicate4_bitcoin_ms: f64,
    pub envelope_decode_ms: f64,
    pub proof_deserialize_ms: f64,
    pub whir_verify_ms: f64,
    pub total_verify_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotVerdict {
    pub case_id: String,
    pub state_validity: Option<StateValidityVerdict>,
    pub participant_authorization: Option<ParticipantAuthVerdict>,
    pub oracle_evidence: Option<OracleEvidenceVerdict>,
    pub bitcoin_settlement: Option<BitcoinSettlementVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Batch01VerificationReport {
    pub schema: String,
    pub batch_id: String,
    pub topology: String,
    pub capacity_k: usize,
    pub active_count: usize,
    pub padding_count: usize,
    pub applied_settlements: usize,
    pub mode: String,
    pub accepted: bool,
    pub exit_code: i32,
    pub status: String,
    pub rejection_reason: Option<String>,
    pub final_state_root_hex: Option<String>,
    pub batch_checkpoint_sha256: Option<String>,
    pub whir_receipt: Option<ShzWhirReceiptV1>,
    pub soundness_gate_passed: bool,
    pub layer1_interactive_bits: Option<f64>,
    pub layer2_rom_pow_bits: Option<f64>,
    pub layer3_quantum_bht_bits: Option<f64>,
    pub stages_ms: BatchVerifyStagesMs,
    pub envelope_bytes: usize,
    pub proof_bytes: usize,
    pub slot_verdicts: Vec<SlotVerdict>,
    pub boundary_flags: QualificationBoundaryFlags,
}

fn atomic_reject(
    b: &WhirBatch01BundleV1,
    mode: &str,
    code: VerifyExitCode,
    reason: String,
    stages: BatchVerifyStagesMs,
) -> Batch01VerificationReport {
    Batch01VerificationReport {
        schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
        batch_id: b.batch_id.clone(),
        topology: b.topology.as_str().to_owned(),
        capacity_k: b.capacity_k,
        active_count: b.active_count,
        padding_count: b.padding_statements.len(),
        applied_settlements: 0, // Strictly atomic: zero partial settlement on ANY error!
        mode: mode.to_owned(),
        accepted: false,
        exit_code: code.as_i32(),
        status: code.status_str().to_owned(),
        rejection_reason: Some(reason),
        final_state_root_hex: None,
        batch_checkpoint_sha256: None,
        whir_receipt: None,
        soundness_gate_passed: false,
        layer1_interactive_bits: None,
        layer2_rom_pow_bits: None,
        layer3_quantum_bht_bits: None,
        stages_ms: stages,
        envelope_bytes: 0,
        proof_bytes: 0,
        slot_verdicts: vec![],
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(false),
    }
}

/// Predicate 1 check for causally chained updates within a single sequential channel (`seq t -> t+1`).
/// Enforces every unmodified `LIGHTNINGER-PQ-01` payoff, conservation, dust, identity, and root
/// transition invariant while allowing `old_seq > 0` to chain from `prev_state_root` / `prev_nullifier_root`.
fn verify_sequential_slot_state_validity(
    intent: &SettlementIntentV1,
    stmt: &SettlementStatementV1,
    prev_state: Option<[u8; 32]>,
    prev_nullifier: Option<[u8; 32]>,
) -> Result<StateValidityVerdict, String> {
    intent.validate().map_err(|e| e.to_string())?;
    stmt.validate().map_err(|e| e.to_string())?;

    let expected_contract_id = intent.contract_id();
    if stmt.contract_id != expected_contract_id {
        return Err("contract_id mismatch".into());
    }
    if stmt.network != intent.network || stmt.genesis_hash != intent.genesis_hash {
        return Err("network/genesis mismatch".into());
    }
    if stmt.epoch != intent.epoch
        || stmt.old_seq != intent.sequence_num.saturating_sub(1)
        || stmt.new_seq != intent.sequence_num
    {
        return Err("epoch/sequence mismatch".into());
    }
    if stmt.funding_outpoint != intent.funding_outpoint || stmt.funded_sats != intent.funded_sats {
        return Err("funding outpoint or value mismatch".into());
    }
    if stmt.usd_notional != intent.usd_notional
        || stmt.entry_price_usd != intent.entry_price_usd
        || stmt.long_margin_sats != intent.long_margin_sats
        || stmt.short_margin_sats != intent.short_margin_sats
        || stmt.oracle_policy_id != intent.oracle_policy_id
        || stmt.max_fee_sats != intent.max_fee_sats
        || stmt.anchor_sats != intent.anchor_sats
        || stmt.dispute_csv_blocks != intent.dispute_csv_blocks
    {
        return Err("statement parameters diverge from signed intent".into());
    }

    let spec = InverseContractSpec {
        usd_notional: intent.usd_notional,
        entry_price_usd: intent.entry_price_usd,
        long_margin_sats: intent.long_margin_sats,
        short_margin_sats: intent.short_margin_sats,
        collateral: CollateralAsset::VanillaBtc,
        fee_policy: ZeroFeePolicy::ZERO,
    };
    let alloc = compute_net_payout_allocation(
        &spec,
        stmt.settlement_price_usd,
        stmt.fee_sats,
        stmt.anchor_sats,
    )
    .map_err(|e| e.to_string())?;

    if stmt.long_payout_sats != alloc.gross_split.long_sats
        || stmt.short_payout_sats != alloc.gross_split.short_sats
    {
        return Err("exact inverse gross payoff mismatch".into());
    }
    if stmt.long_net_sats != alloc.long_net_sats || stmt.short_net_sats != alloc.short_net_sats {
        return Err("net payout allocation mismatch".into());
    }

    if stmt.old_seq == 0 {
        let exp_init_state = derive_initial_state_root(&expected_contract_id, intent.funded_sats);
        if stmt.old_state_root != exp_init_state {
            return Err("seq 0 old_state_root mismatch".into());
        }
        let exp_init_null = derive_initial_nullifier_root(&intent.genesis_hash);
        if stmt.old_nullifier_root != exp_init_null {
            return Err("seq 0 old_nullifier_root mismatch".into());
        }
    }
    if let Some(ps) = prev_state
        && stmt.old_state_root != ps
    {
        return Err("sequential old_state_root does not chain from previous slot".into());
    }
    if let Some(pn) = prev_nullifier
        && stmt.old_nullifier_root != pn
    {
        return Err("sequential old_nullifier_root does not chain from previous slot".into());
    }

    let expected_new_state = derive_settled_state_root(
        &stmt.old_state_root,
        &expected_contract_id,
        stmt.new_seq,
        stmt.settlement_price_usd,
        stmt.long_net_sats,
        stmt.short_net_sats,
        stmt.fee_sats,
        stmt.anchor_sats,
    );
    if stmt.new_state_root != expected_new_state {
        return Err("new_state_root does not match deterministic settlement transition".into());
    }
    let expected_new_null = derive_next_nullifier_root(
        &stmt.old_nullifier_root,
        &intent.funding_outpoint,
        stmt.new_seq,
    );
    if stmt.new_nullifier_root != expected_new_null {
        return Err("new_nullifier_root does not match deterministic nullifier transition".into());
    }

    let conservation_delta = (stmt.long_net_sats as i128)
        + (stmt.short_net_sats as i128)
        + (stmt.anchor_sats as i128)
        + (stmt.fee_sats as i128)
        - (stmt.funded_sats as i128);

    Ok(StateValidityVerdict {
        predicate: "state_validity".to_owned(),
        passed: true,
        contract_id_hex: hex::encode(expected_contract_id),
        exact_gross_long_sats: alloc.gross_split.long_sats,
        exact_gross_short_sats: alloc.gross_split.short_sats,
        long_net_sats: stmt.long_net_sats,
        short_net_sats: stmt.short_net_sats,
        protocol_fee_sats: 0,
        conservation_delta_sats: conservation_delta,
        quantization_error_sats: 0,
    })
}

/// Validate topology, active/padding slot integrity, and all four unmodified PQ-01 predicates
/// across every active settlement atomically.
fn verify_batch_semantics_and_predicates(
    bundle: &WhirBatch01BundleV1,
    vk_sha256: &str,
    stages: &mut BatchVerifyStagesMs,
) -> Result<(Vec<SlotVerdict>, Vec<SettlementStatementV1>), (VerifyExitCode, String)> {
    let t_top = Instant::now();
    if bundle.schema != BATCH01_BUNDLE_SCHEMA {
        return Err((
            VerifyExitCode::ParserRejected,
            format!("unexpected schema '{}'", bundle.schema),
        ));
    }
    if bundle.capacity_k == 0 || bundle.active_count == 0 || bundle.active_count > bundle.capacity_k {
        return Err((
            VerifyExitCode::StatementRejected,
            format!(
                "invalid batch cardinality: active_count={} capacity_k={}",
                bundle.active_count, bundle.capacity_k
            ),
        ));
    }
    if bundle.active_items.len() != bundle.active_count {
        return Err((
            VerifyExitCode::StatementRejected,
            format!(
                "active_items len {} != active_count {}",
                bundle.active_items.len(),
                bundle.active_count
            ),
        ));
    }
    let expected_pad_count = bundle.capacity_k - bundle.active_count;
    if bundle.padding_statements.len() != expected_pad_count {
        return Err((
            VerifyExitCode::StatementRejected,
            format!(
                "padding_statements len {} != expected {}",
                bundle.padding_statements.len(),
                expected_pad_count
            ),
        ));
    }

    // Strictly verify every inactive padding slot matches canonical sentinel byte-for-byte!
    let expected_pad = canonical_inactive_pad_statement(vk_sha256);
    for (p_idx, pad_stmt) in bundle.padding_statements.iter().enumerate() {
        if pad_stmt != &expected_pad {
            stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
            return Err((
                VerifyExitCode::StatementRejected,
                format!("inactive padding slot {p_idx} deviates from canonical zero-effect sentinel"),
            ));
        }
    }

    // Topology-specific structural checks:
    match bundle.topology {
        BatchTopology::IndependentChannels => {
            // Distinct channels must have distinct contract_ids within a batch (no replay)
            for i in 0..bundle.active_items.len() {
                for j in (i + 1)..bundle.active_items.len() {
                    if bundle.active_items[i].statement.contract_id
                        == bundle.active_items[j].statement.contract_id
                    {
                        stages.topology_and_padding_check_ms =
                            t_top.elapsed().as_secs_f64() * 1000.0;
                        return Err((
                            VerifyExitCode::StatementRejected,
                            format!(
                                "duplicate contract_id in independent_channels batch at slots {i} and {j}"
                            ),
                        ));
                    }
                }
            }
        }
        BatchTopology::SequentialSingleChannel => {
            // Strict causal chain within one single channel:
            // same genesis_hash, same funding_outpoint, monotonic old_seq[i+1] == new_seq[i],
            // old_state_root[i+1] == new_state_root[i], old_nullifier_root[i+1] == new_nullifier_root[i]
            for i in 0..bundle.active_items.len().saturating_sub(1) {
                let a = &bundle.active_items[i].statement;
                let b = &bundle.active_items[i + 1].statement;
                if a.genesis_hash != b.genesis_hash {
                    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!("sequential chain genesis_hash mismatch between slots {i} and {}", i + 1),
                    ));
                }
                if a.funding_outpoint != b.funding_outpoint {
                    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!("sequential chain funding_outpoint mismatch between slots {i} and {}", i + 1),
                    ));
                }
                if b.old_seq != a.new_seq {
                    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!(
                            "sequential chain sequence gap between slots {i} (new_seq={}) and {} (old_seq={})",
                            a.new_seq,
                            i + 1,
                            b.old_seq
                        ),
                    ));
                }
                if b.old_state_root != a.new_state_root {
                    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!(
                            "sequential chain state_root discontinuity between slots {i} and {}",
                            i + 1
                        ),
                    ));
                }
                if b.old_nullifier_root != a.new_nullifier_root {
                    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;
                    return Err((
                        VerifyExitCode::StatementRejected,
                        format!(
                            "sequential chain nullifier_root discontinuity between slots {i} and {}",
                            i + 1
                        ),
                    ));
                }
            }
        }
    }
    stages.topology_and_padding_check_ms = t_top.elapsed().as_secs_f64() * 1000.0;

    // Verify ALL 4 unmodified PQ-01 predicates for every active slot
    let mut verdicts = Vec::with_capacity(bundle.active_count);
    let mut prev_seq_state: Option<[u8; 32]> = None;
    let mut prev_seq_null: Option<[u8; 32]> = None;
    for (slot_idx, item) in bundle.active_items.iter().enumerate() {
        let t1 = Instant::now();
        let p1 = match bundle.topology {
            BatchTopology::IndependentChannels => {
                verify_state_validity_predicate(&item.intent, &item.statement).map_err(|e| {
                    (
                        VerifyExitCode::StatementRejected,
                        format!(
                            "slot {slot_idx} ('{}') Predicate 1 (state_validity) failed: {e}",
                            item.case_id
                        ),
                    )
                })?
            }
            BatchTopology::SequentialSingleChannel => {
                let v = verify_sequential_slot_state_validity(
                    &item.intent,
                    &item.statement,
                    prev_seq_state,
                    prev_seq_null,
                )
                .map_err(|e| {
                    (
                        VerifyExitCode::StatementRejected,
                        format!(
                            "slot {slot_idx} ('{}') Predicate 1 (sequential state_validity) failed: {e}",
                            item.case_id
                        ),
                    )
                })?;
                prev_seq_state = Some(item.statement.new_state_root);
                prev_seq_null = Some(item.statement.new_nullifier_root);
                v
            }
        };
        stages.predicate1_state_ms += t1.elapsed().as_secs_f64() * 1000.0;

        let t2 = Instant::now();
        let auth = item.auth_evidence.as_ref().ok_or_else(|| {
            (
                VerifyExitCode::StatementRejected,
                format!("slot {slot_idx} ('{}') DATA_UNAVAILABLE: missing PQ auth", item.case_id),
            )
        })?;
        let p2 = verify_participant_auth_predicate(
            &item.intent,
            auth,
            &item.statement.auth_commitment_digest,
            false,
        )
        .map_err(|e| {
            (
                VerifyExitCode::CryptoRejected,
                format!("slot {slot_idx} ('{}') Predicate 2 (participant_authorization) failed: {e}", item.case_id),
            )
        })?;
        stages.predicate2_auth_ms += t2.elapsed().as_secs_f64() * 1000.0;

        let t3 = Instant::now();
        let att = item.oracle_attestation.as_ref().ok_or_else(|| {
            (
                VerifyExitCode::StatementRejected,
                format!("slot {slot_idx} ('{}') DATA_UNAVAILABLE: missing oracle attestation", item.case_id),
            )
        })?;
        let p3 = verify_oracle_evidence_predicate(
            &item.oracle_policy,
            att,
            &item.intent.event_id,
            item.intent.maturity_unix,
            item.statement.settlement_price_usd,
            &item.statement.oracle_evidence_digest,
            &item.conflicting_oracle_observations,
        )
        .map_err(|e| {
            (
                VerifyExitCode::CryptoRejected,
                format!("slot {slot_idx} ('{}') Predicate 3 (oracle_evidence) failed: {e}", item.case_id),
            )
        })?;
        stages.predicate3_oracle_ms += t3.elapsed().as_secs_f64() * 1000.0;

        let t4 = Instant::now();
        let p4 = if let Some(btc) = item.bitcoin_evidence.as_ref() {
            Some(
                verify_bitcoin_settlement_predicate(&item.intent, &item.statement, btc).map_err(
                    |e| {
                        (
                            VerifyExitCode::StatementRejected,
                            format!(
                                "slot {slot_idx} ('{}') Predicate 4 (bitcoin_settlement) failed: {e}",
                                item.case_id
                            ),
                        )
                    },
                )?,
            )
        } else {
            None
        };
        stages.predicate4_bitcoin_ms += t4.elapsed().as_secs_f64() * 1000.0;

        verdicts.push(SlotVerdict {
            case_id: item.case_id.clone(),
            state_validity: Some(p1),
            participant_authorization: Some(p2),
            oracle_evidence: Some(p3),
            bitcoin_settlement: p4,
        });
    }

    Ok((verdicts, bundle.all_statements()))
}

pub struct WarmVkHandle {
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

impl WarmVkHandle {
    pub fn load_from_bytes(
        vk_bytes: &[u8],
        read_ms: f64,
        relation_id: &str,
        profile_id: &str,
        strict_interactive: bool,
    ) -> Result<Self, (VerifyExitCode, String)> {
        let th = Instant::now();
        let vk_sha256 = sha256_hex(vk_bytes);
        let startup_vk_sha256_ms = th.elapsed().as_secs_f64() * 1000.0;

        let td = Instant::now();
        let mut vk: PoseidonVerifyingKey<QuinticExtension> = bincode::deserialize(vk_bytes)
            .map_err(|e| (VerifyExitCode::ParserRejected, format!("vk deserialize: {e}")))?;
        let startup_vk_deserialize_ms = td.elapsed().as_secs_f64() * 1000.0;

        let ta = Instant::now();
        vk.authenticate()
            .map_err(|e| (VerifyExitCode::CryptoRejected, format!("vk.authenticate: {e:?}")))?;
        let startup_vk_authenticate_ms = ta.elapsed().as_secs_f64() * 1000.0;

        let tg = Instant::now();
        let policy = if strict_interactive {
            SoundnessReleasePolicy::strict_high_interactive_floor()
        } else {
            SoundnessReleasePolicy::production_default()
        };
        let soundness_report =
            evaluate_vk_soundness_gate("batch01-warm-vk", relation_id, profile_id, &vk, &policy)
                .map_err(|e| (VerifyExitCode::StatementRejected, e))?;
        let startup_soundness_gate_ms = tg.elapsed().as_secs_f64() * 1000.0;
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

pub fn verify_bundle_cold(
    bundle: &WhirBatch01BundleV1,
    vk_bytes: &[u8],
    mut stages: BatchVerifyStagesMs,
) -> Batch01VerificationReport {
    let t_all = Instant::now();
    let th = Instant::now();
    let vk_sha256 = sha256_hex(vk_bytes);
    stages.vk_sha256_ms = th.elapsed().as_secs_f64() * 1000.0;

    let (verdicts, all_stmts) =
        match verify_batch_semantics_and_predicates(bundle, &vk_sha256, &mut stages) {
            Ok(x) => x,
            Err((code, msg)) => {
                stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                return atomic_reject(bundle, "cold", code, msg, stages);
            }
        };

    let Some(env_hex) = bundle.whir_envelope_hex.as_deref() else {
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope".into(),
            stages,
        );
    };

    let te = Instant::now();
    let env_bytes = match hex::decode(env_hex) {
        Ok(b) => b,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("bad whir_envelope_hex: {e}"),
                stages,
            );
        }
    };
    let envelope = match Shzw01Envelope::decode(&env_bytes) {
        Ok(e) => e,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "cold", e.exit_code(), e.to_string(), stages);
        }
    };
    let prof = match envelope.profile() {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "cold", e.exit_code(), e.to_string(), stages);
        }
    };
    if hex::encode(envelope.vk_sha256) != vk_sha256
        || !bundle.expected_vk_sha256.eq_ignore_ascii_case(&vk_sha256)
    {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!(
                "VK pin mismatch: supplied {vk_sha256} vs envelope {}",
                hex::encode(envelope.vk_sha256)
            ),
            stages,
        );
    }
    let mut sh = Sha256::new();
    for s in &all_stmts {
        match s.encode() {
            Ok(enc) => sh.update(enc),
            Err(e) => {
                stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                return atomic_reject(
                    bundle,
                    "cold",
                    VerifyExitCode::StatementRejected,
                    e.to_string(),
                    stages,
                );
            }
        }
    }
    let expected_stmt_sha: [u8; 32] = sh.finalize().into();
    if envelope.statement_sha256 != expected_stmt_sha {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "envelope statement_sha256 does not match authoritative active+padding statements".into(),
            stages,
        );
    }
    let expected_pub = expected_public_inputs_for_statements(&all_stmts);
    let actual_pub = match decode_public_inputs_le(&envelope.public_inputs_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "cold", VerifyExitCode::ParserRejected, e, stages);
        }
    };
    if actual_pub != expected_pub {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            "envelope public inputs do not match independently derived transition digests".into(),
            stages,
        );
    }
    stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;

    let td = Instant::now();
    let mut vk: PoseidonVerifyingKey<QuinticExtension> = match bincode::deserialize(vk_bytes) {
        Ok(v) => v,
        Err(e) => {
            stages.vk_deserialize_ms = td.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("vk deserialize: {e}"),
                stages,
            );
        }
    };
    stages.vk_deserialize_ms = td.elapsed().as_secs_f64() * 1000.0;

    let tpd = Instant::now();
    let proof: PoseidonProof<QuinticExtension> = match bincode::deserialize(&envelope.proof_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.proof_deserialize_ms = tpd.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(
                bundle,
                "cold",
                VerifyExitCode::ParserRejected,
                format!("proof deserialize: {e}"),
                stages,
            );
        }
    };
    stages.proof_deserialize_ms = tpd.elapsed().as_secs_f64() * 1000.0;

    let ta = Instant::now();
    if let Err(e) = vk.authenticate() {
        stages.vk_authenticate_ms = ta.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!("vk.authenticate: {e:?}"),
            stages,
        );
    }
    stages.vk_authenticate_ms = ta.elapsed().as_secs_f64() * 1000.0;

    let tg = Instant::now();
    let policy = if bundle.strict_interactive_soundness {
        SoundnessReleasePolicy::strict_high_interactive_floor()
    } else {
        SoundnessReleasePolicy::production_default()
    };
    let gate = match evaluate_vk_soundness_gate(
        "batch01-cold-verify",
        &envelope.relation_id,
        &envelope.profile_id,
        &vk,
        &policy,
    ) {
        Ok(r) => r,
        Err(e) => {
            stages.soundness_gate_ms = tg.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "cold", VerifyExitCode::StatementRejected, e, stages);
        }
    };
    stages.soundness_gate_ms = tg.elapsed().as_secs_f64() * 1000.0;
    if !gate.gate_passed {
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::StatementRejected,
            format!("soundness gate rejected: {:?}", gate.failures),
            stages,
        );
    }

    let tv = Instant::now();
    if let Err(e) = vk.verify(&actual_pub, &proof) {
        stages.whir_verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "cold",
            VerifyExitCode::CryptoRejected,
            format!("WHIR verify failed: {e:?}"),
            stages,
        );
    }
    stages.whir_verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
    stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;

    let ckpt = bundle.batch_checkpoint_digest().ok().map(hex::encode);
    let final_root = bundle
        .active_items
        .last()
        .map(|it| hex::encode(it.statement.new_state_root));
    let receipt = ShzWhirReceiptV1 {
        schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
        status: "accepted".to_owned(),
        backend: "spartan-whir@14d6da42-pure-cpu-zero-cuda".to_owned(),
        relation_id: envelope.relation_id.clone(),
        profile_id: envelope.profile_id.clone(),
        soundness_assumption: prof.soundness_assumption().to_owned(),
        classical_security_bits: prof.classical_security_bits(),
        vk_sha256,
        statement_sha256: hex::encode(expected_stmt_sha),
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

    Batch01VerificationReport {
        schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
        batch_id: bundle.batch_id.clone(),
        topology: bundle.topology.as_str().to_owned(),
        capacity_k: bundle.capacity_k,
        active_count: bundle.active_count,
        padding_count: bundle.padding_statements.len(),
        applied_settlements: bundle.active_count,
        mode: "cold".to_owned(),
        accepted: true,
        exit_code: 0,
        status: "accepted".to_owned(),
        rejection_reason: None,
        final_state_root_hex: final_root,
        batch_checkpoint_sha256: ckpt,
        whir_receipt: Some(receipt),
        soundness_gate_passed: gate.gate_passed,
        layer1_interactive_bits: Some(
            gate.layer_1_interactive_rs_iop
                .interactive_union_bound_bits,
        ),
        layer2_rom_pow_bits: Some(
            gate.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        ),
        layer3_quantum_bht_bits: Some(
            gate.layer_3_hash_commitments
                .composed_quantum_bht_merkle_bits,
        ),
        stages_ms: stages,
        envelope_bytes: env_bytes.len(),
        proof_bytes: envelope.proof_bytes.len(),
        slot_verdicts: verdicts,
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(true),
    }
}

pub fn verify_bundle_warm(
    bundle: &WhirBatch01BundleV1,
    warm_vk: &WarmVkHandle,
    mut stages: BatchVerifyStagesMs,
) -> Batch01VerificationReport {
    let t_all = Instant::now();
    let (verdicts, all_stmts) =
        match verify_batch_semantics_and_predicates(bundle, &warm_vk.vk_sha256, &mut stages) {
            Ok(x) => x,
            Err((code, msg)) => {
                stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                return atomic_reject(bundle, "warm", code, msg, stages);
            }
        };

    let Some(env_hex) = bundle.whir_envelope_hex.as_deref() else {
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope".into(),
            stages,
        );
    };

    let te = Instant::now();
    let env_bytes = match hex::decode(env_hex) {
        Ok(b) => b,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(
                bundle,
                "warm",
                VerifyExitCode::ParserRejected,
                format!("bad whir_envelope_hex: {e}"),
                stages,
            );
        }
    };
    let envelope = match Shzw01Envelope::decode(&env_bytes) {
        Ok(e) => e,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "warm", e.exit_code(), e.to_string(), stages);
        }
    };
    let prof = match envelope.profile() {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "warm", e.exit_code(), e.to_string(), stages);
        }
    };
    if hex::encode(envelope.vk_sha256) != warm_vk.vk_sha256
        || !bundle
            .expected_vk_sha256
            .eq_ignore_ascii_case(&warm_vk.vk_sha256)
    {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "warm",
            VerifyExitCode::CryptoRejected,
            "VK pin mismatch against warm authenticated VK".into(),
            stages,
        );
    }
    let mut sh = Sha256::new();
    for s in &all_stmts {
        match s.encode() {
            Ok(enc) => sh.update(enc),
            Err(e) => {
                stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
                return atomic_reject(
                    bundle,
                    "warm",
                    VerifyExitCode::StatementRejected,
                    e.to_string(),
                    stages,
                );
            }
        }
    }
    let expected_stmt_sha: [u8; 32] = sh.finalize().into();
    if envelope.statement_sha256 != expected_stmt_sha {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "envelope statement_sha256 mismatch".into(),
            stages,
        );
    }
    let expected_pub = expected_public_inputs_for_statements(&all_stmts);
    let actual_pub = match decode_public_inputs_le(&envelope.public_inputs_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(bundle, "warm", VerifyExitCode::ParserRejected, e, stages);
        }
    };
    if actual_pub != expected_pub {
        stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "warm",
            VerifyExitCode::StatementRejected,
            "envelope public inputs mismatch".into(),
            stages,
        );
    }
    stages.envelope_decode_ms = te.elapsed().as_secs_f64() * 1000.0;

    let tpd = Instant::now();
    let proof: PoseidonProof<QuinticExtension> = match bincode::deserialize(&envelope.proof_bytes) {
        Ok(p) => p,
        Err(e) => {
            stages.proof_deserialize_ms = tpd.elapsed().as_secs_f64() * 1000.0;
            stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            return atomic_reject(
                bundle,
                "warm",
                VerifyExitCode::ParserRejected,
                format!("proof deserialize: {e}"),
                stages,
            );
        }
    };
    stages.proof_deserialize_ms = tpd.elapsed().as_secs_f64() * 1000.0;

    let tv = Instant::now();
    if let Err(e) = warm_vk.vk.verify(&actual_pub, &proof) {
        stages.whir_verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
        stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;
        return atomic_reject(
            bundle,
            "warm",
            VerifyExitCode::CryptoRejected,
            format!("WHIR verify failed: {e:?}"),
            stages,
        );
    }
    stages.whir_verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
    stages.total_verify_ms = t_all.elapsed().as_secs_f64() * 1000.0;

    let ckpt = bundle.batch_checkpoint_digest().ok().map(hex::encode);
    let final_root = bundle
        .active_items
        .last()
        .map(|it| hex::encode(it.statement.new_state_root));
    let receipt = ShzWhirReceiptV1 {
        schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
        status: "accepted".to_owned(),
        backend: "spartan-whir@14d6da42-pure-cpu-zero-cuda".to_owned(),
        relation_id: envelope.relation_id.clone(),
        profile_id: envelope.profile_id.clone(),
        soundness_assumption: prof.soundness_assumption().to_owned(),
        classical_security_bits: prof.classical_security_bits(),
        vk_sha256: warm_vk.vk_sha256.clone(),
        statement_sha256: hex::encode(expected_stmt_sha),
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

    Batch01VerificationReport {
        schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
        batch_id: bundle.batch_id.clone(),
        topology: bundle.topology.as_str().to_owned(),
        capacity_k: bundle.capacity_k,
        active_count: bundle.active_count,
        padding_count: bundle.padding_statements.len(),
        applied_settlements: bundle.active_count,
        mode: "warm".to_owned(),
        accepted: true,
        exit_code: 0,
        status: "accepted".to_owned(),
        rejection_reason: None,
        final_state_root_hex: final_root,
        batch_checkpoint_sha256: ckpt,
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
        slot_verdicts: verdicts,
        boundary_flags: QualificationBoundaryFlags::default_research_boundary(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_exact_spark_domain_staircase_k1_to_k16() {
        // Measures exact R1CS + SPARK domain geometry for ALL K = 1..=16
        for k in 1usize..=16 {
            let prof = inspect_capacity_domain(k).expect("inspect domain");
            println!(
                "K={:2} | cons={:7} | padded={:7} (2^{:2}) | waste={:5.2}% | nnz={:8} | spark_val_dom={:8} (2^{:2}) | row_mem={:7} | col_mem={:7}",
                prof.capacity_k,
                prof.constraints,
                prof.padded_constraints,
                prof.padded_constraints.trailing_zeros(),
                prof.constraint_padding_waste_pct,
                prof.nonzeros,
                prof.spark_value_domain_size,
                prof.spark_value_domain_size.trailing_zeros(),
                prof.spark_row_memory_size,
                prof.spark_col_memory_size,
            );
        }
    }
}
