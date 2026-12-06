//! WP3: Versioned Nova/BitVM proof interface (`HybridSettlementStatementV1`)
//! connecting authenticated UTXORef economic settlement (`AuthenticatedHybridCoordinator`)
//! to the independently reviewed two-stage hybrid custody graph and observed
//! native Bitcoin Core transaction identities.
//!
//! # Soundness & Honesty Boundary
//! - The existing 304-byte [`UtxoRefL2SettlementStatementV0`] and [`PqsbProofBinding`]
//!   remain byte-for-byte unchanged.
//! - Existing archived `v0` Nova/Spartan proofs (`lightninger_bitvm3_clearing`,
//!   `lightninger_dlc_batcher`, `mnr05_bitvm3_ln_dlc`) authenticate their own `v0`
//!   clearing relations; they do **not** attest the new `v1` hybrid graph fields
//!   (`prior_accounting_state_root`, `pnl_snapshot_hash`, `next_accounting_state_root`,
//!   `graph_manifest_hash`, two-stage `safe`/`terminal` pins, `anchor_sats`,
//!   `recovery_debit_sats`, `sweep_fee_sats`, `terminal_profile`).
//! - Until a versioned V1 Nova/BitVM circuit proves [`HybridSettlementStatementV1`],
//!   every receipt emitted here is explicitly labeled synthetic
//!   (`v1_nova_snark_verified: false`, `synthetic_proof_receipt: true`,
//!   `bitcoin_consensus_enforces_proof: false`, `production_ready: false`).

use serde::{Deserialize, Serialize};
use shz_utxoref::pqsb_reserve::{
    hybrid_audit::TerminalProfile, hybrid_settlement::AuthenticatedHybridCoordinator,
};

use crate::{
    bitvm3::{BitcoinNetworkCode, UtxoRefL2SettlementStatementV0, split_statement_digest_be_u128},
    error::{NovaBitvmError, Result},
    statement::{Hash, sha256, tagged_hash},
};

/// Exact 32-byte ASCII domain tag (including trailing NUL) for V1 hybrid statements.
pub const HYBRID_STATEMENT_MAGIC: &[u8; 32] = b"SHZ_PQSB03_HYBRID_SETTLEMENT_V1\0";

/// Version number embedded at byte offset `32..34` (`u16le`).
pub const HYBRID_STATEMENT_VERSION: u16 = 1;

/// Exact canonical serialized byte length of [`HybridSettlementStatementV1`].
pub const HYBRID_STATEMENT_LEN: usize = 580;

/// Explicit non-forged label attached to any receipt lacking a real V1 SNARK proof.
pub const SYNTHETIC_RECEIPT_LABEL: &str = "SYNTHETIC_APPLICATION_BOUND_RECEIPT_NO_V1_SNARK";

/// Fields authenticated by the legacy 304-byte `UtxoRefL2SettlementStatementV0`.
pub const V0_AUTHENTICATED_FIELDS: &[&str] = &[
    "network_code",
    "chain_genesis_hash",
    "contract_id",
    "commitment_hash",
    "assertion_txid",
    "settlement_txid",
    "program_hash",
    "verifying_key_hash",
    "policy_hash",
    "epoch_id",
    "assertion_vout",
];

/// Required hybrid custody & UTXORef accounting fields absent from `v0` that
/// necessitate the versioned [`HybridSettlementStatementV1`] schema.
pub const V1_NEW_REQUIRED_FIELDS: &[&str] = &[
    "deployment_hash",
    "prior_accounting_state_root",
    "pnl_snapshot_hash",
    "next_accounting_state_root",
    "oracle_event_id",
    "outcome_e8",
    "economic_policy_hash",
    "graph_manifest_hash",
    "utxoref_statement_digest",
    "safe_outpoint_and_script_pin",
    "terminal_outpoint_and_script_pin",
    "anchor_sats",
    "recovery_debit_sats",
    "sweep_fee_sats",
    "terminal_profile",
];

fn terminal_profile_to_u8(profile: TerminalProfile) -> u8 {
    match profile {
        TerminalProfile::ReducedCpuFixture => 0,
        TerminalProfile::Level124Research => 1,
    }
}

fn terminal_profile_from_u8(code: u8) -> Result<TerminalProfile> {
    match code {
        0 => Ok(TerminalProfile::ReducedCpuFixture),
        1 => Ok(TerminalProfile::Level124Research),
        other => Err(NovaBitvmError::BitVm3(format!(
            "unsupported terminal_profile code {other}"
        ))),
    }
}

fn nonzero(h: &Hash) -> bool {
    h.iter().any(|b| *b != 0)
}

fn decode_display_txid(txid_hex: &str) -> Result<Hash> {
    let raw = hex::decode(txid_hex)
        .map_err(|e| NovaBitvmError::BitVm3(format!("invalid txid hex: {e}")))?;
    raw.try_into()
        .map_err(|_| NovaBitvmError::BitVm3("txid must be 32 bytes".into()))
}

/// Versioned 580-byte application settlement + two-stage hybrid custody statement.
///
/// Transaction IDs (`safe_txid`, `terminal_txid`) use standard display-order 32 bytes
/// (matching [`UtxoRefL2SettlementStatementV0`] and [`crate::pqsb_binding::PqsbProofBinding`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSettlementStatementV1 {
    pub network_code: BitcoinNetworkCode,
    pub terminal_profile: TerminalProfile,
    pub chain_genesis_hash: Hash,
    pub deployment_hash: Hash,
    pub epoch_id: u64,
    pub prior_accounting_state_root: Hash,
    pub pnl_snapshot_hash: Hash,
    pub next_accounting_state_root: Hash,
    pub contract_id: Hash,
    pub oracle_event_id: Hash,
    pub outcome_e8: u64,
    pub economic_policy_hash: Hash,
    pub graph_manifest_hash: Hash,
    pub utxoref_statement_digest: Hash,
    pub safe_txid: Hash,
    pub safe_vout: u32,
    pub safe_sats: u64,
    pub safe_script_sha256: Hash,
    pub terminal_txid: Hash,
    pub terminal_vout: u32,
    pub terminal_sats: u64,
    pub terminal_script_sha256: Hash,
    pub anchor_sats: u64,
    pub recovery_debit_sats: u64,
    pub sweep_fee_sats: u64,
    /// Optional companion `UtxoRefL2SettlementStatementV0` digest, or `[0; 32]`
    /// when no matching `v0` statement covers this epoch/contract.
    pub v0_statement_digest: Hash,
}

impl HybridSettlementStatementV1 {
    /// Validate invariants required before encoding or digesting.
    pub fn validate(&self) -> Result<()> {
        if self.network_code != BitcoinNetworkCode::Regtest {
            return Err(NovaBitvmError::BitVm3(
                "HybridSettlementStatementV1 requires isolated Bitcoin regtest (network_code = 0)"
                    .into(),
            ));
        }
        let required_nonzero = [
            ("chain_genesis_hash", &self.chain_genesis_hash),
            ("deployment_hash", &self.deployment_hash),
            ("prior_accounting_state_root", &self.prior_accounting_state_root),
            ("pnl_snapshot_hash", &self.pnl_snapshot_hash),
            ("next_accounting_state_root", &self.next_accounting_state_root),
            ("contract_id", &self.contract_id),
            ("oracle_event_id", &self.oracle_event_id),
            ("economic_policy_hash", &self.economic_policy_hash),
            ("graph_manifest_hash", &self.graph_manifest_hash),
            ("utxoref_statement_digest", &self.utxoref_statement_digest),
            ("safe_txid", &self.safe_txid),
            ("safe_script_sha256", &self.safe_script_sha256),
            ("terminal_txid", &self.terminal_txid),
            ("terminal_script_sha256", &self.terminal_script_sha256),
        ];
        for (label, val) in required_nonzero {
            if !nonzero(val) {
                return Err(NovaBitvmError::BitVm3(format!(
                    "HybridSettlementStatementV1 field {label} must be non-zero"
                )));
            }
        }
        if self.safe_sats == 0
            || self.terminal_sats == 0
            || self.safe_txid == self.terminal_txid
            || self.terminal_sats.checked_add(self.sweep_fee_sats) != Some(self.safe_sats)
        {
            return Err(NovaBitvmError::BitVm3(
                "HybridSettlementStatementV1 stage amounts or outpoints do not conserve".into(),
            ));
        }
        Ok(())
    }

    /// Encode to exact canonical 580-byte big/little-endian layout.
    pub fn encode(&self) -> Result<[u8; HYBRID_STATEMENT_LEN]> {
        self.validate()?;
        let mut out = [0u8; HYBRID_STATEMENT_LEN];
        out[0..32].copy_from_slice(HYBRID_STATEMENT_MAGIC);
        out[32..34].copy_from_slice(&HYBRID_STATEMENT_VERSION.to_le_bytes());
        out[34] = self.network_code.as_u8();
        out[35] = terminal_profile_to_u8(self.terminal_profile);
        out[36..68].copy_from_slice(&self.chain_genesis_hash);
        out[68..100].copy_from_slice(&self.deployment_hash);
        out[100..108].copy_from_slice(&self.epoch_id.to_le_bytes());
        out[108..140].copy_from_slice(&self.prior_accounting_state_root);
        out[140..172].copy_from_slice(&self.pnl_snapshot_hash);
        out[172..204].copy_from_slice(&self.next_accounting_state_root);
        out[204..236].copy_from_slice(&self.contract_id);
        out[236..268].copy_from_slice(&self.oracle_event_id);
        out[268..276].copy_from_slice(&self.outcome_e8.to_le_bytes());
        out[276..308].copy_from_slice(&self.economic_policy_hash);
        out[308..340].copy_from_slice(&self.graph_manifest_hash);
        out[340..372].copy_from_slice(&self.utxoref_statement_digest);
        out[372..404].copy_from_slice(&self.safe_txid);
        out[404..408].copy_from_slice(&self.safe_vout.to_le_bytes());
        out[408..416].copy_from_slice(&self.safe_sats.to_le_bytes());
        out[416..448].copy_from_slice(&self.safe_script_sha256);
        out[448..480].copy_from_slice(&self.terminal_txid);
        out[480..484].copy_from_slice(&self.terminal_vout.to_le_bytes());
        out[484..492].copy_from_slice(&self.terminal_sats.to_le_bytes());
        out[492..524].copy_from_slice(&self.terminal_script_sha256);
        out[524..532].copy_from_slice(&self.anchor_sats.to_le_bytes());
        out[532..540].copy_from_slice(&self.recovery_debit_sats.to_le_bytes());
        out[540..548].copy_from_slice(&self.sweep_fee_sats.to_le_bytes());
        out[548..580].copy_from_slice(&self.v0_statement_digest);
        Ok(out)
    }

    /// Strictly decode and validate a 580-byte canonical [`HybridSettlementStatementV1`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HYBRID_STATEMENT_LEN {
            return Err(NovaBitvmError::BitVm3(format!(
                "expected {HYBRID_STATEMENT_LEN} bytes for HybridSettlementStatementV1, got {}",
                bytes.len()
            )));
        }
        if &bytes[0..32] != HYBRID_STATEMENT_MAGIC {
            return Err(NovaBitvmError::BitVm3(
                "invalid HybridSettlementStatementV1 magic".into(),
            ));
        }
        let version = u16::from_le_bytes(bytes[32..34].try_into().expect("2B"));
        if version != HYBRID_STATEMENT_VERSION {
            return Err(NovaBitvmError::BitVm3(format!(
                "unsupported HybridSettlementStatementV1 version {version}"
            )));
        }
        let copy32 = |range: std::ops::Range<usize>| -> Hash {
            bytes[range].try_into().expect("32B slice")
        };
        let stmt = Self {
            network_code: BitcoinNetworkCode::from_u8(bytes[34])?,
            terminal_profile: terminal_profile_from_u8(bytes[35])?,
            chain_genesis_hash: copy32(36..68),
            deployment_hash: copy32(68..100),
            epoch_id: u64::from_le_bytes(bytes[100..108].try_into().expect("8B")),
            prior_accounting_state_root: copy32(108..140),
            pnl_snapshot_hash: copy32(140..172),
            next_accounting_state_root: copy32(172..204),
            contract_id: copy32(204..236),
            oracle_event_id: copy32(236..268),
            outcome_e8: u64::from_le_bytes(bytes[268..276].try_into().expect("8B")),
            economic_policy_hash: copy32(276..308),
            graph_manifest_hash: copy32(308..340),
            utxoref_statement_digest: copy32(340..372),
            safe_txid: copy32(372..404),
            safe_vout: u32::from_le_bytes(bytes[404..408].try_into().expect("4B")),
            safe_sats: u64::from_le_bytes(bytes[408..416].try_into().expect("8B")),
            safe_script_sha256: copy32(416..448),
            terminal_txid: copy32(448..480),
            terminal_vout: u32::from_le_bytes(bytes[480..484].try_into().expect("4B")),
            terminal_sats: u64::from_le_bytes(bytes[484..492].try_into().expect("8B")),
            terminal_script_sha256: copy32(492..524),
            anchor_sats: u64::from_le_bytes(bytes[524..532].try_into().expect("8B")),
            recovery_debit_sats: u64::from_le_bytes(bytes[532..540].try_into().expect("8B")),
            sweep_fee_sats: u64::from_le_bytes(bytes[540..548].try_into().expect("8B")),
            v0_statement_digest: copy32(548..580),
        };
        stmt.validate()?;
        Ok(stmt)
    }

    /// Domain-separated SHA-256 commitment over the exact 580-byte V1 encoding.
    pub fn statement_digest(&self) -> Result<Hash> {
        let enc = self.encode()?;
        Ok(tagged_hash("SHZ/PQSB03/hybrid-statement/v1", &enc))
    }

    /// Two big-endian 128-bit public input limbs for a future V1 Nova/BitVM verifier.
    pub fn public_inputs_be_u128(&self) -> Result<[u128; 2]> {
        Ok(split_statement_digest_be_u128(&self.statement_digest()?))
    }
}

/// Explicit honesty flags separating application accounting verification,
/// graph-manifest binding, legacy `v0` codec verification, real SNARK proving,
/// and Bitcoin consensus enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridProofHonestyFlags {
    pub application_accounting_verified: bool,
    pub graph_manifest_and_txids_bound: bool,
    pub archived_v0_reference_codec_verified: bool,
    pub v1_nova_snark_verified: bool,
    pub synthetic_proof_receipt: bool,
    pub bitcoin_consensus_enforces_proof: bool,
    pub production_ready: bool,
}

/// Result of decoding and auditing a real archived 304-byte `UtxoRefL2SettlementStatementV0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedV0Audit {
    pub relation_name: String,
    pub network_code: u8,
    pub epoch_id: u64,
    pub statement_sha256_hex: String,
    pub public_limbs_be_dec: [String; 2],
    pub codec_and_digest_verified: bool,
    pub covers_hybrid_v1_fields: bool,
    pub v0_authenticated_fields: Vec<String>,
    pub v1_fields_missing_from_v0: Vec<String>,
}

/// Decode an archived 304-byte `UtxoRefL2SettlementStatementV0`, check its exact
/// SHA-256 digest and big-endian public limbs, and record explicitly that `v0`
/// does not cover the new `v1` hybrid graph/accounting fields.
pub fn audit_archived_v0_statement(
    relation_name: &str,
    raw_304_hex: &str,
    expected_sha256_hex: &str,
    expected_limbs_dec: [&str; 2],
) -> Result<ArchivedV0Audit> {
    let raw = hex::decode(raw_304_hex)
        .map_err(|e| NovaBitvmError::BitVm3(format!("archived v0 hex decode failed: {e}")))?;
    let decoded = UtxoRefL2SettlementStatementV0::decode(&raw)?;
    let actual_digest = sha256(&raw);
    let actual_digest_hex = hex::encode(actual_digest);
    if actual_digest_hex != expected_sha256_hex {
        return Err(NovaBitvmError::BitVm3(format!(
            "archived v0 digest mismatch: got {actual_digest_hex}, expected {expected_sha256_hex}"
        )));
    }
    let limbs = split_statement_digest_be_u128(&actual_digest);
    let limbs_dec = [limbs[0].to_string(), limbs[1].to_string()];
    if limbs_dec[0] != expected_limbs_dec[0] || limbs_dec[1] != expected_limbs_dec[1] {
        return Err(NovaBitvmError::BitVm3(
            "archived v0 public limbs mismatch".into(),
        ));
    }
    Ok(ArchivedV0Audit {
        relation_name: relation_name.to_string(),
        network_code: decoded.network_code.as_u8(),
        epoch_id: decoded.epoch_id,
        statement_sha256_hex: actual_digest_hex,
        public_limbs_be_dec: limbs_dec,
        codec_and_digest_verified: true,
        covers_hybrid_v1_fields: false,
        v0_authenticated_fields: V0_AUTHENTICATED_FIELDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        v1_fields_missing_from_v0: V1_NEW_REQUIRED_FIELDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    })
}

/// Auditable receipt binding an authenticated UTXORef hybrid coordinator to
/// `HybridSettlementStatementV1`, observed transaction identities, and optional
/// archived `v0` codec audits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridProofReceipt {
    pub receipt_label: String,
    pub statement_v1_hex: String,
    pub statement_v1_digest_hex: String,
    pub public_inputs_be_dec: [String; 2],
    pub epoch_id: u64,
    pub prior_accounting_state_root_hex: String,
    pub pnl_snapshot_hash_hex: String,
    pub next_accounting_state_root_hex: String,
    pub economic_policy_hash_hex: String,
    pub graph_manifest_hash_hex: String,
    pub utxoref_statement_digest_hex: String,
    pub safe_txid_hex: String,
    pub safe_sats: u64,
    pub terminal_txid_hex: String,
    pub terminal_sats: u64,
    pub anchor_sats: u64,
    pub recovery_debit_sats: u64,
    pub sweep_fee_sats: u64,
    pub terminal_profile: TerminalProfile,
    pub archived_v0_audits: Vec<ArchivedV0Audit>,
    pub honesty_flags: HybridProofHonestyFlags,
}

/// Binds an [`AuthenticatedHybridCoordinator`] (WP2) + observed native txids
/// into a canonical [`HybridSettlementStatementV1`] and explicitly labeled
/// [`HybridProofReceipt`].
pub struct HybridStatementBinder;

impl HybridStatementBinder {
    pub fn bind_authenticated(
        coordinator: &AuthenticatedHybridCoordinator,
        observed_safe_txid_hex: &str,
        observed_terminal_txid_hex: &str,
        optional_matching_v0: Option<&UtxoRefL2SettlementStatementV0>,
        archived_v0_audits: Vec<ArchivedV0Audit>,
    ) -> Result<(HybridSettlementStatementV1, HybridProofReceipt)> {
        let stmt = coordinator.statement();
        let pins = coordinator.pins();
        let cons = coordinator.conservation();
        let policy = coordinator.policy();
        let batch = coordinator.verified_batch();

        // Cross-check observed txids against the independently reviewed graph pins!
        let pinned_safe_txid_hex = pins.safe.outpoint.txid.to_string();
        let pinned_terminal_txid_hex = pins.terminal.outpoint.txid.to_string();
        if observed_safe_txid_hex != pinned_safe_txid_hex
            || observed_terminal_txid_hex != pinned_terminal_txid_hex
        {
            return Err(NovaBitvmError::BitVm3(
                "observed native txids do not match reviewed graph manifest pins".into(),
            ));
        }

        // Cross-check verified UTXORef accounting batch consistency.
        if stmt.snapshot != batch.snapshot_hash
            || stmt.next_state != batch.next_accounting_state_root
            || !batch.evidence_flags.accounting_verified
        {
            return Err(NovaBitvmError::BitVm3(
                "UTXORef accounting batch does not match statement roots".into(),
            ));
        }

        // If a companion v0 statement is attached, verify scope match strictly!
        let v0_statement_digest = if let Some(v0) = optional_matching_v0 {
            v0.validate_nonzero()?;
            if v0.network_code != BitcoinNetworkCode::Regtest
                || v0.chain_genesis_hash != stmt.genesis
                || v0.contract_id != stmt.contract
                || v0.epoch_id != stmt.epoch
                || hex::encode(v0.settlement_txid) != pinned_safe_txid_hex
            {
                return Err(NovaBitvmError::BitVm3(
                    "companion v0 statement scope or settlement_txid mismatch".into(),
                ));
            }
            v0.statement_digest()
        } else {
            [0u8; 32]
        };

        let safe_txid = decode_display_txid(&pinned_safe_txid_hex)?;
        let terminal_txid = decode_display_txid(&pinned_terminal_txid_hex)?;
        let utxoref_digest = stmt.digest();

        let v1 = HybridSettlementStatementV1 {
            network_code: BitcoinNetworkCode::Regtest,
            terminal_profile: pins.terminal_profile,
            chain_genesis_hash: stmt.genesis,
            deployment_hash: stmt.deployment,
            epoch_id: stmt.epoch,
            prior_accounting_state_root: stmt.prior_state,
            pnl_snapshot_hash: stmt.snapshot,
            next_accounting_state_root: stmt.next_state,
            contract_id: stmt.contract,
            oracle_event_id: stmt.oracle_event,
            outcome_e8: stmt.outcome_e8,
            economic_policy_hash: policy.policy_hash,
            graph_manifest_hash: pins.graph_manifest,
            utxoref_statement_digest: utxoref_digest,
            safe_txid,
            safe_vout: pins.safe.outpoint.vout,
            safe_sats: pins.safe.sats,
            safe_script_sha256: pins.safe.script_sha256,
            terminal_txid,
            terminal_vout: pins.terminal.outpoint.vout,
            terminal_sats: pins.terminal.sats,
            terminal_script_sha256: pins.terminal.script_sha256,
            anchor_sats: cons.anchor_sats,
            recovery_debit_sats: pins.recovery_debit,
            sweep_fee_sats: pins.sweep_fee,
            v0_statement_digest,
        };

        let encoded = v1.encode()?;
        let digest = v1.statement_digest()?;
        let limbs = v1.public_inputs_be_u128()?;
        let archived_v0_verified = !archived_v0_audits.is_empty()
            && archived_v0_audits.iter().all(|a| a.codec_and_digest_verified);

        let receipt = HybridProofReceipt {
            receipt_label: SYNTHETIC_RECEIPT_LABEL.to_string(),
            statement_v1_hex: hex::encode(encoded),
            statement_v1_digest_hex: hex::encode(digest),
            public_inputs_be_dec: [limbs[0].to_string(), limbs[1].to_string()],
            epoch_id: v1.epoch_id,
            prior_accounting_state_root_hex: hex::encode(v1.prior_accounting_state_root),
            pnl_snapshot_hash_hex: hex::encode(v1.pnl_snapshot_hash),
            next_accounting_state_root_hex: hex::encode(v1.next_accounting_state_root),
            economic_policy_hash_hex: hex::encode(v1.economic_policy_hash),
            graph_manifest_hash_hex: hex::encode(v1.graph_manifest_hash),
            utxoref_statement_digest_hex: hex::encode(v1.utxoref_statement_digest),
            safe_txid_hex: pinned_safe_txid_hex,
            safe_sats: v1.safe_sats,
            terminal_txid_hex: pinned_terminal_txid_hex,
            terminal_sats: v1.terminal_sats,
            anchor_sats: v1.anchor_sats,
            recovery_debit_sats: v1.recovery_debit_sats,
            sweep_fee_sats: v1.sweep_fee_sats,
            terminal_profile: v1.terminal_profile,
            archived_v0_audits,
            honesty_flags: HybridProofHonestyFlags {
                application_accounting_verified: true,
                graph_manifest_and_txids_bound: true,
                archived_v0_reference_codec_verified: archived_v0_verified,
                v1_nova_snark_verified: false,
                synthetic_proof_receipt: true,
                bitcoin_consensus_enforces_proof: false,
                production_ready: false,
            },
        };
        Ok((v1, receipt))
    }

    /// Re-verify a serialized [`HybridProofReceipt`] against canonical V1 decoding,
    /// digest, limbs, and honesty invariants.
    pub fn verify_receipt(receipt: &HybridProofReceipt) -> Result<HybridSettlementStatementV1> {
        let raw = hex::decode(&receipt.statement_v1_hex)
            .map_err(|e| NovaBitvmError::BitVm3(format!("invalid statement_v1_hex: {e}")))?;
        let v1 = HybridSettlementStatementV1::decode(&raw)?;
        let expected_digest = hex::encode(v1.statement_digest()?);
        if receipt.statement_v1_digest_hex != expected_digest {
            return Err(NovaBitvmError::BitVm3(
                "HybridProofReceipt digest mismatch".into(),
            ));
        }
        let limbs = v1.public_inputs_be_u128()?;
        if receipt.public_inputs_be_dec != [limbs[0].to_string(), limbs[1].to_string()] {
            return Err(NovaBitvmError::BitVm3(
                "HybridProofReceipt public_inputs_be_dec mismatch".into(),
            ));
        }
        // Fail closed if any synthetic receipt attempts to claim V1 SNARK verification
        // or Bitcoin-enforced proof soundness or production readiness!
        if receipt.honesty_flags.production_ready
            || receipt.honesty_flags.bitcoin_consensus_enforces_proof
            || (!receipt.honesty_flags.v1_nova_snark_verified
                && (!receipt.honesty_flags.synthetic_proof_receipt
                    || receipt.receipt_label != SYNTHETIC_RECEIPT_LABEL))
        {
            return Err(NovaBitvmError::BitVm3(
                "HybridProofReceipt violates honesty boundary".into(),
            ));
        }
        Ok(v1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shz_dlc::BtcOutPoint;
    use shz_margin::{CollateralAsset, InverseContractSpec};
    use shz_utxoref::{
        pnl_batch::{
            AccountRecord, DurablePnlBatchBook, FundedVaultUtxo, NettingSetSpec, PermittedRoute,
            PnlBatchSnapshotV1, RealizedObligation, RouteTarget, VaultRecord,
        },
        pqsb_reserve::{
            Configuration, Event, Regtest, Terms,
            hybrid_audit::{GraphPins, OutputPin},
            hybrid_settlement::{AuthenticatedHybridCoordinator, EconomicPolicyPin},
        },
    };
    use std::{collections::BTreeMap, fs, path::PathBuf};

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn fields(raw: &[u8]) -> BTreeMap<String, String> {
        let text = std::str::from_utf8(raw).expect("UTF8");
        let mut out = BTreeMap::new();
        for line in text.lines() {
            let (k, v) = line.split_once('\t').expect("tsv");
            out.insert(k.to_string(), v.to_string());
        }
        out
    }

    fn hex32(s: &str) -> Hash {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn build_native_coordinator() -> (AuthenticatedHybridCoordinator, String, String) {
        let dir = repo_root().join("research/pqsb_03/receipts/native-capture");
        let raw_pins = fs::read(dir.join("pins.tsv")).expect("pins.tsv");
        let f = fields(&raw_pins);
        let safe_txid_str = f["safe_txid"].clone();
        let term_txid_str = f["terminal_txid"].clone();

        let reserve_blk_bytes =
            fs::read(dir.join(format!("{}.block", f["reserve_block"]))).expect("reserve block");
        let reserve_txid_hex = &f["reserve_txid"];
        let reserve_txid_bytes_le = {
            let mut b = hex32(reserve_txid_hex);
            b.reverse();
            b
        };
        // Recover exact reserve scriptPubKey bytes from pins or raw block via tx search:
        // Note: shz-nova-bitvm does not depend on `bitcoin` directly, so we construct the
        // reserve P2WSH scriptPubKey check from the pinned SHA-256 by scanning the 495B block
        // for the 34-byte 0x0020... script matching `reserve_script_sha256`!
        let reserve_script_sha = hex32(&f["reserve_script_sha256"]);
        let reserve_spk = reserve_blk_bytes
            .windows(34)
            .find(|w| w[0] == 0x00 && w[1] == 0x20 && sha256(w) == reserve_script_sha)
            .expect("P2WSH reserve scriptPubKey in raw reserve block")
            .to_vec();

        let spec = InverseContractSpec::from_leverages_v0(150, 100_000, 10_000, 10_000).unwrap();
        let payout = spec.payout_at_price(120_000);
        let realized_pnl = payout.long_sats - spec.long_margin_sats;
        let genesis_root = tagged_hash("SHZ/PQSB03/test-genesis-root/v1", b"wp3-native-binding");
        let book = DurablePnlBatchBook::new_genesis("pqsb03-wp3-book", genesis_root);
        let head = book.head_hash;

        let snapshot = PnlBatchSnapshotV1 {
            network: "regtest".into(),
            epoch_id: 1,
            previous_state_root: genesis_root,
            netting_sets: vec![NettingSetSpec {
                id: "btc-inverse-ns0".into(),
                collateral: CollateralAsset::VanillaBtc,
            }],
            vaults: vec![VaultRecord {
                id: "reserve-vault-0".into(),
                netting_set_id: "btc-inverse-ns0".into(),
                change_script_pubkey: reserve_spk.clone(),
                fee_sats: 0,
                protected_sats: 0,
                utxos: vec![FundedVaultUtxo {
                    outpoint: BtcOutPoint {
                        txid: reserve_txid_bytes_le,
                        vout: 0,
                    },
                    sats: 300_000,
                    script_pubkey: reserve_spk,
                }],
            }],
            accounts: vec![
                AccountRecord {
                    id: "acct-long".into(),
                    netting_set_id: "btc-inverse-ns0".into(),
                    vault_id: "reserve-vault-0".into(),
                    equity_sats: spec.long_margin_sats,
                    locked_sats: 0,
                    payout_sats: 0,
                    payout_script_pubkey: None,
                },
                AccountRecord {
                    id: "acct-short".into(),
                    netting_set_id: "btc-inverse-ns0".into(),
                    vault_id: "reserve-vault-0".into(),
                    equity_sats: spec.short_margin_sats,
                    locked_sats: 0,
                    payout_sats: 0,
                    payout_script_pubkey: None,
                },
            ],
            obligations: vec![RealizedObligation {
                id: "ob-epoch1-wp3".into(),
                netting_set_id: "btc-inverse-ns0".into(),
                from_account_id: "acct-short".into(),
                to_account_id: "acct-long".into(),
                sats: realized_pnl,
            }],
            consumed_obligation_ids: vec![],
            spent_outpoints: vec![],
            routes: vec![PermittedRoute {
                from_vault_id: "reserve-vault-0".into(),
                to_target: RouteTarget::Vault("reserve-vault-0".into()),
                capacity_sats: 300_000,
            }],
        };
        let snap_hash = snapshot.snapshot_hash();

        let regtest = Regtest::checked(
            Configuration { enabled: true },
            "regtest",
            false,
            &f["genesis"],
            [0x11; 32],
        )
        .unwrap();
        let policy = EconomicPolicyPin::new(
            0,
            15_000,
            1,
            240,
            hex32(&f["anchor_script_sha256"]),
            35_000,
            1,
            TerminalProfile::ReducedCpuFixture,
        );
        let pins = GraphPins {
            graph_manifest: sha256(&raw_pins),
            safe: OutputPin {
                outpoint: format!("{safe_txid_str}:0").parse().unwrap(),
                script_sha256: hex32(&f["safe_script_sha256"]),
                sats: 285_000,
            },
            terminal: OutputPin {
                outpoint: format!("{term_txid_str}:0").parse().unwrap(),
                script_sha256: hex32(&f["terminal_script_sha256"]),
                sats: 250_000,
            },
            recovery_debit: 15_000,
            sweep_fee: 35_000,
            min_confirmations: 1,
            terminal_profile: TerminalProfile::ReducedCpuFixture,
        };
        let event = Event {
            contract: tagged_hash("SHZ/PQSB03/contract/v1", b"btc-usd-150-at-100k"),
            event: tagged_hash("SHZ/PQSB03/oracle-event/v1", b"btc-usd-2026-epoch1"),
            outcome_e8: 120_000 * 100_000_000,
        };
        let terms = Terms {
            maximum_fee_sats: 35_000,
            minimum_sat_per_vbyte: 1,
            lock_height: 0,
            admission_deadline: 999,
            minimum_confirmations: 1,
        };

        let coord = AuthenticatedHybridCoordinator::reserve_and_authenticate(
            &regtest,
            book,
            &head,
            snapshot,
            &snap_hash,
            event,
            tagged_hash("SHZ/PQSB03/source-pool/v1", b"stage0-reserve"),
            tagged_hash("SHZ/PQSB03/dest-pool/v1", b"stage1-safe-holding"),
            terms,
            policy,
            pins,
            None,
            5_000,
            9_760,
            240,
        )
        .unwrap();
        (coord, safe_txid_str, term_txid_str)
    }

    #[test]
    fn audit_archived_v0_statements_and_confirm_v1_gap() {
        let root = repo_root();
        let batcher_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                root.join("research/lightninger_dlc_batcher/artifacts/regtest/joint_statement.json"),
            )
            .expect("archived dlc_batcher joint_statement.json"),
        )
        .unwrap();
        let batcher_audit = audit_archived_v0_statement(
            "lightninger/v3-clearing-batch-fold/v1",
            batcher_json["bitvm3_statement_hex"].as_str().unwrap(),
            batcher_json["bitvm3_statement_sha256"].as_str().unwrap(),
            [
                batcher_json["bitvm3_public_limbs_be"][0].as_str().unwrap(),
                batcher_json["bitvm3_public_limbs_be"][1].as_str().unwrap(),
            ],
        )
        .expect("archived dlc_batcher v0 statement decodes cleanly");
        assert!(batcher_audit.codec_and_digest_verified);
        assert!(!batcher_audit.covers_hybrid_v1_fields);
        assert_eq!(batcher_audit.network_code, 0);

        let cet_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                root.join("research/lightninger_bitvm3_clearing/artifacts/cet_joint_statement.json"),
            )
            .expect("archived cet_joint_statement.json"),
        )
        .unwrap();
        let cet_audit = audit_archived_v0_statement(
            "lightninger/bitvm3-cet-clearing/v1",
            cet_json["bitvm3_statement_hex"].as_str().unwrap(),
            cet_json["bitvm3_statement_sha256"].as_str().unwrap(),
            [
                cet_json["bitvm3_public_limbs_be"][0].as_str().unwrap(),
                cet_json["bitvm3_public_limbs_be"][1].as_str().unwrap(),
            ],
        )
        .expect("archived cet v0 statement decodes cleanly");
        assert!(cet_audit.codec_and_digest_verified);
        assert!(!cet_audit.covers_hybrid_v1_fields);
    }

    #[test]
    fn bind_authenticated_native_capture_and_reject_tamper() {
        let root = repo_root();
        let batcher_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                root.join("research/lightninger_dlc_batcher/artifacts/regtest/joint_statement.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let audit_v0 = audit_archived_v0_statement(
            "lightninger/v3-clearing-batch-fold/v1",
            batcher_json["bitvm3_statement_hex"].as_str().unwrap(),
            batcher_json["bitvm3_statement_sha256"].as_str().unwrap(),
            [
                batcher_json["bitvm3_public_limbs_be"][0].as_str().unwrap(),
                batcher_json["bitvm3_public_limbs_be"][1].as_str().unwrap(),
            ],
        )
        .unwrap();

        let (coord, safe_txid, term_txid) = build_native_coordinator();
        let (v1, receipt) = HybridStatementBinder::bind_authenticated(
            &coord,
            &safe_txid,
            &term_txid,
            None,
            vec![audit_v0],
        )
        .expect("bind authenticated coordinator into HybridSettlementStatementV1");

        // Canonical encode/decode roundtrip & receipt verification.
        let encoded = v1.encode().unwrap();
        assert_eq!(encoded.len(), HYBRID_STATEMENT_LEN);
        assert_eq!(HybridSettlementStatementV1::decode(&encoded).unwrap(), v1);
        assert_eq!(HybridStatementBinder::verify_receipt(&receipt).unwrap(), v1);

        // Verify honesty invariants!
        assert_eq!(receipt.receipt_label, SYNTHETIC_RECEIPT_LABEL);
        assert!(receipt.honesty_flags.application_accounting_verified);
        assert!(receipt.honesty_flags.graph_manifest_and_txids_bound);
        assert!(receipt.honesty_flags.archived_v0_reference_codec_verified);
        assert!(!receipt.honesty_flags.v1_nova_snark_verified);
        assert!(receipt.honesty_flags.synthetic_proof_receipt);
        assert!(!receipt.honesty_flags.bitcoin_consensus_enforces_proof);
        assert!(!receipt.honesty_flags.production_ready);

        // Wrong observed safe txid must be rejected!
        assert!(
            HybridStatementBinder::bind_authenticated(
                &coord,
                &"aa".repeat(32),
                &term_txid,
                None,
                vec![],
            )
            .is_err()
        );

        // Mutating any critical byte changes digest & fails receipt verification.
        let mut forged = receipt.clone();
        forged.honesty_flags.synthetic_proof_receipt = false;
        assert!(HybridStatementBinder::verify_receipt(&forged).is_err());

        let mut forged_prod = receipt.clone();
        forged_prod.honesty_flags.production_ready = true;
        assert!(HybridStatementBinder::verify_receipt(&forged_prod).is_err());

        let mut forged_btc = receipt.clone();
        forged_btc.honesty_flags.bitcoin_consensus_enforces_proof = true;
        assert!(HybridStatementBinder::verify_receipt(&forged_btc).is_err());

        // Mutating conservation inside V1 must fail decode!
        let mut bad_v1 = v1.clone();
        bad_v1.terminal_sats += 1;
        assert!(bad_v1.encode().is_err());

        // Optionally emit or verify committed receipt JSON
        let receipt_path = root.join("research/pqsb_03/receipts/hybrid-statement-v1-receipt.json");
        let rendered = format!("{}\n", serde_json::to_string_pretty(&receipt).unwrap());
        if std::env::var_os("SHZ_WRITE_HYBRID_RECEIPT").is_some() {
            fs::write(&receipt_path, &rendered).expect("write hybrid-statement-v1-receipt.json");
        } else if receipt_path.exists() {
            let committed = fs::read_to_string(&receipt_path).expect("read committed receipt");
            assert_eq!(committed, rendered, "committed WP3 receipt must match live calculation");
            let parsed: HybridProofReceipt = serde_json::from_str(&committed).unwrap();
            HybridStatementBinder::verify_receipt(&parsed).unwrap();
        }

        // Non-regtest network_code must fail!
        let mut bad_net = v1;
        bad_net.network_code = BitcoinNetworkCode::Testnet4;
        assert!(bad_net.encode().is_err());
    }
}
