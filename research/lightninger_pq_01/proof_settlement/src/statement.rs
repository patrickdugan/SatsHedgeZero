//! Canonical, domain-separated statement and pre-signing intent codecs for
//! `LIGHTNINGER-PQ-01` proof-based settlement.
//!
//! Design invariants:
//! - Acyclic commitment boundary: `SettlementIntentV1` and `SettlementStatementV1`
//!   NEVER commit to the assertion transaction's own txid; they commit to the
//!   funding outpoint and nonce-independent payout template (`tx_template_digest`),
//!   avoiding chicken-and-egg signing cycles (PQ-H11).
//! - Explicit network genesis pinning (`regtest` or `testnet4`; mainnet disabled)
//!   to prevent cross-chain replay (PQ-H09).
//! - Wide SHA-384 statement digest (aligned with `research/lightninger_pq_01/statement.py`)
//!   plus 32-byte SHA-256 binding for Bitcoin `OP_RETURN` and WHIR circuit inputs.
//! - Strict fail-closed decoding rejecting trailing bytes, zero roots, sub-dust outputs,
//!   or non-canonical fields.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use shz_dlc::BtcOutPoint;
use shz_margin::InverseContractSpec;
use thiserror::Error;

pub const STATEMENT_MAGIC: &[u8; 28] = b"LIGHTNINGER/PQ/SETTLE/STMT1\0";
pub const INTENT_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/INTENT/V1\0";
pub const CONTRACT_ID_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/CONTRACT-ID/V1\0";
pub const STATE_ROOT_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/STATE-ROOT/V1\0";
pub const NULLIFIER_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/NULLIFIER/V1\0";
pub const TX_TEMPLATE_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/TX-TEMPLATE/V1\0";
pub const OP_RETURN_TAG: &[u8; 8] = b"SHZPQ01\0";

/// Regtest genesis hash (display order, matching `research/lightninger_pq_01/statement.py`).
pub const REGTEST_GENESIS_HASH: [u8; 32] = [
    0x0f, 0x91, 0x88, 0xf1, 0x3c, 0xb7, 0xb2, 0xc7, 0x1f, 0x2a, 0x33, 0x5e, 0x3a, 0x4f, 0xc3, 0x28,
    0xbf, 0x5b, 0xeb, 0x43, 0x60, 0x12, 0xaf, 0xca, 0x59, 0x0b, 0x1a, 0x11, 0x46, 0x6e, 0x22, 0x06,
];

/// Testnet4 genesis hash (display order).
pub const TESTNET4_GENESIS_HASH: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xda, 0x84, 0xf2, 0xba, 0xfb, 0xbc, 0x53, 0xde, 0xe2, 0x5a, 0x72, 0xae,
    0x50, 0x7f, 0xf4, 0x91, 0x4b, 0x86, 0x7c, 0x56, 0x5b, 0xe3, 0x50, 0xb0, 0xda, 0x8b, 0xf0, 0x43,
];

/// Bitcoin standard P2WPKH/P2TR dust threshold for non-zero payout outputs.
pub const MIN_NON_DUST_SATS: u64 = 546;
/// Standard Bitcoin Core CPFP anchor output value (matching `shz-utxoref`).
pub const CPFP_ANCHOR_SATS: u64 = 330;
/// Bitcoin total supply cap (`21M BTC` in sats, fits in 51 bits).
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StatementError {
    #[error("unsupported or disallowed network code: {0}")]
    UnsupportedNetwork(u8),
    #[error("network/genesis hash mismatch")]
    GenesisMismatch,
    #[error("invalid statement framing: {0}")]
    InvalidFraming(&'static str),
    #[error("non-canonical or zero commitment: {0}")]
    ZeroCommitment(&'static str),
    #[error("bounds or conservation violation: {0}")]
    BoundsViolation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SettlementNetwork {
    Regtest = 0,
    Testnet4 = 1,
}

impl SettlementNetwork {
    pub fn from_code(code: u8) -> Result<Self, StatementError> {
        match code {
            0 => Ok(Self::Regtest),
            1 => Ok(Self::Testnet4),
            other => Err(StatementError::UnsupportedNetwork(other)),
        }
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::Testnet4 => "testnet4",
        }
    }

    pub const fn genesis_hash(self) -> [u8; 32] {
        match self {
            Self::Regtest => REGTEST_GENESIS_HASH,
            Self::Testnet4 => TESTNET4_GENESIS_HASH,
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

pub fn tagged_sha256(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update((payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

pub fn tagged_sha384(domain: &[u8], payload: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(domain);
    h.update((payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Nonce-independent pre-signing settlement intent agreed by Long and Short at contract
/// origination. Replaces `O(CETs)` BIP-340 adaptor pre-signing with a single O(1)
/// standardized post-quantum intent co-signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementIntentV1 {
    pub network: SettlementNetwork,
    pub genesis_hash: [u8; 32],
    pub epoch: u64,
    pub sequence_num: u64,
    pub funding_outpoint: BtcOutPoint,
    pub funded_sats: u64,
    pub usd_notional: u64,
    pub entry_price_usd: u64,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
    pub long_pq_pk_sha256: [u8; 32],
    pub short_pq_pk_sha256: [u8; 32],
    pub long_payout_spk_sha256: [u8; 32],
    pub short_payout_spk_sha256: [u8; 32],
    pub anchor_spk_sha256: [u8; 32],
    pub oracle_policy_id: [u8; 32],
    pub event_id: String,
    pub maturity_unix: u64,
    pub max_fee_sats: u64,
    pub anchor_sats: u64,
    pub dispute_csv_blocks: u16,
    pub refund_cltv_height: u32,
}

impl SettlementIntentV1 {
    pub fn from_spec(
        network: SettlementNetwork,
        epoch: u64,
        sequence_num: u64,
        funding_outpoint: BtcOutPoint,
        spec: &InverseContractSpec,
        long_pq_pk_sha256: [u8; 32],
        short_pq_pk_sha256: [u8; 32],
        long_payout_spk: &[u8],
        short_payout_spk: &[u8],
        anchor_spk: &[u8],
        oracle_policy_id: [u8; 32],
        event_id: String,
        maturity_unix: u64,
        max_fee_sats: u64,
        anchor_sats: u64,
        dispute_csv_blocks: u16,
        refund_cltv_height: u32,
    ) -> Result<Self, StatementError> {
        spec.validate_v0()
            .map_err(|e| StatementError::BoundsViolation(e.to_string()))?;
        let funded_sats = spec.total_collateral_sats();
        let intent = Self {
            network,
            genesis_hash: network.genesis_hash(),
            epoch,
            sequence_num,
            funding_outpoint,
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            long_pq_pk_sha256,
            short_pq_pk_sha256,
            long_payout_spk_sha256: sha256(long_payout_spk),
            short_payout_spk_sha256: sha256(short_payout_spk),
            anchor_spk_sha256: sha256(anchor_spk),
            oracle_policy_id,
            event_id,
            maturity_unix,
            max_fee_sats,
            anchor_sats,
            dispute_csv_blocks,
            refund_cltv_height,
        };
        intent.validate()?;
        Ok(intent)
    }

    pub fn validate(&self) -> Result<(), StatementError> {
        if self.genesis_hash != self.network.genesis_hash() {
            return Err(StatementError::GenesisMismatch);
        }
        if self.epoch == 0 || self.sequence_num == 0 {
            return Err(StatementError::BoundsViolation(
                "epoch and sequence_num must be >= 1".into(),
            ));
        }
        if self.usd_notional == 0 || self.entry_price_usd == 0 {
            return Err(StatementError::BoundsViolation(
                "usd_notional and entry_price_usd must be >= 1".into(),
            ));
        }
        if self.long_margin_sats == 0 || self.short_margin_sats == 0 {
            return Err(StatementError::BoundsViolation(
                "margins must be > 0".into(),
            ));
        }
        if self
            .long_margin_sats
            .checked_add(self.short_margin_sats)
            != Some(self.funded_sats)
        {
            return Err(StatementError::BoundsViolation(
                "funded_sats must equal long_margin_sats + short_margin_sats".into(),
            ));
        }
        if self.funded_sats > MAX_MONEY_SATS {
            return Err(StatementError::BoundsViolation(
                "funded_sats exceeds MAX_MONEY_SATS".into(),
            ));
        }
        if self.long_pq_pk_sha256 == self.short_pq_pk_sha256 {
            return Err(StatementError::BoundsViolation(
                "long and short PQ pubkeys must be distinct".into(),
            ));
        }
        if is_zero(&self.funding_outpoint.txid)
            || is_zero(&self.long_pq_pk_sha256)
            || is_zero(&self.short_pq_pk_sha256)
            || is_zero(&self.long_payout_spk_sha256)
            || is_zero(&self.short_payout_spk_sha256)
            || is_zero(&self.anchor_spk_sha256)
            || is_zero(&self.oracle_policy_id)
        {
            return Err(StatementError::ZeroCommitment("zero hash in SettlementIntentV1"));
        }
        if self.event_id.is_empty() || self.event_id.len() > 128 {
            return Err(StatementError::BoundsViolation(
                "event_id length must be in 1..=128".into(),
            ));
        }
        if self.dispute_csv_blocks == 0 {
            return Err(StatementError::BoundsViolation(
                "dispute_csv_blocks must be >= 1".into(),
            ));
        }
        if self.max_fee_sats.saturating_add(self.anchor_sats) >= self.funded_sats {
            return Err(StatementError::BoundsViolation(
                "max_fee_sats + anchor_sats must be strictly less than funded_sats".into(),
            ));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(320 + self.event_id.len());
        b.push(self.network.code());
        b.extend_from_slice(&self.genesis_hash);
        b.extend_from_slice(&self.epoch.to_le_bytes());
        b.extend_from_slice(&self.sequence_num.to_le_bytes());
        b.extend_from_slice(&self.funding_outpoint.txid);
        b.extend_from_slice(&self.funding_outpoint.vout.to_le_bytes());
        b.extend_from_slice(&self.funded_sats.to_le_bytes());
        b.extend_from_slice(&self.usd_notional.to_le_bytes());
        b.extend_from_slice(&self.entry_price_usd.to_le_bytes());
        b.extend_from_slice(&self.long_margin_sats.to_le_bytes());
        b.extend_from_slice(&self.short_margin_sats.to_le_bytes());
        b.extend_from_slice(&self.long_pq_pk_sha256);
        b.extend_from_slice(&self.short_pq_pk_sha256);
        b.extend_from_slice(&self.long_payout_spk_sha256);
        b.extend_from_slice(&self.short_payout_spk_sha256);
        b.extend_from_slice(&self.anchor_spk_sha256);
        b.extend_from_slice(&self.oracle_policy_id);
        b.extend_from_slice(&(self.event_id.len() as u32).to_le_bytes());
        b.extend_from_slice(self.event_id.as_bytes());
        b.extend_from_slice(&self.maturity_unix.to_le_bytes());
        b.extend_from_slice(&self.max_fee_sats.to_le_bytes());
        b.extend_from_slice(&self.anchor_sats.to_le_bytes());
        b.extend_from_slice(&self.dispute_csv_blocks.to_le_bytes());
        b.extend_from_slice(&self.refund_cltv_height.to_le_bytes());
        b
    }

    pub fn contract_id(&self) -> [u8; 32] {
        tagged_sha256(CONTRACT_ID_DOMAIN, &self.canonical_bytes())
    }

    pub fn intent_digest_sha256(&self) -> [u8; 32] {
        tagged_sha256(INTENT_DOMAIN, &self.canonical_bytes())
    }

    pub fn intent_digest_sha384(&self) -> [u8; 48] {
        tagged_sha384(INTENT_DOMAIN, &self.canonical_bytes())
    }
}

/// Deterministic initial and settled state-root derivation.
pub fn derive_initial_state_root(contract_id: &[u8; 32], funded_sats: u64) -> [u8; 32] {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(contract_id);
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&funded_sats.to_le_bytes());
    tagged_sha256(STATE_ROOT_DOMAIN, &b)
}

pub fn derive_settled_state_root(
    old_state_root: &[u8; 32],
    contract_id: &[u8; 32],
    sequence_num: u64,
    settlement_price_usd: u64,
    long_net_sats: u64,
    short_net_sats: u64,
    fee_sats: u64,
    anchor_sats: u64,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(112);
    b.extend_from_slice(old_state_root);
    b.extend_from_slice(contract_id);
    b.extend_from_slice(&sequence_num.to_le_bytes());
    b.extend_from_slice(&settlement_price_usd.to_le_bytes());
    b.extend_from_slice(&long_net_sats.to_le_bytes());
    b.extend_from_slice(&short_net_sats.to_le_bytes());
    b.extend_from_slice(&fee_sats.to_le_bytes());
    b.extend_from_slice(&anchor_sats.to_le_bytes());
    tagged_sha256(STATE_ROOT_DOMAIN, &b)
}

pub fn derive_initial_nullifier_root(genesis_hash: &[u8; 32]) -> [u8; 32] {
    tagged_sha256(NULLIFIER_DOMAIN, genesis_hash)
}

pub fn derive_next_nullifier_root(
    old_nullifier_root: &[u8; 32],
    funding_outpoint: &BtcOutPoint,
    sequence_num: u64,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(76);
    b.extend_from_slice(old_nullifier_root);
    b.extend_from_slice(&funding_outpoint.txid);
    b.extend_from_slice(&funding_outpoint.vout.to_le_bytes());
    b.extend_from_slice(&sequence_num.to_le_bytes());
    tagged_sha256(NULLIFIER_DOMAIN, &b)
}

/// Nonce-independent Bitcoin payout template digest committing to exact output amounts,
/// scripts, funding outpoint, and CSV dispute window (never hashes the assertion txid).
pub fn derive_tx_template_digest(
    network: SettlementNetwork,
    funding_outpoint: &BtcOutPoint,
    long_net_sats: u64,
    long_payout_spk_sha256: &[u8; 32],
    short_net_sats: u64,
    short_payout_spk_sha256: &[u8; 32],
    anchor_sats: u64,
    anchor_spk_sha256: &[u8; 32],
    fee_sats: u64,
    dispute_csv_blocks: u16,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(176);
    b.push(network.code());
    b.extend_from_slice(&network.genesis_hash());
    b.extend_from_slice(&funding_outpoint.txid);
    b.extend_from_slice(&funding_outpoint.vout.to_le_bytes());
    b.extend_from_slice(&long_net_sats.to_le_bytes());
    b.extend_from_slice(long_payout_spk_sha256);
    b.extend_from_slice(&short_net_sats.to_le_bytes());
    b.extend_from_slice(short_payout_spk_sha256);
    b.extend_from_slice(&anchor_sats.to_le_bytes());
    b.extend_from_slice(anchor_spk_sha256);
    b.extend_from_slice(&fee_sats.to_le_bytes());
    b.extend_from_slice(&dispute_csv_blocks.to_le_bytes());
    tagged_sha256(TX_TEMPLATE_DOMAIN, &b)
}

/// Complete, fixed-width canonical settlement statement binding all four explicit
/// predicates (state validity, participant authorization, oracle evidence, Bitcoin
/// settlement template).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementStatementV1 {
    pub network: SettlementNetwork,
    pub epoch: u64,
    pub old_seq: u64,
    pub new_seq: u64,
    pub genesis_hash: [u8; 32],
    pub contract_id: [u8; 32],
    pub funding_outpoint: BtcOutPoint,
    pub funded_sats: u64,
    pub usd_notional: u64,
    pub entry_price_usd: u64,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
    pub settlement_price_usd: u64,
    pub long_payout_sats: u64,
    pub short_payout_sats: u64,
    pub long_net_sats: u64,
    pub short_net_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub max_fee_sats: u64,
    pub dispute_csv_blocks: u16,
    pub program_id: [u8; 32],
    pub verifier_config_id: [u8; 32],
    pub oracle_policy_id: [u8; 32],
    pub old_state_root: [u8; 32],
    pub new_state_root: [u8; 32],
    pub old_nullifier_root: [u8; 32],
    pub new_nullifier_root: [u8; 32],
    pub auth_commitment_digest: [u8; 32],
    pub oracle_evidence_digest: [u8; 32],
    pub tx_template_digest: [u8; 32],
}

impl SettlementStatementV1 {
    /// Fixed canonical serialized size in bytes.
    pub const ENCODED_SIZE: usize = 28 // MAGIC
        + 1 + 8 + 8 + 8 // network, epoch, old_seq, new_seq
        + 32 + 32 + 36 // genesis, contract_id, outpoint
        + 13 * 8 + 2 // 13 u64 fields + u16 dispute_csv_blocks
        + 10 * 32; // 10 32-byte roots/digests

    pub fn validate(&self) -> Result<(), StatementError> {
        if self.genesis_hash != self.network.genesis_hash() {
            return Err(StatementError::GenesisMismatch);
        }
        if self.epoch == 0 || self.new_seq != self.old_seq.saturating_add(1) {
            return Err(StatementError::BoundsViolation(
                "invalid epoch or non-monotonic sequence".into(),
            ));
        }
        if self.usd_notional == 0 || self.entry_price_usd == 0 || self.settlement_price_usd == 0 {
            return Err(StatementError::BoundsViolation(
                "notional, entry_price, and settlement_price must be > 0".into(),
            ));
        }
        if self.long_margin_sats.checked_add(self.short_margin_sats) != Some(self.funded_sats)
            || self.funded_sats > MAX_MONEY_SATS
        {
            return Err(StatementError::BoundsViolation(
                "margin sum mismatch or exceeds MAX_MONEY_SATS".into(),
            ));
        }
        if self.long_payout_sats.checked_add(self.short_payout_sats) != Some(self.funded_sats) {
            return Err(StatementError::BoundsViolation(
                "zero-fee gross payout conservation violated".into(),
            ));
        }
        let net_sum = self
            .long_net_sats
            .checked_add(self.short_net_sats)
            .and_then(|s| s.checked_add(self.anchor_sats))
            .and_then(|s| s.checked_add(self.fee_sats));
        if net_sum != Some(self.funded_sats) {
            return Err(StatementError::BoundsViolation(
                "net on-chain output + anchor + fee conservation violated".into(),
            ));
        }
        if self.fee_sats > self.max_fee_sats {
            return Err(StatementError::BoundsViolation(
                "fee_sats exceeds max_fee_sats".into(),
            ));
        }
        if (self.long_net_sats > 0 && self.long_net_sats < MIN_NON_DUST_SATS)
            || (self.short_net_sats > 0 && self.short_net_sats < MIN_NON_DUST_SATS)
        {
            return Err(StatementError::BoundsViolation(
                "non-zero payout output below standard dust floor (546 sats)".into(),
            ));
        }
        if self.dispute_csv_blocks == 0 {
            return Err(StatementError::BoundsViolation(
                "dispute_csv_blocks must be >= 1".into(),
            ));
        }
        for (name, root) in [
            ("contract_id", &self.contract_id),
            ("funding_txid", &self.funding_outpoint.txid),
            ("program_id", &self.program_id),
            ("verifier_config_id", &self.verifier_config_id),
            ("oracle_policy_id", &self.oracle_policy_id),
            ("old_state_root", &self.old_state_root),
            ("new_state_root", &self.new_state_root),
            ("old_nullifier_root", &self.old_nullifier_root),
            ("new_nullifier_root", &self.new_nullifier_root),
            ("auth_commitment_digest", &self.auth_commitment_digest),
            ("oracle_evidence_digest", &self.oracle_evidence_digest),
            ("tx_template_digest", &self.tx_template_digest),
        ] {
            if is_zero(root) {
                return Err(StatementError::ZeroCommitment(name));
            }
        }
        if self.old_state_root == self.new_state_root
            || self.old_nullifier_root == self.new_nullifier_root
        {
            return Err(StatementError::BoundsViolation(
                "state_root and nullifier_root must advance".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, StatementError> {
        self.validate()?;
        let mut out = Vec::with_capacity(Self::ENCODED_SIZE);
        out.extend_from_slice(STATEMENT_MAGIC);
        out.push(self.network.code());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.old_seq.to_le_bytes());
        out.extend_from_slice(&self.new_seq.to_le_bytes());
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.contract_id);
        out.extend_from_slice(&self.funding_outpoint.txid);
        out.extend_from_slice(&self.funding_outpoint.vout.to_le_bytes());
        for v in [
            self.funded_sats,
            self.usd_notional,
            self.entry_price_usd,
            self.long_margin_sats,
            self.short_margin_sats,
            self.settlement_price_usd,
            self.long_payout_sats,
            self.short_payout_sats,
            self.long_net_sats,
            self.short_net_sats,
            self.anchor_sats,
            self.fee_sats,
            self.max_fee_sats,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.dispute_csv_blocks.to_le_bytes());
        for r in [
            &self.program_id,
            &self.verifier_config_id,
            &self.oracle_policy_id,
            &self.old_state_root,
            &self.new_state_root,
            &self.old_nullifier_root,
            &self.new_nullifier_root,
            &self.auth_commitment_digest,
            &self.oracle_evidence_digest,
            &self.tx_template_digest,
        ] {
            out.extend_from_slice(r);
        }
        debug_assert_eq!(out.len(), Self::ENCODED_SIZE);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, StatementError> {
        if data.len() != Self::ENCODED_SIZE {
            return Err(StatementError::InvalidFraming(
                "exact statement byte length required (no trailing bytes)",
            ));
        }
        if &data[..28] != STATEMENT_MAGIC {
            return Err(StatementError::InvalidFraming("invalid statement magic"));
        }
        let mut i = 28usize;
        let network = SettlementNetwork::from_code(data[i])?;
        i += 1;
        let read_u64 = |pos: &mut usize| -> u64 {
            let v = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            v
        };
        let read_u32 = |pos: &mut usize| -> u32 {
            let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
            *pos += 4;
            v
        };
        let read_u16 = |pos: &mut usize| -> u16 {
            let v = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap());
            *pos += 2;
            v
        };
        let read_32 = |pos: &mut usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&data[*pos..*pos + 32]);
            *pos += 32;
            out
        };
        let epoch = read_u64(&mut i);
        let old_seq = read_u64(&mut i);
        let new_seq = read_u64(&mut i);
        let genesis_hash = read_32(&mut i);
        let contract_id = read_32(&mut i);
        let txid = read_32(&mut i);
        let vout = read_u32(&mut i);
        let funded_sats = read_u64(&mut i);
        let usd_notional = read_u64(&mut i);
        let entry_price_usd = read_u64(&mut i);
        let long_margin_sats = read_u64(&mut i);
        let short_margin_sats = read_u64(&mut i);
        let settlement_price_usd = read_u64(&mut i);
        let long_payout_sats = read_u64(&mut i);
        let short_payout_sats = read_u64(&mut i);
        let long_net_sats = read_u64(&mut i);
        let short_net_sats = read_u64(&mut i);
        let anchor_sats = read_u64(&mut i);
        let fee_sats = read_u64(&mut i);
        let max_fee_sats = read_u64(&mut i);
        let dispute_csv_blocks = read_u16(&mut i);
        let program_id = read_32(&mut i);
        let verifier_config_id = read_32(&mut i);
        let oracle_policy_id = read_32(&mut i);
        let old_state_root = read_32(&mut i);
        let new_state_root = read_32(&mut i);
        let old_nullifier_root = read_32(&mut i);
        let new_nullifier_root = read_32(&mut i);
        let auth_commitment_digest = read_32(&mut i);
        let oracle_evidence_digest = read_32(&mut i);
        let tx_template_digest = read_32(&mut i);
        debug_assert_eq!(i, Self::ENCODED_SIZE);

        let stmt = Self {
            network,
            epoch,
            old_seq,
            new_seq,
            genesis_hash,
            contract_id,
            funding_outpoint: BtcOutPoint { txid, vout },
            funded_sats,
            usd_notional,
            entry_price_usd,
            long_margin_sats,
            short_margin_sats,
            settlement_price_usd,
            long_payout_sats,
            short_payout_sats,
            long_net_sats,
            short_net_sats,
            anchor_sats,
            fee_sats,
            max_fee_sats,
            dispute_csv_blocks,
            program_id,
            verifier_config_id,
            oracle_policy_id,
            old_state_root,
            new_state_root,
            old_nullifier_root,
            new_nullifier_root,
            auth_commitment_digest,
            oracle_evidence_digest,
            tx_template_digest,
        };
        stmt.validate()?;
        Ok(stmt)
    }

    pub fn digest_sha384(&self) -> Result<[u8; 48], StatementError> {
        Ok(sha384(&self.encode()?))
    }

    pub fn digest_sha256(&self) -> Result<[u8; 32], StatementError> {
        Ok(sha256(&self.encode()?))
    }

    /// Canonical 40-byte `OP_RETURN` anchor payload (`"SHZPQ01\0" || statement_sha256`),
    /// well within stock Bitcoin Core's 80-byte standard `OP_RETURN` policy.
    pub fn op_return_payload(&self) -> Result<[u8; 40], StatementError> {
        let d = self.digest_sha256()?;
        let mut out = [0u8; 40];
        out[..8].copy_from_slice(OP_RETURN_TAG);
        out[8..].copy_from_slice(&d);
        Ok(out)
    }
}
