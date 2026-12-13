//! `shz-espresso-vault` — Versioned `espresso-vaults/v1` adapter integrating
//! `SatsHedgeZero` (`shz-margin`, `shz-dlc`, `shz-utxoref`, `shz-dex`, `shz-nova-bitvm`)
//! with `EspressoVM` custody policies, one-time PQSB reservation semantics, and
//! pluggable post-quantum proof backends (`native_flock_circuit_mode`,
//! `w5_spartan_whir_garbled`, `complete_garbled_flock`, `risc0_public_bitcoin_state`).
//!
//! # Security & Scope Discipline
//! - MIT licensed (`#![forbid(unsafe_code)]`), zero GPL-3.0 code vendored.
//! - Off-chain proof verification NEVER grants Bitcoin custody authorization.
//! - Security qualification remains `"UNVERIFIED"` and `release_qualified` remains `false`.
//! - Signet mode is strictly read-only (`broadcast_allowed: false`) until EspressoVM's
//!   regtest-only scope is formally revised.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dex::{
    DexError, MatchedDlcTicket, OracleSettlementPolicy, OrderSide, SignedOrderIntent,
    ZeroFeeOrderBook,
};
use shz_dlc::{BtcOutPoint, DlcError};
use shz_margin::{InverseContractSpec, MarginError, PayoutSplit, ZeroFeePolicy};
use shz_nova_bitvm::VerificationHonestyFlags;
use shz_utxoref::signing_target::derive_utxoref_funding_output;
use thiserror::Error;

pub const ESPRESSO_VAULTS_SCHEMA: &str = "espresso-vaults/v1";
pub const POLICY_VERSION: &str = "espresso-vaults/v1";
pub const SIGNET_GENESIS_HASH: &str =
    "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
pub const TESTNET4_GENESIS_HASH: &str =
    "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
pub const PQGC05_GOLDEN_CIRCUIT_DIGEST: &str =
    "8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1";
pub const SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST: &str =
    "f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4";
pub const W5_VERIFIER_SPEC_SHA256: &str =
    "a7ded230f71d21671acd425da3018fd1f295950671cccbe11f30919a2332d181";
pub const W5_MAX_AMOUNT_SATS: u64 = (1u64 << 20) - 1;
pub const PAYOUT_COMMITMENT_DOMAIN: &[u8] = b"shz-espresso-01/payout-commitment/v1\x00";
pub const TERMINAL_ROOT_DOMAIN: &[u8] = b"espressovm/pqgc05/terminal-metadata-root/v1\x00";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EspressoVaultError {
    #[error("margin error: {0}")]
    Margin(#[from] MarginError),
    #[error("DLC error: {0}")]
    Dlc(#[from] DlcError),
    #[error("DEX error: {0}")]
    Dex(#[from] DexError),
    #[error("invalid vault parameter: {0}")]
    InvalidParameter(&'static str),
    #[error("invalid vault state transition: {0}")]
    InvalidTransition(&'static str),
    #[error("satoshi conservation invariant violated: {0}")]
    ConservationViolation(String),
    #[error("proof verification rejected: {0}")]
    ProofRejected(String),
    #[error("PQSB one-time reservation conflict: {0}")]
    ReservationConflict(String),
    #[error("Signet broadcast blocked by read-only scope")]
    SignetReadOnlyScopeBlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultNetwork {
    Regtest,
    SignetReadOnly,
}

impl VaultNetwork {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::SignetReadOnly => "signet",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyProfile {
    #[serde(rename = "espresso_reserve_reduced_422_n74")]
    EspressoReserveReduced422N74,
    #[serde(rename = "espresso_assertion_reduced_422_n74")]
    EspressoAssertionReduced422N74,
    EspressoStandaloneP2wshL64,
    ShzTaprootDlcP2trV0,
    WalletP2wpkhBip68Comparator,
}

impl CustodyProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EspressoReserveReduced422N74 => "espresso_reserve_reduced_422_n74",
            Self::EspressoAssertionReduced422N74 => "espresso_assertion_reduced_422_n74",
            Self::EspressoStandaloneP2wshL64 => "espresso_standalone_p2wsh_l64",
            Self::ShzTaprootDlcP2trV0 => "shz_taproot_dlc_p2tr_v0",
            Self::WalletP2wpkhBip68Comparator => "wallet_p2wpkh_bip68_comparator",
        }
    }

    pub fn requires_one_time_pool(&self) -> bool {
        matches!(
            self,
            Self::EspressoReserveReduced422N74
                | Self::EspressoAssertionReduced422N74
                | Self::EspressoStandaloneP2wshL64
        )
    }

    pub fn compatible_with_taproot_musig2(&self) -> bool {
        matches!(self, Self::ShzTaprootDlcP2trV0)
    }
}

#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    REGISTERED,
    DEPOSIT_OBSERVED,
    COLLATERAL_RESERVED,
    EPOCH_SETTLED,
    WITHDRAWAL_PREPARED,
    SETTLEMENT_CONFIRMED,
    REORG_RECOVERING,
    QUARANTINED,
}

#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationStatus {
    UNREQUESTED,
    BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED,
    BLOCKED_SIGNET_READ_ONLY_SCOPE,
    PQSB_ONE_TIME_RESERVED_OFFCHAIN_PROOF_UNENFORCED,
    WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED,
    BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING,
    QUARANTINED_CONFLICT,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofBackendKind {
    NativeFlockCircuitMode,
    W5SpartanWhirGarbled,
    CompleteGarbledFlock,
    Risc0PublicBitcoinState,
}

impl ProofBackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NativeFlockCircuitMode => "native_flock_circuit_mode",
            Self::W5SpartanWhirGarbled => "w5_spartan_whir_garbled",
            Self::CompleteGarbledFlock => "complete_garbled_flock",
            Self::Risc0PublicBitcoinState => "risc0_public_bitcoin_state",
        }
    }
}

/// Independent external verifier receipt consumed by SatsHedgeZero (never hardcoded!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofVerifierReceipt {
    pub backend_id: String,
    pub statement_id: String,
    pub network: String,
    pub public_192b_sha256: String,
    pub verifier_input_sha256: String,
    pub policy_digest: String,
    pub terminal_metadata_root: String,
    pub payout_amount_sats: u64,
    pub circuit_or_spec_digest: Option<String>,
    pub proof_bytes: Option<u64>,
    pub honest_verdict: String,
    pub negative_controls_checked: u32,
    pub negative_controls_rejected: u32,
    pub offchain_verification_only: bool,
    pub custody_authorized: bool,
    pub security_qualification: String,
    pub release_qualified: bool,
    pub evidence_ref: Option<String>,
}

/// Exact canonical settlement policy matching `EspressoVM/src/espressovm/policy.py:SettlementPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSettlementPolicy {
    pub dispute_window_blocks: u32,
    pub expected_honest_payout_sats: u64,
    pub expected_recovery_payout_sats: u64,
    pub funded_amount_sats: u64,
    pub funded_outpoint: (String, u32),
    pub funded_script_pubkey_hex: String,
    pub honest_beneficiary_spk_hex: String,
    pub max_fee_sats: u64,
    pub policy_id: String,
    pub recovery_beneficiary_spk_hex: String,
    pub successor_policy_id: String,
}

impl CanonicalSettlementPolicy {
    /// Computes the exact SHA-256 policy digest matching Python `SettlementPolicy.digest()`.
    pub fn digest_hex(&self) -> String {
        // Keys strictly in sorted alphabetical order to match Python `json.dumps(..., sort_keys=True, separators=(",", ":"))`
        let json_str = format!(
            "{{\"dispute_window_blocks\":{},\"expected_honest_payout_sats\":{},\"expected_recovery_payout_sats\":{},\"funded_amount_sats\":{},\"funded_outpoint\":[\"{}\",{}],\"funded_script_pubkey_hex\":\"{}\",\"honest_beneficiary_spk_hex\":\"{}\",\"max_fee_sats\":{},\"policy_id\":\"{}\",\"recovery_beneficiary_spk_hex\":\"{}\",\"successor_policy_id\":\"{}\"}}",
            self.dispute_window_blocks,
            self.expected_honest_payout_sats,
            self.expected_recovery_payout_sats,
            self.funded_amount_sats,
            self.funded_outpoint.0,
            self.funded_outpoint.1,
            self.funded_script_pubkey_hex,
            self.honest_beneficiary_spk_hex,
            self.max_fee_sats,
            self.policy_id,
            self.recovery_beneficiary_spk_hex,
            self.successor_policy_id,
        );
        hex::encode(Sha256::digest(json_str.as_bytes()))
    }
}

/// Computes exact `terminal_metadata_root` matching `EspressoVM/src/espressovm/pqgc_statement_reference.py`.
#[allow(clippy::too_many_arguments)]
pub fn compute_terminal_metadata_root(
    network: &str,
    statement_id: &str,
    policy: &CanonicalSettlementPolicy,
    csv_delay_blocks: u32,
    tx_bytes_sha256: &str,
) -> Result<String, EspressoVaultError> {
    let policy_digest = policy.digest_hex();
    let spk_bytes = hex::decode(&policy.funded_script_pubkey_hex)
        .map_err(|_| EspressoVaultError::InvalidParameter("invalid funded_script_pubkey_hex"))?;
    let committed_script_sha256 = hex::encode(Sha256::digest(&spk_bytes));
    let payload = format!(
        "{{\"network\":\"{}\",\"policy_digest\":\"{}\",\"statement_id\":\"{}\",\"transaction\":{{\"branch\":\"release\",\"committed_script_sha256\":\"{}\",\"csv_delay_blocks\":{},\"inputs\":[[\"{}\",{}]],\"outputs\":[[{},\"{}\"]],\"policy_digest\":\"{}\",\"stage\":\"terminal\",\"tx_bytes_sha256\":\"{}\"}}}}",
        network,
        policy_digest,
        statement_id,
        committed_script_sha256,
        csv_delay_blocks,
        policy.funded_outpoint.0,
        policy.funded_outpoint.1,
        policy.expected_honest_payout_sats,
        policy.honest_beneficiary_spk_hex,
        policy_digest,
        tx_bytes_sha256,
    );
    let mut h = Sha256::new();
    h.update(TERMINAL_ROOT_DOMAIN);
    h.update(payload.as_bytes());
    Ok(hex::encode(h.finalize()))
}

/// Computes exact `payout_commitment_sha256` matching `EspressoVM/src/espressovm/settlement_proof.py`.
#[allow(clippy::too_many_arguments)]
pub fn compute_payout_commitment_sha256(
    vault_id: &str,
    network: &str,
    epoch_id: &str,
    policy_digest: &str,
    usd_notional: u64,
    entry_price_usd: u64,
    settlement_price_usd: u64,
    long_payout_sats: u64,
    short_payout_sats: u64,
    withdrawal_sats: u64,
    remaining_collateral_sats: u64,
    epoch_split_fee_sats: u64,
    withdrawal_fee_sats: u64,
    beneficiary_spk_hex: &str,
) -> String {
    let payload = format!(
        "{{\"beneficiary_spk_hex\":\"{}\",\"entry_price_usd\":{},\"epoch_id\":\"{}\",\"epoch_split_fee_sats\":{},\"long_payout_sats\":{},\"network\":\"{}\",\"policy_digest\":\"{}\",\"remaining_collateral_sats\":{},\"settlement_price_usd\":{},\"short_payout_sats\":{},\"usd_notional\":{},\"vault_id\":\"{}\",\"withdrawal_fee_sats\":{},\"withdrawal_sats\":{}}}",
        beneficiary_spk_hex,
        entry_price_usd,
        epoch_id,
        epoch_split_fee_sats,
        long_payout_sats,
        network,
        policy_digest,
        remaining_collateral_sats,
        settlement_price_usd,
        short_payout_sats,
        usd_notional,
        vault_id,
        withdrawal_fee_sats,
        withdrawal_sats,
    );
    let mut h = Sha256::new();
    h.update(PAYOUT_COMMITMENT_DOMAIN);
    h.update(payload.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionState {
    pub instrument: String,
    pub match_id_hex: String,
    pub usd_notional: u64,
    pub entry_price_usd: u64,
    pub long_leverage_bps: u32,
    pub short_leverage_bps: u32,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
    pub reserved_margin_sats: u64,
    pub oracle_price_usd: Option<u64>,
    pub long_payout_sats: Option<u64>,
    pub short_payout_sats: Option<u64>,
    pub protocol_fee_sats: u64,
    pub short_is_covered_synthetic_usd: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStatusSummary {
    pub backend_id: String,
    pub verification_status: String,
    pub proof_accepted: bool,
    pub statement_id: String,
    pub public_192b_sha256: Option<String>,
    pub verifier_input_sha256: Option<String>,
    pub terminal_metadata_root: String,
    pub circuit_or_spec_digest: Option<String>,
    pub proof_bytes: Option<u64>,
    pub negative_controls_checked: u32,
    pub negative_controls_rejected: u32,
    pub offchain_verification_only: bool,
    pub custody_authorized: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspressoVaultRecord {
    pub schema: String,
    pub vault_id: String,
    pub network: VaultNetwork,
    pub custody_profile: CustodyProfile,
    pub policy_version: String,
    pub policy_digest: String,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub funding_script_pubkey_hex: String,
    pub funded_amount_sats: u64,
    pub deposit_confirmations: u32,
    pub deposit_block_hash: Option<String>,
    pub status: VaultStatus,
    pub available_collateral_sats: u64,
    pub reserved_collateral_sats: u64,
    pub settled_withdrawal_sats: u64,
    pub remaining_rollover_collateral_sats: u64,
    pub epoch_split_fee_sats: u64,
    pub withdrawal_fee_sats: u64,
    pub protocol_fee_sats: u64,
    pub rollover_outpoint: Option<String>,
    pub rollover_script_pubkey_hex: Option<String>,
    pub epoch_id: Option<String>,
    pub position: Option<PositionState>,
    pub payout_commitment_sha256: Option<String>,
    pub proof_status: Option<ProofStatusSummary>,
    pub authorization_status: AuthorizationStatus,
    pub custody_authorized: bool,
    pub bitvm_onchain_enforcement_complete: bool,
    pub sticky_reservation_fingerprint: Option<String>,
    pub confirmed_txid: Option<String>,
    pub confirmed_tx_bytes_sha256: Option<String>,
    pub confirmed_block_hash: Option<String>,
    pub recovery_status: String,
    pub reorg_count: u32,
    pub restart_count: u32,
    pub security_qualification: String,
    pub release_qualified: bool,
    pub honesty: VerificationHonestyFlags,
}

impl EspressoVaultRecord {
    /// 1. Register a new Espresso Vault with explicit network, custody profile, outpoint, and policy.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        vault_id: impl Into<String>,
        network: VaultNetwork,
        custody_profile: CustodyProfile,
        funding_txid: impl Into<String>,
        funding_vout: u32,
        funding_script_pubkey_hex: impl Into<String>,
        funded_amount_sats: u64,
        policy_digest: impl Into<String>,
    ) -> Result<Self, EspressoVaultError> {
        let funding_txid = funding_txid.into();
        let policy_digest = policy_digest.into();
        let funding_script_pubkey_hex = funding_script_pubkey_hex.into();
        if funded_amount_sats == 0 || funding_txid.len() != 64 || policy_digest.len() != 64 {
            return Err(EspressoVaultError::InvalidParameter(
                "invalid funding amount, txid, or policy_digest",
            ));
        }
        let auth_status = match network {
            VaultNetwork::SignetReadOnly => AuthorizationStatus::BLOCKED_SIGNET_READ_ONLY_SCOPE,
            VaultNetwork::Regtest => AuthorizationStatus::UNREQUESTED,
        };
        Ok(Self {
            schema: ESPRESSO_VAULTS_SCHEMA.to_string(),
            vault_id: vault_id.into(),
            network,
            custody_profile,
            policy_version: POLICY_VERSION.to_string(),
            policy_digest,
            funding_txid,
            funding_vout,
            funding_script_pubkey_hex,
            funded_amount_sats,
            deposit_confirmations: 0,
            deposit_block_hash: None,
            status: VaultStatus::REGISTERED,
            available_collateral_sats: 0,
            reserved_collateral_sats: 0,
            settled_withdrawal_sats: 0,
            remaining_rollover_collateral_sats: 0,
            epoch_split_fee_sats: 0,
            withdrawal_fee_sats: 0,
            protocol_fee_sats: 0,
            rollover_outpoint: None,
            rollover_script_pubkey_hex: None,
            epoch_id: None,
            position: None,
            payout_commitment_sha256: None,
            proof_status: None,
            authorization_status: auth_status,
            custody_authorized: false,
            bitvm_onchain_enforcement_complete: false,
            sticky_reservation_fingerprint: None,
            confirmed_txid: None,
            confirmed_tx_bytes_sha256: None,
            confirmed_block_hash: None,
            recovery_status: "HEALTHY".to_string(),
            reorg_count: 0,
            restart_count: 0,
            security_qualification: "UNVERIFIED".to_string(),
            release_qualified: false,
            honesty: VerificationHonestyFlags {
                native_statement_verified: true,
                nova_snark_verified: false,
                bitvm3_onchain_verified: false,
                production_ready: false,
            },
        })
    }

    pub fn verify_satoshi_conservation(&self) -> Result<(), EspressoVaultError> {
        if self.protocol_fee_sats != 0 {
            return Err(EspressoVaultError::ConservationViolation(
                "protocol_fee_sats must be 0".into(),
            ));
        }
        match self.status {
            VaultStatus::REGISTERED => Ok(()),
            VaultStatus::DEPOSIT_OBSERVED
            | VaultStatus::COLLATERAL_RESERVED
            | VaultStatus::EPOCH_SETTLED => {
                let sum = self
                    .available_collateral_sats
                    .checked_add(self.reserved_collateral_sats)
                    .ok_or_else(|| EspressoVaultError::ConservationViolation("overflow".into()))?;
                if sum != self.funded_amount_sats {
                    return Err(EspressoVaultError::ConservationViolation(format!(
                        "available({}) + reserved({}) = {} != funded({})",
                        self.available_collateral_sats,
                        self.reserved_collateral_sats,
                        sum,
                        self.funded_amount_sats
                    )));
                }
                Ok(())
            }
            VaultStatus::WITHDRAWAL_PREPARED
            | VaultStatus::SETTLEMENT_CONFIRMED
            | VaultStatus::REORG_RECOVERING
            | VaultStatus::QUARANTINED => {
                let sum = self
                    .settled_withdrawal_sats
                    .checked_add(self.remaining_rollover_collateral_sats)
                    .and_then(|x| x.checked_add(self.epoch_split_fee_sats))
                    .and_then(|x| x.checked_add(self.withdrawal_fee_sats))
                    .ok_or_else(|| EspressoVaultError::ConservationViolation("overflow".into()))?;
                if sum != self.funded_amount_sats {
                    return Err(EspressoVaultError::ConservationViolation(format!(
                        "withdrawal({}) + rollover({}) + split_fee({}) + withdraw_fee({}) = {} != funded({})",
                        self.settled_withdrawal_sats,
                        self.remaining_rollover_collateral_sats,
                        self.epoch_split_fee_sats,
                        self.withdrawal_fee_sats,
                        sum,
                        self.funded_amount_sats
                    )));
                }
                Ok(())
            }
        }
    }

    /// 2. Observe confirmed deposit UTXO.
    pub fn observe_deposit(
        &mut self,
        txid: &str,
        vout: u32,
        amount_sats: u64,
        script_pubkey_hex: &str,
        confirmations: u32,
        block_hash: &str,
    ) -> Result<(), EspressoVaultError> {
        if txid != self.funding_txid
            || vout != self.funding_vout
            || amount_sats != self.funded_amount_sats
            || script_pubkey_hex != self.funding_script_pubkey_hex
            || confirmations == 0
        {
            return Err(EspressoVaultError::InvalidParameter(
                "observed deposit does not match registered vault funding UTXO",
            ));
        }
        self.deposit_confirmations = confirmations;
        self.deposit_block_hash = Some(block_hash.to_string());
        if self.status == VaultStatus::REGISTERED {
            self.status = VaultStatus::DEPOSIT_OBSERVED;
            self.available_collateral_sats = amount_sats;
            self.reserved_collateral_sats = 0;
        }
        self.verify_satoshi_conservation()
    }

    /// 3. Reserve collateral directly from a verified SHZ 0-fee DEX match ticket.
    pub fn reserve_margin_from_ticket(
        &mut self,
        epoch_id: impl Into<String>,
        ticket: &MatchedDlcTicket,
        long_leverage_bps: u32,
        short_leverage_bps: u32,
    ) -> Result<(), EspressoVaultError> {
        if self.status != VaultStatus::DEPOSIT_OBSERVED {
            return Err(EspressoVaultError::InvalidTransition(
                "margin can only be reserved from DEPOSIT_OBSERVED",
            ));
        }
        ticket.contract_spec.validate_v0()?;
        let required = ticket.contract_spec.total_collateral_sats();
        if required > self.available_collateral_sats {
            return Err(EspressoVaultError::ConservationViolation(format!(
                "insufficient available collateral: need {}, have {}",
                required, self.available_collateral_sats
            )));
        }
        self.available_collateral_sats -= required;
        self.reserved_collateral_sats += required;
        self.epoch_id = Some(epoch_id.into());
        self.status = VaultStatus::COLLATERAL_RESERVED;
        self.position = Some(PositionState {
            instrument: "BTC-INVERSE-PERP".to_string(),
            match_id_hex: hex::encode(ticket.match_id),
            usd_notional: ticket.contract_spec.usd_notional,
            entry_price_usd: ticket.contract_spec.entry_price_usd,
            long_leverage_bps,
            short_leverage_bps,
            long_margin_sats: ticket.contract_spec.long_margin_sats,
            short_margin_sats: ticket.contract_spec.short_margin_sats,
            reserved_margin_sats: required,
            oracle_price_usd: None,
            long_payout_sats: None,
            short_payout_sats: None,
            protocol_fee_sats: 0,
            short_is_covered_synthetic_usd: ticket.contract_spec.is_covered_synthetic_usd_short(),
        });
        self.verify_satoshi_conservation()
    }

    /// 4 & 5. Process deterministic synthetic oracle settlement using exact `shz-margin` integer math.
    pub fn settle_epoch_with_oracle(
        &mut self,
        epoch_id: &str,
        oracle_price_usd: u64,
        beneficiary_spk_hex: &str,
        epoch_split_fee_sats: u64,
        withdrawal_fee_sats: u64,
    ) -> Result<PayoutSplit, EspressoVaultError> {
        if self.status != VaultStatus::COLLATERAL_RESERVED {
            return Err(EspressoVaultError::InvalidTransition(
                "epoch can only settle from COLLATERAL_RESERVED",
            ));
        }
        if self.epoch_id.as_deref() != Some(epoch_id) {
            return Err(EspressoVaultError::InvalidParameter("epoch_id mismatch"));
        }
        let pos = self
            .position
            .as_mut()
            .ok_or(EspressoVaultError::InvalidTransition("missing active position"))?;
        let spec = InverseContractSpec {
            usd_notional: pos.usd_notional,
            entry_price_usd: pos.entry_price_usd,
            long_margin_sats: pos.long_margin_sats,
            short_margin_sats: pos.short_margin_sats,
            collateral: shz_margin::CollateralAsset::VanillaBtc,
            fee_policy: ZeroFeePolicy::ZERO,
        };
        spec.validate_v0()?;
        let split = spec.payout_at_price(oracle_price_usd);
        if split.protocol_fee_sats != 0 || split.total_sats() != pos.reserved_margin_sats {
            return Err(EspressoVaultError::ConservationViolation(
                "SHZ payout split failed exact conservation".into(),
            ));
        }
        let total_deducted = split
            .long_sats
            .checked_add(epoch_split_fee_sats)
            .and_then(|x| x.checked_add(withdrawal_fee_sats))
            .ok_or_else(|| EspressoVaultError::ConservationViolation("fee overflow".into()))?;
        if total_deducted > self.funded_amount_sats {
            return Err(EspressoVaultError::ConservationViolation(
                "withdrawal + fees exceed funded vault".into(),
            ));
        }
        let remaining = self.funded_amount_sats - total_deducted;
        pos.oracle_price_usd = Some(oracle_price_usd);
        pos.long_payout_sats = Some(split.long_sats);
        pos.short_payout_sats = Some(split.short_sats);

        let commitment = compute_payout_commitment_sha256(
            &self.vault_id,
            self.network.as_str(),
            epoch_id,
            &self.policy_digest,
            pos.usd_notional,
            pos.entry_price_usd,
            oracle_price_usd,
            split.long_sats,
            split.short_sats,
            split.long_sats,
            remaining,
            epoch_split_fee_sats,
            withdrawal_fee_sats,
            beneficiary_spk_hex,
        );
        self.payout_commitment_sha256 = Some(commitment);
        self.status = VaultStatus::EPOCH_SETTLED;
        self.verify_satoshi_conservation()?;
        Ok(split)
    }

    /// 6. Consume and independently verify an external proof verifier receipt (NEVER hardcoded!).
    pub fn apply_verifier_receipt(
        &mut self,
        expected_statement_id: &str,
        expected_policy: &CanonicalSettlementPolicy,
        expected_csv_delay_blocks: u32,
        expected_tx_bytes_sha256: &str,
        receipt: &ProofVerifierReceipt,
    ) -> Result<(), EspressoVaultError> {
        let pos = self
            .position
            .as_ref()
            .ok_or(EspressoVaultError::InvalidTransition("no settled position"))?;
        let settled_payout = pos
            .long_payout_sats
            .ok_or(EspressoVaultError::InvalidTransition("epoch not settled"))?;

        // Reject Testnet4 RISC Zero proofs presented as Signet state!
        if receipt.backend_id == ProofBackendKind::Risc0PublicBitcoinState.as_str()
            && self.network == VaultNetwork::SignetReadOnly
            && receipt.network != "signet"
        {
            return Err(EspressoVaultError::ProofRejected(
                "historical Testnet4 RISC Zero proof cannot certify Signet without a Signet profile"
                    .into(),
            ));
        }

        let expected_policy_digest = expected_policy.digest_hex();
        let expected_root = compute_terminal_metadata_root(
            self.network.as_str(),
            expected_statement_id,
            expected_policy,
            expected_csv_delay_blocks,
            expected_tx_bytes_sha256,
        )?;

        let mut errs = Vec::new();
        if expected_policy_digest != self.policy_digest {
            errs.push("vault_policy_digest_mismatch");
        }
        if receipt.statement_id != expected_statement_id {
            errs.push("statement_id_mismatch");
        }
        if receipt.network != self.network.as_str() {
            errs.push("network_mismatch");
        }
        if receipt.policy_digest != expected_policy_digest {
            errs.push("receipt_policy_digest_mismatch");
        }
        if receipt.terminal_metadata_root != expected_root {
            errs.push("terminal_metadata_root_mismatch");
        }
        if receipt.payout_amount_sats != settled_payout
            || expected_policy.expected_honest_payout_sats != settled_payout
        {
            errs.push("payout_mismatch_vs_shz_margin");
        }
        if receipt.honest_verdict != "accepted" {
            errs.push("verifier_did_not_accept");
        }
        if receipt.negative_controls_checked < 2
            || receipt.negative_controls_rejected != receipt.negative_controls_checked
        {
            errs.push("negative_controls_incomplete");
        }
        if receipt.custody_authorized || receipt.release_qualified {
            errs.push("receipt_overclaimed_authorization_or_release");
        }
        if receipt.security_qualification != "UNVERIFIED" {
            errs.push("receipt_overclaimed_security_qualification");
        }
        if receipt.backend_id == ProofBackendKind::W5SpartanWhirGarbled.as_str()
            && expected_policy.funded_amount_sats > W5_MAX_AMOUNT_SATS
        {
            errs.push("w5_20bit_amount_limit_exceeded");
        }

        if !errs.is_empty() {
            let reason = errs.join(",");
            self.proof_status = Some(ProofStatusSummary {
                backend_id: receipt.backend_id.clone(),
                verification_status: "REJECTED".to_string(),
                proof_accepted: false,
                statement_id: expected_statement_id.to_string(),
                public_192b_sha256: Some(receipt.public_192b_sha256.clone()),
                verifier_input_sha256: Some(receipt.verifier_input_sha256.clone()),
                terminal_metadata_root: expected_root,
                circuit_or_spec_digest: receipt.circuit_or_spec_digest.clone(),
                proof_bytes: receipt.proof_bytes,
                negative_controls_checked: receipt.negative_controls_checked,
                negative_controls_rejected: receipt.negative_controls_rejected,
                offchain_verification_only: true,
                custody_authorized: false,
                reason: reason.clone(),
            });
            return Err(EspressoVaultError::ProofRejected(reason));
        }

        self.proof_status = Some(ProofStatusSummary {
            backend_id: receipt.backend_id.clone(),
            verification_status: "VERIFIED_ACTUAL_RECEIPT".to_string(),
            proof_accepted: true,
            statement_id: expected_statement_id.to_string(),
            public_192b_sha256: Some(receipt.public_192b_sha256.clone()),
            verifier_input_sha256: Some(receipt.verifier_input_sha256.clone()),
            terminal_metadata_root: expected_root,
            circuit_or_spec_digest: receipt.circuit_or_spec_digest.clone(),
            proof_bytes: receipt.proof_bytes,
            negative_controls_checked: receipt.negative_controls_checked,
            negative_controls_rejected: receipt.negative_controls_rejected,
            offchain_verification_only: true,
            custody_authorized: false,
            reason: "verified_against_independent_shz_statement".to_string(),
        });
        // Off-chain proof acceptance NEVER authorizes Bitcoin custody by itself!
        self.custody_authorized = false;
        self.bitvm_onchain_enforcement_complete = false;
        Ok(())
    }

    /// 7. Prepare withdrawal with sticky one-time PQSB reservation and explicit blocked BitVM auth state.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_withdrawal(
        &mut self,
        withdrawal_sats: u64,
        epoch_split_fee_sats: u64,
        withdrawal_fee_sats: u64,
        tx_fingerprint: &str,
        rollover_outpoint: Option<String>,
        rollover_script_pubkey_hex: Option<String>,
    ) -> Result<(), EspressoVaultError> {
        if self.network == VaultNetwork::SignetReadOnly {
            self.authorization_status = AuthorizationStatus::BLOCKED_SIGNET_READ_ONLY_SCOPE;
            return Err(EspressoVaultError::SignetReadOnlyScopeBlocked);
        }
        let proof_ok = self
            .proof_status
            .as_ref()
            .map(|p| p.proof_accepted)
            .unwrap_or(false);
        if !proof_ok {
            return Err(EspressoVaultError::ProofRejected(
                "cannot prepare withdrawal without verified proof verdict".into(),
            ));
        }
        let pos = self
            .position
            .as_ref()
            .ok_or(EspressoVaultError::InvalidTransition("no position"))?;
        if pos.long_payout_sats != Some(withdrawal_sats) {
            return Err(EspressoVaultError::ConservationViolation(
                "withdrawal_sats does not match settled SHZ payout".into(),
            ));
        }
        let remaining = self
            .funded_amount_sats
            .checked_sub(withdrawal_sats)
            .and_then(|x| x.checked_sub(epoch_split_fee_sats))
            .and_then(|x| x.checked_sub(withdrawal_fee_sats))
            .ok_or_else(|| {
                EspressoVaultError::ConservationViolation("withdrawal + fees exceed vault".into())
            })?;

        if self.custody_profile.requires_one_time_pool()
            && remaining > 0
            && rollover_script_pubkey_hex.as_deref() == Some(self.funding_script_pubkey_hex.as_str())
        {
            return Err(EspressoVaultError::ReservationConflict(
                "PQSB one-time vault change MUST pay to a fresh rollover scriptPubKey".into(),
            ));
        }

        if let Some(existing) = &self.sticky_reservation_fingerprint {
            if existing != tx_fingerprint {
                self.authorization_status = AuthorizationStatus::QUARANTINED_CONFLICT;
                self.status = VaultStatus::QUARANTINED;
                return Err(EspressoVaultError::ReservationConflict(format!(
                    "conflicting PQSB reservation: sticky={}, requested={}",
                    existing, tx_fingerprint
                )));
            }
        } else {
            self.sticky_reservation_fingerprint = Some(tx_fingerprint.to_string());
        }

        self.settled_withdrawal_sats = withdrawal_sats;
        self.remaining_rollover_collateral_sats = remaining;
        self.epoch_split_fee_sats = epoch_split_fee_sats;
        self.withdrawal_fee_sats = withdrawal_fee_sats;
        self.available_collateral_sats = remaining;
        self.reserved_collateral_sats = 0;
        self.rollover_outpoint = rollover_outpoint;
        self.rollover_script_pubkey_hex = rollover_script_pubkey_hex;
        self.status = VaultStatus::WITHDRAWAL_PREPARED;
        self.authorization_status = match self.custody_profile {
            CustodyProfile::WalletP2wpkhBip68Comparator => {
                AuthorizationStatus::WALLET_COMPARATOR_ONLY_NOT_PROOF_ENFORCED
            }
            _ => AuthorizationStatus::BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED,
        };
        self.custody_authorized = false;
        self.bitvm_onchain_enforcement_complete = false;
        self.verify_satoshi_conservation()
    }

    /// 8. Reconcile confirmed settlement bytes against sticky reservation.
    pub fn reconcile_confirmed(
        &mut self,
        confirmed_txid: &str,
        raw_tx_bytes: &[u8],
        tx_fingerprint: &str,
        block_hash: &str,
    ) -> Result<(), EspressoVaultError> {
        if self.sticky_reservation_fingerprint.as_deref() != Some(tx_fingerprint) {
            self.status = VaultStatus::QUARANTINED;
            self.authorization_status = AuthorizationStatus::QUARANTINED_CONFLICT;
            return Err(EspressoVaultError::ReservationConflict(
                "confirmed spend fingerprint does not match sticky reservation".into(),
            ));
        }
        let digest = hex::encode(Sha256::digest(raw_tx_bytes));
        if self
            .confirmed_tx_bytes_sha256
            .as_deref()
            .is_some_and(|prev| prev != digest.as_str())
        {
            self.status = VaultStatus::QUARANTINED;
            return Err(EspressoVaultError::ReservationConflict(
                "conflicting confirmed raw transaction bytes".into(),
            ));
        }
        self.confirmed_txid = Some(confirmed_txid.to_string());
        self.confirmed_tx_bytes_sha256 = Some(digest);
        self.confirmed_block_hash = Some(block_hash.to_string());
        self.status = VaultStatus::SETTLEMENT_CONFIRMED;
        self.recovery_status = if self.reorg_count > 0 {
            "REORG_RECONFIRMED_EXACT_BYTES".to_string()
        } else {
            "CONFIRMED_RECONCILED".to_string()
        };
        self.verify_satoshi_conservation()
    }

    /// 9a. Simulate restart persistence roundtrip via canonical JSON.
    pub fn restart_roundtrip(&self) -> Result<Self, EspressoVaultError> {
        let encoded = serde_json::to_string(self)
            .map_err(|_| EspressoVaultError::InvalidParameter("serialize failed"))?;
        let mut reloaded: Self = serde_json::from_str(&encoded)
            .map_err(|_| EspressoVaultError::InvalidParameter("deserialize failed"))?;
        reloaded.restart_count += 1;
        if reloaded.recovery_status == "HEALTHY" {
            reloaded.recovery_status = "RESTART_RECOVERED_STATE_INTACT".to_string();
        }
        reloaded.verify_satoshi_conservation()?;
        Ok(reloaded)
    }

    /// 9b. Handle chain reorg without losing sticky one-time PQSB reservation.
    pub fn handle_reorg(&mut self) -> Result<(), EspressoVaultError> {
        self.reorg_count += 1;
        self.confirmed_block_hash = None;
        self.status = VaultStatus::REORG_RECOVERING;
        self.recovery_status = "REORG_DETECTED_STICKY_RESERVATION_PRESERVED".to_string();
        self.verify_satoshi_conservation()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShzEspressoDemoReport {
    pub schema: String,
    pub conventional_taproot_compat_spk_hex: String,
    pub canonical_policy: CanonicalSettlementPolicy,
    pub canonical_policy_digest: String,
    pub canonical_terminal_metadata_root: String,
    pub vault: EspressoVaultRecord,
    pub proof_receipt_supplied: bool,
    pub security_qualification: String,
    pub release_qualified: bool,
}

/// Runs the complete owned-data SHZ (`shz-dex` + `shz-margin` + `shz-utxoref`) + Espresso Vault
/// 8-step lifecycle. Consumes an actual `ProofVerifierReceipt` when provided; otherwise halts
/// honestly before withdrawal preparation with `proof_accepted = false` (no hardcoded pass!).
pub fn run_owned_shz_espresso_lifecycle(
    verifier_receipt: Option<&ProofVerifierReceipt>,
) -> Result<ShzEspressoDemoReport, EspressoVaultError> {
    // 1. Preserve conventional SHZ Taproot/DLC P2TR compatibility profile via `shz-utxoref`
    let party_0: [u8; 32] =
        hex::decode("6ff108799ba57ff60cd927b1d6cd110e938f8c2546aafa496019047f6bf37b28")
            .unwrap()
            .try_into()
            .unwrap();
    let party_1: [u8; 32] =
        hex::decode("94046d75efcf1173660ef37bd2036e29641c7717ee64f93dc513cd468c779734")
            .unwrap()
            .try_into()
            .unwrap();
    let taproot_compat = derive_utxoref_funding_output(party_1, party_0, 144)
        .map_err(|_| EspressoVaultError::InvalidParameter("utxoref funding failed"))?;

    // 2. Match a real $100 BTC/USD inverse position on `shz-dex` ZeroFeeOrderBook (2x Long / 1x Short @ $100,000)
    let long_sk = [0x11u8; 32];
    let short_sk = [0x22u8; 32];
    let mut book = ZeroFeeOrderBook::new();
    let short_ask = SignedOrderIntent::new_signed_v0(
        &short_sk,
        BtcOutPoint {
            txid: [0x11u8; 32],
            vout: 0,
        },
        OrderSide::Short,
        100,
        100_000,
        10_000, // 1x covered SatsHedge Short -> 100,000 sats
        OracleSettlementPolicy::FrostBondedWithFallback,
        1,
    )?;
    book.submit_order(short_ask)?;
    let long_bid = SignedOrderIntent::new_signed_v0(
        &long_sk,
        BtcOutPoint {
            txid: [0x11u8; 32],
            vout: 0,
        },
        OrderSide::Long,
        100,
        100_000,
        20_000, // 2x Long -> 50,000 sats
        OracleSettlementPolicy::FrostBondedWithFallback,
        2,
    )?;
    let ticket = book.submit_order(long_bid)?.remove(0);

    // 3. Canonical EspressoVM policy matching `research/shz_espresso_01/run_demo.py`
    let funding_txid = "11".repeat(32);
    let release_txid = "22".repeat(32);
    let release_spk = format!("0014{}", "aa".repeat(20));
    let beneficiary_spk = format!("0014{}", "bb".repeat(20));
    let recovery_spk = format!("0014{}", "cc".repeat(20));
    let tx_bytes_sha = "dd".repeat(32);

    let policy = CanonicalSettlementPolicy {
        policy_id: "shz-esp-vault-01-epoch-0001".to_string(),
        funded_outpoint: (release_txid.clone(), 0),
        funded_amount_sats: 61_591,
        funded_script_pubkey_hex: release_spk.clone(),
        honest_beneficiary_spk_hex: beneficiary_spk.clone(),
        recovery_beneficiary_spk_hex: recovery_spk.clone(),
        expected_honest_payout_sats: 59_091,
        expected_recovery_payout_sats: 58_591,
        max_fee_sats: 3_000,
        dispute_window_blocks: 6,
        successor_policy_id: "terminal".to_string(),
    };
    let policy_digest = policy.digest_hex();
    let statement_id = "shz-espresso-01-canonical-epoch-0001";
    let terminal_root =
        compute_terminal_metadata_root("regtest", statement_id, &policy, 6, &tx_bytes_sha)?;

    let mut vault = EspressoVaultRecord::register(
        "shz-esp-vault-01",
        VaultNetwork::Regtest,
        CustodyProfile::EspressoReserveReduced422N74,
        funding_txid.clone(),
        0,
        format!("0020{}", "11".repeat(32)),
        200_000,
        policy_digest.clone(),
    )?;

    // Observe confirmed deposit, reserve margin, process synthetic oracle @ $110,000
    vault.observe_deposit(
        &funding_txid,
        0,
        200_000,
        &format!("0020{}", "11".repeat(32)),
        1,
        &"aa".repeat(32),
    )?;
    vault.reserve_margin_from_ticket("epoch-0001", &ticket, 20_000, 10_000)?;
    let split = vault.settle_epoch_with_oracle("epoch-0001", 110_000, &beneficiary_spk, 2_500, 2_500)?;
    assert_eq!(split.long_sats, 59_091);
    assert_eq!(split.short_sats, 90_909);
    assert_eq!(split.protocol_fee_sats, 0);

    if let Some(rcpt) = verifier_receipt {
        vault.apply_verifier_receipt(statement_id, &policy, 6, &tx_bytes_sha, rcpt)?;
        let raw_tx = b"shz-espresso-01-canonical-withdrawal-bytes";
        let fp = hex::encode(Sha256::digest(raw_tx));
        vault.prepare_withdrawal(
            59_091,
            2_500,
            2_500,
            &fp,
            Some(format!("{}:1", release_txid)),
            Some(format!("0020{}", "33".repeat(32))),
        )?;
        vault.reconcile_confirmed(&"33".repeat(32), raw_tx, &fp, &"bb".repeat(32))?;
        vault = vault.restart_roundtrip()?;
        vault.handle_reorg()?;
        vault.reconcile_confirmed(&"33".repeat(32), raw_tx, &fp, &"cc".repeat(32))?;
    }

    Ok(ShzEspressoDemoReport {
        schema: "shz-espresso-01-rust-demo/v1".to_string(),
        conventional_taproot_compat_spk_hex: hex::encode(&taproot_compat.script_pubkey),
        canonical_policy: policy,
        canonical_policy_digest: policy_digest,
        canonical_terminal_metadata_root: terminal_root,
        vault,
        proof_receipt_supplied: verifier_receipt.is_some(),
        security_qualification: "UNVERIFIED".to_string(),
        release_qualified: false,
    })
}

/// Fail-closed audit of a hosted `pq-signet01-stark-receipt/v1` Poseidon2 composite STARK receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignetStarkClaimReceipt {
    pub mode: u8,
    pub image_id: String,
    pub journal_hex: String,
    pub journal_sha256: String,
    pub proof_sha256: String,
    pub proof_bytes: u64,
    pub segments: u32,
    pub verify_controls_passed: u32,
    pub hashfn: String,
    pub dev_mode: bool,
    pub groth16_wrapper: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignetStarkReceipt {
    pub schema: String,
    pub network: String,
    pub genesis_hash: String,
    pub bip325_magic_verified: String,
    pub testnet4_genesis_rejected_control: bool,
    pub risc0_version: String,
    pub claims: std::collections::BTreeMap<String, SignetStarkClaimReceipt>,
    pub canonical_chain_selection: bool,
    pub full_utxo_consensus: bool,
    pub offchain_verification_only: bool,
    pub custody_authorized: bool,
    pub security_qualification: String,
    pub release_qualified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignetStarkAuditSummary {
    pub status: String,
    pub image_id: String,
    pub total_proof_bytes: u64,
    pub controls_passed: u32,
    pub bip325_magic_verified: String,
    pub custody_authorized: bool,
    pub security_qualification: String,
    pub release_qualified: bool,
}

pub fn verify_signet_stark_receipt(
    receipt: &SignetStarkReceipt,
) -> Result<SignetStarkAuditSummary, EspressoVaultError> {
    if receipt.schema != "pq-signet01-stark-receipt/v1" {
        return Err(EspressoVaultError::ProofRejected("invalid pq-signet01 schema".into()));
    }
    if receipt.network != "signet" || receipt.genesis_hash != SIGNET_GENESIS_HASH {
        return Err(EspressoVaultError::ProofRejected("Signet network or genesis mismatch".into()));
    }
    if receipt.bip325_magic_verified != "ecc7daa2" {
        return Err(EspressoVaultError::ProofRejected("BIP-325 ecc7daa2 magic mismatch".into()));
    }
    if !receipt.testnet4_genesis_rejected_control {
        return Err(EspressoVaultError::ProofRejected("missing Testnet4 rejection control".into()));
    }
    if receipt.risc0_version != "3.1.0" {
        return Err(EspressoVaultError::ProofRejected("unexpected RISC Zero version".into()));
    }
    if receipt.canonical_chain_selection
        || receipt.full_utxo_consensus
        || !receipt.offchain_verification_only
        || receipt.custody_authorized
        || receipt.security_qualification != "UNVERIFIED"
        || receipt.release_qualified
    {
        return Err(EspressoVaultError::ProofRejected(
            "Signet STARK receipt overclaims canonical chain, UTXO consensus, or custody auth".into(),
        ));
    }

    let mut image_id: Option<String> = None;
    let mut total_bytes: u64 = 0;
    let mut controls: u32 = 1; // +1 for Testnet4 rejection control
    for (name, exp_mode, exp_len) in [("signet_genesis", 0u8, 150usize), ("signet_tip", 1u8, 218usize)] {
        let c = receipt.claims.get(name).ok_or_else(|| {
            EspressoVaultError::ProofRejected(format!("missing required Signet claim '{name}'"))
        })?;
        if c.mode != exp_mode
            || c.hashfn != "poseidon2"
            || c.dev_mode
            || c.groth16_wrapper
            || c.verify_controls_passed != 3
            || c.proof_bytes == 0
            || c.segments == 0
            || c.image_id.len() != 64
        {
            return Err(EspressoVaultError::ProofRejected(format!(
                "Signet claim '{name}' failed Poseidon2/dev-mode/control check"
            )));
        }
        if let Some(ref existing) = image_id {
            if existing != &c.image_id {
                return Err(EspressoVaultError::ProofRejected("Signet claim image_id mismatch".into()));
            }
        } else {
            image_id = Some(c.image_id.clone());
        }
        let jbytes = hex::decode(&c.journal_hex).map_err(|_| {
            EspressoVaultError::ProofRejected(format!("invalid hex journal in '{name}'"))
        })?;
        if jbytes.len() != exp_len
            || !jbytes.starts_with(b"SGZK\x01")
            || jbytes.get(5).copied() != Some(exp_mode)
        {
            return Err(EspressoVaultError::ProofRejected(format!(
                "invalid SGZK\\x01 journal header or length in '{name}'"
            )));
        }
        let actual_jsha = hex::encode(Sha256::digest(&jbytes));
        if actual_jsha != c.journal_sha256 {
            return Err(EspressoVaultError::ProofRejected(format!(
                "journal_sha256 mismatch in '{name}'"
            )));
        }
        total_bytes = total_bytes.saturating_add(c.proof_bytes);
        controls += c.verify_controls_passed;
    }

    Ok(SignetStarkAuditSummary {
        status: "VERIFIED_SIGNET_STARK_HEADER_EVIDENCE".to_string(),
        image_id: image_id.unwrap(),
        total_proof_bytes: total_bytes,
        controls_passed: controls,
        bip325_magic_verified: receipt.bip325_magic_verified.clone(),
        custody_authorized: false,
        security_qualification: "UNVERIFIED".to_string(),
        release_qualified: false,
    })
}

/// Fail-closed audit of a live Core 31.1 BIP-325 Signet causal BitVM dispute receipt.
pub fn verify_signet_causal_dispute_json(
    v: &serde_json::Value,
) -> Result<serde_json::Value, EspressoVaultError> {
    let req_str = |k: &str, want: &str| -> Result<(), EspressoVaultError> {
        if v.get(k).and_then(|x| x.as_str()) != Some(want) {
            return Err(EspressoVaultError::ProofRejected(format!(
                "signet dispute field '{k}' != '{want}'"
            )));
        }
        Ok(())
    };
    let req_bool = |obj: &serde_json::Value, k: &str, want: bool| -> Result<(), EspressoVaultError> {
        if obj.get(k).and_then(|x| x.as_bool()) != Some(want) {
            return Err(EspressoVaultError::ProofRejected(format!(
                "signet dispute boolean '{k}' != {want}"
            )));
        }
        Ok(())
    };
    req_str("schema", "shz-espresso-signet-causal-dispute/v1")?;
    req_str("network", "signet")?;
    req_str("observed_genesis_hash", SIGNET_GENESIS_HASH)?;
    req_str("bip325_coinbase_magic", "ecc7daa2")?;
    if v.get("acceptnonstdtxn").and_then(|x| x.as_u64()) != Some(0) {
        return Err(EspressoVaultError::ProofRejected("acceptnonstdtxn must be 0".into()));
    }
    let probe = v
        .get("nonstandard_relay_probe")
        .ok_or_else(|| EspressoVaultError::ProofRejected("missing nonstandard_relay_probe".into()))?;
    req_bool(probe, "nonstd_probe_rejected", true)?;

    let ba = v
        .get("branch_a_honest_timeout_release")
        .ok_or_else(|| EspressoVaultError::ProofRejected("missing branch_a".into()))?;
    for k in [
        "exact_satoshi_conservation",
        "wrong_preimage_slash_rejected",
        "premature_csv_rejected",
        "honest_release_mined_at_depth_6",
        "rollover_utxo_unspent",
        "signet_restart_durable",
        "signet_reorg_invalidate_reconsider_verified",
    ] {
        req_bool(ba, k, true)?;
    }

    let bb = v
        .get("branch_b_dishonest_causal_disprove_slash")
        .ok_or_else(|| EspressoVaultError::ProofRejected("missing branch_b".into()))?;
    for k in [
        "exact_satoshi_conservation",
        "garbler_alone_setup_slash_rejected",
        "causal_disprove_slash_mined_at_depth_1",
        "slashed_asserter_csv_spend_rejected",
        "rollover_utxo_unspent",
    ] {
        req_bool(bb, k, true)?;
    }

    req_bool(v, "custody_authorized", false)?;
    req_str("security_qualification", "UNVERIFIED")?;
    req_bool(v, "release_qualified", false)?;

    Ok(serde_json::json!({
        "status": "BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING",
        "blocks_mined_with_real_pow": v.get("blocks_mined_with_real_pow").and_then(|x| x.as_u64()).unwrap_or(0),
        "gsv_label_source": v.get("gsv_label_source").and_then(|x| x.as_str()).unwrap_or("unknown"),
        "honest_release_mined_at_depth_6": true,
        "causal_disprove_slash_mined_at_depth_1": true,
        "garbler_alone_setup_slash_rejected": true,
        "custody_authorized": false,
        "security_qualification": "UNVERIFIED",
        "release_qualified": false,
    }))
}

/// Fail-closed audit of `pqgc06-real-gsv-authority-gym/v1` and `pqgc06-authoritative-flock-boundary/v1`.
pub fn verify_pqgc06_receipt_json(
    v: &serde_json::Value,
) -> Result<serde_json::Value, EspressoVaultError> {
    let schema = v.get("schema").and_then(|x| x.as_str()).unwrap_or("");
    if v.get("security_qualification").and_then(|x| x.as_str()) != Some("UNVERIFIED")
        || v.get("release_qualified").and_then(|x| x.as_bool()) != Some(false)
    {
        return Err(EspressoVaultError::ProofRejected("PQGC-06 qualification overclaim".into()));
    }
    match schema {
        "pqgc06-real-gsv-authority-gym/v1" => {
            if v.get("gsv_commit").and_then(|x| x.as_str())
                != Some("af374b4a5bb5a805ecaea749c61ff446986e8f10")
            {
                return Err(EspressoVaultError::ProofRejected("GSV commit mismatch".into()));
            }
            let shz = v.get("shz_eq64_real_gsv_sessions").ok_or_else(|| {
                EspressoVaultError::ProofRejected("missing shz_eq64_real_gsv_sessions".into())
            })?;
            let hon_ok = shz
                .pointer("/honest_59091_eq_59091/decoded_accept")
                .and_then(|x| x.as_bool())
                == Some(true)
                && shz
                    .pointer("/honest_59091_eq_59091/active_label_matches_h_reject")
                    .and_then(|x| x.as_bool())
                    == Some(false);
            let dis_ok = shz
                .pointer("/dishonest_59092_ne_59091/decoded_reject")
                .and_then(|x| x.as_bool())
                == Some(true)
                && shz
                    .pointer("/dishonest_59092_ne_59091/active_label_matches_h_reject")
                    .and_then(|x| x.as_bool())
                    == Some(true);
            if !(hon_ok && dis_ok) {
                return Err(EspressoVaultError::ProofRejected("GSV shz_eq64 sessions invalid".into()));
            }
            Ok(serde_json::json!({
                "milestone": "PQGC-06-A",
                "status": "VERIFIED_REAL_GSV_AUTHORITY_GYM",
                "gsv_commit": "af374b4a5bb5a805ecaea749c61ff446986e8f10",
                "shz_eq64_nonfree_gates": 63,
                "security_qualification": "UNVERIFIED",
                "release_qualified": false,
            }))
        }
        "pqgc06-authoritative-flock-boundary/v1" => {
            let cdig = v
                .get("canonical_shz_circuit_digest")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            if v.get("separate_os_processes").and_then(|x| x.as_bool()) != Some(true)
                || (cdig != SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST
                    && cdig != PQGC05_GOLDEN_CIRCUIT_DIGEST)
                || v.get("canonical_authoritative_accepted").and_then(|x| x.as_bool()) != Some(true)
                || v.pointer("/dual_copy_outpoint_substitution_attack/authoritative_verifier_rejects_substitution")
                    .and_then(|x| x.as_bool())
                    != Some(true)
                || v.get("custody_authorized").and_then(|x| x.as_bool()) != Some(false)
            {
                return Err(EspressoVaultError::ProofRejected(
                    "Flock authoritative boundary receipt invalid".into(),
                ));
            }
            Ok(serde_json::json!({
                "milestone": "PQGC-06-B",
                "status": "VERIFIED_AUTHORITATIVE_FLOCK_FM06_BOUNDARY",
                "dual_copy_outpoint_attack_rejected": true,
                "parser_controls_tested": v.pointer("/malformed_fm06_parser_controls/controls_tested").and_then(|x| x.as_u64()).unwrap_or(0),
                "custody_authorized": false,
                "security_qualification": "UNVERIFIED",
                "release_qualified": false,
            }))
        }
        _ => Err(EspressoVaultError::ProofRejected("unknown PQGC-06 receipt schema".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_canonical_receipt() -> ProofVerifierReceipt {
        ProofVerifierReceipt {
            backend_id: "native_flock_circuit_mode".to_string(),
            statement_id: "shz-espresso-01-canonical-epoch-0001".to_string(),
            network: "regtest".to_string(),
            public_192b_sha256:
                "2322645898ce279f216d4c03257d0c8df0a338b7da5f1e329093741dce73fbe7".to_string(),
            verifier_input_sha256:
                "8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3".to_string(),
            policy_digest:
                "1a72e4d2af9b90cb1b0029b2743c2757fe0fa2c60fa93267a31524e7cda0681c".to_string(),
            terminal_metadata_root:
                "90eaa4a2567a108cd93400cfd5120023e1f6d56cae174d1ce35e92bf195a30e8".to_string(),
            payout_amount_sats: 59_091,
            circuit_or_spec_digest: Some(PQGC05_GOLDEN_CIRCUIT_DIGEST.to_string()),
            proof_bytes: Some(163_207),
            honest_verdict: "accepted".to_string(),
            negative_controls_checked: 3,
            negative_controls_rejected: 3,
            offchain_verification_only: true,
            custody_authorized: false,
            security_qualification: "UNVERIFIED".to_string(),
            release_qualified: false,
            evidence_ref: Some("test-pinned-flock-receipt".to_string()),
        }
    }

    #[test]
    fn test_cross_repo_digest_parity_with_espressovm_python() {
        let rcpt = valid_canonical_receipt();
        let report = run_owned_shz_espresso_lifecycle(Some(&rcpt)).unwrap();

        // Exact byte-for-byte digest parity with EspressoVM/research/shz_espresso_01/run_demo.py!
        assert_eq!(
            report.canonical_policy_digest,
            "1a72e4d2af9b90cb1b0029b2743c2757fe0fa2c60fa93267a31524e7cda0681c"
        );
        assert_eq!(
            report.canonical_terminal_metadata_root,
            "90eaa4a2567a108cd93400cfd5120023e1f6d56cae174d1ce35e92bf195a30e8"
        );
        assert_eq!(
            report.vault.payout_commitment_sha256.as_deref(),
            Some("98eb35297b7c8dd0afa6448f052d8d17eb807d411c6b4afd2c0a74e83354b372")
        );
        assert_eq!(
            report.conventional_taproot_compat_spk_hex,
            "5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d"
        );
        assert_eq!(report.vault.settled_withdrawal_sats, 59_091);
        assert_eq!(report.vault.remaining_rollover_collateral_sats, 135_909);
        assert_eq!(report.vault.epoch_split_fee_sats, 2_500);
        assert_eq!(report.vault.withdrawal_fee_sats, 2_500);
        assert_eq!(report.vault.protocol_fee_sats, 0);
        assert_eq!(
            report.vault.authorization_status,
            AuthorizationStatus::BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED
        );
        assert!(!report.vault.custody_authorized);
        assert_eq!(report.vault.restart_count, 1);
        assert_eq!(report.vault.reorg_count, 1);
        assert_eq!(report.vault.recovery_status, "REORG_RECONFIRMED_EXACT_BYTES");
        assert_eq!(report.security_qualification, "UNVERIFIED");
        assert!(!report.release_qualified);
    }

    #[test]
    fn test_without_verifier_receipt_does_not_hardcode_acceptance() {
        let report = run_owned_shz_espresso_lifecycle(None).unwrap();
        assert!(!report.proof_receipt_supplied);
        assert_eq!(report.vault.status, VaultStatus::EPOCH_SETTLED);
        assert!(report.vault.proof_status.is_none());
        assert!(!report.vault.custody_authorized);
    }

    #[test]
    fn test_tampered_verifier_receipts_and_overclaims_are_rejected() {
        let base = valid_canonical_receipt();

        let mut bad_payout = base.clone();
        bad_payout.payout_amount_sats += 1;
        assert!(matches!(
            run_owned_shz_espresso_lifecycle(Some(&bad_payout)),
            Err(EspressoVaultError::ProofRejected(_))
        ));

        let mut bad_auth = base.clone();
        bad_auth.custody_authorized = true;
        assert!(matches!(
            run_owned_shz_espresso_lifecycle(Some(&bad_auth)),
            Err(EspressoVaultError::ProofRejected(_))
        ));

        let mut bad_verdict = base.clone();
        bad_verdict.honest_verdict = "rejected".to_string();
        assert!(matches!(
            run_owned_shz_espresso_lifecycle(Some(&bad_verdict)),
            Err(EspressoVaultError::ProofRejected(_))
        ));

        let mut bad_neg = base;
        bad_neg.negative_controls_rejected = 2;
        assert!(matches!(
            run_owned_shz_espresso_lifecycle(Some(&bad_neg)),
            Err(EspressoVaultError::ProofRejected(_))
        ));
    }

    #[test]
    fn test_signet_readonly_scope_and_testnet4_risc0_rejection() {
        let mut signet_vault = EspressoVaultRecord::register(
            "signet-vault-01",
            VaultNetwork::SignetReadOnly,
            CustodyProfile::EspressoReserveReduced422N74,
            "44".repeat(32),
            0,
            format!("0020{}", "44".repeat(32)),
            200_000,
            "1a72e4d2af9b90cb1b0029b2743c2757fe0fa2c60fa93267a31524e7cda0681c",
        )
        .unwrap();
        assert_eq!(
            signet_vault.authorization_status,
            AuthorizationStatus::BLOCKED_SIGNET_READ_ONLY_SCOPE
        );
        assert!(matches!(
            signet_vault.prepare_withdrawal(59_091, 2_500, 2_500, &"ff".repeat(32), None, None),
            Err(EspressoVaultError::SignetReadOnlyScopeBlocked)
        ));

        // Verify Testnet4 RISC Zero proof is rejected on Signet
        let report = run_owned_shz_espresso_lifecycle(None).unwrap();
        let mut s_vault = report.vault;
        s_vault.network = VaultNetwork::SignetReadOnly;
        let mut t4_rcpt = valid_canonical_receipt();
        t4_rcpt.backend_id = "risc0_public_bitcoin_state".to_string();
        t4_rcpt.network = "testnet4".to_string();
        assert!(matches!(
            s_vault.apply_verifier_receipt(
                "shz-espresso-01-canonical-epoch-0001",
                &report.canonical_policy,
                6,
                &"dd".repeat(32),
                &t4_rcpt,
            ),
            Err(EspressoVaultError::ProofRejected(_))
        ));
    }

    #[test]
    fn test_pqsb_same_vault_rollover_and_conflicting_reservation_rejected() {
        let rcpt = valid_canonical_receipt();
        let report = run_owned_shz_espresso_lifecycle(None).unwrap();
        let mut v = report.vault;
        v.apply_verifier_receipt(
            "shz-espresso-01-canonical-epoch-0001",
            &report.canonical_policy,
            6,
            &"dd".repeat(32),
            &rcpt,
        )
        .unwrap();

        // Rollover paying back to the SAME PQSB scriptPubKey MUST be refused
        assert!(matches!(
            v.prepare_withdrawal(
                59_091,
                2_500,
                2_500,
                &"aa".repeat(32),
                Some(format!("{}:1", "22".repeat(32))),
                Some(v.funding_script_pubkey_hex.clone()),
            ),
            Err(EspressoVaultError::ReservationConflict(_))
        ));

        // Prepare valid rollover, then try conflicting reservation fingerprint -> QUARANTINED
        v.prepare_withdrawal(
            59_091,
            2_500,
            2_500,
            &"aa".repeat(32),
            Some(format!("{}:1", "22".repeat(32))),
            Some(format!("0020{}", "33".repeat(32))),
        )
        .unwrap();
        assert!(matches!(
            v.prepare_withdrawal(
                59_091,
                2_500,
                2_500,
                &"ff".repeat(32),
                Some(format!("{}:1", "22".repeat(32))),
                Some(format!("0020{}", "33".repeat(32))),
            ),
            Err(EspressoVaultError::ReservationConflict(_))
        ));
        assert_eq!(v.status, VaultStatus::QUARANTINED);
    }

    #[test]
    fn test_signet_stark_and_causal_dispute_auditors_fail_closed() {
        let j0 = [b"SGZK\x01\x00".as_slice(), &[0x11u8; 144]].concat();
        let j1 = [b"SGZK\x01\x01".as_slice(), &[0x22u8; 212]].concat();
        let img = "ab".repeat(32);
        let mut claims = std::collections::BTreeMap::new();
        claims.insert(
            "signet_genesis".to_string(),
            SignetStarkClaimReceipt {
                mode: 0,
                image_id: img.clone(),
                journal_hex: hex::encode(&j0),
                journal_sha256: hex::encode(Sha256::digest(&j0)),
                proof_sha256: "cc".repeat(32),
                proof_bytes: 210_000,
                segments: 1,
                verify_controls_passed: 3,
                hashfn: "poseidon2".to_string(),
                dev_mode: false,
                groth16_wrapper: false,
            },
        );
        claims.insert(
            "signet_tip".to_string(),
            SignetStarkClaimReceipt {
                mode: 1,
                image_id: img,
                journal_hex: hex::encode(&j1),
                journal_sha256: hex::encode(Sha256::digest(&j1)),
                proof_sha256: "dd".repeat(32),
                proof_bytes: 230_000,
                segments: 1,
                verify_controls_passed: 3,
                hashfn: "poseidon2".to_string(),
                dev_mode: false,
                groth16_wrapper: false,
            },
        );
        let stark = SignetStarkReceipt {
            schema: "pq-signet01-stark-receipt/v1".to_string(),
            network: "signet".to_string(),
            genesis_hash: SIGNET_GENESIS_HASH.to_string(),
            bip325_magic_verified: "ecc7daa2".to_string(),
            testnet4_genesis_rejected_control: true,
            risc0_version: "3.1.0".to_string(),
            claims,
            canonical_chain_selection: false,
            full_utxo_consensus: false,
            offchain_verification_only: true,
            custody_authorized: false,
            security_qualification: "UNVERIFIED".to_string(),
            release_qualified: false,
        };
        let summary = verify_signet_stark_receipt(&stark).unwrap();
        assert_eq!(summary.status, "VERIFIED_SIGNET_STARK_HEADER_EVIDENCE");
        assert_eq!(summary.controls_passed, 7);
        assert!(!summary.custody_authorized);

        // Dev-mode STARK MUST fail closed
        let mut bad_stark = stark;
        bad_stark.claims.get_mut("signet_tip").unwrap().dev_mode = true;
        assert!(matches!(
            verify_signet_stark_receipt(&bad_stark),
            Err(EspressoVaultError::ProofRejected(_))
        ));

        // Causal Signet dispute auditor + Garbler-alone tamper rejection
        let mut dispute = serde_json::json!({
            "schema": "shz-espresso-signet-causal-dispute/v1",
            "network": "signet",
            "observed_genesis_hash": SIGNET_GENESIS_HASH,
            "bip325_coinbase_magic": "ecc7daa2",
            "acceptnonstdtxn": 0,
            "blocks_mined_with_real_pow": 118,
            "gsv_label_source": "real_gsv_af374b4a_separate_process_evaluation",
            "nonstandard_relay_probe": {"nonstd_probe_rejected": true},
            "branch_a_honest_timeout_release": {
                "exact_satoshi_conservation": true,
                "wrong_preimage_slash_rejected": true,
                "premature_csv_rejected": true,
                "honest_release_mined_at_depth_6": true,
                "rollover_utxo_unspent": true,
                "signet_restart_durable": true,
                "signet_reorg_invalidate_reconsider_verified": true
            },
            "branch_b_dishonest_causal_disprove_slash": {
                "exact_satoshi_conservation": true,
                "garbler_alone_setup_slash_rejected": true,
                "causal_disprove_slash_mined_at_depth_1": true,
                "slashed_asserter_csv_spend_rejected": true,
                "rollover_utxo_unspent": true
            },
            "custody_authorized": false,
            "security_qualification": "UNVERIFIED",
            "release_qualified": false
        });
        let d_sum = verify_signet_causal_dispute_json(&dispute).unwrap();
        assert_eq!(
            d_sum["status"],
            "BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING"
        );
        dispute["branch_b_dishonest_causal_disprove_slash"]["garbler_alone_setup_slash_rejected"] =
            serde_json::json!(false);
        assert!(matches!(
            verify_signet_causal_dispute_json(&dispute),
            Err(EspressoVaultError::ProofRejected(_))
        ));
    }
}
