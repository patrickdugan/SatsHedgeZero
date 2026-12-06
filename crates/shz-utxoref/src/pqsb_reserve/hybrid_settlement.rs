//! WP2: Authenticated UTXORef economic integration & durable one-time custody
//! fence for the two-stage hybrid custody graph.
//!
//! Replaces the synthetic accounting envelope with the real UTXORef PnL batch
//! solver (`solve_and_verify_pnl_batch`), `DurablePnlBatchBook` one-time
//! reservation/exact-artifact fence, independently pinned `EconomicPolicyPin`,
//! raw-block anchor & reserve restoration verification, and full multi-stage
//! conservation (reserve -> settlement -> dispute fees + P2A anchor -> safe
//! holding -> sweep fee -> terminal custody).
//!
//! Production custody remains disabled (`production_enabled == false`).

use bitcoin::{Block, BlockHash, OutPoint, Transaction, consensus, hashes::Hash as BitcoinHash};
use serde::{Deserialize, Serialize};
use shz_dlc::tagged_hash;

use crate::{
    UtxoRefError,
    pnl_batch::{
        BookAuthState, DurablePnlBatchBook, PnlBatchSnapshotV1, VerifiedPnlSettlementBatch,
    },
    pqsb_reserve::{
        Event, Hash, Regtest, Statement, Terms,
        hybrid_audit::{
            AuditError, CustodyLocation, GraphPins, HybridAudit, OutputPin, Scope, TerminalProfile,
            raw_evidence::{ActiveBlock, ActiveCoin, RawEvidence, TrustedSnapshot},
        },
        sha256,
    },
};

const MAX_BLOCK_BYTES: usize = 4_000_000;
const MAX_BLOCK_WEIGHT: u64 = 4_000_000;

/// Independently pinned economic & fee policy governing the entire two-stage
/// hybrid transition (UTXORef settlement -> Stage 1 recovery -> Stage 2 sweep).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicPolicyPin {
    pub policy_hash: Hash,
    pub max_settlement_fee_sats: u64,
    pub max_recovery_debit_sats: u64,
    pub expected_anchor_vout: u32,
    pub expected_anchor_sats: u64,
    pub expected_anchor_script_sha256: Hash,
    pub max_sweep_fee_sats: u64,
    pub min_confirmations: u32,
    pub terminal_profile: TerminalProfile,
}

impl EconomicPolicyPin {
    /// Deterministic domain-tagged digest of this economic policy pin.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_policy_hash(
        max_settlement_fee_sats: u64,
        max_recovery_debit_sats: u64,
        expected_anchor_vout: u32,
        expected_anchor_sats: u64,
        expected_anchor_script_sha256: Hash,
        max_sweep_fee_sats: u64,
        min_confirmations: u32,
        terminal_profile: TerminalProfile,
    ) -> Hash {
        let mut buf = Vec::with_capacity(77);
        buf.extend_from_slice(&max_settlement_fee_sats.to_be_bytes());
        buf.extend_from_slice(&max_recovery_debit_sats.to_be_bytes());
        buf.extend_from_slice(&expected_anchor_vout.to_be_bytes());
        buf.extend_from_slice(&expected_anchor_sats.to_be_bytes());
        buf.extend_from_slice(&expected_anchor_script_sha256);
        buf.extend_from_slice(&max_sweep_fee_sats.to_be_bytes());
        buf.extend_from_slice(&min_confirmations.to_be_bytes());
        buf.push(match terminal_profile {
            TerminalProfile::ReducedCpuFixture => 0,
            TerminalProfile::Level124Research => 1,
        });
        tagged_hash(b"SHZ/PQSB03/economic-policy/v1", &buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_settlement_fee_sats: u64,
        max_recovery_debit_sats: u64,
        expected_anchor_vout: u32,
        expected_anchor_sats: u64,
        expected_anchor_script_sha256: Hash,
        max_sweep_fee_sats: u64,
        min_confirmations: u32,
        terminal_profile: TerminalProfile,
    ) -> Self {
        let policy_hash = Self::compute_policy_hash(
            max_settlement_fee_sats,
            max_recovery_debit_sats,
            expected_anchor_vout,
            expected_anchor_sats,
            expected_anchor_script_sha256,
            max_sweep_fee_sats,
            min_confirmations,
            terminal_profile,
        );
        Self {
            policy_hash,
            max_settlement_fee_sats,
            max_recovery_debit_sats,
            expected_anchor_vout,
            expected_anchor_sats,
            expected_anchor_script_sha256,
            max_sweep_fee_sats,
            min_confirmations,
            terminal_profile,
        }
    }

    pub fn validate(&self) -> Result<(), AuditError> {
        let expected = Self::compute_policy_hash(
            self.max_settlement_fee_sats,
            self.max_recovery_debit_sats,
            self.expected_anchor_vout,
            self.expected_anchor_sats,
            self.expected_anchor_script_sha256,
            self.max_sweep_fee_sats,
            self.min_confirmations,
            self.terminal_profile,
        );
        if self.policy_hash != expected
            || self.min_confirmations == 0
            || self.expected_anchor_script_sha256 == [0; 32]
        {
            return Err(AuditError::Scope);
        }
        Ok(())
    }
}

/// Complete satoshi conservation accounting across all stages of the hybrid
/// custody transition (Stage 0 UTXORef + Stage 1 dispute recovery + Stage 2 sweep).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridConservation {
    pub input_reserve_sats: u64,
    pub direct_payout_sats: u64,
    pub settlement_fee_sats: u64,
    pub post_settlement_residual_sats: u64,
    pub assert_fee_sats: u64,
    pub disprove_fee_sats: u64,
    pub anchor_sats: u64,
    pub safe_holding_sats: u64,
    pub sweep_fee_sats: u64,
    pub terminal_custody_sats: u64,
}

impl HybridConservation {
    pub fn recovery_debit_sats(&self) -> Result<u64, AuditError> {
        self.assert_fee_sats
            .checked_add(self.disprove_fee_sats)
            .and_then(|v| v.checked_add(self.anchor_sats))
            .ok_or(AuditError::Allocation)
    }

    /// Verify exact satoshi conservation at Stage 0, Stage 1, Stage 2, and end-to-end.
    pub fn verify_all_stages(&self) -> Result<(), AuditError> {
        let stage0 = self
            .direct_payout_sats
            .checked_add(self.settlement_fee_sats)
            .and_then(|v| v.checked_add(self.post_settlement_residual_sats))
            .ok_or(AuditError::Allocation)?;
        if stage0 != self.input_reserve_sats {
            return Err(AuditError::Allocation);
        }
        let recovery_debit = self.recovery_debit_sats()?;
        let stage1 = self
            .safe_holding_sats
            .checked_add(recovery_debit)
            .ok_or(AuditError::Allocation)?;
        if stage1 != self.post_settlement_residual_sats {
            return Err(AuditError::Allocation);
        }
        let stage2 = self
            .terminal_custody_sats
            .checked_add(self.sweep_fee_sats)
            .ok_or(AuditError::Allocation)?;
        if stage2 != self.safe_holding_sats {
            return Err(AuditError::Allocation);
        }
        let end_to_end = self
            .direct_payout_sats
            .checked_add(self.settlement_fee_sats)
            .and_then(|v| v.checked_add(self.assert_fee_sats))
            .and_then(|v| v.checked_add(self.disprove_fee_sats))
            .and_then(|v| v.checked_add(self.anchor_sats))
            .and_then(|v| v.checked_add(self.sweep_fee_sats))
            .and_then(|v| v.checked_add(self.terminal_custody_sats))
            .ok_or(AuditError::Allocation)?;
        if end_to_end != self.input_reserve_sats {
            return Err(AuditError::Allocation);
        }
        Ok(())
    }
}

/// Explicit operational custody phases distinguishing reserved capital,
/// pending settlement, confirmed safe holding, pending terminal sweep,
/// confirmed terminal custody, terminal spent, and reorg-frozen state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HybridCustodyPhase {
    ReservedCapital {
        reserve_sats: u64,
    },
    PendingSettlement {
        epoch_id: u64,
        reserved_sats: u64,
        signed_txid: Option<String>,
    },
    ConfirmedSafeHolding {
        safe_sats: u64,
        confirmations: u32,
    },
    PendingTerminalSweep {
        safe_sats: u64,
        pending_terminal_sats: u64,
        confirmations: u32,
    },
    ConfirmedTerminalCustody {
        terminal_sats: u64,
        confirmations: u32,
        profile: TerminalProfile,
    },
    TerminalSpent {
        prior_terminal_sats: u64,
    },
    ReorgFrozen {
        restored_reserve_sats: Option<u64>,
        reason: String,
    },
}

/// Full reconciliation verdict combining raw block verification, economic
/// conservation, anchor commitment, custody phase, and durable one-time fence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridReconciliation {
    pub phase: HybridCustodyPhase,
    pub raw_location: CustodyLocation,
    pub observed_sats: Option<u64>,
    pub anchor_verified_in_safe_block: bool,
    pub reserve_block_verified: bool,
    pub tip: Hash,
    pub fence_frozen: bool,
    pub fence_head_hash: Hash,
    pub exact_artifact_txid: Option<String>,
    pub exact_artifact_sha256: Option<Hash>,
    pub production_enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettlementIntegrationError {
    Audit(AuditError),
    UtxoRef(UtxoRefError),
    PolicyViolation(&'static str),
}

impl From<AuditError> for SettlementIntegrationError {
    fn from(e: AuditError) -> Self {
        Self::Audit(e)
    }
}

impl From<UtxoRefError> for SettlementIntegrationError {
    fn from(e: UtxoRefError) -> Self {
        Self::UtxoRef(e)
    }
}

fn verify_block_and_output(
    raw_block: &[u8],
    anchor: ActiveBlock,
    pin: &OutputPin,
) -> Result<(), AuditError> {
    if raw_block.is_empty()
        || raw_block.len() > MAX_BLOCK_BYTES
        || anchor.hash == BlockHash::all_zeros()
    {
        return Err(AuditError::Observation);
    }
    let block: Block = consensus::deserialize(raw_block).map_err(|_| AuditError::Observation)?;
    if consensus::serialize(&block) != raw_block
        || block.block_hash() != anchor.hash
        || block.weight().to_wu() > MAX_BLOCK_WEIGHT
        || !block.check_merkle_root()
        || !block.check_witness_commitment()
        || block.txdata.first().is_none_or(|t| !t.is_coinbase())
        || block.txdata.iter().skip(1).any(Transaction::is_coinbase)
    {
        return Err(AuditError::Observation);
    }
    let mut matches = block
        .txdata
        .iter()
        .enumerate()
        .filter(|(_, t)| t.compute_txid() == pin.outpoint.txid);
    let (pos, tx) = matches.next().ok_or(AuditError::Observation)?;
    if pos == 0 || matches.next().is_some() {
        return Err(AuditError::Observation);
    }
    let output = tx
        .output
        .get(pin.outpoint.vout as usize)
        .ok_or(AuditError::Observation)?;
    if output.value.to_sat() != pin.sats
        || sha256(output.script_pubkey.as_bytes()) != pin.script_sha256
    {
        return Err(AuditError::Observation);
    }
    Ok(())
}

/// Authoritative coordinator tying together:
///  1. UTXORef `PnlBatchSnapshotV1` + `solve_and_verify_pnl_batch`
///  2. Durable one-time custody fence (`DurablePnlBatchBook`)
///  3. Independently pinned `EconomicPolicyPin` & `HybridConservation`
///  4. Raw-block `HybridAudit` reconciliation (BIP141 witness + anchor + lineage + reorg safety)
pub struct AuthenticatedHybridCoordinator {
    book: DurablePnlBatchBook,
    snapshot: PnlBatchSnapshotV1,
    verified_batch: VerifiedPnlSettlementBatch,
    policy: EconomicPolicyPin,
    conservation: HybridConservation,
    statement: Statement,
    pins: GraphPins,
    reserve_pin: Option<OutputPin>,
    audit: HybridAudit,
    phase: HybridCustodyPhase,
    exact_artifact_txid: Option<String>,
    exact_artifact_sha256: Option<Hash>,
    has_seen_confirmed_terminal: bool,
}

impl AuthenticatedHybridCoordinator {
    /// Authenticate the UTXORef position snapshot against `expected_snapshot_hash`,
    /// run `solve_and_verify_pnl_batch` inside `DurablePnlBatchBook::reserve_before_signing`,
    /// enforce `EconomicPolicyPin` + full two-stage `HybridConservation`, and
    /// instantiate the raw-evidence `HybridAudit` verifier.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_and_authenticate(
        regtest: &Regtest,
        mut book: DurablePnlBatchBook,
        expected_head_hash: &Hash,
        snapshot: PnlBatchSnapshotV1,
        expected_snapshot_hash: &Hash,
        event: Event,
        source_pool: Hash,
        destination_pool: Hash,
        terms: Terms,
        policy: EconomicPolicyPin,
        pins: GraphPins,
        reserve_pin: Option<OutputPin>,
        assert_fee_sats: u64,
        disprove_fee_sats: u64,
        anchor_sats: u64,
    ) -> Result<Self, SettlementIntegrationError> {
        policy.validate()?;
        if pins.terminal_profile != policy.terminal_profile
            || pins.min_confirmations < policy.min_confirmations
            || pins.recovery_debit > policy.max_recovery_debit_sats
            || pins.sweep_fee > policy.max_sweep_fee_sats
            || anchor_sats != policy.expected_anchor_sats
        {
            return Err(SettlementIntegrationError::PolicyViolation(
                "graph pins violate independently pinned economic policy",
            ));
        }

        if snapshot.snapshot_hash() != *expected_snapshot_hash {
            return Err(SettlementIntegrationError::UtxoRef(
                UtxoRefError::SnapshotMismatch,
            ));
        }
        let [vault] = snapshot.vaults.as_slice() else {
            return Err(SettlementIntegrationError::PolicyViolation(
                "hybrid settlement requires a single reserve vault in snapshot",
            ));
        };
        let input_reserve_sats = vault.total_input_sats()?;
        if vault.fee_sats > policy.max_settlement_fee_sats {
            return Err(SettlementIntegrationError::PolicyViolation(
                "settlement fee exceeds policy cap",
            ));
        }
        if let Some(ref res_pin) = reserve_pin {
            if res_pin.sats != input_reserve_sats {
                return Err(SettlementIntegrationError::Audit(AuditError::Allocation));
            }
            let expected_txid = res_pin.outpoint.txid.to_byte_array();
            let matching_utxo = vault.utxos.iter().any(|u| {
                u.outpoint.txid == expected_txid
                    && u.outpoint.vout == res_pin.outpoint.vout
                    && u.sats == res_pin.sats
                    && sha256(&u.script_pubkey) == res_pin.script_sha256
            });
            if !matching_utxo {
                return Err(SettlementIntegrationError::PolicyViolation(
                    "reserve pin does not match funded vault UTXO in snapshot",
                ));
            }
        }

        // Authoritative one-time custody fence: reserve BEFORE any signing!
        book.reserve_before_signing(expected_head_hash, &snapshot)?;
        let verified_batch = match &book.state {
            BookAuthState::ReservedBeforeSigning { verified_batch, .. } => {
                verified_batch.as_ref().clone()
            }
            _ => {
                return Err(SettlementIntegrationError::UtxoRef(
                    UtxoRefError::InvalidBookTransition,
                ));
            }
        };

        let direct_payout_sats: u64 = verified_batch
            .direct_payouts_sats
            .values()
            .try_fold(0u64, |acc, v| acc.checked_add(*v))
            .ok_or(AuditError::Allocation)?;
        let post_settlement_residual_sats = *verified_batch
            .vault_residuals_sats
            .get(&vault.id)
            .ok_or(AuditError::Allocation)?;

        let conservation = HybridConservation {
            input_reserve_sats,
            direct_payout_sats,
            settlement_fee_sats: vault.fee_sats,
            post_settlement_residual_sats,
            assert_fee_sats,
            disprove_fee_sats,
            anchor_sats,
            safe_holding_sats: pins.safe.sats,
            sweep_fee_sats: pins.sweep_fee,
            terminal_custody_sats: pins.terminal.sats,
        };
        conservation.verify_all_stages()?;
        if conservation.recovery_debit_sats()? != pins.recovery_debit {
            return Err(SettlementIntegrationError::Audit(AuditError::Allocation));
        }

        let statement = Statement {
            genesis: regtest.genesis,
            deployment: regtest.deployment,
            epoch: snapshot.epoch_id,
            prior_state: snapshot.previous_state_root,
            snapshot: verified_batch.snapshot_hash,
            next_state: verified_batch.next_accounting_state_root,
            contract: event.contract,
            oracle_event: event.event,
            outcome_e8: event.outcome_e8,
            template: pins.graph_manifest,
            source_pool,
            destination_pool,
            destination_script: pins.safe.script_sha256,
            payout_sats: direct_payout_sats,
            remaining_sats: post_settlement_residual_sats,
            fee_sats: vault.fee_sats,
            terms,
        };

        let epoch_id = snapshot.epoch_id;
        let audit = HybridAudit::new(regtest, &statement, pins.clone())?;
        Ok(Self {
            book,
            snapshot,
            verified_batch,
            policy,
            conservation,
            statement,
            pins,
            reserve_pin,
            audit,
            phase: HybridCustodyPhase::PendingSettlement {
                epoch_id,
                reserved_sats: input_reserve_sats,
                signed_txid: None,
            },
            exact_artifact_txid: None,
            exact_artifact_sha256: None,
            has_seen_confirmed_terminal: false,
        })
    }

    pub fn scope(&self) -> Scope {
        self.audit.scope()
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    pub fn pins(&self) -> &GraphPins {
        &self.pins
    }

    pub fn conservation(&self) -> &HybridConservation {
        &self.conservation
    }

    pub fn policy(&self) -> &EconomicPolicyPin {
        &self.policy
    }

    pub fn verified_batch(&self) -> &VerifiedPnlSettlementBatch {
        &self.verified_batch
    }

    pub fn book(&self) -> &DurablePnlBatchBook {
        &self.book
    }

    pub fn phase(&self) -> &HybridCustodyPhase {
        &self.phase
    }

    pub fn reserve_outpoint(&self) -> Option<OutPoint> {
        self.reserve_pin.as_ref().map(|p| p.outpoint)
    }

    /// Record exact signed recovery artifact in the durable one-time fence.
    /// Re-recording the exact same artifact is an idempotent exact replay;
    /// any distinct second artifact freezes the fence permanently!
    pub fn record_signed_artifact(
        &mut self,
        expected_head_hash: &Hash,
        txid_hex: String,
        raw_signed_tx: Vec<u8>,
    ) -> Result<Hash, SettlementIntegrationError> {
        let art_sha = sha256(&raw_signed_tx);
        if let (Some(prev_txid), Some(prev_sha)) =
            (&self.exact_artifact_txid, &self.exact_artifact_sha256)
        {
            if prev_txid == &txid_hex && prev_sha == &art_sha {
                return Ok(self.book.head_hash);
            }
            self.book
                .freeze_on_reorg("conflicting second artifact attempted against one-time fence");
            self.phase = HybridCustodyPhase::ReorgFrozen {
                restored_reserve_sats: None,
                reason: "conflicting second artifact attempted".into(),
            };
            return Err(SettlementIntegrationError::UtxoRef(UtxoRefError::BookFrozen));
        }

        let new_head = self
            .book
            .record_signed_outcome(expected_head_hash, Ok((txid_hex.clone(), raw_signed_tx)))?;
        self.exact_artifact_txid = Some(txid_hex.clone());
        self.exact_artifact_sha256 = Some(art_sha);
        self.phase = HybridCustodyPhase::PendingSettlement {
            epoch_id: self.snapshot.epoch_id,
            reserved_sats: self.conservation.input_reserve_sats,
            signed_txid: Some(txid_hex),
        };
        Ok(new_head)
    }

    /// Record an ambiguous signer error -> immediately freezes the durable fence
    /// without ever releasing the one-time reservation.
    pub fn record_ambiguous_signer_error(
        &mut self,
        expected_head_hash: &Hash,
        err_msg: &str,
    ) -> Result<Hash, SettlementIntegrationError> {
        let res = self.book.record_signed_outcome(expected_head_hash, Err(err_msg));
        self.phase = HybridCustodyPhase::ReorgFrozen {
            restored_reserve_sats: None,
            reason: format!("ambiguous signer failure: {err_msg}"),
        };
        res.map_err(Into::into)
    }

    /// Reconcile an authenticated active-chain observation + raw blocks.
    /// - Checks BIP141 witness commitment, txids, scriptPubKeys, and lineage via `HybridAudit`.
    /// - Additionally checks the pinned P2A anchor output (`policy.expected_anchor_vout`,
    ///   `expected_anchor_sats`, `expected_anchor_script_sha256`) inside `evidence.safe_block`.
    /// - When `reserve_restored` + `reserve_block` are supplied on reorg, independently
    ///   verifies the restored reserve UTXO inside its raw consensus block.
    /// - Guarantees reorg reconciliation can NEVER report the stronger terminal profile
    ///   prematurely or after a reorg freeze.
    pub fn reconcile_raw(
        &mut self,
        snapshot: &TrustedSnapshot,
        evidence: RawEvidence<'_>,
        reserve_restored: Option<&ActiveCoin>,
        reserve_block: Option<&[u8]>,
    ) -> Result<HybridReconciliation, AuditError> {
        // Once frozen by reorg or conflict, reject any stale evidence claiming active custody!
        if matches!(self.book.state, BookAuthState::Frozen { .. }) {
            if snapshot.safe_unspent.is_some()
                || snapshot.terminal_unspent.is_some()
                || evidence.safe_block.is_some()
                || evidence.terminal_block.is_some()
            {
                return Err(AuditError::Observation);
            }
            let reserve_block_verified = match (reserve_restored, reserve_block) {
                (Some(res_coin), Some(raw_res_blk)) => {
                    if self
                        .reserve_pin
                        .as_ref()
                        .is_some_and(|expected_res| &res_coin.output != expected_res)
                    {
                        return Err(AuditError::Observation);
                    }
                    verify_block_and_output(raw_res_blk, res_coin.creation, &res_coin.output)?;
                    true
                }
                (None, Some(_)) => return Err(AuditError::Observation),
                _ => false,
            };
            let restored_sats = reserve_restored.map(|c| c.output.sats);
            let reason = match &self.book.state {
                BookAuthState::Frozen { reason } => reason.clone(),
                _ => "frozen".into(),
            };
            self.phase = HybridCustodyPhase::ReorgFrozen {
                restored_reserve_sats: restored_sats,
                reason,
            };
            return Ok(HybridReconciliation {
                phase: self.phase.clone(),
                raw_location: CustodyLocation::Unresolved,
                observed_sats: None,
                anchor_verified_in_safe_block: false,
                reserve_block_verified,
                tip: snapshot.tip.hash.to_byte_array(),
                fence_frozen: true,
                fence_head_hash: self.book.head_hash,
                exact_artifact_txid: self.exact_artifact_txid.clone(),
                exact_artifact_sha256: self.exact_artifact_sha256,
                production_enabled: false,
            });
        }

        let raw = self.audit.inspect_raw(snapshot, evidence)?;

        // Verify the pinned P2A anchor output inside safe_block whenever safe_block is verified!
        let anchor_verified_in_safe_block = if let Some(safe_blk) = evidence.safe_block {
            let safe_creation = snapshot
                .safe_unspent
                .as_ref()
                .map(|c| c.creation)
                .or(snapshot.spent_safe_creation)
                .ok_or(AuditError::Observation)?;
            let anchor_pin = OutputPin {
                outpoint: OutPoint {
                    txid: self.pins.safe.outpoint.txid,
                    vout: self.policy.expected_anchor_vout,
                },
                script_sha256: self.policy.expected_anchor_script_sha256,
                sats: self.policy.expected_anchor_sats,
            };
            verify_block_and_output(safe_blk, safe_creation, &anchor_pin)?;
            true
        } else {
            false
        };

        // Verify reserve_restored (+ raw reserve_block if supplied) consistency on reorg.
        let reserve_block_verified = match (reserve_restored, reserve_block) {
            (Some(res_coin), opt_blk) => {
                if raw.location != CustodyLocation::Unresolved {
                    return Err(AuditError::Observation);
                }
                if self
                    .reserve_pin
                    .as_ref()
                    .is_some_and(|expected_res| &res_coin.output != expected_res)
                {
                    return Err(AuditError::Observation);
                }
                if let Some(raw_res_blk) = opt_blk {
                    verify_block_and_output(raw_res_blk, res_coin.creation, &res_coin.output)?;
                    true
                } else {
                    false
                }
            }
            (None, Some(_)) => return Err(AuditError::Observation),
            (None, None) => false,
        };

        let confs = |creation_height: u32| -> u32 {
            snapshot
                .tip
                .height
                .saturating_sub(creation_height)
                .saturating_add(1)
        };

        self.phase = match raw.location {
            CustodyLocation::SafeAwaitingConfirmations => {
                // Never promote to ConfirmedSafeHolding or Terminal prematurely!
                HybridCustodyPhase::PendingSettlement {
                    epoch_id: self.snapshot.epoch_id,
                    reserved_sats: self.conservation.input_reserve_sats,
                    signed_txid: self.exact_artifact_txid.clone(),
                }
            }
            CustodyLocation::SafeHolding => {
                let c = snapshot
                    .safe_unspent
                    .as_ref()
                    .map(|coin| confs(coin.creation.height))
                    .unwrap_or(0);
                // If durable fence is currently Signed with the exact safe txid, confirm it!
                if let BookAuthState::Signed { txid_hex, .. } = &self.book.state {
                    let expected_txid = txid_hex.clone();
                    let head = self.book.head_hash;
                    let safe_txid = snapshot
                        .safe_unspent
                        .as_ref()
                        .map(|coin| coin.output.outpoint.txid.to_string())
                        .unwrap_or_default();
                    if expected_txid == safe_txid {
                        self.book
                            .confirm_active_chain(&head, &safe_txid, &self.snapshot)
                            .map_err(|_| AuditError::Observation)?;
                    }
                }
                // If we had previously seen confirmed terminal and now only safe is unspent,
                // a sweep reorg occurred — demote cleanly back to ConfirmedSafeHolding!
                HybridCustodyPhase::ConfirmedSafeHolding {
                    safe_sats: self.conservation.safe_holding_sats,
                    confirmations: c,
                }
            }
            CustodyLocation::TerminalAwaitingConfirmations => {
                let c = snapshot
                    .terminal_unspent
                    .as_ref()
                    .map(|coin| confs(coin.creation.height))
                    .unwrap_or(0);
                HybridCustodyPhase::PendingTerminalSweep {
                    safe_sats: self.conservation.safe_holding_sats,
                    pending_terminal_sats: self.conservation.terminal_custody_sats,
                    confirmations: c,
                }
            }
            CustodyLocation::TerminalReducedFixture => {
                let c = snapshot
                    .terminal_unspent
                    .as_ref()
                    .map(|coin| confs(coin.creation.height))
                    .unwrap_or(0);
                self.has_seen_confirmed_terminal = true;
                HybridCustodyPhase::ConfirmedTerminalCustody {
                    terminal_sats: self.conservation.terminal_custody_sats,
                    confirmations: c,
                    profile: TerminalProfile::ReducedCpuFixture,
                }
            }
            CustodyLocation::TerminalLevel124Research => {
                let c = snapshot
                    .terminal_unspent
                    .as_ref()
                    .map(|coin| confs(coin.creation.height))
                    .unwrap_or(0);
                self.has_seen_confirmed_terminal = true;
                HybridCustodyPhase::ConfirmedTerminalCustody {
                    terminal_sats: self.conservation.terminal_custody_sats,
                    confirmations: c,
                    profile: TerminalProfile::Level124Research,
                }
            }
            CustodyLocation::Unresolved => {
                if let Some(res_coin) = reserve_restored {
                    let reason = "reorg restored original reserve outpoint".to_string();
                    self.book.freeze_on_reorg(&reason);
                    HybridCustodyPhase::ReorgFrozen {
                        restored_reserve_sats: Some(res_coin.output.sats),
                        reason,
                    }
                } else if self.has_seen_confirmed_terminal {
                    HybridCustodyPhase::TerminalSpent {
                        prior_terminal_sats: self.conservation.terminal_custody_sats,
                    }
                } else {
                    HybridCustodyPhase::ReservedCapital {
                        reserve_sats: self.conservation.input_reserve_sats,
                    }
                }
            }
        };

        Ok(HybridReconciliation {
            phase: self.phase.clone(),
            raw_location: raw.location,
            observed_sats: raw.observed_sats,
            anchor_verified_in_safe_block,
            reserve_block_verified,
            tip: raw.tip,
            fence_frozen: matches!(self.book.state, BookAuthState::Frozen { .. }),
            fence_head_hash: self.book.head_hash,
            exact_artifact_txid: self.exact_artifact_txid.clone(),
            exact_artifact_sha256: self.exact_artifact_sha256,
            production_enabled: raw.production_enabled,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pnl_batch::{
            AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute, RealizedObligation,
            RouteTarget, VaultRecord,
        },
        pqsb_reserve::Configuration,
    };
    use shz_dlc::BtcOutPoint;
    use shz_margin::{CollateralAsset, InverseContractSpec};
    use std::{
        collections::BTreeMap,
        fs,
        path::{Path, PathBuf},
    };

    type Fields = BTreeMap<String, String>;

    fn fields(raw: &[u8]) -> Fields {
        let text = std::str::from_utf8(raw).expect("UTF8 fixture fields");
        let mut result = Fields::new();
        for line in text.lines() {
            let (key, value) = line.split_once('\t').expect("tab-separated field");
            assert!(!key.is_empty() && !value.is_empty() && !value.contains('\t'));
            assert!(result.insert(key.into(), value.into()).is_none(), "duplicate field");
        }
        result
    }

    fn number(f: &Fields, key: &str) -> u64 {
        f[key].parse().expect("integer fixture field")
    }

    fn digest(f: &Fields, key: &str) -> Hash {
        hex::decode(&f[key])
            .expect("digest hex")
            .try_into()
            .expect("32-byte digest")
    }

    fn parse_pin(f: &Fields, name: &str) -> OutputPin {
        let txid = f[&format!("{name}_txid")].parse().expect("txid");
        let vout = number(f, &format!("{name}_vout")).try_into().expect("vout");
        OutputPin {
            outpoint: OutPoint { txid, vout },
            script_sha256: digest(f, &format!("{name}_script_sha256")),
            sats: number(f, &format!("{name}_sats")),
        }
    }

    fn parse_anchor(f: &Fields, name: &str) -> ActiveBlock {
        ActiveBlock {
            hash: f[&format!("{name}_hash")].parse::<BlockHash>().expect("block hash"),
            height: number(f, &format!("{name}_height")).try_into().expect("height"),
        }
    }

    fn parse_observed(f: &Fields, name: &str, expected: &OutputPin) -> Option<ActiveCoin> {
        match f.get(&format!("{name}_present")).map(String::as_str) {
            Some("1") => Some(ActiveCoin {
                output: OutputPin {
                    outpoint: expected.outpoint,
                    sats: number(f, &format!("{name}_sats")),
                    script_sha256: digest(f, &format!("{name}_script_sha256")),
                },
                creation: parse_anchor(f, name),
            }),
            _ => None,
        }
    }

    fn read_block(dir: &Path, block: ActiveBlock) -> Vec<u8> {
        let path = dir.join(format!("{}.block", block.hash));
        fs::read(&path).unwrap_or_else(|e| panic!("missing block {}: {e}", path.display()))
    }

    fn extract_tx_script_pubkey(raw_block: &[u8], outpoint: OutPoint) -> Vec<u8> {
        let block: Block = consensus::deserialize(raw_block).expect("deserialize block");
        let tx = block
            .txdata
            .iter()
            .find(|t| t.compute_txid() == outpoint.txid)
            .expect("tx present in block");
        tx.output[outpoint.vout as usize].script_pubkey.as_bytes().to_vec()
    }

    fn extract_raw_tx(raw_block: &[u8], txid: bitcoin::Txid) -> Vec<u8> {
        let block: Block = consensus::deserialize(raw_block).expect("deserialize block");
        let tx = block
            .txdata
            .iter()
            .find(|t| t.compute_txid() == txid)
            .expect("tx present in block");
        consensus::serialize(tx)
    }

    fn archived_capture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../research/pqsb_03/receipts/native-capture")
    }

    /// Build a genuine UTXORef `PnlBatchSnapshotV1` driven by a verified
    /// `InverseContractSpec` settlement calculation matching the native reserve UTXO.
    fn build_authenticated_fixture(
        dir: &Path,
        min_confirmations: u32,
    ) -> (
        AuthenticatedHybridCoordinator,
        Fields,
        OutputPin,
        OutputPin,
        OutputPin,
        Vec<u8>,
        Vec<u8>,
    ) {
        let raw_pins = fs::read(dir.join("pins.tsv")).expect("pins.tsv");
        let f = fields(&raw_pins);
        let safe = parse_pin(&f, "safe");
        let terminal = parse_pin(&f, "terminal");
        let reserve = parse_pin(&f, "reserve");
        let reserve_blk_hash: BlockHash = f["reserve_block"].parse().expect("reserve_block");
        let reserve_block_bytes =
            fs::read(dir.join(format!("{reserve_blk_hash}.block"))).expect("reserve block");
        let reserve_spk = extract_tx_script_pubkey(&reserve_block_bytes, reserve.outpoint);
        assert_eq!(sha256(&reserve_spk), reserve.script_sha256);

        let safe_obs = fields(&fs::read(dir.join("safe_holding.tsv")).expect("safe_holding.tsv"));
        let safe_blk_bytes = read_block(dir, parse_anchor(&safe_obs, "safe"));
        let safe_raw_tx = extract_raw_tx(&safe_blk_bytes, safe.outpoint.txid);

        // Verified inverse BTC/USD contract: 150 USD @ $100,000 -> 150,000 + 150,000 = 300,000 sats
        let spec = InverseContractSpec::from_leverages_v0(150, 100_000, 10_000, 10_000)
            .expect("valid inverse contract");
        assert_eq!(spec.total_collateral_sats(), reserve.sats);
        let payout = spec.payout_at_price(120_000);
        assert_eq!(payout.long_sats, 175_000);
        assert_eq!(payout.short_sats, 125_000);
        assert_eq!(payout.protocol_fee_sats, 0);
        let realized_pnl = payout.long_sats - spec.long_margin_sats;
        assert_eq!(realized_pnl, 25_000);

        let genesis_root = tagged_hash(b"SHZ/PQSB03/test-genesis-root/v1", b"wp2-native-capture");
        let book = DurablePnlBatchBook::new_genesis("pqsb03-hybrid-book", genesis_root);
        let initial_head = book.head_hash;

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
                        txid: reserve.outpoint.txid.to_byte_array(),
                        vout: reserve.outpoint.vout,
                    },
                    sats: reserve.sats,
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
                id: "ob-epoch1-inverse-120k".into(),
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
                capacity_sats: reserve.sats,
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
        .expect("regtest");
        let policy = EconomicPolicyPin::new(
            0,
            15_000,
            number(&f, "anchor_vout") as u32,
            number(&f, "anchor_sats"),
            digest(&f, "anchor_script_sha256"),
            35_000,
            min_confirmations,
            TerminalProfile::ReducedCpuFixture,
        );
        let pins = GraphPins {
            graph_manifest: sha256(&raw_pins),
            safe: safe.clone(),
            terminal: terminal.clone(),
            recovery_debit: number(&f, "recovery_debit"),
            sweep_fee: number(&f, "sweep_fee"),
            min_confirmations,
            terminal_profile: TerminalProfile::ReducedCpuFixture,
        };
        let event = Event {
            contract: tagged_hash(b"SHZ/PQSB03/contract/v1", b"btc-usd-150-at-100k"),
            event: tagged_hash(b"SHZ/PQSB03/oracle-event/v1", b"btc-usd-2026-epoch1"),
            outcome_e8: 120_000 * 100_000_000,
        };
        let terms = Terms {
            maximum_fee_sats: 35_000,
            minimum_sat_per_vbyte: 1,
            lock_height: 0,
            admission_deadline: 999,
            minimum_confirmations: min_confirmations,
        };

        let coord = AuthenticatedHybridCoordinator::reserve_and_authenticate(
            &regtest,
            book,
            &initial_head,
            snapshot,
            &snap_hash,
            event,
            tagged_hash(b"SHZ/PQSB03/source-pool/v1", b"stage0-reserve"),
            tagged_hash(b"SHZ/PQSB03/dest-pool/v1", b"stage1-safe-holding"),
            terms,
            policy,
            pins,
            Some(reserve.clone()),
            number(&f, "assert_fee_sats"),
            number(&f, "disprove_fee_sats"),
            number(&f, "anchor_sats"),
        )
        .expect("authenticated hybrid coordinator");

        assert_eq!(coord.verified_batch().post_account_equities["acct-long"], 175_000);
        assert_eq!(coord.verified_batch().post_account_equities["acct-short"], 125_000);
        assert_ne!(coord.statement().prior_state, coord.statement().next_state);
        (coord, f, safe, terminal, reserve, safe_raw_tx, reserve_block_bytes)
    }

    fn run_full_native_capture_replay(dir: &Path) {
        let (mut coord, _f, safe, terminal, reserve, safe_raw_tx, reserve_block_bytes) =
            build_authenticated_fixture(dir, 1);

        // Phase starts as PendingSettlement (durable fence ReservedBeforeSigning).
        assert!(matches!(
            coord.phase(),
            HybridCustodyPhase::PendingSettlement {
                epoch_id: 1,
                reserved_sats: 300_000,
                signed_txid: None
            }
        ));
        assert!(matches!(
            coord.book().state,
            BookAuthState::ReservedBeforeSigning { epoch_id: 1, .. }
        ));

        // Record exact signed Stage 1 recovery transaction & verify idempotent exact replay.
        let head_reserved = coord.book().head_hash;
        let head_signed = coord
            .record_signed_artifact(
                &head_reserved,
                safe.outpoint.txid.to_string(),
                safe_raw_tx.clone(),
            )
            .expect("record signed recovery tx");
        let head_replayed = coord
            .record_signed_artifact(
                &head_signed,
                safe.outpoint.txid.to_string(),
                safe_raw_tx.clone(),
            )
            .expect("idempotent exact artifact replay");
        assert_eq!(head_signed, head_replayed);

        // Checkpoint 1: safe_holding (285,000 sats + 240-sat P2A anchor verified in raw block!)
        let obs_safe = fields(&fs::read(dir.join("safe_holding.tsv")).unwrap());
        let safe_coin = parse_observed(&obs_safe, "safe", &safe).unwrap();
        let safe_blk = read_block(dir, safe_coin.creation);
        let rec1 = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_safe, "tip"),
                    safe_unspent: Some(safe_coin.clone()),
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: None,
                },
                None,
                None,
            )
            .expect("reconcile safe_holding");
        assert!(matches!(
            rec1.phase,
            HybridCustodyPhase::ConfirmedSafeHolding {
                safe_sats: 285_000,
                confirmations
            } if confirmations >= 1
        ));
        assert!(rec1.anchor_verified_in_safe_block);
        assert!(!rec1.fence_frozen);
        assert!(!rec1.production_enabled);
        assert_eq!(coord.book().last_settled_epoch, 1);
        assert_eq!(
            coord.book().ledger_state_root,
            coord.verified_batch().next_accounting_state_root
        );

        // Checkpoint 2: terminal_holding (250,000 sats, ReducedCpuFixture)
        let obs_term = fields(&fs::read(dir.join("terminal_holding.tsv")).unwrap());
        let term_coin = parse_observed(&obs_term, "terminal", &terminal).unwrap();
        let spent_safe = parse_anchor(&obs_term, "spent_safe");
        let term_blk = read_block(dir, term_coin.creation);
        let rec2 = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_term, "tip"),
                    safe_unspent: None,
                    terminal_unspent: Some(term_coin.clone()),
                    spent_safe_creation: Some(spent_safe),
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: Some(&term_blk),
                },
                None,
                None,
            )
            .expect("reconcile terminal_holding");
        assert!(matches!(
            rec2.phase,
            HybridCustodyPhase::ConfirmedTerminalCustody {
                terminal_sats: 250_000,
                confirmations,
                profile: TerminalProfile::ReducedCpuFixture
            } if confirmations >= 1
        ));
        assert!(rec2.anchor_verified_in_safe_block);
        assert!(!rec2.production_enabled);

        // Checkpoint 3: terminal_spent -> TerminalSpent (NOT ReservedCapital!)
        let obs_spent = fields(&fs::read(dir.join("terminal_spent.tsv")).unwrap());
        let rec3 = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_spent, "tip"),
                    safe_unspent: None,
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence::default(),
                None,
                None,
            )
            .expect("reconcile terminal_spent");
        assert_eq!(
            rec3.phase,
            HybridCustodyPhase::TerminalSpent {
                prior_terminal_sats: 250_000
            }
        );

        // Checkpoint 4: reorg_to_reserve -> ReorgFrozen with raw reserve block verified!
        let obs_reorg = fields(&fs::read(dir.join("reorg_to_reserve.tsv")).unwrap());
        let res_coin = parse_observed(&obs_reorg, "reserve", &reserve).expect("reserve_present=1");
        let rec4 = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_reorg, "tip"),
                    safe_unspent: None,
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence::default(),
                Some(&res_coin),
                Some(&reserve_block_bytes),
            )
            .expect("reconcile reorg_to_reserve");
        assert!(rec4.fence_frozen);
        assert!(rec4.reserve_block_verified);
        assert!(matches!(
            rec4.phase,
            HybridCustodyPhase::ReorgFrozen {
                restored_reserve_sats: Some(300_000),
                ..
            }
        ));

        // After reorg freeze, stale terminal OR safe evidence MUST be rejected!
        assert_eq!(
            coord.reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_term, "tip"),
                    safe_unspent: None,
                    terminal_unspent: Some(term_coin),
                    spent_safe_creation: Some(spent_safe),
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: Some(&term_blk),
                },
                None,
                None,
            ),
            Err(AuditError::Observation)
        );
        assert_eq!(
            coord.reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_safe, "tip"),
                    safe_unspent: Some(safe_coin),
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: None,
                },
                None,
                None,
            ),
            Err(AuditError::Observation)
        );
    }

    #[test]
    fn hybrid_settlement_archived_native_capture_end_to_end() {
        run_full_native_capture_replay(&archived_capture_dir());
    }

    #[test]
    #[ignore = "requires private-regtest capture directory"]
    fn hybrid_settlement_live_native_capture_end_to_end() {
        let dir = PathBuf::from(
            std::env::var_os("PQVM_NATIVE_CAPTURE").expect("PQVM_NATIVE_CAPTURE must be set"),
        );
        run_full_native_capture_replay(&dir);
    }

    #[test]
    fn premature_confirmations_never_report_confirmed_or_terminal() {
        let dir = archived_capture_dir();
        // Require 10 confirmations, strictly exceeding both safe_holding (7) and terminal_holding (1).
        let (mut coord, _f, safe, terminal, _reserve, _safe_raw_tx, _res_blk) =
            build_authenticated_fixture(&dir, 10);

        let obs_safe = fields(&fs::read(dir.join("safe_holding.tsv")).unwrap());
        let safe_coin = parse_observed(&obs_safe, "safe", &safe).unwrap();
        let safe_blk = read_block(&dir, safe_coin.creation);
        let rec_safe = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_safe, "tip"),
                    safe_unspent: Some(safe_coin),
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: None,
                },
                None,
                None,
            )
            .expect("safe awaiting confirmations");
        assert!(matches!(
            rec_safe.phase,
            HybridCustodyPhase::PendingSettlement { .. }
        ));
        assert_eq!(rec_safe.raw_location, CustodyLocation::SafeAwaitingConfirmations);

        let obs_term = fields(&fs::read(dir.join("terminal_holding.tsv")).unwrap());
        let term_coin = parse_observed(&obs_term, "terminal", &terminal).unwrap();
        let spent_safe = parse_anchor(&obs_term, "spent_safe");
        let term_blk = read_block(&dir, term_coin.creation);
        let rec_term = coord
            .reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_term, "tip"),
                    safe_unspent: None,
                    terminal_unspent: Some(term_coin),
                    spent_safe_creation: Some(spent_safe),
                },
                RawEvidence {
                    safe_block: Some(&safe_blk),
                    terminal_block: Some(&term_blk),
                },
                None,
                None,
            )
            .expect("terminal awaiting confirmations");
        assert_eq!(
            rec_term.phase,
            HybridCustodyPhase::PendingTerminalSweep {
                safe_sats: 285_000,
                pending_terminal_sats: 250_000,
                confirmations: 1
            }
        );
        assert_eq!(
            rec_term.raw_location,
            CustodyLocation::TerminalAwaitingConfirmations
        );
    }

    #[test]
    fn conflicting_artifact_and_ambiguous_signer_freeze_one_time_fence() {
        let dir = archived_capture_dir();
        let (mut coord1, _f, safe, _t, _r, safe_raw_tx, _rb) =
            build_authenticated_fixture(&dir, 1);
        let head = coord1.book().head_hash;
        let head_after = coord1
            .record_signed_artifact(&head, safe.outpoint.txid.to_string(), safe_raw_tx.clone())
            .unwrap();
        let mut altered_tx = safe_raw_tx;
        altered_tx[0] ^= 0xff;
        assert_eq!(
            coord1.record_signed_artifact(&head_after, safe.outpoint.txid.to_string(), altered_tx),
            Err(SettlementIntegrationError::UtxoRef(UtxoRefError::BookFrozen))
        );
        assert!(matches!(coord1.book().state, BookAuthState::Frozen { .. }));

        let (mut coord2, ..) = build_authenticated_fixture(&dir, 1);
        let head2 = coord2.book().head_hash;
        assert_eq!(
            coord2.record_ambiguous_signer_error(&head2, "timeout waiting for PQSB signer"),
            Err(SettlementIntegrationError::UtxoRef(UtxoRefError::BookFrozen))
        );
        assert!(matches!(coord2.book().state, BookAuthState::Frozen { .. }));
    }

    #[test]
    fn multi_stage_conservation_with_nonzero_payout_and_tamper_rejection() {
        let valid = HybridConservation {
            input_reserve_sats: 500_000,
            direct_payout_sats: 195_000,
            settlement_fee_sats: 5_000,
            post_settlement_residual_sats: 300_000,
            assert_fee_sats: 5_000,
            disprove_fee_sats: 9_760,
            anchor_sats: 240,
            safe_holding_sats: 285_000,
            sweep_fee_sats: 35_000,
            terminal_custody_sats: 250_000,
        };
        assert_eq!(valid.verify_all_stages(), Ok(()));

        let mut bad_anchor = valid.clone();
        bad_anchor.anchor_sats = 241;
        assert_eq!(bad_anchor.verify_all_stages(), Err(AuditError::Allocation));

        let mut bad_sweep = valid.clone();
        bad_sweep.terminal_custody_sats = 250_001;
        assert_eq!(bad_sweep.verify_all_stages(), Err(AuditError::Allocation));

        let mut bad_stage0 = valid;
        bad_stage0.direct_payout_sats = 195_001;
        assert_eq!(bad_stage0.verify_all_stages(), Err(AuditError::Allocation));
    }

    #[test]
    fn corrupt_reserve_block_rejected_on_reorg() {
        let dir = archived_capture_dir();
        let (mut coord, _f, _safe, _term, reserve, _tx, mut reserve_block_bytes) =
            build_authenticated_fixture(&dir, 1);
        let obs_reorg = fields(&fs::read(dir.join("reorg_to_reserve.tsv")).unwrap());
        let res_coin = parse_observed(&obs_reorg, "reserve", &reserve).unwrap();
        reserve_block_bytes[0] ^= 1;
        assert_eq!(
            coord.reconcile_raw(
                &TrustedSnapshot {
                    scope: coord.scope(),
                    tip: parse_anchor(&obs_reorg, "tip"),
                    safe_unspent: None,
                    terminal_unspent: None,
                    spent_safe_creation: None,
                },
                RawEvidence::default(),
                Some(&res_coin),
                Some(&reserve_block_bytes),
            ),
            Err(AuditError::Observation)
        );
    }
}
