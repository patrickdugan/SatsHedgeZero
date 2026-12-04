//! PQ-06 application-protocol laboratory using real FIPS-205 signatures.
//!
//! Funding and splice confirmations are supplied observations in this simulator.
//! Consensus validation, BOLT peer interoperability and production activation
//! require separate implementations. A lab receipt cannot authorize Bitcoin.
#![forbid(unsafe_code)]

use fips205::{
    slh_dsa_sha2_128s,
    traits::{SerDes, Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
pub mod signing_fence;
pub use signing_fence::SigningFence;

pub type Hash = [u8; 32];
pub type LabSigningKey = slh_dsa_sha2_128s::PrivateKey;
pub const SUITE_SLH_DSA_SHA2_128S: u16 = 1;
pub const SIGNATURE_BYTES: usize = 7_856;
pub const CONTEXT: &[u8] = b"SatsHedgeZero/PQ-06/channel-lab/v1";
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelError {
    #[error("unsupported schema, signature suite or network")]
    Profile,
    #[error("channel, deployment or peer-key substitution")]
    Binding,
    #[error("invalid signature or signing key")]
    Signature,
    #[error("invalid sequence, predecessor, funding generation or transition")]
    Transition,
    #[error("unconfirmed funding observation")]
    Confirmation,
    #[error("balance conservation or bounded arithmetic violation")]
    Balance,
    #[error("channel is closing or closed")]
    Closing,
    #[error("recovery checkpoint differs from the externally retained pin")]
    Recovery,
    #[error("a conflicting state already occupies this signing sequence")]
    Equivocation,
    #[error("a signed successor must be reconciled before closing")]
    PendingState,
    #[error("durable signing store unavailable or corrupted")]
    SigningStore,
    #[error("Bitcoin consensus and Lightning interoperability gates remain closed")]
    ProductionDisabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Fund,
    Update,
    Splice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelDomain {
    pub chain_genesis: Hash,
    pub deployment: Hash,
    pub channel_id: Hash,
    pub peer_keys: [Hash; 2],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelState {
    pub schema: u16,
    pub suite: u16,
    pub domain: ChannelDomain,
    pub operation: Operation,
    pub predecessor: Hash,
    pub sequence: u64,
    pub funding_epoch: u64,
    pub funding_txid: Hash,
    pub funding_vout: u32,
    pub capacity_sats: u64,
    pub balances_sats: [u64; 2],
    pub exit_fee_sats: u64,
    pub exit_delay_blocks: u32,
    pub settlement_journal_sha256: Hash,
}

impl ChannelState {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = b"SHZPQCH1".to_vec();
        out.extend_from_slice(&self.schema.to_be_bytes());
        out.extend_from_slice(&self.suite.to_be_bytes());
        for hash in [
            self.domain.chain_genesis,
            self.domain.deployment,
            self.domain.channel_id,
            self.domain.peer_keys[0],
            self.domain.peer_keys[1],
            self.predecessor,
            self.funding_txid,
            self.settlement_journal_sha256,
        ] {
            out.extend_from_slice(&hash);
        }
        out.push(match self.operation {
            Operation::Fund => 0,
            Operation::Update => 1,
            Operation::Splice => 2,
        });
        for value in [
            self.sequence,
            self.funding_epoch,
            self.capacity_sats,
            self.balances_sats[0],
            self.balances_sats[1],
            self.exit_fee_sats,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&self.funding_vout.to_be_bytes());
        out.extend_from_slice(&self.exit_delay_blocks.to_be_bytes());
        out
    }
    pub fn digest(&self) -> Hash {
        Sha256::digest(self.canonical_bytes()).into()
    }
    fn validate_shape(&self) -> Result<(), ChannelError> {
        if self.schema != 1 || self.suite != SUITE_SLH_DSA_SHA2_128S {
            return Err(ChannelError::Profile);
        }
        let sum = self.balances_sats[0]
            .checked_add(self.balances_sats[1])
            .and_then(|x| x.checked_add(self.exit_fee_sats))
            .ok_or(ChannelError::Balance)?;
        if sum != self.capacity_sats || sum == 0 || sum > MAX_MONEY || self.exit_delay_blocks == 0 {
            return Err(ChannelError::Balance);
        }
        if self.funding_txid == [0; 32] || self.domain.peer_keys[0] == self.domain.peer_keys[1] {
            return Err(ChannelError::Binding);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedState {
    pub state: ChannelState,
    pub signatures: [Vec<u8>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPin {
    pub sequence: u64,
    pub state_sha256: Hash,
    pub earliest_exit_height: Option<u32>,
    pub closed: bool,
    pub pending_proposal_sha256: Option<Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitPlan {
    pub state_sha256: Hash,
    pub earliest_height: u32,
    pub balances_sats: [u64; 2],
    pub fee_sats: u64,
    pub bitcoin_pq_consensus_verified: bool,
}

/// In-process peer protocol. Every accepted update verifies two independent keys.
pub struct LabChannel {
    domain: ChannelDomain,
    latest: Option<SignedState>,
    exit: Option<ExitPlan>,
    closed: bool,
    pending: Option<Hash>,
    signing_fence: SigningFence,
}

impl LabChannel {
    pub fn new(domain: ChannelDomain, signing_fence: SigningFence) -> Result<Self, ChannelError> {
        if domain.peer_keys[0] == domain.peer_keys[1]
            || domain.chain_genesis == [0; 32]
            || domain.channel_id == [0; 32]
            || domain.deployment == [0; 32]
        {
            return Err(ChannelError::Binding);
        }
        for key in domain.peer_keys {
            slh_dsa_sha2_128s::PublicKey::try_from_bytes(key)
                .map_err(|_| ChannelError::Signature)?;
        }
        Ok(Self {
            domain,
            latest: None,
            exit: None,
            closed: false,
            pending: None,
            signing_fence,
        })
    }
    pub fn latest(&self) -> Option<&SignedState> {
        self.latest.as_ref()
    }
    pub fn pin(&self) -> Result<RecoveryPin, ChannelError> {
        let s = &self.latest.as_ref().ok_or(ChannelError::Transition)?.state;
        Ok(RecoveryPin {
            sequence: s.sequence,
            state_sha256: s.digest(),
            earliest_exit_height: self.exit.as_ref().map(|x| x.earliest_height),
            closed: self.closed,
            pending_proposal_sha256: self.pending,
        })
    }
    pub fn validate_next(
        &self,
        state: &ChannelState,
        funding_confirmations: u32,
    ) -> Result<(), ChannelError> {
        if self.closed || self.exit.is_some() {
            return Err(ChannelError::Closing);
        }
        state.validate_shape()?;
        if state.domain != self.domain {
            return Err(ChannelError::Binding);
        }
        if self.pending.is_some_and(|h| h != state.digest()) {
            return Err(ChannelError::Equivocation);
        }
        match &self.latest {
            None => {
                if state.operation != Operation::Fund
                    || state.sequence != 0
                    || state.funding_epoch != 0
                    || state.predecessor != [0; 32]
                {
                    return Err(ChannelError::Transition);
                }
                if funding_confirmations == 0 {
                    return Err(ChannelError::Confirmation);
                }
            }
            Some(prior) => {
                let p = &prior.state;
                if p.sequence.checked_add(1) != Some(state.sequence)
                    || state.predecessor != p.digest()
                {
                    return Err(ChannelError::Transition);
                }
                match state.operation {
                    Operation::Fund => return Err(ChannelError::Transition),
                    Operation::Update => {
                        if state.funding_epoch != p.funding_epoch
                            || state.funding_txid != p.funding_txid
                            || state.funding_vout != p.funding_vout
                            || state.capacity_sats != p.capacity_sats
                            || state.exit_delay_blocks != p.exit_delay_blocks
                        {
                            return Err(ChannelError::Transition);
                        }
                    }
                    Operation::Splice => {
                        if p.funding_epoch.checked_add(1) != Some(state.funding_epoch)
                            || (state.funding_txid, state.funding_vout)
                                == (p.funding_txid, p.funding_vout)
                        {
                            return Err(ChannelError::Transition);
                        }
                        if funding_confirmations == 0 {
                            return Err(ChannelError::Confirmation);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    pub fn sign_next(
        &mut self,
        state: &ChannelState,
        peer: usize,
        key: &LabSigningKey,
        funding_confirmations: u32,
    ) -> Result<Vec<u8>, ChannelError> {
        self.validate_next(state, funding_confirmations)?;
        if peer > 1 || key.get_public_key().into_bytes() != self.domain.peer_keys[peer] {
            return Err(ChannelError::Binding);
        }
        self.signing_fence.reserve(state)?;
        self.pending = Some(state.digest());
        key.try_sign(&state.canonical_bytes(), CONTEXT, false)
            .map(|s| s.to_vec())
            .map_err(|_| ChannelError::Signature)
    }
    pub fn apply(
        &mut self,
        signed: SignedState,
        funding_confirmations: u32,
    ) -> Result<(), ChannelError> {
        self.validate_next(&signed.state, funding_confirmations)?;
        verify_signed_state(&self.domain, &signed)?;
        // Fence an accepted peer-provided state too, and reject a concurrent close.
        self.signing_fence.reserve(&signed.state)?;
        self.latest = Some(signed);
        self.pending = None;
        Ok(())
    }
    /// Recover against a pin retained outside the backup being restored.
    /// Restoring only a backup cannot establish freshness of a channel state.
    pub fn recover(
        domain: ChannelDomain,
        snapshot: SignedState,
        pin: RecoveryPin,
        signing_fence: SigningFence,
    ) -> Result<Self, ChannelError> {
        let mut channel = Self::new(domain, signing_fence)?;
        verify_signed_state(&channel.domain, &snapshot)?;
        if snapshot.state.sequence != pin.sequence || snapshot.state.digest() != pin.state_sha256 {
            return Err(ChannelError::Recovery);
        }
        if pin.closed && pin.earliest_exit_height.is_none() {
            return Err(ChannelError::Recovery);
        }
        if let Some(height) = pin.earliest_exit_height {
            channel.exit = Some(ExitPlan {
                state_sha256: pin.state_sha256,
                earliest_height: height,
                balances_sats: snapshot.state.balances_sats,
                fee_sats: snapshot.state.exit_fee_sats,
                bitcoin_pq_consensus_verified: false,
            });
        }
        channel.closed = pin.closed;
        channel.pending = pin.pending_proposal_sha256;
        channel.latest = Some(snapshot);
        channel.reconcile_storage()?;
        Ok(channel)
    }

    fn reconcile_storage(&mut self) -> Result<(), ChannelError> {
        let state = &self.latest.as_ref().ok_or(ChannelError::Transition)?.state;
        let (stored_pending, stored_close) = self.signing_fence.status_after(state)?;
        if self.pending.is_some() && self.pending != stored_pending {
            return Err(ChannelError::Recovery);
        }
        if stored_pending.is_some()
            && (stored_close.is_some() || self.exit.is_some() || self.closed)
        {
            return Err(ChannelError::Recovery);
        }
        let reconciled_exit = match (self.exit.as_ref(), stored_close) {
            (Some(_), None) => return Err(ChannelError::Recovery),
            (existing, Some(close)) => {
                if close.state_sha256 != state.digest()
                    || close.earliest_height < state.exit_delay_blocks
                    || existing.is_some_and(|exit| {
                        exit.state_sha256 != close.state_sha256
                            || exit.earliest_height != close.earliest_height
                    })
                {
                    return Err(ChannelError::Recovery);
                }
                Some(ExitPlan {
                    state_sha256: close.state_sha256,
                    earliest_height: close.earliest_height,
                    balances_sats: state.balances_sats,
                    fee_sats: state.exit_fee_sats,
                    bitcoin_pq_consensus_verified: false,
                })
            }
            (None, None) => None,
        };
        if self.closed && reconciled_exit.is_none() {
            return Err(ChannelError::Recovery);
        }
        self.pending = stored_pending;
        self.exit = reconciled_exit;
        Ok(())
    }
    pub fn force_close(
        &mut self,
        expected: RecoveryPin,
        current_height: u32,
    ) -> Result<ExitPlan, ChannelError> {
        if self.closed {
            return Err(ChannelError::Closing);
        }
        self.reconcile_storage()?;
        if self.exit.is_some() {
            return Err(ChannelError::Closing);
        }
        if self.pending.is_some() {
            return Err(ChannelError::PendingState);
        }
        if self.pin()? != expected {
            return Err(ChannelError::Recovery);
        }
        let s = &self.latest.as_ref().ok_or(ChannelError::Transition)?.state;
        let plan = ExitPlan {
            state_sha256: s.digest(),
            earliest_height: current_height
                .checked_add(s.exit_delay_blocks)
                .ok_or(ChannelError::Balance)?,
            balances_sats: s.balances_sats,
            fee_sats: s.exit_fee_sats,
            bitcoin_pq_consensus_verified: false,
        };
        self.signing_fence.reserve_close(s, plan.earliest_height)?;
        self.exit = Some(plan.clone());
        Ok(plan)
    }
    pub fn complete_lab_exit(&mut self, height: u32) -> Result<(), ChannelError> {
        let exit = self.exit.as_ref().ok_or(ChannelError::Transition)?;
        if self.closed || height < exit.earliest_height {
            return Err(ChannelError::Transition);
        }
        self.closed = true;
        Ok(())
    }
    pub fn authorize_production(&self) -> Result<(), ChannelError> {
        Err(ChannelError::ProductionDisabled)
    }
}

pub fn verify_signed_state(
    domain: &ChannelDomain,
    signed: &SignedState,
) -> Result<(), ChannelError> {
    signed.state.validate_shape()?;
    if &signed.state.domain != domain {
        return Err(ChannelError::Binding);
    }
    let msg = signed.state.canonical_bytes();
    for (pk, bytes) in domain.peer_keys.iter().zip(&signed.signatures) {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(ChannelError::Signature);
        }
        let signature: &[u8; SIGNATURE_BYTES] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| ChannelError::Signature)?;
        let public = slh_dsa_sha2_128s::PublicKey::try_from_bytes(*pk)
            .map_err(|_| ChannelError::Signature)?;
        if !public.verify(&msg, signature, CONTEXT) {
            return Err(ChannelError::Signature);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessCost {
    pub weight: u64,
    pub vbytes: u64,
    pub fee_sats: u64,
    pub exceeds_legacy_stack_item_limit: bool,
    pub hypothetical_encoding_only: bool,
}

fn compact_size_len(n: u64) -> u64 {
    if n < 253 {
        1
    } else if n <= 65535 {
        3
    } else if n <= u32::MAX as u64 {
        5
    } else {
        9
    }
}

/// Calculate transaction weight from stripped transaction bytes and *all* input
/// witness stacks, including empty witnesses. Includes marker and flag exactly once.
pub fn witness_cost(
    stripped_bytes: u64,
    witness_stacks: &[Vec<u64>],
    sats_per_vbyte: u64,
) -> Result<WitnessCost, ChannelError> {
    if stripped_bytes == 0 || witness_stacks.is_empty() || witness_stacks.len() > 100_000 {
        return Err(ChannelError::Balance);
    }
    let has_witness = witness_stacks.iter().any(|s| !s.is_empty());
    let mut weight = stripped_bytes.checked_mul(4).ok_or(ChannelError::Balance)?;
    if has_witness {
        weight = weight.checked_add(2).ok_or(ChannelError::Balance)?;
    }
    let mut exceeds = false;
    for stack in witness_stacks {
        if !has_witness {
            break;
        }
        weight = weight
            .checked_add(compact_size_len(stack.len() as u64))
            .ok_or(ChannelError::Balance)?;
        for &size in stack {
            exceeds |= size > 520;
            weight = weight
                .checked_add(compact_size_len(size))
                .and_then(|x| x.checked_add(size))
                .ok_or(ChannelError::Balance)?;
        }
    }
    let vbytes = weight.checked_add(3).ok_or(ChannelError::Balance)? / 4;
    let fee_sats = vbytes
        .checked_mul(sats_per_vbyte)
        .ok_or(ChannelError::Balance)?;
    Ok(WitnessCost {
        weight,
        vbytes,
        fee_sats,
        exceeds_legacy_stack_item_limit: exceeds,
        hypothetical_encoding_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::KeyGen;
    use std::sync::OnceLock;
    fn keys() -> &'static [LabSigningKey; 2] {
        static KEYS: OnceLock<[LabSigningKey; 2]> = OnceLock::new();
        KEYS.get_or_init(|| {
            [
                slh_dsa_sha2_128s::KG::keygen_from_seed(&[1; 16], &[2; 16], &[3; 16]).1,
                slh_dsa_sha2_128s::KG::keygen_from_seed(&[4; 16], &[5; 16], &[6; 16]).1,
            ]
        })
    }
    fn state() -> ChannelState {
        ChannelState {
            schema: 1,
            suite: SUITE_SLH_DSA_SHA2_128S,
            domain: ChannelDomain {
                chain_genesis: [1; 32],
                deployment: [2; 32],
                channel_id: [3; 32],
                peer_keys: [
                    keys()[0].get_public_key().into_bytes(),
                    keys()[1].get_public_key().into_bytes(),
                ],
            },
            operation: Operation::Fund,
            predecessor: [0; 32],
            sequence: 0,
            funding_epoch: 0,
            funding_txid: [4; 32],
            funding_vout: 0,
            capacity_sats: 100_000,
            balances_sats: [60_000, 39_000],
            exit_fee_sats: 1000,
            exit_delay_blocks: 144,
            settlement_journal_sha256: [5; 32],
        }
    }
    fn signed(channel: &mut LabChannel, s: ChannelState) -> SignedState {
        SignedState {
            signatures: [
                channel.sign_next(&s, 0, &keys()[0], 1).unwrap(),
                channel.sign_next(&s, 1, &keys()[1], 1).unwrap(),
            ],
            state: s,
        }
    }
    fn initial() -> &'static SignedState {
        static S: OnceLock<SignedState> = OnceLock::new();
        S.get_or_init(|| {
            let s = state();
            let tmp = tempfile::tempdir().unwrap();
            let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
            signed(&mut LabChannel::new(s.domain.clone(), fence).unwrap(), s)
        })
    }
    #[test]
    fn real_signatures_bind_both_keys_and_every_state_field() {
        let good = initial();
        verify_signed_state(&good.state.domain, good).unwrap();
        assert_eq!(good.signatures[0].len(), SIGNATURE_BYTES);
        for mutate in 0..7 {
            let mut bad = good.clone();
            match mutate {
                0 => bad.state.balances_sats.swap(0, 1),
                1 => bad.state.settlement_journal_sha256[0] ^= 1,
                2 => bad.state.funding_txid[0] ^= 1,
                3 => bad.state.domain.deployment[0] ^= 1,
                4 => bad.signatures[0][2] ^= 1,
                5 => bad.signatures.swap(0, 1),
                _ => {
                    bad.signatures[1].pop();
                }
            }
            assert!(verify_signed_state(&good.state.domain, &bad).is_err());
        }
    }
    #[test]
    fn update_splice_recovery_and_unilateral_exit_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
        let mut channel = LabChannel::new(state().domain, fence.clone()).unwrap();
        let start = initial().clone();
        channel.apply(start.clone(), 1).unwrap();
        assert!(channel.apply(start.clone(), 1).is_err());
        let mut next = start.state.clone();
        next.operation = Operation::Update;
        next.sequence = 1;
        next.predecessor = start.state.digest();
        next.balances_sats = [50_000, 49_000];
        let update = signed(&mut channel, next);
        channel.apply(update.clone(), 0).unwrap();
        let mut splice = update.state.clone();
        splice.operation = Operation::Splice;
        splice.sequence = 2;
        splice.predecessor = update.state.digest();
        splice.funding_epoch = 1;
        splice.funding_txid = [8; 32];
        splice.capacity_sats = 120_000;
        splice.balances_sats = [70_000, 49_000];
        assert!(channel.validate_next(&splice, 0).is_err());
        let splice = signed(&mut channel, splice);
        channel.apply(splice.clone(), 1).unwrap();
        let pin = channel.pin().unwrap();
        assert!(
            LabChannel::recover(start.state.domain.clone(), start, pin, fence.clone()).is_err()
        );
        let mut recovered =
            LabChannel::recover(splice.state.domain.clone(), splice, pin, fence.clone()).unwrap();
        let exit = recovered.force_close(pin, 500).unwrap();
        assert_eq!(exit.earliest_height, 644);
        let closing_pin = recovered.pin().unwrap();
        let mut resumed = LabChannel::recover(
            recovered.latest().unwrap().state.domain.clone(),
            recovered.latest().unwrap().clone(),
            closing_pin,
            fence.clone(),
        )
        .unwrap();
        assert!(resumed.validate_next(&update.state, 1).is_err());
        assert!(resumed.complete_lab_exit(643).is_err());
        resumed.complete_lab_exit(644).unwrap();
        assert!(recovered.complete_lab_exit(643).is_err());
        recovered.complete_lab_exit(644).unwrap();
        assert!(recovered.force_close(pin, 645).is_err());
        assert_eq!(
            recovered.authorize_production(),
            Err(ChannelError::ProductionDisabled)
        );
    }
    #[test]
    fn malformed_transition_cannot_reach_signer() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
        let mut c = LabChannel::new(state().domain, fence).unwrap();
        let mut s = state();
        s.capacity_sats += 1;
        assert!(c.sign_next(&s, 0, &keys()[0], 1).is_err());
        s = state();
        s.suite = 0;
        assert!(c.validate_next(&s, 1).is_err());
        s = state();
        s.sequence = 1;
        assert!(c.validate_next(&s, 1).is_err());
        s = state();
        assert!(c.sign_next(&s, 2, &keys()[0], 1).is_err());
        assert!(c.sign_next(&s, 0, &keys()[1], 1).is_err());
        assert!(c.validate_next(&s, 0).is_err());
    }
    #[test]
    fn durable_signing_fence_survives_restart_and_rejects_equivocation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("fence");
        let fence = SigningFence::create_new(&root).unwrap();
        let s = state();
        let mut first = LabChannel::new(s.domain.clone(), fence.clone()).unwrap();
        first.sign_next(&s, 0, &keys()[0], 1).unwrap();
        let mut bad = s.clone();
        bad.balances_sats.swap(0, 1);
        assert_eq!(
            first.sign_next(&bad, 0, &keys()[0], 1),
            Err(ChannelError::Equivocation)
        );
        let mut reopened = LabChannel::new(
            s.domain.clone(),
            SigningFence::open_existing(&root).unwrap(),
        )
        .unwrap();
        assert_eq!(
            reopened.sign_next(&bad, 0, &keys()[0], 1),
            Err(ChannelError::Equivocation)
        );
        reopened.sign_next(&s, 0, &keys()[0], 1).unwrap();
        let entry = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "decision"))
            .unwrap();
        std::fs::write(entry, b"corrupt").unwrap();
        assert_eq!(
            reopened.sign_next(&s, 0, &keys()[0], 1),
            Err(ChannelError::SigningStore)
        );
        assert!(SigningFence::create_new(&root).is_err());
        assert!(SigningFence::open_existing(tmp.path().join("missing")).is_err());
    }
    #[test]
    fn simultaneous_conflicting_signing_reservations_have_one_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
        let a = state();
        let mut b = a.clone();
        b.balances_sats.swap(0, 1);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [a, b]
            .into_iter()
            .map(|s| {
                let f = fence.clone();
                let wait = barrier.clone();
                std::thread::spawn(move || {
                    wait.wait();
                    f.reserve(&s).is_ok()
                })
            })
            .collect();
        let wins = handles
            .into_iter()
            .filter(|h| h.thread().id() != std::thread::current().id())
            .map(|h| usize::from(h.join().unwrap()))
            .sum::<usize>();
        assert_eq!(wins, 1);
    }
    fn successor(prior: &ChannelState) -> ChannelState {
        let mut next = prior.clone();
        next.operation = Operation::Update;
        next.sequence += 1;
        next.predecessor = prior.digest();
        next.balances_sats = [50_000, 49_000];
        next
    }
    #[test]
    fn pending_successor_blocks_old_exit_until_authenticated_apply() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
        let start = initial().clone();
        let mut channel = LabChannel::new(start.state.domain.clone(), fence).unwrap();
        channel.apply(start.clone(), 1).unwrap();
        let next = signed(&mut channel, successor(&start.state));
        let pending_pin = channel.pin().unwrap();
        assert_eq!(
            pending_pin.pending_proposal_sha256,
            Some(next.state.digest())
        );
        assert!(matches!(
            channel.force_close(pending_pin, 500),
            Err(ChannelError::PendingState)
        ));
        channel.apply(next, 0).unwrap();
        let accepted_pin = channel.pin().unwrap();
        assert_eq!(accepted_pin.pending_proposal_sha256, None);
        channel.force_close(accepted_pin, 500).unwrap();
    }
    #[test]
    fn sign_before_pin_persistence_is_reconciled_on_live_close_and_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("fence");
        let fence = SigningFence::create_new(&root).unwrap();
        let start = initial().clone();
        let mut channel = LabChannel::new(start.state.domain.clone(), fence.clone()).unwrap();
        channel.apply(start.clone(), 1).unwrap();
        let old_pin = channel.pin().unwrap();
        let mut stale_handle =
            LabChannel::recover(start.state.domain.clone(), start.clone(), old_pin, fence).unwrap();
        let next = successor(&start.state);
        channel.sign_next(&next, 0, &keys()[0], 1).unwrap();
        assert!(matches!(
            stale_handle.force_close(old_pin, 500),
            Err(ChannelError::PendingState)
        ));
        drop(channel);
        let mut recovered = LabChannel::recover(
            start.state.domain.clone(),
            start,
            old_pin,
            SigningFence::open_existing(&root).unwrap(),
        )
        .unwrap();
        assert_eq!(
            recovered.pin().unwrap().pending_proposal_sha256,
            Some(next.digest())
        );
        assert!(matches!(
            recovered.force_close(old_pin, 500),
            Err(ChannelError::PendingState)
        ));
        let mut conflicting = next.clone();
        conflicting.balances_sats.swap(0, 1);
        assert!(matches!(
            recovered.sign_next(&conflicting, 0, &keys()[0], 1),
            Err(ChannelError::Equivocation)
        ));
        recovered.sign_next(&next, 0, &keys()[0], 1).unwrap();
    }
    #[test]
    fn incomplete_missing_or_conflicting_pending_records_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("fence");
        let fence = SigningFence::create_new(&root).unwrap();
        let start = initial().clone();
        let mut channel = LabChannel::new(start.state.domain.clone(), fence.clone()).unwrap();
        channel.apply(start.clone(), 1).unwrap();
        let old_pin = channel.pin().unwrap();
        let next = successor(&start.state);
        channel.sign_next(&next, 0, &keys()[0], 1).unwrap();
        let pending_pin = channel.pin().unwrap();
        let entry = std::fs::read_dir(&root)
            .unwrap()
            .map(|item| item.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with("-00000000000000000001.decision")
            })
            .unwrap();
        for bytes in [vec![], vec![7; 31], vec![7; 33]] {
            std::fs::write(&entry, bytes).unwrap();
            assert!(matches!(
                LabChannel::recover(
                    start.state.domain.clone(),
                    start.clone(),
                    old_pin,
                    fence.clone()
                ),
                Err(ChannelError::SigningStore)
            ));
            assert!(matches!(
                channel.force_close(pending_pin, 500),
                Err(ChannelError::SigningStore)
            ));
        }
        std::fs::write(&entry, [7; 32]).unwrap();
        assert!(matches!(
            LabChannel::recover(
                start.state.domain.clone(),
                start.clone(),
                pending_pin,
                fence.clone()
            ),
            Err(ChannelError::Recovery)
        ));
        std::fs::remove_file(&entry).unwrap();
        assert!(matches!(
            LabChannel::recover(start.state.domain.clone(), start, pending_pin, fence),
            Err(ChannelError::Recovery)
        ));
        assert!(matches!(
            channel.force_close(pending_pin, 500),
            Err(ChannelError::Recovery)
        ));
    }
    #[test]
    fn close_before_pin_persistence_survives_restart_and_blocks_signing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("fence");
        let fence = SigningFence::create_new(&root).unwrap();
        let start = initial().clone();
        let mut channel = LabChannel::new(start.state.domain.clone(), fence.clone()).unwrap();
        channel.apply(start.clone(), 1).unwrap();
        let old_pin = channel.pin().unwrap();
        let mut stale =
            LabChannel::recover(start.state.domain.clone(), start.clone(), old_pin, fence).unwrap();
        channel.force_close(old_pin, 500).unwrap();
        assert!(matches!(
            stale.sign_next(&successor(&start.state), 0, &keys()[0], 1),
            Err(ChannelError::Closing)
        ));
        drop(channel);
        let mut recovered = LabChannel::recover(
            start.state.domain.clone(),
            start,
            old_pin,
            SigningFence::open_existing(&root).unwrap(),
        )
        .unwrap();
        assert_eq!(recovered.pin().unwrap().earliest_exit_height, Some(644));
        assert!(matches!(
            recovered.force_close(old_pin, 700),
            Err(ChannelError::Closing)
        ));
        assert!(recovered.complete_lab_exit(643).is_err());
        recovered.complete_lab_exit(644).unwrap();
    }
    #[test]
    fn closing_and_successor_signing_are_mutually_exclusive_across_handles() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = SigningFence::create_new(tmp.path().join("fence")).unwrap();
        let start = state();
        let next = successor(&start);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let sign_fence = fence.clone();
        let sign_barrier = barrier.clone();
        let signing = std::thread::spawn(move || {
            sign_barrier.wait();
            sign_fence.reserve(&next)
        });
        let close_fence = fence.clone();
        let closing = std::thread::spawn(move || {
            barrier.wait();
            close_fence.reserve_close(&start, 644)
        });
        let sign_ok = signing.join().unwrap().is_ok();
        let close_ok = closing.join().unwrap().is_ok();
        assert_ne!(sign_ok, close_ok);
    }
    #[test]
    fn malformed_or_missing_close_record_cannot_change_the_exit_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("fence");
        let fence = SigningFence::create_new(&root).unwrap();
        let start = initial().clone();
        let mut channel = LabChannel::new(start.state.domain.clone(), fence.clone()).unwrap();
        channel.apply(start.clone(), 1).unwrap();
        let old_pin = channel.pin().unwrap();
        channel.force_close(old_pin, 500).unwrap();
        let closing_pin = channel.pin().unwrap();
        let path = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "closing")
            })
            .unwrap();
        let valid = std::fs::read(&path).unwrap();
        let mut changed_height = valid.clone();
        changed_height[35] ^= 1;
        for malformed in [
            vec![],
            valid[..67].to_vec(),
            [valid.as_slice(), &[0]].concat(),
            changed_height,
        ] {
            std::fs::write(&path, malformed).unwrap();
            assert!(matches!(
                LabChannel::recover(
                    start.state.domain.clone(),
                    start.clone(),
                    old_pin,
                    fence.clone()
                ),
                Err(ChannelError::SigningStore)
            ));
        }
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            LabChannel::recover(start.state.domain.clone(), start, closing_pin, fence),
            Err(ChannelError::Recovery)
        ));
    }
    #[test]
    fn weight_counts_varints_marker_flag_and_all_inputs() {
        let c = witness_cost(100, &[vec![7856, 7856, 71]], 2).unwrap();
        assert_eq!(c.weight, 100 * 4 + 2 + 1 + 3 + 7856 + 3 + 7856 + 1 + 71);
        assert_eq!(c.fee_sats, c.vbytes * 2);
        assert!(c.exceeds_legacy_stack_item_limit);
        let empty = witness_cost(100, &[vec![], vec![]], 1).unwrap();
        assert_eq!(empty.weight, 400);
        assert_eq!(empty.vbytes, 100);
        assert!(witness_cost(u64::MAX, &[vec![]], 1).is_err());
        assert!(witness_cost(100, &[vec![u64::MAX]], 1).is_err());
        assert!(witness_cost(100, &[vec![7856]], u64::MAX).is_err());
    }
}
