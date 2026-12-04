//! PQ-04 hashlocked DLC research implementation.
//!
//! The executable relation requires a pinned PQ oracle policy, distinct matching
//! releases, a frozen payout schedule, and block-height timelocks. A bounded
//! compiler produces consensus P2WSH scripts with classical 2-of-2 ECDSA
//! transaction authorization. Its signatures remain exposed during spending.
//! `PreparedSpend` denotes a transaction template; Bitcoin confirmation and
//! durable signer state belong to the caller.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use shz_dlc::BtcOutPoint;
use shz_margin::{CompressedCetRange, InverseContractSpec, PayoutSplit};
use shz_pq::oracle::{OraclePolicy, VerifiedOracleCertificate};
use thiserror::Error;

pub type Hash = [u8; 32];
pub const HDC_VERSION: u16 = 1;
pub const QUORUM: usize = 3;
pub const MEMBER_COUNT: usize = 5;
pub const MAX_CETS: usize = 4096;
pub const MAX_SCRIPT_CETS: usize = 4;
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const LOCKTIME_THRESHOLD: u32 = 500_000_000;
const TX_SEQUENCE: u32 = 0xffff_fffe;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HdcError {
    #[error("invalid HDC parameters: {0}")]
    Parameters(&'static str),
    #[error("CET schedule exceeds the bounded construction budget")]
    ScheduleTooLarge,
    #[error("a native P2WSH script supports at most four compressed CET branches")]
    ScriptCapacity,
    #[error("oracle certificate differs from the pinned contract context")]
    CertificateMismatch,
    #[error("hash release quorum is invalid: {0}")]
    Release(&'static str),
    #[error("outcome is outside the contract price domain")]
    OutcomeOutsideDomain,
    #[error("pinned plan digest differs from the constructed plan")]
    PlanMismatch,
    #[error("this session already prepared a resolution")]
    AlreadyPrepared,
    #[error("the requested block-height timelock is still active")]
    TooEarly,
    #[error("transaction signature is invalid, non-canonical, or uses a different sighash mode")]
    Signature,
}

/// Consensus block heights and identity values agreed before funding.
/// `member_ids` and funding keys must be strictly sorted and independently pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HdcParameters {
    pub chain_id: Hash,
    pub deployment_id: Hash,
    pub contract_id: Hash,
    pub event_id: Hash,
    pub oracle_epoch: u64,
    pub policy_hash: Hash,
    pub member_ids: [Hash; MEMBER_COUNT],
    pub funding_pubkeys: [[u8; 33]; 2],
    pub long_script_pubkey: Vec<u8>,
    pub short_script_pubkey: Vec<u8>,
    pub maturity_height: u32,
    pub refund_height: u32,
    /// An additional funding amount, reserved entirely for the miner.
    pub miner_fee_sats: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashlockCommitment {
    pub cet_index: u32,
    pub member_id: Hash,
    pub digest: Hash,
}

/// One 32-byte opening. Treat openings as sensitive until the event matures.
/// A caller can derive them with `derive_release_secret` from each member's
/// separate secret seed; the seed itself stays private.
#[derive(Clone, PartialEq, Eq)]
pub struct HashRelease {
    pub member_id: Hash,
    pub secret: Hash,
}

/// Validated immutable payout schedule, before members commit their hashlocks.
#[derive(Clone, Debug)]
pub struct HdcSchedule {
    parameters: HdcParameters,
    ranges: Vec<CompressedCetRange>,
    refund_payout: PayoutSplit,
    total_collateral_sats: u64,
    price_bits: u8,
    max_payout_error_sats: u64,
    context_hash: Hash,
}

/// Frozen public plan. Construction checks a complete, canonically ordered
/// commitment matrix, with five distinct entries per compressed outcome range.
#[derive(Clone, Debug)]
pub struct HdcPlan {
    schedule: HdcSchedule,
    commitments: Vec<HashlockCommitment>,
    plan_hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    Cet { cet_index: u32, price_usd: u64 },
    Refund,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    AwaitingOutcome,
    Prepared {
        resolution: Resolution,
        template_hash: Hash,
    },
}

/// In-memory resolution policy. Persist the prepared transaction and anti-replay
/// state atomically before any production signer uses it.
pub struct HdcSession {
    plan: HdcPlan,
    funding_outpoint: BtcOutPoint,
    state: SessionState,
}

/// A fully bound unsigned transaction and the selected witness branch. Public
/// callers cannot construct or mutate this object. `finalize` verifies both
/// ECDSA SIGHASH_ALL signatures before it serializes a witness transaction.
pub struct PreparedSpend {
    outpoint: BtcOutPoint,
    outputs: Vec<(u64, Vec<u8>)>,
    locktime: u32,
    funding_value: u64,
    funding_pubkeys: [[u8; 33]; 2],
    witness_script: Vec<u8>,
    hash_openings: Vec<Vec<u8>>,
    selectors: Vec<Vec<u8>>,
    resolution: Resolution,
    plan_hash: Hash,
}

/// A template for the funding ceremony. Both parties can sign its digest before
/// maturity and retain the signatures for later unilateral completion.
pub struct PresignTemplate {
    spend: PreparedSpend,
}

impl PresignTemplate {
    pub fn unsigned_transaction(&self) -> Vec<u8> {
        self.spend.unsigned_transaction()
    }
    pub fn signature_hash(&self) -> Hash {
        self.spend.signature_hash()
    }
    pub fn plan_hash(&self) -> Hash {
        self.spend.plan_hash()
    }
    /// Validate both retained authorizations before committing any funding.
    pub fn verify_signatures(&self, signatures: &[Vec<u8>; 2]) -> Result<(), HdcError> {
        self.spend.verify_signatures(signatures)
    }
}

fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}
fn hash256(data: &[u8]) -> Hash {
    hash(&hash(data))
}
fn append_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}
fn strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|w| w[0] < w[1])
}

fn native_recipient_script(script: &[u8]) -> bool {
    (script.len() == 22 && script[..2] == [0x00, 0x14])
        || (script.len() == 34 && (script[..2] == [0x00, 0x20] || script[..2] == [0x51, 0x20]))
}

impl HdcSchedule {
    pub fn new(
        parameters: HdcParameters,
        spec: &InverseContractSpec,
        price_bits: u8,
        max_payout_error_sats: u64,
        pinned_policy: &OraclePolicy,
    ) -> Result<Self, HdcError> {
        spec.validate_v0()
            .map_err(|_| HdcError::Parameters("invalid inverse contract"))?;
        let total = spec
            .long_margin_sats
            .checked_add(spec.short_margin_sats)
            .ok_or(HdcError::Parameters("collateral overflow"))?;
        if total == 0 || total > MAX_MONEY || !(4..=30).contains(&price_bits) {
            return Err(HdcError::Parameters(
                "collateral or price bits outside supported range",
            ));
        }
        if spec.usd_notional > MAX_MONEY || spec.entry_price_usd >= (1u64 << price_bits) {
            return Err(HdcError::Parameters(
                "notional or entry price outside arithmetic bounds",
            ));
        }
        if parameters.policy_hash != pinned_policy.policy_hash()
            || parameters.chain_id != pinned_policy.chain_id()
            || parameters.deployment_id != pinned_policy.deployment_id()
            || parameters.oracle_epoch != pinned_policy.epoch()
            || parameters.member_ids.as_slice() != pinned_policy.signer_ids().as_slice()
        {
            return Err(HdcError::Parameters(
                "committee differs from the pinned PQ policy",
            ));
        }
        if parameters.maturity_height == 0
            || parameters.maturity_height >= parameters.refund_height
            || parameters.refund_height >= LOCKTIME_THRESHOLD
        {
            return Err(HdcError::Parameters("invalid height timelocks"));
        }
        if parameters.miner_fee_sats == 0
            || total
                .checked_add(parameters.miner_fee_sats)
                .filter(|v| *v <= MAX_MONEY)
                .is_none()
        {
            return Err(HdcError::Parameters("invalid reserved miner fee"));
        }
        if !strictly_sorted(&parameters.member_ids)
            || parameters.member_ids.contains(&[0; 32])
            || !strictly_sorted(&parameters.funding_pubkeys)
        {
            return Err(HdcError::Parameters(
                "identities must be distinct and sorted",
            ));
        }
        for key in &parameters.funding_pubkeys {
            VerifyingKey::from_sec1_bytes(key)
                .map_err(|_| HdcError::Parameters("invalid funding key"))?;
        }
        if !native_recipient_script(&parameters.long_script_pubkey)
            || !native_recipient_script(&parameters.short_script_pubkey)
        {
            return Err(HdcError::Parameters(
                "recipient must be a native witness output",
            ));
        }
        let mut ranges = Vec::new();
        compress_bounded(
            spec,
            max_payout_error_sats,
            0,
            (1u64 << price_bits) - 1,
            &mut Vec::new(),
            &mut ranges,
        )?;
        let mut encoded = b"SHZ/HDC/Context/v1\0".to_vec();
        encoded.extend_from_slice(&HDC_VERSION.to_le_bytes());
        for id in [
            parameters.chain_id,
            parameters.deployment_id,
            parameters.contract_id,
            parameters.event_id,
            parameters.policy_hash,
        ] {
            encoded.extend_from_slice(&id);
        }
        encoded.extend_from_slice(&parameters.oracle_epoch.to_le_bytes());
        encoded.push(QUORUM as u8);
        for id in parameters.member_ids {
            encoded.extend_from_slice(&id);
        }
        for key in parameters.funding_pubkeys {
            encoded.extend_from_slice(&key);
        }
        append_bytes(&mut encoded, &parameters.long_script_pubkey);
        append_bytes(&mut encoded, &parameters.short_script_pubkey);
        encoded.extend_from_slice(&parameters.maturity_height.to_le_bytes());
        encoded.extend_from_slice(&parameters.refund_height.to_le_bytes());
        encoded.extend_from_slice(&parameters.miner_fee_sats.to_le_bytes());
        encoded.push(price_bits);
        for value in [
            spec.usd_notional,
            spec.entry_price_usd,
            spec.long_margin_sats,
            spec.short_margin_sats,
            max_payout_error_sats,
        ] {
            encoded.extend_from_slice(&value.to_le_bytes());
        }
        encoded.extend_from_slice(&(ranges.len() as u32).to_le_bytes());
        for range in &ranges {
            append_bytes(&mut encoded, &range.prefix_bits);
            for value in [
                range.min_price_usd,
                range.max_price_usd,
                range.payout.long_sats,
                range.payout.short_sats,
            ] {
                encoded.extend_from_slice(&value.to_le_bytes());
            }
        }
        let context_hash = hash(&encoded);
        Ok(Self {
            parameters,
            ranges,
            total_collateral_sats: total,
            price_bits,
            max_payout_error_sats,
            context_hash,
            refund_payout: PayoutSplit {
                long_sats: spec.long_margin_sats,
                short_sats: spec.short_margin_sats,
                protocol_fee_sats: 0,
            },
        })
    }
    pub fn parameters(&self) -> &HdcParameters {
        &self.parameters
    }
    pub fn ranges(&self) -> &[CompressedCetRange] {
        &self.ranges
    }
    pub fn context_hash(&self) -> Hash {
        self.context_hash
    }
    pub fn max_payout_error_sats(&self) -> u64 {
        self.max_payout_error_sats
    }
    pub fn funding_value_sats(&self) -> u64 {
        self.total_collateral_sats + self.parameters.miner_fee_sats
    }
    pub fn cet_index(&self, price_usd: u64) -> Result<usize, HdcError> {
        if price_usd >= (1u64 << self.price_bits) {
            return Err(HdcError::OutcomeOutsideDomain);
        }
        self.ranges
            .iter()
            .position(|r| price_usd >= r.min_price_usd && price_usd <= r.max_price_usd)
            .ok_or(HdcError::OutcomeOutsideDomain)
    }
}

fn compress_bounded(
    spec: &InverseContractSpec,
    tolerance: u64,
    low: u64,
    high: u64,
    prefix: &mut Vec<u8>,
    out: &mut Vec<CompressedCetRange>,
) -> Result<(), HdcError> {
    let a = spec.payout_at_price(low);
    let b = spec.payout_at_price(high);
    if !prefix.is_empty() && (low == high || (b.long_sats - a.long_sats).div_ceil(2) <= tolerance) {
        if out.len() == MAX_CETS {
            return Err(HdcError::ScheduleTooLarge);
        }
        let long_sats = ((a.long_sats as u128 + b.long_sats as u128) / 2) as u64;
        out.push(CompressedCetRange {
            prefix_bits: prefix.clone(),
            min_price_usd: low,
            max_price_usd: high,
            payout: PayoutSplit {
                long_sats,
                short_sats: spec.total_collateral_sats() - long_sats,
                protocol_fee_sats: 0,
            },
        });
        return Ok(());
    }
    let midpoint = low + (high - low) / 2;
    prefix.push(0);
    compress_bounded(spec, tolerance, low, midpoint, prefix, out)?;
    prefix.pop();
    prefix.push(1);
    compress_bounded(spec, tolerance, midpoint + 1, high, prefix, out)?;
    prefix.pop();
    Ok(())
}

/// Derive each member's release independently for one immutable contract/range.
/// The returned opening is released; the 32-byte HMAC seed remains secret.
pub fn derive_release_secret(
    seed: &Hash,
    context: &Hash,
    member_id: &Hash,
    cet_index: u32,
) -> Hash {
    let mut mac = Hmac::<Sha256>::new_from_slice(seed).expect("HMAC accepts a 32-byte key");
    mac.update(b"SHZ/HDC/Opening/v1\0");
    mac.update(context);
    mac.update(member_id);
    mac.update(&cet_index.to_le_bytes());
    mac.finalize().into_bytes().into()
}

pub fn release_commitment(secret: &Hash) -> Hash {
    hash(secret)
}

/// Canonical full-price outcome carried in the PQ-02 oracle statement.
pub fn outcome_digest(event_id: &Hash, epoch: u64, price_usd: u64) -> Hash {
    let mut bytes = b"SHZ/HDC/Outcome/v1\0".to_vec();
    bytes.extend_from_slice(event_id);
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.extend_from_slice(&price_usd.to_le_bytes());
    hash(&bytes)
}

impl HdcPlan {
    pub fn new(
        schedule: HdcSchedule,
        commitments: Vec<HashlockCommitment>,
    ) -> Result<Self, HdcError> {
        if commitments.len() != schedule.ranges.len() * MEMBER_COUNT {
            return Err(HdcError::Parameters("incomplete hashlock matrix"));
        }
        let mut seen = BTreeSet::new();
        let mut encoded = b"SHZ/HDC/Plan/v1\0".to_vec();
        encoded.extend_from_slice(&schedule.context_hash);
        for (index, commitment) in commitments.iter().enumerate() {
            if commitment.cet_index as usize != index / MEMBER_COUNT
                || commitment.member_id != schedule.parameters.member_ids[index % MEMBER_COUNT]
                || !seen.insert(commitment.digest)
                || commitment.digest == hash(&[])
            {
                return Err(HdcError::Parameters(
                    "noncanonical or reused hashlock commitment",
                ));
            }
            encoded.extend_from_slice(&commitment.cet_index.to_le_bytes());
            encoded.extend_from_slice(&commitment.member_id);
            encoded.extend_from_slice(&commitment.digest);
        }
        let plan_hash = hash(&encoded);
        Ok(Self {
            schedule,
            commitments,
            plan_hash,
        })
    }
    pub fn schedule(&self) -> &HdcSchedule {
        &self.schedule
    }
    pub fn plan_hash(&self) -> Hash {
        self.plan_hash
    }
    pub fn commitments(&self) -> &[HashlockCommitment] {
        &self.commitments
    }

    /// Compile an actual P2WSH script for at most four payout ranges. Larger
    /// schedules require an independently designed transaction/script layout.
    pub fn witness_script(&self) -> Result<Vec<u8>, HdcError> {
        if self.schedule.ranges.len() > MAX_SCRIPT_CETS {
            return Err(HdcError::ScriptCapacity);
        }
        let p = &self.schedule.parameters;
        let mut script = vec![0x63]; // IF: refund
        push_height(&mut script, p.refund_height);
        script.extend_from_slice(&[0xb1, 0x75]); // CLTV DROP
        push_multisig(&mut script, &p.funding_pubkeys, false);
        script.push(0x67); // ELSE: outcome branches
        for index in 0..self.schedule.ranges.len() {
            let last = index + 1 == self.schedule.ranges.len();
            if !last {
                script.push(0x63);
            }
            push_height(&mut script, p.maturity_height);
            script.extend_from_slice(&[0xb1, 0x75]);
            push_multisig(&mut script, &p.funding_pubkeys, true);
            for c in &self.commitments[index * MEMBER_COUNT..(index + 1) * MEMBER_COUNT] {
                script.push(0xa8); // SHA256
                push_data(&mut script, &c.digest);
                script.extend_from_slice(&[0x87, 0x6b]); // EQUAL TOALTSTACK
            }
            script.push(0x6c); // FROMALTSTACK
            for _ in 1..MEMBER_COUNT {
                script.extend_from_slice(&[0x6c, 0x93]);
            }
            script.extend_from_slice(&[0x53, 0xa2]); // 3 GREATERTHANOREQUAL
            if !last {
                script.push(0x67);
            }
        }
        script.extend(std::iter::repeat_n(0x68, self.schedule.ranges.len())); // ENDIFs
        // All branches are counted by the consensus opcode limit; one executed
        // CHECKMULTISIG adds the two public keys to that budget.
        if script.len() > 3600 || opcode_count(&script) + 2 > 201 {
            return Err(HdcError::ScriptCapacity);
        }
        Ok(script)
    }

    pub fn script_pubkey(&self) -> Result<Vec<u8>, HdcError> {
        let mut spk = vec![0x00, 0x20];
        spk.extend_from_slice(&hash(&self.witness_script()?));
        Ok(spk)
    }

    pub fn presign_cet_template(
        &self,
        outpoint: BtcOutPoint,
        cet_index: usize,
    ) -> Result<PresignTemplate, HdcError> {
        let range = self
            .schedule
            .ranges
            .get(cet_index)
            .ok_or(HdcError::OutcomeOutsideDomain)?;
        let session = HdcSession::open(self.clone(), outpoint, self.plan_hash)?;
        let spend = session.prepare(
            range.payout,
            self.schedule.parameters.maturity_height,
            Vec::new(),
            Vec::new(),
            Resolution::Cet {
                cet_index: cet_index as u32,
                price_usd: range.min_price_usd,
            },
        )?;
        Ok(PresignTemplate { spend })
    }

    pub fn presign_refund_template(
        &self,
        outpoint: BtcOutPoint,
    ) -> Result<PresignTemplate, HdcError> {
        let session = HdcSession::open(self.clone(), outpoint, self.plan_hash)?;
        let spend = session.prepare(
            self.schedule.refund_payout,
            self.schedule.parameters.refund_height,
            Vec::new(),
            Vec::new(),
            Resolution::Refund,
        )?;
        Ok(PresignTemplate { spend })
    }

    fn verify_releases(
        &self,
        certificate: &VerifiedOracleCertificate,
        price_usd: u64,
        releases: &[HashRelease],
        now_unix_seconds: u64,
    ) -> Result<(usize, BTreeMap<Hash, Hash>), HdcError> {
        let p = &self.schedule.parameters;
        let s = certificate.statement();
        if s.chain_id != p.chain_id
            || s.deployment_id != p.deployment_id
            || s.event_id != p.event_id
            || s.epoch != p.oracle_epoch
            || s.policy_hash != p.policy_hash
            || certificate.policy_hash() != p.policy_hash
            || s.outcome != outcome_digest(&p.event_id, p.oracle_epoch, price_usd)
            || now_unix_seconds < s.valid_from
            || now_unix_seconds >= s.expires_at
        {
            return Err(HdcError::CertificateMismatch);
        }
        let index = self.schedule.cet_index(price_usd)?;
        if !(QUORUM..=MEMBER_COUNT).contains(&releases.len()) {
            return Err(HdcError::Release(
                "requires three through five distinct releases",
            ));
        }
        let mut accepted = BTreeMap::new();
        for release in releases {
            if !certificate.signer_ids().contains(&release.member_id) {
                return Err(HdcError::Release(
                    "release member did not authenticate this outcome",
                ));
            }
            let member = p
                .member_ids
                .binary_search(&release.member_id)
                .map_err(|_| HdcError::Release("unknown member"))?;
            let commitment = &self.commitments[index * MEMBER_COUNT + member];
            if release_commitment(&release.secret) != commitment.digest {
                return Err(HdcError::Release(
                    "opening differs from the precommitted hash",
                ));
            }
            if accepted.insert(release.member_id, release.secret).is_some() {
                return Err(HdcError::Release("duplicate member"));
            }
        }
        Ok((index, accepted))
    }
}

fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    debug_assert!(data.len() <= 75);
    script.push(data.len() as u8);
    script.extend_from_slice(data);
}

fn push_height(script: &mut Vec<u8>, mut n: u32) {
    if (1..=16).contains(&n) {
        script.push(0x50 + n as u8);
        return;
    }
    let mut encoded = Vec::new();
    while n > 0 {
        encoded.push((n & 0xff) as u8);
        n >>= 8;
    }
    if encoded.last().is_some_and(|v| *v & 0x80 != 0) {
        encoded.push(0);
    }
    push_data(script, &encoded);
}

fn push_multisig(script: &mut Vec<u8>, keys: &[[u8; 33]; 2], verify: bool) {
    script.push(0x52);
    for key in keys {
        push_data(script, key);
    }
    script.extend_from_slice(&[0x52, if verify { 0xaf } else { 0xae }]);
}

fn opcode_count(script: &[u8]) -> usize {
    let (mut pos, mut count) = (0, 0);
    while pos < script.len() {
        let opcode = script[pos];
        pos += 1;
        if opcode <= 75 {
            pos += opcode as usize;
        } else if opcode > 0x60 {
            count += 1;
        }
    }
    count
}

impl HdcSession {
    /// The outpoint txid uses consensus wire byte order (reverse of RPC hex).
    /// Its script and value must have been independently checked by the caller.
    pub fn open(
        plan: HdcPlan,
        funding_outpoint: BtcOutPoint,
        pinned_plan_hash: Hash,
    ) -> Result<Self, HdcError> {
        if plan.plan_hash != pinned_plan_hash {
            return Err(HdcError::PlanMismatch);
        }
        Ok(Self {
            plan,
            funding_outpoint,
            state: SessionState::AwaitingOutcome,
        })
    }
    pub fn state(&self) -> &SessionState {
        &self.state
    }
    pub fn plan(&self) -> &HdcPlan {
        &self.plan
    }

    pub fn prepare_cet(
        &mut self,
        certificate: &VerifiedOracleCertificate,
        price_usd: u64,
        releases: &[HashRelease],
        current_height: u32,
        now_unix_seconds: u64,
    ) -> Result<PreparedSpend, HdcError> {
        if self.state != SessionState::AwaitingOutcome {
            return Err(HdcError::AlreadyPrepared);
        }
        if current_height < self.plan.schedule.parameters.maturity_height {
            return Err(HdcError::TooEarly);
        }
        let (index, accepted) =
            self.plan
                .verify_releases(certificate, price_usd, releases, now_unix_seconds)?;
        let mut openings = Vec::new();
        // Top stack element is member zero when the branch checks its first hash.
        for member in self.plan.schedule.parameters.member_ids.iter().rev() {
            openings.push(accepted.get(member).map_or_else(Vec::new, |s| s.to_vec()));
        }
        let mut selectors = vec![Vec::new(); index];
        if index + 1 < self.plan.schedule.ranges.len() {
            selectors.push(vec![1]);
        }
        selectors.reverse();
        selectors.push(Vec::new()); // outer IF selects outcome path
        let resolution = Resolution::Cet {
            cet_index: index as u32,
            price_usd,
        };
        let spend = self.prepare(
            self.plan.schedule.ranges[index].payout,
            self.plan.schedule.parameters.maturity_height,
            openings,
            selectors,
            resolution,
        )?;
        self.state = SessionState::Prepared {
            resolution: spend.resolution.clone(),
            template_hash: hash(&spend.unsigned_transaction()),
        };
        Ok(spend)
    }

    pub fn prepare_refund(&mut self, current_height: u32) -> Result<PreparedSpend, HdcError> {
        // A prepared CET can remain unconfirmed. The pre-signed refund is still
        // a valid recovery candidate at expiry; Bitcoin's UTXO rule resolves any
        // conflict. The caller checks chain state before broadcasting either.
        if matches!(
            self.state,
            SessionState::Prepared {
                resolution: Resolution::Refund,
                ..
            }
        ) {
            return Err(HdcError::AlreadyPrepared);
        }
        if current_height < self.plan.schedule.parameters.refund_height {
            return Err(HdcError::TooEarly);
        }
        let spend = self.prepare(
            self.plan.schedule.refund_payout,
            self.plan.schedule.parameters.refund_height,
            Vec::new(),
            vec![vec![1]],
            Resolution::Refund,
        )?;
        self.state = SessionState::Prepared {
            resolution: Resolution::Refund,
            template_hash: hash(&spend.unsigned_transaction()),
        };
        Ok(spend)
    }

    fn prepare(
        &self,
        payout: PayoutSplit,
        locktime: u32,
        hash_openings: Vec<Vec<u8>>,
        selectors: Vec<Vec<u8>>,
        resolution: Resolution,
    ) -> Result<PreparedSpend, HdcError> {
        let p = &self.plan.schedule.parameters;
        let mut outputs = Vec::new();
        for (amount, script) in [
            (payout.long_sats, &p.long_script_pubkey),
            (payout.short_sats, &p.short_script_pubkey),
        ] {
            if amount > 0 {
                outputs.push((amount, script.clone()));
            }
        }
        Ok(PreparedSpend {
            outpoint: self.funding_outpoint.clone(),
            outputs,
            locktime,
            funding_value: self.plan.schedule.funding_value_sats(),
            funding_pubkeys: p.funding_pubkeys,
            witness_script: self.plan.witness_script()?,
            hash_openings,
            selectors,
            resolution,
            plan_hash: self.plan.plan_hash,
        })
    }
}

fn compact_size(out: &mut Vec<u8>, size: usize) {
    if size < 253 {
        out.push(size as u8);
    } else if size <= u16::MAX as usize {
        out.push(253);
        out.extend_from_slice(&(size as u16).to_le_bytes());
    } else {
        out.push(254);
        out.extend_from_slice(&(size as u32).to_le_bytes());
    }
}

fn tx_output_bytes(outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (value, script) in outputs {
        bytes.extend_from_slice(&value.to_le_bytes());
        compact_size(&mut bytes, script.len());
        bytes.extend_from_slice(script);
    }
    bytes
}

impl PreparedSpend {
    pub fn resolution(&self) -> &Resolution {
        &self.resolution
    }
    pub fn plan_hash(&self) -> Hash {
        self.plan_hash
    }
    pub fn funding_value_sats(&self) -> u64 {
        self.funding_value
    }
    pub fn outputs(&self) -> &[(u64, Vec<u8>)] {
        &self.outputs
    }
    pub fn witness_script(&self) -> &[u8] {
        &self.witness_script
    }

    pub fn unsigned_transaction(&self) -> Vec<u8> {
        self.encode(None)
    }

    /// BIP-143, one input, SIGHASH_ALL, with the full funding amount.
    pub fn signature_hash(&self) -> Hash {
        let mut outpoint = self.outpoint.txid.to_vec();
        outpoint.extend_from_slice(&self.outpoint.vout.to_le_bytes());
        let mut bytes = 2i32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&hash256(&outpoint));
        bytes.extend_from_slice(&hash256(&TX_SEQUENCE.to_le_bytes()));
        bytes.extend_from_slice(&outpoint);
        compact_size(&mut bytes, self.witness_script.len());
        bytes.extend_from_slice(&self.witness_script);
        bytes.extend_from_slice(&self.funding_value.to_le_bytes());
        bytes.extend_from_slice(&TX_SEQUENCE.to_le_bytes());
        bytes.extend_from_slice(&hash256(&tx_output_bytes(&self.outputs)));
        bytes.extend_from_slice(&self.locktime.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        hash256(&bytes)
    }

    /// Each signature is canonical low-S DER followed by the SIGHASH_ALL byte.
    pub fn finalize(&self, signatures: &[Vec<u8>; 2]) -> Result<Vec<u8>, HdcError> {
        self.verify_signatures(signatures)?;
        let mut witness = self.hash_openings.clone();
        witness.push(Vec::new()); // CHECKMULTISIG dummy
        witness.extend(signatures.iter().cloned());
        witness.extend(self.selectors.iter().cloned());
        witness.push(self.witness_script.clone());
        Ok(self.encode(Some(&witness)))
    }

    fn verify_signatures(&self, signatures: &[Vec<u8>; 2]) -> Result<(), HdcError> {
        for (public_key, signature) in self.funding_pubkeys.iter().zip(signatures) {
            if signature.last() != Some(&1) {
                return Err(HdcError::Signature);
            }
            let sig = Signature::from_der(&signature[..signature.len() - 1])
                .map_err(|_| HdcError::Signature)?;
            if sig.normalize_s().is_some() {
                return Err(HdcError::Signature);
            }
            let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| HdcError::Signature)?;
            key.verify_prehash(&self.signature_hash(), &sig)
                .map_err(|_| HdcError::Signature)?;
        }
        Ok(())
    }

    fn encode(&self, witness: Option<&[Vec<u8>]>) -> Vec<u8> {
        let mut tx = 2i32.to_le_bytes().to_vec();
        if witness.is_some() {
            tx.extend_from_slice(&[0, 1]);
        }
        tx.push(1);
        tx.extend_from_slice(&self.outpoint.txid);
        tx.extend_from_slice(&self.outpoint.vout.to_le_bytes());
        tx.push(0); // scriptSig
        tx.extend_from_slice(&TX_SEQUENCE.to_le_bytes());
        compact_size(&mut tx, self.outputs.len());
        tx.extend_from_slice(&tx_output_bytes(&self.outputs));
        if let Some(items) = witness {
            compact_size(&mut tx, items.len());
            for item in items {
                compact_size(&mut tx, item.len());
                tx.extend_from_slice(item);
            }
        }
        tx.extend_from_slice(&self.locktime.to_le_bytes());
        tx
    }
}

#[cfg(test)]
mod tests;
