//! Signed gateway receipts and deterministic eligibility cuts.
//!
//! A receipt establishes what a pinned gateway signed. Receipt clocks remain
//! an input assumption. This module supplies omission evidence against an
//! agreed cut; it does not establish global arrival order or native slashing.

use crate::protocol::{
    Hash, MAX_BATCH_BYTES, MAX_COMMAND_BYTES, MAX_COMMANDS, ProtocolError, Result, ZERO,
};
use serde::{Deserialize, Serialize};
use shz_dlc::{
    Bip340Signature, bip340_sign, bip340_verify, lift_x_even, pubkey_x_from_secret, tagged_hash,
};
use std::collections::{BTreeMap, BTreeSet};

// Fixed receipt fields (184 bytes) and the BIP340 signature (64 bytes).
// Bound complete evidence, including receipts, before signature verification.
const RECEIPT_BYTES: usize = 248;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub key: Hash,
    /// Restart changes require a new pinned policy. Arbitrary sessions cannot
    /// reset an admitted gateway's monotone receipt counter.
    pub session: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressPolicy {
    pub network: Hash,
    pub venue: Hash,
    pub gateways: Vec<Gateway>,
    pub required_receipts: usize,
    pub max_clock_skew_us: u64,
}

impl IngressPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.network == ZERO
            || self.venue == ZERO
            || self.gateways.is_empty()
            || self.gateways.len() > 256
            || self.required_receipts == 0
            || self.required_receipts > self.gateways.len()
        {
            return Err(ProtocolError::Context("ingress policy"));
        }
        let mut keys = BTreeSet::new();
        for gateway in &self.gateways {
            if gateway.session == ZERO
                || lift_x_even(&gateway.key).is_err()
                || !keys.insert(gateway.key)
            {
                return Err(ProtocolError::Context("gateway registry"));
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Hash> {
        self.validate()?;
        let mut gateways: Vec<_> = self.gateways.iter().collect();
        gateways.sort_by_key(|gateway| gateway.key);
        let mut bytes = Vec::new();
        bytes.extend(self.network);
        bytes.extend(self.venue);
        bytes.extend((self.required_receipts as u32).to_le_bytes());
        bytes.extend(self.max_clock_skew_us.to_le_bytes());
        bytes.extend((gateways.len() as u32).to_le_bytes());
        for gateway in gateways {
            bytes.extend(gateway.key);
            bytes.extend(gateway.session);
        }
        Ok(tagged_hash(b"SHZ/CHAR/INGRESS-POLICY/V1", &bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressReceipt {
    pub network: Hash,
    pub venue: Hash,
    pub gateway: Hash,
    pub session: Hash,
    pub counter: u64,
    pub intent: Hash,
    pub received_us: u64,
    pub expires_us: u64,
    pub signature: Bip340Signature,
}

impl IngressReceipt {
    pub fn digest(&self) -> Hash {
        let mut bytes = Vec::with_capacity(184);
        bytes.extend(self.network);
        bytes.extend(self.venue);
        bytes.extend(self.gateway);
        bytes.extend(self.session);
        bytes.extend(self.counter.to_le_bytes());
        bytes.extend(self.intent);
        bytes.extend(self.received_us.to_le_bytes());
        bytes.extend(self.expires_us.to_le_bytes());
        tagged_hash(b"SHZ/CHAR/INGRESS-RECEIPT/V1", &bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        network: Hash,
        venue: Hash,
        session: Hash,
        counter: u64,
        intent: Hash,
        received_us: u64,
        expires_us: u64,
        secret: &Hash,
    ) -> Result<Self> {
        let gateway = pubkey_x_from_secret(secret).map_err(|_| ProtocolError::Signature)?;
        let mut receipt = Self {
            network,
            venue,
            gateway,
            session,
            counter,
            intent,
            received_us,
            expires_us,
            signature: Bip340Signature { r_x: ZERO, s: ZERO },
        };
        receipt.signature =
            bip340_sign(secret, &receipt.digest()).map_err(|_| ProtocolError::Signature)?;
        Ok(receipt)
    }

    pub fn verify(&self, policy: &IngressPolicy, now_us: u64) -> Result<()> {
        policy.validate()?;
        self.verify_validated_policy(policy, now_us)
    }

    fn verify_validated_policy(&self, policy: &IngressPolicy, now_us: u64) -> Result<()> {
        if self.network != policy.network
            || self.venue != policy.venue
            || self.intent == ZERO
            || self.counter == 0
        {
            return Err(ProtocolError::Context("receipt"));
        }
        let gateway = policy
            .gateways
            .iter()
            .find(|gateway| gateway.key == self.gateway)
            .ok_or(ProtocolError::UnknownSigner)?;
        if self.session != gateway.session {
            return Err(ProtocolError::Context("gateway session"));
        }
        if self.received_us >= self.expires_us
            || self.expires_us <= now_us
            || self.received_us
                > now_us
                    .checked_add(policy.max_clock_skew_us)
                    .ok_or(ProtocolError::Overflow)?
        {
            return Err(ProtocolError::Clock);
        }
        bip340_verify(&self.gateway, &self.digest(), &self.signature)
            .map_err(|_| ProtocolError::Signature)
    }
}

/// Persist this state with accepted receipts. The caller pins `policy` separately
/// and replays receipts after recovery; arbitrary counter snapshots are untrusted.
#[derive(Debug, Clone, Default)]
pub struct ReceiptTracker {
    last: BTreeMap<(Hash, Hash), (u64, u64, Hash)>,
}

impl ReceiptTracker {
    /// Exact retries are idempotent. Failure does not consume a counter.
    pub fn observe(
        &mut self,
        receipt: &IngressReceipt,
        policy: &IngressPolicy,
        now_us: u64,
    ) -> Result<bool> {
        receipt.verify(policy, now_us)?;
        self.record(receipt)
    }

    /// Validate a complete receipt set and advance counters atomically. Delivery
    /// order is irrelevant; counters are checked in gateway/session order.
    pub fn observe_batch(
        &mut self,
        receipts: &[IngressReceipt],
        policy: &IngressPolicy,
        now_us: u64,
    ) -> Result<usize> {
        policy.validate()?;
        if receipts.len() > MAX_BATCH_BYTES / RECEIPT_BYTES {
            return Err(ProtocolError::Bounds("receipt batch"));
        }
        let mut ordered: Vec<_> = receipts.iter().collect();
        ordered.sort_by_key(|r| (r.gateway, r.session, r.counter));
        let mut next = self.clone();
        let mut accepted = 0;
        for receipt in ordered {
            receipt.verify_validated_policy(policy, now_us)?;
            accepted += usize::from(next.record(receipt)?);
        }
        *self = next;
        Ok(accepted)
    }

    fn record(&mut self, receipt: &IngressReceipt) -> Result<bool> {
        let key = (receipt.gateway, receipt.session);
        let digest = receipt.digest();
        if let Some((counter, time, last)) = self.last.get(&key) {
            if *counter == receipt.counter && *last == digest {
                return Ok(false);
            }
            if receipt.counter <= *counter || receipt.received_us < *time {
                return Err(ProtocolError::Replay);
            }
        }
        self.last
            .insert(key, (receipt.counter, receipt.received_us, digest));
        Ok(true)
    }
}

pub fn intent_digest(payload: &[u8]) -> Result<Hash> {
    if payload.is_empty() || payload.len() > MAX_COMMAND_BYTES {
        return Err(ProtocolError::Bounds("ingress payload"));
    }
    Ok(tagged_hash(b"SHZ/CHAR/INGRESS-PAYLOAD/V1", payload))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressCandidate {
    pub payload: Vec<u8>,
    pub receipts: Vec<IngressReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibleIntent {
    pub intent: Hash,
    /// Earliest claimed time by which the configured receipt threshold existed.
    pub eligible_at_us: u64,
}

/// The complete cut must be agreed through the application protocol. Producers
/// cannot prove an omitted, unacknowledged network message was ever delivered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityCut {
    pub policy: Hash,
    pub cutoff_us: u64,
    pub intents: Vec<EligibleIntent>,
}

impl EligibilityCut {
    pub fn build(
        policy: &IngressPolicy,
        cutoff_us: u64,
        candidates: &[IngressCandidate],
    ) -> Result<Self> {
        policy.validate()?;
        if candidates.len() > MAX_COMMANDS {
            return Err(ProtocolError::Bounds("eligibility cut"));
        }
        let mut bytes = 0usize;
        for candidate in candidates {
            if candidate.receipts.len() > policy.gateways.len() {
                return Err(ProtocolError::Bounds("eligibility bytes or receipts"));
            }
            let receipt_bytes = candidate
                .receipts
                .len()
                .checked_mul(RECEIPT_BYTES)
                .ok_or(ProtocolError::Overflow)?;
            bytes = bytes
                .checked_add(candidate.payload.len())
                .and_then(|n| n.checked_add(receipt_bytes))
                .and_then(|n| n.checked_add(8))
                .ok_or(ProtocolError::Overflow)?;
            if bytes > MAX_BATCH_BYTES {
                return Err(ProtocolError::Bounds("eligibility bytes or receipts"));
            }
        }
        let mut intents = Vec::new();
        let mut seen = BTreeSet::new();
        let mut counters = BTreeMap::new();
        for candidate in candidates {
            let intent = intent_digest(&candidate.payload)?;
            if !seen.insert(intent) {
                return Err(ProtocolError::Duplicate);
            }
            let mut gateways = BTreeSet::new();
            let mut times = Vec::new();
            for receipt in &candidate.receipts {
                receipt.verify_validated_policy(policy, cutoff_us)?;
                if receipt.intent != intent {
                    return Err(ProtocolError::Payload);
                }
                if !gateways.insert(receipt.gateway) {
                    return Err(ProtocolError::Duplicate);
                }
                let counter_key = (receipt.gateway, receipt.session, receipt.counter);
                if counters.insert(counter_key, receipt.received_us).is_some() {
                    return Err(ProtocolError::Replay);
                }
                if receipt.received_us <= cutoff_us {
                    times.push(receipt.received_us);
                }
            }
            if times.len() < policy.required_receipts {
                return Err(ProtocolError::Quorum);
            }
            times.sort_unstable();
            intents.push(EligibleIntent {
                intent,
                eligible_at_us: times[policy.required_receipts - 1],
            });
        }
        // Input delivery order does not matter. A gateway's signed counters must
        // still agree with its monotone clock across the complete cut.
        let mut previous = None;
        for ((gateway, session, _counter), time) in counters {
            if previous.is_some_and(|(g, s, t)| g == gateway && s == session && t > time) {
                return Err(ProtocolError::Replay);
            }
            previous = Some((gateway, session, time));
        }
        intents.sort_by_key(|item| (item.eligible_at_us, item.intent));
        Ok(Self {
            policy: policy.digest()?,
            cutoff_us,
            intents,
        })
    }

    pub fn digest(&self) -> Result<Hash> {
        if self.policy == ZERO || self.intents.len() > MAX_COMMANDS {
            return Err(ProtocolError::Context("eligibility cut"));
        }
        let mut previous = None;
        let mut seen = BTreeSet::new();
        let mut bytes = Vec::new();
        bytes.extend(self.policy);
        bytes.extend(self.cutoff_us.to_le_bytes());
        bytes.extend((self.intents.len() as u32).to_le_bytes());
        for item in &self.intents {
            let order = (item.eligible_at_us, item.intent);
            if item.intent == ZERO
                || item.eligible_at_us > self.cutoff_us
                || previous.is_some_and(|p| p >= order)
                || !seen.insert(item.intent)
            {
                return Err(ProtocolError::Context("eligibility order"));
            }
            previous = Some(order);
            bytes.extend(item.intent);
            bytes.extend(item.eligible_at_us.to_le_bytes());
        }
        Ok(tagged_hash(b"SHZ/CHAR/ELIGIBILITY-CUT/V1", &bytes))
    }

    /// Checks membership only. Router tier scheduling and cancel precedence
    /// continue to determine execution order after deterministic admission.
    pub fn verify_inclusion(&self, included: &[Hash]) -> Result<()> {
        self.digest()?;
        if included.len() > MAX_COMMANDS {
            return Err(ProtocolError::Bounds("inclusion count"));
        }
        let set: BTreeSet<_> = included.iter().copied().collect();
        if set.len() != included.len() {
            return Err(ProtocolError::Duplicate);
        }
        if self.intents.iter().any(|item| !set.contains(&item.intent)) {
            return Err(ProtocolError::Omission);
        }
        Ok(())
    }
}
