//! The hash-based half of HFT-06 perpetual order authorization.
use super::{
    Action, BtcOutPoint, Key,
    options::{IntentV7, SpotIntent},
    tiered::IntentV6,
};
use serde::{Deserialize, Serialize};
use shz_pq_signatures::{Algorithm, Envelope, Error, Intent, Policy, PublicKey};

/// The largest supported SLH-DSA order envelope fits within this transport limit.
pub const MAX_ENVELOPE_BYTES: usize = 32 * 1024;

/// The receiver pins this key alongside the perpetual account's existing BIP340 key.
pub(super) struct OrderPolicy {
    key: PublicKey,
    policy: Policy,
}

impl OrderPolicy {
    pub(super) fn from_hex(encoded: &str) -> Result<Self, Error> {
        if encoded.len() > 256 {
            return Err(Error::Malformed);
        }
        let key = PublicKey::decode(&hex::decode(encoded).map_err(|_| Error::Malformed)?)?;
        if !matches!(
            key.algorithm(),
            Algorithm::SlhDsaShake128s
                | Algorithm::SlhDsaShake128f
                | Algorithm::SlhDsaShake192s
                | Algorithm::SlhDsaShake256s
        ) {
            return Err(Error::Policy);
        }
        let policy = Policy::all(key.epoch(), vec![key.clone()])?;
        Ok(Self { key, policy })
    }

    pub(super) fn key(&self) -> &PublicKey {
        &self.key
    }

    pub(super) fn verify(
        &self,
        order: &IntentV6,
        deployment: Key,
        encoded: &str,
    ) -> Result<(), Error> {
        self.verify_intent(
            &OrderAuthorization::new(order, deployment).intent(),
            encoded,
        )
    }

    pub(super) fn verify_intent(&self, intent: &Intent<'_>, encoded: &str) -> Result<(), Error> {
        if encoded.len() > 2 * MAX_ENVELOPE_BYTES {
            return Err(Error::Malformed);
        }
        let envelope = Envelope::decode(&hex::decode(encoded).map_err(|_| Error::Malformed)?)?;
        self.policy.verify(intent, &envelope)
    }
}

/// The legacy and PQ halves authorize the same settlement digest in distinct action domains.
#[derive(Clone, Copy)]
pub enum SettlementAction {
    BatchApproval,
    ChannelAcknowledgement,
}

impl SettlementAction {
    pub fn intent<'a>(self, deployment: Key, owner: Key, message: &'a Key) -> Intent<'a> {
        Intent {
            deployment,
            principal: owner,
            request_id: *message,
            action: match self {
                Self::BatchApproval => shz_pq_signatures::Action::BatchApproval,
                Self::ChannelAcknowledgement => shz_pq_signatures::Action::ChannelAcknowledgement,
            },
            payload: message,
        }
    }
}

/// The PQ evidence for one owner slot, journaled with the classical signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettlementEvidence {
    pub channel: BtcOutPoint,
    pub authorization: String,
}

/// Canonical signing input for the signer and receiver. The deployment value
/// comes from the independently trusted durable router configuration hash.
pub struct OrderAuthorization {
    deployment: Key,
    principal: Key,
    request_id: Key,
    action: shz_pq_signatures::Action,
    payload: Vec<u8>,
}

impl OrderAuthorization {
    pub fn new(order: &IntentV6, deployment: Key) -> Self {
        Self::from_fields(
            deployment,
            order.owner,
            order.id(),
            order.action,
            b"Lightninger HFT-06 perpetual intent v1\0",
            order.signing_payload(),
        )
    }

    pub fn option(order: &IntentV7, deployment: Key) -> Self {
        Self::from_fields(
            deployment,
            order.owner,
            order.id(),
            order.action,
            b"Lightninger HFT-06 option intent v1\0",
            order.signing_payload(),
        )
    }

    pub fn spot(order: &SpotIntent, deployment: Key) -> Self {
        Self::from_fields(
            deployment,
            order.owner,
            order.id(),
            order.action,
            b"Lightninger HFT-06 spot intent v1\0",
            order.signing_payload(),
        )
    }

    fn from_fields(
        deployment: Key,
        principal: Key,
        request_id: Key,
        action: Action,
        domain: &[u8],
        fields: Vec<u8>,
    ) -> Self {
        let action = match action {
            Action::Post | Action::Take => shz_pq_signatures::Action::TradeIntent,
            Action::Cancel => shz_pq_signatures::Action::CancelIntent,
        };
        let mut payload = domain.to_vec();
        payload.extend(fields);
        Self {
            deployment,
            principal,
            request_id,
            action,
            payload,
        }
    }

    pub fn intent(&self) -> Intent<'_> {
        Intent {
            deployment: self.deployment,
            principal: self.principal,
            request_id: self.request_id,
            action: self.action,
            payload: &self.payload,
        }
    }
}
