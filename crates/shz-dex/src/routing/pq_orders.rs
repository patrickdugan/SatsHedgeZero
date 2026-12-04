//! The hash-based half of HFT-06 perpetual order authorization.
use super::{Action, Key, tiered::IntentV6};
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
        if encoded.len() > 2 * MAX_ENVELOPE_BYTES {
            return Err(Error::Malformed);
        }
        let envelope = Envelope::decode(&hex::decode(encoded).map_err(|_| Error::Malformed)?)?;
        self.policy.verify(
            &OrderAuthorization::new(order, deployment).intent(),
            &envelope,
        )
    }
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
        let action = match order.action {
            Action::Post | Action::Take => shz_pq_signatures::Action::TradeIntent,
            Action::Cancel => shz_pq_signatures::Action::CancelIntent,
        };
        let mut payload = b"Lightninger HFT-06 perpetual intent v1\0".to_vec();
        payload.extend(order.signing_payload());
        Self {
            deployment,
            principal: order.owner,
            request_id: order.id(),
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
