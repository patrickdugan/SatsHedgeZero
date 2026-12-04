//! Canonical hybrid-signed agent authorization and atomic replay admission.

use serde::{Deserialize, Serialize};

use crate::{
    HybridPublicKey, HybridSignature, HybridSigningKey, PROTOCOL_VERSION, PqError, SignatureSuite,
    check_interval, check_time,
    crypto::{BIP340_SIGNATURE_BYTES, HYBRID_SIGNATURE_BYTES},
    hash,
    replay::{ReplayScope, ReplayStore},
    require_version,
};

const INTENT_DOMAIN: &[u8] = b"SHZ/PQ/AgentIntent/v1\0";
pub const MAX_INTENT_PAYLOAD_BYTES: usize = 65_536;
// domain, version, suite, five IDs, action, three times/nonces, payload length.
const FIXED_INTENT_BYTES: usize = INTENT_DOMAIN.len() + 2 + 2 + 32 * 5 + 2 + 8 * 3 + 4;
pub const MAX_SIGNED_INTENT_BYTES: usize =
    FIXED_INTENT_BYTES + MAX_INTENT_PAYLOAD_BYTES + HYBRID_SIGNATURE_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum IntentAction {
    PlaceOrder = 1,
    CancelOrder = 2,
    Withdraw = 3,
    MoveMargin = 4,
    Settle = 5,
    Governance = 6,
}

impl IntentAction {
    fn from_wire(value: u16) -> Result<Self, PqError> {
        match value {
            1 => Ok(Self::PlaceOrder),
            2 => Ok(Self::CancelOrder),
            3 => Ok(Self::Withdraw),
            4 => Ok(Self::MoveMargin),
            5 => Ok(Self::Settle),
            6 => Ok(Self::Governance),
            _ => Err(PqError::MalformedEncoding),
        }
    }
}

/// Every field comes from the executor's trusted configuration or request route.
/// Payload bytes are interpreted only after successful admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentPolicy {
    pub chain_id: [u8; 32],
    pub deployment_id: [u8; 32],
    pub account_id: [u8; 32],
    pub action: IntentAction,
    pub policy_hash: [u8; 32],
    pub max_validity_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub version: u16,
    pub suite: SignatureSuite,
    pub chain_id: [u8; 32],
    pub deployment_id: [u8; 32],
    pub account_id: [u8; 32],
    pub policy_hash: [u8; 32],
    pub key_fingerprint: [u8; 32],
    pub action: IntentAction,
    pub nonce: u64,
    pub valid_from: u64,
    pub expires_at: u64,
    pub payload: Vec<u8>,
}

impl Intent {
    pub fn new(
        policy: &IntentPolicy,
        key: &HybridPublicKey,
        payload: Vec<u8>,
        nonce: u64,
        valid_from: u64,
        expires_at: u64,
    ) -> Result<Self, PqError> {
        let intent = Self {
            version: PROTOCOL_VERSION,
            suite: SignatureSuite::Bip340MlDsa65,
            chain_id: policy.chain_id,
            deployment_id: policy.deployment_id,
            account_id: policy.account_id,
            policy_hash: policy.policy_hash,
            key_fingerprint: key.fingerprint()?,
            action: policy.action,
            nonce,
            valid_from,
            expires_at,
            payload,
        };
        intent.canonical_bytes()?;
        if expires_at - valid_from > policy.max_validity_seconds {
            return Err(PqError::InvalidValidity);
        }
        Ok(intent)
    }

    pub fn replay_scope(&self) -> ReplayScope {
        ReplayScope {
            chain_id: self.chain_id,
            deployment_id: self.deployment_id,
            account_id: self.account_id,
        }
    }

    /// All integers use little endian; the payload has an exact u32 byte length.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PqError> {
        require_version(self.version)?;
        self.suite.require_supported()?;
        check_interval(self.valid_from, self.expires_at)?;
        if self.payload.len() > MAX_INTENT_PAYLOAD_BYTES {
            return Err(PqError::PayloadTooLarge);
        }
        let mut bytes = Vec::with_capacity(FIXED_INTENT_BYTES + self.payload.len());
        bytes.extend_from_slice(INTENT_DOMAIN);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&(self.suite as u16).to_le_bytes());
        bytes.extend_from_slice(&self.chain_id);
        bytes.extend_from_slice(&self.deployment_id);
        bytes.extend_from_slice(&self.account_id);
        bytes.extend_from_slice(&self.policy_hash);
        bytes.extend_from_slice(&self.key_fingerprint);
        bytes.extend_from_slice(&(self.action as u16).to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.valid_from.to_le_bytes());
        bytes.extend_from_slice(&self.expires_at.to_le_bytes());
        bytes.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    pub fn intent_hash(&self) -> Result<[u8; 32], PqError> {
        Ok(hash(&self.canonical_bytes()?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedIntent {
    pub intent: Intent,
    pub signature: HybridSignature,
}

impl SignedIntent {
    pub fn sign(intent: Intent, key: &HybridSigningKey) -> Result<Self, PqError> {
        if intent.key_fingerprint != key.public_key().fingerprint()? {
            return Err(PqError::ContextMismatch("signing key"));
        }
        let signature = key.sign(&intent.canonical_bytes()?)?;
        Ok(Self { intent, signature })
    }

    /// Authenticity and expected-context check. Execution requires `admit` too.
    pub fn verify(
        &self,
        pinned_key: &HybridPublicKey,
        expected: &IntentPolicy,
        now: u64,
    ) -> Result<(), PqError> {
        let bytes = self.intent.canonical_bytes()?;
        let item = &self.intent;
        for (equal, field) in [
            (item.chain_id == expected.chain_id, "chain"),
            (item.deployment_id == expected.deployment_id, "deployment"),
            (item.account_id == expected.account_id, "account"),
            (item.policy_hash == expected.policy_hash, "policy"),
            (item.action == expected.action, "action"),
            (
                item.key_fingerprint == pinned_key.fingerprint()?,
                "key fingerprint",
            ),
        ] {
            if !equal {
                return Err(PqError::ContextMismatch(field));
            }
        }
        check_time(item.valid_from, item.expires_at, now)?;
        if item.expires_at - item.valid_from > expected.max_validity_seconds {
            return Err(PqError::InvalidValidity);
        }
        self.signature.verify(&bytes, pinned_key)
    }

    pub fn admit<S: ReplayStore + ?Sized>(
        &self,
        pinned_key: &HybridPublicKey,
        expected: &IntentPolicy,
        now: u64,
        replay: &S,
    ) -> Result<AdmittedIntent, PqError> {
        self.verify(pinned_key, expected, now)?;
        replay.consume(self.intent.replay_scope(), self.intent.nonce)?;
        Ok(AdmittedIntent {
            intent: self.intent.clone(),
        })
    }

    /// Canonical bounded wire frame; signatures have fixed FIPS/BIP lengths.
    pub fn to_wire(&self) -> Result<Vec<u8>, PqError> {
        self.signature.validate_lengths()?;
        let mut bytes = self.intent.canonical_bytes()?;
        bytes.extend_from_slice(&self.signature.bip340);
        bytes.extend_from_slice(&self.signature.ml_dsa65);
        Ok(bytes)
    }

    /// Rejects truncated, trailing, oversized, unsupported and ambiguous frames.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() < FIXED_INTENT_BYTES + HYBRID_SIGNATURE_BYTES
            || bytes.len() > MAX_SIGNED_INTENT_BYTES
        {
            return Err(PqError::MalformedEncoding);
        }
        let mut read = Reader(bytes);
        if read.take(INTENT_DOMAIN.len())? != INTENT_DOMAIN {
            return Err(PqError::MalformedEncoding);
        }
        let version = u16::from_le_bytes(read.array()?);
        require_version(version)?;
        let suite = SignatureSuite::from_wire(u16::from_le_bytes(read.array()?))?;
        let chain_id = read.array()?;
        let deployment_id = read.array()?;
        let account_id = read.array()?;
        let policy_hash = read.array()?;
        let key_fingerprint = read.array()?;
        let action = IntentAction::from_wire(u16::from_le_bytes(read.array()?))?;
        let nonce = u64::from_le_bytes(read.array()?);
        let valid_from = u64::from_le_bytes(read.array()?);
        let expires_at = u64::from_le_bytes(read.array()?);
        let payload_len = u32::from_le_bytes(read.array()?) as usize;
        if payload_len > MAX_INTENT_PAYLOAD_BYTES {
            return Err(PqError::PayloadTooLarge);
        }
        let payload = read.take(payload_len)?.to_vec();
        let bip340 = read.take(BIP340_SIGNATURE_BYTES)?.to_vec();
        let ml_dsa65 = read
            .take(crate::crypto::ML_DSA_65_SIGNATURE_BYTES)?
            .to_vec();
        if !read.0.is_empty() {
            return Err(PqError::MalformedEncoding);
        }
        let intent = Intent {
            version,
            suite,
            chain_id,
            deployment_id,
            account_id,
            policy_hash,
            key_fingerprint,
            action,
            nonce,
            valid_from,
            expires_at,
            payload,
        };
        intent.canonical_bytes()?;
        Ok(Self {
            intent,
            signature: HybridSignature { bip340, ml_dsa65 },
        })
    }
}

/// Private fields prevent callers from manufacturing an admission receipt.
///
/// ```compile_fail
/// use shz_pq::{AdmittedIntent, Intent};
/// fn forge(intent: Intent) -> AdmittedIntent {
///     AdmittedIntent { intent }
/// }
/// ```
#[derive(Debug)]
pub struct AdmittedIntent {
    intent: Intent,
}

impl AdmittedIntent {
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PqError> {
        if self.0.len() < n {
            return Err(PqError::MalformedEncoding);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], PqError> {
        self.take(N)?
            .try_into()
            .map_err(|_| PqError::MalformedEncoding)
    }
}
