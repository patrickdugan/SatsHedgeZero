//! Hybrid BIP340 + ML-DSA-65 authorization for off-chain SatsHedgeZero messages.
//!
//! Both independent signature checks are mandatory. The Bitcoin transaction and
//! existing Schnorr/FROST authorization paths retain their existing assumptions.
//! See the crate README for wire encoding, trust boundaries, and replay storage.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod intent;
pub mod oracle;
pub mod replay;

pub use crypto::{HybridPublicKey, HybridSignature, HybridSigningKey, SignatureSuite};
pub use intent::{AdmittedIntent, Intent, IntentAction, IntentPolicy, SignedIntent};
pub use oracle::{OracleCertificate, OraclePolicy, VerifiedOracleCertificate};
pub use replay::{InMemoryReplayStore, ReplayScope, ReplayStore};

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PqError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported hybrid signature suite")]
    UnsupportedSuite,
    #[error("invalid public or secret key encoding")]
    InvalidKey,
    #[error("invalid {0} signature")]
    InvalidSignature(&'static str),
    #[error("invalid signature length")]
    InvalidSignatureLength,
    #[error("invalid signed validity interval")]
    InvalidValidity,
    #[error("signed message is not valid yet")]
    NotYetValid,
    #[error("signed message has expired")]
    Expired,
    #[error("expected context does not match signed {0}")]
    ContextMismatch(&'static str),
    #[error("intent payload exceeds its byte limit")]
    PayloadTooLarge,
    #[error("nonce {actual} does not equal next nonce {expected}")]
    NonceMismatch { expected: u64, actual: u64 },
    #[error("nonce space is exhausted")]
    NonceExhausted,
    #[error("replay storage failed")]
    ReplayStorage,
    #[error("oracle policy requires exactly five members")]
    CommitteeSize,
    #[error("oracle members must have distinct IDs and distinct keys in both schemes")]
    DuplicateMemberOrKey,
    #[error("oracle signer is absent from the pinned policy")]
    UntrustedSigner,
    #[error("oracle signer appears more than once")]
    DuplicateSigner,
    #[error("oracle certificate needs at least three independently verified votes")]
    InsufficientQuorum,
    #[error("oracle certificate has more than five votes")]
    TooManyVotes,
    #[error("oracle votes do not certify the same statement")]
    StatementMismatch,
    #[error("evidence does not establish conflicting outcomes by the same signer")]
    NoEquivocation,
    #[error("malformed or noncanonical wire encoding")]
    MalformedEncoding,
}

pub(crate) fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn require_version(version: u16) -> Result<(), PqError> {
    if version != PROTOCOL_VERSION {
        return Err(PqError::UnsupportedVersion(version));
    }
    Ok(())
}

pub(crate) fn check_interval(valid_from: u64, expires_at: u64) -> Result<(), PqError> {
    if expires_at <= valid_from {
        return Err(PqError::InvalidValidity);
    }
    Ok(())
}

pub(crate) fn check_time(valid_from: u64, expires_at: u64, now: u64) -> Result<(), PqError> {
    check_interval(valid_from, expires_at)?;
    if now < valid_from {
        return Err(PqError::NotYetValid);
    }
    if now >= expires_at {
        return Err(PqError::Expired);
    }
    Ok(())
}
