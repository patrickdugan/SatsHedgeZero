//! Predicate 2: `ParticipantAuthorizationPredicate` — Standardized NIST post-quantum
//! application-layer participant authorization (FIPS 204 ML-DSA & FIPS 205 SLH-DSA).
//!
//! Zero homegrown cryptographic primitives: uses only vetted `fips204` (ML-DSA-44,
//! ML-DSA-65) and `fips205` (SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f) crates with
//! domain-separated context strings (`SHZ/PQ-SETTLE/AUTH/V1`).
//!
//! Security boundary:
//! - Enforces fail-closed rejection of classical-only downgrade in PQ proof-settlement mode
//!   (directly avoiding PQ-C02).
//! - Always recomputes canonical `SettlementIntentV1` bytes locally before signing or
//!   verifying (never blind-signs opaque server hashes — avoiding PQ-C03).
//! - Explicit honesty flag: stock Bitcoin consensus (`OP_CHECKSIG`) does NOT verify
//!   ML-DSA or SLH-DSA signatures; verification occurs at the application/verifier layer.

use std::time::Instant;

use fips204::{
    ml_dsa_44, ml_dsa_65,
    traits::{KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer, Verifier as Fips204Verifier},
};
use fips205::{
    slh_dsa_sha2_128f, slh_dsa_sha2_128s,
    traits::{SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier},
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, pubkey_x_from_secret};
use thiserror::Error;

use crate::statement::{SettlementIntentV1, sha256, tagged_sha256};

pub const PQ_AUTH_CONTEXT: &[u8] = b"SHZ/PQ-SETTLE/AUTH/V1";
pub const PQ_AUTH_COMMITMENT_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/SETTLE/AUTH-COMMIT/V1\0";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PqAuthError {
    #[error("PQ key generation failed: {0}")]
    KeyGenFailed(&'static str),
    #[error("PQ signing failed: {0}")]
    SignFailed(&'static str),
    #[error("invalid PQ public key bytes for {0}")]
    InvalidPublicKey(&'static str),
    #[error("invalid PQ signature length or encoding for {0}")]
    InvalidSignatureEncoding(&'static str),
    #[error("PQ signature verification failed for role {0}")]
    VerificationFailed(&'static str),
    #[error("classical-only downgrade rejected in PQ proof-settlement mode")]
    ClassicalDowngradeRejected,
    #[error("public key pin mismatch for role {0}")]
    PublicKeyPinMismatch(&'static str),
    #[error("intent digest mismatch between auth evidence and statement")]
    IntentDigestMismatch,
    #[error("hybrid BIP-340 co-signature verification failed for role {0}")]
    HybridBip340Failed(&'static str),
}

/// Standardized NIST post-quantum signature suites evaluated on the application layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqSuite {
    /// NIST FIPS 204 ML-DSA-44 (Category 2 lattice, pk=1,312 B, sig=2,420 B).
    MlDsa44,
    /// NIST FIPS 204 ML-DSA-65 (Category 3 lattice, pk=1,952 B, sig=3,309 B).
    MlDsa65,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s (Category 1 stateless hash-based small, pk=32 B, sig=7,856 B).
    SlhDsaSha2_128s,
    /// NIST FIPS 205 SLH-DSA-SHA2-128f (Category 1 stateless hash-based fast, pk=32 B, sig=17,088 B;
    /// exact root-grant algorithm used in QproofVM PR #13).
    SlhDsaSha2_128f,
}

impl PqSuite {
    pub const ALL: [Self; 4] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_128f,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaSha2_128f => "slh-dsa-sha2-128f",
        }
    }

    pub const fn standard_ref(self) -> &'static str {
        match self {
            Self::MlDsa44 | Self::MlDsa65 => "NIST FIPS 204 (ML-DSA)",
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => "NIST FIPS 205 (SLH-DSA)",
        }
    }

    pub const fn assumption_family(self) -> &'static str {
        match self {
            Self::MlDsa44 | Self::MlDsa65 => "Module-LWE / Module-SIS lattice",
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => "SHA-256 hash-only (stateless)",
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::MlDsa44 => 1,
            Self::MlDsa65 => 2,
            Self::SlhDsaSha2_128s => 3,
            Self::SlhDsaSha2_128f => 4,
        }
    }

    pub const fn pubkey_bytes_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::PK_LEN,
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
            Self::SlhDsaSha2_128s => slh_dsa_sha2_128s::PK_LEN,
            Self::SlhDsaSha2_128f => slh_dsa_sha2_128f::PK_LEN,
        }
    }

    pub const fn sig_bytes_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::SIG_LEN,
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
            Self::SlhDsaSha2_128s => slh_dsa_sha2_128s::SIG_LEN,
            Self::SlhDsaSha2_128f => slh_dsa_sha2_128f::SIG_LEN,
        }
    }
}

/// Concrete standardized PQ keypair for deterministic synthetic testing & benchmarking.
pub enum PqKeypair {
    MlDsa44 {
        pk: ml_dsa_44::PublicKey,
        sk: ml_dsa_44::PrivateKey,
        pk_bytes: Vec<u8>,
    },
    MlDsa65 {
        pk: ml_dsa_65::PublicKey,
        sk: ml_dsa_65::PrivateKey,
        pk_bytes: Vec<u8>,
    },
    SlhDsaSha2_128s {
        pk: slh_dsa_sha2_128s::PublicKey,
        sk: slh_dsa_sha2_128s::PrivateKey,
        pk_bytes: Vec<u8>,
    },
    SlhDsaSha2_128f {
        pk: slh_dsa_sha2_128f::PublicKey,
        sk: slh_dsa_sha2_128f::PrivateKey,
        pk_bytes: Vec<u8>,
    },
}

impl PqKeypair {
    /// Deterministic seeded keygen for fixed synthetic research fixtures (NEVER for real funds).
    pub fn generate_seeded(suite: PqSuite, seed: [u8; 32]) -> Result<Self, PqAuthError> {
        let mut rng = ChaCha20Rng::from_seed(seed);
        match suite {
            PqSuite::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::KG::try_keygen_with_rng(&mut rng)
                    .map_err(PqAuthError::KeyGenFailed)?;
                let pk_bytes = pk.clone().into_bytes().to_vec();
                Ok(Self::MlDsa44 { pk, sk, pk_bytes })
            }
            PqSuite::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::try_keygen_with_rng(&mut rng)
                    .map_err(PqAuthError::KeyGenFailed)?;
                let pk_bytes = pk.clone().into_bytes().to_vec();
                Ok(Self::MlDsa65 { pk, sk, pk_bytes })
            }
            PqSuite::SlhDsaSha2_128s => {
                let (pk, sk) = slh_dsa_sha2_128s::try_keygen_with_rng(&mut rng)
                    .map_err(PqAuthError::KeyGenFailed)?;
                let pk_bytes = pk.clone().into_bytes().to_vec();
                Ok(Self::SlhDsaSha2_128s { pk, sk, pk_bytes })
            }
            PqSuite::SlhDsaSha2_128f => {
                let (pk, sk) = slh_dsa_sha2_128f::try_keygen_with_rng(&mut rng)
                    .map_err(PqAuthError::KeyGenFailed)?;
                let pk_bytes = pk.clone().into_bytes().to_vec();
                Ok(Self::SlhDsaSha2_128f { pk, sk, pk_bytes })
            }
        }
    }

    pub fn suite(&self) -> PqSuite {
        match self {
            Self::MlDsa44 { .. } => PqSuite::MlDsa44,
            Self::MlDsa65 { .. } => PqSuite::MlDsa65,
            Self::SlhDsaSha2_128s { .. } => PqSuite::SlhDsaSha2_128s,
            Self::SlhDsaSha2_128f { .. } => PqSuite::SlhDsaSha2_128f,
        }
    }

    pub fn pk_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa44 { pk_bytes, .. }
            | Self::MlDsa65 { pk_bytes, .. }
            | Self::SlhDsaSha2_128s { pk_bytes, .. }
            | Self::SlhDsaSha2_128f { pk_bytes, .. } => pk_bytes,
        }
    }

    pub fn pk_sha256(&self) -> [u8; 32] {
        sha256(self.pk_bytes())
    }

    pub fn sign_deterministic(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sign_seed: [u8; 32],
    ) -> Result<Vec<u8>, PqAuthError> {
        let mut rng = ChaCha20Rng::from_seed(sign_seed);
        match self {
            Self::MlDsa44 { sk, .. } => sk
                .try_sign_with_rng(&mut rng, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(PqAuthError::SignFailed),
            Self::MlDsa65 { sk, .. } => sk
                .try_sign_with_rng(&mut rng, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(PqAuthError::SignFailed),
            Self::SlhDsaSha2_128s { sk, .. } => sk
                .try_sign_with_rng(&mut rng, msg, ctx, false)
                .map(|s| s.to_vec())
                .map_err(PqAuthError::SignFailed),
            Self::SlhDsaSha2_128f { sk, .. } => sk
                .try_sign_with_rng(&mut rng, msg, ctx, false)
                .map(|s| s.to_vec())
                .map_err(PqAuthError::SignFailed),
        }
    }
}

/// Stateless verification of any serialized standardized PQ signature.
pub fn verify_pq_signature(
    suite: PqSuite,
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> Result<(), PqAuthError> {
    match suite {
        PqSuite::MlDsa44 => {
            let pk_arr: [u8; ml_dsa_44::PK_LEN] = pk_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidPublicKey("ml-dsa-44"))?;
            let sig_arr: [u8; ml_dsa_44::SIG_LEN] = sig_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidSignatureEncoding("ml-dsa-44"))?;
            let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| PqAuthError::InvalidPublicKey("ml-dsa-44"))?;
            if !pk.verify(msg, &sig_arr, ctx) {
                return Err(PqAuthError::VerificationFailed("ml-dsa-44"));
            }
            Ok(())
        }
        PqSuite::MlDsa65 => {
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidPublicKey("ml-dsa-65"))?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidSignatureEncoding("ml-dsa-65"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| PqAuthError::InvalidPublicKey("ml-dsa-65"))?;
            if !pk.verify(msg, &sig_arr, ctx) {
                return Err(PqAuthError::VerificationFailed("ml-dsa-65"));
            }
            Ok(())
        }
        PqSuite::SlhDsaSha2_128s => {
            let pk_arr: [u8; slh_dsa_sha2_128s::PK_LEN] = pk_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidPublicKey("slh-dsa-sha2-128s"))?;
            let sig_arr: [u8; slh_dsa_sha2_128s::SIG_LEN] = sig_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidSignatureEncoding("slh-dsa-sha2-128s"))?;
            let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| PqAuthError::InvalidPublicKey("slh-dsa-sha2-128s"))?;
            if !pk.verify(msg, &sig_arr, ctx) {
                return Err(PqAuthError::VerificationFailed("slh-dsa-sha2-128s"));
            }
            Ok(())
        }
        PqSuite::SlhDsaSha2_128f => {
            let pk_arr: [u8; slh_dsa_sha2_128f::PK_LEN] = pk_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidPublicKey("slh-dsa-sha2-128f"))?;
            let sig_arr: [u8; slh_dsa_sha2_128f::SIG_LEN] = sig_bytes
                .try_into()
                .map_err(|_| PqAuthError::InvalidSignatureEncoding("slh-dsa-sha2-128f"))?;
            let pk = slh_dsa_sha2_128f::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| PqAuthError::InvalidPublicKey("slh-dsa-sha2-128f"))?;
            if !pk.verify(msg, &sig_arr, ctx) {
                return Err(PqAuthError::VerificationFailed("slh-dsa-sha2-128f"));
            }
            Ok(())
        }
    }
}

/// Optional classical BIP-340 transition co-signature (for hybrid defense-in-depth mode;
/// NEVER accepted without valid PQ signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridClassicalCoSig {
    pub long_bip340_pk_x: [u8; 32],
    pub short_bip340_pk_x: [u8; 32],
    pub long_bip340_sig: Bip340Signature,
    pub short_bip340_sig: Bip340Signature,
}

/// Complete participant authorization evidence replacing `O(CETs)` adaptor pre-signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantAuthEvidence {
    pub suite: PqSuite,
    pub intent_digest_sha256: [u8; 32],
    pub long_pk_bytes: Vec<u8>,
    pub short_pk_bytes: Vec<u8>,
    pub long_sig_bytes: Vec<u8>,
    pub short_sig_bytes: Vec<u8>,
    pub hybrid_classical: Option<HybridClassicalCoSig>,
}

impl ParticipantAuthEvidence {
    pub fn total_auth_bytes(&self) -> usize {
        self.long_pk_bytes.len()
            + self.short_pk_bytes.len()
            + self.long_sig_bytes.len()
            + self.short_sig_bytes.len()
            + if self.hybrid_classical.is_some() { 192 } else { 0 }
    }

    pub fn sig_only_bytes(&self) -> usize {
        self.long_sig_bytes.len() + self.short_sig_bytes.len()
    }

    /// Canonical commitment digest bound into `SettlementStatementV1` and the WHIR R1CS circuit.
    pub fn commitment_digest(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(165);
        b.push(self.suite.code());
        b.extend_from_slice(&self.intent_digest_sha256);
        b.extend_from_slice(&sha256(&self.long_pk_bytes));
        b.extend_from_slice(&sha256(&self.short_pk_bytes));
        b.extend_from_slice(&sha256(&self.long_sig_bytes));
        b.extend_from_slice(&sha256(&self.short_sig_bytes));
        if let Some(h) = &self.hybrid_classical {
            b.push(1);
            b.extend_from_slice(&h.long_bip340_pk_x);
            b.extend_from_slice(&h.short_bip340_pk_x);
            b.extend_from_slice(&h.long_bip340_sig.to_bytes());
            b.extend_from_slice(&h.short_bip340_sig.to_bytes());
        } else {
            b.push(0);
        }
        tagged_sha256(PQ_AUTH_COMMITMENT_DOMAIN, &b)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSigningMetrics {
    pub long_sign_ms: f64,
    pub short_sign_ms: f64,
    pub total_cosign_ms: f64,
    pub sig_bytes_total: usize,
    pub pk_bytes_total: usize,
}

/// Co-sign a canonical `SettlementIntentV1` using standardized NIST PQ keys (and optional
/// hybrid BIP-340 defense-in-depth signatures). Locally recomputes the intent digest from
/// structured fields (never blind-signs opaque digests).
pub fn cosign_settlement_intent(
    intent: &SettlementIntentV1,
    long_kp: &PqKeypair,
    short_kp: &PqKeypair,
    hybrid_bip340_secrets: Option<(&[u8; 32], &[u8; 32])>,
    sign_seed_base: [u8; 32],
) -> Result<(ParticipantAuthEvidence, AuthSigningMetrics), PqAuthError> {
    if long_kp.suite() != short_kp.suite() {
        return Err(PqAuthError::SignFailed("mismatched PQ suites between long and short"));
    }
    if long_kp.pk_sha256() != intent.long_pq_pk_sha256 {
        return Err(PqAuthError::PublicKeyPinMismatch("long"));
    }
    if short_kp.pk_sha256() != intent.short_pq_pk_sha256 {
        return Err(PqAuthError::PublicKeyPinMismatch("short"));
    }

    let intent_digest = intent.intent_digest_sha256();
    let mut long_seed = sign_seed_base;
    long_seed[0] ^= 0x11;
    let mut short_seed = sign_seed_base;
    short_seed[0] ^= 0x22;

    let t0 = Instant::now();
    let t_l = Instant::now();
    let long_sig = long_kp.sign_deterministic(&intent_digest, PQ_AUTH_CONTEXT, long_seed)?;
    let long_sign_ms = t_l.elapsed().as_secs_f64() * 1000.0;

    let t_s = Instant::now();
    let short_sig = short_kp.sign_deterministic(&intent_digest, PQ_AUTH_CONTEXT, short_seed)?;
    let short_sign_ms = t_s.elapsed().as_secs_f64() * 1000.0;

    let hybrid_classical = if let Some((l_sk, s_sk)) = hybrid_bip340_secrets {
        let l_pk = pubkey_x_from_secret(l_sk)
            .map_err(|_| PqAuthError::HybridBip340Failed("long key"))?;
        let s_pk = pubkey_x_from_secret(s_sk)
            .map_err(|_| PqAuthError::HybridBip340Failed("short key"))?;
        let l_sig = bip340_sign(l_sk, &intent_digest)
            .map_err(|_| PqAuthError::HybridBip340Failed("long sign"))?;
        let s_sig = bip340_sign(s_sk, &intent_digest)
            .map_err(|_| PqAuthError::HybridBip340Failed("short sign"))?;
        Some(HybridClassicalCoSig {
            long_bip340_pk_x: l_pk,
            short_bip340_pk_x: s_pk,
            long_bip340_sig: l_sig,
            short_bip340_sig: s_sig,
        })
    } else {
        None
    };

    let total_cosign_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ev = ParticipantAuthEvidence {
        suite: long_kp.suite(),
        intent_digest_sha256: intent_digest,
        long_pk_bytes: long_kp.pk_bytes().to_vec(),
        short_pk_bytes: short_kp.pk_bytes().to_vec(),
        long_sig_bytes: long_sig,
        short_sig_bytes: short_sig,
        hybrid_classical,
    };
    let metrics = AuthSigningMetrics {
        long_sign_ms,
        short_sign_ms,
        total_cosign_ms,
        sig_bytes_total: ev.sig_only_bytes(),
        pk_bytes_total: ev.long_pk_bytes.len() + ev.short_pk_bytes.len(),
    };
    Ok((ev, metrics))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipantAuthVerdict {
    pub predicate: String,
    pub passed: bool,
    pub suite: String,
    pub standard: String,
    pub hybrid_bip340_checked: bool,
    pub verify_ms: f64,
    pub auth_commitment_hex: String,
    pub verified_by_stock_bitcoin_script: bool,
}

/// Independent verification of Predicate 2 (`ParticipantAuthorizationPredicate`).
/// Fail-closed: rejects empty PQ signatures (classical downgrade), mismatched public-key
/// pins, mismatched intent digests, or invalid NIST FIPS 204/205 signatures.
pub fn verify_participant_auth_predicate(
    intent: &SettlementIntentV1,
    auth: &ParticipantAuthEvidence,
    expected_auth_commitment: &[u8; 32],
    require_hybrid: bool,
) -> Result<ParticipantAuthVerdict, PqAuthError> {
    if auth.long_sig_bytes.is_empty() || auth.short_sig_bytes.is_empty() {
        return Err(PqAuthError::ClassicalDowngradeRejected);
    }
    let expected_intent_digest = intent.intent_digest_sha256();
    if auth.intent_digest_sha256 != expected_intent_digest {
        return Err(PqAuthError::IntentDigestMismatch);
    }
    if sha256(&auth.long_pk_bytes) != intent.long_pq_pk_sha256 {
        return Err(PqAuthError::PublicKeyPinMismatch("long"));
    }
    if sha256(&auth.short_pk_bytes) != intent.short_pq_pk_sha256 {
        return Err(PqAuthError::PublicKeyPinMismatch("short"));
    }
    if auth.long_pk_bytes == auth.short_pk_bytes {
        return Err(PqAuthError::PublicKeyPinMismatch("identical long/short keys"));
    }

    let t0 = Instant::now();
    verify_pq_signature(
        auth.suite,
        &auth.long_pk_bytes,
        &expected_intent_digest,
        PQ_AUTH_CONTEXT,
        &auth.long_sig_bytes,
    )
    .map_err(|_| PqAuthError::VerificationFailed("long"))?;
    verify_pq_signature(
        auth.suite,
        &auth.short_pk_bytes,
        &expected_intent_digest,
        PQ_AUTH_CONTEXT,
        &auth.short_sig_bytes,
    )
    .map_err(|_| PqAuthError::VerificationFailed("short"))?;

    let mut hybrid_checked = false;
    if let Some(h) = &auth.hybrid_classical {
        bip340_verify(&h.long_bip340_pk_x, &expected_intent_digest, &h.long_bip340_sig)
            .map_err(|_| PqAuthError::HybridBip340Failed("long"))?;
        bip340_verify(&h.short_bip340_pk_x, &expected_intent_digest, &h.short_bip340_sig)
            .map_err(|_| PqAuthError::HybridBip340Failed("short"))?;
        hybrid_checked = true;
    } else if require_hybrid {
        return Err(PqAuthError::HybridBip340Failed("required by policy"));
    }
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let commit = auth.commitment_digest();
    if &commit != expected_auth_commitment {
        return Err(PqAuthError::IntentDigestMismatch);
    }

    Ok(ParticipantAuthVerdict {
        predicate: "participant_authorization".to_owned(),
        passed: true,
        suite: auth.suite.as_str().to_owned(),
        standard: auth.suite.standard_ref().to_owned(),
        hybrid_bip340_checked: hybrid_checked,
        verify_ms,
        auth_commitment_hex: hex::encode(commit),
        verified_by_stock_bitcoin_script: false,
    })
}
