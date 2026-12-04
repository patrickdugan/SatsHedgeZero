//! Primitive adapter. No signature arithmetic is implemented here.

use k256::schnorr::{
    Signature as SchnorrSignature, SigningKey as SchnorrSigningKey,
    VerifyingKey as SchnorrVerifyingKey,
    signature::{RandomizedSigner, Verifier},
};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use crate::{PqError, hash};

pub const BIP340_PUBLIC_KEY_BYTES: usize = 32;
pub const BIP340_SIGNATURE_BYTES: usize = 64;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
pub const HYBRID_SIGNATURE_BYTES: usize = BIP340_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES;
const ML_DSA_CONTEXT: &[u8] = b"SHZ/HYBRID/V1";

/// Wire values are permanent protocol identifiers. Unsupported suites fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum SignatureSuite {
    Bip340MlDsa65 = 1,
    /// Reserved extension boundary; the production verifier rejects this value.
    Bip340SlhDsaSha2_192s = 2,
}

impl SignatureSuite {
    pub fn require_supported(self) -> Result<(), PqError> {
        match self {
            Self::Bip340MlDsa65 => Ok(()),
            Self::Bip340SlhDsaSha2_192s => Err(PqError::UnsupportedSuite),
        }
    }

    pub(crate) fn from_wire(value: u16) -> Result<Self, PqError> {
        match value {
            1 => Ok(Self::Bip340MlDsa65),
            _ => Err(PqError::UnsupportedSuite),
        }
    }
}

/// Public keys are enrolled out of band. A message never supplies its trust anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicKey {
    pub bip340: [u8; BIP340_PUBLIC_KEY_BYTES],
    pub ml_dsa65: Vec<u8>,
}

impl HybridPublicKey {
    pub fn validate(&self) -> Result<(), PqError> {
        SchnorrVerifyingKey::from_bytes(&self.bip340).map_err(|_| PqError::InvalidKey)?;
        if self.ml_dsa65.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(PqError::InvalidKey);
        }
        mldsa65::PublicKey::from_bytes(&self.ml_dsa65).map_err(|_| PqError::InvalidKey)?;
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], PqError> {
        self.validate()?;
        let mut encoded = b"SHZ/PQ/PublicKey/v1\0".to_vec();
        encoded.extend_from_slice(&(SignatureSuite::Bip340MlDsa65 as u16).to_le_bytes());
        encoded.extend_from_slice(&self.bip340);
        encoded.extend_from_slice(&self.ml_dsa65);
        Ok(hash(&encoded))
    }
}

/// Wire convention: BIP340 signs SHA256 of the complete canonical message.
/// ML-DSA-65 signs the complete message with context `SHZ/HYBRID/V1`.
/// A raw BIP340 signer/verifier must receive that single SHA256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridSignature {
    pub bip340: Vec<u8>,
    pub ml_dsa65: Vec<u8>,
}

impl HybridSignature {
    pub fn validate_lengths(&self) -> Result<(), PqError> {
        if self.bip340.len() != BIP340_SIGNATURE_BYTES
            || self.ml_dsa65.len() != ML_DSA_65_SIGNATURE_BYTES
        {
            return Err(PqError::InvalidSignatureLength);
        }
        Ok(())
    }

    pub(crate) fn verify(&self, message: &[u8], key: &HybridPublicKey) -> Result<(), PqError> {
        self.validate_lengths()?;
        key.validate()?;
        let classical_key =
            SchnorrVerifyingKey::from_bytes(&key.bip340).map_err(|_| PqError::InvalidKey)?;
        let classical_sig = SchnorrSignature::try_from(self.bip340.as_slice())
            .map_err(|_| PqError::InvalidSignature("BIP340"))?;
        classical_key
            .verify(message, &classical_sig)
            .map_err(|_| PqError::InvalidSignature("BIP340"))?;
        let pq_key =
            mldsa65::PublicKey::from_bytes(&key.ml_dsa65).map_err(|_| PqError::InvalidKey)?;
        let pq_sig = mldsa65::DetachedSignature::from_bytes(&self.ml_dsa65)
            .map_err(|_| PqError::InvalidSignature("ML-DSA-65"))?;
        mldsa65::verify_detached_signature_ctx(&pq_sig, message, ML_DSA_CONTEXT, &pq_key)
            .map_err(|_| PqError::InvalidSignature("ML-DSA-65"))?;
        Ok(())
    }
}

/// Software key holder for experiments and off-chain service adapters.
///
/// Generated ML-DSA and BIP340 keys use independent OS randomness. Secret keys
/// deliberately lack `Debug`, `Clone`, serialization, or public export methods.
/// PQClean's upstream secret-key wrapper does not promise zeroization on drop.
pub struct HybridSigningKey {
    bip340: SchnorrSigningKey,
    ml_dsa65: mldsa65::SecretKey,
    public: HybridPublicKey,
}

impl HybridSigningKey {
    pub fn generate() -> Self {
        let bip340 = SchnorrSigningKey::random(&mut OsRng);
        let (pq_public, ml_dsa65) = mldsa65::keypair();
        let public = HybridPublicKey {
            bip340: bip340.verifying_key().to_bytes().into(),
            ml_dsa65: pq_public.as_bytes().to_vec(),
        };
        Self {
            bip340,
            ml_dsa65,
            public,
        }
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.public.clone()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<HybridSignature, PqError> {
        // k256's message-level trait hashes with SHA256 exactly once. Passing an
        // already hashed digest here would change the protocol to a double hash.
        let classical: SchnorrSignature = self
            .bip340
            .try_sign_with_rng(&mut OsRng, message)
            .map_err(|_| PqError::InvalidSignature("BIP340"))?;
        let pq = mldsa65::detached_sign_ctx(message, ML_DSA_CONTEXT, &self.ml_dsa65);
        Ok(HybridSignature {
            bip340: classical.to_bytes().to_vec(),
            ml_dsa65: pq.as_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_bip340_wire_interoperates_with_raw_signing_and_verification() {
        let key = HybridSigningKey::generate();
        let message = b"SHZ/PQ/AgentIntent/v1\0canonical transcript fixture";
        let digest = hash(message);
        let mut hybrid = key.sign(message).unwrap();
        let produced = SchnorrSignature::try_from(hybrid.bip340.as_slice()).unwrap();
        key.bip340
            .verifying_key()
            .verify_raw(&digest, &produced)
            .unwrap();
        assert!(
            key.bip340
                .verifying_key()
                .verify_raw(message, &produced)
                .is_err()
        );
        assert!(
            key.bip340
                .verifying_key()
                .verify_raw(&hash(&digest), &produced)
                .is_err()
        );

        // An external raw signer supplied the digest, with the same enrolled key.
        let raw = key.bip340.sign_raw(&digest, &[42; 32]).unwrap();
        hybrid.bip340 = raw.to_bytes().to_vec();
        hybrid.verify(message, &key.public_key()).unwrap();
    }
}
