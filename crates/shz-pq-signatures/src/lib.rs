//! Authorization primitives. The receiver owns the policy and the exact intent.
//! Applications must consume a request identifier atomically with its effects.
#![forbid(unsafe_code)]

mod crypto;
#[cfg(feature = "shrincs-reference")]
mod shrincs_draft;
#[cfg(feature = "shrincs-reference")]
mod shrincs_state;

pub use crypto::SigningKey;
#[cfg(feature = "shrincs-reference")]
pub use shrincs::Structure as ShrincsStructure;
#[cfg(feature = "shrincs-reference")]
pub use shrincs_state::{ManagedShrincs, ShrincsStateError};

const VERSION: u8 = 1;
const KEY_MAGIC: &[u8] = b"SHZK";
const ENVELOPE_MAGIC: &[u8] = b"SHZS";
const INTENT_DOMAIN: &[u8] = b"Lightninger authorization v1\0";
const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_ALGORITHMS: usize = if cfg!(feature = "shrincs-reference") {
    8
} else {
    7
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Algorithm {
    Bip340 = 1,
    SlhDsaShake128s = 0x10,
    SlhDsaShake128f = 0x11,
    SlhDsaShake192s = 0x12,
    SlhDsaShake256s = 0x13,
    MlDsa44 = 0x20,
    MlDsa65 = 0x21,
    ShrincsSha256 = 0x30,
}

impl Algorithm {
    /// The FIPS 205 parameter `n`, for the supported SLH-DSA profiles.
    pub const fn slh_seed_part_bytes(self) -> Option<usize> {
        match self {
            Self::SlhDsaShake128s | Self::SlhDsaShake128f => Some(16),
            Self::SlhDsaShake192s => Some(24),
            Self::SlhDsaShake256s => Some(32),
            _ => None,
        }
    }

    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::Bip340 | Self::SlhDsaShake128s | Self::SlhDsaShake128f => 32,
            Self::SlhDsaShake192s | Self::ShrincsSha256 => 48,
            Self::SlhDsaShake256s => 64,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
        }
    }

    /// Fixed signature size, or the stateless maximum for the variable-length SHRINCS profile.
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::Bip340 => 64,
            Self::SlhDsaShake128s => 7856,
            Self::SlhDsaShake128f => 17088,
            Self::SlhDsaShake192s => 16224,
            Self::SlhDsaShake256s => 29792,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::ShrincsSha256 => 5777,
        }
    }

    fn require_available(self) -> Result<(), Error> {
        if matches!(self, Self::MlDsa44 | Self::MlDsa65) && !cfg!(feature = "lattice-comparison") {
            return Err(Error::UnsupportedAlgorithm);
        }
        if self == Self::ShrincsSha256 && !cfg!(feature = "shrincs-reference") {
            return Err(Error::UnsupportedAlgorithm);
        }
        Ok(())
    }
}

impl TryFrom<u8> for Algorithm {
    type Error = Error;

    fn try_from(id: u8) -> Result<Self, Error> {
        let algorithm = match id {
            1 => Self::Bip340,
            0x10 => Self::SlhDsaShake128s,
            0x11 => Self::SlhDsaShake128f,
            0x12 => Self::SlhDsaShake192s,
            0x13 => Self::SlhDsaShake256s,
            0x20 => Self::MlDsa44,
            0x21 => Self::MlDsa65,
            0x30 => Self::ShrincsSha256,
            _ => return Err(Error::UnsupportedAlgorithm),
        };
        algorithm.require_available()?;
        Ok(algorithm)
    }
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("unsupported authorization algorithm")]
    UnsupportedAlgorithm,
    #[error("malformed authorization wire encoding")]
    Malformed,
    #[error("authorization payload too large")]
    PayloadTooLarge,
    #[error("authorization policy or signer set mismatch")]
    Policy,
    #[error("authorization uses the wrong key epoch")]
    Epoch,
    #[error("signature rejected")]
    BadSignature,
    #[error("key generation failed")]
    KeyGeneration,
    #[error("signing failed")]
    Signing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    algorithm: Algorithm,
    epoch: u64,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(algorithm: Algorithm, epoch: u64, bytes: &[u8]) -> Result<Self, Error> {
        algorithm.require_available()?;
        if bytes.len() != algorithm.public_key_bytes() {
            return Err(Error::Malformed);
        }
        crypto::validate_key(algorithm, bytes)?;
        Ok(Self {
            algorithm,
            epoch,
            bytes: bytes.to_vec(),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(KEY_MAGIC, self.epoch);
        out.push(self.algorithm as u8);
        out.extend_from_slice(&self.bytes);
        out
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let (epoch, rest) = read_header(KEY_MAGIC, encoded)?;
        let (&id, key) = rest.split_first().ok_or(Error::Malformed)?;
        Self::new(Algorithm::try_from(id)?, epoch, key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Action {
    TradeIntent = 1,
    CancelIntent = 2,
    BatchApproval = 3,
    ChannelAcknowledgement = 4,
    WalletLink = 5,
    OracleMark = 6,
    OracleAttestation = 7,
    OracleCommitment = 8,
}

/// A receiver-provided deployment identifier, principal, request and canonical payload.
#[derive(Clone, Copy)]
pub struct Intent<'a> {
    pub deployment: [u8; 32],
    pub principal: [u8; 32],
    pub request_id: [u8; 32],
    pub action: Action,
    pub payload: &'a [u8],
}

/// An AND policy over the receiver's exact configured key set for one epoch.
/// A one-key policy therefore has no automatic compatibility fallback.
pub struct Policy {
    epoch: u64,
    keys: Vec<PublicKey>,
}

impl Policy {
    pub fn all(epoch: u64, mut keys: Vec<PublicKey>) -> Result<Self, Error> {
        if keys.is_empty() || keys.len() > MAX_ALGORITHMS {
            return Err(Error::Policy);
        }
        if keys.iter().any(|key| key.epoch != epoch) {
            return Err(Error::Epoch);
        }
        keys.sort_by_key(|key| key.algorithm);
        if keys
            .windows(2)
            .any(|pair| pair[0].algorithm == pair[1].algorithm)
        {
            return Err(Error::Policy);
        }
        Ok(Self { epoch, keys })
    }

    fn message(&self, intent: &Intent<'_>) -> Result<Vec<u8>, Error> {
        if intent.payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge);
        }
        let mut bytes = INTENT_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.push(self.keys.len() as u8);
        for key in &self.keys {
            bytes.push(key.algorithm as u8);
            bytes.extend_from_slice(&key.bytes);
        }
        bytes.extend_from_slice(&intent.deployment);
        bytes.extend_from_slice(&intent.principal);
        bytes.push(intent.action as u8);
        bytes.extend_from_slice(&intent.request_id);
        bytes.extend_from_slice(&(intent.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(intent.payload);
        Ok(bytes)
    }

    pub fn verify(&self, intent: &Intent<'_>, envelope: &Envelope) -> Result<(), Error> {
        if envelope.epoch != self.epoch {
            return Err(Error::Epoch);
        }
        if !self
            .keys
            .iter()
            .map(|key| key.algorithm)
            .eq(envelope.signatures.iter().map(|sig| sig.algorithm))
        {
            return Err(Error::Policy);
        }
        let message = self.message(intent)?;
        for (key, signature) in self.keys.iter().zip(&envelope.signatures) {
            crypto::verify(key, &message, &signature.bytes)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Signature {
    algorithm: Algorithm,
    epoch: u64,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

pub struct Envelope {
    epoch: u64,
    signatures: Vec<Signature>,
}

impl Envelope {
    pub fn assemble(epoch: u64, mut signatures: Vec<Signature>) -> Result<Self, Error> {
        if signatures.iter().any(|sig| sig.epoch != epoch) {
            return Err(Error::Epoch);
        }
        signatures.sort_by_key(|sig| sig.algorithm);
        Self::canonical(epoch, signatures)
    }

    fn canonical(epoch: u64, signatures: Vec<Signature>) -> Result<Self, Error> {
        if signatures.is_empty()
            || signatures.len() > MAX_ALGORITHMS
            || signatures
                .windows(2)
                .any(|pair| pair[0].algorithm >= pair[1].algorithm)
        {
            return Err(Error::Malformed);
        }
        Ok(Self { epoch, signatures })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = header(ENVELOPE_MAGIC, self.epoch);
        bytes.push(self.signatures.len() as u8);
        for signature in &self.signatures {
            bytes.push(signature.algorithm as u8);
            #[cfg(feature = "shrincs-reference")]
            if signature.algorithm == Algorithm::ShrincsSha256 {
                bytes.extend_from_slice(&(signature.bytes.len() as u16).to_be_bytes());
            }
            bytes.extend_from_slice(&signature.bytes);
        }
        bytes
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let (epoch, body) = read_header(ENVELOPE_MAGIC, encoded)?;
        let (&count, mut rest) = body.split_first().ok_or(Error::Malformed)?;
        if !(1..=MAX_ALGORITHMS).contains(&usize::from(count)) {
            return Err(Error::Malformed);
        }
        let mut signatures = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (&id, bytes) = rest.split_first().ok_or(Error::Malformed)?;
            let algorithm = Algorithm::try_from(id)?;
            let (signature, remaining) = decode_signature(algorithm, bytes)?;
            signatures.push(Signature {
                algorithm,
                epoch,
                bytes: signature.to_vec(),
            });
            rest = remaining;
        }
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Self::canonical(epoch, signatures)
    }
}

fn decode_signature(algorithm: Algorithm, bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if algorithm == Algorithm::ShrincsSha256 {
        #[cfg(feature = "shrincs-reference")]
        return shrincs_draft::split_signature(bytes);
        #[cfg(not(feature = "shrincs-reference"))]
        return Err(Error::UnsupportedAlgorithm);
    }
    bytes
        .split_at_checked(algorithm.signature_bytes())
        .ok_or(Error::Malformed)
}

fn header(magic: &[u8], epoch: u64) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.push(VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

fn read_header<'a>(magic: &[u8], encoded: &'a [u8]) -> Result<(u64, &'a [u8]), Error> {
    let body = encoded.strip_prefix(magic).ok_or(Error::Malformed)?;
    let (&version, body) = body.split_first().ok_or(Error::Malformed)?;
    if version != VERSION {
        return Err(Error::Malformed);
    }
    let (epoch, rest) = body.split_at_checked(8).ok_or(Error::Malformed)?;
    Ok((u64::from_be_bytes(epoch.try_into().unwrap()), rest))
}
