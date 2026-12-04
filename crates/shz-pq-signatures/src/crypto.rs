#[cfg(feature = "shrincs-reference")]
use crate::shrincs_draft::NativeShrincs;
use crate::{Algorithm, Error, Intent, Policy, PublicKey, Signature};
use k256::schnorr::{Signature as SchnorrSignature, SigningKey as SchnorrKey, VerifyingKey};
use rand_core::CryptoRngCore;
use zeroize::Zeroizing;

pub(crate) const CONTEXT: &[u8] = b"Lightninger authorization v1";

enum Secret {
    Bip340(SchnorrKey),
    Shake128s(Box<fips205::slh_dsa_shake_128s::PrivateKey>),
    Shake128f(Box<fips205::slh_dsa_shake_128f::PrivateKey>),
    Shake192s(Box<fips205::slh_dsa_shake_192s::PrivateKey>),
    Shake256s(Box<fips205::slh_dsa_shake_256s::PrivateKey>),
    #[cfg(feature = "lattice-comparison")]
    MlDsa44(Box<fips204::ml_dsa_44::PrivateKey>),
    #[cfg(feature = "lattice-comparison")]
    MlDsa65(Box<fips204::ml_dsa_65::PrivateKey>),
    #[cfg(feature = "shrincs-reference")]
    Shrincs(Box<Zeroizing<shrincs::SecretKey>>),
}

/// Holds an in-memory signing key. Callers supply their cryptographic entropy source.
pub struct SigningKey {
    public: PublicKey,
    secret: Secret,
}

impl SigningKey {
    /// Restore a SHRINCS seed for stateless signing. Recovering the compact path
    /// also requires the live signing state's two reservation journals.
    #[cfg(feature = "shrincs-reference")]
    pub fn restore_shrincs(
        epoch: u64,
        seed: &[u8; shrincs::params::SEED_SIZE],
        structure: crate::ShrincsStructure,
    ) -> Result<Self, Error> {
        let (secret, public) =
            NativeShrincs::keygen(seed, structure).ok_or(Error::KeyGeneration)?;
        Ok(Self {
            public: PublicKey::new(Algorithm::ShrincsSha256, epoch, &public)?,
            secret: Secret::Shrincs(Box::new(Zeroizing::new(secret))),
        })
    }

    #[cfg(feature = "shrincs-reference")]
    pub(crate) fn shrincs_secret(&self) -> Result<&shrincs::SecretKey, Error> {
        match &self.secret {
            Secret::Shrincs(key) => Ok(key),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Restore from FIPS 205's SK.seed, SK.prf and PK.seed in that order.
    /// Each component must have been generated with cryptographic entropy.
    pub fn restore_slh(algorithm: Algorithm, epoch: u64, seeds: &[u8]) -> Result<Self, Error> {
        let n = algorithm
            .slh_seed_part_bytes()
            .ok_or(Error::UnsupportedAlgorithm)?;
        if seeds.len() != 3 * n {
            return Err(Error::Malformed);
        }
        let (seed, rest) = seeds.split_at(n);
        let (prf, public_seed) = rest.split_at(n);
        macro_rules! restore {
            ($set:ident, $variant:ident, $size:literal) => {{
                let (public, secret) =
                    <fips205::$set::KG as fips205::traits::KeyGen>::keygen_from_seed::<$size>(
                        seed.try_into().map_err(|_| Error::Malformed)?,
                        prf.try_into().map_err(|_| Error::Malformed)?,
                        public_seed.try_into().map_err(|_| Error::Malformed)?,
                    );
                (
                    fips205::traits::SerDes::into_bytes(public).to_vec(),
                    Secret::$variant(Box::new(secret)),
                )
            }};
        }
        let (bytes, secret) = match algorithm {
            Algorithm::SlhDsaShake128s => restore!(slh_dsa_shake_128s, Shake128s, 16),
            Algorithm::SlhDsaShake128f => restore!(slh_dsa_shake_128f, Shake128f, 16),
            Algorithm::SlhDsaShake192s => restore!(slh_dsa_shake_192s, Shake192s, 24),
            Algorithm::SlhDsaShake256s => restore!(slh_dsa_shake_256s, Shake256s, 32),
            _ => return Err(Error::UnsupportedAlgorithm),
        };
        Ok(Self {
            public: PublicKey::new(algorithm, epoch, &bytes)?,
            secret,
        })
    }

    pub fn generate(
        algorithm: Algorithm,
        epoch: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, Error> {
        algorithm.require_available()?;
        macro_rules! generate {
            ($backend:ident, $set:ident, $variant:ident) => {{
                let (public, secret) =
                    <$backend::$set::KG as $backend::traits::KeyGen>::try_keygen_with_rng(rng)
                        .map_err(|_| Error::KeyGeneration)?;
                (
                    $backend::traits::SerDes::into_bytes(public).to_vec(),
                    Secret::$variant(Box::new(secret)),
                )
            }};
        }
        let (bytes, secret) = match algorithm {
            Algorithm::ShrimpsHashsig => return Err(Error::UnsupportedAlgorithm),
            #[cfg(feature = "shrincs-reference")]
            Algorithm::ShrincsSha256 => {
                let mut seed = Zeroizing::new([0u8; shrincs::params::SEED_SIZE]);
                rng.try_fill_bytes(seed.as_mut())
                    .map_err(|_| Error::KeyGeneration)?;
                return Self::restore_shrincs(epoch, &seed, crate::ShrincsStructure::unbalanced(0));
            }
            #[cfg(not(feature = "shrincs-reference"))]
            Algorithm::ShrincsSha256 => return Err(Error::UnsupportedAlgorithm),
            Algorithm::Bip340 => {
                let mut entropy = Zeroizing::new([0u8; 32]);
                rng.try_fill_bytes(&mut *entropy)
                    .map_err(|_| Error::KeyGeneration)?;
                let key = SchnorrKey::from_bytes(&*entropy).map_err(|_| Error::KeyGeneration)?;
                (key.verifying_key().to_bytes().to_vec(), Secret::Bip340(key))
            }
            Algorithm::SlhDsaShake128s => generate!(fips205, slh_dsa_shake_128s, Shake128s),
            Algorithm::SlhDsaShake128f => generate!(fips205, slh_dsa_shake_128f, Shake128f),
            Algorithm::SlhDsaShake192s => generate!(fips205, slh_dsa_shake_192s, Shake192s),
            Algorithm::SlhDsaShake256s => generate!(fips205, slh_dsa_shake_256s, Shake256s),
            #[cfg(feature = "lattice-comparison")]
            Algorithm::MlDsa44 => generate!(fips204, ml_dsa_44, MlDsa44),
            #[cfg(feature = "lattice-comparison")]
            Algorithm::MlDsa65 => generate!(fips204, ml_dsa_65, MlDsa65),
            #[cfg(not(feature = "lattice-comparison"))]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 => return Err(Error::UnsupportedAlgorithm),
        };
        let public = PublicKey::new(algorithm, epoch, &bytes)?;
        Ok(Self { public, secret })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(
        &self,
        policy: &Policy,
        intent: &Intent<'_>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Signature, Error> {
        let message = self.signing_message(policy, intent)?;
        macro_rules! sign {
            ($backend:ident, $secret:expr $(, $hedged:expr)?) => {
                $backend::traits::Signer::try_sign_with_rng(
                    $secret.as_ref(), rng, &message, CONTEXT $(, $hedged)?
                ).map_err(|_| Error::Signing)?.to_vec()
            };
        }
        let bytes = match &self.secret {
            Secret::Bip340(key) => {
                let mut entropy = Zeroizing::new([0u8; 32]);
                rng.try_fill_bytes(&mut *entropy)
                    .map_err(|_| Error::Signing)?;
                key.sign_raw(&message, &entropy)
                    .map_err(|_| Error::Signing)?
                    .to_bytes()
                    .to_vec()
            }
            Secret::Shake128s(key) => sign!(fips205, key, true),
            Secret::Shake128f(key) => sign!(fips205, key, true),
            Secret::Shake192s(key) => sign!(fips205, key, true),
            Secret::Shake256s(key) => sign!(fips205, key, true),
            #[cfg(feature = "lattice-comparison")]
            Secret::MlDsa44(key) => sign!(fips204, key),
            #[cfg(feature = "lattice-comparison")]
            Secret::MlDsa65(key) => sign!(fips204, key),
            #[cfg(feature = "shrincs-reference")]
            Secret::Shrincs(key) => shrincs_signature(key, &message, None, rng)?,
        };
        Ok(Signature {
            algorithm: self.public.algorithm,
            epoch: self.public.epoch,
            bytes,
        })
    }

    pub(crate) fn signing_message(
        &self,
        policy: &Policy,
        intent: &Intent<'_>,
    ) -> Result<Vec<u8>, Error> {
        if self.public.epoch != policy.epoch {
            return Err(Error::Epoch);
        }
        if !policy.keys.contains(&self.public) {
            return Err(Error::Policy);
        }
        policy.message(intent)
    }
}

#[cfg(feature = "shrincs-reference")]
pub(crate) fn shrincs_signature(
    secret: &shrincs::SecretKey,
    message: &[u8],
    counter: Option<u64>,
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, Error> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    let randomness = if counter.is_none() {
        rng.try_fill_bytes(entropy.as_mut())
            .map_err(|_| Error::Signing)?;
        Some(entropy.as_slice())
    } else {
        None
    };
    NativeShrincs::sign(message, CONTEXT, secret, counter, randomness).ok_or(Error::Signing)
}

pub(crate) fn validate_key(algorithm: Algorithm, key: &[u8]) -> Result<(), Error> {
    if algorithm == Algorithm::Bip340 {
        VerifyingKey::from_bytes(key).map_err(|_| Error::Malformed)?;
    }
    Ok(())
}

pub(crate) fn verify(key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    macro_rules! verify {
        ($backend:ident, $set:ident) => {{
            let public = <$backend::$set::PublicKey as $backend::traits::SerDes>::try_from_bytes(
                key.bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Malformed)?,
            )
            .map_err(|_| Error::Malformed)?;
            $backend::traits::Verifier::verify(
                &public,
                message,
                signature.try_into().map_err(|_| Error::Malformed)?,
                CONTEXT,
            )
            .then_some(())
            .ok_or(Error::BadSignature)
        }};
    }
    match key.algorithm {
        Algorithm::ShrimpsHashsig => Err(Error::UnsupportedAlgorithm),
        Algorithm::Bip340 => {
            let public = VerifyingKey::from_bytes(&key.bytes).map_err(|_| Error::Malformed)?;
            let signature = SchnorrSignature::try_from(signature).map_err(|_| Error::Malformed)?;
            public
                .verify_raw(message, &signature)
                .map_err(|_| Error::BadSignature)
        }
        Algorithm::SlhDsaShake128s => verify!(fips205, slh_dsa_shake_128s),
        Algorithm::SlhDsaShake128f => verify!(fips205, slh_dsa_shake_128f),
        Algorithm::SlhDsaShake192s => verify!(fips205, slh_dsa_shake_192s),
        Algorithm::SlhDsaShake256s => verify!(fips205, slh_dsa_shake_256s),
        #[cfg(feature = "lattice-comparison")]
        Algorithm::MlDsa44 => verify!(fips204, ml_dsa_44),
        #[cfg(feature = "lattice-comparison")]
        Algorithm::MlDsa65 => verify!(fips204, ml_dsa_65),
        #[cfg(not(feature = "lattice-comparison"))]
        Algorithm::MlDsa44 | Algorithm::MlDsa65 => Err(Error::UnsupportedAlgorithm),
        #[cfg(feature = "shrincs-reference")]
        Algorithm::ShrincsSha256 => {
            let public = key
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?;
            NativeShrincs::verify(message, signature, CONTEXT, public)
                .then_some(())
                .ok_or(Error::BadSignature)
        }
        #[cfg(not(feature = "shrincs-reference"))]
        Algorithm::ShrincsSha256 => Err(Error::UnsupportedAlgorithm),
    }
}
