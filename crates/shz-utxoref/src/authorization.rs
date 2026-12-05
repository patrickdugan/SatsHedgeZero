//! Settlement authorization capabilities and receiver-selected verification.

use k256::{
    ecdsa::{self, signature::hazmat::PrehashVerifier},
    schnorr,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Schnorr,
    Ecdsa,
    PqsbSegwit,
    PqsbLegacy,
    Hybrid,
    NativePq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relay {
    StandardProfile,
    Nonstandard,
    DependsOnBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeAdjustment {
    NewSignature,
    FixedParentChildPays,
    DependsOnBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Individual,
    IndependentApprovals,
    CryptographicThreshold,
    DependsOnBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningLatency {
    OrdinarySignature,
    BoundedRandomSearch,
    DependsOnBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// None means a composite or future backend must supply its own answer.
    pub single_use: Option<bool>,
    pub control: Control,
    pub template_bound: bool,
    pub conditional_settlement: bool,
    pub fee_adjustment: FeeAdjustment,
    pub relay: Relay,
    pub signing_latency: SigningLatency,
    /// A measured profile may override this with its complete input weight.
    pub input_weight_upper_bound: Option<u64>,
}

impl Scheme {
    /// Capabilities of the implemented profiles, with no inference from a scheme name.
    pub fn capabilities(self) -> Capabilities {
        let classical = matches!(self, Self::Schnorr | Self::Ecdsa);
        match self {
            Self::Schnorr | Self::Ecdsa | Self::PqsbSegwit | Self::PqsbLegacy => Capabilities {
                single_use: Some(!classical),
                control: Control::Individual,
                template_bound: true,
                conditional_settlement: false,
                fee_adjustment: if classical {
                    FeeAdjustment::NewSignature
                } else {
                    FeeAdjustment::FixedParentChildPays
                },
                relay: if self == Self::PqsbLegacy {
                    Relay::Nonstandard
                } else {
                    Relay::StandardProfile
                },
                signing_latency: if classical {
                    SigningLatency::OrdinarySignature
                } else {
                    SigningLatency::BoundedRandomSearch
                },
                input_weight_upper_bound: None,
            },
            Self::Hybrid | Self::NativePq => Capabilities {
                single_use: None,
                control: if self == Self::Hybrid {
                    Control::IndependentApprovals
                } else {
                    Control::DependsOnBackend
                },
                template_bound: false,
                conditional_settlement: false,
                fee_adjustment: FeeAdjustment::DependsOnBackend,
                relay: Relay::DependsOnBackend,
                signing_latency: SigningLatency::DependsOnBackend,
                input_weight_upper_bound: None,
            },
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("authorization backend or evidence type differs from receiver policy")]
    Policy,
    #[error("invalid authorization signature or script")]
    Rejected,
}

/// The application constructs this from its accepted transaction and pinned context.
#[derive(Clone, Copy)]
pub struct Challenge<'a> {
    pub digest: &'a [u8; 32],
    pub artifact: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
pub enum Evidence<'a> {
    Signature(&'a [u8]),
    Bitcoin,
    And(&'a Evidence<'a>, &'a Evidence<'a>),
}

pub trait Verifier {
    fn scheme(&self) -> Scheme;
    fn capabilities(&self) -> Capabilities {
        self.scheme().capabilities()
    }
    fn verify(&self, challenge: Challenge<'_>, evidence: Evidence<'_>) -> Result<(), Error>;
}

pub struct Schnorr(pub schnorr::VerifyingKey);

impl Verifier for Schnorr {
    fn scheme(&self) -> Scheme {
        Scheme::Schnorr
    }

    fn verify(&self, challenge: Challenge<'_>, evidence: Evidence<'_>) -> Result<(), Error> {
        let Evidence::Signature(signature) = evidence else {
            return Err(Error::Policy);
        };
        let signature = schnorr::Signature::try_from(signature).map_err(|_| Error::Rejected)?;
        self.0
            .verify_raw(challenge.digest, &signature)
            .map_err(|_| Error::Rejected)
    }
}

pub struct Ecdsa(pub ecdsa::VerifyingKey);

impl Verifier for Ecdsa {
    fn scheme(&self) -> Scheme {
        Scheme::Ecdsa
    }

    fn verify(&self, challenge: Challenge<'_>, evidence: Evidence<'_>) -> Result<(), Error> {
        let Evidence::Signature(signature) = evidence else {
            return Err(Error::Policy);
        };
        let signature = ecdsa::Signature::from_der(signature).map_err(|_| Error::Rejected)?;
        if signature.normalize_s().is_some() {
            return Err(Error::Rejected);
        }
        self.0
            .verify_prehash(challenge.digest, &signature)
            .map_err(|_| Error::Rejected)
    }
}

/// This is an application AND policy. An on-chain AND needs enforcement in Script.
pub struct Hybrid<'a>(pub &'a dyn Verifier, pub &'a dyn Verifier);

impl Verifier for Hybrid<'_> {
    fn scheme(&self) -> Scheme {
        Scheme::Hybrid
    }

    fn verify(&self, challenge: Challenge<'_>, evidence: Evidence<'_>) -> Result<(), Error> {
        let Evidence::And(left, right) = evidence else {
            return Err(Error::Policy);
        };
        if !matches!(self.0.scheme(), Scheme::Schnorr | Scheme::Ecdsa)
            || !matches!(
                self.1.scheme(),
                Scheme::PqsbSegwit | Scheme::PqsbLegacy | Scheme::NativePq
            )
        {
            return Err(Error::Policy);
        }
        self.0.verify(challenge, *left)?;
        self.1.verify(challenge, *right)
    }
}
