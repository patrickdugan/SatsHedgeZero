//! Off-chain approval, proof and exit policy. These checks do not extend Bitcoin Script.

use fips205::{
    slh_dsa_shake_128f::PublicKey,
    traits::{SerDes, Verifier},
};
use shz_dlc::tagged_hash;
use std::collections::BTreeSet;

use super::{Error, Hash};

pub const MEMBERS: usize = 5;
pub const THRESHOLD: usize = 3;
pub const APPROVAL_CONTEXT: &[u8] = b"SHZ PQSB02 reserve approval v1";

pub trait ProofVerifier {
    /// Verifies the exact settlement statement under one independently pinned proof policy.
    fn verify(&self, statement: &Hash, proof: &[u8]) -> Result<(), Error>;
}

pub struct Member {
    pub operator: Hash,
    pub public_key: [u8; 32],
}

pub struct Roster {
    deployment: Hash,
    epoch: u64,
    id: Hash,
    keys: [PublicKey; MEMBERS],
}

pub struct Approval {
    /// Canonical zero-based member index.
    pub member: u8,
    pub signature: Vec<u8>,
}

impl Roster {
    pub fn pin(
        deployment: Hash,
        epoch: u64,
        custody_operator: Hash,
        members: [Member; MEMBERS],
    ) -> Result<Self, Error> {
        let mut operators = BTreeSet::from([[0; 32], custody_operator]);
        let mut public = BTreeSet::from([[0; 32]]);
        let mut bytes = Vec::new();
        bytes.extend(deployment);
        bytes.extend(epoch.to_be_bytes());
        bytes.extend(custody_operator);
        if deployment == [0; 32] || custody_operator == [0; 32] || epoch == 0 {
            return Err(Error::Authorization);
        }
        for member in &members {
            if !operators.insert(member.operator) || !public.insert(member.public_key) {
                return Err(Error::Authorization);
            }
            bytes.extend(member.operator);
            bytes.extend(member.public_key);
        }
        let keys = members.map(|member| PublicKey::try_from_bytes(member.public_key));
        let [Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)] = keys else {
            return Err(Error::Authorization);
        };
        Ok(Self {
            deployment,
            epoch,
            id: tagged_hash(b"SHZ/PQSB02/roster/v1", &bytes),
            keys: [a, b, c, d, e],
        })
    }

    pub fn approval_message(&self, member: u8, digest: &Hash) -> [u8; 65] {
        let mut message = [0; 65];
        message[..32].copy_from_slice(&self.id);
        message[32] = member;
        message[33..].copy_from_slice(digest);
        message
    }

    pub(super) fn verify(
        &self,
        deployment: Hash,
        epoch: u64,
        digest: &Hash,
        votes: &[Approval],
    ) -> Result<(), Error> {
        if deployment != self.deployment
            || epoch != self.epoch
            || !(THRESHOLD..=MEMBERS).contains(&votes.len())
            || votes.windows(2).any(|w| w[0].member >= w[1].member)
        {
            return Err(Error::Authorization);
        }
        for vote in votes {
            let key = self
                .keys
                .get(usize::from(vote.member))
                .ok_or(Error::Authorization)?;
            let signature = vote
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| Error::Authorization)?;
            if !key.verify(
                &self.approval_message(vote.member, digest),
                signature,
                APPROVAL_CONTEXT,
            ) {
                return Err(Error::Authorization);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::{
        slh_dsa_shake_128f::KG,
        traits::{KeyGen, Signer},
    };
    use rand_core::OsRng;

    #[test]
    fn receipt_requires_distinct_members_on_the_exact_statement() {
        let keys = [11, 21, 31, 41, 51]
            .map(|seed| KG::keygen_from_seed::<16>(&[seed; 16], &[seed + 1; 16], &[seed + 2; 16]));
        let members = || {
            std::array::from_fn(|i| Member {
                operator: [i as u8 + 1; 32],
                public_key: keys[i].0.clone().into_bytes(),
            })
        };
        assert!(Roster::pin([7; 32], 8, [1; 32], members()).is_err());
        let roster = Roster::pin([7; 32], 8, [6; 32], members()).unwrap();
        let digest = [9; 32];
        let mut votes = [0, 2, 4].map(|member| Approval {
            member,
            signature: keys[usize::from(member)]
                .1
                .try_sign_with_rng(
                    &mut OsRng,
                    &roster.approval_message(member, &digest),
                    APPROVAL_CONTEXT,
                    true,
                )
                .unwrap()
                .to_vec(),
        });
        roster.verify([7; 32], 8, &digest, &votes).unwrap();
        assert!(roster.verify([7; 32], 8, &digest, &votes[..2]).is_err());
        assert!(roster.verify([7; 32], 9, &digest, &votes).is_err());
        assert!(roster.verify([7; 32], 8, &[10; 32], &votes).is_err());
        votes[1].member = 0;
        assert!(roster.verify([7; 32], 8, &digest, &votes).is_err());
        votes[1].member = 1;
        assert!(roster.verify([7; 32], 8, &digest, &votes).is_err());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Path {
    Cooperative,
    Liquidation,
    Unilateral,
    Refund,
    ChannelClose,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    OnDemandReserve,
    ExistingIndependentExit,
}

/// Arbitration inputs come from authenticated contract state. A boolean here records the
/// result of an external verification, and does not prove its cryptographic statement.
#[derive(Clone, Copy, Default)]
pub struct VerifiedFacts {
    pub bilateral_consent: bool,
    pub oracle_final: bool,
    pub liquidation_valid: bool,
    pub independent_exit_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Contract {
    revision: u64,
    maturity: u32,
    refund: u32,
    terminal: bool,
}

impl Contract {
    pub fn open(revision: u64, maturity: u32, refund: u32) -> Result<Self, Error> {
        if revision == 0 || maturity == 0 || maturity >= refund {
            return Err(Error::Settlement);
        }
        Ok(Self {
            revision,
            maturity,
            refund,
            terminal: false,
        })
    }

    pub fn advance(
        &mut self,
        current: u64,
        successor: u64,
        replacement_exit_verified: bool,
    ) -> Result<(), Error> {
        if self.terminal
            || current != self.revision
            || current.checked_add(1) != Some(successor)
            || !replacement_exit_verified
        {
            return Err(Error::Settlement);
        }
        self.revision = successor;
        Ok(())
    }

    pub fn resolve(
        &mut self,
        revision: u64,
        height: u32,
        path: Path,
        facts: VerifiedFacts,
    ) -> Result<Route, Error> {
        if self.terminal || revision != self.revision {
            return Err(Error::Settlement);
        }
        let live = height < self.refund;
        let settled = height >= self.maturity && facts.oracle_final;
        let route = match path {
            Path::Cooperative if live && settled && facts.bilateral_consent => {
                Route::OnDemandReserve
            }
            Path::Liquidation
                if live
                    && facts.oracle_final
                    && facts.liquidation_valid
                    && facts.bilateral_consent =>
            {
                Route::OnDemandReserve
            }
            Path::Unilateral if settled && facts.independent_exit_available => {
                Route::ExistingIndependentExit
            }
            Path::Refund if !live && facts.independent_exit_available => {
                Route::ExistingIndependentExit
            }
            Path::ChannelClose if live && facts.bilateral_consent => Route::OnDemandReserve,
            Path::ChannelClose if facts.independent_exit_available => {
                Route::ExistingIndependentExit
            }
            _ => return Err(Error::Authorization),
        };
        self.terminal = true;
        Ok(route)
    }
}
