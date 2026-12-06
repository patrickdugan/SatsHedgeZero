//! Application attestations after deterministic replay.
//!
//! The electorate is pinned by application configuration. Its weights must come
//! from a separately authenticated stake enrollment process. These attestations
//! neither replace native PureSign proofs nor release funds on Bitcoin.

use crate::protocol::{BitcoinAnchor, Hash, MAX_MEMBERS, Proposal, ProtocolError, Result, ZERO};
use serde::{Deserialize, Deserializer, Serialize};
use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, lift_x_even, tagged_hash};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeMember {
    /// Stable enrollment/bond identifier authenticated by the deployment.
    pub anchor: Hash,
    /// Separate BIP340 application validation key. Never a trader custody key.
    pub operator: Hash,
    pub weight: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Electorate {
    network: Hash,
    venue: Hash,
    domain: Hash,
    anchor: BitcoinAnchor,
    members: Vec<StakeMember>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElectorateWire {
    network: Hash,
    venue: Hash,
    domain: Hash,
    anchor: BitcoinAnchor,
    members: Vec<StakeMember>,
}

impl<'de> Deserialize<'de> for Electorate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = ElectorateWire::deserialize(deserializer)?;
        Self::new(raw.network, raw.venue, raw.domain, raw.anchor, raw.members)
            .map_err(serde::de::Error::custom)
    }
}

impl Electorate {
    pub fn new(
        network: Hash,
        venue: Hash,
        domain: Hash,
        anchor: BitcoinAnchor,
        mut members: Vec<StakeMember>,
    ) -> Result<Self> {
        members.sort_by_key(|member| member.anchor);
        let value = Self {
            network,
            venue,
            domain,
            anchor,
            members,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        if self.network == ZERO
            || self.venue == ZERO
            || self.domain == ZERO
            || self.anchor.block_hash == ZERO
        {
            return Err(ProtocolError::Electorate("context"));
        }
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return Err(ProtocolError::Electorate("member count"));
        }
        let mut anchors = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for member in &self.members {
            if member.anchor == ZERO || member.weight == 0 {
                return Err(ProtocolError::Electorate("empty anchor or weight"));
            }
            if !anchors.insert(member.anchor) || !keys.insert(member.operator) {
                return Err(ProtocolError::Electorate("duplicate anchor or operator"));
            }
            if lift_x_even(&member.operator).is_err() {
                return Err(ProtocolError::Electorate("invalid operator key"));
            }
        }
        self.total_weight()?;
        Ok(())
    }

    pub fn network(&self) -> Hash {
        self.network
    }
    pub fn venue(&self) -> Hash {
        self.venue
    }
    pub fn domain(&self) -> Hash {
        self.domain
    }
    pub fn anchor(&self) -> BitcoinAnchor {
        self.anchor
    }
    pub fn members(&self) -> &[StakeMember] {
        &self.members
    }
    pub fn member(&self, anchor: &Hash) -> Option<&StakeMember> {
        self.members
            .binary_search_by_key(anchor, |member| member.anchor)
            .ok()
            .map(|index| &self.members[index])
    }

    pub fn total_weight(&self) -> Result<u128> {
        self.members.iter().try_fold(0u128, |total, member| {
            total
                .checked_add(member.weight as u128)
                .ok_or(ProtocolError::Overflow)
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(140 + self.members.len() * 72);
        out.extend(self.network);
        out.extend(self.venue);
        out.extend(self.domain);
        out.extend(self.anchor.height.to_le_bytes());
        out.extend(self.anchor.block_hash);
        out.extend((self.members.len() as u32).to_le_bytes());
        for member in &self.members {
            out.extend(member.anchor);
            out.extend(member.operator);
            out.extend(member.weight.to_le_bytes());
        }
        Ok(out)
    }

    pub fn id(&self) -> Hash {
        // Constructors and Deserialize validate all fields, and mutation is private.
        tagged_hash(
            b"SHZ/CHAR/APPLICATION-ELECTORATE/V1",
            &self.canonical_bytes().expect("validated electorate"),
        )
    }

    pub fn validate_context(&self, proposal: &Proposal) -> Result<()> {
        self.validate()?;
        proposal.validate()?;
        let context = &proposal.context;
        if context.network != self.network
            || context.venue != self.venue
            || context.domain != self.domain
            || context.anchor != self.anchor
            || context.snapshot != self.id()
        {
            return Err(ProtocolError::Context("electorate"));
        }
        Ok(())
    }
}

/// Strict application rule. Upstream Char's pinned native implementation uses
/// an inclusive two-thirds rule; these checks deliberately remain distinct.
pub fn has_strict_quorum(signed_weight: u128, total_weight: u128) -> Result<bool> {
    if total_weight == 0 || signed_weight > total_weight {
        return Err(ProtocolError::Electorate("weight total"));
    }
    let signed = signed_weight
        .checked_mul(3)
        .ok_or(ProtocolError::Overflow)?;
    let total = total_weight.checked_mul(2).ok_or(ProtocolError::Overflow)?;
    Ok(signed > total)
}

pub fn application_vote_message(anchor: &Hash, proposal: &Hash) -> Hash {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend(anchor);
    bytes.extend(proposal);
    tagged_hash(b"SHZ/CHAR/APPLICATION-VOTE/V1", &bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationVote {
    pub anchor: Hash,
    pub signature: Bip340Signature,
}

impl ApplicationVote {
    /// Call only after the complete input was fetched and replayed locally.
    /// Crash-safe refusal to equivocate is the signer's durable responsibility.
    pub fn sign(anchor: Hash, proposal: &Proposal, secret: &Hash) -> Result<Self> {
        let message = application_vote_message(&anchor, &proposal.digest()?);
        let signature = bip340_sign(secret, &message).map_err(|_| ProtocolError::Signature)?;
        Ok(Self { anchor, signature })
    }

    pub fn verify(&self, proposal: &Proposal, electorate: &Electorate) -> Result<()> {
        electorate.validate_context(proposal)?;
        let member = electorate
            .member(&self.anchor)
            .ok_or(ProtocolError::UnknownSigner)?;
        bip340_verify(
            &member.operator,
            &application_vote_message(&self.anchor, &proposal.digest()?),
            &self.signature,
        )
        .map_err(|_| ProtocolError::Signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub proposal: Hash,
    pub votes: Vec<ApplicationVote>,
}

impl Certificate {
    pub fn new(proposal: Hash, votes: Vec<ApplicationVote>) -> Self {
        Self { proposal, votes }
    }

    pub fn digest(&self) -> Result<Hash> {
        if self.votes.len() > MAX_MEMBERS {
            return Err(ProtocolError::Bounds("votes"));
        }
        let mut sorted: Vec<_> = self.votes.iter().collect();
        sorted.sort_by_key(|vote| vote.anchor);
        let mut bytes = Vec::with_capacity(36 + sorted.len() * 96);
        bytes.extend(self.proposal);
        bytes.extend((sorted.len() as u32).to_le_bytes());
        for vote in sorted {
            bytes.extend(vote.anchor);
            bytes.extend(vote.signature.to_bytes());
        }
        Ok(tagged_hash(b"SHZ/CHAR/APPLICATION-CERTIFICATE/V1", &bytes))
    }
}

/// Cannot be deserialized or constructed through public fields.
#[derive(Debug, Clone)]
pub struct VerifiedCertificate {
    proposal: Proposal,
    certificate: Certificate,
    signed_weight: u128,
    total_weight: u128,
}

impl VerifiedCertificate {
    pub fn proposal(&self) -> &Proposal {
        &self.proposal
    }
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }
    pub fn digest(&self) -> Hash {
        self.certificate.proposal
    }
    pub fn signed_weight(&self) -> u128 {
        self.signed_weight
    }
    pub fn total_weight(&self) -> u128 {
        self.total_weight
    }
    pub fn signers(&self) -> impl Iterator<Item = &Hash> {
        self.certificate.votes.iter().map(|vote| &vote.anchor)
    }
}

pub fn verify_certificate(
    proposal: &Proposal,
    certificate: &Certificate,
    electorate: &Electorate,
) -> Result<VerifiedCertificate> {
    electorate.validate_context(proposal)?;
    let proposal_digest = proposal.digest()?;
    if certificate.proposal != proposal_digest {
        return Err(ProtocolError::Context("certificate digest"));
    }
    if certificate.votes.len() > electorate.members.len() {
        return Err(ProtocolError::Bounds("votes"));
    }
    let mut seen = BTreeSet::new();
    let mut signed_weight = 0u128;
    for vote in &certificate.votes {
        if !seen.insert(vote.anchor) {
            return Err(ProtocolError::Duplicate);
        }
        let member = electorate
            .member(&vote.anchor)
            .ok_or(ProtocolError::UnknownSigner)?;
        bip340_verify(
            &member.operator,
            &application_vote_message(&vote.anchor, &proposal_digest),
            &vote.signature,
        )
        .map_err(|_| ProtocolError::Signature)?;
        signed_weight = signed_weight
            .checked_add(member.weight as u128)
            .ok_or(ProtocolError::Overflow)?;
    }
    let total_weight = electorate.total_weight()?;
    if !has_strict_quorum(signed_weight, total_weight)? {
        return Err(ProtocolError::Quorum);
    }
    Ok(VerifiedCertificate {
        proposal: proposal.clone(),
        certificate: certificate.clone(),
        signed_weight,
        total_weight,
    })
}

/// Evidence of application equivocation. Its verification does not establish a
/// native PureSign slash condition and does not move a Bitcoin bond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationEquivocation {
    pub first: Proposal,
    pub second: Proposal,
    pub first_vote: ApplicationVote,
    pub second_vote: ApplicationVote,
}

impl ApplicationEquivocation {
    pub fn verify(&self, electorate: &Electorate) -> Result<Hash> {
        let a = &self.first.context;
        let b = &self.second.context;
        // Parent, config and output roots are voted values. Altering them does
        // not open a second signing slot for the same authenticated ballot.
        if (a.network, a.venue, a.domain, a.ballot, a.snapshot, a.anchor)
            != (b.network, b.venue, b.domain, b.ballot, b.snapshot, b.anchor)
            || self.first.digest()? == self.second.digest()?
            || self.first_vote.anchor != self.second_vote.anchor
        {
            return Err(ProtocolError::Context("equivocation"));
        }
        self.first_vote.verify(&self.first, electorate)?;
        self.second_vote.verify(&self.second, electorate)?;
        Ok(self.first_vote.anchor)
    }
}
