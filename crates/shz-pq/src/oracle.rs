//! Independent hybrid signatures from an enrolled three-of-five committee.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    HybridPublicKey, HybridSignature, HybridSigningKey, PROTOCOL_VERSION, PqError, SignatureSuite,
    check_interval, check_time, hash, require_version,
};

pub const ORACLE_MEMBERS: usize = 5;
pub const ORACLE_THRESHOLD: usize = 3;
const STATEMENT_DOMAIN: &[u8] = b"SHZ/PQ/OracleStatement/v1\0";
const VOTE_DOMAIN: &[u8] = b"SHZ/PQ/OracleVote/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleMember {
    pub signer_id: [u8; 32],
    pub public_key: HybridPublicKey,
}

/// Constructed from trusted enrollment data; wire messages cannot replace it.
/// Component key reuse is rejected independently for BIP340 and ML-DSA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OraclePolicy {
    chain_id: [u8; 32],
    deployment_id: [u8; 32],
    epoch: u64,
    members: Vec<OracleMember>,
    policy_hash: [u8; 32],
}

impl OraclePolicy {
    pub fn new(
        chain_id: [u8; 32],
        deployment_id: [u8; 32],
        epoch: u64,
        mut members: Vec<OracleMember>,
    ) -> Result<Self, PqError> {
        if members.len() != ORACLE_MEMBERS {
            return Err(PqError::CommitteeSize);
        }
        let mut ids = BTreeSet::new();
        let mut classical_keys = BTreeSet::new();
        let mut pq_keys = BTreeSet::new();
        for member in &members {
            member.public_key.validate()?;
            if !ids.insert(member.signer_id)
                || !classical_keys.insert(member.public_key.bip340)
                || !pq_keys.insert(member.public_key.ml_dsa65.clone())
            {
                return Err(PqError::DuplicateMemberOrKey);
            }
        }
        members.sort_by_key(|member| member.signer_id);
        let mut encoded = b"SHZ/PQ/OraclePolicy/v1\0".to_vec();
        encoded.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        encoded.extend_from_slice(&(SignatureSuite::Bip340MlDsa65 as u16).to_le_bytes());
        encoded.extend_from_slice(&chain_id);
        encoded.extend_from_slice(&deployment_id);
        encoded.extend_from_slice(&epoch.to_le_bytes());
        encoded.extend_from_slice(&(ORACLE_MEMBERS as u16).to_le_bytes());
        encoded.extend_from_slice(&(ORACLE_THRESHOLD as u16).to_le_bytes());
        for member in &members {
            encoded.extend_from_slice(&member.signer_id);
            encoded.extend_from_slice(&member.public_key.fingerprint()?);
        }
        let policy_hash = hash(&encoded);
        Ok(Self {
            chain_id,
            deployment_id,
            epoch,
            members,
            policy_hash,
        })
    }

    pub fn chain_id(&self) -> [u8; 32] {
        self.chain_id
    }
    pub fn deployment_id(&self) -> [u8; 32] {
        self.deployment_id
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn policy_hash(&self) -> [u8; 32] {
        self.policy_hash
    }
    pub fn members(&self) -> &[OracleMember] {
        &self.members
    }
    pub fn signer_ids(&self) -> Vec<[u8; 32]> {
        self.members.iter().map(|member| member.signer_id).collect()
    }

    fn member(&self, signer_id: &[u8; 32]) -> Result<&OracleMember, PqError> {
        self.members
            .iter()
            .find(|member| &member.signer_id == signer_id)
            .ok_or(PqError::UntrustedSigner)
    }

    fn check_statement(&self, statement: &OracleStatement) -> Result<(), PqError> {
        statement.canonical_bytes()?;
        for (equal, field) in [
            (statement.chain_id == self.chain_id, "chain"),
            (statement.deployment_id == self.deployment_id, "deployment"),
            (statement.epoch == self.epoch, "epoch"),
            (statement.policy_hash == self.policy_hash, "oracle policy"),
        ] {
            if !equal {
                return Err(PqError::ContextMismatch(field));
            }
        }
        Ok(())
    }
}

/// One event has one committed outcome per epoch and policy.
/// Consumers must additionally bind `event_id` and interpret `outcome` using the
/// expected application's canonical outcome codec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleStatement {
    pub version: u16,
    pub suite: SignatureSuite,
    pub chain_id: [u8; 32],
    pub deployment_id: [u8; 32],
    pub event_id: [u8; 32],
    pub epoch: u64,
    pub policy_hash: [u8; 32],
    pub outcome: [u8; 32],
    pub valid_from: u64,
    pub expires_at: u64,
}

impl OracleStatement {
    pub fn new(
        policy: &OraclePolicy,
        event_id: [u8; 32],
        outcome: [u8; 32],
        valid_from: u64,
        expires_at: u64,
    ) -> Result<Self, PqError> {
        check_interval(valid_from, expires_at)?;
        Ok(Self {
            version: PROTOCOL_VERSION,
            suite: SignatureSuite::Bip340MlDsa65,
            chain_id: policy.chain_id,
            deployment_id: policy.deployment_id,
            event_id,
            epoch: policy.epoch,
            policy_hash: policy.policy_hash,
            outcome,
            valid_from,
            expires_at,
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PqError> {
        require_version(self.version)?;
        self.suite.require_supported()?;
        check_interval(self.valid_from, self.expires_at)?;
        let mut encoded = STATEMENT_DOMAIN.to_vec();
        encoded.extend_from_slice(&self.version.to_le_bytes());
        encoded.extend_from_slice(&(self.suite as u16).to_le_bytes());
        encoded.extend_from_slice(&self.chain_id);
        encoded.extend_from_slice(&self.deployment_id);
        encoded.extend_from_slice(&self.event_id);
        encoded.extend_from_slice(&self.epoch.to_le_bytes());
        encoded.extend_from_slice(&self.policy_hash);
        encoded.extend_from_slice(&self.outcome);
        encoded.extend_from_slice(&self.valid_from.to_le_bytes());
        encoded.extend_from_slice(&self.expires_at.to_le_bytes());
        Ok(encoded)
    }

    pub fn statement_hash(&self) -> Result<[u8; 32], PqError> {
        Ok(hash(&self.canonical_bytes()?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleVote {
    pub signer_id: [u8; 32],
    pub statement: OracleStatement,
    pub signature: HybridSignature,
}

fn vote_bytes(
    statement: &OracleStatement,
    signer_id: [u8; 32],
    public_key: &HybridPublicKey,
) -> Result<Vec<u8>, PqError> {
    let mut encoded = VOTE_DOMAIN.to_vec();
    encoded.extend_from_slice(&signer_id);
    encoded.extend_from_slice(&public_key.fingerprint()?);
    encoded.extend_from_slice(&statement.canonical_bytes()?);
    Ok(encoded)
}

impl OracleVote {
    pub fn sign(
        statement: OracleStatement,
        signer_id: [u8; 32],
        key: &HybridSigningKey,
    ) -> Result<Self, PqError> {
        let signature = key.sign(&vote_bytes(&statement, signer_id, &key.public_key())?)?;
        Ok(Self {
            signer_id,
            statement,
            signature,
        })
    }

    fn verify_authenticity(&self, policy: &OraclePolicy) -> Result<(), PqError> {
        policy.check_statement(&self.statement)?;
        let member = policy.member(&self.signer_id)?;
        self.signature.verify(
            &vote_bytes(&self.statement, self.signer_id, &member.public_key)?,
            &member.public_key,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleCertificate {
    pub statement: OracleStatement,
    pub votes: Vec<OracleVote>,
}

impl OracleCertificate {
    pub fn new(statement: OracleStatement, votes: Vec<OracleVote>) -> Self {
        Self { statement, votes }
    }

    pub fn verify(
        &self,
        pinned_policy: &OraclePolicy,
        now: u64,
    ) -> Result<VerifiedOracleCertificate, PqError> {
        if self.votes.len() < ORACLE_THRESHOLD {
            return Err(PqError::InsufficientQuorum);
        }
        if self.votes.len() > ORACLE_MEMBERS {
            return Err(PqError::TooManyVotes);
        }
        pinned_policy.check_statement(&self.statement)?;
        check_time(self.statement.valid_from, self.statement.expires_at, now)?;
        let mut signer_ids = BTreeSet::new();
        // Check inexpensive structure before invoking either signature verifier.
        for vote in &self.votes {
            if vote.statement != self.statement {
                return Err(PqError::StatementMismatch);
            }
            pinned_policy.member(&vote.signer_id)?;
            if !signer_ids.insert(vote.signer_id) {
                return Err(PqError::DuplicateSigner);
            }
            vote.signature.validate_lengths()?;
        }
        for vote in &self.votes {
            vote.verify_authenticity(pinned_policy)?;
        }
        let certificate_hash = hash(&self.canonical_wire()?);
        Ok(VerifiedOracleCertificate {
            statement: self.statement.clone(),
            signer_ids: signer_ids.into_iter().collect(),
            certificate_hash,
        })
    }

    /// Exact compact certificate representation, sorted by signer ID. Encoding
    /// conveys no verification status. Call `verify` against a pinned policy.
    pub fn canonical_wire(&self) -> Result<Vec<u8>, PqError> {
        if self.votes.len() < ORACLE_THRESHOLD {
            return Err(PqError::InsufficientQuorum);
        }
        if self.votes.len() > ORACLE_MEMBERS {
            return Err(PqError::TooManyVotes);
        }
        let mut votes: Vec<&OracleVote> = self.votes.iter().collect();
        votes.sort_by_key(|vote| vote.signer_id);
        let mut encoded = b"SHZ/PQ/OracleCertificate/v1\0".to_vec();
        encoded.extend_from_slice(&self.statement.canonical_bytes()?);
        encoded.extend_from_slice(&(votes.len() as u16).to_le_bytes());
        let mut previous = None;
        for vote in votes {
            if vote.statement != self.statement {
                return Err(PqError::StatementMismatch);
            }
            if previous == Some(vote.signer_id) {
                return Err(PqError::DuplicateSigner);
            }
            previous = Some(vote.signer_id);
            vote.signature.validate_lengths()?;
            encoded.extend_from_slice(&vote.signer_id);
            encoded.extend_from_slice(&vote.signature.bip340);
            encoded.extend_from_slice(&vote.signature.ml_dsa65);
        }
        Ok(encoded)
    }
}

/// Created solely by successful verification of every vote in the certificate.
/// This receipt records verification at a caller-supplied time. Consumers must
/// check the statement's deadline again if use happens later.
///
/// ```compile_fail
/// use shz_pq::oracle::{OracleStatement, VerifiedOracleCertificate};
/// fn forge(statement: OracleStatement) -> VerifiedOracleCertificate {
///     VerifiedOracleCertificate {
///         statement, signer_ids: vec![], certificate_hash: [0; 32],
///     }
/// }
/// ```
#[derive(Clone, Debug)]
pub struct VerifiedOracleCertificate {
    statement: OracleStatement,
    signer_ids: Vec<[u8; 32]>,
    certificate_hash: [u8; 32],
}

impl VerifiedOracleCertificate {
    pub fn statement(&self) -> &OracleStatement {
        &self.statement
    }
    pub fn signer_ids(&self) -> &[[u8; 32]] {
        &self.signer_ids
    }
    pub fn policy_hash(&self) -> [u8; 32] {
        self.statement.policy_hash
    }
    pub fn certificate_hash(&self) -> [u8; 32] {
        self.certificate_hash
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleEquivocationEvidence {
    pub first: OracleVote,
    pub second: OracleVote,
}

impl OracleEquivocationEvidence {
    /// Historical evidence remains verifiable after expiry. Both signatures and
    /// both policy bindings are checked. Only conflicting outcomes for the same
    /// event/epoch/policy and signer establish equivocation.
    pub fn verify(&self, pinned_policy: &OraclePolicy) -> Result<VerifiedEquivocation, PqError> {
        self.first.verify_authenticity(pinned_policy)?;
        self.second.verify_authenticity(pinned_policy)?;
        let a = &self.first.statement;
        let b = &self.second.statement;
        if self.first.signer_id != self.second.signer_id
            || a.event_id != b.event_id
            || a.outcome == b.outcome
        {
            return Err(PqError::NoEquivocation);
        }
        Ok(VerifiedEquivocation {
            signer_id: self.first.signer_id,
            event_id: a.event_id,
            epoch: a.epoch,
            policy_hash: a.policy_hash,
            first_statement_hash: a.statement_hash()?,
            second_statement_hash: b.statement_hash()?,
        })
    }
}

/// Evidence identifies the accountable member. On-chain slashing requires an
/// independently specified verifier and bond contract.
#[derive(Clone, Debug)]
pub struct VerifiedEquivocation {
    signer_id: [u8; 32],
    event_id: [u8; 32],
    epoch: u64,
    policy_hash: [u8; 32],
    first_statement_hash: [u8; 32],
    second_statement_hash: [u8; 32],
}

impl VerifiedEquivocation {
    pub fn signer_id(&self) -> [u8; 32] {
        self.signer_id
    }
    pub fn event_id(&self) -> [u8; 32] {
        self.event_id
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn policy_hash(&self) -> [u8; 32] {
        self.policy_hash
    }
    pub fn statement_hashes(&self) -> [[u8; 32]; 2] {
        [self.first_statement_hash, self.second_statement_hash]
    }
}
