//! Predicate 3: `OracleEvidencePredicate` — Standardized PQ `t-of-n` threshold oracle
//! attestation predicate replacing classical secp256k1 FROST adaptor scalar reveals.
//!
//! Security & Trust Boundary:
//! - Eliminates secp256k1 discrete-log anticipation points `T(b) = sum(R_j + e_j * X)`
//!   and classical FROST adaptor secrets `t = sum s_j mod n`.
//! - Enforces strictly ascending distinct registered member IDs (prevents PQ-H05
//!   duplicate-member `[1, 1, 1]` replay), pinned network genesis, event ID, maturity,
//!   bounded clock skew, and valid FIPS 204/205 signatures.
//! - Implements fail-closed equivocation detection: if any member signs two distinct
//!   prices for the same `(genesis, oracle_policy_id, event_id)`, portable
//!   `OracleEquivocationProof` is emitted and settlement halts.
//! - Explicit trust assumption: PQ signatures protect against quantum forgery of oracle
//!   attestations, NOT against Byzantine collusion of `>= t` oracle members or upstream
//!   price-feed manipulation (`external_oracle_trust_assumed = true`).

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    pq_auth::{PqKeypair, PqSuite, verify_pq_signature},
    statement::{SettlementNetwork, sha256, tagged_sha256},
};

pub const ORACLE_POLICY_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/ORACLE-POLICY/V1\0";
pub const ORACLE_EVENT_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/ORACLE-EVENT/V1\0";
pub const ORACLE_EVIDENCE_DOMAIN: &[u8] = b"LIGHTNINGER/PQ/ORACLE-EVIDENCE/V1\0";
pub const ORACLE_SIG_CONTEXT: &[u8] = b"SHZ/PQ-ORACLE/ATTEST/V1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OraclePredicateError {
    #[error("invalid oracle policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("insufficient quorum: got {got}, need {need}")]
    InsufficientQuorum { got: usize, need: usize },
    #[error("non-ascending or duplicate oracle member id {0}")]
    DuplicateOrUnsortedMember(u16),
    #[error("unregistered oracle member id {0}")]
    UnknownMember(u16),
    #[error("oracle vote signature verification failed for member {0}")]
    InvalidVoteSignature(u16),
    #[error("oracle event/policy/network mismatch: {0}")]
    ScopeMismatch(&'static str),
    #[error("oracle observation outside allowed skew window: delta={delta_secs}s > max={max_secs}s")]
    StaleOrSkewedObservation { delta_secs: u64, max_secs: u64 },
    #[error("oracle equivocation detected for member {member_id}: conflicting prices {price_a} vs {price_b}")]
    EquivocationDetected {
        member_id: u16,
        price_a: u64,
        price_b: u64,
    },
    #[error("oracle evidence commitment digest mismatch")]
    DigestMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleMemberRecord {
    pub member_id: u16,
    pub suite: PqSuite,
    pub pk_bytes: Vec<u8>,
}

/// Pinned `t-of-n` PQ oracle quorum registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OraclePolicyV1 {
    pub network: SettlementNetwork,
    pub genesis_hash: [u8; 32],
    pub threshold: u16,
    pub max_clock_skew_secs: u64,
    pub reference_feed_label: String,
    pub members: Vec<OracleMemberRecord>,
}

impl OraclePolicyV1 {
    pub fn validate(&self) -> Result<(), OraclePredicateError> {
        if self.genesis_hash != self.network.genesis_hash() {
            return Err(OraclePredicateError::ScopeMismatch("policy genesis mismatch"));
        }
        if self.threshold == 0 || (self.threshold as usize) > self.members.len() {
            return Err(OraclePredicateError::InvalidPolicy(
                "threshold must be in 1..=members.len()",
            ));
        }
        if self.members.is_empty() || self.members.len() > 32 {
            return Err(OraclePredicateError::InvalidPolicy(
                "member count must be in 1..=32",
            ));
        }
        let mut prev_id: Option<u16> = None;
        for m in &self.members {
            if let Some(p) = prev_id
                && m.member_id <= p
            {
                return Err(OraclePredicateError::DuplicateOrUnsortedMember(m.member_id));
            }
            if m.pk_bytes.len() != m.suite.pubkey_bytes_len() {
                return Err(OraclePredicateError::InvalidPolicy(
                    "member pubkey length mismatch",
                ));
            }
            prev_id = Some(m.member_id);
        }
        Ok(())
    }

    pub fn policy_id(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(256);
        b.push(self.network.code());
        b.extend_from_slice(&self.genesis_hash);
        b.extend_from_slice(&self.threshold.to_le_bytes());
        b.extend_from_slice(&self.max_clock_skew_secs.to_le_bytes());
        b.extend_from_slice(&(self.reference_feed_label.len() as u32).to_le_bytes());
        b.extend_from_slice(self.reference_feed_label.as_bytes());
        b.extend_from_slice(&(self.members.len() as u16).to_le_bytes());
        for m in &self.members {
            b.extend_from_slice(&m.member_id.to_le_bytes());
            b.push(m.suite.code());
            b.extend_from_slice(&sha256(&m.pk_bytes));
        }
        tagged_sha256(ORACLE_POLICY_DOMAIN, &b)
    }

    pub fn member(&self, id: u16) -> Option<&OracleMemberRecord> {
        self.members.iter().find(|m| m.member_id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqOracleVote {
    pub member_id: u16,
    pub sig_bytes: Vec<u8>,
}

/// Complete `t-of-n` PQ oracle attestation for one settlement price event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqOracleAttestationV1 {
    pub network: SettlementNetwork,
    pub genesis_hash: [u8; 32],
    pub oracle_policy_id: [u8; 32],
    pub event_id: String,
    pub maturity_unix: u64,
    pub observation_unix: u64,
    pub price_usd: u64,
    /// Optional upstream feed commitment (e.g., TradeLayer L1 VWAP Merkle root or Pyth relay digest).
    pub price_source_digest: [u8; 32],
    pub votes: Vec<PqOracleVote>,
}

impl PqOracleAttestationV1 {
    pub fn event_signing_digest(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(140 + self.event_id.len());
        b.push(self.network.code());
        b.extend_from_slice(&self.genesis_hash);
        b.extend_from_slice(&self.oracle_policy_id);
        b.extend_from_slice(&(self.event_id.len() as u32).to_le_bytes());
        b.extend_from_slice(self.event_id.as_bytes());
        b.extend_from_slice(&self.maturity_unix.to_le_bytes());
        b.extend_from_slice(&self.observation_unix.to_le_bytes());
        b.extend_from_slice(&self.price_usd.to_le_bytes());
        b.extend_from_slice(&self.price_source_digest);
        tagged_sha256(ORACLE_EVENT_DOMAIN, &b)
    }

    pub fn evidence_digest(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(64 + self.votes.len() * 34);
        b.extend_from_slice(&self.event_signing_digest());
        b.extend_from_slice(&(self.votes.len() as u16).to_le_bytes());
        for v in &self.votes {
            b.extend_from_slice(&v.member_id.to_le_bytes());
            b.extend_from_slice(&sha256(&v.sig_bytes));
        }
        tagged_sha256(ORACLE_EVIDENCE_DOMAIN, &b)
    }

    pub fn total_sig_bytes(&self) -> usize {
        self.votes.iter().map(|v| v.sig_bytes.len()).sum()
    }
}

/// Deterministic `t-of-n` PQ oracle quorum helper for fixed synthetic fixtures.
pub struct SyntheticPqOracleQuorum {
    pub policy: OraclePolicyV1,
    pub keypairs: Vec<(u16, PqKeypair)>,
}

impl SyntheticPqOracleQuorum {
    pub fn generate(
        network: SettlementNetwork,
        suite: PqSuite,
        threshold: u16,
        total_members: u16,
        seed_tag: u8,
    ) -> Result<Self, OraclePredicateError> {
        let mut keypairs = Vec::with_capacity(total_members as usize);
        let mut members = Vec::with_capacity(total_members as usize);
        for id in 1..=total_members {
            let mut seed = [0u8; 32];
            seed[0] = 0x50;
            seed[1] = seed_tag;
            seed[2] = suite.code();
            seed[3] = (id & 0xff) as u8;
            seed[4] = (id >> 8) as u8;
            let kp = PqKeypair::generate_seeded(suite, seed)
                .map_err(|_| OraclePredicateError::InvalidPolicy("keygen failed"))?;
            members.push(OracleMemberRecord {
                member_id: id,
                suite,
                pk_bytes: kp.pk_bytes().to_vec(),
            });
            keypairs.push((id, kp));
        }
        let policy = OraclePolicyV1 {
            network,
            genesis_hash: network.genesis_hash(),
            threshold,
            max_clock_skew_secs: 120,
            reference_feed_label: "synthetic-tradelayer-vwap+pyth-relay".to_owned(),
            members,
        };
        policy.validate()?;
        Ok(Self { policy, keypairs })
    }

    pub fn attest_price(
        &self,
        signer_ids: &[u16],
        event_id: &str,
        maturity_unix: u64,
        observation_unix: u64,
        price_usd: u64,
        price_source_digest: [u8; 32],
    ) -> Result<(PqOracleAttestationV1, f64), OraclePredicateError> {
        let mut sorted_ids = signer_ids.to_vec();
        sorted_ids.sort_unstable();
        sorted_ids.dedup();
        if sorted_ids.len() < self.policy.threshold as usize {
            return Err(OraclePredicateError::InsufficientQuorum {
                got: sorted_ids.len(),
                need: self.policy.threshold as usize,
            });
        }

        let mut att = PqOracleAttestationV1 {
            network: self.policy.network,
            genesis_hash: self.policy.genesis_hash,
            oracle_policy_id: self.policy.policy_id(),
            event_id: event_id.to_owned(),
            maturity_unix,
            observation_unix,
            price_usd,
            price_source_digest,
            votes: Vec::with_capacity(sorted_ids.len()),
        };
        let msg = att.event_signing_digest();

        let t0 = Instant::now();
        for id in sorted_ids {
            let (_, kp) = self
                .keypairs
                .iter()
                .find(|(mid, _)| *mid == id)
                .ok_or(OraclePredicateError::UnknownMember(id))?;
            let mut s_seed = [0u8; 32];
            s_seed[0] = 0x77;
            s_seed[1..3].copy_from_slice(&id.to_le_bytes());
            s_seed[3..11].copy_from_slice(&price_usd.to_le_bytes());
            let sig = kp
                .sign_deterministic(&msg, ORACLE_SIG_CONTEXT, s_seed)
                .map_err(|_| OraclePredicateError::InvalidVoteSignature(id))?;
            att.votes.push(PqOracleVote {
                member_id: id,
                sig_bytes: sig,
            });
        }
        let attest_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok((att, attest_ms))
    }
}

/// Portable cryptographic proof that a registered oracle member signed two conflicting
/// prices for the same event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleEquivocationEvidence {
    pub member_id: u16,
    pub event_id: String,
    pub price_a: u64,
    pub price_b: u64,
    pub digest_a_hex: String,
    pub digest_b_hex: String,
}

/// Checks a set of observed attestations for conflicting valid signatures by any member
/// on the same event (fail-closed equivocation guard).
pub fn detect_oracle_equivocation(
    policy: &OraclePolicyV1,
    observations: &[PqOracleAttestationV1],
) -> Result<(), OracleEquivocationEvidence> {
    // Key: (event_id, member_id) -> (price_usd, signing_digest)
    let mut seen: BTreeMap<(String, u16), (u64, [u8; 32])> = BTreeMap::new();
    for att in observations {
        if att.oracle_policy_id != policy.policy_id() || att.genesis_hash != policy.genesis_hash {
            continue;
        }
        let digest = att.event_signing_digest();
        for v in &att.votes {
            let Some(m) = policy.member(v.member_id) else {
                continue;
            };
            if verify_pq_signature(m.suite, &m.pk_bytes, &digest, ORACLE_SIG_CONTEXT, &v.sig_bytes)
                .is_err()
            {
                continue;
            }
            let key = (att.event_id.clone(), v.member_id);
            if let Some(&(prev_price, prev_digest)) = seen.get(&key) {
                if prev_price != att.price_usd {
                    return Err(OracleEquivocationEvidence {
                        member_id: v.member_id,
                        event_id: att.event_id.clone(),
                        price_a: prev_price,
                        price_b: att.price_usd,
                        digest_a_hex: hex::encode(prev_digest),
                        digest_b_hex: hex::encode(digest),
                    });
                }
            } else {
                seen.insert(key, (att.price_usd, digest));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleEvidenceVerdict {
    pub predicate: String,
    pub passed: bool,
    pub threshold: u16,
    pub valid_votes: usize,
    pub price_usd: u64,
    pub verify_ms: f64,
    pub oracle_sig_bytes_total: usize,
    pub oracle_evidence_hex: String,
    pub external_oracle_trust_assumed: bool,
    pub protects_against_quantum_sig_forgery: bool,
    pub protects_against_threshold_collusion: bool,
    pub verified_by_stock_bitcoin_script: bool,
}

/// Independent verification of Predicate 3 (`OracleEvidencePredicate`).
pub fn verify_oracle_evidence_predicate(
    policy: &OraclePolicyV1,
    att: &PqOracleAttestationV1,
    expected_event_id: &str,
    expected_maturity_unix: u64,
    expected_price_usd: u64,
    expected_oracle_evidence_digest: &[u8; 32],
    conflicting_observations: &[PqOracleAttestationV1],
) -> Result<OracleEvidenceVerdict, OraclePredicateError> {
    policy.validate()?;
    let pid = policy.policy_id();
    if att.oracle_policy_id != pid
        || att.network != policy.network
        || att.genesis_hash != policy.genesis_hash
    {
        return Err(OraclePredicateError::ScopeMismatch(
            "attestation network/policy mismatch",
        ));
    }
    if att.event_id != expected_event_id || att.maturity_unix != expected_maturity_unix {
        return Err(OraclePredicateError::ScopeMismatch(
            "attestation event_id or maturity_unix mismatch",
        ));
    }
    if att.price_usd != expected_price_usd || att.price_usd == 0 {
        return Err(OraclePredicateError::ScopeMismatch(
            "attestation price does not match settlement statement",
        ));
    }
    let delta_secs = att.observation_unix.abs_diff(att.maturity_unix);
    if delta_secs > policy.max_clock_skew_secs {
        return Err(OraclePredicateError::StaleOrSkewedObservation {
            delta_secs,
            max_secs: policy.max_clock_skew_secs,
        });
    }
    if att.votes.len() < policy.threshold as usize {
        return Err(OraclePredicateError::InsufficientQuorum {
            got: att.votes.len(),
            need: policy.threshold as usize,
        });
    }

    // Check equivocation across all observed attestations first (fail-closed!)
    if !conflicting_observations.is_empty() {
        let mut all = Vec::with_capacity(conflicting_observations.len() + 1);
        all.push(att.clone());
        all.extend_from_slice(conflicting_observations);
        if let Err(eq) = detect_oracle_equivocation(policy, &all) {
            return Err(OraclePredicateError::EquivocationDetected {
                member_id: eq.member_id,
                price_a: eq.price_a,
                price_b: eq.price_b,
            });
        }
    }

    let msg = att.event_signing_digest();
    let t0 = Instant::now();
    let mut prev_id: Option<u16> = None;
    for vote in &att.votes {
        if let Some(p) = prev_id
            && vote.member_id <= p
        {
            return Err(OraclePredicateError::DuplicateOrUnsortedMember(
                vote.member_id,
            ));
        }
        let member = policy
            .member(vote.member_id)
            .ok_or(OraclePredicateError::UnknownMember(vote.member_id))?;
        verify_pq_signature(
            member.suite,
            &member.pk_bytes,
            &msg,
            ORACLE_SIG_CONTEXT,
            &vote.sig_bytes,
        )
        .map_err(|_| OraclePredicateError::InvalidVoteSignature(vote.member_id))?;
        prev_id = Some(vote.member_id);
    }
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let digest = att.evidence_digest();
    if &digest != expected_oracle_evidence_digest {
        return Err(OraclePredicateError::DigestMismatch);
    }

    Ok(OracleEvidenceVerdict {
        predicate: "oracle_evidence".to_owned(),
        passed: true,
        threshold: policy.threshold,
        valid_votes: att.votes.len(),
        price_usd: att.price_usd,
        verify_ms,
        oracle_sig_bytes_total: att.total_sig_bytes(),
        oracle_evidence_hex: hex::encode(digest),
        external_oracle_trust_assumed: true,
        protects_against_quantum_sig_forgery: true,
        protects_against_threshold_collusion: false,
        verified_by_stock_bitcoin_script: false,
    })
}
