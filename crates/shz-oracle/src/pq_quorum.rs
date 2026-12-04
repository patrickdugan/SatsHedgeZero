//! Independently signed oracle statements for an operator-pinned roster.

use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Sha3_384};
use shz_pq_signatures::{Action, Envelope, Intent, Policy, PublicKey, SigningKey};
use thiserror::Error;

pub type Hash = [u8; 32];
pub type Fingerprint = [u8; 48];

const MEMBERS: usize = 5;
const QUORUM: usize = 3;
const ENVELOPE_OVERHEAD: usize = 15;
const MAX_MARK_BYTES: usize = 60 * 1024;
const SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_PRICE_E8: u64 = 10_000_000_000_000_000;
pub const PUBLIC_MARK_TAG: &[u8] = b"SHZ/PUBLIC-RELAY-PACKET/V1";

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid oracle roster")]
    Roster,
    #[error("roster rotation changes scope or fails to advance its epoch")]
    Rotation,
    #[error("malformed oracle statement")]
    Statement,
    #[error("certificate belongs to a different oracle roster")]
    Scope,
    #[error("expected three distinct, ascending active member IDs")]
    Quorum,
    #[error("invalid oracle signature encoding")]
    Encoding,
    #[error("oracle authorization: {0}")]
    Authorization(#[from] shz_pq_signatures::Error),
    #[error("statements do not prove equivocation")]
    Equivocation,
    #[error("attestation does not match the event commitment or maturity")]
    Event,
    #[error("invalid bonded oracle balance")]
    Bond,
    #[error("oracle member has no slashable balance in this roster")]
    NoBond,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum MarkMode {
    Pq,
    FrostAndPq { group_key: Hash },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RosterConfig {
    pub deployment: Hash,
    pub epoch: u64,
    /// This layout corresponds to member IDs 1 through 5.
    pub members: [String; MEMBERS],
    pub revoked: [bool; MEMBERS],
    pub mark_mode: MarkMode,
}

pub struct Roster {
    deployment: Hash,
    epoch: u64,
    members: [PublicKey; MEMBERS],
    revoked: [bool; MEMBERS],
    mark_mode: MarkMode,
    id: Fingerprint,
}

impl Roster {
    pub fn new(config: RosterConfig) -> Result<Self, Error> {
        let RosterConfig {
            deployment,
            epoch,
            members,
            revoked,
            mark_mode,
        } = config;
        if deployment == [0; 32]
            || epoch == 0
            || revoked.iter().filter(|&&entry| !entry).count() < QUORUM
        {
            return Err(Error::Roster);
        }
        let mut keys = Vec::<PublicKey>::with_capacity(MEMBERS);
        for encoded in members {
            // SHZK header and at most 64 bytes for the supported SLH public keys.
            if encoded.len() > 2 * (14 + 64) {
                return Err(Error::Roster);
            }
            let bytes = hex::decode(encoded).map_err(|_| Error::Roster)?;
            let key = PublicKey::decode(&bytes)?;
            if key.epoch() != epoch
                || key.algorithm().slh_seed_part_bytes().is_none()
                || key.as_bytes().iter().all(|&byte| byte == 0)
                || keys.iter().any(|other| other.as_bytes() == key.as_bytes())
            {
                return Err(Error::Roster);
            }
            keys.push(key);
        }
        let members: [PublicKey; MEMBERS] = keys.try_into().map_err(|_| Error::Roster)?;
        let mut hasher = Sha3_384::new();
        hasher.update(b"SHZ/ORACLE/ROSTER/V1");
        hasher.update(deployment);
        hasher.update(epoch.to_be_bytes());
        match mark_mode {
            MarkMode::Pq => hasher.update([0]),
            MarkMode::FrostAndPq { group_key } => {
                PublicKey::new(shz_pq_signatures::Algorithm::Bip340, epoch, &group_key)?;
                hasher.update([1]);
                hasher.update(group_key);
            }
        }
        for (key, disabled) in members.iter().zip(revoked) {
            hasher.update([u8::from(disabled)]);
            hasher.update(key.encode());
        }
        Ok(Self {
            deployment,
            epoch,
            members,
            revoked,
            mark_mode,
            id: hasher.finalize().into(),
        })
    }

    pub fn deployment(&self) -> Hash {
        self.deployment
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn id(&self) -> Fingerprint {
        self.id
    }
    pub fn mark_mode(&self) -> MarkMode {
        self.mark_mode
    }

    /// Call with newly provisioned configuration from the same trust root.
    pub fn rotate(&mut self, next: Self) -> Result<(), Error> {
        if next.deployment != self.deployment || next.epoch <= self.epoch {
            return Err(Error::Rotation);
        }
        *self = next;
        Ok(())
    }

    pub fn key(&self, member: u8) -> Result<&PublicKey, Error> {
        let index = usize::from(member.checked_sub(1).ok_or(Error::Quorum)?);
        let key = self.members.get(index).ok_or(Error::Quorum)?;
        if self.revoked[index] {
            return Err(Error::Quorum);
        }
        Ok(key)
    }

    pub fn prepare(&self, statement: &Statement) -> Result<Prepared, Error> {
        let (action, id, mut payload) = statement.encode()?;
        let role = [action as u8];
        let decision = fingerprint(&[b"SHZ/ORACLE/DECISION/V1", &role, &id, &payload]);
        let mut signed = self.id.to_vec();
        signed.append(&mut payload);
        Ok(Prepared {
            deployment: self.deployment,
            roster: self.id,
            action,
            id,
            decision,
            signed,
        })
    }

    pub fn sign(
        &self,
        prepared: &Prepared,
        member: u8,
        key: &SigningKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vote, Error> {
        let policy = self.policy(prepared, member)?;
        let signature = key.sign(&policy, &prepared.intent(member), rng)?;
        let envelope = Envelope::assemble(self.epoch, vec![signature])?;
        Ok(Vote {
            member,
            envelope: hex::encode(envelope.encode()),
        })
    }

    fn policy(&self, prepared: &Prepared, member: u8) -> Result<Policy, Error> {
        if prepared.roster != self.id {
            return Err(Error::Scope);
        }
        Ok(Policy::all(self.epoch, vec![self.key(member)?.clone()])?)
    }

    pub fn verify_vote(&self, prepared: &Prepared, vote: &Vote) -> Result<(), Error> {
        let policy = self.policy(prepared, vote.member)?;
        let expected = self.key(vote.member)?.algorithm().signature_bytes() + ENVELOPE_OVERHEAD;
        if vote.envelope.len() != 2 * expected
            || !vote
                .envelope
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Encoding);
        }
        let bytes = hex::decode(&vote.envelope).map_err(|_| Error::Encoding)?;
        Ok(policy.verify(&prepared.intent(vote.member), &Envelope::decode(&bytes)?)?)
    }
}

pub struct Prepared {
    deployment: Hash,
    roster: Fingerprint,
    action: Action,
    id: Hash,
    decision: Fingerprint,
    signed: Vec<u8>,
}

impl Prepared {
    pub fn lock_key(&self) -> (u8, Hash) {
        (self.action as u8, self.id)
    }
    pub fn decision(&self) -> Fingerprint {
        self.decision
    }

    pub fn decision_ref(&self) -> DecisionRef {
        DecisionRef {
            action: self.action as u8,
            request: self.id,
            fingerprint: self.decision,
        }
    }

    fn intent(&self, member: u8) -> Intent<'_> {
        let mut principal = [0; 32];
        principal[31] = member;
        Intent {
            deployment: self.deployment,
            principal,
            request_id: self.id,
            action: self.action,
            payload: &self.signed,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Statement {
    Mark {
        body: Value,
    },
    EventCommitment {
        event: Hash,
        maturity_us: u64,
        commitment: Hash,
    },
    EventAttestation {
        event: Hash,
        maturity_us: u64,
        commitment: Hash,
        outcome_e8: u64,
    },
}

impl Statement {
    fn encode(&self) -> Result<(Action, Hash, Vec<u8>), Error> {
        match self {
            Self::Mark { body } => {
                let mark = Mark::parse(body)?;
                let mut id = [0; 32];
                id[24..].copy_from_slice(&mark.seq.to_be_bytes());
                Ok((Action::OracleMark, id, mark.canonical))
            }
            Self::EventCommitment {
                event,
                maturity_us,
                commitment,
            } => Ok((
                Action::OracleCommitment,
                *event,
                event_payload(event, *maturity_us, commitment)?,
            )),
            Self::EventAttestation {
                event,
                maturity_us,
                commitment,
                outcome_e8,
            } => {
                if !(1..=MAX_PRICE_E8).contains(outcome_e8) {
                    return Err(Error::Statement);
                }
                let mut payload = event_payload(event, *maturity_us, commitment)?;
                payload.extend(outcome_e8.to_be_bytes());
                Ok((Action::OracleAttestation, *event, payload))
            }
        }
    }
}

fn event_payload(event: &Hash, maturity: u64, commitment: &Hash) -> Result<Vec<u8>, Error> {
    if *event == [0; 32] || maturity == 0 || *commitment == [0; 32] {
        return Err(Error::Statement);
    }
    let mut payload = Vec::with_capacity(72);
    payload.extend(event);
    payload.extend(maturity.to_be_bytes());
    payload.extend(commitment);
    Ok(payload)
}

pub struct Mark {
    pub seq: u64,
    pub slot_us: u64,
    pub previous: Hash,
    pub price_e8: Option<u64>,
    canonical: Vec<u8>,
}

impl Mark {
    pub fn parse(body: &Value) -> Result<Self, Error> {
        if body["schema"] != "shz-public-relay/v1"
            || body["market"] != "BTC/USD"
            || body["data_class"] != "public_delayed"
        {
            return Err(Error::Statement);
        }
        let positive = |name: &str| {
            body[name]
                .as_u64()
                .filter(|&n| n != 0)
                .ok_or(Error::Statement)
        };
        let seq = positive("seq")?;
        let slot_us = positive("slot_us")?;
        let previous = body["previous"]
            .as_str()
            .and_then(|s| {
                let mut previous = [0; 32];
                hex::decode_to_slice(s, &mut previous).ok()?;
                (hex::encode(previous) == s).then_some(previous)
            })
            .ok_or(Error::Statement)?;
        if (seq == 1) != (previous == [0; 32]) {
            return Err(Error::Statement);
        }
        let price_e8 = match body["status"].as_str() {
            Some("VALID") => Some(
                positive("median_e8")
                    .ok()
                    .filter(|&n| n <= MAX_PRICE_E8)
                    .ok_or(Error::Statement)?,
            ),
            Some("HOLD") => None,
            _ => return Err(Error::Statement),
        };
        let mut canonical = Vec::new();
        canonical_json(body, &mut canonical)?;
        Ok(Self {
            seq,
            slot_us,
            previous,
            price_e8,
            canonical,
        })
    }

    #[cfg(feature = "offchain")]
    pub fn digest(&self) -> Hash {
        shz_dlc::tagged_hash(PUBLIC_MARK_TAG, &self.canonical)
    }
}

/// Its restricted ASCII and integer profile has identical Python and Rust encodings.
fn canonical_json(value: &Value, bytes: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        Value::Object(map) => {
            let mut fields: Vec<_> = map.iter().collect();
            fields.sort_unstable_by_key(|&(key, _)| key);
            bytes.push(b'{');
            for (index, (key, value)) in fields.into_iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                write_string(key, bytes)?;
                bytes.push(b':');
                canonical_json(value, bytes)?;
            }
            bytes.push(b'}');
        }
        Value::Array(values) => {
            bytes.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                canonical_json(value, bytes)?;
            }
            bytes.push(b']');
        }
        Value::String(value) => write_string(value, bytes)?,
        Value::Number(value)
            if value
                .as_i64()
                .is_some_and(|n| n.unsigned_abs() <= SAFE_INTEGER) =>
        {
            bytes.extend_from_slice(value.to_string().as_bytes());
        }
        Value::Number(_) => return Err(Error::Statement),
        primitive => bytes.extend_from_slice(primitive.to_string().as_bytes()),
    }
    if bytes.len() > MAX_MARK_BYTES {
        return Err(Error::Statement);
    }
    Ok(())
}

fn write_string(value: &str, bytes: &mut Vec<u8>) -> Result<(), Error> {
    if value.len() > MAX_MARK_BYTES || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(Error::Statement);
    }
    serde_json::to_writer(bytes, value).map_err(|_| Error::Statement)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub member: u8,
    pub envelope: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub roster: String,
    pub statement: Statement,
    pub votes: [Vote; QUORUM],
}

impl Certificate {
    pub fn assemble(
        roster: &Roster,
        statement: Statement,
        mut votes: [Vote; QUORUM],
    ) -> Result<Self, Error> {
        votes.sort_unstable_by_key(|vote| vote.member);
        let certificate = Self {
            roster: hex::encode(roster.id),
            statement,
            votes,
        };
        certificate.verify(roster)?;
        Ok(certificate)
    }

    pub fn verify(&self, roster: &Roster) -> Result<Fingerprint, Error> {
        if self.roster != hex::encode(roster.id) {
            return Err(Error::Scope);
        }
        if !self
            .votes
            .windows(2)
            .all(|pair| pair[0].member < pair[1].member)
        {
            return Err(Error::Quorum);
        }
        let prepared = roster.prepare(&self.statement)?;
        for vote in &self.votes {
            roster.verify_vote(&prepared, vote)?;
        }
        Ok(prepared.decision)
    }
}

/// Authenticate a Hash Discreet Contract commitment against a frozen five-member
/// opening registry. A subsequent roster change cannot replace a funded leaf.
#[cfg(feature = "offchain")]
pub fn pin_hash_dlc_manifest(
    announcement: &Certificate,
    remaining_members: &[Vote; 2],
    roster: &Roster,
    manifest: &shz_dlc::hash_contract::Manifest,
    expected_maturity_us: u64,
) -> Result<Hash, Error> {
    let Statement::EventCommitment {
        event,
        maturity_us,
        commitment,
    } = &announcement.statement
    else {
        return Err(Error::Event);
    };
    let scope = manifest.event();
    if roster.revoked.contains(&true)
        || scope.deployment != roster.deployment
        || scope.roster_epoch != roster.epoch
        || *event != scope.id
        || *maturity_us != expected_maturity_us
        || *commitment != manifest.root()
    {
        return Err(Error::Event);
    }
    announcement.verify(roster)?;
    let prepared = roster.prepare(&announcement.statement)?;
    let mut positions = [false; 5];
    for vote in &announcement.votes {
        positions[usize::from(vote.member - 1)] = true;
    }
    for vote in remaining_members {
        roster.verify_vote(&prepared, vote)?;
        if std::mem::replace(&mut positions[usize::from(vote.member - 1)], true) {
            return Err(Error::Quorum);
        }
    }
    Ok(*commitment)
}

/// The application supplies a conservative trusted time and separately pinned
/// rosters for the announcement and attestation when an event spans rotation.
pub fn verify_attestation(
    announcement: &Certificate,
    announcement_roster: &Roster,
    attestation: &Certificate,
    attestation_roster: &Roster,
    now_us: u64,
) -> Result<u64, Error> {
    let Statement::EventCommitment {
        event,
        maturity_us,
        commitment,
    } = &announcement.statement
    else {
        return Err(Error::Event);
    };
    let Statement::EventAttestation {
        event: e,
        maturity_us: m,
        commitment: c,
        outcome_e8,
    } = &attestation.statement
    else {
        return Err(Error::Event);
    };
    if (event, maturity_us, commitment) != (e, m, c)
        || now_us < *maturity_us
        || announcement_roster.deployment != attestation_roster.deployment
        || attestation_roster.epoch < announcement_roster.epoch
        || (attestation_roster.epoch == announcement_roster.epoch
            && attestation_roster.id != announcement_roster.id)
    {
        return Err(Error::Event);
    }
    announcement.verify(announcement_roster)?;
    attestation.verify(attestation_roster)?;
    Ok(*outcome_e8)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatement {
    pub statement: Statement,
    pub vote: Vote,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Equivocation {
    pub first: SignedStatement,
    pub second: SignedStatement,
}

/// The identity of a prepared statement. A receipt that stores this value must
/// verify the corresponding vote independently before treating it as signed.
pub struct DecisionRef {
    pub action: u8,
    pub request: Hash,
    pub fingerprint: Fingerprint,
}

/// Compute the canonical ID after matching the decisions and their order.
/// Callers must separately verify both votes from the named member.
pub fn equivocation_id(
    roster: &Roster,
    member: u8,
    first: DecisionRef,
    second: DecisionRef,
) -> Result<Fingerprint, Error> {
    if (first.action, first.request) != (second.action, second.request)
        || first.fingerprint >= second.fingerprint
    {
        return Err(Error::Equivocation);
    }
    Ok(fingerprint(&[
        b"SHZ/ORACLE/EQUIVOCATION/V1",
        &roster.id,
        &[member],
        &first.fingerprint,
        &second.fingerprint,
    ]))
}

impl Equivocation {
    pub fn assemble(
        roster: &Roster,
        mut first: SignedStatement,
        mut second: SignedStatement,
    ) -> Result<Self, Error> {
        if roster.prepare(&first.statement)?.decision > roster.prepare(&second.statement)?.decision
        {
            std::mem::swap(&mut first, &mut second);
        }
        let evidence = Self { first, second };
        evidence.verify(roster)?;
        Ok(evidence)
    }

    /// Canonical ID over the conflicting decisions, independent of fresh
    /// hedging randomness during legitimate re-signing of a statement.
    pub fn verify(&self, roster: &Roster) -> Result<Fingerprint, Error> {
        let first = roster.prepare(&self.first.statement)?;
        let second = roster.prepare(&self.second.statement)?;
        let member = self.first.vote.member;
        if member != self.second.vote.member {
            return Err(Error::Equivocation);
        }
        let evidence = equivocation_id(roster, member, first.decision_ref(), second.decision_ref())?;
        roster.verify_vote(&first, &self.first.vote)?;
        roster.verify_vote(&second, &self.second.vote)?;
        Ok(evidence)
    }
}

/// Local, roster-scoped accounting for funds already reserved by custody.
/// Each slot holds a distinct member's deposit for this epoch. Custody must
/// prevent withdrawal or reuse of the same deposit until challenges expire.
pub struct BondLedger {
    roster: Fingerprint,
    balances: [u128; MEMBERS],
    challenger_pool: u128,
    treasury: u128,
}

#[derive(Debug)]
pub struct Slash {
    pub evidence: Fingerprint,
    pub member: u8,
    pub challenger_reward: u128,
    pub treasury_credit: u128,
}

impl BondLedger {
    pub fn new(roster: &Roster, balances: [u128; MEMBERS]) -> Result<Self, Error> {
        let mut total = 0u128;
        for (index, amount) in balances.iter().enumerate() {
            if roster.revoked[index] && *amount != 0 {
                return Err(Error::Bond);
            }
            total = total.checked_add(*amount).ok_or(Error::Bond)?;
        }
        Ok(Self {
            roster: roster.id,
            balances,
            challenger_pool: 0,
            treasury: 0,
        })
    }

    /// Both signatures are verified against the custody-pinned roster. A
    /// successful challenge consumes the entire deposit in that member slot.
    pub fn slash(&mut self, roster: &Roster, proof: &Equivocation) -> Result<Slash, Error> {
        if roster.id != self.roster {
            return Err(Error::Scope);
        }
        let evidence = proof.verify(roster)?;
        let member = proof.first.vote.member;
        let amount = &mut self.balances[usize::from(member - 1)];
        if *amount == 0 {
            return Err(Error::NoBond);
        }
        let challenger_reward = *amount / 2;
        let treasury_credit = *amount - challenger_reward;
        self.challenger_pool += challenger_reward;
        self.treasury += treasury_credit;
        *amount = 0;
        Ok(Slash {
            evidence,
            member,
            challenger_reward,
            treasury_credit,
        })
    }

    pub fn balances(&self) -> ([u128; MEMBERS], u128, u128) {
        (self.balances, self.challenger_pool, self.treasury)
    }
}

fn fingerprint(parts: &[&[u8]]) -> Fingerprint {
    let mut h = Sha3_384::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

#[cfg(all(test, feature = "offchain"))]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use shz_pq_signatures::Algorithm;

    fn setup(epoch: u64) -> (RosterConfig, [SigningKey; 5]) {
        let keys = std::array::from_fn(|_| {
            SigningKey::generate(Algorithm::SlhDsaShake128f, epoch, &mut OsRng).unwrap()
        });
        let config = RosterConfig {
            deployment: [1; 32],
            epoch,
            members: std::array::from_fn(|i| hex::encode(keys[i].public_key().encode())),
            revoked: [false; 5],
            mark_mode: MarkMode::Pq,
        };
        (config, keys)
    }

    fn outcome(event: u8, outcome_e8: u64) -> Statement {
        Statement::EventAttestation {
            event: [event; 32],
            maturity_us: 2,
            commitment: [3; 32],
            outcome_e8,
        }
    }

    #[test]
    fn hash_dlc_manifest_needs_a_distinct_vote_from_each_member() {
        use shz_dlc::hash_contract::{Entry, Event, Manifest, Prefix};

        let (config, keys) = setup(1);
        let roster = Roster::new(config).unwrap();
        let event = Event {
            deployment: roster.deployment(),
            id: [44; 32],
            roster_epoch: 1,
            price_bits: 8,
            maturity_height: 400,
        };
        let manifest = Manifest::new(
            event,
            vec![Entry {
                prefix: Prefix { start: 0, depth: 1 },
                locks: [1, 2, 3, 4, 5].map(|i| [i; 32]),
            }],
        )
        .unwrap();
        let statement = Statement::EventCommitment {
            event: event.id,
            maturity_us: 12_000,
            commitment: manifest.root(),
        };
        let prepared = roster.prepare(&statement).unwrap();
        let [one, two, three, four, five] = [1u8, 2, 3, 4, 5].map(|member| {
            roster
                .sign(
                    &prepared,
                    member,
                    &keys[usize::from(member - 1)],
                    &mut OsRng,
                )
                .unwrap()
        });
        let certificate =
            Certificate::assemble(&roster, statement, [one.clone(), two, three]).unwrap();
        assert!(matches!(
            pin_hash_dlc_manifest(
                &certificate,
                &[four.clone(), one],
                &roster,
                &manifest,
                12_000,
            ),
            Err(Error::Quorum)
        ));
        assert!(
            pin_hash_dlc_manifest(
                &certificate,
                &[four.clone(), five.clone()],
                &roster,
                &manifest,
                11_999,
            )
            .is_err()
        );
        assert_eq!(
            pin_hash_dlc_manifest(&certificate, &[four, five], &roster, &manifest, 12_000,)
                .unwrap(),
            manifest.root()
        );
    }

    #[test]
    fn binds_signer_identity_roster_event_and_role() {
        let (config, keys) = setup(1);
        let mut duplicate = config.clone();
        duplicate.members[1] = duplicate.members[0].clone();
        assert!(matches!(Roster::new(duplicate), Err(Error::Roster)));
        let mut revoked = config.clone();
        revoked.revoked[4] = true;
        let different = Roster::new(revoked).unwrap();
        let mut roster = Roster::new(config).unwrap();
        let statement = outcome(1, 5);
        let prepared = roster.prepare(&statement).unwrap();
        let votes = [3u8, 1, 2].map(|i| {
            roster
                .sign(&prepared, i, &keys[usize::from(i - 1)], &mut OsRng)
                .unwrap()
        });
        let mut certificate = Certificate::assemble(&roster, statement, votes).unwrap();
        assert_eq!(certificate.votes.clone().map(|v| v.member), [1, 2, 3]);
        assert!(matches!(certificate.verify(&different), Err(Error::Scope)));
        assert!(matches!(roster.rotate(different), Err(Error::Rotation)));
        certificate.votes.swap(0, 1);
        assert!(matches!(certificate.verify(&roster), Err(Error::Quorum)));
        certificate.votes.swap(0, 1);
        certificate.votes[0].member = 2;
        assert!(matches!(certificate.verify(&roster), Err(Error::Quorum)));
        certificate.votes[0].member = 1;
        certificate.votes[2].member = 4;
        assert!(certificate.verify(&roster).is_err());
        certificate.votes[2].member = 3;
        certificate.statement = outcome(2, 5);
        assert!(certificate.verify(&roster).is_err());
        certificate.statement = Statement::EventCommitment {
            event: [1; 32],
            maturity_us: 2,
            commitment: [3; 32],
        };
        assert!(certificate.verify(&roster).is_err());
        certificate.statement = outcome(1, 5);
        assert!(certificate.verify(&roster).is_ok());
        let (next, _) = setup(2);
        roster.rotate(Roster::new(next).unwrap()).unwrap();
        assert!(matches!(certificate.verify(&roster), Err(Error::Scope)));
    }

    #[test]
    fn evidence_requires_two_valid_conflicting_signatures_and_has_a_stable_id() {
        let (config, keys) = setup(1);
        let roster = Roster::new(config).unwrap();
        let sign = |statement: Statement, member: u8| {
            let vote = roster
                .sign(
                    &roster.prepare(&statement).unwrap(),
                    member,
                    &keys[usize::from(member - 1)],
                    &mut OsRng,
                )
                .unwrap();
            SignedStatement { statement, vote }
        };
        let first = sign(outcome(1, 5), 1);
        let second = sign(outcome(1, 6), 1);
        let evidence = Equivocation::assemble(&roster, first.clone(), second.clone()).unwrap();
        let id = evidence.verify(&roster).unwrap();
        let again =
            Equivocation::assemble(&roster, second.clone(), sign(outcome(1, 5), 1)).unwrap();
        assert_eq!(again.verify(&roster).unwrap(), id);
        assert!(
            Equivocation {
                first: evidence.second.clone(),
                second: evidence.first.clone()
            }
            .verify(&roster)
            .is_err()
        );
        assert!(Equivocation::assemble(&roster, second.clone(), sign(outcome(2, 5), 1)).is_err());
        assert!(Equivocation::assemble(&roster, first.clone(), first.clone()).is_err());
        assert!(Equivocation::assemble(&roster, first.clone(), sign(outcome(1, 6), 2)).is_err());
        let mut forged = second;
        forged.statement = outcome(1, 7);
        assert!(Equivocation::assemble(&roster, first, forged).is_err());

        assert!(matches!(
            BondLedger::new(&roster, [u128::MAX, 1, 0, 0, 0]),
            Err(Error::Bond)
        ));
        let mut bonds = BondLedger::new(&roster, [101, 100, 100, 100, 100]).unwrap();
        let verdict = bonds.slash(&roster, &evidence).unwrap();
        assert_eq!(verdict.evidence, id);
        assert_eq!(
            (
                verdict.member,
                verdict.challenger_reward,
                verdict.treasury_credit
            ),
            (1, 50, 51)
        );
        assert_eq!(bonds.balances(), ([0, 100, 100, 100, 100], 50, 51));
        assert!(matches!(bonds.slash(&roster, &again), Err(Error::NoBond)));
    }
}
