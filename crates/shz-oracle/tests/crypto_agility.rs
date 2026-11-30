//! CRR-04/05: isolated authorization experiment, using synthetic identities.
//! No production relay, Bitcoin transaction, wallet, or node integration.

use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, pubkey_x_from_secret, tagged_hash};

const REGTEST: u8 = 1;
const TESTNET4: u8 = 2;
const SCHEMA_V1: u16 = 1;
const BIP340: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    version: u16,
    algorithm: u16,
    network: u8,
    genesis: [u8; 32],
    policy_id: [u8; 32],
    epoch: u64,
    sequence: u64,
    signer: [u8; 32],
    observation: [u8; 32],
}

impl Header {
    fn wire_body(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(149);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.algorithm.to_be_bytes());
        bytes.push(self.network);
        bytes.extend_from_slice(&self.genesis);
        bytes.extend_from_slice(&self.policy_id);
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.signer);
        bytes.extend_from_slice(&self.observation);
        bytes
    }

    fn digest(&self) -> [u8; 32] {
        tagged_hash(
            b"SatsHedgeZero/CRR/OracleAuthorization/experiment/v1",
            &self.wire_body(),
        )
    }
}

#[derive(Clone, Copy)]
struct Envelope {
    header: Header,
    signature: Bip340Signature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Policy {
    network: u8,
    genesis: [u8; 32],
    policy_id: [u8; 32],
    epoch: u64,
    signer: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reject {
    Network,
    Schema,
    Algorithm,
    Policy,
    Observation,
    Sequence,
    Signature,
    Wire,
    Recovery,
    Persistence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gate {
    policy: Policy,
    next_sequence: u64,
}

impl Gate {
    fn new(policy: Policy, next_sequence: u64) -> Result<Self, Reject> {
        if !matches!(policy.network, REGTEST | TESTNET4) {
            return Err(Reject::Network);
        }
        Ok(Self {
            policy,
            next_sequence,
        })
    }

    fn accept(
        &mut self,
        envelope: &Envelope,
        expected_observation: [u8; 32],
    ) -> Result<(), Reject> {
        let h = &envelope.header;
        if h.version != SCHEMA_V1 {
            return Err(Reject::Schema);
        }
        if h.algorithm != BIP340 {
            return Err(Reject::Algorithm);
        }
        if h.network != self.policy.network || h.genesis != self.policy.genesis {
            return Err(Reject::Network);
        }
        if h.policy_id != self.policy.policy_id
            || h.epoch != self.policy.epoch
            || h.signer != self.policy.signer
        {
            return Err(Reject::Policy);
        }
        if h.observation != expected_observation {
            return Err(Reject::Observation);
        }
        if h.sequence != self.next_sequence {
            return Err(Reject::Sequence);
        }
        let next = self.next_sequence.checked_add(1).ok_or(Reject::Sequence)?;
        bip340_verify(&self.policy.signer, &h.digest(), &envelope.signature)
            .map_err(|_| Reject::Signature)?;
        self.next_sequence = next;
        Ok(())
    }
}

// Public, deterministic test fixtures. Never use these as real keys.
const KEY: [u8; 32] = [0x21; 32];
const OBSERVATION: [u8; 32] = [0x42; 32];

fn fixture(network: u8) -> (Policy, Header) {
    let policy = Policy {
        network,
        genesis: [network; 32], // Synthetic chain identity, not a real genesis.
        policy_id: [0x66; 32],
        epoch: 4,
        signer: pubkey_x_from_secret(&KEY).unwrap(),
    };
    let header = Header {
        version: SCHEMA_V1,
        algorithm: BIP340,
        network: policy.network,
        genesis: policy.genesis,
        policy_id: policy.policy_id,
        epoch: policy.epoch,
        sequence: 7,
        signer: policy.signer,
        observation: OBSERVATION,
    };
    (policy, header)
}

fn signed(header: Header) -> Envelope {
    Envelope {
        signature: bip340_sign(&KEY, &header.digest()).unwrap(),
        header,
    }
}

#[test]
fn authorized_fixture_and_replay_on_both_test_domains() {
    for network in [REGTEST, TESTNET4] {
        let (policy, header) = fixture(network);
        let mut gate = Gate::new(policy, 7).unwrap();
        let envelope = signed(header);
        assert_eq!(gate.accept(&envelope, OBSERVATION), Ok(()));
        assert_eq!(gate.next_sequence, 8);
        assert_eq!(gate.accept(&envelope, OBSERVATION), Err(Reject::Sequence));
        assert_eq!(gate.next_sequence, 8);
    }
}

#[test]
fn mainnet_and_unknown_networks_are_rejected() {
    for network in [0, 3, 255] {
        let (policy, _) = fixture(network);
        assert_eq!(Gate::new(policy, 7), Err(Reject::Network));
    }
}

#[test]
fn authenticated_but_unapproved_metadata_fails_closed() {
    let (policy, h) = fixture(TESTNET4);
    let mut gate = Gate::new(policy, 7).unwrap();
    let cases = [
        (Header { version: 0, ..h }, Reject::Schema),
        (Header { algorithm: 2, ..h }, Reject::Algorithm),
        (Header { network: REGTEST, ..h }, Reject::Network),
        (Header { genesis: [0; 32], ..h }, Reject::Network),
        (Header { policy_id: [0; 32], ..h }, Reject::Policy),
        (Header { epoch: 3, ..h }, Reject::Policy),
        (Header { observation: [0; 32], ..h }, Reject::Observation),
        (Header { sequence: 8, ..h }, Reject::Sequence),
    ];
    for (header, reason) in cases {
        assert_eq!(gate.accept(&signed(header), OBSERVATION), Err(reason));
        assert_eq!(gate.next_sequence, 7);
    }
    assert_eq!(gate.accept(&signed(h), OBSERVATION), Ok(()));
}

#[test]
fn wrong_signer_and_signature_do_not_advance_state() {
    let (policy, h) = fixture(REGTEST);
    let mut gate = Gate::new(policy, 7).unwrap();
    let other_key = [0x22; 32];
    let wrong_signer = Header {
        signer: pubkey_x_from_secret(&other_key).unwrap(),
        ..h
    };
    let wrong_envelope = Envelope {
        header: wrong_signer,
        signature: bip340_sign(&other_key, &wrong_signer.digest()).unwrap(),
    };
    assert_eq!(
        gate.accept(&wrong_envelope, OBSERVATION),
        Err(Reject::Policy)
    );
    let bad_signature = Envelope {
        header: h,
        signature: bip340_sign(&other_key, &h.digest()).unwrap(),
    };
    assert_eq!(
        gate.accept(&bad_signature, OBSERVATION),
        Err(Reject::Signature)
    );
    assert_eq!(gate.next_sequence, 7);
}

#[test]
fn signature_cannot_cross_observation_or_policy_domains() {
    let (policy, h) = fixture(TESTNET4);
    let original = signed(h);
    let changed = Header {
        observation: [0x43; 32],
        ..h
    };
    let envelope = Envelope {
        header: changed,
        ..original
    };
    let mut gate = Gate::new(policy, 7).unwrap();
    assert_eq!(
        gate.accept(&envelope, changed.observation),
        Err(Reject::Signature)
    );
    let next_policy = Policy {
        epoch: 5,
        ..policy
    };
    let changed = Header {
        epoch: 5,
        ..h
    };
    let mut next_gate = Gate::new(next_policy, 7).unwrap();
    assert_eq!(
        next_gate.accept(&Envelope { header: changed, ..original }, OBSERVATION),
        Err(Reject::Signature)
    );
    assert_eq!(next_gate.next_sequence, 7);
}

#[test]
fn sequence_exhaustion_is_atomic() {
    let (policy, h) = fixture(REGTEST);
    let mut gate = Gate::new(policy, u64::MAX).unwrap();
    let h = Header {
        sequence: u64::MAX,
        ..h
    };
    assert_eq!(gate.accept(&signed(h), OBSERVATION), Err(Reject::Sequence));
    assert_eq!(gate.next_sequence, u64::MAX);
}

const ENVELOPE_LEN: usize = 213;

impl Envelope {
    fn to_wire(self) -> Vec<u8> {
        let mut bytes = self.header.wire_body();
        bytes.extend_from_slice(&self.signature.to_bytes());
        bytes
    }

    // All fields have fixed canonical widths. Parsing establishes shape only.
    fn from_wire(bytes: &[u8]) -> Result<Self, Reject> {
        if bytes.len() != ENVELOPE_LEN {
            return Err(Reject::Wire);
        }
        let header = Header {
            version: u16::from_be_bytes(bytes[0..2].try_into().unwrap()),
            algorithm: u16::from_be_bytes(bytes[2..4].try_into().unwrap()),
            network: bytes[4],
            genesis: bytes[5..37].try_into().unwrap(),
            policy_id: bytes[37..69].try_into().unwrap(),
            epoch: u64::from_be_bytes(bytes[69..77].try_into().unwrap()),
            sequence: u64::from_be_bytes(bytes[77..85].try_into().unwrap()),
            signer: bytes[85..117].try_into().unwrap(),
            observation: bytes[117..149].try_into().unwrap(),
        };
        let signature = Bip340Signature {
            r_x: bytes[149..181].try_into().unwrap(),
            s: bytes[181..213].try_into().unwrap(),
        };
        Ok(Self { header, signature })
    }
}

// A test double for a trusted compare-and-swap checkpoint owner. Neither
// filesystem durability nor authenticated storage is implemented here.
struct CheckpointModel {
    head: Gate,
    fail_next_write: bool,
}

impl CheckpointModel {
    fn advance(&mut self, prior: Gate, next: Gate) -> Result<(), Reject> {
        if self.head != prior
            || next.policy != prior.policy
            || prior.next_sequence.checked_add(1) != Some(next.next_sequence)
        {
            return Err(Reject::Recovery);
        }
        if std::mem::take(&mut self.fail_next_write) {
            return Err(Reject::Persistence);
        }
        self.head = next;
        Ok(())
    }
}

impl Gate {
    // The candidate is published only after verification and successful CAS.
    fn accept_checkpointed(
        &mut self,
        store: &mut CheckpointModel,
        envelope: &Envelope,
        expected_observation: [u8; 32],
    ) -> Result<(), Reject> {
        let mut candidate = *self;
        candidate.accept(envelope, expected_observation)?;
        store.advance(*self, candidate)?;
        *self = candidate;
        Ok(())
    }
}

fn recover(candidate: Gate, trusted: Gate) -> Result<Gate, Reject> {
    if candidate != trusted || !matches!(trusted.policy.network, REGTEST | TESTNET4) {
        return Err(Reject::Recovery);
    }
    Ok(candidate)
}

#[test]
fn canonical_envelope_roundtrip_and_exact_length() {
    let (policy, h) = fixture(TESTNET4);
    let wire = signed(h).to_wire();
    assert_eq!(wire.len(), ENVELOPE_LEN);
    let decoded = Envelope::from_wire(&wire).unwrap();
    assert_eq!(decoded.header, h);
    assert_eq!(decoded.to_wire(), wire);
    let mut gate = Gate::new(policy, 7).unwrap();
    assert_eq!(gate.accept(&decoded, OBSERVATION), Ok(()));
    for len in 0..ENVELOPE_LEN {
        assert!(matches!(Envelope::from_wire(&wire[..len]), Err(Reject::Wire)));
    }
    let mut extended = wire;
    extended.push(0);
    assert!(matches!(Envelope::from_wire(&extended), Err(Reject::Wire)));
}

#[test]
fn wire_metadata_and_signature_mutations_fail_closed() {
    let (policy, h) = fixture(REGTEST);
    let wire = signed(h).to_wire();
    // Flip each individual byte once; no mutation is silently normalized.
    for index in 0..wire.len() {
        let mut changed = wire.clone();
        changed[index] ^= 1;
        let decoded = Envelope::from_wire(&changed).unwrap();
        let mut gate = Gate::new(policy, 7).unwrap();
        assert!(gate.accept(&decoded, OBSERVATION).is_err(), "byte {index}");
        assert_eq!(gate.next_sequence, 7);
    }
}

#[test]
fn checkpoint_failure_and_retry_are_atomic() {
    let (policy, h) = fixture(TESTNET4);
    let mut gate = Gate::new(policy, 7).unwrap();
    let original = gate;
    let mut store = CheckpointModel {
        head: original,
        fail_next_write: true,
    };
    let env = signed(h);
    assert_eq!(
        gate.accept_checkpointed(&mut store, &env, OBSERVATION),
        Err(Reject::Persistence)
    );
    assert_eq!(gate, original);
    assert_eq!(store.head, original);
    assert_eq!(
        gate.accept_checkpointed(&mut store, &env, OBSERVATION),
        Ok(())
    );
    assert_eq!(gate, store.head);
    assert_eq!(gate.next_sequence, 8);
}

#[test]
fn stale_worker_cannot_republish_an_accepted_sequence() {
    let (policy, h) = fixture(REGTEST);
    let mut first = Gate::new(policy, 7).unwrap();
    let mut stale = first;
    let mut store = CheckpointModel {
        head: first,
        fail_next_write: false,
    };
    let env = signed(h);
    first
        .accept_checkpointed(&mut store, &env, OBSERVATION)
        .unwrap();
    assert_eq!(
        stale.accept_checkpointed(&mut store, &env, OBSERVATION),
        Err(Reject::Recovery)
    );
    assert_eq!(stale.next_sequence, 7);
    assert_eq!(store.head, first);
}

#[test]
fn recovery_requires_independent_exact_head() {
    let (policy, h) = fixture(TESTNET4);
    let before = Gate::new(policy, 7).unwrap();
    let mut after = before;
    after.accept(&signed(h), OBSERVATION).unwrap();
    assert_eq!(recover(before, after), Err(Reject::Recovery));
    assert_eq!(recover(after, after), Ok(after));
    let wrong_policy = Gate {
        policy: Policy {
            epoch: policy.epoch + 1,
            ..policy
        },
        ..after
    };
    assert_eq!(recover(wrong_policy, after), Err(Reject::Recovery));
    let mut recovered = recover(after, after).unwrap();
    assert_eq!(
        recovered.accept(&signed(h), OBSERVATION),
        Err(Reject::Sequence)
    );
}


// CRR-08: test-only administrative recovery. A separately provisioned HMAC
// key belongs to the trusted owner; an untrusted caller cannot choose it.
// HMAC is symmetric, and the verifier can authorize rotations. This is not
// public-key recovery, a Bitcoin spending rule, or a production key store.
use hmac::{Hmac, Mac};
use sha2::Sha256;

type RecoveryMac = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RotationIntent {
    prior: Gate,
    replacement: Policy,
}

impl RotationIntent {
    fn body(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&SCHEMA_V1.to_be_bytes());
        bytes.extend_from_slice(&BIP340.to_be_bytes());
        for p in [self.prior.policy, self.replacement] {
            bytes.push(p.network);
            bytes.extend_from_slice(&p.genesis);
            bytes.extend_from_slice(&p.policy_id);
            bytes.extend_from_slice(&p.epoch.to_be_bytes());
            bytes.extend_from_slice(&p.signer);
        }
        bytes.extend_from_slice(&self.prior.next_sequence.to_be_bytes());
        bytes
    }

    fn recovery_digest(&self) -> [u8; 32] {
        tagged_hash(
            b"SatsHedgeZero/CRR/RotationAuthority/experiment/v1",
            &self.body(),
        )
    }

    fn possession_digest(&self) -> [u8; 32] {
        tagged_hash(
            b"SatsHedgeZero/CRR/RotationPossession/experiment/v1",
            &self.body(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RotationReject {
    StaleHead,
    Domain,
    Epoch,
    Replacement,
    Authority,
    Possession,
    Persistence,
}

struct RotationOwner {
    store: CheckpointModel,
    recovery_secret: [u8; 32],
}

impl RotationOwner {
    fn rotate(
        &mut self,
        worker: &mut Gate,
        intent: &RotationIntent,
        tag: &[u8; 32],
        possession: &Bip340Signature,
    ) -> Result<(), RotationReject> {
        if *worker != self.store.head || intent.prior != self.store.head {
            return Err(RotationReject::StaleHead);
        }
        let old = self.store.head.policy;
        let new = intent.replacement;
        if !matches!(old.network, REGTEST | TESTNET4)
            || new.network != old.network
            || new.genesis != old.genesis
        {
            return Err(RotationReject::Domain);
        }
        if old.epoch.checked_add(1) != Some(new.epoch) {
            return Err(RotationReject::Epoch);
        }
        if new.policy_id == old.policy_id
            || new.policy_id == [0; 32]
            || new.signer == old.signer
        {
            return Err(RotationReject::Replacement);
        }
        let mut mac = RecoveryMac::new_from_slice(&self.recovery_secret)
            .map_err(|_| RotationReject::Authority)?;
        mac.update(&intent.recovery_digest());
        mac.verify_slice(tag)
            .map_err(|_| RotationReject::Authority)?;
        bip340_verify(&new.signer, &intent.possession_digest(), possession)
            .map_err(|_| RotationReject::Possession)?;

        // A distinct policy epoch invalidates old observations. The trusted
        // owner must durably commit the complete new head before publication.
        // Here only the existing in-memory failure injection is exercised.
        let candidate = Gate {
            policy: new,
            next_sequence: 0,
        };
        if std::mem::take(&mut self.store.fail_next_write) {
            return Err(RotationReject::Persistence);
        }
        self.store.head = candidate;
        *worker = candidate;
        Ok(())
    }
}

// Fixed public fixture keys, solely for regression tests.
const RECOVERY_SECRET: [u8; 32] = [0xA5; 32];
const NEXT_KEY: [u8; 32] = [0x24; 32];

fn recovery_tag(intent: &RotationIntent, secret: &[u8; 32]) -> [u8; 32] {
    let mut mac = RecoveryMac::new_from_slice(secret).unwrap();
    mac.update(&intent.recovery_digest());
    mac.finalize().into_bytes().into()
}

fn possession(intent: &RotationIntent, secret: &[u8; 32]) -> Bip340Signature {
    bip340_sign(secret, &intent.possession_digest()).unwrap()
}

fn rotation_fixture(network: u8) -> (RotationOwner, Gate, RotationIntent) {
    let (policy, _) = fixture(network);
    let gate = Gate::new(policy, 7).unwrap();
    let intent = RotationIntent {
        prior: gate,
        replacement: Policy {
            epoch: policy.epoch + 1,
            policy_id: [0x67; 32],
            signer: pubkey_x_from_secret(&NEXT_KEY).unwrap(),
            ..policy
        },
    };
    let owner = RotationOwner {
        store: CheckpointModel {
            head: gate,
            fail_next_write: false,
        },
        recovery_secret: RECOVERY_SECRET,
    };
    (owner, gate, intent)
}

#[test]
fn recovery_rotates_without_old_key_and_invalidates_old_epoch() {
    for network in [REGTEST, TESTNET4] {
        let (mut owner, mut worker, intent) = rotation_fixture(network);
        let (_, old_header) = fixture(network);
        let tag = recovery_tag(&intent, &RECOVERY_SECRET);
        let pop = possession(&intent, &NEXT_KEY);
        owner.rotate(&mut worker, &intent, &tag, &pop).unwrap();
        assert_eq!(worker.policy, intent.replacement);
        assert_eq!(worker.next_sequence, 0);
        assert_eq!(worker, owner.store.head);
        assert_eq!(
            worker.accept(&signed(old_header), OBSERVATION),
            Err(Reject::Policy)
        );
        let new_header = Header {
            epoch: worker.policy.epoch,
            policy_id: worker.policy.policy_id,
            signer: worker.policy.signer,
            sequence: 0,
            ..old_header
        };
        let new_envelope = Envelope {
            header: new_header,
            signature: bip340_sign(&NEXT_KEY, &new_header.digest()).unwrap(),
        };
        worker
            .accept_checkpointed(&mut owner.store, &new_envelope, OBSERVATION)
            .unwrap();
        assert_eq!(worker.next_sequence, 1);
        assert_eq!(worker, owner.store.head);
    }
}

#[test]
fn compromised_old_key_cannot_substitute_for_recovery_secret() {
    let (mut owner, mut worker, intent) = rotation_fixture(TESTNET4);
    let before = worker;
    // Assume the caller knows the current signing key and their own new key.
    let tag = recovery_tag(&intent, &KEY);
    let pop = possession(&intent, &NEXT_KEY);
    assert_eq!(
        owner.rotate(&mut worker, &intent, &tag, &pop),
        Err(RotationReject::Authority)
    );
    assert_eq!(worker, before);
    assert_eq!(owner.store.head, before);
}

#[test]
fn authorized_rotation_requires_replacement_possession() {
    let (mut owner, mut worker, intent) = rotation_fixture(REGTEST);
    let tag = recovery_tag(&intent, &RECOVERY_SECRET);
    let wrong_pop = possession(&intent, &KEY);
    assert_eq!(
        owner.rotate(&mut worker, &intent, &tag, &wrong_pop),
        Err(RotationReject::Possession)
    );
    assert_eq!(worker, intent.prior);
    assert_eq!(owner.store.head, intent.prior);
}

#[test]
fn authorized_intent_cannot_be_retargeted() {
    let (mut owner, mut worker, intent) = rotation_fixture(TESTNET4);
    let tag = recovery_tag(&intent, &RECOVERY_SECRET);
    let changed = RotationIntent {
        replacement: Policy {
            policy_id: [0x68; 32],
            ..intent.replacement
        },
        ..intent
    };
    let pop = possession(&changed, &NEXT_KEY);
    assert_eq!(
        owner.rotate(&mut worker, &changed, &tag, &pop),
        Err(RotationReject::Authority)
    );
    assert_eq!(worker, intent.prior);
    assert_eq!(owner.store.head, intent.prior);
}

#[test]
fn signed_cross_domain_and_nonmonotone_rotations_are_rejected() {
    let (mut owner, mut worker, intent) = rotation_fixture(TESTNET4);
    let new = intent.replacement;
    let cases = [
        (Policy { network: REGTEST, ..new }, RotationReject::Domain),
        (Policy { genesis: [0; 32], ..new }, RotationReject::Domain),
        (Policy { epoch: new.epoch - 1, ..new }, RotationReject::Epoch),
        (Policy { epoch: new.epoch + 1, ..new }, RotationReject::Epoch),
        (Policy { policy_id: worker.policy.policy_id, ..new }, RotationReject::Replacement),
        (Policy { policy_id: [0; 32], ..new }, RotationReject::Replacement),
        (Policy { signer: worker.policy.signer, ..new }, RotationReject::Replacement),
    ];
    for (replacement, reason) in cases {
        let changed = RotationIntent { replacement, ..intent };
        let tag = recovery_tag(&changed, &RECOVERY_SECRET);
        let pop = possession(&changed, &NEXT_KEY);
        assert_eq!(owner.rotate(&mut worker, &changed, &tag, &pop), Err(reason));
        assert_eq!(worker, intent.prior);
        assert_eq!(owner.store.head, intent.prior);
    }
}

#[test]
fn rotation_is_bound_to_exact_head_and_cannot_replay() {
    let (mut owner, mut worker, intent) = rotation_fixture(REGTEST);
    let mut stale_worker = worker;
    let (_, header) = fixture(REGTEST);
    worker
        .accept_checkpointed(&mut owner.store, &signed(header), OBSERVATION)
        .unwrap();
    let old_tag = recovery_tag(&intent, &RECOVERY_SECRET);
    let old_pop = possession(&intent, &NEXT_KEY);
    assert_eq!(
        owner.rotate(&mut stale_worker, &intent, &old_tag, &old_pop),
        Err(RotationReject::StaleHead)
    );
    assert_eq!(
        owner.rotate(&mut worker, &intent, &old_tag, &old_pop),
        Err(RotationReject::StaleHead)
    );
    let fresh = RotationIntent {
        prior: worker,
        ..intent
    };
    let tag = recovery_tag(&fresh, &RECOVERY_SECRET);
    let pop = possession(&fresh, &NEXT_KEY);
    owner.rotate(&mut worker, &fresh, &tag, &pop).unwrap();
    assert_eq!(
        owner.rotate(&mut worker, &fresh, &tag, &pop),
        Err(RotationReject::StaleHead)
    );
    assert_eq!(worker, owner.store.head);
}

#[test]
fn failed_rotation_persistence_does_not_publish_replacement() {
    let (mut owner, mut worker, intent) = rotation_fixture(REGTEST);
    let tag = recovery_tag(&intent, &RECOVERY_SECRET);
    let pop = possession(&intent, &NEXT_KEY);
    owner.store.fail_next_write = true;
    assert_eq!(
        owner.rotate(&mut worker, &intent, &tag, &pop),
        Err(RotationReject::Persistence)
    );
    assert_eq!(worker, intent.prior);
    assert_eq!(owner.store.head, intent.prior);
    owner.rotate(&mut worker, &intent, &tag, &pop).unwrap();
    assert_eq!(worker, owner.store.head);
}
