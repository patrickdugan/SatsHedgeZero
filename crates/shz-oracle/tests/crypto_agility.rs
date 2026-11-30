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
    fn to_wire(&self) -> Vec<u8> {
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
