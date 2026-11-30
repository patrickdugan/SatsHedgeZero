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
    fn digest(&self) -> [u8; 32] {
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
        tagged_hash(b"SatsHedgeZero/CRR/OracleAuthorization/experiment/v1", &bytes)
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
}

#[derive(Debug, PartialEq, Eq)]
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
