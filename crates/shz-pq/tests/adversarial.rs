use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use shz_pq::{
    HybridPublicKey, HybridSigningKey, InMemoryReplayStore, Intent, IntentAction, IntentPolicy,
    PqError, ReplayScope, ReplayStore, SignatureSuite, SignedIntent,
    crypto::{BIP340_SIGNATURE_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES},
    intent::MAX_INTENT_PAYLOAD_BYTES,
    oracle::{
        OracleCertificate, OracleEquivocationEvidence, OracleMember, OraclePolicy, OracleStatement,
        OracleVote,
    },
};

struct IntentFixture {
    key: HybridSigningKey,
    public: HybridPublicKey,
    policy: IntentPolicy,
}

impl IntentFixture {
    fn new() -> Self {
        let key = HybridSigningKey::generate();
        let public = key.public_key();
        let policy = IntentPolicy {
            chain_id: [1; 32],
            deployment_id: [2; 32],
            account_id: [3; 32],
            action: IntentAction::Withdraw,
            policy_hash: [4; 32],
            max_validity_seconds: 60,
        };
        Self {
            key,
            public,
            policy,
        }
    }
    fn signed(&self, nonce: u64) -> SignedIntent {
        SignedIntent::sign(
            Intent::new(
                &self.policy,
                &self.public,
                b"withdraw:1000:registered-destination".to_vec(),
                nonce,
                100,
                160,
            )
            .unwrap(),
            &self.key,
        )
        .unwrap()
    }
}

struct OracleFixture {
    keys: Vec<HybridSigningKey>,
    policy: OraclePolicy,
}

impl OracleFixture {
    fn new() -> Self {
        let keys: Vec<_> = (0..5).map(|_| HybridSigningKey::generate()).collect();
        let members = keys
            .iter()
            .enumerate()
            .map(|(i, key)| OracleMember {
                signer_id: [i as u8 + 1; 32],
                public_key: key.public_key(),
            })
            .collect();
        let policy = OraclePolicy::new([1; 32], [2; 32], 7, members).unwrap();
        Self { keys, policy }
    }
    fn statement(&self) -> OracleStatement {
        OracleStatement::new(&self.policy, [8; 32], [9; 32], 100, 160).unwrap()
    }
    fn vote(&self, index: usize, statement: OracleStatement) -> OracleVote {
        OracleVote::sign(statement, [index as u8 + 1; 32], &self.keys[index]).unwrap()
    }
    fn certificate(&self, count: usize) -> OracleCertificate {
        let statement = self.statement();
        let votes = (0..count)
            .map(|i| self.vote(i, statement.clone()))
            .collect();
        OracleCertificate::new(statement, votes)
    }
}

#[test]
fn real_hybrid_signatures_match_final_standard_sizes_and_wire_roundtrip() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    assert_eq!(fixture.public.ml_dsa65.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
    assert_eq!(signed.signature.bip340.len(), BIP340_SIGNATURE_BYTES);
    assert_eq!(signed.signature.ml_dsa65.len(), ML_DSA_65_SIGNATURE_BYTES);
    signed
        .verify(&fixture.public, &fixture.policy, 100)
        .unwrap();
    let wire = signed.to_wire().unwrap();
    let decoded = SignedIntent::from_wire(&wire).unwrap();
    assert_eq!(decoded, signed);
    assert_eq!(decoded.to_wire().unwrap(), wire);
    decoded
        .verify(&fixture.public, &fixture.policy, 159)
        .unwrap();
}

#[test]
fn either_missing_or_forged_component_rejects_the_hybrid() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    for component in 0..2 {
        for mode in 0..3 {
            let mut attack = signed.clone();
            let bytes = if component == 0 {
                &mut attack.signature.bip340
            } else {
                &mut attack.signature.ml_dsa65
            };
            match mode {
                0 => bytes.clear(),
                1 => bytes[0] ^= 0x80,
                _ => bytes.push(0),
            }
            assert!(
                attack
                    .verify(&fixture.public, &fixture.policy, 110)
                    .is_err()
            );
        }
    }
}

#[test]
fn caller_pinned_keys_reject_attacker_resigned_intents() {
    let fixture = IntentFixture::new();
    let attacker = HybridSigningKey::generate();
    let intent = Intent::new(
        &fixture.policy,
        &attacker.public_key(),
        vec![1],
        0,
        100,
        160,
    )
    .unwrap();
    let forged = SignedIntent::sign(intent, &attacker).unwrap();
    assert_eq!(
        forged.verify(&fixture.public, &fixture.policy, 110),
        Err(PqError::ContextMismatch("key fingerprint"))
    );
    assert!(SignedIntent::sign(fixture.signed(0).intent, &attacker).is_err());
}

#[test]
fn every_intent_field_is_authenticated_even_if_expected_context_changes() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    for field in 0..11 {
        let mut altered = signed.clone();
        let mut expected = fixture.policy.clone();
        match field {
            0 => {
                altered.intent.chain_id[0] ^= 1;
                expected.chain_id = altered.intent.chain_id;
            }
            1 => {
                altered.intent.deployment_id[0] ^= 1;
                expected.deployment_id = altered.intent.deployment_id;
            }
            2 => {
                altered.intent.account_id[0] ^= 1;
                expected.account_id = altered.intent.account_id;
            }
            3 => {
                altered.intent.policy_hash[0] ^= 1;
                expected.policy_hash = altered.intent.policy_hash;
            }
            4 => {
                altered.intent.action = IntentAction::Settle;
                expected.action = IntentAction::Settle;
            }
            5 => altered.intent.nonce += 1,
            6 => altered.intent.valid_from += 1,
            7 => altered.intent.expires_at -= 1,
            8 => altered.intent.payload[0] ^= 1,
            9 => altered.intent.key_fingerprint[0] ^= 1,
            _ => altered.intent.payload.push(0),
        }
        assert!(
            altered.verify(&fixture.public, &expected, 110).is_err(),
            "field {field}"
        );
    }
}

#[test]
fn replayed_context_and_algorithm_downgrades_are_rejected() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    let mut other = fixture.policy.clone();
    other.deployment_id[0] ^= 1;
    assert!(signed.verify(&fixture.public, &other, 110).is_err());
    let mut downgrade = signed.clone();
    downgrade.intent.suite = SignatureSuite::Bip340SlhDsaSha2_192s;
    assert_eq!(
        downgrade.verify(&fixture.public, &fixture.policy, 110),
        Err(PqError::UnsupportedSuite)
    );
    downgrade = signed;
    downgrade.intent.version = 0;
    assert_eq!(
        downgrade.verify(&fixture.public, &fixture.policy, 110),
        Err(PqError::UnsupportedVersion(0))
    );
}

#[test]
fn expiry_is_exclusive_and_ttl_is_enforced() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    assert_eq!(
        signed.verify(&fixture.public, &fixture.policy, 99),
        Err(PqError::NotYetValid)
    );
    assert_eq!(
        signed.verify(&fixture.public, &fixture.policy, 160),
        Err(PqError::Expired)
    );
    let mut shorter = fixture.policy.clone();
    shorter.max_validity_seconds = 59;
    assert_eq!(
        signed.verify(&fixture.public, &shorter, 100),
        Err(PqError::InvalidValidity)
    );
    assert!(Intent::new(&fixture.policy, &fixture.public, vec![], 0, 160, 160).is_err());
    assert!(Intent::new(&fixture.policy, &fixture.public, vec![], 0, 160, 100).is_err());
    assert!(Intent::new(&fixture.policy, &fixture.public, vec![], 0, 100, 161).is_err());
}

#[test]
fn binary_parser_rejects_length_confusion_trailing_bytes_and_unknown_fields() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    let wire = signed.to_wire().unwrap();
    for length in [0, 1, 16, 100, wire.len() - 1] {
        assert!(SignedIntent::from_wire(&wire[..length]).is_err());
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(SignedIntent::from_wire(&trailing).is_err());
    let mut wrong_domain = wire.clone();
    wrong_domain[0] ^= 1;
    assert!(SignedIntent::from_wire(&wrong_domain).is_err());
    let payload_length_offset = b"SHZ/PQ/AgentIntent/v1\0".len() + 4 + 32 * 5 + 2 + 24;
    let mut overlength = wire.clone();
    overlength[payload_length_offset..payload_length_offset + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(SignedIntent::from_wire(&overlength).is_err());
    let mut unknown_suite = wire.clone();
    let suite_offset = b"SHZ/PQ/AgentIntent/v1\0".len() + 2;
    unknown_suite[suite_offset..suite_offset + 2].copy_from_slice(&99u16.to_le_bytes());
    assert_eq!(
        SignedIntent::from_wire(&unknown_suite),
        Err(PqError::UnsupportedSuite)
    );
    let mut json = serde_json::to_value(&signed).unwrap();
    json["classical_only"] = serde_json::json!(true);
    assert!(serde_json::from_value::<SignedIntent>(json).is_err());
}

#[test]
fn payload_limit_is_checked_before_signing_or_admission() {
    let fixture = IntentFixture::new();
    let max = Intent::new(
        &fixture.policy,
        &fixture.public,
        vec![0; MAX_INTENT_PAYLOAD_BYTES],
        0,
        100,
        160,
    )
    .unwrap();
    assert!(max.canonical_bytes().is_ok());
    assert_eq!(
        Intent::new(
            &fixture.policy,
            &fixture.public,
            vec![0; MAX_INTENT_PAYLOAD_BYTES + 1],
            0,
            100,
            160
        ),
        Err(PqError::PayloadTooLarge)
    );
}

#[test]
fn replay_guard_advances_once_and_invalid_signatures_preserve_nonce() {
    let fixture = IntentFixture::new();
    let store = InMemoryReplayStore::new();
    let signed = fixture.signed(0);
    let mut forged = signed.clone();
    forged.signature.ml_dsa65[2] ^= 1;
    assert!(
        forged
            .admit(&fixture.public, &fixture.policy, 110, &store)
            .is_err()
    );
    assert_eq!(store.next_nonce(signed.intent.replay_scope()).unwrap(), 0);
    signed
        .admit(&fixture.public, &fixture.policy, 110, &store)
        .unwrap();
    assert!(matches!(
        signed.admit(&fixture.public, &fixture.policy, 110, &store),
        Err(PqError::NonceMismatch {
            expected: 1,
            actual: 0
        })
    ));
    fixture
        .signed(1)
        .admit(&fixture.public, &fixture.policy, 110, &store)
        .unwrap();
    assert!(matches!(
        fixture
            .signed(4)
            .admit(&fixture.public, &fixture.policy, 110, &store),
        Err(PqError::NonceMismatch {
            expected: 2,
            actual: 4
        })
    ));
}

#[test]
fn nonce_scope_survives_action_key_and_policy_changes() {
    let mut fixture = IntentFixture::new();
    let store = InMemoryReplayStore::new();
    fixture
        .signed(0)
        .admit(&fixture.public, &fixture.policy, 110, &store)
        .unwrap();
    fixture.key = HybridSigningKey::generate();
    fixture.public = fixture.key.public_key();
    fixture.policy.action = IntentAction::Governance;
    fixture.policy.policy_hash = [55; 32];
    assert!(matches!(
        fixture
            .signed(0)
            .admit(&fixture.public, &fixture.policy, 110, &store),
        Err(PqError::NonceMismatch {
            expected: 1,
            actual: 0
        })
    ));
    fixture
        .signed(1)
        .admit(&fixture.public, &fixture.policy, 110, &store)
        .unwrap();
}

#[test]
fn concurrent_replay_admission_has_one_winner() {
    let fixture = IntentFixture::new();
    let signed = fixture.signed(0);
    let store = InMemoryReplayStore::new();
    let winners = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                if signed
                    .admit(&fixture.public, &fixture.policy, 110, &store)
                    .is_ok()
                {
                    winners.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(winners.load(Ordering::SeqCst), 1);
}

#[test]
fn storage_failure_and_nonce_overflow_fail_closed() {
    struct BrokenStore;
    impl ReplayStore for BrokenStore {
        fn consume(&self, _: ReplayScope, _: u64) -> Result<(), PqError> {
            Err(PqError::ReplayStorage)
        }
    }
    let fixture = IntentFixture::new();
    assert!(matches!(
        fixture
            .signed(0)
            .admit(&fixture.public, &fixture.policy, 110, &BrokenStore),
        Err(PqError::ReplayStorage)
    ));
    let signed = fixture.signed(u64::MAX);
    let scope = signed.intent.replay_scope();
    let store = InMemoryReplayStore::with_next_nonces(BTreeMap::from([(scope, u64::MAX)]));
    assert!(matches!(
        signed.admit(&fixture.public, &fixture.policy, 110, &store),
        Err(PqError::NonceExhausted)
    ));
    assert_eq!(store.next_nonce(scope).unwrap(), u64::MAX);
}

#[test]
fn real_three_and_five_member_certificates_verify() {
    let fixture = OracleFixture::new();
    for count in [3, 5] {
        let certificate = fixture.certificate(count);
        let verified = certificate.verify(&fixture.policy, 110).unwrap();
        assert_eq!(verified.signer_ids().len(), count);
        assert_eq!(verified.policy_hash(), fixture.policy.policy_hash());
        assert_eq!(verified.statement(), &certificate.statement);
        let mut reordered = certificate.clone();
        reordered.votes.reverse();
        assert_eq!(
            reordered
                .verify(&fixture.policy, 110)
                .unwrap()
                .certificate_hash(),
            verified.certificate_hash()
        );
    }
}

#[test]
fn committee_enrollment_rejects_duplicate_ids_or_either_component_key() {
    let fixture = OracleFixture::new();
    for component in 0..3 {
        let mut members = fixture.policy.members().to_vec();
        match component {
            0 => members[1].signer_id = members[0].signer_id,
            1 => members[1].public_key.bip340 = members[0].public_key.bip340,
            _ => members[1].public_key.ml_dsa65 = members[0].public_key.ml_dsa65.clone(),
        }
        assert!(matches!(
            OraclePolicy::new([1; 32], [2; 32], 7, members),
            Err(PqError::DuplicateMemberOrKey)
        ));
    }
    assert!(matches!(
        OraclePolicy::new([1; 32], [2; 32], 7, fixture.policy.members()[..4].to_vec()),
        Err(PqError::CommitteeSize)
    ));
    let mut reversed = fixture.policy.members().to_vec();
    reversed.reverse();
    let reordered = OraclePolicy::new([1; 32], [2; 32], 7, reversed).unwrap();
    assert_eq!(reordered.policy_hash(), fixture.policy.policy_hash());
}

#[test]
fn two_members_duplicate_signers_and_unenrolled_signers_fail() {
    let fixture = OracleFixture::new();
    assert!(matches!(
        fixture.certificate(2).verify(&fixture.policy, 110),
        Err(PqError::InsufficientQuorum)
    ));
    let mut duplicate = fixture.certificate(3);
    duplicate.votes[2] = duplicate.votes[0].clone();
    assert!(matches!(
        duplicate.verify(&fixture.policy, 110),
        Err(PqError::DuplicateSigner)
    ));
    let mut outsider = fixture.certificate(3);
    let attacker = HybridSigningKey::generate();
    outsider.votes[2] = OracleVote::sign(outsider.statement.clone(), [99; 32], &attacker).unwrap();
    assert!(matches!(
        outsider.verify(&fixture.policy, 110),
        Err(PqError::UntrustedSigner)
    ));
    let mut too_many = fixture.certificate(5);
    too_many.votes.push(too_many.votes[0].clone());
    assert!(matches!(
        too_many.verify(&fixture.policy, 110),
        Err(PqError::TooManyVotes)
    ));
}

#[test]
fn signer_label_substitution_and_classical_only_votes_fail() {
    let fixture = OracleFixture::new();
    let certificate = fixture.certificate(3);
    let mut label = certificate.clone();
    label.votes[0].signer_id = [5; 32];
    assert!(label.verify(&fixture.policy, 110).is_err());
    for component in 0..2 {
        let mut altered = certificate.clone();
        if component == 0 {
            altered.votes[1].signature.bip340.clear();
        } else {
            altered.votes[1].signature.ml_dsa65.clear();
        }
        assert!(altered.verify(&fixture.policy, 110).is_err());
    }
    let mut extra = certificate;
    let mut invalid = fixture.vote(4, extra.statement.clone());
    invalid.signature.ml_dsa65[0] ^= 1;
    extra.votes.push(invalid);
    assert!(extra.verify(&fixture.policy, 110).is_err());
}

#[test]
fn every_oracle_context_field_and_outcome_is_authenticated() {
    let fixture = OracleFixture::new();
    let certificate = fixture.certificate(3);
    for field in 0..10 {
        let mut altered = certificate.clone();
        match field {
            0 => altered.statement.chain_id[0] ^= 1,
            1 => altered.statement.deployment_id[0] ^= 1,
            2 => altered.statement.event_id[0] ^= 1,
            3 => altered.statement.epoch += 1,
            4 => altered.statement.policy_hash[0] ^= 1,
            5 => altered.statement.outcome[0] ^= 1,
            6 => altered.statement.valid_from += 1,
            7 => altered.statement.expires_at -= 1,
            8 => altered.statement.version = 0,
            _ => altered.statement.suite = SignatureSuite::Bip340SlhDsaSha2_192s,
        }
        for vote in &mut altered.votes {
            vote.statement = altered.statement.clone();
        }
        assert!(
            altered.verify(&fixture.policy, 110).is_err(),
            "field {field}"
        );
    }
    let mut mismatch = certificate;
    mismatch.votes[0].statement.outcome[0] ^= 1;
    assert!(matches!(
        mismatch.verify(&fixture.policy, 110),
        Err(PqError::StatementMismatch)
    ));
}

#[test]
fn certificates_reject_stale_time_and_reconfigured_committees() {
    let fixture = OracleFixture::new();
    let certificate = fixture.certificate(3);
    assert!(matches!(
        certificate.verify(&fixture.policy, 99),
        Err(PqError::NotYetValid)
    ));
    assert!(matches!(
        certificate.verify(&fixture.policy, 160),
        Err(PqError::Expired)
    ));
    let mut members = fixture.policy.members().to_vec();
    members[4].public_key = HybridSigningKey::generate().public_key();
    let rotated = OraclePolicy::new([1; 32], [2; 32], 7, members).unwrap();
    assert!(certificate.verify(&rotated, 110).is_err());
}

#[test]
fn authenticated_conflicting_outcomes_produce_identifiable_equivocation() {
    let fixture = OracleFixture::new();
    let first = fixture.vote(1, fixture.statement());
    let mut different = fixture.statement();
    different.outcome = [77; 32];
    let second = fixture.vote(1, different);
    let evidence = OracleEquivocationEvidence { first, second };
    let verified = evidence.verify(&fixture.policy).unwrap();
    assert_eq!(verified.signer_id(), [2; 32]);
    assert_eq!(verified.event_id(), [8; 32]);
    assert_eq!(verified.epoch(), 7);
    assert_eq!(verified.policy_hash(), fixture.policy.policy_hash());
    assert_ne!(
        verified.statement_hashes()[0],
        verified.statement_hashes()[1]
    );
}

#[test]
fn forged_or_unrelated_equivocation_evidence_is_rejected() {
    let fixture = OracleFixture::new();
    let first = fixture.vote(0, fixture.statement());
    for attack in 0..5 {
        let mut other = fixture.statement();
        if attack != 0 {
            other.outcome = [77; 32];
        }
        if attack == 1 {
            other.event_id = [78; 32];
        }
        if attack == 2 {
            other.epoch += 1;
        }
        let mut second = fixture.vote(if attack == 3 { 1 } else { 0 }, other);
        if attack == 4 {
            second.signature.ml_dsa65[1] ^= 1;
        }
        let evidence = OracleEquivocationEvidence {
            first: first.clone(),
            second,
        };
        assert!(evidence.verify(&fixture.policy).is_err(), "attack {attack}");
    }
}
