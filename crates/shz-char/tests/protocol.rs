use shz_char::{
    ApplicationVote, BitcoinAnchor, Certificate, Command, CommandBatch, Electorate,
    JournalCheckpoint, Proposal, ProposalContext, ProtocolError, StakeMember, ZERO,
    ingress::{
        EligibilityCut, Gateway, IngressCandidate, IngressPolicy, IngressReceipt, ReceiptTracker,
        intent_digest,
    },
    protocol::{MAX_BATCH_BYTES, MAX_COMMAND_BYTES, MAX_COMMANDS},
    quorum::{ApplicationEquivocation, has_strict_quorum},
    verify_certificate,
};
use shz_dlc::pubkey_x_from_secret;

fn member(i: u8, weight: u64) -> StakeMember {
    StakeMember {
        anchor: [i; 32],
        operator: pubkey_x_from_secret(&[i; 32]).unwrap(),
        weight,
    }
}
fn electorate(weights: &[u64]) -> Electorate {
    Electorate::new(
        [1; 32],
        [2; 32],
        [3; 32],
        BitcoinAnchor {
            height: 100,
            block_hash: [4; 32],
        },
        weights
            .iter()
            .enumerate()
            .map(|(i, w)| member(i as u8 + 1, *w))
            .collect(),
    )
    .unwrap()
}
fn fixture(weights: &[u64]) -> (Electorate, Proposal, CommandBatch) {
    let electorate = electorate(weights);
    let context = ProposalContext {
        network: electorate.network(),
        venue: electorate.venue(),
        domain: electorate.domain(),
        ballot: 0,
        snapshot: electorate.id(),
        anchor: electorate.anchor(),
        parent: ZERO,
        config: [5; 32],
        execution_policy: [6; 32],
        tariff: [7; 32],
    };
    let batch = CommandBatch::new(vec![
        Command {
            kind: 1,
            logical_time_us: 110,
            payload: b"first".to_vec(),
        },
        Command {
            kind: 2,
            logical_time_us: 120,
            payload: b"second".to_vec(),
        },
    ])
    .unwrap();
    let proposal = Proposal::new(
        context,
        &batch,
        (100, 200),
        [8; 32],
        [9; 32],
        JournalCheckpoint {
            records: 1,
            digest: [8; 32],
        },
        JournalCheckpoint {
            records: 3,
            digest: [9; 32],
        },
    )
    .unwrap();
    (electorate, proposal, batch)
}
fn certificate(p: &Proposal, signers: &[u8]) -> Certificate {
    Certificate::new(
        p.digest().unwrap(),
        signers
            .iter()
            .map(|i| ApplicationVote::sign([*i; 32], p, &[*i; 32]).unwrap())
            .collect(),
    )
}

#[test]
fn canonical_encoding_is_explicit_and_stable() {
    let (_, p, batch) = fixture(&[1; 5]);
    assert_eq!(
        hex::encode(batch.canonical_bytes().unwrap()),
        "01000200000001006e0000000000000005000000666972737402007800000000000000060000007365636f6e64"
    );
    assert_eq!(p.canonical_bytes().unwrap().len(), 662);
    let json = serde_json::to_string_pretty(&p).unwrap();
    let recovered: Proposal = serde_json::from_str(&json).unwrap();
    assert_eq!(p.digest(), recovered.digest());
    assert_eq!(p.digest().unwrap().len(), 32);
}

#[test]
fn checked_in_interoperability_vector_matches_canonical_codecs() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../research/shz_char_01/fixtures/canonical_v1.json"
    ))
    .unwrap();
    let e: Electorate = serde_json::from_value(vector["electorate"].clone()).unwrap();
    let p: Proposal = serde_json::from_value(vector["proposal"].clone()).unwrap();
    let b: CommandBatch = serde_json::from_value(vector["batch"].clone()).unwrap();
    let c: Certificate = serde_json::from_value(vector["certificate"].clone()).unwrap();
    assert_eq!(
        vector["encoding"]["electorate_hex"],
        hex::encode(e.canonical_bytes().unwrap())
    );
    assert_eq!(
        vector["encoding"]["batch_hex"],
        hex::encode(b.canonical_bytes().unwrap())
    );
    assert_eq!(
        vector["encoding"]["proposal_hex"],
        hex::encode(p.canonical_bytes().unwrap())
    );
    assert_eq!(vector["hashes"]["electorate"], hex::encode(e.id()));
    assert_eq!(
        vector["hashes"]["commands_root"],
        hex::encode(b.root().unwrap())
    );
    assert_eq!(
        vector["hashes"]["availability_root"],
        hex::encode(b.availability_root().unwrap())
    );
    assert_eq!(
        vector["hashes"]["proposal"],
        hex::encode(p.digest().unwrap())
    );
    assert_eq!(
        vector["hashes"]["certificate"],
        hex::encode(c.digest().unwrap())
    );
    p.validate_payload(&b).unwrap();
    verify_certificate(&p, &c, &e).unwrap();
}

#[test]
fn canonical_order_and_payload_boundaries_are_committed() {
    let (_, p, mut batch) = fixture(&[1; 5]);
    batch.commands[1].logical_time_us = 110;
    let first = batch.root().unwrap();
    batch.commands.reverse();
    assert_ne!(first, batch.root().unwrap());
    assert!(p.validate_payload(&batch).is_err());
    let a = CommandBatch::new(vec![Command {
        kind: 1,
        logical_time_us: 1,
        payload: vec![1, 2],
    }])
    .unwrap();
    let b = CommandBatch::new(vec![
        Command {
            kind: 1,
            logical_time_us: 1,
            payload: vec![1],
        },
        Command {
            kind: 1,
            logical_time_us: 1,
            payload: vec![2],
        },
    ])
    .unwrap();
    assert_ne!(a.root().unwrap(), b.root().unwrap());
}

#[test]
fn proposal_rejects_version_payload_clock_and_checkpoint_mutations() {
    let (_, p, batch) = fixture(&[1; 5]);
    let mut invalid = p.clone();
    invalid.version += 1;
    assert_eq!(invalid.digest(), Err(ProtocolError::Version));
    let mut invalid = p.clone();
    invalid.command_count += 1;
    assert!(invalid.validate_payload(&batch).is_err());
    let mut invalid = p.clone();
    invalid.window_end_us = 120;
    assert_eq!(invalid.validate_payload(&batch), Err(ProtocolError::Clock));
    let mut invalid = p.clone();
    invalid.window_start_us = 111;
    assert_eq!(invalid.validate_payload(&batch), Err(ProtocolError::Clock));
    let mut invalid = p.clone();
    invalid.journal_after.records = invalid.journal_before.records;
    assert!(invalid.digest().is_err());
    let mut invalid = p.clone();
    invalid.post_state = ZERO;
    assert!(invalid.digest().is_err());
    let mut invalid = batch.clone();
    invalid.commands[1].payload.push(0);
    assert_eq!(p.validate_payload(&invalid), Err(ProtocolError::Payload));
    let mut invalid = batch;
    invalid.commands[1].logical_time_us = 109;
    assert_eq!(invalid.validate(), Err(ProtocolError::Clock));
}

#[test]
fn payload_limits_fail_before_admission() {
    assert!(CommandBatch::new(vec![]).is_err());
    let c = Command {
        kind: 1,
        logical_time_us: 1,
        payload: vec![1],
    };
    assert!(CommandBatch::new(vec![c.clone(); MAX_COMMANDS + 1]).is_err());
    assert!(
        Command {
            payload: vec![0; MAX_COMMAND_BYTES + 1],
            ..c.clone()
        }
        .canonical_bytes()
        .is_err()
    );
    assert!(
        Command {
            kind: 0,
            ..c.clone()
        }
        .canonical_bytes()
        .is_err()
    );
    let large = Command {
        payload: vec![1; MAX_COMMAND_BYTES],
        ..c
    };
    assert!(CommandBatch::new(vec![large; MAX_BATCH_BYTES / MAX_COMMAND_BYTES]).is_err());
}

#[test]
fn application_quorum_is_strict_and_weighted() {
    let (e, p, _) = fixture(&[1; 5]);
    let verified = verify_certificate(&p, &certificate(&p, &[1, 2, 3, 4]), &e).unwrap();
    assert_eq!(verified.signed_weight(), 4);
    assert_eq!(verified.total_weight(), 5);
    assert_eq!(verified.digest(), p.digest().unwrap());
    assert!(matches!(
        verify_certificate(&p, &certificate(&p, &[1, 2, 3]), &e),
        Err(ProtocolError::Quorum)
    ));
    let (e, p, _) = fixture(&[1; 3]);
    assert!(matches!(
        verify_certificate(&p, &certificate(&p, &[1, 2]), &e),
        Err(ProtocolError::Quorum)
    ));
    let (e, p, _) = fixture(&[10, 1, 1, 1, 1]);
    assert_eq!(
        verify_certificate(&p, &certificate(&p, &[1]), &e)
            .unwrap()
            .signed_weight(),
        10
    );
}

#[test]
fn duplicate_unknown_and_forged_voters_fail() {
    let (e, p, _) = fixture(&[1; 5]);
    let dup = certificate(&p, &[1, 1, 2, 3]);
    assert!(matches!(
        verify_certificate(&p, &dup, &e),
        Err(ProtocolError::Duplicate)
    ));
    let unknown = certificate(&p, &[1, 2, 3, 6]);
    assert!(matches!(
        verify_certificate(&p, &unknown, &e),
        Err(ProtocolError::UnknownSigner)
    ));
    let mut corrupt = certificate(&p, &[1, 2, 3, 4]);
    corrupt.votes[0].signature.s[0] ^= 1;
    assert!(matches!(
        verify_certificate(&p, &corrupt, &e),
        Err(ProtocolError::Signature)
    ));
    let mut anchor = certificate(&p, &[1, 2, 3, 4]);
    anchor.votes[0].anchor = [5; 32];
    assert!(matches!(
        verify_certificate(&p, &anchor, &e),
        Err(ProtocolError::Signature)
    ));
}

#[test]
fn every_proposal_context_is_bound_to_signatures() {
    let (e, p, _) = fixture(&[1; 5]);
    let cert = certificate(&p, &[1, 2, 3, 4]);
    for i in 0..15 {
        let mut altered = p.clone();
        match i {
            0 => altered.context.network[0] ^= 1,
            1 => altered.context.venue[0] ^= 1,
            2 => altered.context.domain[0] ^= 1,
            3 => altered.context.ballot += 1,
            4 => altered.context.snapshot[0] ^= 1,
            5 => altered.context.anchor.height += 1,
            6 => altered.context.anchor.block_hash[0] ^= 1,
            7 => altered.context.parent[0] ^= 1,
            8 => altered.context.config[0] ^= 1,
            9 => altered.context.execution_policy[0] ^= 1,
            10 => altered.context.tariff[0] ^= 1,
            11 => altered.mark_root[0] ^= 1,
            12 => altered.risk_root[0] ^= 1,
            13 => altered.clearing_root[0] ^= 1,
            _ => altered.journal_after.digest[0] ^= 1,
        }
        assert!(
            verify_certificate(&altered, &cert, &e).is_err(),
            "mutation {i}"
        );
    }
}

#[test]
fn electorate_is_canonical_and_cannot_deserialize_invalid_members() {
    let e = electorate(&[1; 5]);
    let mut reversed = e.members().to_vec();
    reversed.reverse();
    assert_eq!(
        e.id(),
        Electorate::new(e.network(), e.venue(), e.domain(), e.anchor(), reversed)
            .unwrap()
            .id()
    );
    let json = serde_json::to_value(&e).unwrap();
    let restored: Electorate = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(restored, e);
    let mut zero_weight = json.clone();
    zero_weight["members"][0]["weight"] = 0.into();
    assert!(serde_json::from_value::<Electorate>(zero_weight).is_err());
    let mut duplicate = json.clone();
    duplicate["members"][1] = duplicate["members"][0].clone();
    assert!(serde_json::from_value::<Electorate>(duplicate).is_err());
    let mut extra = json;
    extra["trusted"] = true.into();
    assert!(serde_json::from_value::<Electorate>(extra).is_err());
}

#[test]
fn electorate_rejects_duplicate_keys_invalid_curve_keys_and_zero_weights() {
    let e = electorate(&[1; 5]);
    for variant in 0..4 {
        let mut members = e.members().to_vec();
        match variant {
            0 => members[1].operator = members[0].operator,
            1 => members[0].operator = [255; 32],
            2 => members[0].weight = 0,
            _ => members[0].anchor = ZERO,
        }
        assert!(Electorate::new(e.network(), e.venue(), e.domain(), e.anchor(), members).is_err());
    }
}

#[test]
fn certificate_digest_is_independent_of_vote_delivery_order() {
    let (_, p, _) = fixture(&[1; 5]);
    let mut cert = certificate(&p, &[1, 2, 3, 4]);
    let h = cert.digest().unwrap();
    cert.votes.reverse();
    assert_eq!(h, cert.digest().unwrap());
}

#[test]
fn application_equivocation_covers_changed_parent_in_same_ballot() {
    let (e, p, _) = fixture(&[1; 5]);
    let mut other = p.clone();
    other.context.parent = [29; 32];
    let proof = ApplicationEquivocation {
        first: p.clone(),
        second: other.clone(),
        first_vote: ApplicationVote::sign([1; 32], &p, &[1; 32]).unwrap(),
        second_vote: ApplicationVote::sign([1; 32], &other, &[1; 32]).unwrap(),
    };
    assert_eq!(proof.verify(&e).unwrap(), [1; 32]);
    let mut different_ballot = proof;
    different_ballot.second.context.ballot += 1;
    assert!(different_ballot.verify(&e).is_err());
}

#[test]
fn checked_u128_arithmetic_and_finite_quorum_intersection() {
    assert!(!has_strict_quorum(2, 3).unwrap());
    assert!(has_strict_quorum(3, 3).unwrap());
    assert!(has_strict_quorum(u128::MAX, u128::MAX).is_err());
    assert!(has_strict_quorum(2, 1).is_err());
    assert!(has_strict_quorum(0, 0).is_err());
    let mut pairs = 0usize;
    for a in 1..=4u128 {
        for b in 1..=4u128 {
            for c in 1..=4u128 {
                for d in 1..=4u128 {
                    for e in 1..=4u128 {
                        let weights = [a, b, c, d, e];
                        let total = weights.iter().sum();
                        let sum = |mask: u32| {
                            weights
                                .iter()
                                .enumerate()
                                .filter(|(i, _)| mask & (1 << i) != 0)
                                .map(|(_, w)| *w)
                                .sum::<u128>()
                        };
                        let quorums: Vec<_> = (1..32u32)
                            .filter(|mask| has_strict_quorum(sum(*mask), total).unwrap())
                            .collect();
                        for (i, x) in quorums.iter().enumerate() {
                            for y in &quorums[i..] {
                                pairs += 1;
                                assert!(3 * sum(*x & *y) > total);
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(pairs, 36_024);
}

fn ingress_policy() -> IngressPolicy {
    IngressPolicy {
        network: [1; 32],
        venue: [2; 32],
        gateways: (1..=3)
            .map(|i| Gateway {
                key: pubkey_x_from_secret(&[i; 32]).unwrap(),
                session: [20 + i; 32],
            })
            .collect(),
        required_receipts: 2,
        max_clock_skew_us: 5,
    }
}
fn receipt(payload: &[u8], gateway: u8, counter: u64, time: u64) -> IngressReceipt {
    IngressReceipt::sign(
        [1; 32],
        [2; 32],
        [20 + gateway; 32],
        counter,
        intent_digest(payload).unwrap(),
        time,
        200,
        &[gateway; 32],
    )
    .unwrap()
}

#[test]
fn ingress_replays_are_idempotent_and_counter_reset_fails() {
    let policy = ingress_policy();
    let mut tracker = ReceiptTracker::default();
    let a = receipt(b"a", 1, 1, 100);
    assert!(tracker.observe(&a, &policy, 100).unwrap());
    assert!(!tracker.observe(&a, &policy, 100).unwrap());
    assert_eq!(
        tracker.observe(&receipt(b"b", 1, 1, 100), &policy, 100),
        Err(ProtocolError::Replay)
    );
    assert_eq!(
        tracker.observe(&receipt(b"b", 1, 2, 99), &policy, 100),
        Err(ProtocolError::Replay)
    );
    let mut wrong_session = receipt(b"b", 1, 2, 101);
    wrong_session.session = [99; 32];
    assert!(tracker.observe(&wrong_session, &policy, 101).is_err());
    assert!(
        tracker
            .observe(&receipt(b"b", 1, 2, 101), &policy, 101)
            .unwrap()
    );
}

#[test]
fn ingress_receipts_cannot_change_intent_time_or_gateway() {
    let policy = ingress_policy();
    let good = receipt(b"a", 1, 1, 100);
    for variant in 0..5 {
        let mut r = good.clone();
        match variant {
            0 => r.intent[0] ^= 1,
            1 => r.received_us += 1,
            2 => r.expires_us += 1,
            3 => r.counter += 1,
            _ => r.gateway = pubkey_x_from_secret(&[2; 32]).unwrap(),
        }
        assert!(r.verify(&policy, 100).is_err());
    }
    assert_eq!(
        receipt(b"b", 1, 1, 106).verify(&policy, 100),
        Err(ProtocolError::Clock)
    );
    assert_eq!(good.verify(&policy, 200), Err(ProtocolError::Clock));
}

#[test]
fn deterministic_eligibility_and_omission_checks() {
    let policy = ingress_policy();
    let a = IngressCandidate {
        payload: b"a".to_vec(),
        receipts: vec![
            receipt(b"a", 1, 1, 100),
            receipt(b"a", 2, 1, 110),
            receipt(b"a", 3, 1, 120),
        ],
    };
    let b = IngressCandidate {
        payload: b"b".to_vec(),
        receipts: vec![receipt(b"b", 1, 2, 121), receipt(b"b", 2, 2, 121)],
    };
    let cut = EligibilityCut::build(&policy, 130, &[b.clone(), a.clone()]).unwrap();
    assert_eq!(cut, EligibilityCut::build(&policy, 130, &[a, b]).unwrap());
    assert_eq!(cut.intents[0].eligible_at_us, 110);
    assert_eq!(
        cut.verify_inclusion(&[intent_digest(b"a").unwrap()]),
        Err(ProtocolError::Omission)
    );
    cut.verify_inclusion(&[intent_digest(b"a").unwrap(), intent_digest(b"b").unwrap()])
        .unwrap();
    assert!(cut.digest().is_ok());
}

#[test]
fn future_cut_receipts_duplicate_gateways_and_reused_counters_fail() {
    let policy = ingress_policy();
    let future = IngressCandidate {
        payload: b"a".to_vec(),
        receipts: vec![receipt(b"a", 1, 1, 100), receipt(b"a", 2, 1, 102)],
    };
    assert_eq!(
        EligibilityCut::build(&policy, 100, &[future]),
        Err(ProtocolError::Quorum)
    );
    let duplicate = IngressCandidate {
        payload: b"a".to_vec(),
        receipts: vec![receipt(b"a", 1, 1, 100), receipt(b"a", 1, 1, 100)],
    };
    assert_eq!(
        EligibilityCut::build(&policy, 100, &[duplicate]),
        Err(ProtocolError::Duplicate)
    );
    let candidates = [
        IngressCandidate {
            payload: b"a".to_vec(),
            receipts: vec![receipt(b"a", 1, 1, 100), receipt(b"a", 2, 1, 100)],
        },
        IngressCandidate {
            payload: b"b".to_vec(),
            receipts: vec![receipt(b"b", 1, 1, 100), receipt(b"b", 2, 2, 100)],
        },
    ];
    assert_eq!(
        EligibilityCut::build(&policy, 100, &candidates),
        Err(ProtocolError::Replay)
    );
}

#[test]
fn eligibility_bounds_include_signature_evidence_before_verification() {
    let policy = ingress_policy();
    let payload = vec![7; shz_char::protocol::MAX_COMMAND_BYTES];
    let evidence = receipt(&payload, 1, 1, 100);
    // Payload alone is exactly the 8 MiB bound; receipts and framing exceed it.
    // Duplicate candidates would otherwise fail later, after signature work.
    let candidates = vec![
        IngressCandidate {
            payload,
            receipts: vec![evidence]
        };
        8
    ];
    assert_eq!(
        EligibilityCut::build(&policy, 100, &candidates),
        Err(ProtocolError::Bounds("eligibility bytes or receipts"))
    );
    let cut = EligibilityCut::build(&policy, 100, &[]).unwrap();
    assert_eq!(
        cut.verify_inclusion(&vec![[1; 32]; shz_char::protocol::MAX_COMMANDS + 1]),
        Err(ProtocolError::Bounds("inclusion count"))
    );
}

#[test]
fn eligibility_rejects_gateway_counter_clock_contradiction() {
    let policy = ingress_policy();
    let candidates = [
        IngressCandidate {
            payload: b"a".to_vec(),
            receipts: vec![receipt(b"a", 1, 1, 101), receipt(b"a", 2, 1, 100)],
        },
        IngressCandidate {
            payload: b"b".to_vec(),
            receipts: vec![receipt(b"b", 1, 2, 100), receipt(b"b", 2, 2, 101)],
        },
    ];
    assert_eq!(
        EligibilityCut::build(&policy, 110, &candidates),
        Err(ProtocolError::Replay)
    );
}

#[test]
fn batched_receipt_tracking_orders_counters_and_rolls_back_failed_batch() {
    let policy = ingress_policy();
    let mut tracker = ReceiptTracker::default();
    let first = receipt(b"a", 1, 1, 100);
    let second = receipt(b"b", 1, 2, 101);
    assert_eq!(
        tracker
            .observe_batch(&[second, first], &policy, 110)
            .unwrap(),
        2
    );
    let third = receipt(b"c", 1, 3, 102);
    let mut fourth = receipt(b"d", 1, 4, 103);
    fourth.signature.s[0] ^= 1;
    assert!(
        tracker
            .observe_batch(&[third.clone(), fourth], &policy, 110)
            .is_err()
    );
    assert!(tracker.observe(&third, &policy, 110).unwrap());
}
