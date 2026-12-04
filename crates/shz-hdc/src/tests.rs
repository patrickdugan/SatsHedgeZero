use super::*;
use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use shz_pq::{
    HybridSigningKey,
    oracle::{OracleCertificate, OracleMember, OraclePolicy, OracleStatement, OracleVote},
};

struct Fixture {
    keys: Vec<HybridSigningKey>,
    policy: OraclePolicy,
    spec: InverseContractSpec,
    plan: HdcPlan,
    funding_keys: [SigningKey; 2],
}

impl Fixture {
    fn new() -> Self {
        let keys: Vec<_> = (0..MEMBER_COUNT)
            .map(|_| HybridSigningKey::generate())
            .collect();
        let members = keys
            .iter()
            .enumerate()
            .map(|(i, key)| OracleMember {
                signer_id: [i as u8 + 1; 32],
                public_key: key.public_key(),
            })
            .collect();
        let policy = OraclePolicy::new([0x11; 32], [0x22; 32], 7, members).unwrap();
        let funding_keys = funding_keys();
        let parameters = HdcParameters {
            chain_id: policy.chain_id(),
            deployment_id: policy.deployment_id(),
            contract_id: [0x33; 32],
            event_id: [0x44; 32],
            oracle_epoch: policy.epoch(),
            policy_hash: policy.policy_hash(),
            member_ids: policy.signer_ids().try_into().unwrap(),
            funding_pubkeys: funding_keys.each_ref().map(|k| {
                k.verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap()
            }),
            long_script_pubkey: [&[0, 20][..], &[0x55; 20]].concat(),
            short_script_pubkey: [&[0, 20][..], &[0x66; 20]].concat(),
            maturity_height: 130,
            refund_height: 140,
            miner_fee_sats: 10_000,
        };
        let spec = InverseContractSpec::from_leverages_v0(1, 8, 10_000, 10_000).unwrap();
        let schedule = HdcSchedule::new(parameters, &spec, 4, 4_000_000, &policy).unwrap();
        assert_eq!(schedule.ranges().len(), 4);
        let plan = make_plan(schedule);
        Self {
            keys,
            policy,
            spec,
            plan,
            funding_keys,
        }
    }
    fn certificate(&self, price: u64, members: &[usize]) -> VerifiedOracleCertificate {
        self.certificate_for_event(price, members, self.plan.schedule.parameters.event_id)
    }
    fn certificate_for_event(
        &self,
        price: u64,
        members: &[usize],
        event: Hash,
    ) -> VerifiedOracleCertificate {
        let statement = OracleStatement::new(
            &self.policy,
            event,
            outcome_digest(&event, self.policy.epoch(), price),
            1_000,
            2_000,
        )
        .unwrap();
        let votes = members
            .iter()
            .map(|i| {
                OracleVote::sign(
                    statement.clone(),
                    self.policy.members()[*i].signer_id,
                    &self.keys[*i],
                )
                .unwrap()
            })
            .collect();
        OracleCertificate::new(statement, votes)
            .verify(&self.policy, 1_500)
            .unwrap()
    }
    fn releases(&self, price: u64, members: &[usize]) -> Vec<HashRelease> {
        let index = self.plan.schedule.cet_index(price).unwrap() as u32;
        members
            .iter()
            .map(|i| {
                let member_id = self.plan.schedule.parameters.member_ids[*i];
                HashRelease {
                    member_id,
                    secret: derive_release_secret(
                        &[0xa0 + *i as u8; 32],
                        &self.plan.schedule.context_hash,
                        &member_id,
                        index,
                    ),
                }
            })
            .collect()
    }
    fn session(&self) -> HdcSession {
        HdcSession::open(
            self.plan.clone(),
            BtcOutPoint {
                txid: [0x77; 32],
                vout: 2,
            },
            self.plan.plan_hash(),
        )
        .unwrap()
    }
}

fn funding_keys() -> [SigningKey; 2] {
    let a = SigningKey::from_bytes((&[1u8; 32]).into()).unwrap();
    let b = SigningKey::from_bytes((&[2u8; 32]).into()).unwrap();
    let mut keys = [a, b];
    keys.sort_by_key(|k| k.verifying_key().to_encoded_point(true).as_bytes().to_vec());
    keys
}

fn make_plan(schedule: HdcSchedule) -> HdcPlan {
    let commitments = (0..schedule.ranges().len())
        .flat_map(|index| {
            schedule
                .parameters
                .member_ids
                .iter()
                .enumerate()
                .map(move |(i, member)| (index, i, *member))
        })
        .map(|(index, i, member_id)| HashlockCommitment {
            cet_index: index as u32,
            member_id,
            digest: release_commitment(&derive_release_secret(
                &[0xa0 + i as u8; 32],
                &schedule.context_hash,
                &member_id,
                index as u32,
            )),
        })
        .collect();
    HdcPlan::new(schedule, commitments).unwrap()
}

fn sign(spend: &PreparedSpend, keys: &[SigningKey; 2]) -> [Vec<u8>; 2] {
    keys.each_ref().map(|key| {
        let signature: Signature = key.sign_prehash(&spend.signature_hash()).unwrap();
        let signature = signature.normalize_s().unwrap_or(signature);
        let mut bytes = signature.to_der().as_bytes().to_vec();
        bytes.push(1);
        bytes
    })
}

#[test]
fn compressed_ranges_cover_domain_with_bounded_error_and_conservation() {
    let f = Fixture::new();
    for price in 0..16 {
        let i = f.plan.schedule.cet_index(price).unwrap();
        let payout = f.plan.schedule.ranges()[i].payout;
        assert_eq!(payout.total_sats(), f.spec.total_collateral_sats());
        assert!(
            payout
                .long_sats
                .abs_diff(f.spec.payout_at_price(price).long_sats)
                <= 4_000_000
        );
    }
    assert_eq!(
        f.plan.schedule.cet_index(16),
        Err(HdcError::OutcomeOutsideDomain)
    );
    assert_eq!(
        f.plan.schedule.cet_index(u64::MAX),
        Err(HdcError::OutcomeOutsideDomain)
    );
    assert_eq!(
        f.plan.schedule.ranges(),
        shz_margin::compress_cet_ranges(&f.spec, 4, 4_000_000).unwrap()
    );
}

#[test]
fn monetary_and_identity_bounds_fail_before_construction() {
    let f = Fixture::new();
    let mut spec = f.spec.clone();
    spec.usd_notional = u64::MAX;
    assert!(HdcSchedule::new(f.plan.schedule.parameters.clone(), &spec, 4, 0, &f.policy).is_err());
    spec = f.spec.clone();
    spec.long_margin_sats = u64::MAX;
    assert!(HdcSchedule::new(f.plan.schedule.parameters.clone(), &spec, 4, 0, &f.policy).is_err());
    let mut p = f.plan.schedule.parameters.clone();
    p.member_ids.swap(0, 1);
    assert!(HdcSchedule::new(p, &f.spec, 4, 0, &f.policy).is_err());
    let mut p = f.plan.schedule.parameters.clone();
    p.funding_pubkeys[1] = p.funding_pubkeys[0];
    assert!(HdcSchedule::new(p, &f.spec, 4, 0, &f.policy).is_err());
    let mut p = f.plan.schedule.parameters.clone();
    p.refund_height = LOCKTIME_THRESHOLD;
    assert!(HdcSchedule::new(p, &f.spec, 4, 0, &f.policy).is_err());
}

#[test]
fn commitment_matrix_rejects_missing_reordered_and_reused_entries() {
    let f = Fixture::new();
    let mut c = f.plan.commitments.clone();
    c.pop();
    assert!(HdcPlan::new(f.plan.schedule.clone(), c).is_err());
    let mut c = f.plan.commitments.clone();
    c.swap(0, 1);
    assert!(HdcPlan::new(f.plan.schedule.clone(), c).is_err());
    let mut c = f.plan.commitments.clone();
    c[5].digest = c[0].digest;
    assert!(HdcPlan::new(f.plan.schedule.clone(), c).is_err());
}

#[test]
fn context_binds_contract_event_outputs_fees_and_openings() {
    let f = Fixture::new();
    let original = f.plan.schedule.context_hash;
    for field in 0..4 {
        let mut p = f.plan.schedule.parameters.clone();
        match field {
            0 => p.contract_id[0] ^= 1,
            1 => p.event_id[0] ^= 1,
            2 => p.long_script_pubkey[2] ^= 1,
            _ => p.miner_fee_sats += 1,
        }
        let alternate = HdcSchedule::new(p, &f.spec, 4, 4_000_000, &f.policy).unwrap();
        assert_ne!(alternate.context_hash, original);
        assert_ne!(
            derive_release_secret(&[9; 32], &original, &[1; 32], 0),
            derive_release_secret(&[9; 32], &alternate.context_hash, &[1; 32], 0)
        );
    }
    assert_ne!(
        derive_release_secret(&[9; 32], &original, &[1; 32], 0),
        derive_release_secret(&[9; 32], &original, &[1; 32], 1)
    );
}

#[test]
fn real_quorum_prepares_all_four_branches_and_verifies_both_transaction_signatures() {
    let f = Fixture::new();
    for price in [1, 4, 6, 9] {
        let cert = f.certificate(price, &[0, 2, 4]);
        let releases = f.releases(price, &[0, 2, 4]);
        let mut session = f.session();
        let spend = session
            .prepare_cet(&cert, price, &releases, 130, 1_500)
            .unwrap();
        let signatures = sign(&spend, &f.funding_keys);
        let raw = spend.finalize(&signatures).unwrap();
        assert_eq!(&raw[..6], &[2, 0, 0, 0, 0, 1]);
        assert_eq!(
            spend.outputs().iter().map(|x| x.0).sum::<u64>() + 10_000,
            spend.funding_value_sats()
        );
        assert_eq!(
            session
                .prepare_cet(&cert, price, &releases, 130, 1_500)
                .err(),
            Some(HdcError::AlreadyPrepared)
        );
    }
}

#[test]
fn duplicate_insufficient_unknown_and_wrong_openings_fail_without_state_change() {
    let f = Fixture::new();
    let cert = f.certificate(9, &[0, 1, 2]);
    let valid = f.releases(9, &[0, 1, 2]);
    let mut cases = vec![
        f.releases(9, &[0, 1]),
        f.releases(9, &[0, 0, 1]),
        f.releases(9, &[0, 1, 4]),
    ];
    let mut wrong = valid.clone();
    wrong[0].secret[0] ^= 1;
    cases.push(wrong);
    let mut unknown = valid.clone();
    unknown[0].member_id = [255; 32];
    cases.push(unknown);
    cases.push(f.releases(4, &[0, 1, 2]));
    for releases in cases {
        let mut session = f.session();
        assert!(
            session
                .prepare_cet(&cert, 9, &releases, 130, 1_500)
                .is_err()
        );
        assert_eq!(session.state(), &SessionState::AwaitingOutcome);
    }
}

#[test]
fn certificate_must_authenticate_exact_price_event_and_current_time() {
    let f = Fixture::new();
    let cert = f.certificate(9, &[0, 1, 2]);
    let releases = f.releases(9, &[0, 1, 2]);
    assert_eq!(
        f.session()
            .prepare_cet(&cert, 10, &releases, 130, 1_500)
            .err(),
        Some(HdcError::CertificateMismatch)
    );
    let foreign = f.certificate_for_event(9, &[0, 1, 2], [0xab; 32]);
    assert_eq!(
        f.session()
            .prepare_cet(&foreign, 9, &releases, 130, 1_500)
            .err(),
        Some(HdcError::CertificateMismatch)
    );
    for now in [999, 2_000, u64::MAX] {
        assert_eq!(
            f.session().prepare_cet(&cert, 9, &releases, 130, now).err(),
            Some(HdcError::CertificateMismatch)
        );
    }
}

#[test]
fn maturity_and_refund_boundaries_preserve_state_on_failure() {
    let f = Fixture::new();
    let cert = f.certificate(9, &[0, 1, 2]);
    let releases = f.releases(9, &[0, 1, 2]);
    let mut session = f.session();
    assert_eq!(
        session.prepare_cet(&cert, 9, &releases, 129, 1_500).err(),
        Some(HdcError::TooEarly)
    );
    assert_eq!(session.prepare_refund(139).err(), Some(HdcError::TooEarly));
    assert_eq!(session.state(), &SessionState::AwaitingOutcome);
    let spend = session.prepare_refund(140).unwrap();
    assert_eq!(spend.resolution(), &Resolution::Refund);
    assert!(spend.finalize(&sign(&spend, &f.funding_keys)).is_ok());
    assert_eq!(
        session.prepare_cet(&cert, 9, &releases, 140, 1_500).err(),
        Some(HdcError::AlreadyPrepared)
    );
}

#[test]
fn transaction_authorization_binds_outpoint_value_outputs_and_sighash_mode() {
    let f = Fixture::new();
    let mut spend = f.session().prepare_refund(140).unwrap();
    let sigs = sign(&spend, &f.funding_keys);
    let mut wrong_mode = sigs.clone();
    *wrong_mode[0].last_mut().unwrap() = 0x83;
    assert_eq!(spend.finalize(&wrong_mode), Err(HdcError::Signature));
    assert_eq!(
        spend.finalize(&[Vec::new(), sigs[1].clone()]),
        Err(HdcError::Signature)
    );
    spend.funding_value += 1;
    assert_eq!(spend.finalize(&sigs), Err(HdcError::Signature));
    spend.funding_value -= 1;
    spend.outpoint.vout += 1;
    assert_eq!(spend.finalize(&sigs), Err(HdcError::Signature));
    spend.outpoint.vout -= 1;
    spend.outputs[0].1[2] ^= 1;
    assert_eq!(spend.finalize(&sigs), Err(HdcError::Signature));
}

#[test]
fn script_budget_and_plan_pin_are_enforced() {
    let f = Fixture::new();
    let script = f.plan.witness_script().unwrap();
    assert!(script.len() < 3600);
    assert!(opcode_count(&script) + 2 <= 201);
    assert_eq!(&f.plan.script_pubkey().unwrap()[2..], hash(&script));
    assert_eq!(
        HdcSession::open(
            f.plan.clone(),
            BtcOutPoint {
                txid: [1; 32],
                vout: 0
            },
            [0; 32]
        )
        .err(),
        Some(HdcError::PlanMismatch)
    );
    let schedule =
        HdcSchedule::new(f.plan.schedule.parameters.clone(), &f.spec, 4, 0, &f.policy).unwrap();
    assert!(schedule.ranges().len() > MAX_SCRIPT_CETS);
    assert_eq!(
        make_plan(schedule).witness_script(),
        Err(HdcError::ScriptCapacity)
    );
}

#[test]
fn huge_exact_schedule_fails_within_the_construction_budget() {
    let f = Fixture::new();
    let spec = InverseContractSpec::from_leverages_v0(1_000, 100_000, 10_000, 10_000).unwrap();
    assert_eq!(
        HdcSchedule::new(f.plan.schedule.parameters.clone(), &spec, 30, 0, &f.policy).err(),
        Some(HdcError::ScheduleTooLarge)
    );
}

#[test]
fn presigned_templates_complete_after_oracle_release_and_allow_refund_recovery() {
    let f = Fixture::new();
    let outpoint = BtcOutPoint {
        txid: [0x77; 32],
        vout: 2,
    };
    let refund_template = f.plan.presign_refund_template(outpoint.clone()).unwrap();
    let refund_signatures = sign(&refund_template.spend, &f.funding_keys);
    let cet_template = f.plan.presign_cet_template(outpoint, 3).unwrap();
    let cet_signatures = sign(&cet_template.spend, &f.funding_keys);
    let certificate = f.certificate(9, &[0, 2, 4]);
    let releases = f.releases(9, &[0, 2, 4]);
    let mut session = f.session();
    let cet = session
        .prepare_cet(&certificate, 9, &releases, 130, 1_500)
        .unwrap();
    assert_eq!(
        cet.unsigned_transaction(),
        cet_template.unsigned_transaction()
    );
    assert!(cet.finalize(&cet_signatures).is_ok());
    assert_eq!(session.prepare_refund(139).err(), Some(HdcError::TooEarly));
    let refund = session.prepare_refund(140).unwrap();
    assert_eq!(
        refund.unsigned_transaction(),
        refund_template.unsigned_transaction()
    );
    assert!(refund.finalize(&refund_signatures).is_ok());
    assert_eq!(
        session.prepare_refund(140).err(),
        Some(HdcError::AlreadyPrepared)
    );
}
