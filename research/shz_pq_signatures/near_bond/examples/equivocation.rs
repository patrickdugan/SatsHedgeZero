//! Generate native oracle evidence for the independently executing NEAR sandbox.
use near_sdk::serde_json::{Value, json};
use rand_core::OsRng;
use shz_oracle::pq_quorum::{
    Equivocation, MarkMode, Roster, RosterConfig, SignedStatement, Statement,
};
use shz_pq_signatures::{Algorithm, SigningKey};

#[derive(Clone, Copy)]
enum Body {
    Attestation,
    WideMark,
    DenseMark,
}

fn mark(outcome: u64, shape: Body) -> Statement {
    const MAX_MARK: usize = 60 * 1024;
    let mut body = json!({
        "schema": "shz-public-relay/v1", "market": "BTC/USD", "data_class": "public_delayed",
        "seq": 1, "slot_us": 1, "status": "VALID", "median_e8": outcome,
        "previous": hex::encode([0; 32]), "padding": null
    });
    let fixed = near_sdk::serde_json::to_vec(&body).unwrap().len() - 4; // padding's null
    let available = MAX_MARK - fixed - 2; // padding's quotes or brackets
    body["padding"] = match shape {
        Body::WideMark => json!("x".repeat(available)),
        Body::DenseMark => json!(vec![0; available.div_ceil(2)]),
        Body::Attestation => unreachable!(),
    };
    let size = near_sdk::serde_json::to_vec(&body).unwrap().len();
    assert!((MAX_MARK - 1..=MAX_MARK).contains(&size));
    Statement::Mark { body }
}

fn fixture(
    deployment: [u8; 32],
    epoch: u64,
    algorithm: Algorithm,
    member: u8,
    shape: Body,
) -> Value {
    let keys: [SigningKey; 5] = std::array::from_fn(|i| {
        let seed_bytes = 3 * algorithm.slh_seed_part_bytes().unwrap();
        let seed = vec![10 * epoch as u8 + i as u8; seed_bytes];
        SigningKey::restore_slh(algorithm, epoch, &seed).unwrap()
    });
    let config = RosterConfig {
        deployment,
        epoch,
        members: keys
            .each_ref()
            .map(|key| hex::encode(key.public_key().encode())),
        revoked: [false, false, false, false, epoch == 2],
        mark_mode: MarkMode::Pq,
    };
    let roster = Roster::new(config.clone()).unwrap();
    let signed = |outcome| {
        let statement = match shape {
            Body::WideMark | Body::DenseMark => mark(outcome, shape),
            Body::Attestation => Statement::EventAttestation {
                event: [5; 32],
                maturity_us: 1,
                commitment: [6; 32],
                outcome_e8: outcome,
            },
        };
        let prepared = roster.prepare(&statement).unwrap();
        let vote = roster
            .sign(
                &prepared,
                member,
                &keys[usize::from(member - 1)],
                &mut OsRng,
            )
            .unwrap();
        SignedStatement { statement, vote }
    };
    let evidence = Equivocation::assemble(&roster, signed(100_000), signed(100_001)).unwrap();
    let first = roster.prepare(&evidence.first.statement).unwrap();
    json!({
        "config": config, "member": member,
        "fingerprint": hex::encode(roster.id()),
        "first_decision": hex::encode(first.decision()),
        "evidence_id": hex::encode(evidence.verify(&roster).unwrap()),
        "proof": evidence
    })
}

fn main() {
    let deployment: [u8; 32] = hex::decode(std::env::args().nth(1).expect("deployment hex"))
        .unwrap()
        .try_into()
        .expect("32-byte deployment");
    let cases = json!([
        fixture(
            deployment,
            1,
            Algorithm::SlhDsaShake128f,
            1,
            Body::Attestation
        ),
        fixture(deployment, 2, Algorithm::SlhDsaShake256s, 1, Body::WideMark),
        fixture(
            deployment,
            1,
            Algorithm::SlhDsaShake128f,
            3,
            Body::DenseMark
        ),
        fixture(
            deployment,
            1,
            Algorithm::SlhDsaShake128f,
            2,
            Body::Attestation
        ),
    ]);
    println!("{cases}");
}
