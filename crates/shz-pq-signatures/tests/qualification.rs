use std::{
    fs,
    io::Write,
    process::{self, Command},
};

use sha2::{Digest, Sha256};
use shz_pq_signatures::{
    ChainParameters, Error, Hash, Work,
    few_time::{ForestParameters, ForestPublic, ForestSigner},
    stateful::{ChannelContext, ChannelHead, ChannelSigner, Party, RootPublic, RootSigner},
};

const SEED: Hash = [1; 32];
const DOMAIN: Hash = [2; 32];
const MESSAGE: Hash = [3; 32];

fn context(party: Party) -> ChannelContext {
    ChannelContext {
        genesis: [4; 32],
        deployment: [5; 32],
        channel: [6; 32],
        epoch: 13,
        party,
    }
}

fn digest(seed: u32, iteration: u32) -> Hash {
    Sha256::digest([seed.to_be_bytes(), iteration.to_be_bytes()].concat()).into()
}

#[test]
fn independent_sha256_hmac_known_answers() {
    let temporary = tempfile::tempdir().unwrap();
    let work = &mut Work::default();
    let mut root = RootSigner::create(
        &temporary.path().join("kat.wal"),
        SEED,
        ChainParameters::new(16, 4).unwrap(),
        1,
        work,
    )
    .unwrap();
    let pin = root.reserve(0, &DOMAIN, &MESSAGE, work).unwrap();
    let signature = root.sign_reserved(0, &DOMAIN, &MESSAGE, pin, work).unwrap();
    assert_eq!(
        hex::encode(root.public().to_bytes()),
        "0110040174e376eac3fd17506ce75711827e45c5396d2c21c5ffcefb1ad6bcd04513bb3dc470001add3b2aae0e567dbffc7f66ca"
    );
    assert_eq!(
        hex::encode(Sha256::digest(signature)),
        "fdc5e8f2761870f5aece34363b0c95535c5d00f9a0227ec32b62fa79218c99c9"
    );
    let forest =
        ForestSigner::from_synthetic_seed(SEED, ForestParameters::new(16, 2, 2).unwrap(), work);
    let signature = forest.sign(&DOMAIN, &MESSAGE, work);
    assert_eq!(
        hex::encode(forest.public().to_bytes()),
        "011002025263391e246a64504d2d57dbcec8a9cd9210ead6800a5391edcf3941c2e7e5a2aede51ddb4b1c18b53f727f74e82ddc8"
    );
    assert_eq!(
        hex::encode(Sha256::digest(signature)),
        "b3bb988d7047a55af59daf17f937003d19c9766c0b24e1fac545e391e71b8ecc"
    );
}

#[test]
fn encoded_static_root_binds_slot_domain_and_transaction() {
    let work = &mut Work::default();
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("root.wal");
    let p = ChainParameters::new(16, 4).unwrap();
    let mut signer = RootSigner::create(&path, SEED, p, 2, work).unwrap();
    let public = RootPublic::from_bytes(&signer.public().to_bytes()).unwrap();
    assert_eq!(public.budget(), 4);
    let unsigned = signer.checkpoint();
    assert!(matches!(
        signer.reserve(1, &DOMAIN, &MESSAGE, work),
        Err(Error::Sequence)
    ));
    for slot in 0..4 {
        let message = digest(7, slot);
        let pin = signer.reserve(slot, &DOMAIN, &message, work).unwrap();
        let signature = signer
            .sign_reserved(slot, &DOMAIN, &message, pin, work)
            .unwrap();
        assert_eq!(signature.len(), public.signature_bytes());
        assert!(public.verify(&DOMAIN, &message, &signature, work).is_ok());
        assert!(public.verify(&DOMAIN, &MESSAGE, &signature, work).is_err());
        assert!(public.verify(&MESSAGE, &message, &signature, work).is_err());
        assert!(matches!(
            signer.reserve(slot, &DOMAIN, &MESSAGE, work),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            signer.sign_reserved(slot, &DOMAIN, &message, unsigned, work),
            Err(Error::Checkpoint)
        ));
        let mut mutated = signature.clone();
        mutated[1] ^= 1;
        assert!(public.verify(&DOMAIN, &message, &mutated, work).is_err());
        assert!(
            public
                .verify(&DOMAIN, &message, &signature[..signature.len() - 1], work)
                .is_err()
        );
        mutated = signature;
        mutated.push(0);
        assert!(public.verify(&DOMAIN, &message, &mutated, work).is_err());
    }
    assert!(matches!(
        signer.reserve(4, &DOMAIN, &MESSAGE, work),
        Err(Error::Exhausted)
    ));
    assert_eq!(
        signer.persistent_bytes(),
        32 + fs::metadata(&path).unwrap().len()
    );
}

#[test]
fn bilateral_updates_recover_one_signed_successor_and_reject_grafts() {
    let work = &mut Work::default();
    let temporary = tempfile::tempdir().unwrap();
    let first_path = temporary.path().join("first.wal");
    let second_path = temporary.path().join("second.wal");
    let p = ChainParameters::new(16, 4).unwrap();
    let a = context(Party::First);
    let b = context(Party::Second);
    let mut first = ChannelSigner::create(&first_path, SEED, p, a, 2, [0; 32], work).unwrap();
    let mut second = ChannelSigner::create(&second_path, [8; 32], p, b, 2, [0; 32], work).unwrap();
    let origin_a = first.genesis().clone();
    let origin_b = second.genesis().clone();
    assert_eq!(
        ChannelHead::from_bytes(a, &origin_a.to_bytes()).unwrap(),
        origin_a
    );
    assert!(ChannelHead::from_bytes(b, &origin_a.to_bytes()).is_err());

    let x = first.reserve(&origin_a, &MESSAGE, work).unwrap();
    let first_wire = first.sign_reserved(&x, x.checkpoint, work).unwrap();
    drop(first);
    let mut first =
        ChannelSigner::reopen(&first_path, SEED, &origin_a, x.checkpoint, work).unwrap();
    assert!(matches!(
        first.reserve(&origin_a, &DOMAIN, work),
        Err(Error::Conflict)
    ));
    let x = first.reserve(&origin_a, &MESSAGE, work).unwrap();
    assert_eq!(
        first_wire,
        first.sign_reserved(&x, x.checkpoint, work).unwrap()
    );

    let y = second.reserve(&origin_b, &MESSAGE, work).unwrap();
    let second_wire = second.sign_reserved(&y, y.checkpoint, work).unwrap();
    assert!(origin_a.advance(a, MESSAGE, &second_wire, work).is_err());
    assert!(origin_a.advance(b, MESSAGE, &first_wire, work).is_err());
    let mut another_channel = a;
    another_channel.channel[0] ^= 1;
    assert!(
        origin_a
            .advance(another_channel, MESSAGE, &first_wire, work)
            .is_err()
    );
    assert!(origin_a.advance(a, DOMAIN, &first_wire, work).is_err());
    let mut wrong_key = first_wire.clone();
    wrong_key[1] ^= 1;
    assert!(origin_a.advance(a, MESSAGE, &wrong_key, work).is_err());
    let mut wrong_version = first_wire.clone();
    wrong_version[0] ^= 1;
    assert!(origin_a.advance(a, MESSAGE, &wrong_version, work).is_err());

    let head_a = origin_a.advance(a, MESSAGE, &first_wire, work).unwrap();
    let head_b = origin_b.advance(b, MESSAGE, &second_wire, work).unwrap();
    assert_eq!(head_a.slot(), 1);
    assert_eq!(head_a.state(), head_b.state());
    assert!(head_a.advance(a, MESSAGE, &first_wire, work).is_err());
    let x = first.reserve(&head_a, &DOMAIN, work).unwrap();
    let terminal = first.sign_reserved(&x, x.checkpoint, work).unwrap();
    let terminal = head_a.advance(a, DOMAIN, &terminal, work).unwrap();
    assert!(matches!(
        first.reserve(&terminal, &MESSAGE, work),
        Err(Error::Exhausted)
    ));
    assert_eq!(
        ChannelHead::from_bytes(a, &terminal.to_bytes()).unwrap(),
        terminal
    );
}

#[test]
fn crash_child() {
    let Some(path) = std::env::var_os("SHZ_PQ07_CRASH_PATH") else {
        return;
    };
    let work = &mut Work::default();
    let mut signer = RootSigner::create(
        path.as_ref(),
        SEED,
        ChainParameters::new(16, 4).unwrap(),
        1,
        work,
    )
    .unwrap();
    let previous = signer.checkpoint();
    let latest = signer.reserve(0, &DOMAIN, &MESSAGE, work).unwrap();
    // The child exits before producing a signature or returning a Rust destructor.
    println!("{} {}", hex::encode(previous.tag), hex::encode(latest.tag));
    std::io::stdout().flush().unwrap();
    process::exit(79);
}

#[test]
fn crash_after_sync_recovers_reservation_and_detects_rollback_and_torn_tail() {
    let work = &mut Work::default();
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("root.wal");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture"])
        .env("SHZ_PQ07_CRASH_PATH", &path)
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(79), "{child:?}");
    let log = String::from_utf8(child.stdout).unwrap();
    let hexes: Vec<_> = log.split_whitespace().filter(|s| s.len() == 64).collect();
    let pin = |used| shz_pq_signatures::Checkpoint {
        used,
        tag: hex::decode(hexes[used as usize])
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let p = ChainParameters::new(16, 4).unwrap();
    let mut signer = RootSigner::reopen(&path, SEED, p, 1, pin(0), work).unwrap();
    assert!(matches!(
        RootSigner::reopen(&path, SEED, p, 1, pin(0), work),
        Err(Error::Locked)
    ));
    assert!(matches!(
        signer.reserve(0, &DOMAIN, &[9; 32], work),
        Err(Error::Conflict)
    ));
    assert_eq!(signer.reserve(0, &DOMAIN, &MESSAGE, work).unwrap(), pin(1));
    let recovered = signer
        .sign_reserved(0, &DOMAIN, &MESSAGE, pin(1), work)
        .unwrap();
    assert!(
        signer
            .public()
            .verify(&DOMAIN, &MESSAGE, &recovered, work)
            .is_ok()
    );
    drop(signer);

    let bytes = fs::read(&path).unwrap();
    let mut damaged = bytes.clone();
    damaged[50] ^= 1;
    fs::write(&path, damaged).unwrap();
    assert!(matches!(
        RootSigner::reopen(&path, SEED, p, 1, pin(0), work),
        Err(Error::Journal)
    ));
    fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    assert!(matches!(
        RootSigner::reopen(&path, SEED, p, 1, pin(0), work),
        Err(Error::Journal)
    ));
    fs::write(&path, &bytes[..32]).unwrap();
    assert!(matches!(
        RootSigner::reopen(&path, SEED, p, 1, pin(1), work),
        Err(Error::Checkpoint)
    ));
}

#[test]
fn stateless_parameter_properties_and_malformed_inputs() {
    let work = &mut Work::default();
    for (width, height, trees) in [(16, 5, 6), (24, 5, 7), (32, 6, 8)] {
        let p = ForestParameters::new(width, height, trees).unwrap();
        let signer = ForestSigner::from_synthetic_seed(SEED, p, work);
        let restored = ForestSigner::from_synthetic_seed(SEED, p, work);
        let public = ForestPublic::from_bytes(&signer.public().to_bytes()).unwrap();
        let another = ForestSigner::from_synthetic_seed(DOMAIN, p, work);
        assert_eq!(p.coverage_exponent(1 << height), 0.0);
        for i in 0..20 {
            let domain = digest(15, i);
            let message = digest(33, i);
            let signature = signer.sign(&domain, &message, work);
            assert_eq!(signature, restored.sign(&domain, &message, work));
            assert_eq!(signature.len(), p.signature_bytes());
            assert!(public.verify(&domain, &message, &signature, work).is_ok());
            assert!(public.verify(&domain, &MESSAGE, &signature, work).is_err());
            assert!(public.verify(&DOMAIN, &message, &signature, work).is_err());
            assert!(
                another
                    .public()
                    .verify(&domain, &message, &signature, work)
                    .is_err()
            );
            let mut mutated = signature.clone();
            let position = (i as usize * 23) % mutated.len();
            mutated[position] ^= 1;
            assert!(public.verify(&domain, &message, &mutated, work).is_err());
            assert!(
                public
                    .verify(&domain, &message, &signature[1..], work)
                    .is_err()
            );
        }
    }
}

#[test]
fn tiny_stateless_forest_has_a_concrete_selector_collision() {
    let work = &mut Work::default();
    let parameters = ForestParameters::new(16, 2, 2).unwrap();
    let signer = ForestSigner::from_synthetic_seed(SEED, parameters, work);
    let signature = signer.sign(&DOMAIN, &MESSAGE, work);
    let collision = (0..4096).map(|i| digest(901, i)).find(|candidate| {
        *candidate != MESSAGE
            && signer
                .public()
                .verify(&DOMAIN, candidate, &signature, work)
                .is_ok()
    });
    assert!(collision.is_some());
}
