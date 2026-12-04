use rand_core::{CryptoRng, OsRng, RngCore};
use shz_pq_signatures::{
    Action, Algorithm, Envelope, Error, Intent, Policy, PublicKey, SigningKey,
};
use std::num::NonZeroU32;

fn intent() -> Intent<'static> {
    Intent {
        deployment: [1; 32],
        principal: [2; 32],
        request_id: [3; 32],
        action: Action::TradeIntent,
        payload: b"bid lot=7 limit=90000",
    }
}

#[test]
fn hybrid_enforces_canonical_signer_set_action_and_epoch() {
    let mut rng = OsRng;
    let classical = SigningKey::generate(Algorithm::Bip340, 9, &mut rng).unwrap();
    let pq = SigningKey::generate(Algorithm::SlhDsaShake128s, 9, &mut rng).unwrap();
    let keys = vec![pq.public_key().clone(), classical.public_key().clone()];
    for key in &keys {
        assert_eq!(PublicKey::decode(&key.encode()).unwrap(), *key);
    }
    let policy = Policy::all(9, keys).unwrap();
    let intent = intent();
    let a = classical.sign(&policy, &intent, &mut rng).unwrap();
    let b = pq.sign(&policy, &intent, &mut rng).unwrap();
    let envelope = Envelope::assemble(9, vec![b, a.clone()]).unwrap();
    let mut wire = envelope.encode();
    let received = Envelope::decode(&wire).unwrap();
    assert_eq!(received.encode(), wire);
    assert!(policy.verify(&intent, &received).is_ok());
    let replacement = SigningKey::generate(Algorithm::Bip340, 9, &mut rng).unwrap();
    let substituted_policy = Policy::all(
        9,
        vec![replacement.public_key().clone(), pq.public_key().clone()],
    )
    .unwrap();
    assert_eq!(
        substituted_policy.verify(&intent, &received),
        Err(Error::BadSignature)
    );
    assert_eq!(
        policy.verify(&intent, &Envelope::assemble(9, vec![a.clone()]).unwrap()),
        Err(Error::Policy)
    );
    assert!(matches!(
        Envelope::assemble(9, vec![a.clone(), a]),
        Err(Error::Malformed)
    ));

    for changed in [
        Intent {
            deployment: [4; 32],
            ..intent
        },
        Intent {
            principal: [4; 32],
            ..intent
        },
        Intent {
            request_id: [4; 32],
            ..intent
        },
        Intent {
            action: Action::CancelIntent,
            ..intent
        },
        Intent {
            action: Action::ChannelAcknowledgement,
            ..intent
        },
        Intent {
            payload: b"bid lot=8 limit=90000",
            ..intent
        },
    ] {
        assert_eq!(policy.verify(&changed, &received), Err(Error::BadSignature));
    }

    let rotated_keys = [classical.public_key(), pq.public_key()]
        .map(|key| PublicKey::new(key.algorithm(), 10, key.as_bytes()).unwrap());
    let rotated = Policy::all(10, rotated_keys.into()).unwrap();
    assert_eq!(rotated.verify(&intent, &received), Err(Error::Epoch));
    wire[12] = 10;
    let relabelled = Envelope::decode(&wire).unwrap();
    assert_eq!(
        rotated.verify(&intent, &relabelled),
        Err(Error::BadSignature)
    );

    wire[12] = 9;
    wire.push(0);
    assert!(matches!(Envelope::decode(&wire), Err(Error::Malformed)));
    wire.pop();
    wire[4] = 2;
    assert!(matches!(Envelope::decode(&wire), Err(Error::Malformed)));
    wire[4] = 1;
    *wire.last_mut().unwrap() ^= 1;
    let corrupted = Envelope::decode(&wire).unwrap();
    assert_eq!(policy.verify(&intent, &corrupted), Err(Error::BadSignature));
}

struct UnavailableEntropy;

impl CryptoRng for UnavailableEntropy {}

impl RngCore for UnavailableEntropy {
    fn next_u32(&mut self) -> u32 {
        panic!("the signer must use fallible entropy")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("the signer must use fallible entropy")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("the signer must use fallible entropy")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        Err(rand_core::Error::from(
            NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
        ))
    }
}

#[test]
fn failed_entropy_produces_no_signature_and_allows_retry() {
    for algorithm in [Algorithm::Bip340, Algorithm::SlhDsaShake128f] {
        assert!(matches!(
            SigningKey::generate(algorithm, 2, &mut UnavailableEntropy),
            Err(Error::KeyGeneration)
        ));
        let key = SigningKey::generate(algorithm, 2, &mut OsRng).unwrap();
        let policy = Policy::all(2, vec![key.public_key().clone()]).unwrap();
        let intent = intent();
        assert!(matches!(
            key.sign(&policy, &intent, &mut UnavailableEntropy),
            Err(Error::Signing)
        ));
        let ok = key.sign(&policy, &intent, &mut OsRng).unwrap();
        assert!(
            policy
                .verify(&intent, &Envelope::assemble(2, vec![ok]).unwrap())
                .is_ok()
        );
    }
}

#[cfg(not(feature = "lattice-comparison"))]
#[test]
fn lattice_identifiers_fail_closed_by_default() {
    assert_eq!(Algorithm::try_from(0x20), Err(Error::UnsupportedAlgorithm));
    assert!(matches!(
        SigningKey::generate(Algorithm::MlDsa65, 2, &mut OsRng),
        Err(Error::UnsupportedAlgorithm)
    ));
}

#[test]
#[cfg(not(feature = "shrincs-reference"))]
fn shrincs_identifier_fails_closed_without_the_reference() {
    assert_eq!(Algorithm::try_from(0x30), Err(Error::UnsupportedAlgorithm));
    assert!(matches!(
        SigningKey::generate(Algorithm::ShrincsSha256, 1, &mut OsRng),
        Err(Error::UnsupportedAlgorithm)
    ));
}

#[test]
#[cfg(not(feature = "shrimps-external"))]
fn shrimps_identifier_fails_closed_without_the_external_profile() {
    assert_eq!(Algorithm::try_from(0x31), Err(Error::UnsupportedAlgorithm));
}
