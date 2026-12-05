#![cfg(feature = "pqsb-regtest")]

use k256::{
    ecdsa::{self, signature::hazmat::PrehashSigner},
    schnorr,
};
use shz_utxoref::{
    authorization::{Challenge, Ecdsa, Evidence, Schnorr, Verifier},
    pqsb_reserve::policy::{Contract, Path, Route, VerifiedFacts},
};

#[test]
fn classical_authorizes_only_the_pinned_digest() {
    let challenge = Challenge {
        digest: &[1; 32],
        artifact: None,
    };
    let wrong = Challenge {
        digest: &[2; 32],
        ..challenge
    };
    let schnorr_key = schnorr::SigningKey::from_bytes(&[6; 32]).unwrap();
    let bytes = schnorr_key
        .sign_raw(challenge.digest, &[7; 32])
        .unwrap()
        .to_bytes();
    let schnorr = Schnorr(*schnorr_key.verifying_key());
    schnorr
        .verify(challenge, Evidence::Signature(&bytes))
        .unwrap();
    assert!(schnorr.verify(wrong, Evidence::Signature(&bytes)).is_err());
    let ecdsa_key = ecdsa::SigningKey::from_bytes((&[8; 32]).into()).unwrap();
    let signature: ecdsa::Signature = ecdsa_key.sign_prehash(challenge.digest).unwrap();
    let bytes = signature.normalize_s().unwrap_or(signature).to_der();
    let ecdsa = Ecdsa(*ecdsa_key.verifying_key());
    ecdsa
        .verify(challenge, Evidence::Signature(bytes.as_bytes()))
        .unwrap();
    assert!(
        ecdsa
            .verify(wrong, Evidence::Signature(bytes.as_bytes()))
            .is_err()
    );
}

#[test]
fn dlc_exit_policy_preserves_existing_unilateral_routes() {
    let mut state = Contract::open(7, 100, 120).unwrap();
    let signed_update = state.advance(7, 8, true);
    assert!(signed_update.is_ok());
    assert!(state.advance(8, 9, false).is_err());
    let cooperative = VerifiedFacts {
        bilateral_consent: true,
        oracle_final: true,
        ..VerifiedFacts::default()
    };
    assert!(
        state
            .resolve(7, 110, Path::Cooperative, cooperative)
            .is_err()
    );
    assert!(
        state
            .resolve(8, 99, Path::Cooperative, cooperative)
            .is_err()
    );
    assert!(
        state
            .resolve(8, 120, Path::Cooperative, cooperative)
            .is_err()
    );
    assert_eq!(
        state
            .resolve(8, 110, Path::Cooperative, cooperative)
            .unwrap(),
        Route::OnDemandReserve
    );
    assert!(
        state
            .resolve(8, 110, Path::Cooperative, cooperative)
            .is_err()
    );
    let independent = VerifiedFacts {
        oracle_final: true,
        independent_exit_available: true,
        ..VerifiedFacts::default()
    };
    for (path, height) in [
        (Path::Unilateral, 100),
        (Path::Refund, 120),
        (Path::ChannelClose, 99),
    ] {
        let mut state = Contract::open(1, 100, 120).unwrap();
        assert!(
            state
                .resolve(1, height, path, VerifiedFacts::default())
                .is_err()
        );
        assert_eq!(
            state.resolve(1, height, path, independent).unwrap(),
            Route::ExistingIndependentExit
        );
    }
    let mut state = Contract::open(1, 100, 120).unwrap();
    assert!(
        state
            .resolve(1, 99, Path::Liquidation, cooperative)
            .is_err()
    );
    let liquidation = VerifiedFacts {
        liquidation_valid: true,
        ..cooperative
    };
    assert_eq!(
        state
            .resolve(1, 99, Path::Liquidation, liquidation)
            .unwrap(),
        Route::OnDemandReserve
    );
}
