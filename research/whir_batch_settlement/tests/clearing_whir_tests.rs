use std::path::PathBuf;

use p3_field::PrimeCharacteristicRing;
use shz_whir_batch_settlement::{
    build_demo_batch_inputs, build_three_party_clearing_inputs, prove_and_export_spark,
    synthesize_and_validate,
};
use spartan_whir::{engine::F, validate_satisfaction};

#[test]
fn three_party_three_trade_clearing_r1cs_satisfies_and_rejects_mutations() {
    let (art, inputs) = build_three_party_clearing_inputs().expect("3-party clearing");
    assert_eq!(art.report.trades.len(), 3);
    assert_eq!(art.report.journal.row_count, 3);
    assert_eq!(art.report.journal.total_collateral_sats, 244_003_990);
    assert_eq!(art.report.journal.total_payout_sats, 244_000_990);
    assert_eq!(art.report.journal.total_fee_sats, 3_000);
    assert_eq!(
        art.report.utxoref_pnl_clearing.total_winner_routed_pnl_sats,
        11_000_000
    );
    assert_eq!(
        art.report.utxoref_pnl_clearing.bob_freed_collateral_sats,
        90_000_000
    );

    let (shape, witness, public, chain_wires) =
        synthesize_and_validate(&inputs).expect("3-trade R1CS satisfaction");
    assert_eq!(chain_wires.len(), 3);
    assert_eq!(public.len(), 276 + 32 + 32 + 32 + 3 * 32); // 468 bytes

    // Mutating any trade's chain digest wire must break R1CS satisfaction
    for &w_idx in &chain_wires {
        let mut bad_w = witness.clone();
        bad_w.w[w_idx] += F::ONE;
        assert!(validate_satisfaction(&shape, &bad_w, &public).is_err());
    }

    // Mutating journal total_payout byte must break R1CS satisfaction
    let mut bad_pub = public.clone();
    bad_pub[260] += F::ONE;
    assert!(validate_satisfaction(&shape, &witness, &bad_pub).is_err());
}

#[test]
fn demo_two_trade_batch_r1cs_satisfies() {
    let inputs = build_demo_batch_inputs(2).expect("demo 2-row batch");
    let (_shape, _witness, public, chain_wires) =
        synthesize_and_validate(&inputs).expect("2-trade R1CS satisfaction");
    assert_eq!(chain_wires.len(), 2);
    assert_eq!(public.len(), 276 + 32 + 32 + 32 + 2 * 32); // 436 bytes
}

#[test]
#[ignore = "full 3-trade Spartan-WHIR SPARK proof generation (~2 min, ~2.5 GiB RAM)"]
fn prove_and_verify_three_party_three_trade_clearing_spark() {
    let (_art, inputs) = build_three_party_clearing_inputs().expect("3-party clearing");
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("artifacts")
        .join("three_party_3trades");
    let meta = prove_and_export_spark(&inputs, &out_dir).expect("SPARK prove & native verify");
    assert_eq!(meta["rows"], 3);
    assert_eq!(meta["capabilities"]["native_verification"], true);
    assert_eq!(meta["capabilities"]["circuit_verification"], false);
}
