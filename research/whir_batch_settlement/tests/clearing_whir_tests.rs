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


#[test]
fn sharded_eight_trade_and_three_party_r1cs_continuity_and_mutations() {
    use shz_whir_batch_settlement::{r1cs, shard::prepare_batch_file};

    let unhex = |s: &str| -> Vec<u8> { hex::decode(s).unwrap() };
    for (inputs, shard_ranges) in [
        (build_three_party_clearing_inputs().unwrap().1, vec![(0, 2), (2, 3)]),
        (build_demo_batch_inputs(8).unwrap(), vec![(0, 4), (4, 8)]),
    ] {
        let prepared = prepare_batch_file(&inputs).expect("prepare_batch_file");
        let journal: [u8; 276] = unhex(&prepared.journal_276b_hex).try_into().unwrap();
        let j_sha: [u8; 32] = unhex(&prepared.journal_sha256_hex).try_into().unwrap();
        let init_c: [u8; 32] = unhex(&prepared.initial_chain_hex).try_into().unwrap();

        let (a_shape, a_w, mut a_pub) = r1cs::nova_journal_anchor(
            &journal,
            &j_sha,
            &init_c,
            prepared.rows as u32,
            prepared.final_totals,
        );
        validate_satisfaction(&a_shape, &a_w, &a_pub).expect("anchor R1CS");
        a_pub[276] += F::ONE;
        assert!(validate_satisfaction(&a_shape, &a_w, &a_pub).is_err());

        let mut prev_chain = prepared.initial_chain_hex.clone();
        let mut prev_totals = [0u64; 3];
        let mut prev_shape_dims: Option<(usize, usize, usize)> = None;
        for &(s, e) in &shard_ranges {
            let slice = &prepared.row_boundaries[s..e];
            assert_eq!(slice[0].chain_before_hex, prev_chain);
            assert_eq!(slice[0].totals_before, prev_totals);
            let ts: Vec<[u8; 600]> = slice
                .iter()
                .map(|b| unhex(&b.transcript_hex).try_into().unwrap())
                .collect();
            let shas: Vec<[u8; 32]> = slice
                .iter()
                .map(|b| unhex(&b.transcript_sha256_hex).try_into().unwrap())
                .collect();
            let sc: [u8; 32] = unhex(&slice[0].chain_before_hex).try_into().unwrap();
            let ec: [u8; 32] = unhex(&slice[slice.len() - 1].chain_after_hex)
                .try_into()
                .unwrap();
            let st = slice[0].totals_before;
            let et = slice[slice.len() - 1].totals_after;
            let (sh, w, mut pub_in, cw) = r1cs::nova_shard_rows(&ts, &sc, &ec, st, et, &shas);
            validate_satisfaction(&sh, &w, &pub_in).expect("shard R1CS");
            // Same k -> identical R1CS shape dimensions (enables shared PK/VK reuse!)
            if shard_ranges.iter().all(|&(a, b)| b - a == e - s) {
                let dims = (sh.num_cons, sh.num_vars, sh.num_io);
                if let Some(prev) = prev_shape_dims {
                    assert_eq!(prev, dims, "equal-k shards must have identical R1CS shape");
                }
                prev_shape_dims = Some(dims);
            }
            // Negative checks: flip chain wire & tamper end_totals public byte
            let mut bad_w = w.clone();
            bad_w.w[*cw.last().unwrap()] += F::ONE;
            assert!(validate_satisfaction(&sh, &bad_w, &pub_in).is_err());
            pub_in[88] += F::ONE; // inside end_totals[24]
            assert!(validate_satisfaction(&sh, &w, &pub_in).is_err());

            prev_chain = slice[slice.len() - 1].chain_after_hex.clone();
            prev_totals = et;
        }
        assert_eq!(prev_chain, prepared.final_chain_hex);
        assert_eq!(prev_totals, prepared.final_totals);
    }
}

#[test]
fn extended_128_row_prepared_batch_anchor_and_boundary_shards_satisfy_r1cs() {
    use p3_field::PrimeCharacteristicRing;
    use shz_whir_batch_settlement::{r1cs, shard::prepare_demo_batch_file};
    use spartan_whir::{engine::F, validate_satisfaction};

    let unhex = |s: &str| -> Vec<u8> { hex::decode(s).unwrap() };
    for rows in [64usize, 128usize] {
        let prepared = prepare_demo_batch_file(rows).expect("extended batch");
        assert_eq!(prepared.rows, rows);
        assert_eq!(prepared.row_boundaries.len(), rows);
        // Verify journal anchor R1CS
        let j: [u8; 276] = unhex(&prepared.journal_276b_hex).try_into().unwrap();
        let j_sha: [u8; 32] = unhex(&prepared.journal_sha256_hex).try_into().unwrap();
        let init_c: [u8; 32] = unhex(&prepared.initial_chain_hex).try_into().unwrap();
        let (a_shape, a_w, mut a_pub) =
            r1cs::nova_journal_anchor(&j, &j_sha, &init_c, rows as u32, prepared.final_totals);
        validate_satisfaction(&a_shape, &a_w, &a_pub).expect("extended anchor R1CS");
        a_pub[340] += F::ONE; // tamper total_rows
        assert!(validate_satisfaction(&a_shape, &a_w, &a_pub).is_err());

        // Verify exact chain/totals continuity across all rows & R1CS on first, middle, and last row
        let mut prev_c = prepared.initial_chain_hex.clone();
        let mut prev_t = [0u64; 3];
        let mut seen_shas = std::collections::HashSet::new();
        for b in &prepared.row_boundaries {
            assert_eq!(b.chain_before_hex, prev_c);
            assert_eq!(b.totals_before, prev_t);
            assert!(seen_shas.insert(b.transcript_sha256_hex.clone()), "distinct row digests");
            prev_c = b.chain_after_hex.clone();
            prev_t = b.totals_after;
        }
        assert_eq!(prev_c, prepared.final_chain_hex);
        assert_eq!(prev_t, prepared.final_totals);

        for idx in [0usize, rows / 2, rows - 1] {
            let b = &prepared.row_boundaries[idx];
            let ts: [u8; 600] = unhex(&b.transcript_hex).try_into().unwrap();
            let sha: [u8; 32] = unhex(&b.transcript_sha256_hex).try_into().unwrap();
            let sc: [u8; 32] = unhex(&b.chain_before_hex).try_into().unwrap();
            let ec: [u8; 32] = unhex(&b.chain_after_hex).try_into().unwrap();
            let (sh, w, pub_in, _) =
                r1cs::nova_shard_rows(&[ts], &sc, &ec, b.totals_before, b.totals_after, &[sha]);
            validate_satisfaction(&sh, &w, &pub_in).expect("extended k=1 shard R1CS");
        }
    }
}
