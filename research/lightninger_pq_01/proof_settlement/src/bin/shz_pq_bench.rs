//! `shz-pq-bench` — Matched Isolated-Regtest Qualification Harness for `LIGHTNINGER-PQ-01`.
//!
//! Runs deterministic, reproducible matched benchmarks comparing:
//! 1. **Baseline (Untouched SatsHedgeZero):** `shz-margin` dyadic CET compression +
//!    `shz-dlc` BIP-340 adaptor signatures + `shz-oracle` 3-of-5 FROST + `shz-utxoref::mnr02`
//!    NUMS P2TR unilateral CET & refund/CPFP on isolated Bitcoin Core 31.1 regtest, plus
//!    `LnDlcSubchannel` cooperative off-chain close.
//! 2. **Proof-Settlement Variant:** Standardized NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`) and
//!    FIPS 205 (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`) application-layer authorization &
//!    3-of-5 oracle quorum + real Spartan-WHIR SPARK proofs (`r1_f6_4_p16`, `r2_f6_4_p24`,
//!    `r2_f6_4_p24_unique`, `K=1` & `K=4` batched) + separate-process `shz-pq-verifier`
//!    independent replay + live Core 31.1 regtest optimistic CSV finality, adversarial
//!    disprove slash, reorg recovery, 9 independent negative controls, and live banked
//!    stock-consensus limitation probes (QproofVM output-binding obstruction & Core standardness).
#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use k256::ProjectivePoint;
use serde::Serialize;
use serde_json::{Value, json};
use shz_dlc::{
    BtcOutPoint, LnDlcSubchannel, OracleAnnouncement, bip340_sign, bip340_verify,
    pubkey_x_from_secret,
};
use shz_margin::{compress_cet_ranges, lookup_cet_for_price};
use shz_oracle::frost::FrostConfederation;
use shz_pq_proof_settlement::{
    PINNED_REPOS, QualificationBoundaryFlags,
    bitcoin_settlement::{
        IsolatedCoreRegtest, compressed_pubkey33, display_txid_bytes,
        execute_adversarial_disprove_regtest, execute_banked_consensus_limitation_probes,
        execute_honest_optimistic_regtest, funding_2of2_p2wsh_script, p2wsh_script_pubkey,
        p2wsh_single_key_spk,
    },
    oracle_evidence::SyntheticPqOracleQuorum,
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent, verify_participant_auth_predicate},
    replay::{
        LatencySummary, PROOF_SETTLEMENT_BUNDLE_SCHEMA, ProofSettlementBundleV1,
        SyntheticContractCase, current_process_peak_rss_mib, fixed_synthetic_contracts,
    },
    soundness_gate::{SoundnessReleasePolicy, evaluate_shape_config_soundness_gate},
    state_validity::compute_net_payout_allocation,
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::{
        CircuitProfile, PreparedWhirKeys, REL_PQ_PROOF_SETTLEMENT_K1_ID,
        REL_PQ_PROOF_SETTLEMENT_K4_ID, prove_settlement_whir, spark_config_for_circuit,
        verify_settlement_whir_cold, verify_settlement_whir_warm,
    },
    whir_envelope::run_shzw01_parser_controls,
};
use shz_utxoref::{
    mnr02::{
        Mnr02TaprootTree, SIGHASH_DEFAULT, SegwitTx, SegwitTxIn, build_origination_package,
        encode_taproot_witness_sig, finalize_unilateral_fallback_tx,
    },
    signing_target::{DEFAULT_CPFP_ANCHOR_SATS, point_coordinates},
};
use spartan_whir::SoundnessAssumption;

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn keypath_only_p2tr_keypair(secret: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let raw_d = shz_dlc::scalar_from_bytes(secret).unwrap();
    let (pk_x, raw_y) = point_coordinates(ProjectivePoint::GENERATOR * raw_d).unwrap();
    let d_even = if (raw_y[31] & 1) == 1 { -raw_d } else { raw_d };
    let tweak_bytes = shz_dlc::tagged_hash(b"TapTweak", &pk_x);
    let tweak = shz_dlc::scalar_from_bytes(&tweak_bytes).unwrap();
    let d_tweaked = d_even + tweak;
    let q = ProjectivePoint::GENERATOR * d_tweaked;
    let (qx, _) = point_coordinates(q).unwrap();
    let mut spk = Vec::with_capacity(34);
    spk.push(0x51);
    spk.push(0x20);
    spk.extend_from_slice(&qx);
    let tweaked_sk: [u8; 32] = d_tweaked.to_bytes().into();
    (spk, tweaked_sk)
}

fn keypath_only_p2tr_spk(secret: &[u8; 32]) -> Vec<u8> {
    keypath_only_p2tr_keypair(secret).0
}

#[derive(Serialize)]
struct BaselineContractResult {
    case_id: String,
    usd_notional: u64,
    entry_price_usd: u64,
    settlement_price_usd: u64,
    funded_sats: u64,
    cet_max_error_sats: u64,
    compressed_cet_count: usize,
    cet_compress_ms: f64,
    adaptor_presign_and_verify_ms: f64,
    presigned_adaptor_bytes_est: usize,
    coop_close_ack_ms: f64,
    coop_close_sig_bytes: usize,
    frost_attest_ms: f64,
    frost_verify_ms: f64,
    frost_attestation_bytes: usize,
    cet_complete_ms: f64,
    exact_long_payout_sats: u64,
    exact_short_payout_sats: u64,
    cet_quantization_error_sats: u64,
    premature_cet_rejected: bool,
    cet_txid: String,
    cet_vbytes: usize,
    cet_witness_bytes: usize,
    cet_confirmed_height: u64,
    cet_outputs_sats: Vec<u64>,
    cet_confirm_ms: f64,
    conservation_delta_sats: i128,
}

fn run_baseline_dlc_case(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    case: &SyntheticContractCase,
    frost: &FrostConfederation,
    idx_seed: u8,
) -> BaselineContractResult {
    let spec = case.spec();
    let alice_sk = [0xA0u8.wrapping_add(idx_seed); 32];
    let bob_sk = [0xB0u8.wrapping_add(idx_seed); 32];
    let guard_sk = [0xD0u8.wrapping_add(idx_seed); 32];
    let anchor_sk = [0xE0u8.wrapping_add(idx_seed); 32];

    let alice_pk = pubkey_x_from_secret(&alice_sk).unwrap();
    let bob_pk = pubkey_x_from_secret(&bob_sk).unwrap();
    let guard_pk = pubkey_x_from_secret(&guard_sk).unwrap();
    let alice_spk = keypath_only_p2tr_spk(&alice_sk);
    let bob_spk = keypath_only_p2tr_spk(&bob_sk);
    let anchor_spk = keypath_only_p2tr_spk(&anchor_sk);

    let event_id = format!("SHZ-BASE-{}", case.case_id);
    let maturity_unix = 1_800_000_000u64 + (idx_seed as u64) * 900;
    let nonce_state = frost
        .announce_event(&event_id, maturity_unix, 20, &[0x70u8.wrapping_add(idx_seed); 32])
        .unwrap();
    let ann = &nonce_state.announcement;

    // 1. Compress dyadic CET ranges
    let t_cmp = Instant::now();
    let cets = compress_cet_ranges(&spec, ann.num_bits(), case.cet_max_error_sats).unwrap();
    let cet_compress_ms = t_cmp.elapsed().as_secs_f64() * 1000.0;

    // 2. Fund MNR-02 Taproot DLC tree on Core 31.1 regtest
    let tip = node.height().unwrap() as u32;
    let maturity_height = tip + 4;
    let grace_blocks = 2u32;
    let refund_delay_blocks = 8u32;
    let tree = Mnr02TaprootTree::build(
        alice_pk,
        bob_pk,
        guard_pk,
        maturity_height,
        grace_blocks,
        refund_delay_blocks,
    )
    .unwrap();
    let funding_sats = spec.total_collateral_sats();
    let (funding_txid, funding_vout) = node
        .fund_raw_script(&tree.script_pubkey, funding_sats)
        .unwrap();
    node.mine_blocks(1, miner_addr).unwrap();

    // 3. Precompute anticipation points & build + verify all CET adaptor signatures
    let t_pre = Instant::now();
    let table = ann.precompute_digit_points().unwrap();
    let outcomes: Vec<(u64, ProjectivePoint)> = cets
        .iter()
        .map(|c| {
            let pt = OracleAnnouncement::anticipation_point_from_table(&table, &c.prefix_bits)
                .unwrap();
            ((c.min_price_usd + c.max_price_usd) / 2, pt)
        })
        .collect();
    let pkg = build_origination_package(
        &alice_sk,
        &bob_sk,
        guard_pk,
        &funding_txid,
        funding_vout,
        spec.long_margin_sats,
        spec.short_margin_sats,
        spec.usd_notional,
        spec.entry_price_usd,
        case.fee_sats,
        maturity_height,
        grace_blocks,
        refund_delay_blocks,
        alice_spk,
        bob_spk,
        anchor_spk,
        &outcomes,
    )
    .unwrap();
    let adaptor_presign_and_verify_ms = t_pre.elapsed().as_secs_f64() * 1000.0;
    // Each CET carries 2 x 65 B adaptor sigs (unilateral leaf) + 65 B 0x83 Bob adaptor sig = 195 B/CET
    let presigned_adaptor_bytes_est = cets.len() * 195;

    // 4. Measure off-chain LnDlcSubchannel cooperative close initial acknowledgment
    let funding_op = BtcOutPoint {
        txid: display_txid_bytes(&funding_txid).unwrap(),
        vout: funding_vout,
    };
    let mut subch = LnDlcSubchannel::offer_v0(
        funding_op,
        spec.clone(),
        alice_pk,
        bob_pk,
        ann.clone(),
        6,
        case.cet_max_error_sats,
    )
    .unwrap();
    subch.status = shz_dlc::SubchannelStatus::ActiveInLightningChannel {
        cet_count: cets.len(),
        sequence_num: 1,
    };
    let t_coop = Instant::now();
    let _ = subch
        .cooperative_close_off_chain(case.settlement_price_usd, &alice_sk, &bob_sk)
        .unwrap();
    let coop_close_ack_ms = t_coop.elapsed().as_secs_f64() * 1000.0;

    // 5. FROST 3-of-5 20-digit oracle attestation + verification
    let t_fa = Instant::now();
    let att = frost
        .threshold_attest_price(&nonce_state, &[1, 3, 5], maturity_unix, case.settlement_price_usd)
        .unwrap();
    let frost_attest_ms = t_fa.elapsed().as_secs_f64() * 1000.0;

    let t_fv = Instant::now();
    att.verify_against(ann).unwrap();
    let frost_verify_ms = t_fv.elapsed().as_secs_f64() * 1000.0;
    let frost_attestation_bytes = att.digit_signatures.len() * 64 + att.digit_bits.len();

    // 6. Complete winning CET adaptor signature & broadcast on Core 31.1 regtest
    let t_comp = Instant::now();
    let cet = lookup_cet_for_price(&cets, att.price_usd, ann.num_bits()).unwrap();
    let cet_idx = cets.iter().position(|x| x == cet).unwrap();
    let secret_t = att.secret_scalar_for_prefix(cet.prefix_bits.len()).unwrap();
    let tx = finalize_unilateral_fallback_tx(&pkg.tree, &pkg.outcomes[cet_idx], &secret_t).unwrap();
    let cet_complete_ms = t_comp.elapsed().as_secs_f64() * 1000.0;

    let raw_segwit = tx.serialize_segwit();
    let raw_stripped = tx.serialize_unsigned();
    let cet_witness_bytes = raw_segwit.len().saturating_sub(raw_stripped.len());
    let hex_tx = hex::encode(&raw_segwit);

    let target_h = maturity_height + grace_blocks;
    let cur_h = node.height().unwrap() as u32;
    if cur_h < target_h - 1 {
        node.mine_blocks((target_h - 1 - cur_h) as u64, miner_addr)
            .unwrap();
    }
    let (early_ok, _) = node.test_mempool_accept(&hex_tx).unwrap();
    assert!(!early_ok, "baseline unilateral CET must reject before CLTV");

    let t_conf = Instant::now();
    node.mine_blocks(1, miner_addr).unwrap();
    let (ok, reason) = node.test_mempool_accept(&hex_tx).unwrap();
    assert!(ok, "baseline CET rejected: {reason}");
    let cet_txid = node.cli_raw(&["sendrawtransaction", &hex_tx]).unwrap();
    node.mine_blocks(1, miner_addr).unwrap();
    let cet_confirm_ms = t_conf.elapsed().as_secs_f64() * 1000.0;

    let (cet_height, cet_vbytes, _, cet_outs) = node.tx_metrics(&cet_txid).unwrap();
    let exact = spec.payout_at_price(att.price_usd);
    let cet_quant_err = cet.payout.long_sats.abs_diff(exact.long_sats);
    let out_sum: u64 = cet_outs.iter().sum();
    let conservation_delta = (out_sum as i128) + (case.fee_sats as i128) - (funding_sats as i128);

    BaselineContractResult {
        case_id: case.case_id.to_owned(),
        usd_notional: case.usd_notional,
        entry_price_usd: case.entry_price_usd,
        settlement_price_usd: case.settlement_price_usd,
        funded_sats: funding_sats,
        cet_max_error_sats: case.cet_max_error_sats,
        compressed_cet_count: cets.len(),
        cet_compress_ms,
        adaptor_presign_and_verify_ms,
        presigned_adaptor_bytes_est,
        coop_close_ack_ms,
        coop_close_sig_bytes: 128,
        frost_attest_ms,
        frost_verify_ms,
        frost_attestation_bytes,
        cet_complete_ms,
        exact_long_payout_sats: exact.long_sats,
        exact_short_payout_sats: exact.short_sats,
        cet_quantization_error_sats: cet_quant_err,
        premature_cet_rejected: !early_ok,
        cet_txid,
        cet_vbytes,
        cet_witness_bytes,
        cet_confirmed_height: cet_height,
        cet_outputs_sats: cet_outs,
        cet_confirm_ms,
        conservation_delta_sats: conservation_delta,
    }
}

/// Run one baseline unattested refund + CPFP child drill on Core 31.1 regtest to confirm
/// baseline fail-safe parity.
fn run_baseline_unattested_refund_cpfp(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    frost: &FrostConfederation,
) -> Value {
    let case = &fixed_synthetic_contracts()[0];
    let spec = case.spec();
    let alice_sk = [0x91u8; 32];
    let bob_sk = [0x92u8; 32];
    let guard_sk = [0x93u8; 32];
    let anchor_sk = [0x94u8; 32];

    let alice_pk = pubkey_x_from_secret(&alice_sk).unwrap();
    let bob_pk = pubkey_x_from_secret(&bob_sk).unwrap();
    let guard_pk = pubkey_x_from_secret(&guard_sk).unwrap();
    let alice_spk = keypath_only_p2tr_spk(&alice_sk);
    let bob_spk = keypath_only_p2tr_spk(&bob_sk);
    let (anchor_spk, anchor_tweaked_sk) = keypath_only_p2tr_keypair(&anchor_sk);

    let nonce_state = frost
        .announce_event("SHZ-BASE-UNATTESTED-REFUND", 1_800_999_000, 20, &[0x99; 32])
        .unwrap();
    let ann = &nonce_state.announcement;
    let cets = compress_cet_ranges(&spec, ann.num_bits(), 500).unwrap();
    let table = ann.precompute_digit_points().unwrap();
    let outcomes: Vec<(u64, ProjectivePoint)> = cets
        .iter()
        .map(|c| {
            let pt = OracleAnnouncement::anticipation_point_from_table(&table, &c.prefix_bits)
                .unwrap();
            ((c.min_price_usd + c.max_price_usd) / 2, pt)
        })
        .collect();

    let tip = node.height().unwrap() as u32;
    let maturity_height = tip + 3;
    let grace_blocks = 2u32;
    let refund_delay_blocks = 6u32;
    let tree = Mnr02TaprootTree::build(
        alice_pk,
        bob_pk,
        guard_pk,
        maturity_height,
        grace_blocks,
        refund_delay_blocks,
    )
    .unwrap();
    let funding_sats = spec.total_collateral_sats();
    let (funding_txid, funding_vout) = node
        .fund_raw_script(&tree.script_pubkey, funding_sats)
        .unwrap();
    let (bump_txid, bump_vout) = node.fund_raw_script(&anchor_spk, 50_000).unwrap();
    node.mine_blocks(1, miner_addr).unwrap();

    let pkg = build_origination_package(
        &alice_sk,
        &bob_sk,
        guard_pk,
        &funding_txid,
        funding_vout,
        spec.long_margin_sats,
        spec.short_margin_sats,
        spec.usd_notional,
        spec.entry_price_usd,
        case.fee_sats,
        maturity_height,
        grace_blocks,
        refund_delay_blocks,
        alice_spk,
        bob_spk,
        anchor_spk.clone(),
        &outcomes,
    )
    .unwrap();

    let refund_height = maturity_height + refund_delay_blocks;
    let refund_hex = hex::encode(pkg.signed_refund_tx.serialize_segwit());
    let refund_txid = pkg.signed_refund_tx.txid_hex();
    let cur = node.height().unwrap() as u32;
    if cur < refund_height - 1 {
        node.mine_blocks((refund_height - 1 - cur) as u64, miner_addr)
            .unwrap();
    }
    let (early_ok, early_reason) = node.test_mempool_accept(&refund_hex).unwrap();
    assert!(!early_ok, "refund must be rejected before CLTV");

    node.mine_blocks(1, miner_addr).unwrap();
    let (ok, reason) = node.test_mempool_accept(&refund_hex).unwrap();
    assert!(ok, "refund rejected: {reason}");
    node.cli_raw(&["sendrawtransaction", &refund_hex]).unwrap();

    let mut child = SegwitTx {
        version: 2,
        inputs: vec![
            SegwitTxIn::from_display_txid(
                &refund_txid,
                2,
                0xffff_fffe,
                DEFAULT_CPFP_ANCHOR_SATS,
                anchor_spk.clone(),
            )
            .unwrap(),
            SegwitTxIn::from_display_txid(&bump_txid, bump_vout, 0xffff_fffe, 50_000, anchor_spk.clone())
                .unwrap(),
        ],
        outputs: vec![(45_330, anchor_spk)],
        locktime: 0,
    };
    for i in 0..2 {
        let sh = child.bip341_sighash(i, SIGHASH_DEFAULT, None).unwrap();
        let sig = bip340_sign(&anchor_tweaked_sk, &sh).unwrap();
        child.inputs[i].witness = vec![encode_taproot_witness_sig(&sig, SIGHASH_DEFAULT)];
    }
    let child_hex = hex::encode(child.serialize_segwit());
    let child_txid = node.cli_raw(&["sendrawtransaction", &child_hex]).unwrap();
    node.mine_blocks(1, miner_addr).unwrap();
    let (rh, rvsize, _, routs) = node.tx_metrics(&refund_txid).unwrap();
    let (ch, cvsize, _, _) = node.tx_metrics(&child_txid).unwrap();
    assert_eq!(rh, ch);

    json!({
        "premature_refund_rejected": !early_ok,
        "premature_refund_reason": early_reason,
        "refund_txid": refund_txid,
        "refund_vbytes": rvsize,
        "refund_height": rh,
        "refund_outputs_sats": routs,
        "cpfp_child_txid": child_txid,
        "cpfp_child_vbytes": cvsize,
        "confirmed_same_block": rh == ch,
    })
}

fn run_verifier_subprocess(
    verifier_bin: &Path,
    bundle_path: &Path,
    vk_path: &Path,
    receipt_path: &Path,
) -> (i32, Value, f64) {
    let t0 = Instant::now();
    let out = Command::new(verifier_bin)
        .args([
            "--bundle",
            &bundle_path.to_string_lossy(),
            "--vk",
            &vk_path.to_string_lossy(),
            "--out-receipt",
            &receipt_path.to_string_lossy(),
        ])
        .output()
        .expect("spawn shz-pq-verifier");
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
    });
    (code, parsed, wall_ms)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bitcoind_path = PathBuf::from(
        flag_opt(&args, "--bitcoind")
            .expect("Usage: shz-pq-bench --bitcoind <path> --verifier-bin <path> --out-dir <dir> [--iters 11]"),
    );
    let verifier_bin = PathBuf::from(
        flag_opt(&args, "--verifier-bin").expect("Missing --verifier-bin <path>"),
    );
    let out_dir = PathBuf::from(flag_opt(&args, "--out-dir").expect("Missing --out-dir <dir>"));
    let pq_iters: usize = flag_opt(&args, "--iters")
        .and_then(|s| s.parse().ok())
        .unwrap_or(11);
    fs::create_dir_all(&out_dir).expect("create out_dir");

    let t_bench_start = Instant::now();
    eprintln!("[1/6] Spawning isolated Bitcoin Core 31.1 regtest (-acceptnonstdtxn=0)...");
    let node = IsolatedCoreRegtest::spawn(&bitcoind_path).expect("spawn bitcoind regtest");
    node.cli_raw(&["createwallet", "miner"]).unwrap();
    let miner_addr = node.cli_raw(&["getnewaddress"]).unwrap();
    node.mine_blocks(110, &miner_addr).unwrap();
    let core_version = node.core_version.clone();
    eprintln!("      Core ready: {core_version}");

    let cases = fixed_synthetic_contracts();

    // =========================================================================
    // PHASE 1: BASELINE SatsHedgeZero DLC / Adaptor Settlement on Regtest
    // =========================================================================
    eprintln!("[2/6] Running BASELINE SatsHedgeZero DLC/adaptor settlement across 5 synthetic contracts...");
    let frost = FrostConfederation::keygen_deterministic(3, 5, &[0x42; 32]).unwrap();
    let mut baseline_results = Vec::new();
    for (idx, case) in cases.iter().enumerate() {
        let res = run_baseline_dlc_case(&node, &miner_addr, case, &frost, (idx + 1) as u8);
        eprintln!(
            "      Baseline {}: {} CETs, presign={:.1}ms, coop_ack={:.2}ms, cet_vB={}, quant_err={} sats",
            res.case_id,
            res.compressed_cet_count,
            res.adaptor_presign_and_verify_ms,
            res.coop_close_ack_ms,
            res.cet_vbytes,
            res.cet_quantization_error_sats
        );
        baseline_results.push(res);
    }
    let baseline_refund = run_baseline_unattested_refund_cpfp(&node, &miner_addr, &frost);

    // =========================================================================
    // PHASE 2: Standardized Application-Layer PQ Authorization Microbenchmark
    // =========================================================================
    eprintln!("[3/6] Benchmarking standardized NIST PQ suites ({pq_iters} trials each) + BIP-340 control...");
    let mut pq_suite_bench = Vec::new();

    // Classical BIP-340 control (2-party intent sign/verify + 3-of-5 simple 5-sig oracle)
    {
        let mut cosign_ms = Vec::new();
        let mut verify_ms = Vec::new();
        let l_sk = [0x11u8; 32];
        let s_sk = [0x22u8; 32];
        let l_pk = pubkey_x_from_secret(&l_sk).unwrap();
        let s_pk = pubkey_x_from_secret(&s_sk).unwrap();
        for i in 0..pq_iters {
            let msg = sha256(&format!("bip340-control-{i}").into_bytes());
            let t0 = Instant::now();
            let sl = bip340_sign(&l_sk, &msg).unwrap();
            let ss = bip340_sign(&s_sk, &msg).unwrap();
            cosign_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            let tv = Instant::now();
            bip340_verify(&l_pk, &msg, &sl).unwrap();
            bip340_verify(&s_pk, &msg, &ss).unwrap();
            verify_ms.push(tv.elapsed().as_secs_f64() * 1000.0);
        }
        pq_suite_bench.push(json!({
            "suite": "bip340-classical-control",
            "standard": "BIP-340 secp256k1 (NOT PQ)",
            "assumption_family": "ECDLP (broken by Shor)",
            "pk_bytes_per_party": 32,
            "sig_bytes_per_party": 64,
            "two_party_sig_bytes": 128,
            "three_of_five_oracle_sig_bytes": 192,
            "two_party_cosign_ms": LatencySummary::from_samples(&cosign_ms),
            "two_party_verify_ms": LatencySummary::from_samples(&verify_ms),
            "oracle_3of5_attest_ms": null,
            "oracle_3of5_verify_ms": null,
        }));
    }

    let c1 = &cases[0];
    let c1_spec = c1.spec();
    let (tmp_l_spk, _) = p2wsh_single_key_spk(&[0x31; 32]);
    let (tmp_s_spk, _) = p2wsh_single_key_spk(&[0x32; 32]);
    let (tmp_a_spk, _) = p2wsh_single_key_spk(&[0x33; 32]);

    for suite in PqSuite::ALL {
        let t_kg = Instant::now();
        let l_kp = PqKeypair::generate_seeded(suite, [0x41; 32]).unwrap();
        let s_kp = PqKeypair::generate_seeded(suite, [0x42; 32]).unwrap();
        let keygen_pair_ms = t_kg.elapsed().as_secs_f64() * 1000.0;
        let quorum = SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, suite, 3, 5, 7)
            .unwrap();

        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            1,
            BtcOutPoint {
                txid: [0x55; 32],
                vout: 0,
            },
            &c1_spec,
            l_kp.pk_sha256(),
            s_kp.pk_sha256(),
            &tmp_l_spk,
            &tmp_s_spk,
            &tmp_a_spk,
            quorum.policy.policy_id(),
            "SHZ-PQ-MICROBENCH".into(),
            1_800_000_000,
            c1.max_fee_sats,
            c1.anchor_sats,
            c1.dispute_csv_blocks,
            500,
        )
        .unwrap();

        // Fewer trials for very slow SLH-DSA-128s signing (still >= 5 trials for p50/p95)
        let trials = match suite {
            PqSuite::SlhDsaSha2_128s => 5,
            _ => pq_iters,
        };
        let mut cosign_samples = Vec::with_capacity(trials);
        let mut verify_samples = Vec::with_capacity(trials);
        let mut oracle_sign_samples = Vec::with_capacity(trials);
        let mut oracle_verify_samples = Vec::with_capacity(trials);

        for i in 0..trials {
            let mut seed = [0x88; 32];
            seed[31] = i as u8;
            let (auth, metrics) = cosign_settlement_intent(&intent, &l_kp, &s_kp, None, seed).unwrap();
            cosign_samples.push(metrics.total_cosign_ms);
            let commit = auth.commitment_digest();
            let v = verify_participant_auth_predicate(&intent, &auth, &commit, false).unwrap();
            verify_samples.push(v.verify_ms);

            let (att, o_ms) = quorum
                .attest_price(
                    &[1, 3, 5],
                    &intent.event_id,
                    intent.maturity_unix,
                    intent.maturity_unix + 1,
                    c1.settlement_price_usd + (i as u64),
                    sha256(b"microbench-vwap"),
                )
                .unwrap();
            oracle_sign_samples.push(o_ms);
            let ov = shz_pq_proof_settlement::oracle_evidence::verify_oracle_evidence_predicate(
                &quorum.policy,
                &att,
                &intent.event_id,
                intent.maturity_unix,
                c1.settlement_price_usd + (i as u64),
                &att.evidence_digest(),
                &[],
            )
            .unwrap();
            oracle_verify_samples.push(ov.verify_ms);
        }

        let cosign_sum = LatencySummary::from_samples(&cosign_samples);
        let verify_sum = LatencySummary::from_samples(&verify_samples);
        let o_sign_sum = LatencySummary::from_samples(&oracle_sign_samples);
        let o_ver_sum = LatencySummary::from_samples(&oracle_verify_samples);
        eprintln!(
            "      Suite {:18}: cosign p50={:7.2}ms | verify p50={:6.2}ms | oracle3/5 sign p50={:7.2}ms | 2p_sig={} B",
            suite.as_str(),
            cosign_sum.p50_ms,
            verify_sum.p50_ms,
            o_sign_sum.p50_ms,
            suite.sig_bytes_len() * 2,
        );

        pq_suite_bench.push(json!({
            "suite": suite.as_str(),
            "standard": suite.standard_ref(),
            "assumption_family": suite.assumption_family(),
            "keygen_pair_ms": keygen_pair_ms,
            "pk_bytes_per_party": suite.pubkey_bytes_len(),
            "sig_bytes_per_party": suite.sig_bytes_len(),
            "two_party_sig_bytes": suite.sig_bytes_len() * 2,
            "three_of_five_oracle_sig_bytes": suite.sig_bytes_len() * 3,
            "two_party_cosign_ms": cosign_sum,
            "two_party_verify_ms": verify_sum,
            "oracle_3of5_attest_ms": o_sign_sum,
            "oracle_3of5_verify_ms": o_ver_sum,
        }));
    }

    // =========================================================================
    // PHASE 3: End-to-End Proof-Settlement on Isolated Regtest (ML-DSA-44 + WHIR)
    // =========================================================================
    eprintln!("[4/6] Executing End-to-End Proof-Settlement across all 5 synthetic contracts + 3 WHIR profiles...");
    let active_suite = PqSuite::MlDsa44;
    let long_pq = PqKeypair::generate_seeded(active_suite, [0x61; 32]).unwrap();
    let short_pq = PqKeypair::generate_seeded(active_suite, [0x62; 32]).unwrap();
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, active_suite, 3, 5, 11)
            .unwrap();

    let long_ecdsa_sk = [0xC1u8; 32];
    let short_ecdsa_sk = [0xC2u8; 32];
    let asserter_sk = [0xC3u8; 32];
    let challenger_sk = [0xC4u8; 32];
    let (long_payout_spk, _) = p2wsh_single_key_spk(&[0xD1; 32]);
    let (short_payout_spk, _) = p2wsh_single_key_spk(&[0xD2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xD3; 32]);
    let (attacker_spk, _) = p2wsh_single_key_spk(&[0xDE; 32]);

    let pk_long_33 = compressed_pubkey33(&long_ecdsa_sk);
    let pk_short_33 = compressed_pubkey33(&short_ecdsa_sk);
    let funding_ws = funding_2of2_p2wsh_script(&pk_long_33, &pk_short_33);
    let funding_spk = p2wsh_script_pubkey(&funding_ws);

    // Prepare statements for all 5 contracts (funding real P2WSH UTXOs on Core 31.1 regtest!)
    struct PreparedContract {
        case: SyntheticContractCase,
        intent: SettlementIntentV1,
        stmt: SettlementStatementV1,
        auth: shz_pq_proof_settlement::pq_auth::ParticipantAuthEvidence,
        auth_metrics: shz_pq_proof_settlement::pq_auth::AuthSigningMetrics,
        oracle_att: shz_pq_proof_settlement::oracle_evidence::PqOracleAttestationV1,
        oracle_attest_ms: f64,
        funding_txid: String,
        funding_vout: u32,
    }

    let mut prepared_contracts = Vec::new();
    for (idx, case) in cases.iter().enumerate() {
        let spec = case.spec();
        let funded_sats = spec.total_collateral_sats();
        let (funding_txid, funding_vout) = node.fund_raw_script(&funding_spk, funded_sats).unwrap();
        node.mine_blocks(1, &miner_addr).unwrap();
        let funding_op = BtcOutPoint {
            txid: display_txid_bytes(&funding_txid).unwrap(),
            vout: funding_vout,
        };
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            (idx + 1) as u64,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-PQ-{}", case.case_id),
            1_800_100_000 + (idx as u64) * 900,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .unwrap();

        let (auth, auth_metrics) =
            cosign_settlement_intent(&intent, &long_pq, &short_pq, None, [0x51 + idx as u8; 32])
                .unwrap();
        let (oracle_att, oracle_attest_ms) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-{}", case.case_id).as_bytes()),
            )
            .unwrap();

        let alloc = compute_net_payout_allocation(
            &spec,
            case.settlement_price_usd,
            case.fee_sats,
            case.anchor_sats,
        )
        .unwrap();
        let cid = intent.contract_id();
        let old_state = derive_initial_state_root(&cid, funded_sats);
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            intent.sequence_num,
            case.settlement_price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            case.fee_sats,
            case.anchor_sats,
        );
        let old_null = derive_initial_nullifier_root(&intent.genesis_hash);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, intent.sequence_num);
        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            case.anchor_sats,
            &intent.anchor_spk_sha256,
            case.fee_sats,
            case.dispute_csv_blocks,
        );

        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: intent.epoch,
            old_seq: intent.sequence_num - 1,
            new_seq: intent.sequence_num,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: funding_op,
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: case.settlement_price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: case.anchor_sats,
            fee_sats: case.fee_sats,
            max_fee_sats: case.max_fee_sats,
            dispute_csv_blocks: case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"pending-vk-pin"),
            oracle_policy_id: pq_quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };

        prepared_contracts.push(PreparedContract {
            case: case.clone(),
            intent,
            stmt,
            auth,
            auth_metrics,
            oracle_att,
            oracle_attest_ms,
            funding_txid,
            funding_vout,
        });
    }

    // Setup WHIR keys for primary profile `r1_f6_4_p16` (100+ bits pure interactive JohnsonBound),
    // plus comparison profiles `r2_f6_4_p24` (compact proof) and `r2_f6_4_p24_unique` (UniqueDecoding [ACFY24]).
    let mut k1_keys_r1 = PreparedWhirKeys::setup_for_template(
        std::slice::from_ref(&prepared_contracts[0].stmt),
        CircuitProfile::R1F64P16,
        REL_PQ_PROOF_SETTLEMENT_K1_ID,
    )
    .expect("setup WHIR K1 r1_f6_4_p16");
    eprintln!(
        "      WHIR K1 r1_f6_4_p16 setup: {:.1}ms, constraints={}, vars={}, nnz={}, vk={} B, L1_interactive={:.2}b",
        k1_keys_r1.setup_ms,
        k1_keys_r1.num_constraints(),
        k1_keys_r1.num_vars(),
        k1_keys_r1.num_nonzeros(),
        k1_keys_r1.vk_bytes.len(),
        k1_keys_r1
            .soundness_report
            .layer_1_interactive_rs_iop
            .interactive_union_bound_bits,
    );

    // Negative soundness-gate control: CapacityBound MUST be rejected
    let mut cap_cfg = spark_config_for_circuit(&k1_keys_r1.shape, CircuitProfile::R2F64P24).unwrap();
    cap_cfg.security.soundness_assumption = SoundnessAssumption::CapacityBound;
    let cap_gate = evaluate_shape_config_soundness_gate(
        "capacity-negative-control",
        REL_PQ_PROOF_SETTLEMENT_K1_ID,
        "capacity_negative_control",
        &k1_keys_r1.shape,
        &cap_cfg,
        &SoundnessReleasePolicy::production_default(),
    )
    .unwrap();
    assert!(!cap_gate.gate_passed, "CapacityBound MUST fail release gate");

    let vk_r1_path = out_dir.join("k1_r1_f6_4_p16.vk.bin");
    fs::write(&vk_r1_path, &k1_keys_r1.vk_bytes).unwrap();
    k1_keys_r1.vk.authenticate().unwrap();

    // Update verifier_config_id on all statements to pin exact VK hash
    let vk_pin_digest = sha256(k1_keys_r1.vk_sha256.as_bytes());
    for pc in &mut prepared_contracts {
        pc.stmt.verifier_config_id = vk_pin_digest;
    }

    // Run ALL 5 contracts end-to-end with real WHIR proofs + isolated regtest + separate-process verifier!
    let mut e2e_case_results = Vec::new();
    let mut k1_prove_samples = Vec::new();
    let mut k1_warm_verify_samples = Vec::new();
    let mut k1_cold_subproc_verify_samples = Vec::new();
    let mut initial_ack_samples = Vec::new();
    let mut offchain_finality_samples = Vec::new();
    let mut regtest_total_finality_samples = Vec::new();
    let mut canonical_bundle_for_negatives: Option<ProofSettlementBundleV1> = None;

    for (idx, pc) in prepared_contracts.iter().enumerate() {
        let initial_ack_ms = pc.auth_metrics.total_cosign_ms + pc.oracle_attest_ms;
        initial_ack_samples.push(initial_ack_ms);

        // Prove with unmodified Spartan-WHIR (pure CPU)
        let proved = prove_settlement_whir(&k1_keys_r1, std::slice::from_ref(&pc.stmt)).unwrap();
        k1_prove_samples.push(proved.prove_ms);

        // Warm pure-CPU verification (already-authenticated VK)
        let warm_v_ms = verify_settlement_whir_warm(
            &proved.envelope_bytes,
            &k1_keys_r1.vk,
            &k1_keys_r1.vk_sha256,
            std::slice::from_ref(&pc.stmt),
        )
        .unwrap();
        k1_warm_verify_samples.push(warm_v_ms);

        // Execute live Core 31.1 regtest honest optimistic assertion -> CSV(6) finality + reorg
        let disprove_preimage = sha256(format!("disprove-secret-{}", pc.case.case_id).as_bytes());
        let reg = execute_honest_optimistic_regtest(
            &node,
            &miner_addr,
            &long_ecdsa_sk,
            &short_ecdsa_sk,
            &asserter_sk,
            &challenger_sk,
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            &pc.stmt,
            &pc.funding_txid,
            pc.funding_vout,
            &disprove_preimage,
        )
        .unwrap();

        // Serialize ProofSettlementBundleV1 and verify in a SEPARATE pure-CPU OS process (`shz-pq-verifier`)!
        let bundle = ProofSettlementBundleV1 {
            schema: PROOF_SETTLEMENT_BUNDLE_SCHEMA.to_owned(),
            case_id: pc.case.case_id.to_owned(),
            intent: pc.intent.clone(),
            statement: pc.stmt.clone(),
            auth_evidence: Some(pc.auth.clone()),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(pc.oracle_att.clone()),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: reg.evidence.clone(),
            whir_envelope_hex: Some(hex::encode(&proved.envelope_bytes)),
            expected_vk_sha256: k1_keys_r1.vk_sha256.clone(),
            require_hybrid_auth: false,
            strict_interactive_soundness: true,
        };
        let bundle_path = out_dir.join(format!("bundle_{}.json", pc.case.case_id));
        let receipt_path = out_dir.join(format!("verifier_receipt_{}.json", pc.case.case_id));
        fs::write(&bundle_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();

        let (exit_code, verifier_json, subproc_wall_ms) =
            run_verifier_subprocess(&verifier_bin, &bundle_path, &vk_r1_path, &receipt_path);
        assert_eq!(
            exit_code, 0,
            "independent shz-pq-verifier failed on {}: {verifier_json}",
            pc.case.case_id
        );
        k1_cold_subproc_verify_samples.push(subproc_wall_ms);

        // Save first bundle for negative-control mutations
        if idx == 0 {
            canonical_bundle_for_negatives = Some(bundle);
        }

        // Steady-state off-chain finality (initial ack + witness/WHIR prove + warm verify)
        let offchain_warm_ms = initial_ack_ms + proved.witness_build_ms + proved.prove_ms + warm_v_ms;
        let regtest_end_to_end_ms = offchain_warm_ms + reg.assertion_confirm_ms + reg.final_confirm_ms;
        offchain_finality_samples.push(offchain_warm_ms);
        regtest_total_finality_samples.push(regtest_end_to_end_ms);

        eprintln!(
            "      PQ-WHIR {}: ack={:.2}ms | prove={:.1}ms | warm_v={:.1}ms | subproc_cold={:.1}ms | proof={}B | L1={}vB ({}+{}) | reorg={}",
            pc.case.case_id,
            initial_ack_ms,
            proved.prove_ms,
            warm_v_ms,
            subproc_wall_ms,
            proved.proof_bytes_len,
            reg.assertion_vbytes + reg.final_payout_vbytes,
            reg.assertion_vbytes,
            reg.final_payout_vbytes,
            reg.reorg_recovered,
        );

        e2e_case_results.push(json!({
            "case_id": pc.case.case_id,
            "pq_suite": active_suite.as_str(),
            "whir_profile": "r1_f6_4_p16",
            "initial_ack_ms": initial_ack_ms,
            "cosign_ms": pc.auth_metrics.total_cosign_ms,
            "oracle_attest_ms": pc.oracle_attest_ms,
            "witness_build_ms": proved.witness_build_ms,
            "whir_prove_ms": proved.prove_ms,
            "whir_warm_verify_ms": warm_v_ms,
            "independent_subprocess_cold_verify_ms": subproc_wall_ms,
            "independent_subprocess_exit_code": exit_code,
            "independent_subprocess_peak_rss_mib": verifier_json["peak_rss_mib"],
            "offchain_verified_finality_warm_ms": offchain_warm_ms,
            "regtest_l1_confirmed_finality_ms": regtest_end_to_end_ms,
            "proof_bytes": proved.proof_bytes_len,
            "envelope_bytes": proved.envelope_bytes.len(),
            "public_inputs_bytes": proved.public_inputs_bytes_len,
            "pq_auth_sig_bytes": pc.auth.sig_only_bytes(),
            "pq_oracle_sig_bytes": pc.oracle_att.total_sig_bytes(),
            "statement_sha256": proved.statement_sha256,
            "proof_sha256": proved.proof_sha256,
            "quantization_error_sats": 0,
            "regtest_honest_receipt": reg,
        }));
    }

    // Extra repeated WHIR prove/verify runs on C1 across all 3 profiles (`r1_f6_4_p16`, `r2_f6_4_p24`, `r2_f6_4_p24_unique`)
    // plus Batched K=4 (`C1..C4` in one WHIR proof) for p50/p95 & profile comparison!
    eprintln!("[5/6] Benchmarking WHIR profiles (r1_f6_4_p16, r2_f6_4_p24, r2_f6_4_p24_unique) & K=4 batched proof...");
    let mut whir_profile_matrix = Vec::new();

    // Additional warm iterations for r1_f6_4_p16 to reach >= 7 prove samples for tight p50/p95
    for _ in 0..2 {
        let p = prove_settlement_whir(&k1_keys_r1, std::slice::from_ref(&prepared_contracts[0].stmt))
            .unwrap();
        let w = verify_settlement_whir_warm(
            &p.envelope_bytes,
            &k1_keys_r1.vk,
            &k1_keys_r1.vk_sha256,
            std::slice::from_ref(&prepared_contracts[0].stmt),
        )
        .unwrap();
        k1_prove_samples.push(p.prove_ms);
        k1_warm_verify_samples.push(w);
    }
    let cold_r1 = verify_settlement_whir_cold(
        &prove_settlement_whir(&k1_keys_r1, std::slice::from_ref(&prepared_contracts[0].stmt))
            .unwrap()
            .envelope_bytes,
        &k1_keys_r1.vk_bytes,
        Some(&k1_keys_r1.vk_sha256),
        std::slice::from_ref(&prepared_contracts[0].stmt),
        true,
    )
    .unwrap();
    whir_profile_matrix.push(json!({
        "relation_id": REL_PQ_PROOF_SETTLEMENT_K1_ID,
        "contracts_in_proof": 1,
        "profile": "r1_f6_4_p16",
        "regime": "JohnsonBound",
        "constraints": k1_keys_r1.num_constraints(),
        "variables": k1_keys_r1.num_vars(),
        "nonzeros": k1_keys_r1.num_nonzeros(),
        "setup_ms": k1_keys_r1.setup_ms,
        "vk_bytes": k1_keys_r1.vk_bytes.len(),
        "vk_sha256": k1_keys_r1.vk_sha256,
        "vk_auth_ms": cold_r1.vk_auth_ms,
        "prove_ms": LatencySummary::from_samples(&k1_prove_samples),
        "warm_verify_ms": LatencySummary::from_samples(&k1_warm_verify_samples),
        "proof_bytes": cold_r1.receipt.proof_bytes,
        "envelope_bytes": cold_r1.receipt.envelope_bytes,
        "soundness_gate_passed": k1_keys_r1.soundness_report.gate_passed,
        "layer1_interactive_bits": k1_keys_r1.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "layer2_rom_pow_bits": k1_keys_r1.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "layer3_classical_merkle_bits": k1_keys_r1.soundness_report.layer_3_hash_commitments.composed_classical_merkle_bits,
        "layer3_quantum_bht_bits": k1_keys_r1.soundness_report.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
        "meets_128bit_pq_collision_bound": k1_keys_r1.soundness_report.layer_3_hash_commitments.meets_128bit_pq_collision_bound,
    }));

    for prof in [CircuitProfile::R2F64P24, CircuitProfile::R2F64P24Unique] {
        let mut keys = PreparedWhirKeys::setup_for_template(
            std::slice::from_ref(&prepared_contracts[0].stmt),
            prof,
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
        )
        .unwrap();
        keys.vk.authenticate().unwrap();
        let mut p_ms = Vec::new();
        let mut v_ms = Vec::new();
        let mut last_env = Vec::new();
        for i in 0..3 {
            let st = &prepared_contracts[i].stmt;
            let pr = prove_settlement_whir(&keys, std::slice::from_ref(st)).unwrap();
            let vm = verify_settlement_whir_warm(&pr.envelope_bytes, &keys.vk, &keys.vk_sha256, std::slice::from_ref(st))
                .unwrap();
            p_ms.push(pr.prove_ms);
            v_ms.push(vm);
            last_env = pr.envelope_bytes;
        }
        let cold = verify_settlement_whir_cold(
            &last_env,
            &keys.vk_bytes,
            Some(&keys.vk_sha256),
            std::slice::from_ref(&prepared_contracts[2].stmt),
            false,
        )
        .unwrap();
        eprintln!(
            "      WHIR K1 {:18}: prove p50={:.1}ms | warm_v p50={:.1}ms | proof={} B | L1={:.2}b | L2={:.2}b",
            prof.as_str(),
            LatencySummary::from_samples(&p_ms).p50_ms,
            LatencySummary::from_samples(&v_ms).p50_ms,
            cold.receipt.proof_bytes,
            keys.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
            keys.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        );
        whir_profile_matrix.push(json!({
            "relation_id": REL_PQ_PROOF_SETTLEMENT_K1_ID,
            "contracts_in_proof": 1,
            "profile": prof.as_str(),
            "regime": format!("{:?}", keys.config.security.soundness_assumption),
            "constraints": keys.num_constraints(),
            "variables": keys.num_vars(),
            "nonzeros": keys.num_nonzeros(),
            "setup_ms": keys.setup_ms,
            "vk_bytes": keys.vk_bytes.len(),
            "vk_sha256": keys.vk_sha256,
            "vk_auth_ms": cold.vk_auth_ms,
            "prove_ms": LatencySummary::from_samples(&p_ms),
            "warm_verify_ms": LatencySummary::from_samples(&v_ms),
            "proof_bytes": cold.receipt.proof_bytes,
            "envelope_bytes": cold.receipt.envelope_bytes,
            "soundness_gate_passed": keys.soundness_report.gate_passed,
            "layer1_interactive_bits": keys.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
            "layer2_rom_pow_bits": keys.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
            "layer3_classical_merkle_bits": keys.soundness_report.layer_3_hash_commitments.composed_classical_merkle_bits,
            "layer3_quantum_bht_bits": keys.soundness_report.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
            "meets_128bit_pq_collision_bound": keys.soundness_report.layer_3_hash_commitments.meets_128bit_pq_collision_bound,
        }));
    }

    // Batched K=4 proof (`C1..C4` in one Spartan-WHIR proof!)
    let batch_stmts: Vec<SettlementStatementV1> =
        prepared_contracts[0..4].iter().map(|pc| pc.stmt.clone()).collect();
    let mut k4_keys = PreparedWhirKeys::setup_for_template(
        &batch_stmts,
        CircuitProfile::R2F64P24,
        REL_PQ_PROOF_SETTLEMENT_K4_ID,
    )
    .expect("setup WHIR K4 r2_f6_4_p24");
    k4_keys.vk.authenticate().unwrap();
    let mut k4_p_ms = Vec::new();
    let mut k4_v_ms = Vec::new();
    let mut k4_last_env = Vec::new();
    for _ in 0..3 {
        let pr = prove_settlement_whir(&k4_keys, &batch_stmts).unwrap();
        let vm = verify_settlement_whir_warm(&pr.envelope_bytes, &k4_keys.vk, &k4_keys.vk_sha256, &batch_stmts)
            .unwrap();
        k4_p_ms.push(pr.prove_ms);
        k4_v_ms.push(vm);
        k4_last_env = pr.envelope_bytes;
    }
    let k4_cold = verify_settlement_whir_cold(
        &k4_last_env,
        &k4_keys.vk_bytes,
        Some(&k4_keys.vk_sha256),
        &batch_stmts,
        false,
    )
    .unwrap();
    eprintln!(
        "      WHIR K4 r2_f6_4_p24      : constraints={} | prove p50={:.1}ms ({:.1}ms/c) | warm_v p50={:.1}ms | proof={} B ({} B/c)",
        k4_keys.num_constraints(),
        LatencySummary::from_samples(&k4_p_ms).p50_ms,
        LatencySummary::from_samples(&k4_p_ms).p50_ms / 4.0,
        LatencySummary::from_samples(&k4_v_ms).p50_ms,
        k4_cold.receipt.proof_bytes,
        k4_cold.receipt.proof_bytes / 4,
    );
    whir_profile_matrix.push(json!({
        "relation_id": REL_PQ_PROOF_SETTLEMENT_K4_ID,
        "contracts_in_proof": 4,
        "profile": "r2_f6_4_p24",
        "regime": "JohnsonBound",
        "constraints": k4_keys.num_constraints(),
        "variables": k4_keys.num_vars(),
        "nonzeros": k4_keys.num_nonzeros(),
        "setup_ms": k4_keys.setup_ms,
        "vk_bytes": k4_keys.vk_bytes.len(),
        "vk_sha256": k4_keys.vk_sha256,
        "vk_auth_ms": k4_cold.vk_auth_ms,
        "prove_ms": LatencySummary::from_samples(&k4_p_ms),
        "warm_verify_ms": LatencySummary::from_samples(&k4_v_ms),
        "proof_bytes": k4_cold.receipt.proof_bytes,
        "proof_bytes_per_contract": k4_cold.receipt.proof_bytes / 4,
        "envelope_bytes": k4_cold.receipt.envelope_bytes,
        "soundness_gate_passed": k4_keys.soundness_report.gate_passed,
        "layer1_interactive_bits": k4_keys.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "layer2_rom_pow_bits": k4_keys.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "layer3_classical_merkle_bits": k4_keys.soundness_report.layer_3_hash_commitments.composed_classical_merkle_bits,
        "layer3_quantum_bht_bits": k4_keys.soundness_report.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
        "meets_128bit_pq_collision_bound": k4_keys.soundness_report.layer_3_hash_commitments.meets_128bit_pq_collision_bound,
    }));

    // =========================================================================
    // PHASE 4: Adversarial Disprove Slash + Negative Controls + Consensus Probes
    // =========================================================================
    eprintln!("[6/6] Running adversarial disprove slash, 9 independent negative controls, and banked consensus probes...");
    let base_bundle = canonical_bundle_for_negatives.unwrap();
    let base_env_bytes = hex::decode(base_bundle.whir_envelope_hex.as_ref().unwrap()).unwrap();
    let parser_controls_passed = run_shzw01_parser_controls(&base_env_bytes)
        .expect("all 16 malformed SHZW01 parser controls must fail closed");
    assert_eq!(parser_controls_passed, 16);

    let mut neg_controls = Vec::new();
    let mut run_neg = |name: &str, expected_nonzero: bool, mut b: ProofSettlementBundleV1| {
        let bp = out_dir.join(format!("neg_{name}.json"));
        let rp = out_dir.join(format!("neg_{name}_receipt.json"));
        fs::write(&bp, serde_json::to_string(&b).unwrap()).unwrap();
        let (code, val, ms) = run_verifier_subprocess(&verifier_bin, &bp, &vk_r1_path, &rp);
        if expected_nonzero {
            assert_ne!(code, 0, "negative control {name} MUST be rejected");
        }
        let _ = fs::remove_file(&bp);
        let _ = fs::remove_file(&rp);
        b.whir_envelope_hex = None;
        neg_controls.push(json!({
            "control": name,
            "exit_code": code,
            "rejected": code != 0,
            "rejection_reason": val["report"]["rejection_reason"],
            "wall_ms": ms,
        }));
    };

    // N1: +1/-1 sat payout tamper
    {
        let mut b = base_bundle.clone();
        b.statement.long_net_sats += 1;
        b.statement.short_net_sats -= 1;
        run_neg("n1_payout_plus_1_sat_tamper", true, b);
    }
    // N2: Corrupted WHIR proof byte
    {
        let mut b = base_bundle.clone();
        let mut raw = base_env_bytes.clone();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        b.whir_envelope_hex = Some(hex::encode(raw));
        run_neg("n2_corrupted_whir_proof_byte", true, b);
    }
    // N3: Classical-only downgrade (stripped PQ signature)
    {
        let mut b = base_bundle.clone();
        b.auth_evidence.as_mut().unwrap().long_sig_bytes.clear();
        run_neg("n3_classical_only_auth_downgrade", true, b);
    }
    // N4: Duplicate oracle member ID [1, 1, 1]
    {
        let mut b = base_bundle.clone();
        let att = b.oracle_attestation.as_mut().unwrap();
        let v0 = att.votes[0].clone();
        att.votes = vec![v0.clone(), v0.clone(), v0];
        b.statement.oracle_evidence_digest = att.evidence_digest();
        run_neg("n4_duplicate_oracle_member_replay", true, b);
    }
    // N5: Conflicting oracle price equivocation
    {
        let mut b = base_bundle.clone();
        let (conflict, _) = pq_quorum
            .attest_price(
                &[2, 3, 4],
                &b.intent.event_id,
                b.intent.maturity_unix,
                b.intent.maturity_unix + 3,
                91_000,
                sha256(b"equivocating-oracle-price"),
            )
            .unwrap();
        b.conflicting_oracle_observations = vec![conflict];
        run_neg("n5_oracle_equivocation_halt", true, b);
    }
    // N6: Data-availability withholding (missing WHIR envelope)
    {
        let mut b = base_bundle.clone();
        b.whir_envelope_hex = None;
        run_neg("n6_data_availability_withheld_proof", true, b);
    }
    // N7: Tampered OP_RETURN anchor in Bitcoin assertion tx
    {
        let mut b = base_bundle.clone();
        let mut tx_bytes = hex::decode(&b.bitcoin_evidence.assertion_tx_hex).unwrap();
        let opret_tag = b"SHZPQ01\0";
        if let Some(pos) = tx_bytes.windows(8).position(|w| w == opret_tag) {
            tx_bytes[pos + 8] ^= 0xff;
        }
        b.bitcoin_evidence.assertion_tx_hex = hex::encode(tx_bytes);
        run_neg("n7_tampered_op_return_anchor", true, b);
    }
    // N8: Redirected payout scriptPubKey in Bitcoin settlement evidence
    {
        let mut b = base_bundle.clone();
        b.bitcoin_evidence.long_payout_spk_hex = hex::encode(&attacker_spk);
        run_neg("n8_redirected_payout_spk", true, b);
    }

    // Live Core 31.1 Adversarial Disprove Slash
    let disprove_preimage_adv = sha256(b"disprove-secret-adversarial-dishonest-assert");
    let mut tampered_opret = [0u8; 40];
    tampered_opret[..8].copy_from_slice(b"SHZPQ01\0");
    tampered_opret[8..].copy_from_slice(&sha256(b"tampered-plus-1-sat-statement"));
    let adv_disprove = execute_adversarial_disprove_regtest(
        &node,
        &miner_addr,
        &long_ecdsa_sk,
        &short_ecdsa_sk,
        &asserter_sk,
        &challenger_sk,
        &short_payout_spk,
        200_000,
        1_500,
        6,
        &tampered_opret,
        &disprove_preimage_adv,
    )
    .unwrap();
    assert!(!adv_disprove.slashed_asserter_timeout_accepted);

    // Live Core 31.1 Banked Consensus Limitation Probes (L1: QproofVM output-binding obstruction, L2: non-standard bare script)
    let banked_probes = execute_banked_consensus_limitation_probes(
        &node,
        &miner_addr,
        &long_payout_spk,
        &attacker_spk,
        &challenger_sk,
    )
    .unwrap();
    assert!(banked_probes.probe_l1_hash_only_honest_tx_accepted);
    assert!(banked_probes.probe_l1_hash_only_attacker_redirect_tx_accepted);
    assert!(!banked_probes.probe_l2_bare_nonstandard_accepted);

    let peak_rss_bench_mib = current_process_peak_rss_mib();
    let total_bench_secs = t_bench_start.elapsed().as_secs_f64();

    let summary_receipt = json!({
        "schema": "lightninger-pq-01/qualification-benchmark-receipt/v1",
        "execution_classification": "ACTUAL_LOCAL_EXECUTION",
        "bitcoin_core_version": core_version,
        "bitcoin_regtest_standard_policy": "-acceptnonstdtxn=0",
        "gpu_vram_used_mib": 0,
        "cpu_only_run": true,
        "bench_process_peak_rss_mib": peak_rss_bench_mib,
        "total_bench_wall_secs": total_bench_secs,
        "pinned_repos": PINNED_REPOS,
        "boundary_flags": QualificationBoundaryFlags::default_research_boundary(true),
        "baseline_dlc_adaptor_regtest": {
            "contracts": baseline_results,
            "unattested_refund_and_cpfp": baseline_refund,
        },
        "standardized_pq_auth_microbenchmark": pq_suite_bench,
        "proof_settlement_e2e_regtest": {
            "active_pq_suite": active_suite.as_str(),
            "active_whir_profile": "r1_f6_4_p16",
            "initial_ack_ms_summary": LatencySummary::from_samples(&initial_ack_samples),
            "offchain_verified_finality_warm_ms_summary": LatencySummary::from_samples(&offchain_finality_samples),
            "independent_subprocess_cold_verify_ms_summary": LatencySummary::from_samples(&k1_cold_subproc_verify_samples),
            "regtest_l1_confirmed_finality_ms_summary": LatencySummary::from_samples(&regtest_total_finality_samples),
            "contracts": e2e_case_results,
            "adversarial_disprove_slash_regtest": adv_disprove,
        },
        "whir_profile_and_batch_matrix": whir_profile_matrix,
        "soundness_gate_capacity_bound_negative_control": {
            "gate_passed": cap_gate.gate_passed,
            "failures": cap_gate.failures,
        },
        "independent_negative_controls": {
            "shzw01_parser_controls_passed": parser_controls_passed,
            "shzw01_parser_controls_total": 16,
            "subprocess_predicate_and_crypto_controls": neg_controls,
        },
        "banked_stock_consensus_limitations": banked_probes,
    });

    let out_file = out_dir.join("lightninger_pq_01_qualification_receipt.json");
    fs::write(&out_file, serde_json::to_string_pretty(&summary_receipt).unwrap()).unwrap();
    eprintln!(
        "DONE in {:.1}s! Peak RSS={:?} MiB. Wrote {}",
        total_bench_secs,
        peak_rss_bench_mib,
        out_file.display()
    );
}
