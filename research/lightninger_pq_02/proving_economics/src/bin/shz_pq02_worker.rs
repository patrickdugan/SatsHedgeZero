//! `shz-pq02-worker` — Separate pure-CPU OS prover worker process for `LIGHTNINGER-PQ-02`.
//!
//! Spawned by the coordinator with an explicit `RAYON_NUM_THREADS=<T>` environment variable.
//! Performs 1x setup (`PreparedWhirKeys::setup_for_template`) on the unmodified PQ-01 R1CS
//! circuit (`K = 1, 4, 8`), emits a `READY` JSONL message, and then processes stdin JSONL
//! prove tasks, recording exact fine-grained timing attribution:
//! - `input_read_ms` & `input_parse_ms`
//! - `witness_build_ms` (`build_settlement_batch_r1cs`)
//! - `whir_prove_ms` (`pk.prove`)
//! - `proof_bincode_serialize_ms` & `envelope_encode_ms`
//! - `bundle_json_serialize_ms` & `bundle_write_ms`
//! - `worker_total_ms` & `peak_rss_mib`
#![forbid(unsafe_code)]

use std::{
    env, fs,
    io::{self, BufRead, Write},
    process,
    time::Instant,
};

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use shz_pq_proof_settlement::{
    replay::current_process_peak_rss_mib,
    soundness_gate::{SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    statement::SettlementStatementV1,
    whir_circuit::{
        CircuitProfile, PreparedWhirKeys, WhirProtocol, build_settlement_batch_r1cs,
        encode_public_inputs_le, spark_config_for_circuit,
    },
    whir_envelope::{Shzw01Envelope, sha256_hex},
};
use shz_pq_proving_economics::{
    batch_bundle::BatchProofBundleV1,
    espresso_release::{
        REL_ESPRESSO_RELEASE_V1_ID, espresso_record_sha256, espresso_release_r1cs,
        parse_espresso_record,
    },
};
use spartan_whir::validate_satisfaction;

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn run_espresso_ref(args: &[String]) -> ! {
    let fixture_path = flag_opt(args, "--fixture").expect("Missing --fixture");
    let profile_str = flag_opt(args, "--profile").expect("Missing --profile");
    let profile = CircuitProfile::parse(&profile_str).expect("Invalid --profile");
    let trials: usize = flag_opt(args, "--trials")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_owned());

    let raw = fs::read(&fixture_path).expect("read canonical_shz_pqgc05.bin");
    let stmt_sha256 = hex::encode(espresso_record_sha256(&raw));
    let rec = parse_espresso_record(&raw).expect("parse ESPQGCSTMTv1");

    let t_w0 = Instant::now();
    let (shape, _wit0, _pub0) = espresso_release_r1cs(&rec);
    let witness_build_first_ms = t_w0.elapsed().as_secs_f64() * 1000.0;
    let config = spark_config_for_circuit(&shape, profile).expect("spark_config");

    let t_s = Instant::now();
    let (pk, mut vk) =
        WhirProtocol::setup_with_config(&shape, &config).expect("espresso WHIR setup");
    let setup_ms = t_s.elapsed().as_secs_f64() * 1000.0;

    let vk_bytes = bincode::serialize(&vk).expect("vk serialize");
    let vk_sha256 = sha256_hex(&vk_bytes);

    let t_va = Instant::now();
    vk.authenticate().expect("vk.authenticate");
    let vk_auth_ms = t_va.elapsed().as_secs_f64() * 1000.0;

    let gate = evaluate_vk_soundness_gate(
        "espresso-cpu-ref",
        REL_ESPRESSO_RELEASE_V1_ID,
        profile.as_str(),
        &vk,
        &SoundnessReleasePolicy::production_default(),
    )
    .expect("soundness gate");
    assert!(gate.gate_passed, "soundness gate failed: {:?}", gate.failures);

    let mut witness_ms_runs = Vec::with_capacity(trials);
    let mut prove_ms_runs = Vec::with_capacity(trials);
    let mut serialize_ms_runs = Vec::with_capacity(trials);
    let mut warm_verify_ms_runs = Vec::with_capacity(trials);
    let mut last_proof_bytes = 0usize;

    for _ in 0..trials {
        let tw = Instant::now();
        let (s, wit, pub_in) = espresso_release_r1cs(&rec);
        validate_satisfaction(&s, &wit, &pub_in).expect("espresso R1CS sat");
        witness_ms_runs.push(tw.elapsed().as_secs_f64() * 1000.0);

        let tp = Instant::now();
        let proof = pk.prove(wit, pub_in.clone()).expect("espresso CPU prove");
        prove_ms_runs.push(tp.elapsed().as_secs_f64() * 1000.0);

        let ts = Instant::now();
        let pbytes = bincode::serialize(&proof).expect("serialize proof");
        serialize_ms_runs.push(ts.elapsed().as_secs_f64() * 1000.0);
        last_proof_bytes = pbytes.len();

        let p_dec: spartan_whir::PoseidonProof<spartan_whir::QuinticExtension> =
            bincode::deserialize(&pbytes).expect("deserialize proof");
        let tv = Instant::now();
        vk.verify(&pub_in, &p_dec).expect("espresso warm verify");
        warm_verify_ms_runs.push(tv.elapsed().as_secs_f64() * 1000.0);
    }

    let out = json!({
        "workload": "ESPQGCSTMTv1",
        "relation_id": REL_ESPRESSO_RELEASE_V1_ID,
        "canonical_record_bytes": raw.len(),
        "canonical_record_sha256": stmt_sha256,
        "sha256_blocks": rec.sha256_blocks,
        "profile": profile.as_str(),
        "regime": format!("{:?}", config.security.soundness_assumption),
        "rayon_num_threads": rayon_threads,
        "constraints": shape.num_cons,
        "variables": shape.num_vars,
        "nonzeros": shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
        "vk_bytes": vk_bytes.len(),
        "vk_sha256": vk_sha256,
        "witness_build_first_ms": witness_build_first_ms,
        "setup_ms": setup_ms,
        "vk_auth_ms": vk_auth_ms,
        "witness_ms_runs": witness_ms_runs,
        "prove_ms_runs": prove_ms_runs,
        "serialize_ms_runs": serialize_ms_runs,
        "warm_verify_ms_runs": warm_verify_ms_runs,
        "proof_bytes": last_proof_bytes,
        "soundness_gate_passed": gate.gate_passed,
        "layer1_interactive_bits": gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "layer2_rom_pow_bits": gate.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "layer3_classical_merkle_bits": gate.layer_3_hash_commitments.composed_classical_merkle_bits,
        "layer3_quantum_bht_bits": gate.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
        "peak_rss_mib": current_process_peak_rss_mib(),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    process::exit(0);
}

#[derive(Deserialize)]
struct WorkerTask {
    task_id: String,
    in_bundle_path: String,
    out_bundle_path: String,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if flag_opt(&args, "--mode").as_deref() == Some("espresso-ref") {
        run_espresso_ref(&args);
    }
    let profile_str = flag_opt(&args, "--profile").expect("Missing --profile");
    let profile = CircuitProfile::parse(&profile_str).expect("Invalid --profile");
    let relation_id = flag_opt(&args, "--relation-id").expect("Missing --relation-id");
    let template_path = flag_opt(&args, "--template-bundle").expect("Missing --template-bundle");
    let vk_out = flag_opt(&args, "--vk-out");
    let worker_id = flag_opt(&args, "--worker-id").unwrap_or_else(|| "w0".to_owned());
    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_owned());

    let t_boot = Instant::now();
    let tpl_txt = fs::read_to_string(&template_path).expect("read template bundle");
    let tpl_bundle: BatchProofBundleV1 =
        serde_json::from_str(&tpl_txt).expect("parse template bundle");
    let tpl_stmts: Vec<SettlementStatementV1> = tpl_bundle
        .contracts
        .iter()
        .map(|c| c.statement.clone())
        .collect();
    let batch_k = tpl_stmts.len();

    let keys = PreparedWhirKeys::setup_for_template(&tpl_stmts, profile, &relation_id)
        .expect("PreparedWhirKeys::setup_for_template");

    let mut vk_write_ms = 0.0;
    if let Some(ref vk_path) = vk_out {
        let t_w = Instant::now();
        fs::write(vk_path, &keys.vk_bytes).expect("write vk_out");
        vk_write_ms = t_w.elapsed().as_secs_f64() * 1000.0;
    }

    let num_cons = keys.num_constraints();
    let padded_cons = num_cons.next_power_of_two();
    let prev_pow2 = padded_cons / 2;
    let overhang_over_prev_pow2 = num_cons.saturating_sub(prev_pow2);
    let startup_wall_ms = t_boot.elapsed().as_secs_f64() * 1000.0;

    let mut stdout = io::stdout().lock();
    let ready = json!({
        "event": "READY",
        "worker_id": worker_id,
        "rayon_num_threads": rayon_threads,
        "profile": profile.as_str(),
        "relation_id": relation_id,
        "batch_k": batch_k,
        "constraints": num_cons,
        "padded_constraints": padded_cons,
        "overhang_over_prev_pow2": overhang_over_prev_pow2,
        "variables": keys.num_vars(),
        "nonzeros": keys.num_nonzeros(),
        "setup_ms": keys.setup_ms,
        "vk_write_ms": vk_write_ms,
        "startup_wall_ms": startup_wall_ms,
        "vk_bytes": keys.vk_bytes.len(),
        "vk_sha256": keys.vk_sha256,
        "soundness_gate_passed": keys.soundness_report.gate_passed,
        "layer1_interactive_bits": keys.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "layer2_rom_pow_bits": keys.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "layer3_classical_merkle_bits": keys.soundness_report.layer_3_hash_commitments.composed_classical_merkle_bits,
        "layer3_quantum_bht_bits": keys.soundness_report.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
    });
    writeln!(stdout, "{}", serde_json::to_string(&ready).unwrap()).unwrap();
    stdout.flush().unwrap();

    let vk_sha256_arr: [u8; 32] = hex::decode(&keys.vk_sha256)
        .unwrap()
        .try_into()
        .unwrap();

    let stdin = io::stdin().lock();
    for line in stdin.lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "QUIT" {
            break;
        }
        if trimmed == "STATS" {
            let stats = json!({
                "event": "STATS",
                "worker_id": worker_id,
                "peak_rss_mib": current_process_peak_rss_mib(),
            });
            writeln!(stdout, "{}", serde_json::to_string(&stats).unwrap()).unwrap();
            stdout.flush().unwrap();
            continue;
        }
        let t_task = Instant::now();
        let task: WorkerTask = serde_json::from_str(trimmed).expect("parse worker task JSONL");

        // 1. Input read & parse
        let t_ir = Instant::now();
        let in_txt = fs::read_to_string(&task.in_bundle_path).expect("read in_bundle");
        let input_read_ms = t_ir.elapsed().as_secs_f64() * 1000.0;
        let in_bundle_bytes = in_txt.len();

        let t_ip = Instant::now();
        let mut bundle: BatchProofBundleV1 =
            serde_json::from_str(&in_txt).expect("parse in_bundle");
        let stmts: Vec<SettlementStatementV1> = bundle
            .contracts
            .iter()
            .map(|c| c.statement.clone())
            .collect();
        let input_parse_ms = t_ip.elapsed().as_secs_f64() * 1000.0;

        // 2. Witness construction (unmodified PQ-01 R1CS builder)
        let t_w = Instant::now();
        let (shape, witness, public) =
            build_settlement_batch_r1cs(&stmts).expect("build_settlement_batch_r1cs");
        let witness_build_ms = t_w.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(shape.num_cons, keys.shape.num_cons);
        assert_eq!(shape.num_vars, keys.shape.num_vars);
        assert_eq!(shape.num_io, keys.shape.num_io);

        // 3. Proof computation (unmodified Spartan-WHIR)
        let t_p = Instant::now();
        let proof = keys
            .pk
            .prove(witness, public.clone())
            .expect("WHIR pk.prove");
        let whir_prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

        // 4. Proof serialization + SHZW01 envelope encoding
        let t_ps = Instant::now();
        let proof_bytes = bincode::serialize(&proof).expect("bincode proof serialize");
        let public_inputs_bytes = encode_public_inputs_le(&public);
        let proof_bincode_serialize_ms = t_ps.elapsed().as_secs_f64() * 1000.0;

        let t_ee = Instant::now();
        let mut stmt_hasher = Sha256::new();
        for s in &stmts {
            stmt_hasher.update(s.encode().expect("encode stmt"));
        }
        let statement_sha256_arr: [u8; 32] = stmt_hasher.finalize().into();
        let envelope = Shzw01Envelope::new(
            vk_sha256_arr,
            statement_sha256_arr,
            keys.relation_id.clone(),
            keys.profile.receipt_profile_id(),
            public_inputs_bytes.clone(),
            proof_bytes.clone(),
        )
        .expect("Shzw01Envelope::new");
        let envelope_bytes = envelope.encode().expect("envelope encode");
        let envelope_hex = hex::encode(&envelope_bytes);
        let envelope_encode_ms = t_ee.elapsed().as_secs_f64() * 1000.0;

        // 5. Output bundle JSON serialization + disk write
        let t_js = Instant::now();
        bundle.whir_envelope_hex = Some(envelope_hex);
        bundle.expected_vk_sha256 = keys.vk_sha256.clone();
        let out_txt = serde_json::to_string(&bundle).expect("serialize out_bundle");
        let bundle_json_serialize_ms = t_js.elapsed().as_secs_f64() * 1000.0;

        let t_jw = Instant::now();
        fs::write(&task.out_bundle_path, &out_txt).expect("write out_bundle");
        let bundle_write_ms = t_jw.elapsed().as_secs_f64() * 1000.0;

        let worker_total_ms = t_task.elapsed().as_secs_f64() * 1000.0;
        let done = json!({
            "event": "DONE",
            "worker_id": worker_id,
            "task_id": task.task_id,
            "batch_k": stmts.len(),
            "in_bundle_bytes": in_bundle_bytes,
            "proof_bytes": proof_bytes.len(),
            "public_inputs_bytes": public_inputs_bytes.len(),
            "envelope_bytes": envelope_bytes.len(),
            "out_bundle_bytes": out_txt.len(),
            "proof_sha256": sha256_hex(&proof_bytes),
            "envelope_sha256": sha256_hex(&envelope_bytes),
            "statement_sha256": hex::encode(statement_sha256_arr),
            "input_read_ms": input_read_ms,
            "input_parse_ms": input_parse_ms,
            "witness_build_ms": witness_build_ms,
            "whir_prove_ms": whir_prove_ms,
            "proof_bincode_serialize_ms": proof_bincode_serialize_ms,
            "envelope_encode_ms": envelope_encode_ms,
            "bundle_json_serialize_ms": bundle_json_serialize_ms,
            "bundle_write_ms": bundle_write_ms,
            "worker_total_ms": worker_total_ms,
        });
        writeln!(stdout, "{}", serde_json::to_string(&done).unwrap()).unwrap();
        stdout.flush().unwrap();
    }
    process::exit(0);
}
