//! `shz-batch01-worker` — Pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA OS prover worker
//! for `LIGHTNINGER-WHIR-BATCH-01`.
//!
//! Spawned with explicit `RAYON_NUM_THREADS=<T>` and `--capacity-k <K>`. Runs 1x setup via
//! unmodified `PreparedWhirKeys::setup_for_template`, emits `READY` with exact R1CS + SPARK
//! domain metadata and 4-layer soundness bounds, processes `WhirBatch01BundleV1` tasks (with
//! active slots + canonical sentinel padding slots), and reports peak RSS out-of-band on `STATS`.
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
    whir_circuit::{
        CircuitProfile, PreparedWhirKeys, build_settlement_batch_r1cs, encode_public_inputs_le,
    },
    whir_envelope::{Shzw01Envelope, sha256_hex},
};
use shz_whir_batch_01::batch_protocol::{
    WhirBatch01BundleV1, canonical_inactive_pad_statement, inspect_capacity_domain,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

#[derive(Deserialize)]
struct WorkerTask {
    task_id: String,
    in_bundle_path: String,
    out_bundle_path: String,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let profile_str = flag_opt(&args, "--profile").expect("Missing --profile");
    let profile = CircuitProfile::parse(&profile_str).expect("Invalid --profile");
    let relation_id = flag_opt(&args, "--relation-id").expect("Missing --relation-id");
    let capacity_k: usize = flag_opt(&args, "--capacity-k")
        .expect("Missing --capacity-k")
        .parse()
        .expect("Invalid --capacity-k");
    let vk_out = flag_opt(&args, "--vk-out");
    let worker_id = flag_opt(&args, "--worker-id").unwrap_or_else(|| "w0".to_owned());
    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_owned());

    let t_boot = Instant::now();
    let pad_stmt = canonical_inactive_pad_statement("setup-template");
    let tpl_stmts = vec![pad_stmt; capacity_k];
    let domain_profile = inspect_capacity_domain(capacity_k).expect("inspect_capacity_domain");
    let keys = PreparedWhirKeys::setup_for_template(&tpl_stmts, profile, &relation_id)
        .expect("PreparedWhirKeys::setup_for_template");

    let mut vk_write_ms = 0.0;
    if let Some(ref vk_path) = vk_out {
        let t_w = Instant::now();
        fs::write(vk_path, &keys.vk_bytes).expect("write vk_out");
        vk_write_ms = t_w.elapsed().as_secs_f64() * 1000.0;
    }
    let startup_wall_ms = t_boot.elapsed().as_secs_f64() * 1000.0;

    let mut stdout = io::stdout().lock();
    let ready = json!({
        "event": "READY",
        "worker_id": worker_id,
        "rayon_num_threads": rayon_threads,
        "profile": profile.as_str(),
        "relation_id": relation_id,
        "capacity_k": capacity_k,
        "domain_profile": domain_profile,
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

        let t_ir = Instant::now();
        let in_txt = fs::read_to_string(&task.in_bundle_path).expect("read in_bundle");
        let input_read_ms = t_ir.elapsed().as_secs_f64() * 1000.0;
        let in_bundle_bytes = in_txt.len();

        let t_ip = Instant::now();
        let mut bundle: WhirBatch01BundleV1 =
            serde_json::from_str(&in_txt).expect("parse in_bundle");
        assert_eq!(bundle.capacity_k, capacity_k, "bundle capacity_k mismatch");
        let all_stmts = bundle.all_statements();
        assert_eq!(all_stmts.len(), capacity_k);
        let input_parse_ms = t_ip.elapsed().as_secs_f64() * 1000.0;

        // 1. Witness construction (unmodified PQ-01 R1CS builder)
        let t_w = Instant::now();
        let (shape, witness, public) =
            build_settlement_batch_r1cs(&all_stmts).expect("build_settlement_batch_r1cs");
        let witness_build_ms = t_w.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(shape.num_cons, keys.shape.num_cons);
        assert_eq!(shape.num_vars, keys.shape.num_vars);
        assert_eq!(shape.num_io, keys.shape.num_io);

        // 2. WHIR proving (unmodified Spartan-WHIR)
        let t_p = Instant::now();
        let proof = keys
            .pk
            .prove(witness, public.clone())
            .expect("WHIR pk.prove");
        let whir_prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

        // 3. Proof serialization + SHZW01 envelope encoding
        let t_ps = Instant::now();
        let proof_bytes = bincode::serialize(&proof).expect("bincode proof serialize");
        let public_inputs_bytes = encode_public_inputs_le(&public);
        let proof_bincode_serialize_ms = t_ps.elapsed().as_secs_f64() * 1000.0;

        let t_ee = Instant::now();
        let mut stmt_hasher = Sha256::new();
        for s in &all_stmts {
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

        // 4. Write proved bundle JSON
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
            "capacity_k": capacity_k,
            "active_count": bundle.active_count,
            "padding_count": bundle.padding_statements.len(),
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
