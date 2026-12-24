//! Pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA batched Spartan-WHIR SPARK prover &
//! deterministic verifier for `tl/qproof-channel-batch-whir/v1/k{K}` (`K in {1, 2, 4, 8, 16}`,
//! `TL-QPROOF-WHIR-04`).
//!
//! Supports warm multi-capacity VK ladders (`--capacities 1,2,4,8,16`) so a bounded-window
//! TradeLayer batcher can prove and verify partial or full batches with pinned per-capacity
//! `vk_sha256` digests and strict `SoundnessReleasePolicy::production_default()`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shz_whir::shard::{ProverBackend, load_or_setup_active_keys_opts, peak_rss_bytes};
use shz_whir::soundness_gate::{SoundnessReleasePolicy, evaluate_vk_soundness_gate};
use shz_whir::tl_qproof_channel_batch::{
    SUPPORTED_BATCH_CAPACITIES, TL_QPROOF_CHANNEL_BATCH_WHIR_VERSION,
    TlQproofChannelBatchPublicV1, TlQproofChannelBatchStepV1, TlQproofChannelBatchWitnessV1,
    batch_relation_id, is_supported_batch_capacity, synthesize_tl_qproof_channel_batch_r1cs,
};
use shz_whir::{WhirProfile, spark_config_for_profile};
use shz_whir_receipt::{Shzw01Envelope, VerifyExitCode, WhirSecurityProfileId};
use spartan_whir::engine::F;
use spartan_whir::{PoseidonProof, PoseidonVerifyingKey, QuinticExtension, validate_satisfaction};

type EF = QuinticExtension;

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes(bytes))
}

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == name {
            return it.next().cloned();
        }
        if let Some(rest) = a.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_owned());
        }
    }
    None
}

fn parse_capacities(raw: &str) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let k = part
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("bad capacity '{part}': {e}"))?;
        if !is_supported_batch_capacity(k) {
            return Err(format!(
                "unsupported capacity {k}; expected one of {:?}",
                SUPPORTED_BATCH_CAPACITIES
            ));
        }
        if !out.contains(&k) {
            out.push(k);
        }
    }
    if out.is_empty() {
        return Err("empty capacities list".into());
    }
    Ok(out)
}

fn decode_hex_32(s: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("bad hex for {name}: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("{name}: expected 32 bytes, got {}", v.len()))
}

fn profile_to_receipt_id(p: WhirProfile) -> Result<WhirSecurityProfileId, String> {
    WhirSecurityProfileId::parse(p.as_str())
        .ok_or_else(|| format!("profile '{}' unsupported in SHZW01 codec", p.as_str()))
}

fn vk_file_for_capacity(vk_dir: &Path, capacity: usize) -> PathBuf {
    vk_dir.join(format!("tl_qproof_channel_batch_k{capacity}.vk.bin"))
}

#[derive(Debug, Deserialize)]
struct StepJson {
    next_spk_hash_hex: String,
    bal_a_after: u64,
    bal_b_after: u64,
    fee_atoms: u64,
    qproof_transition_digest_hex: String,
    lms_slot_a: u32,
    lms_slot_b: u32,
}

#[derive(Debug, Deserialize)]
struct BatchProveReqJson {
    op: String,
    capacity: Option<usize>,
    chain_genesis_hash_hex: Option<String>,
    auth_policy_hash_hex: Option<String>,
    lms_pubkeys_hash_hex: Option<String>,
    initial_spk_hash_hex: Option<String>,
    initial_bal_a: Option<u64>,
    initial_bal_b: Option<u64>,
    initial_fee_sink: Option<u64>,
    initial_seq: Option<u64>,
    steps: Option<Vec<StepJson>>,
}

impl BatchProveReqJson {
    fn to_witness(&self) -> Result<TlQproofChannelBatchWitnessV1, String> {
        fn req_str<'a>(opt: &'a Option<String>, name: &str) -> Result<&'a str, String> {
            opt.as_deref().ok_or_else(|| format!("missing {name}"))
        }
        fn req_u64(opt: Option<u64>, name: &str) -> Result<u64, String> {
            opt.ok_or_else(|| format!("missing {name}"))
        }
        let capacity = self.capacity.ok_or("missing capacity")?;
        let steps_json = self.steps.as_ref().ok_or("missing steps")?;
        let mut active_steps = Vec::with_capacity(steps_json.len());
        for (idx, s) in steps_json.iter().enumerate() {
            active_steps.push(TlQproofChannelBatchStepV1 {
                active: true,
                next_spk_hash: decode_hex_32(&s.next_spk_hash_hex, &format!("steps[{idx}].next_spk_hash"))?,
                bal_a_after: s.bal_a_after,
                bal_b_after: s.bal_b_after,
                fee_atoms: s.fee_atoms,
                qproof_transition_digest: decode_hex_32(
                    &s.qproof_transition_digest_hex,
                    &format!("steps[{idx}].qproof_transition_digest"),
                )?,
                lms_slot_a: s.lms_slot_a,
                lms_slot_b: s.lms_slot_b,
            });
        }
        TlQproofChannelBatchWitnessV1::from_active_steps(
            capacity,
            decode_hex_32(
                req_str(&self.chain_genesis_hash_hex, "chain_genesis_hash_hex")?,
                "chain_genesis_hash",
            )?,
            decode_hex_32(
                req_str(&self.auth_policy_hash_hex, "auth_policy_hash_hex")?,
                "auth_policy_hash",
            )?,
            decode_hex_32(
                req_str(&self.lms_pubkeys_hash_hex, "lms_pubkeys_hash_hex")?,
                "lms_pubkeys_hash",
            )?,
            decode_hex_32(
                req_str(&self.initial_spk_hash_hex, "initial_spk_hash_hex")?,
                "initial_spk_hash",
            )?,
            req_u64(self.initial_bal_a, "initial_bal_a")?,
            req_u64(self.initial_bal_b, "initial_bal_b")?,
            req_u64(self.initial_fee_sink, "initial_fee_sink")?,
            req_u64(self.initial_seq, "initial_seq")?,
            active_steps,
        )
    }
}

#[derive(Debug, Deserialize)]
struct BatchVerifyReqJson {
    op: String,
    capacity: Option<usize>,
    expected_vk_sha256: Option<String>,
    public_bytes_hex: Option<String>,
    envelope_hex: Option<String>,
}

struct AuthenticatedBatchVerifier {
    capacity: usize,
    relation_id: String,
    vk: PoseidonVerifyingKey<EF>,
    vk_sha256: String,
    vk_bytes_len: usize,
    vk_auth_ms: f64,
    tasks_served: u64,
}

impl AuthenticatedBatchVerifier {
    fn load(
        capacity: usize,
        vk_path: &Path,
        expected_vk_sha256: &str,
    ) -> Result<Self, (VerifyExitCode, String)> {
        let vk_bytes = fs::read(vk_path)
            .map_err(|e| (VerifyExitCode::CryptoRejected, format!("read vk: {e}")))?;
        let actual_sha = sha256_hex(&vk_bytes);
        if !actual_sha.eq_ignore_ascii_case(expected_vk_sha256.trim()) {
            return Err((
                VerifyExitCode::CryptoRejected,
                format!(
                    "k={capacity} VK SHA-256 mismatch: expected {}, got {}",
                    expected_vk_sha256.trim(),
                    actual_sha
                ),
            ));
        }
        let mut vk: PoseidonVerifyingKey<EF> = bincode::deserialize(&vk_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                format!("deserialize vk: {e}"),
            )
        })?;
        let t_auth = Instant::now();
        vk.authenticate().map_err(|e| {
            (
                VerifyExitCode::CryptoRejected,
                format!("vk.authenticate failed: {e:?}"),
            )
        })?;
        let vk_auth_ms = t_auth.elapsed().as_secs_f64() * 1000.0;

        let rel = batch_relation_id(capacity);
        let policy = SoundnessReleasePolicy::production_default();
        let gate = evaluate_vk_soundness_gate("tl_qproof_channel_batch_vk", &rel, "loaded_vk", &vk, &policy)
            .map_err(|e| {
                (
                    VerifyExitCode::StatementRejected,
                    format!("soundness gate error: {e}"),
                )
            })?;
        if !gate.gate_passed {
            return Err((
                VerifyExitCode::StatementRejected,
                format!("VK rejected by soundness gate: {:?}", gate.failures),
            ));
        }
        Ok(Self {
            capacity,
            relation_id: rel,
            vk,
            vk_sha256: actual_sha,
            vk_bytes_len: vk_bytes.len(),
            vk_auth_ms,
            tasks_served: 0,
        })
    }

    fn verify_envelope_bytes(
        &mut self,
        raw_env: &[u8],
        authoritative_public_bytes: &[u8],
        req_vk_sha256: Option<&str>,
    ) -> Result<Value, (VerifyExitCode, Value)> {
        let t_total = Instant::now();
        if let Some(pin) = req_vk_sha256
            && !self.vk_sha256.eq_ignore_ascii_case(pin.trim())
        {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": "request expected_vk_sha256 != loaded vk_sha256",
                }),
            ));
        }
        let auth_pub = TlQproofChannelBatchPublicV1::from_bytes(authoritative_public_bytes)
            .map_err(|e| {
                (
                    VerifyExitCode::StatementRejected,
                    json!({
                        "ok": false,
                        "status": "statement_rejected",
                        "exit_code": VerifyExitCode::StatementRejected.as_i32(),
                        "error": e,
                    }),
                )
            })?;
        let auth_field_inputs = auth_pub.to_field_elements();
        let expected_stmt_sha = auth_pub.statement_sha256(self.capacity);

        let env = Shzw01Envelope::decode(raw_env).map_err(|e| {
            (
                e.exit_code(),
                json!({
                    "ok": false,
                    "status": e.exit_code().status_str(),
                    "exit_code": e.exit_code().as_i32(),
                    "error": e.to_string(),
                }),
            )
        })?;
        if env.relation_id != self.relation_id {
            return Err((
                VerifyExitCode::StatementRejected,
                json!({
                    "ok": false,
                    "status": "statement_rejected",
                    "exit_code": VerifyExitCode::StatementRejected.as_i32(),
                    "error": format!("relation_id '{}' != '{}'", env.relation_id, self.relation_id),
                }),
            ));
        }
        if !env.vk_sha256_hex().eq_ignore_ascii_case(&self.vk_sha256) {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": "envelope vk_sha256 mismatches pinned VK",
                }),
            ));
        }
        if env.statement_sha256 != expected_stmt_sha {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": "envelope statement_sha256 mismatches authoritative TradeLayer batch commitments",
                }),
            ));
        }
        let env_public: Vec<F> = bincode::deserialize(&env.public_inputs_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({
                    "ok": false,
                    "status": "parser_rejected",
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("bincode public decode: {e}"),
                }),
            )
        })?;
        if env_public != auth_field_inputs {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": "envelope public_inputs disagree with authoritative batch state commitments",
                }),
            ));
        }
        let proof: PoseidonProof<EF> = bincode::deserialize(&env.proof_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({
                    "ok": false,
                    "status": "parser_rejected",
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("bincode proof decode: {e}"),
                }),
            )
        })?;
        let t_verify = Instant::now();
        let res = self.vk.verify(&auth_field_inputs, &proof);
        let verify_us = t_verify.elapsed().as_micros();
        if let Err(e) = res {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": format!("Spartan-WHIR batch verification failed: {e:?}"),
                    "verify_us": verify_us,
                }),
            ));
        }
        self.tasks_served += 1;
        Ok(json!({
            "ok": true,
            "status": "accepted",
            "exit_code": 0,
            "capacity": self.capacity,
            "relation_id": env.relation_id,
            "profile_id": env.profile_id,
            "verifier_version": TL_QPROOF_CHANNEL_BATCH_WHIR_VERSION,
            "vk_sha256": self.vk_sha256,
            "statement_sha256": hex::encode(expected_stmt_sha),
            "envelope_bytes": raw_env.len(),
            "proof_bytes": env.proof_bytes.len(),
            "verify_us": verify_us,
            "total_us": t_total.elapsed().as_micros(),
            "tasks_served": self.tasks_served,
            "pure_cpu_zero_cuda": !cfg!(feature = "gpu"),
        }))
    }
}

struct LoadedProverSlot {
    capacity: usize,
    pk: shz_whir::shard::ActiveProvingKey,
    vk_sha: [u8; 32],
    vk_sha_hex: String,
    meta: Value,
}

fn setup_capacity_cpu(
    capacity: usize,
    profile: WhirProfile,
    vk_out: &Path,
    key_cache: Option<&Path>,
) -> Result<LoadedProverSlot, String> {
    let fixture = TlQproofChannelBatchWitnessV1::canonical_shape_fixture(capacity);
    let (shape, wit, pub_in, _) = synthesize_tl_qproof_channel_batch_r1cs(&fixture);
    validate_satisfaction(&shape, &wit, &pub_in)
        .map_err(|e| format!("k={capacity} fixture R1CS unsatisfied: {e:?}"))?;
    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!(
        "tl_qproof_channel_batch_v1_k{}_{}",
        capacity,
        profile.cache_tag_suffix()
    );
    let (pk, mut vk, setup_s, hit, _, _) = load_or_setup_active_keys_opts(
        &shape,
        &cfg,
        &cache_tag,
        key_cache,
        ProverBackend::Cpu,
        false,
    )?;
    vk.authenticate()
        .map_err(|e| format!("vk.authenticate failed: {e:?}"))?;
    let rel = batch_relation_id(capacity);
    let policy = SoundnessReleasePolicy::production_default();
    let gate = evaluate_vk_soundness_gate("tl_qproof_channel_batch_vk", &rel, profile.as_str(), &vk, &policy)?;
    if !gate.gate_passed {
        return Err(format!(
            "k={capacity} VK failed production soundness gate: {:?}",
            gate.failures
        ));
    }
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize vk: {e}"))?;
    if let Some(p) = vk_out.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }
    fs::write(vk_out, &vk_bytes).map_err(|e| format!("write vk: {e}"))?;
    let vk_sha = sha256_bytes(&vk_bytes);
    let vk_sha_hex = hex::encode(vk_sha);
    let meta = json!({
        "ok": true,
        "capacity": capacity,
        "relation_id": rel,
        "profile_id": profile.as_str(),
        "verifier_version": TL_QPROOF_CHANNEL_BATCH_WHIR_VERSION,
        "num_cons": shape.num_cons,
        "num_vars": shape.num_vars,
        "num_io": shape.num_io,
        "nnz": shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
        "vk_bytes": vk_bytes.len(),
        "vk_sha256": vk_sha_hex,
        "setup_ms": setup_s * 1000.0,
        "cache_hit": hit,
        "soundness_gate_passed": gate.gate_passed,
        "soundness_regime": gate.regime.soundness_assumption,
        "theorem_backed": gate.regime.theorem_backed,
        "interactive_union_bound_bits": gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "rom_with_pow_union_bound_bits": gate.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "composed_classical_merkle_bits": gate.layer_3_hash_commitments.composed_classical_merkle_bits,
        "composed_quantum_bht_merkle_bits": gate.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
    });
    Ok(LoadedProverSlot {
        capacity,
        pk,
        vk_sha,
        vk_sha_hex,
        meta,
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: tl-whir-channel-batch <setup|serve-prover|serve-verifier|self-test> [flags]"
        );
        process::exit(1);
    }
    match args[1].as_str() {
        "setup" => {
            let caps = parse_capacities(
                &flag_opt(&args, "--capacities").unwrap_or_else(|| "1,2,4,8,16".to_owned()),
            )
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let prof = WhirProfile::parse(
                &flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned()),
            )
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let vk_dir = PathBuf::from(flag_opt(&args, "--vk-dir").unwrap_or_else(|| {
                eprintln!("missing --vk-dir");
                process::exit(1);
            }));
            let cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let mut results = Vec::new();
            for k in caps {
                let vk_out = vk_file_for_capacity(&vk_dir, k);
                match setup_capacity_cpu(k, prof, &vk_out, cache.as_deref()) {
                    Ok(slot) => results.push(slot.meta),
                    Err(e) => {
                        println!("{}", json!({"ok": false, "capacity": k, "error": e}));
                        process::exit(4);
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "capacities": results})).unwrap());
        }
        "serve-prover" => {
            let caps = parse_capacities(
                &flag_opt(&args, "--capacities").unwrap_or_else(|| "1,2,4,8,16".to_owned()),
            )
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let prof = WhirProfile::parse(
                &flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned()),
            )
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let receipt_profile = profile_to_receipt_id(prof).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let vk_dir = PathBuf::from(flag_opt(&args, "--vk-dir").unwrap_or_else(|| {
                eprintln!("missing --vk-dir");
                process::exit(1);
            }));
            let cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let mut slots: BTreeMap<usize, LoadedProverSlot> = BTreeMap::new();
            let mut metas = BTreeMap::new();
            for k in caps {
                let vk_out = vk_file_for_capacity(&vk_dir, k);
                let slot = setup_capacity_cpu(k, prof, &vk_out, cache.as_deref()).unwrap_or_else(|e| {
                    println!("{}", json!({"ok": false, "capacity": k, "error": e}));
                    process::exit(4);
                });
                metas.insert(k.to_string(), slot.meta.clone());
                slots.insert(k, slot);
            }
            let mut stdout = io::stdout();
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&json!({
                    "ok": true,
                    "ready": true,
                    "profile_id": prof.as_str(),
                    "capacities": metas,
                }))
                .unwrap()
            );
            let _ = stdout.flush();

            let stdin = io::stdin();
            for line_res in stdin.lock().lines() {
                let Ok(line) = line_res else { break };
                if line.trim().is_empty() {
                    continue;
                }
                let req: BatchProveReqJson = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(stdout, "{}", json!({"ok": false, "error": format!("bad JSON: {e}")}));
                        let _ = stdout.flush();
                        continue;
                    }
                };
                match req.op.as_str() {
                    "ping" => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": true, "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0)})
                        );
                    }
                    "shutdown" => {
                        let _ = writeln!(stdout, "{}", json!({"ok": true, "bye": true}));
                        let _ = stdout.flush();
                        break;
                    }
                    "prove" => {
                        let wit = match req.to_witness() {
                            Ok(w) => w,
                            Err(e) => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "error": e}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let active_count = match wit.validate_semantics() {
                            Ok(m) => m,
                            Err(e) => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "statement_rejected", "error": e}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let Some(slot) = slots.get(&wit.capacity) else {
                            let _ = writeln!(stdout, "{}", json!({"ok": false, "error": format!("capacity {} not loaded", wit.capacity)}));
                            let _ = stdout.flush();
                            continue;
                        };
                        let t_synth = Instant::now();
                        let (shape, r1cs_wit, r1cs_pub, pub_v1) =
                            synthesize_tl_qproof_channel_batch_r1cs(&wit);
                        if let Err(e) = validate_satisfaction(&shape, &r1cs_wit, &r1cs_pub) {
                            let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "statement_rejected", "error": format!("R1CS unsatisfied: {e:?}")}));
                            let _ = stdout.flush();
                            continue;
                        }
                        let synth_us = t_synth.elapsed().as_micros();
                        let t_prove = Instant::now();
                        let (proof, _) = match slot.pk.prove(r1cs_wit, r1cs_pub.clone()) {
                            Ok(p) => p,
                            Err(e) => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "error": e}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let prove_us = t_prove.elapsed().as_micros();

                        let pub_bincode = bincode::serialize(&r1cs_pub).expect("serialize pub");
                        let proof_bincode = bincode::serialize(&proof).expect("serialize proof");
                        let stmt_sha = pub_v1.statement_sha256(slot.capacity);
                        let rel = batch_relation_id(slot.capacity);
                        let env = Shzw01Envelope::new(
                            slot.vk_sha,
                            stmt_sha,
                            &rel,
                            receipt_profile,
                            pub_bincode,
                            proof_bincode.clone(),
                        )
                        .expect("valid SHZW01 envelope");
                        let env_bytes = env.encode().expect("encode SHZW01");
                        let env_sha = sha256_bytes(&env_bytes);

                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({
                                "ok": true,
                                "capacity": slot.capacity,
                                "active_count": active_count,
                                "relation_id": rel,
                                "profile_id": prof.as_str(),
                                "vk_sha256": slot.vk_sha_hex,
                                "statement_sha256": hex::encode(stmt_sha),
                                "envelope_sha256": hex::encode(env_sha),
                                "batch_prior_state_commitment": hex::encode(pub_v1.batch_prior_state_commitment),
                                "batch_resulting_state_commitment": hex::encode(pub_v1.batch_resulting_state_commitment),
                                "batch_transitions_commitment": hex::encode(pub_v1.batch_transitions_commitment),
                                "batch_auth_commitment": hex::encode(pub_v1.batch_auth_commitment),
                                "public_bytes_hex": hex::encode(pub_v1.to_bytes()),
                                "synth_us": synth_us,
                                "prove_us": prove_us,
                                "proof_bytes": proof_bincode.len(),
                                "envelope_bytes": env_bytes.len(),
                                "envelope_hex": hex::encode(&env_bytes),
                            })
                        );
                    }
                    other => {
                        let _ = writeln!(stdout, "{}", json!({"ok": false, "error": format!("unknown op '{other}'")}));
                    }
                }
                let _ = stdout.flush();
            }
        }
        "serve-verifier" => {
            let cap_str = flag_opt(&args, "--capacity").unwrap_or_else(|| {
                eprintln!("missing --capacity");
                process::exit(1);
            });
            let capacity = cap_str.parse::<usize>().unwrap_or_else(|e| {
                eprintln!("bad --capacity: {e}");
                process::exit(1);
            });
            let vk_path = PathBuf::from(flag_opt(&args, "--vk").unwrap_or_else(|| {
                eprintln!("missing --vk");
                process::exit(1);
            }));
            let pin = flag_opt(&args, "--expected-vk-sha256").unwrap_or_else(|| {
                eprintln!("missing --expected-vk-sha256");
                process::exit(1);
            });
            let mut verifier = match AuthenticatedBatchVerifier::load(capacity, &vk_path, &pin) {
                Ok(v) => v,
                Err((code, msg)) => {
                    println!(
                        "{}",
                        json!({"ok": false, "status": code.status_str(), "exit_code": code.as_i32(), "error": msg})
                    );
                    process::exit(code.as_i32());
                }
            };
            let mut stdout = io::stdout();
            let _ = writeln!(
                stdout,
                "{}",
                json!({
                    "ok": true,
                    "ready": true,
                    "capacity": verifier.capacity,
                    "relation_id": verifier.relation_id,
                    "verifier_version": TL_QPROOF_CHANNEL_BATCH_WHIR_VERSION,
                    "vk_sha256": verifier.vk_sha256,
                    "vk_bytes": verifier.vk_bytes_len,
                    "vk_auth_ms": verifier.vk_auth_ms,
                    "pure_cpu_zero_cuda": !cfg!(feature = "gpu"),
                })
            );
            let _ = stdout.flush();

            let stdin = io::stdin();
            for line_res in stdin.lock().lines() {
                let Ok(line) = line_res else { break };
                if line.trim().is_empty() {
                    continue;
                }
                let req: BatchVerifyReqJson = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": format!("bad JSON: {e}")}));
                        let _ = stdout.flush();
                        continue;
                    }
                };
                match req.op.as_str() {
                    "ping" => {
                        let _ = writeln!(stdout, "{}", json!({"ok": true, "capacity": verifier.capacity, "vk_sha256": verifier.vk_sha256}));
                    }
                    "shutdown" => {
                        let _ = writeln!(stdout, "{}", json!({"ok": true, "bye": true}));
                        let _ = stdout.flush();
                        break;
                    }
                    "verify" => {
                        if let Some(c) = req.capacity
                            && c != verifier.capacity
                        {
                            let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "statement_rejected", "exit_code": 4, "error": "capacity mismatch"}));
                            let _ = stdout.flush();
                            continue;
                        }
                        let (pub_hex, env_hex) = match (&req.public_bytes_hex, &req.envelope_hex) {
                            (Some(p), Some(e)) => (p.as_str(), e.as_str()),
                            _ => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": "missing public_bytes_hex or envelope_hex"}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let (pub_raw, env_raw) = match (hex::decode(pub_hex.trim()), hex::decode(env_hex.trim())) {
                            (Ok(p), Ok(e)) => (p, e),
                            _ => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": "invalid hex"}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        match verifier.verify_envelope_bytes(&env_raw, &pub_raw, req.expected_vk_sha256.as_deref()) {
                            Ok(v) => {
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                            Err((_, v)) => {
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                        }
                    }
                    other => {
                        let _ = writeln!(stdout, "{}", json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": format!("unknown op '{other}'")}));
                    }
                }
                let _ = stdout.flush();
            }
        }
        "self-test" => {
            let caps = parse_capacities(
                &flag_opt(&args, "--capacities").unwrap_or_else(|| "1,2,4,8,16".to_owned()),
            )
            .unwrap();
            let prof = WhirProfile::parse(
                &flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned()),
            )
            .unwrap();
            let receipt_profile = profile_to_receipt_id(prof).unwrap();
            let vk_dir = flag_opt(&args, "--vk-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| env::temp_dir().join("tl_whir_batch_selftest"));
            let cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let mut rows = Vec::new();
            for k in caps {
                let vk_out = vk_file_for_capacity(&vk_dir, k);
                let slot = setup_capacity_cpu(k, prof, &vk_out, cache.as_deref()).unwrap();
                let wit = TlQproofChannelBatchWitnessV1::canonical_shape_fixture(k);
                let t_s = Instant::now();
                let (shape, r1cs_wit, r1cs_pub, pub_v1) = synthesize_tl_qproof_channel_batch_r1cs(&wit);
                assert!(validate_satisfaction(&shape, &r1cs_wit, &r1cs_pub).is_ok());
                let synth_ms = t_s.elapsed().as_secs_f64() * 1000.0;

                let t_p = Instant::now();
                let (proof, _) = slot.pk.prove(r1cs_wit, r1cs_pub.clone()).unwrap();
                let prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

                let pub_bincode = bincode::serialize(&r1cs_pub).unwrap();
                let proof_bincode = bincode::serialize(&proof).unwrap();
                let env = Shzw01Envelope::new(
                    slot.vk_sha,
                    pub_v1.statement_sha256(k),
                    &batch_relation_id(k),
                    receipt_profile,
                    pub_bincode,
                    proof_bincode.clone(),
                )
                .unwrap();
                let env_bytes = env.encode().unwrap();

                let mut verifier = AuthenticatedBatchVerifier::load(k, &vk_out, &slot.vk_sha_hex).unwrap();
                let ok_v = verifier
                    .verify_envelope_bytes(&env_bytes, &pub_v1.to_bytes(), Some(&slot.vk_sha_hex))
                    .unwrap();

                // Negative: 1-bit proof tamper MUST exit 3!
                let mut bad_env = env_bytes.clone();
                let idx = bad_env.len() - 64;
                bad_env[idx] ^= 0x01;
                let (bad_code, _) = verifier
                    .verify_envelope_bytes(&bad_env, &pub_v1.to_bytes(), Some(&slot.vk_sha_hex))
                    .unwrap_err();
                assert_eq!(bad_code, VerifyExitCode::CryptoRejected);

                rows.push(json!({
                    "capacity": k,
                    "num_cons": slot.meta["num_cons"],
                    "vk_bytes": slot.meta["vk_bytes"],
                    "vk_sha256": slot.vk_sha_hex,
                    "setup_ms": slot.meta["setup_ms"],
                    "synth_ms": synth_ms,
                    "prove_ms": prove_ms,
                    "prove_ms_per_trade": prove_ms / (k as f64),
                    "verify_us": ok_v["verify_us"],
                    "proof_bytes": proof_bincode.len(),
                    "envelope_bytes": env_bytes.len(),
                    "envelope_bytes_per_trade": (env_bytes.len() as f64) / (k as f64),
                    "tamper_rejected": true,
                }));
            }
            println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "self_test": "passed", "capacities": rows})).unwrap());
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            process::exit(1);
        }
    }
}
