//! `tl-whir-channel` — Pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA deterministic
//! Spartan-WHIR SPARK prover & verifier for `TL-QPROOF-WHIR-03`
//! (`tl/qproof-channel-transition-whir/v1`).
//!
//! # Subcommands
//! - `setup --profile <r1_f6_4_p16|r2_f6_4_p24|...> --vk-out <vk.bin> [--key-cache <dir>]`
//! - `serve-prover --profile <...> --vk-out <vk.bin> [--key-cache <dir>]`
//! - `serve-verifier --vk <vk.bin> --expected-vk-sha256 <hex>`
//! - `verify --vk <vk.bin> --expected-vk-sha256 <hex> --public-hex <320hex> --envelope <file>`
//! - `self-test --profile <r1_f6_4_p16>`
//!
//! Exit codes match `shz-whir-verifier` / `FM06`:
//! - `0`: accepted
//! - `2`: parser_rejected (malformed framing / hex / bincode)
//! - `3`: crypto_rejected (wrong VK pin, public-input mismatch, invalid WHIR proof)
//! - `4`: statement_rejected (unsatisfied witness or soundness-policy violation)
#![forbid(unsafe_code)]

use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process,
    time::Instant,
};

use serde::Deserialize;
use serde_json::{Value, json};
use shz_whir::{
    WhirProfile,
    shard::{ProverBackend, load_or_setup_active_keys_opts, peak_rss_bytes},
    soundness_gate::{SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    spark_config_for_profile,
    tl_qproof_channel::{
        TL_QPROOF_CHANNEL_PUBLIC_BYTES, TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
        TL_QPROOF_CHANNEL_WHIR_VERSION, TlQproofChannelPublicV1, TlQproofChannelWitnessV1,
        synthesize_tl_qproof_channel_r1cs,
    },
};
use shz_whir_receipt::{
    Shzw01Envelope, VerifyExitCode, WhirSecurityProfileId, sha256_bytes, sha256_hex,
};
use spartan_whir::{
    PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, engine::F, validate_satisfaction,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p).map_err(|e| format!("mkdir '{}': {e}", p.display()))?;
    }
    Ok(())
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

#[derive(Debug, Deserialize)]
struct ProveReqJson {
    op: String,
    chain_genesis_hash_hex: Option<String>,
    auth_policy_hash_hex: Option<String>,
    lms_pubkeys_hash_hex: Option<String>,
    prev_spk_hash_hex: Option<String>,
    next_spk_hash_hex: Option<String>,
    bal_a_before: Option<u64>,
    bal_b_before: Option<u64>,
    fee_sink_before: Option<u64>,
    seq_before: Option<u64>,
    bal_a_after: Option<u64>,
    bal_b_after: Option<u64>,
    fee_sink_after: Option<u64>,
    seq_after: Option<u64>,
    fee_atoms: Option<u64>,
    qproof_transition_digest_hex: Option<String>,
    lms_slot_a: Option<u32>,
    lms_slot_b: Option<u32>,
}

impl ProveReqJson {
    fn to_witness(&self) -> Result<TlQproofChannelWitnessV1, String> {
        fn req_str<'a>(opt: &'a Option<String>, name: &str) -> Result<&'a str, String> {
            opt.as_deref().ok_or_else(|| format!("missing {name}"))
        }
        fn req_u64(opt: Option<u64>, name: &str) -> Result<u64, String> {
            opt.ok_or_else(|| format!("missing {name}"))
        }
        fn req_u32(opt: Option<u32>, name: &str) -> Result<u32, String> {
            opt.ok_or_else(|| format!("missing {name}"))
        }
        Ok(TlQproofChannelWitnessV1 {
            chain_genesis_hash: decode_hex_32(
                req_str(&self.chain_genesis_hash_hex, "chain_genesis_hash_hex")?,
                "chain_genesis_hash",
            )?,
            auth_policy_hash: decode_hex_32(
                req_str(&self.auth_policy_hash_hex, "auth_policy_hash_hex")?,
                "auth_policy_hash",
            )?,
            lms_pubkeys_hash: decode_hex_32(
                req_str(&self.lms_pubkeys_hash_hex, "lms_pubkeys_hash_hex")?,
                "lms_pubkeys_hash",
            )?,
            prev_spk_hash: decode_hex_32(
                req_str(&self.prev_spk_hash_hex, "prev_spk_hash_hex")?,
                "prev_spk_hash",
            )?,
            next_spk_hash: decode_hex_32(
                req_str(&self.next_spk_hash_hex, "next_spk_hash_hex")?,
                "next_spk_hash",
            )?,
            bal_a_before: req_u64(self.bal_a_before, "bal_a_before")?,
            bal_b_before: req_u64(self.bal_b_before, "bal_b_before")?,
            fee_sink_before: req_u64(self.fee_sink_before, "fee_sink_before")?,
            seq_before: req_u64(self.seq_before, "seq_before")?,
            bal_a_after: req_u64(self.bal_a_after, "bal_a_after")?,
            bal_b_after: req_u64(self.bal_b_after, "bal_b_after")?,
            fee_sink_after: req_u64(self.fee_sink_after, "fee_sink_after")?,
            seq_after: req_u64(self.seq_after, "seq_after")?,
            fee_atoms: req_u64(self.fee_atoms, "fee_atoms")?,
            qproof_transition_digest: decode_hex_32(
                req_str(
                    &self.qproof_transition_digest_hex,
                    "qproof_transition_digest_hex",
                )?,
                "qproof_transition_digest",
            )?,
            lms_slot_a: req_u32(self.lms_slot_a, "lms_slot_a")?,
            lms_slot_b: req_u32(self.lms_slot_b, "lms_slot_b")?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct VerifyReqJson {
    op: String,
    expected_vk_sha256: Option<String>,
    public_bytes_hex: Option<String>,
    envelope_hex: Option<String>,
}

struct AuthenticatedVerifier {
    vk: PoseidonVerifyingKey<EF>,
    vk_sha256: String,
    vk_bytes_len: usize,
    vk_auth_ms: f64,
    soundness_summary: Value,
    tasks_served: u64,
}

impl AuthenticatedVerifier {
    fn load(vk_path: &Path, expected_vk_sha256: &str) -> Result<Self, (VerifyExitCode, String)> {
        let vk_bytes = fs::read(vk_path)
            .map_err(|e| (VerifyExitCode::CryptoRejected, format!("read vk: {e}")))?;
        let actual_sha = sha256_hex(&vk_bytes);
        if !actual_sha.eq_ignore_ascii_case(expected_vk_sha256.trim()) {
            return Err((
                VerifyExitCode::CryptoRejected,
                format!(
                    "VK SHA-256 pin mismatch: expected {}, got {}",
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

        let policy = SoundnessReleasePolicy::production_default();
        let gate = evaluate_vk_soundness_gate(
            "tl_qproof_channel_vk",
            TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
            "loaded_vk",
            &vk,
            &policy,
        )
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
        let soundness_summary = json!({
            "gate_passed": gate.gate_passed,
            "policy": gate.policy.policy_name,
            "regime": gate.regime.soundness_assumption,
            "theorem_backed": gate.regime.theorem_backed,
            "interactive_union_bound_bits": gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
            "rom_with_pow_union_bound_bits": gate.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
            "composed_classical_merkle_bits": gate.layer_3_hash_commitments.composed_classical_merkle_bits,
            "composed_quantum_bht_merkle_bits": gate.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
        });
        Ok(Self {
            vk,
            vk_sha256: actual_sha,
            vk_bytes_len: vk_bytes.len(),
            vk_auth_ms,
            soundness_summary,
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
                    "error": format!("request expected_vk_sha256 {} != loaded {}", pin.trim(), self.vk_sha256),
                }),
            ));
        }

        let auth_pub =
            TlQproofChannelPublicV1::from_bytes(authoritative_public_bytes).map_err(|e| {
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
        let expected_stmt_sha = auth_pub.statement_sha256();

        // 1. Strict bounded SHZW01 envelope decode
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

        if env.relation_id != TL_QPROOF_CHANNEL_WHIR_RELATION_ID {
            return Err((
                VerifyExitCode::StatementRejected,
                json!({
                    "ok": false,
                    "status": "statement_rejected",
                    "exit_code": VerifyExitCode::StatementRejected.as_i32(),
                    "error": format!(
                        "relation_id '{}' != expected '{}'",
                        env.relation_id, TL_QPROOF_CHANNEL_WHIR_RELATION_ID
                    ),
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
                    "error": format!(
                        "envelope vk_sha256 {} != pinned {}",
                        env.vk_sha256_hex(),
                        self.vk_sha256
                    ),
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
                    "error": "envelope statement_sha256 mismatches authoritative TradeLayer public inputs",
                }),
            ));
        }

        // 2. Strict bincode decode of public inputs & Spartan-WHIR proof
        let env_public: Vec<F> = bincode::deserialize(&env.public_inputs_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({
                    "ok": false,
                    "status": "parser_rejected",
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("bincode public_inputs decode: {e}"),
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
                    "error": "envelope public_inputs disagree with authoritative TradeLayer state commitments",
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

        // 3. Execute actual unmodified Spartan-WHIR cryptographic verification against authoritative public inputs!
        let t_verify = Instant::now();
        let verify_res = self.vk.verify(&auth_field_inputs, &proof);
        let verify_us = t_verify.elapsed().as_micros();
        if let Err(e) = verify_res {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "ok": false,
                    "status": "crypto_rejected",
                    "exit_code": VerifyExitCode::CryptoRejected.as_i32(),
                    "error": format!("Spartan-WHIR cryptographic verification failed: {e:?}"),
                    "verify_us": verify_us,
                }),
            ));
        }
        self.tasks_served += 1;
        let total_us = t_total.elapsed().as_micros();
        Ok(json!({
            "ok": true,
            "status": "accepted",
            "exit_code": 0,
            "relation_id": env.relation_id,
            "profile_id": env.profile_id,
            "verifier_version": TL_QPROOF_CHANNEL_WHIR_VERSION,
            "vk_sha256": self.vk_sha256,
            "statement_sha256": hex::encode(expected_stmt_sha),
            "envelope_bytes": raw_env.len(),
            "proof_bytes": env.proof_bytes.len(),
            "verify_us": verify_us,
            "total_us": total_us,
            "tasks_served": self.tasks_served,
            "pure_cpu_zero_cuda": !cfg!(feature = "gpu"),
        }))
    }
}

fn setup_keys_cpu(
    profile: WhirProfile,
    vk_out_path: &Path,
    key_cache: Option<&Path>,
) -> Result<
    (
        shz_whir::shard::ActiveProvingKey,
        PoseidonVerifyingKey<EF>,
        String,
        Value,
    ),
    String,
> {
    let fixture = TlQproofChannelWitnessV1::canonical_shape_fixture();
    let (shape, wit, pub_in, _) = synthesize_tl_qproof_channel_r1cs(&fixture);
    validate_satisfaction(&shape, &wit, &pub_in)
        .map_err(|e| format!("canonical fixture R1CS unsatisfied: {e:?}"))?;
    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!("tl_qproof_channel_v1_{}", profile.cache_tag_suffix());
    let (pk, mut vk, setup_s, hit, _, _) = load_or_setup_active_keys_opts(
        &shape,
        &cfg,
        &cache_tag,
        key_cache,
        ProverBackend::Cpu,
        true,
    )?;
    vk.authenticate()
        .map_err(|e| format!("vk.authenticate failed: {e:?}"))?;

    let policy = SoundnessReleasePolicy::production_default();
    let gate = evaluate_vk_soundness_gate(
        "tl_qproof_channel_setup",
        TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
        profile.as_str(),
        &vk,
        &policy,
    )?;
    if !gate.gate_passed {
        return Err(format!(
            "profile '{}' failed SoundnessReleasePolicy: {:?}",
            profile.as_str(),
            gate.failures
        ));
    }

    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    ensure_parent(vk_out_path)?;
    fs::write(vk_out_path, &vk_bytes).map_err(|e| format!("write vk: {e}"))?;

    let meta = json!({
        "ok": true,
        "relation_id": TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
        "verifier_version": TL_QPROOF_CHANNEL_WHIR_VERSION,
        "profile_id": profile.as_str(),
        "num_cons": shape.num_cons,
        "num_vars": shape.num_vars,
        "num_io": shape.num_io,
        "nnz": shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len(),
        "setup_ms": setup_s * 1000.0,
        "cache_hit": hit,
        "vk_bytes": vk_bytes.len(),
        "vk_sha256": vk_sha,
        "vk_path": vk_out_path.display().to_string(),
        "soundness_gate_passed": gate.gate_passed,
        "soundness_regime": gate.regime.soundness_assumption,
        "theorem_backed": gate.regime.theorem_backed,
        "interactive_union_bound_bits": gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "rom_with_pow_union_bound_bits": gate.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "composed_classical_merkle_bits": gate.layer_3_hash_commitments.composed_classical_merkle_bits,
        "composed_quantum_bht_merkle_bits": gate.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
    });
    Ok((pk, vk, vk_sha, meta))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  tl-whir-channel setup --profile r1_f6_4_p16 --vk-out <vk.bin> [--key-cache <dir>]\n  tl-whir-channel serve-prover --profile r1_f6_4_p16 --vk-out <vk.bin> [--key-cache <dir>]\n  tl-whir-channel serve-verifier --vk <vk.bin> --expected-vk-sha256 <hex>\n  tl-whir-channel verify --vk <vk.bin> --expected-vk-sha256 <hex> --public-hex <320hex> --envelope <file>\n  tl-whir-channel self-test [--profile r1_f6_4_p16]"
        );
        process::exit(1);
    }

    match args[1].as_str() {
        "setup" => {
            let prof_str = flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned());
            let profile = WhirProfile::parse(&prof_str).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let vk_out = PathBuf::from(flag_opt(&args, "--vk-out").unwrap_or_else(|| {
                eprintln!("missing --vk-out");
                process::exit(1);
            }));
            let cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            match setup_keys_cpu(profile, &vk_out, cache.as_deref()) {
                Ok((_, _, _, meta)) => println!("{}", serde_json::to_string_pretty(&meta).unwrap()),
                Err(e) => {
                    println!("{}", json!({"ok": false, "error": e}));
                    process::exit(4);
                }
            }
        }
        "serve-prover" => {
            let prof_str = flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned());
            let profile = WhirProfile::parse(&prof_str).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let receipt_profile = profile_to_receipt_id(profile).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let vk_out = PathBuf::from(flag_opt(&args, "--vk-out").unwrap_or_else(|| {
                eprintln!("missing --vk-out");
                process::exit(1);
            }));
            let cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let (pk, _vk, vk_sha_hex, meta) =
                match setup_keys_cpu(profile, &vk_out, cache.as_deref()) {
                    Ok(v) => v,
                    Err(e) => {
                        println!("{}", json!({"ok": false, "error": e}));
                        process::exit(4);
                    }
                };
            let vk_sha: [u8; 32] = hex::decode(&vk_sha_hex).unwrap().try_into().unwrap();
            let mut stdout = io::stdout();
            // Emit ready banner as first JSONL line!
            let _ = writeln!(stdout, "{}", serde_json::to_string(&meta).unwrap());
            let _ = stdout.flush();

            let stdin = io::stdin();
            for line_res in stdin.lock().lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let req: ProveReqJson = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": false, "error": format!("bad JSON: {e}")})
                        );
                        let _ = stdout.flush();
                        continue;
                    }
                };
                match req.op.as_str() {
                    "ping" => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({
                                "ok": true,
                                "vk_sha256": vk_sha_hex,
                                "profile_id": profile.as_str(),
                                "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
                            })
                        );
                    }
                    "shutdown" => {
                        let _ = writeln!(stdout, "{}", json!({"ok": true, "bye": true}));
                        let _ = stdout.flush();
                        break;
                    }
                    "prove" => {
                        let wit_struct = match req.to_witness() {
                            Ok(w) => w,
                            Err(e) => {
                                let _ = writeln!(stdout, "{}", json!({"ok": false, "error": e}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        if let Err(e) = wit_struct.validate_semantics() {
                            let _ = writeln!(
                                stdout,
                                "{}",
                                json!({"ok": false, "status": "statement_rejected", "error": e})
                            );
                            let _ = stdout.flush();
                            continue;
                        }
                        let t_synth = Instant::now();
                        let (shape, r1cs_wit, r1cs_pub, pub_v1) =
                            synthesize_tl_qproof_channel_r1cs(&wit_struct);
                        if let Err(e) = validate_satisfaction(&shape, &r1cs_wit, &r1cs_pub) {
                            let _ = writeln!(
                                stdout,
                                "{}",
                                json!({"ok": false, "status": "statement_rejected", "error": format!("R1CS unsatisfied: {e:?}")})
                            );
                            let _ = stdout.flush();
                            continue;
                        }
                        let synth_us = t_synth.elapsed().as_micros();
                        let t_prove = Instant::now();
                        let (proof, _) = match pk.prove(r1cs_wit, r1cs_pub.clone()) {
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
                        let stmt_sha = pub_v1.statement_sha256();
                        let env = Shzw01Envelope::new(
                            vk_sha,
                            stmt_sha,
                            TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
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
                                "relation_id": TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
                                "profile_id": profile.as_str(),
                                "vk_sha256": vk_sha_hex,
                                "statement_sha256": hex::encode(stmt_sha),
                                "envelope_sha256": hex::encode(env_sha),
                                "prior_state_commitment": hex::encode(pub_v1.prior_state_commitment),
                                "resulting_state_commitment": hex::encode(pub_v1.resulting_state_commitment),
                                "auth_transition_commitment": hex::encode(pub_v1.auth_transition_commitment),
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
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": false, "error": format!("unknown op '{other}'")})
                        );
                    }
                }
                let _ = stdout.flush();
            }
        }
        "serve-verifier" => {
            let vk_path = PathBuf::from(flag_opt(&args, "--vk").unwrap_or_else(|| {
                eprintln!("missing --vk");
                process::exit(1);
            }));
            let pin = flag_opt(&args, "--expected-vk-sha256").unwrap_or_else(|| {
                eprintln!("missing --expected-vk-sha256");
                process::exit(1);
            });
            let mut verifier = match AuthenticatedVerifier::load(&vk_path, &pin) {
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
                    "relation_id": TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
                    "verifier_version": TL_QPROOF_CHANNEL_WHIR_VERSION,
                    "vk_sha256": verifier.vk_sha256,
                    "vk_bytes": verifier.vk_bytes_len,
                    "vk_auth_ms": verifier.vk_auth_ms,
                    "soundness": verifier.soundness_summary,
                    "pure_cpu_zero_cuda": !cfg!(feature = "gpu"),
                })
            );
            let _ = stdout.flush();

            let stdin = io::stdin();
            for line_res in stdin.lock().lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let req: VerifyReqJson = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": format!("bad JSON: {e}")})
                        );
                        let _ = stdout.flush();
                        continue;
                    }
                };
                match req.op.as_str() {
                    "ping" => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({
                                "ok": true,
                                "vk_sha256": verifier.vk_sha256,
                                "tasks_served": verifier.tasks_served,
                                "pure_cpu_zero_cuda": !cfg!(feature = "gpu"),
                            })
                        );
                    }
                    "shutdown" => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": true, "bye": true, "tasks_served": verifier.tasks_served})
                        );
                        let _ = stdout.flush();
                        break;
                    }
                    "verify" => {
                        let env_hex = match req.envelope_hex {
                            Some(s) => s,
                            None => {
                                let _ = writeln!(
                                    stdout,
                                    "{}",
                                    json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": "missing envelope_hex"})
                                );
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let pub_hex = match req.public_bytes_hex {
                            Some(s) => s,
                            None => {
                                let _ = writeln!(
                                    stdout,
                                    "{}",
                                    json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": "missing public_bytes_hex"})
                                );
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let raw_env = match hex::decode(env_hex.trim()) {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = writeln!(
                                    stdout,
                                    "{}",
                                    json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": format!("bad envelope_hex: {e}")})
                                );
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let raw_pub = match hex::decode(pub_hex.trim()) {
                            Ok(b) if b.len() == TL_QPROOF_CHANNEL_PUBLIC_BYTES => b,
                            _ => {
                                let _ = writeln!(
                                    stdout,
                                    "{}",
                                    json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": "bad public_bytes_hex"})
                                );
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        match verifier.verify_envelope_bytes(
                            &raw_env,
                            &raw_pub,
                            req.expected_vk_sha256.as_deref(),
                        ) {
                            Ok(v) => {
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                            Err((_, v)) => {
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                        }
                    }
                    other => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"ok": false, "status": "parser_rejected", "exit_code": 2, "error": format!("unknown op '{other}'")})
                        );
                    }
                }
                let _ = stdout.flush();
            }
        }
        "verify" => {
            let vk_path = PathBuf::from(flag_opt(&args, "--vk").unwrap_or_else(|| {
                eprintln!("missing --vk");
                process::exit(1);
            }));
            let pin = flag_opt(&args, "--expected-vk-sha256").unwrap_or_else(|| {
                eprintln!("missing --expected-vk-sha256");
                process::exit(1);
            });
            let pub_hex = flag_opt(&args, "--public-hex").unwrap_or_else(|| {
                eprintln!("missing --public-hex");
                process::exit(1);
            });
            let env_path = PathBuf::from(flag_opt(&args, "--envelope").unwrap_or_else(|| {
                eprintln!("missing --envelope");
                process::exit(1);
            }));
            let raw_pub = hex::decode(pub_hex.trim()).unwrap_or_else(|e| {
                println!("{}", json!({"ok": false, "status": "parser_rejected", "error": format!("bad public-hex: {e}")}));
                process::exit(2);
            });
            let raw_env = fs::read(&env_path).unwrap_or_else(|e| {
                println!("{}", json!({"ok": false, "status": "parser_rejected", "error": format!("read envelope: {e}")}));
                process::exit(2);
            });
            let mut verifier = match AuthenticatedVerifier::load(&vk_path, &pin) {
                Ok(v) => v,
                Err((code, msg)) => {
                    println!(
                        "{}",
                        json!({"ok": false, "status": code.status_str(), "error": msg})
                    );
                    process::exit(code.as_i32());
                }
            };
            match verifier.verify_envelope_bytes(&raw_env, &raw_pub, Some(&pin)) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err((code, v)) => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                    process::exit(code.as_i32());
                }
            }
        }
        "self-test" => {
            let prof_str = flag_opt(&args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned());
            let profile = WhirProfile::parse(&prof_str).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let receipt_profile = profile_to_receipt_id(profile).unwrap();
            let tmp_vk = env::temp_dir().join("tl_whir_channel_selftest.vk.bin");
            let (pk, mut vk, vk_sha_hex, meta) = setup_keys_cpu(profile, &tmp_vk, None)
                .unwrap_or_else(|e| {
                    eprintln!("setup failed: {e}");
                    process::exit(4);
                });
            vk.authenticate().expect("vk.authenticate");
            let vk_sha: [u8; 32] = hex::decode(&vk_sha_hex).unwrap().try_into().unwrap();

            let fixture = TlQproofChannelWitnessV1::canonical_shape_fixture();
            let (shape, wit, pub_in, pub_v1) = synthesize_tl_qproof_channel_r1cs(&fixture);
            validate_satisfaction(&shape, &wit, &pub_in).expect("fixture satisfied");

            let t0 = Instant::now();
            let (proof, _) = pk.prove(wit, pub_in.clone()).expect("prove");
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let env = Shzw01Envelope::new(
                vk_sha,
                pub_v1.statement_sha256(),
                TL_QPROOF_CHANNEL_WHIR_RELATION_ID,
                receipt_profile,
                bincode::serialize(&pub_in).unwrap(),
                bincode::serialize(&proof).unwrap(),
            )
            .unwrap();
            let raw_env = env.encode().unwrap();

            let mut verifier = AuthenticatedVerifier::load(&tmp_vk, &vk_sha_hex).unwrap();
            let ok_res = verifier
                .verify_envelope_bytes(&raw_env, &pub_v1.to_bytes(), Some(&vk_sha_hex))
                .expect("valid proof must verify");

            // Negative 1: 1-bit tamper in proof bytes MUST fail closed (exit 3)!
            let mut tampered_env = raw_env.clone();
            let last_idx = tampered_env.len() - 17;
            tampered_env[last_idx] ^= 0x01;
            let tamper_err = verifier
                .verify_envelope_bytes(&tampered_env, &pub_v1.to_bytes(), Some(&vk_sha_hex))
                .expect_err("tampered proof must fail");

            // Negative 2: Mutated public state commitment MUST fail closed (exit 3)!
            let mut bad_pub = pub_v1.to_bytes();
            bad_pub[40] ^= 0x01;
            let pub_err = verifier
                .verify_envelope_bytes(&raw_env, &bad_pub, Some(&vk_sha_hex))
                .expect_err("mutated public inputs must fail");

            let _ = fs::remove_file(&tmp_vk);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "self_test": "passed",
                    "setup": meta,
                    "prove_ms": prove_ms,
                    "verify": ok_res,
                    "negative_tampered_proof_exit_code": tamper_err.0.as_i32(),
                    "negative_mutated_public_exit_code": pub_err.0.as_i32(),
                }))
                .unwrap()
            );
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            process::exit(1);
        }
    }
}
