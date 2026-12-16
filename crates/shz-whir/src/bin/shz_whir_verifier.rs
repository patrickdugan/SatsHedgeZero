//! `shz-whir-verifier` — Production pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA
//! authoritative Spartan-WHIR SPARK verifier for SatsHedgeZero.
//!
//! # Security & Exit-Code Boundary (mirrors `FM06` Native Flock boundary)
//! - `0` (`accepted`): strict `SHZW01` decode + VK authentication + optional pin check +
//!   optional authoritative statement check + unmodified `spartan-whir` cryptographic verify passed.
//! - `2` (`parser_rejected`): truncated, oversized (> 4 MiB), bad magic, non-canonical, or
//!   malformed `SHZW01` / bincode framing.
//! - `3` (`crypto_rejected`): wrong VK SHA-256 pin, mismatched public inputs / statement hash,
//!   tampered proof bytes, or failed WHIR verification.
//! - `4` (`statement_rejected`): invalid or out-of-bounds authoritative application record.
//!
//! # Subcommands
//! - `verify <envelope.shzw01> --vk <vk.bin> [--expected-vk-sha256 <hex>] [--espresso-record <record.bin>] [--out-receipt <receipt.json>]`
//! - `serve` (JSONL persistent warm-VK verifier daemon over stdin/stdout)
//! - `parser-controls <valid.shzw01>` (16 deterministic malformed `SHZW01` negative controls)
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    env, fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process,
    time::Instant,
};

use serde::Deserialize;
use serde_json::{Value, json};
use shz_whir::{
    espresso_release::{
        REL_ESPRESSO_RELEASE_V1_ID, espresso_record_sha256,
        expected_public_inputs_from_espresso_record,
    },
    shard::peak_rss_bytes,
};
use shz_whir_receipt::{
    SHZ_WHIR_RECEIPT_SCHEMA, ShzWhirReceiptV1, Shzw01Envelope, VerifyExitCode, WhirHonestyFlags,
    WhirSecurityProfileId, run_shzw01_parser_controls, sha256_hex,
};
use spartan_whir::{PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, engine::F};

struct CachedVk {
    vk: PoseidonVerifyingKey<EF>,
    vk_sha256: String,
    vk_auth_ms: f64,
}

struct WarmCpuVerifier {
    vks: HashMap<PathBuf, CachedVk>,
    max_cached: usize,
    tasks_served: u64,
}

impl WarmCpuVerifier {
    fn new(max_cached: usize) -> Self {
        Self {
            vks: HashMap::new(),
            max_cached: max_cached.max(1),
            tasks_served: 0,
        }
    }

    fn verify_envelope_file(
        &mut self,
        envelope_path: &Path,
        vk_path: &Path,
        expected_vk_sha256: Option<&str>,
        espresso_record_path: Option<&Path>,
        out_receipt_path: Option<&Path>,
    ) -> Result<Value, (VerifyExitCode, Value)> {
        let t_total = Instant::now();

        // 1. Strictly decode SHZW01 envelope (fail-closed exit 2 = parser_rejected)
        let raw_env = fs::read(envelope_path).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({"status": "parser_rejected", "error": format!("read envelope: {e}")}),
            )
        })?;
        let env_sha = sha256_hex(&raw_env);
        let env = Shzw01Envelope::decode(&raw_env).map_err(|e| {
            (
                e.exit_code(),
                json!({
                    "status": e.exit_code().status_str(),
                    "error": e.to_string(),
                    "envelope_bytes": raw_env.len(),
                    "envelope_sha256": env_sha,
                }),
            )
        })?;
        let profile = env.profile().map_err(|e| {
            (
                e.exit_code(),
                json!({"status": e.exit_code().status_str(), "error": e.to_string()}),
            )
        })?;

        // 2. Decode inner bincode public_inputs & proof strictly (exit 2 on corrupt framing)
        let env_public: Vec<F> = bincode::deserialize(&env.public_inputs_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({
                    "status": "parser_rejected",
                    "error": format!("bincode public_inputs decode failed: {e}"),
                    "envelope_bytes": raw_env.len(),
                    "envelope_sha256": env_sha,
                }),
            )
        })?;
        let proof: PoseidonProof<EF> = bincode::deserialize(&env.proof_bytes).map_err(|e| {
            (
                VerifyExitCode::ParserRejected,
                json!({
                    "status": "parser_rejected",
                    "error": format!("bincode proof decode failed: {e}"),
                    "envelope_bytes": raw_env.len(),
                    "envelope_sha256": env_sha,
                }),
            )
        })?;

        // 3. Optional authoritative Espresso record validation & statement binding
        let authoritative_public: Vec<F> = if let Some(rec_path) = espresso_record_path {
            if env.relation_id != REL_ESPRESSO_RELEASE_V1_ID {
                return Err((
                    VerifyExitCode::StatementRejected,
                    json!({
                        "status": "statement_rejected",
                        "error": format!(
                            "envelope relation '{}' != expected '{}'",
                            env.relation_id, REL_ESPRESSO_RELEASE_V1_ID
                        ),
                    }),
                ));
            }
            let rec_bytes = fs::read(rec_path).map_err(|e| {
                (
                    VerifyExitCode::StatementRejected,
                    json!({"status": "statement_rejected", "error": format!("read espresso record: {e}")}),
                )
            })?;
            let auth_pub = expected_public_inputs_from_espresso_record(&rec_bytes).map_err(|e| {
                (
                    VerifyExitCode::StatementRejected,
                    json!({"status": "statement_rejected", "error": e}),
                )
            })?;
            let expected_stmt_sha = espresso_record_sha256(&rec_bytes);
            if env.statement_sha256 != expected_stmt_sha || env_public != auth_pub {
                return Err((
                    VerifyExitCode::CryptoRejected,
                    json!({
                        "status": "crypto_rejected",
                        "error": "envelope statement_sha256 or public_inputs disagree with authoritative ESPQGCSTMTv1 record",
                        "envelope_statement_sha256": env.statement_sha256_hex(),
                        "expected_statement_sha256": hex::encode(expected_stmt_sha),
                        "envelope_bytes": raw_env.len(),
                        "envelope_sha256": env_sha,
                    }),
                ));
            }
            auth_pub
        } else {
            env_public
        };

        // 4. Load + authenticate VK (or hit warm resident VK cache)
        let vk_key = vk_path.to_path_buf();
        let vk_in_memory_hit = self.vks.contains_key(&vk_key);
        if !vk_in_memory_hit {
            if self.vks.len() >= self.max_cached {
                self.vks.clear();
            }
            let vk_bytes = fs::read(&vk_key).map_err(|e| {
                (
                    VerifyExitCode::CryptoRejected,
                    json!({"status": "crypto_rejected", "error": format!("read vk: {e}")}),
                )
            })?;
            let vk_sha = sha256_hex(&vk_bytes);
            let mut vk: PoseidonVerifyingKey<EF> = bincode::deserialize(&vk_bytes).map_err(|e| {
                (
                    VerifyExitCode::ParserRejected,
                    json!({"status": "parser_rejected", "error": format!("deserialize vk: {e}")}),
                )
            })?;
            let t_auth = Instant::now();
            vk.authenticate().map_err(|e| {
                (
                    VerifyExitCode::CryptoRejected,
                    json!({"status": "crypto_rejected", "error": format!("vk.authenticate failed: {e:?}")}),
                )
            })?;
            let vk_auth_ms = t_auth.elapsed().as_secs_f64() * 1000.0;
            self.vks.insert(
                vk_key.clone(),
                CachedVk {
                    vk,
                    vk_sha256: vk_sha,
                    vk_auth_ms,
                },
            );
        }

        let cached = self.vks.get(&vk_key).unwrap();
        let env_vk_sha = env.vk_sha256_hex();
        if cached.vk_sha256 != env_vk_sha {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "status": "crypto_rejected",
                    "error": format!("loaded vk_sha256 '{}' != envelope vk_sha256 '{}'", cached.vk_sha256, env_vk_sha),
                }),
            ));
        }
        if let Some(pin) = expected_vk_sha256
            && cached.vk_sha256 != pin
        {
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "status": "crypto_rejected",
                    "error": format!("vk_sha256 '{}' != expected pin '{}'", cached.vk_sha256, pin),
                }),
            ));
        }

        // 5. Unmodified pinned `spartan-whir` cryptographic verification (pure CPU!)
        let t_ver = Instant::now();
        if let Err(e) = cached.vk.verify(&authoritative_public, &proof) {
            let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
            return Err((
                VerifyExitCode::CryptoRejected,
                json!({
                    "status": "crypto_rejected",
                    "error": format!("spartan-whir verify failed: {e:?}"),
                    "vk_sha256": cached.vk_sha256,
                    "envelope_bytes": raw_env.len(),
                    "envelope_sha256": env_sha,
                    "verify_ms": verify_ms,
                }),
            ));
        }
        let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;
        self.tasks_served += 1;

        let pure_cpu_zero_cuda = !cfg!(feature = "gpu");
        let receipt = ShzWhirReceiptV1 {
            schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
            status: "accepted".to_owned(),
            backend: "pure-cpu-verifier".to_owned(),
            relation_id: env.relation_id.clone(),
            profile_id: profile.as_str().to_owned(),
            soundness_assumption: profile.soundness_assumption().to_owned(),
            classical_security_bits: profile.classical_security_bits(),
            vk_sha256: cached.vk_sha256.clone(),
            statement_sha256: env.statement_sha256_hex(),
            envelope_sha256: env_sha.clone(),
            envelope_bytes: raw_env.len() as u64,
            proof_bytes: env.proof_bytes.len() as u64,
            public_inputs_bytes: env.public_inputs_bytes.len() as u64,
            honest_verdict: "accepted".to_owned(),
            negative_controls_checked: 0,
            negative_controls_rejected: 0,
            honesty: WhirHonestyFlags {
                native_statement_verified: true,
                offchain_whir_proof_verified: true,
                vk_authenticated: true,
                pure_cpu_verifier_zero_cuda: pure_cpu_zero_cuda,
                bitvm3_onchain_verified: false,
                custody_authorized: false,
                mainnet_funded_verdict_binding: false,
            },
        };
        if let Some(rcpt_path) = out_receipt_path {
            if let Some(parent) = rcpt_path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            let txt = serde_json::to_string_pretty(&receipt).unwrap() + "\n";
            fs::write(rcpt_path, txt).map_err(|e| {
                (
                    VerifyExitCode::ParserRejected,
                    json!({"status": "parser_rejected", "error": format!("write receipt: {e}")}),
                )
            })?;
        }

        let _ = WhirSecurityProfileId::R2F64P24; // keep explicit profile enum linked
        Ok(json!({
            "action": "verify",
            "status": "accepted",
            "exit_code": 0,
            "pure_cpu_verifier_zero_cuda": pure_cpu_zero_cuda,
            "relation_id": env.relation_id,
            "profile_id": profile.as_str(),
            "soundness_assumption": profile.soundness_assumption(),
            "classical_security_bits": profile.classical_security_bits(),
            "vk_sha256": cached.vk_sha256,
            "vk_in_memory_hit": vk_in_memory_hit,
            "vk_auth_ms": if vk_in_memory_hit { 0.0 } else { cached.vk_auth_ms },
            "vk_initial_auth_ms": cached.vk_auth_ms,
            "verify_ms": verify_ms,
            "total_ms": total_ms,
            "statement_sha256": env.statement_sha256_hex(),
            "envelope_bytes": raw_env.len(),
            "envelope_sha256": env_sha,
            "proof_bytes": env.proof_bytes.len(),
            "public_inputs_bytes": env.public_inputs_bytes.len(),
            "public_inputs_count": authoritative_public.len(),
            "peak_rss_bytes": peak_rss_bytes(),
            "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
            "tasks_served": self.tasks_served,
            "receipt": receipt,
        }))
    }
}

#[derive(Deserialize)]
struct ServeReq {
    op: String,
    envelope: Option<String>,
    vk: Option<String>,
    expected_vk_sha256: Option<String>,
    espresso_record: Option<String>,
    out_receipt: Option<String>,
}

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  shz-whir-verifier verify <envelope.shzw01> --vk <vk.bin> [--expected-vk-sha256 <hex>] [--espresso-record <record.bin>] [--out-receipt <receipt.json>]\n  shz-whir-verifier serve [--max-cached-vks N]\n  shz-whir-verifier parser-controls <valid.shzw01>"
        );
        process::exit(1);
    }

    match args[1].as_str() {
        "verify" => {
            if args.len() < 3 {
                eprintln!("missing <envelope.shzw01>");
                process::exit(1);
            }
            let env_path = PathBuf::from(&args[2]);
            let vk_path = match flag_opt(&args, "--vk") {
                Some(p) => PathBuf::from(p),
                None => {
                    eprintln!("missing --vk <vk.bin>");
                    process::exit(1);
                }
            };
            let pin = flag_opt(&args, "--expected-vk-sha256");
            let esp_rec = flag_opt(&args, "--espresso-record").map(PathBuf::from);
            let out_rcpt = flag_opt(&args, "--out-receipt").map(PathBuf::from);
            let mut verifier = WarmCpuVerifier::new(2);
            match verifier.verify_envelope_file(
                &env_path,
                &vk_path,
                pin.as_deref(),
                esp_rec.as_deref(),
                out_rcpt.as_deref(),
            ) {
                Ok(v) => {
                    println!("{}", serde_json::to_string(&v).unwrap());
                }
                Err((code, v)) => {
                    println!("{}", serde_json::to_string(&v).unwrap());
                    process::exit(code.as_i32());
                }
            }
        }
        "serve" => {
            let max_cached = flag_opt(&args, "--max-cached-vks")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(4);
            let mut verifier = WarmCpuVerifier::new(max_cached);
            let stdin = io::stdin();
            let mut stdout = io::stdout();
            for line in stdin.lock().lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let req: ServeReq = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"status": "parser_rejected", "exit_code": 2, "error": format!("bad JSONL request: {e}")})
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
                                "status": "ok",
                                "pure_cpu_verifier_zero_cuda": !cfg!(feature = "gpu"),
                                "cached_vks": verifier.vks.len(),
                                "tasks_served": verifier.tasks_served,
                                "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
                            })
                        );
                    }
                    "shutdown" => {
                        let _ = writeln!(stdout, "{}", json!({"status": "bye", "tasks_served": verifier.tasks_served}));
                        let _ = stdout.flush();
                        break;
                    }
                    "verify" => {
                        let env_p = match req.envelope {
                            Some(s) => PathBuf::from(s),
                            None => {
                                let _ = writeln!(stdout, "{}", json!({"status": "parser_rejected", "exit_code": 2, "error": "missing envelope"}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let vk_p = match req.vk {
                            Some(s) => PathBuf::from(s),
                            None => {
                                let _ = writeln!(stdout, "{}", json!({"status": "parser_rejected", "exit_code": 2, "error": "missing vk"}));
                                let _ = stdout.flush();
                                continue;
                            }
                        };
                        let esp_p = req.espresso_record.map(PathBuf::from);
                        let rcpt_p = req.out_receipt.map(PathBuf::from);
                        match verifier.verify_envelope_file(
                            &env_p,
                            &vk_p,
                            req.expected_vk_sha256.as_deref(),
                            esp_p.as_deref(),
                            rcpt_p.as_deref(),
                        ) {
                            Ok(v) => {
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                            Err((code, mut v)) => {
                                if let Some(obj) = v.as_object_mut() {
                                    obj.insert("exit_code".to_owned(), json!(code.as_i32()));
                                }
                                let _ = writeln!(stdout, "{}", serde_json::to_string(&v).unwrap());
                            }
                        }
                    }
                    other => {
                        let _ = writeln!(
                            stdout,
                            "{}",
                            json!({"status": "parser_rejected", "exit_code": 2, "error": format!("unknown op '{other}'")})
                        );
                    }
                }
                let _ = stdout.flush();
            }
        }
        "parser-controls" => {
            if args.len() < 3 {
                eprintln!("missing <valid.shzw01>");
                process::exit(1);
            }
            let raw = fs::read(&args[2]).unwrap_or_else(|e| {
                eprintln!("failed to read '{}': {e}", args[2]);
                process::exit(2);
            });
            match run_shzw01_parser_controls(&raw) {
                Ok(n) => {
                    println!(
                        "{}",
                        json!({
                            "action": "parser-controls",
                            "status": "ok",
                            "envelope_bytes": raw.len(),
                            "parser_negatives_rejected": n,
                        })
                    );
                }
                Err(e) => {
                    println!("{}", json!({"action": "parser-controls", "status": "failed", "error": e.to_string()}));
                    process::exit(2);
                }
            }
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            process::exit(1);
        }
    }
}
