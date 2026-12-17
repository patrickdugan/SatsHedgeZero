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
//! - `soundness-gate --vk <vk.bin> [--relation <id>] [--profile <id>] [--strict-interactive] [--out <report.json>]`
//! - `soundness-gate --all-production [--strict-interactive] [--out <report.json>]`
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
use sha2::{Digest, Sha256};
use shz_whir::{
    WhirProfile,
    auction_relations::{AuctionProofWorkloadJson, OracleMaturityJson, SettledFillJson},
    clearing_ledger_v2::{
        LedgerVariant, build_cleared_ledger_witness, synth_clearing_ledger_v2,
    },
    custom_spark_config,
    espresso_release::{
        ESP_HEADER_BYTES, ESP_TAG, REL_ESPRESSO_RELEASE_V1_ID, espresso_record_sha256,
        espresso_release_r1cs, expected_public_inputs_from_espresso_record, parse_espresso_record,
    },
    r1cs,
    shard::{peak_rss_bytes, prepare_demo_batch_file},
    soundness_gate::{
        SoundnessReleasePolicy, evaluate_shape_config_soundness_gate, evaluate_vk_soundness_gate,
    },
    spark_config_for_profile,
};
use shz_whir_receipt::{
    SHZ_WHIR_RECEIPT_SCHEMA, ShzWhirReceiptV1, Shzw01Envelope, VerifyExitCode, WhirHonestyFlags,
    WhirSecurityProfileId, run_shzw01_parser_controls, sha256_hex,
};
use spartan_whir::{
    PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, SoundnessAssumption, engine::F,
};

struct CachedVk {
    vk: PoseidonVerifyingKey<EF>,
    vk_sha256: String,
    vk_auth_ms: f64,
    soundness_summary: Value,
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
            // Enforce pinned theorem-backed soundness release gate on EVERY loaded VK (fail-closed!)
            let gate_policy = SoundnessReleasePolicy::production_default();
            let gate = evaluate_vk_soundness_gate(
                "verifier_load_vk",
                &env.relation_id,
                profile.as_str(),
                &vk,
                &gate_policy,
            )
            .map_err(|e| {
                (
                    VerifyExitCode::StatementRejected,
                    json!({"status": "statement_rejected", "error": format!("soundness gate error: {e}")}),
                )
            })?;
            if !gate.gate_passed {
                return Err((
                    VerifyExitCode::StatementRejected,
                    json!({
                        "status": "statement_rejected",
                        "error": "VK rejected by pinned theorem-backed soundness release gate",
                        "soundness_failures": gate.failures,
                    }),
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
                "unconditionally_sound_noninteractive": gate.layer_2_fiat_shamir_rom.unconditionally_sound_noninteractive,
            });
            self.vks.insert(
                vk_key.clone(),
                CachedVk {
                    vk,
                    vk_sha256: vk_sha,
                    vk_auth_ms,
                    soundness_summary,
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
            "soundness_gate": cached.soundness_summary,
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

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn synth_espresso_30block_shape() -> spartan_whir::R1csShape<F> {
    // Mirrors the exact 30-block canonical ESPQGCSTMTv1 record dimensions (967,365 constraints)
    let msgs: [Vec<u8>; 4] = [
        vec![0x11u8; 420], // 7 SHA-256 blocks
        vec![0x22u8; 420], // 7 SHA-256 blocks
        vec![0x33u8; 484], // 8 SHA-256 blocks
        vec![0x44u8; 484], // 8 SHA-256 blocks -> 30 total
    ];
    let d: [[u8; 32]; 4] = std::array::from_fn(|i| Sha256::digest(&msgs[i]).into());
    let mut hdr = [0u8; ESP_HEADER_BYTES];
    let set_word = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, bytes: &[u8; 16]| {
        h[idx * 16..(idx + 1) * 16].copy_from_slice(bytes);
    };
    let set_digest = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, dig: &[u8; 32]| {
        h[idx * 16..(idx + 2) * 16].copy_from_slice(dig);
    };
    let set_u64 = |h: &mut [u8; ESP_HEADER_BYTES], idx: usize, val: u64| {
        let mut w = [0u8; 16];
        w[..8].copy_from_slice(&val.to_le_bytes());
        set_word(h, idx, &w);
    };
    set_word(&mut hdr, 0, ESP_TAG);
    set_digest(&mut hdr, 1, &d[0]);
    set_digest(&mut hdr, 3, &d[1]);
    set_digest(&mut hdr, 5, &d[2]);
    set_digest(&mut hdr, 7, &d[3]);
    set_digest(&mut hdr, 9, &d[3]);
    set_u64(&mut hdr, 11, 99_000);
    set_digest(&mut hdr, 12, &d[3]);
    set_digest(&mut hdr, 14, &d[2]);
    set_u64(&mut hdr, 16, 99_000);
    set_u64(&mut hdr, 17, 99_000);
    set_u64(&mut hdr, 18, 100_000);
    set_u64(&mut hdr, 19, 99_500);
    set_u64(&mut hdr, 20, 1_000);
    set_u64(&mut hdr, 21, 144);
    set_u64(&mut hdr, 22, 144);
    for i in 0..5 {
        let mut w = [0u8; 16];
        w[0] = 0xA0 + i as u8;
        set_word(&mut hdr, 23 + i, &w);
        set_word(&mut hdr, 28 + i, &w);
    }
    for (i, role) in ["terminal", "terminal", "release"].iter().enumerate() {
        let mut w = [0u8; 16];
        w[..role.len()].copy_from_slice(role.as_bytes());
        set_word(&mut hdr, 33 + i, &w);
    }
    let mut raw = hdr.to_vec();
    for m in &msgs {
        raw.extend_from_slice(&(m.len() as u32).to_le_bytes());
        raw.extend_from_slice(m);
    }
    let rec = parse_espresso_record(&raw).expect("valid synthetic 30-block espresso record");
    espresso_release_r1cs(&rec).0
}

fn synth_clearing_shape(variant: LedgerVariant, fills: usize) -> spartan_whir::R1csShape<F> {
    let settlement_p = 104_000u64;
    let ev: [u8; 32] = Sha256::digest(b"shz-soundness-gate-oracle-event").into();
    let pk: [u8; 32] = Sha256::digest(b"shz-soundness-gate-oracle-pk").into();
    let mat = OracleMaturityJson {
        maturity_id: 7,
        label: "BTCUSD-INV-1H".to_owned(),
        expiry_offset_secs: 3600,
        oracle_event_id: ev,
        oracle_pubkey: pk,
        settlement_price_usd: settlement_p,
        initial_ref_price_usd: 100_000,
        max_leverage_bps: 100_000,
    };
    let mut settled = Vec::with_capacity(fills);
    let mut tc = 0u64;
    let mut tp = 0u64;
    for i in 0..fills {
        let cp = [100_000u64, 108_000, 104_000, 92_000][i % 4];
        let qty = 1_000u64 * ((i % 4) as u64 + 1);
        let lm = (qty * 100_000_000 / cp) / 5;
        let sm = (qty * 100_000_000 / cp) / 5;
        let num = (qty as u128) * 100_000_000u128 * cp.abs_diff(settlement_p) as u128;
        let den = (cp as u128) * (settlement_p as u128);
        let q = num / den;
        let r = num % den;
        let twice_r = r * 2;
        let mag = if twice_r > den || (twice_r == den && (q & 1) == 1) {
            q + 1
        } else {
            q
        } as i128;
        let pnl = if settlement_p >= cp { mag } else { -mag };
        let total = lm + sm;
        let lp = (lm as i128 + pnl).clamp(0, total as i128) as u64;
        let sp = total - lp;
        tc += total;
        tp += lp + sp;
        settled.push(SettledFillJson {
            fill_id: (i as u64) + 1,
            auction_id: (i / 16) as u64 + 1,
            maturity_id: 7,
            oracle_event_id_hex: hex::encode(ev),
            clearing_price_usd: cp,
            settlement_price_usd: settlement_p,
            qty_usd: qty,
            long_account_id: ((i * 2) % 32) as u32 + 1,
            short_account_id: ((i * 2 + 1) % 32) as u32 + 1,
            bid_limit_usd: cp + 250,
            ask_limit_usd: cp.saturating_sub(250),
            long_margin_sats: lm,
            short_margin_sats: sm,
            long_payout_sats: lp,
            short_payout_sats: sp,
            fee_sats: 0,
        });
    }
    let wl = AuctionProofWorkloadJson {
        schema: "shz-auction-proof-workload/v1".to_owned(),
        workload_id: format!("soundness-gate-{fills}"),
        regime: "balanced".to_owned(),
        maturity: mat,
        total_fills: fills,
        fills: settled,
        account_deltas: vec![],
        total_collateral_sats: tc,
        total_payout_sats: tp,
        total_fee_sats: 0,
        epoch_settlement_root_hex: hex::encode(Sha256::digest(b"shz-soundness-gate-root")),
        external_obligations: vec![],
    };
    let wit = build_cleared_ledger_witness(&wl, 0, fills, 1, 0, 9999, None)
        .expect("build_cleared_ledger_witness");
    synth_clearing_ledger_v2(variant, &wit, true)
        .expect("synth_clearing_ledger_v2")
        .0
}

fn cmd_soundness_gate(args: &[String]) {
    let policy = if has_flag(args, "--strict-interactive") {
        SoundnessReleasePolicy::strict_high_interactive_floor()
    } else {
        SoundnessReleasePolicy::production_default()
    };
    let out_path = flag_opt(args, "--out").map(PathBuf::from);

    if let Some(vk_arg) = flag_opt(args, "--vk") {
        let vk_bytes = fs::read(&vk_arg).unwrap_or_else(|e| {
            eprintln!("failed to read vk '{vk_arg}': {e}");
            process::exit(2);
        });
        let vk: PoseidonVerifyingKey<EF> = bincode::deserialize(&vk_bytes).unwrap_or_else(|e| {
            eprintln!("failed to deserialize vk '{vk_arg}': {e}");
            process::exit(2);
        });
        let rel = flag_opt(args, "--relation").unwrap_or_else(|| "vk-file".to_owned());
        let prof = flag_opt(args, "--profile").unwrap_or_else(|| "from-vk".to_owned());
        let rep = evaluate_vk_soundness_gate("vk_audit", &rel, &prof, &vk, &policy)
            .unwrap_or_else(|e| {
                eprintln!("soundness gate failed: {e}");
                process::exit(4);
            });
        let txt = serde_json::to_string_pretty(&rep).unwrap();
        if let Some(op) = out_path {
            if let Some(parent) = op.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(&op, format!("{txt}\n")).expect("write soundness report");
        }
        println!("{txt}");
        if !rep.gate_passed {
            process::exit(4);
        }
        return;
    }

    if !has_flag(args, "--all-production") {
        eprintln!(
            "Usage:\n  shz-whir-verifier soundness-gate --vk <vk.bin> [--relation <id>] [--profile <id>] [--strict-interactive] [--out <report.json>]\n  shz-whir-verifier soundness-gate --all-production [--strict-interactive] [--out <report.json>]"
        );
        process::exit(1);
    }

    // Build actual canonical R1CS shapes for every SatsHedgeZero production relation
    let espresso_shape = synth_espresso_30block_shape();
    let batch = prepare_demo_batch_file(1).expect("prepare_demo_batch_file");
    let journal: [u8; 276] = hex::decode(&batch.journal_276b_hex).unwrap().try_into().unwrap();
    let journal_sha: [u8; 32] = hex::decode(&batch.journal_sha256_hex).unwrap().try_into().unwrap();
    let init_chain: [u8; 32] = hex::decode(&batch.initial_chain_hex).unwrap().try_into().unwrap();
    let lnm_anchor_shape =
        r1cs::nova_journal_anchor(&journal, &journal_sha, &init_chain, 1, batch.final_totals).0;
    let rb = &batch.row_boundaries[0];
    let tx: [u8; 600] = hex::decode(&rb.transcript_hex).unwrap().try_into().unwrap();
    let tx_sha: [u8; 32] = hex::decode(&rb.transcript_sha256_hex).unwrap().try_into().unwrap();
    let cb: [u8; 32] = hex::decode(&rb.chain_before_hex).unwrap().try_into().unwrap();
    let ca: [u8; 32] = hex::decode(&rb.chain_after_hex).unwrap().try_into().unwrap();
    let lnm_shard_shape =
        r1cs::nova_shard_rows(&[tx], &cb, &ca, rb.totals_before, rb.totals_after, &[tx_sha]).0;

    let v5_m64 = synth_clearing_shape(LedgerVariant::V5P2SortedBtcShaV3, 64);
    let v5_m128 = synth_clearing_shape(LedgerVariant::V5P2SortedBtcShaV3, 128);
    let v5_m256 = synth_clearing_shape(LedgerVariant::V5P2SortedBtcShaV3, 256);
    let v5_m512 = synth_clearing_shape(LedgerVariant::V5P2SortedBtcShaV3, 512);
    let v6_m64 = synth_clearing_shape(LedgerVariant::V6P2SortedBtcBip340, 64);
    let v5_bridge_m128 = synth_clearing_shape(LedgerVariant::V5LnmJournalBridge, 128);

    let matrix: Vec<(&str, &str, &spartan_whir::R1csShape<F>, WhirProfile)> = vec![
        ("espresso_30b", REL_ESPRESSO_RELEASE_V1_ID, &espresso_shape, WhirProfile::GcTuned),
        ("espresso_30b", REL_ESPRESSO_RELEASE_V1_ID, &espresso_shape, WhirProfile::R2F64P24),
        ("espresso_30b", REL_ESPRESSO_RELEASE_V1_ID, &espresso_shape, WhirProfile::R3F64P24),
        ("espresso_30b", REL_ESPRESSO_RELEASE_V1_ID, &espresso_shape, WhirProfile::R2F64P24Unique),
        ("espresso_30b", REL_ESPRESSO_RELEASE_V1_ID, &espresso_shape, WhirProfile::R3F64P24Unique),
        ("lnmjnl01_anchor", "lnmarkets/sha256-journal-anchor/v2", &lnm_anchor_shape, WhirProfile::GcTuned),
        ("lnmjnl01_anchor", "lnmarkets/sha256-journal-anchor/v2", &lnm_anchor_shape, WhirProfile::R2F64P24),
        ("lnmjnl01_shard_k1", "lnmarkets/sha256-transcript-accounting/v2", &lnm_shard_shape, WhirProfile::GcTuned),
        ("lnmjnl01_shard_k1", "lnmarkets/sha256-transcript-accounting/v2", &lnm_shard_shape, WhirProfile::R2F64P24),
        ("v5v3_m64", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m64, WhirProfile::R2F64P24),
        ("v5v3_m128", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m128, WhirProfile::R2F64P24),
        ("v5v3_m256", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m256, WhirProfile::GcTuned),
        ("v5v3_m256", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m256, WhirProfile::R2F64P24),
        ("v5v3_m256", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m256, WhirProfile::R3F64P24),
        ("v5v3_m256", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m256, WhirProfile::R2F64P24Unique),
        ("v5v3_m256", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m256, WhirProfile::R3F64P24Unique),
        ("v5v3_m512", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m512, WhirProfile::GcTuned),
        ("v5v3_m512", LedgerVariant::V5P2SortedBtcShaV3.relation_id(), &v5_m512, WhirProfile::R2F64P24),
        ("v6_bip340_m64", LedgerVariant::V6P2SortedBtcBip340.relation_id(), &v6_m64, WhirProfile::GcTuned),
        ("v6_bip340_m64", LedgerVariant::V6P2SortedBtcBip340.relation_id(), &v6_m64, WhirProfile::R2F64P24),
        ("v5_lnm_bridge_m128", LedgerVariant::V5LnmJournalBridge.relation_id(), &v5_bridge_m128, WhirProfile::R2F64P24),
    ];

    let mut reports = Vec::with_capacity(matrix.len());
    let mut all_prod_passed = true;
    for (lbl, rel_id, shape, prof) in matrix {
        let cfg = spark_config_for_profile(shape, prof).expect("spark_config_for_profile");
        let rep = evaluate_shape_config_soundness_gate(
            &format!("{lbl}_{}", prof.as_str()),
            rel_id,
            prof.as_str(),
            shape,
            &cfg,
            &policy,
        )
        .expect("evaluate_shape_config_soundness_gate");
        if !rep.gate_passed {
            all_prod_passed = false;
        }
        reports.push(rep);
    }

    // Explicit fail-closed negative controls (MUST be rejected!)
    let cap_cfg =
        custom_spark_config(2, 6, 4, 2, 4, 24, 116, SoundnessAssumption::CapacityBound).unwrap();
    let cap_neg = evaluate_shape_config_soundness_gate(
        "negative_capacity_bound",
        LedgerVariant::V5P2SortedBtcShaV3.relation_id(),
        "r2_f6_4_p24_capacity_unproved",
        &v5_m256,
        &cap_cfg,
        &policy,
    )
    .expect("evaluate capacity negative");

    let weak_inter_cfg =
        custom_spark_config(2, 6, 4, 2, 4, 24, 100, SoundnessAssumption::JohnsonBound).unwrap();
    let weak_inter_neg = evaluate_shape_config_soundness_gate(
        "negative_weak_interactive_100b_p24",
        LedgerVariant::V5P2SortedBtcShaV3.relation_id(),
        "r2_100b_p24_weak_interactive",
        &v5_m256,
        &weak_inter_cfg,
        &policy,
    )
    .expect("evaluate weak interactive negative");

    let negatives_rejected = !cap_neg.gate_passed && !weak_inter_neg.gate_passed;
    let overall_pass = all_prod_passed && negatives_rejected;

    let bundle = json!({
        "schema": "shz-whir-soundness-release-gate-suite/v1",
        "overall_release_gate_passed": overall_pass,
        "production_configs_checked": reports.len(),
        "production_configs_passed": reports.iter().filter(|r| r.gate_passed).count(),
        "negative_controls_checked": 2,
        "negative_controls_rejected": usize::from(!cap_neg.gate_passed) + usize::from(!weak_inter_neg.gate_passed),
        "policy": policy,
        "production_reports": reports,
        "negative_controls": [cap_neg, weak_inter_neg],
    });
    let txt = serde_json::to_string_pretty(&bundle).unwrap();
    if let Some(op) = out_path {
        if let Some(parent) = op.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&op, format!("{txt}\n")).expect("write soundness suite report");
    }
    println!(
        "{}",
        json!({
            "action": "soundness-gate",
            "status": if overall_pass { "passed" } else { "failed" },
            "production_configs_checked": reports.len(),
            "production_configs_passed": reports.iter().filter(|r| r.gate_passed).count(),
            "negative_controls_rejected": usize::from(!cap_neg.gate_passed) + usize::from(!weak_inter_neg.gate_passed),
        })
    );
    if !overall_pass {
        process::exit(4);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  shz-whir-verifier verify <envelope.shzw01> --vk <vk.bin> [--expected-vk-sha256 <hex>] [--espresso-record <record.bin>] [--out-receipt <receipt.json>]\n  shz-whir-verifier serve [--max-cached-vks N]\n  shz-whir-verifier parser-controls <valid.shzw01>\n  shz-whir-verifier soundness-gate (--all-production | --vk <vk.bin>) [--strict-interactive] [--out <report.json>]"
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
        "soundness-gate" => {
            cmd_soundness_gate(&args);
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            process::exit(1);
        }
    }
}
