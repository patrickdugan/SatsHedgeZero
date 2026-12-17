//! `shz-whir-prover` — Production Spartan-WHIR SPARK prover for SatsHedgeZero.
//!
//! Supports both pure-CPU proving (`--backend cpu`) and NVIDIA Blackwell RTX 5080
//! CUDA proving (`--backend gpu --vram-cap-mib <MIB>`, compiled with `--features gpu`),
//! with fail-closed GPU admission (NEVER silent CPU fallback), zero-PK GPU-native setup,
//! VK-only Key-Cache v4, warm resident key reuse across batches, and strict bounded
//! `SHZW01` wire envelope emission for independent verification by pure-CPU `shz-whir-verifier`.
//!
//! # Subcommands
//! - `prove-espresso <record.bin> <out.shzw01> --vk-out <vk.bin> [--profile r2_f6_4_p24] [--backend gpu|cpu] [--vram-cap-mib 12288] [--key-cache <dir>] [--warm-iters N] [--self-verify]`
//! - `prove-clearing --fills <M> --out <out.shzw01> --vk-out <vk.bin> [--variant v5_p2_sorted_btc_sha_v3|v6_p2_sorted_btc_bip340|v5_lnmjnl01_bridge] [--profile r2_f6_4_p24] [--backend gpu|cpu] [--vram-cap-mib 12288] [--key-cache <dir>] [--shards S] [--warm-iters N] [--self-verify]`
//! - `prove-lnmjnl01 --rows <R> --out-dir <dir> [--profile r1_f6_4_p16] [--backend gpu|cpu] [--vram-cap-mib 12288] [--key-cache <dir>] [--self-verify]`
//! - `self-test [--backend gpu|cpu] [--vram-cap-mib 12288]`

use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
    time::Instant,
};

use p3_field::PrimeCharacteristicRing;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shz_whir::{
    WhirProfile,
    auction_relations::{AuctionProofWorkloadJson, OracleMaturityJson, SettledFillJson},
    clearing_ledger_v2::{
        LedgerVariant, build_chained_epoch_shard_witnesses, build_cleared_ledger_witness,
        synth_clearing_ledger_v2,
    },
    espresso_release::{
        REL_ESPRESSO_RELEASE_V1_ID, espresso_record_sha256, espresso_release_r1cs,
        parse_espresso_record,
    },
    r1cs,
    shard::{
        DEFAULT_VRAM_CAP_MIB, KEY_CACHE_SCHEMA_VERSION, ProverBackend,
        load_or_setup_active_keys_opts, peak_rss_bytes, prepare_demo_batch_file,
    },
    spark_config_for_profile,
};
use shz_whir_receipt::{
    Shzw01Envelope, VerifyExitCode, WhirSecurityProfileId, run_shzw01_parser_controls, sha256_bytes,
    sha256_hex,
};
use spartan_whir::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, engine::F, validate_satisfaction};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn profile_to_receipt_id(p: WhirProfile) -> Result<WhirSecurityProfileId, String> {
    WhirSecurityProfileId::parse(p.as_str())
        .ok_or_else(|| format!("profile '{}' is not enabled in SHZW01 production codec", p.as_str()))
}

fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p).map_err(|e| format!("mkdir '{}': {e}", p.display()))?;
    }
    Ok(())
}

fn exact_inverse_payout_with_fee(
    qty_usd: u64,
    entry_p: u64,
    settle_p: u64,
    lm: u64,
    sm: u64,
    fee: u64,
) -> (u64, u64) {
    let total = lm + sm;
    let q_sats = (qty_usd as u128) * 100_000_000u128;
    let den = (entry_p as u128) * (settle_p as u128);
    let diff = settle_p.abs_diff(entry_p) as u128;
    let num = q_sats * diff;
    let q = num / den;
    let r = num % den;
    let twice_r = r * 2;
    let mag = if twice_r > den || (twice_r == den && (q & 1) == 1) {
        q + 1
    } else {
        q
    } as i128;
    let signed_pnl = if settle_p >= entry_p { mag } else { -mag };
    let net_pool = total.saturating_sub(fee);
    let raw_long = (lm as i128 + signed_pnl).clamp(0, net_pool as i128) as u64;
    (raw_long, net_pool - raw_long)
}

fn build_synthetic_clearing_workload(num_fills: usize, seed_tag: &str) -> AuctionProofWorkloadJson {
    let settlement_p = 104_000u64;
    let ev: [u8; 32] = Sha256::digest(format!("shz-whir-prod-oracle-event-{seed_tag}").as_bytes()).into();
    let pk: [u8; 32] = Sha256::digest(format!("shz-whir-prod-oracle-pk-{seed_tag}").as_bytes()).into();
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
    let mut fills = Vec::with_capacity(num_fills);
    let mut tc = 0u64;
    let mut tp = 0u64;
    let mut tf = 0u64;
    let fee_per_fill = 0u64; // Zero-fee SatsHedgeZero invariant
    for i in 0..num_fills {
        let cp = [100_000u64, 108_000, 104_000, 92_000, 118_000, 100_500, 99_500, 103_999][i % 8];
        let qty = 1_000u64 * ((i % 4) as u64 + 1);
        let lm = (qty * 100_000_000 / cp) / 5;
        let sm = (qty * 100_000_000 / cp) / 5;
        let (lp, sp) = exact_inverse_payout_with_fee(qty, cp, settlement_p, lm, sm, fee_per_fill);
        tc += lm + sm;
        tp += lp + sp;
        tf += fee_per_fill;
        let long_acct = ((i * 2) % 32) as u32 + 1;
        let short_acct = ((i * 2 + 1) % 32) as u32 + 1;
        fills.push(SettledFillJson {
            fill_id: (i as u64) + 1,
            auction_id: (i / 16) as u64 + 1,
            maturity_id: 7,
            oracle_event_id_hex: hex::encode(ev),
            clearing_price_usd: cp,
            settlement_price_usd: settlement_p,
            qty_usd: qty,
            long_account_id: long_acct,
            short_account_id: short_acct,
            bid_limit_usd: cp + 250,
            ask_limit_usd: cp.saturating_sub(250),
            long_margin_sats: lm,
            short_margin_sats: sm,
            long_payout_sats: lp,
            short_payout_sats: sp,
            fee_sats: fee_per_fill,
        });
    }
    AuctionProofWorkloadJson {
        schema: "shz-auction-proof-workload/v1".to_owned(),
        workload_id: format!("shz-whir-prod-{seed_tag}-{num_fills}"),
        regime: "balanced".to_owned(),
        maturity: mat,
        total_fills: num_fills,
        fills,
        account_deltas: vec![],
        total_collateral_sats: tc,
        total_payout_sats: tp,
        total_fee_sats: tf,
        epoch_settlement_root_hex: hex::encode(Sha256::digest(b"shz-whir-prod-settle-root")),
        external_obligations: vec![],
    }
}

fn extract_peak_vram_mib(tel: &Option<Value>) -> f64 {
    tel.as_ref()
        .and_then(|v| v.get("peak_vram_bytes"))
        .and_then(|b| b.as_u64())
        .map(|b| (b as f64) / (1024.0 * 1024.0))
        .unwrap_or(0.0)
}

fn cmd_prove_espresso(args: &[String]) {
    if args.len() < 4 {
        eprintln!("Usage: shz-whir-prover prove-espresso <record.bin> <out.shzw01> --vk-out <vk.bin> [--profile r2_f6_4_p24] [--backend gpu|cpu] [--vram-cap-mib 12288] [--key-cache <dir>] [--warm-iters N] [--self-verify]");
        process::exit(1);
    }
    let rec_path = PathBuf::from(&args[2]);
    let out_env_path = PathBuf::from(&args[3]);
    let vk_out_path = match flag_opt(args, "--vk-out") {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("missing --vk-out <vk.bin>");
            process::exit(1);
        }
    };
    let profile_str = flag_opt(args, "--profile").unwrap_or_else(|| "r2_f6_4_p24".to_owned());
    let profile = WhirProfile::parse(&profile_str).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let receipt_profile = profile_to_receipt_id(profile).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let backend_str = flag_opt(args, "--backend").unwrap_or_else(|| "cpu".to_owned());
    let vram_cap_mib = flag_opt(args, "--vram-cap-mib")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_VRAM_CAP_MIB);
    let backend = ProverBackend::parse(&backend_str, vram_cap_mib).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let key_cache = flag_opt(args, "--key-cache").map(PathBuf::from);
    let warm_iters = flag_opt(args, "--warm-iters")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let self_verify = has_flag(args, "--self-verify");

    let raw_rec = fs::read(&rec_path).unwrap_or_else(|e| {
        println!("{}", json!({"action": "prove-espresso", "status": "statement_rejected", "error": format!("read record: {e}")}));
        process::exit(VerifyExitCode::StatementRejected.as_i32());
    });
    let rec = match parse_espresso_record(&raw_rec) {
        Ok(r) => r,
        Err(e) => {
            println!("{}", json!({"action": "prove-espresso", "status": "statement_rejected", "error": e}));
            process::exit(VerifyExitCode::StatementRejected.as_i32());
        }
    };
    let stmt_sha = espresso_record_sha256(&raw_rec);

    let t_synth = Instant::now();
    let (shape, witness, public) = espresso_release_r1cs(&rec);
    if let Err(e) = validate_satisfaction(&shape, &witness, &public) {
        println!(
            "{}",
            json!({
                "action": "prove-espresso",
                "status": "statement_rejected",
                "error": format!("espresso_release R1CS unsatisfied: {e:?}"),
                "sha256_blocks": rec.sha256_blocks,
                "num_cons": shape.num_cons,
            })
        );
        process::exit(VerifyExitCode::StatementRejected.as_i32());
    }
    let synth_ms = t_synth.elapsed().as_secs_f64() * 1000.0;
    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();

    let cfg = spark_config_for_profile(&shape, profile).unwrap_or_else(|e| {
        eprintln!("spark_config_for_profile failed: {e}");
        process::exit(1);
    });
    let cache_tag = format!(
        "espresso_m{}_{}_{}_{}_{}",
        rec.messages[0].len(),
        rec.messages[1].len(),
        rec.messages[2].len(),
        rec.messages[3].len(),
        profile.cache_tag_suffix()
    );
    let (pk, vk, setup_s, cache_hit, _vk_cache_p, gpu_hyd) = load_or_setup_active_keys_opts(
        &shape,
        &cfg,
        &cache_tag,
        key_cache.as_deref(),
        backend,
        self_verify,
    )
    .unwrap_or_else(|e| {
        eprintln!("key setup failed: {e}");
        process::exit(1);
    });
    drop(shape);

    let mut prove_ms_runs = Vec::with_capacity(warm_iters);
    let mut last_proof = None;
    let mut last_gpu_tel = None;
    for _ in 0..warm_iters {
        let t_p = Instant::now();
        let (proof, tel) = pk.prove(witness.clone(), public.clone()).unwrap_or_else(|e| {
            eprintln!("prove failed: {e}");
            process::exit(1);
        });
        prove_ms_runs.push(t_p.elapsed().as_secs_f64() * 1000.0);
        last_proof = Some(proof);
        last_gpu_tel = tel;
    }
    let proof = last_proof.unwrap();
    drop(pk);

    let self_verify_ms = if self_verify {
        let t_v = Instant::now();
        vk.verify(&public, &proof).unwrap_or_else(|e| {
            eprintln!("in-process self-verify FAILED: {e:?}");
            process::exit(3);
        });
        Some(t_v.elapsed().as_secs_f64() * 1000.0)
    } else {
        None
    };

    let vk_bytes = bincode::serialize(&vk).expect("serialize vk");
    let vk_sha = sha256_bytes(&vk_bytes);
    let pub_bytes = bincode::serialize(&public).expect("serialize public_inputs");
    let proof_bytes = bincode::serialize(&proof).expect("serialize proof");

    let env = Shzw01Envelope::new(
        vk_sha,
        stmt_sha,
        REL_ESPRESSO_RELEASE_V1_ID,
        receipt_profile,
        pub_bytes,
        proof_bytes,
    )
    .expect("construct SHZW01 envelope");
    let env_bytes = env.encode().expect("encode SHZW01 envelope");

    ensure_parent(&out_env_path).unwrap();
    ensure_parent(&vk_out_path).unwrap();
    fs::write(&out_env_path, &env_bytes).expect("write envelope");
    fs::write(&vk_out_path, &vk_bytes).expect("write vk");

    let mut sorted_runs = prove_ms_runs.clone();
    sorted_runs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_prove_ms = sorted_runs[sorted_runs.len() / 2];
    let min_prove_ms = sorted_runs[0];

    println!(
        "{}",
        json!({
            "action": "prove-espresso",
            "status": "proved",
            "relation_id": REL_ESPRESSO_RELEASE_V1_ID,
            "profile_id": profile.as_str(),
            "soundness_assumption": profile.soundness_assumption_name(),
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_hit": cache_hit,
            "sha256_blocks": rec.sha256_blocks,
            "num_cons": num_cons,
            "num_vars": num_vars,
            "nnz": nnz,
            "synth_ms": synth_ms,
            "setup_ms": setup_s * 1000.0,
            "warm_iters": warm_iters,
            "prove_ms_runs": prove_ms_runs,
            "prove_ms_first": prove_ms_runs[0],
            "prove_ms_min": min_prove_ms,
            "prove_ms_median": median_prove_ms,
            "self_verify_ms": self_verify_ms,
            "vk_bytes": vk_bytes.len(),
            "vk_sha256": hex::encode(vk_sha),
            "statement_sha256": hex::encode(stmt_sha),
            "envelope_bytes": env_bytes.len(),
            "envelope_sha256": sha256_hex(&env_bytes),
            "proof_bytes": env.proof_bytes.len(),
            "public_inputs_bytes": env.public_inputs_bytes.len(),
            "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
            "peak_vram_mib": extract_peak_vram_mib(&last_gpu_tel),
            "gpu_hydration": gpu_hyd,
            "gpu_telemetry": last_gpu_tel,
        })
    );
}

fn cmd_prove_clearing(args: &[String]) {
    let fills_per_shard = flag_opt(args, "--fills")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256);
    let shards = flag_opt(args, "--shards")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let warm_iters = flag_opt(args, "--warm-iters")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let variant_str = flag_opt(args, "--variant").unwrap_or_else(|| "v5_p2_sorted_btc_sha_v3".to_owned());
    let variant = LedgerVariant::parse(&variant_str).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let profile_str = flag_opt(args, "--profile").unwrap_or_else(|| "r2_f6_4_p24".to_owned());
    let profile = WhirProfile::parse(&profile_str).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let receipt_profile = profile_to_receipt_id(profile).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let backend_str = flag_opt(args, "--backend").unwrap_or_else(|| "cpu".to_owned());
    let vram_cap_mib = flag_opt(args, "--vram-cap-mib")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_VRAM_CAP_MIB);
    let backend = ProverBackend::parse(&backend_str, vram_cap_mib).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let out_env_path = PathBuf::from(
        flag_opt(args, "--out").unwrap_or_else(|| "/tmp/shz_clearing.shzw01".to_owned()),
    );
    let vk_out_path = PathBuf::from(
        flag_opt(args, "--vk-out").unwrap_or_else(|| "/tmp/shz_clearing.vk.bin".to_owned()),
    );
    let key_cache = flag_opt(args, "--key-cache").map(PathBuf::from);
    let self_verify = has_flag(args, "--self-verify");

    let total_fills = fills_per_shard * shards;
    let workload = build_synthetic_clearing_workload(total_fills, "clearing");

    let witnesses = if shards > 1 {
        build_chained_epoch_shard_witnesses(&workload, total_fills, fills_per_shard, 1, 9999, None)
            .unwrap_or_else(|e| {
                eprintln!("build_chained_epoch_shard_witnesses failed: {e}");
                process::exit(1);
            })
    } else {
        vec![
            build_cleared_ledger_witness(&workload, 0, fills_per_shard, 1, 0, 9999, None)
                .unwrap_or_else(|e| {
                    eprintln!("build_cleared_ledger_witness failed: {e}");
                    process::exit(1);
                }),
        ]
    };

    // Synthesize shard 0 to establish fixed R1CS shape and set up / hydrate resident proving key ONCE.
    let t_s0 = Instant::now();
    let (shape0, wit0, pub0, _pub_n, _bd, _meta) =
        synth_clearing_ledger_v2(variant, &witnesses[0], true).unwrap_or_else(|e| {
            eprintln!("synth_clearing_ledger_v2 failed: {e}");
            process::exit(1);
        });
    validate_satisfaction(&shape0, &wit0, &pub0).unwrap_or_else(|e| {
        eprintln!("clearing R1CS unsatisfied: {e:?}");
        process::exit(4);
    });
    let synth0_ms = t_s0.elapsed().as_secs_f64() * 1000.0;
    let num_cons = shape0.num_cons;
    let num_vars = shape0.num_vars;
    let nnz = shape0.a.entries.len() + shape0.b.entries.len() + shape0.c.entries.len();

    let cfg = spark_config_for_profile(&shape0, profile).unwrap_or_else(|e| {
        eprintln!("spark_config_for_profile failed: {e}");
        process::exit(1);
    });
    let cache_tag = format!(
        "prod_{}_m{}_{}",
        variant.kind_str(),
        fills_per_shard,
        profile.cache_tag_suffix()
    );
    let (pk, vk, setup_s, cache_hit, _vk_cache_p, gpu_hyd) = load_or_setup_active_keys_opts(
        &shape0,
        &cfg,
        &cache_tag,
        key_cache.as_deref(),
        backend,
        self_verify,
    )
    .unwrap_or_else(|e| {
        eprintln!("key setup failed: {e}");
        process::exit(1);
    });
    drop(shape0);

    let vk_bytes = bincode::serialize(&vk).expect("serialize vk");
    let vk_sha = sha256_bytes(&vk_bytes);
    ensure_parent(&vk_out_path).unwrap();
    fs::write(&vk_out_path, &vk_bytes).expect("write vk");

    let mut shard_prove_ms = Vec::new();
    let mut shard_proof_bytes = Vec::new();
    let mut shard_envelope_paths = Vec::new();
    let mut last_gpu_tel = None;
    let mut last_env_bytes = Vec::new();
    let mut last_stmt_sha = [0u8; 32];

    let total_iters = if shards > 1 { shards } else { warm_iters };
    for idx in 0..total_iters {
        let (wit_i, pub_i) = if idx == 0 {
            (wit0.clone(), pub0.clone())
        } else if shards > 1 {
            let (si, wi, pi, _, _, _) =
                synth_clearing_ledger_v2(variant, &witnesses[idx], true).unwrap();
            validate_satisfaction(&si, &wi, &pi).expect("shard satisfied");
            (wi, pi)
        } else {
            (wit0.clone(), pub0.clone())
        };

        let t_p = Instant::now();
        let (proof, tel) = pk.prove(wit_i, pub_i.clone()).unwrap_or_else(|e| {
            eprintln!("clearing prove shard {idx} failed: {e}");
            process::exit(1);
        });
        let p_ms = t_p.elapsed().as_secs_f64() * 1000.0;
        if self_verify {
            vk.verify(&pub_i, &proof).expect("self-verify failed");
        }
        shard_prove_ms.push(p_ms);

        let pub_bytes = bincode::serialize(&pub_i).expect("ser pub");
        let proof_bytes = bincode::serialize(&proof).expect("ser proof");
        let stmt_sha = sha256_bytes(&pub_bytes);
        shard_proof_bytes.push(proof_bytes.len());
        let env = Shzw01Envelope::new(
            vk_sha,
            stmt_sha,
            variant.relation_id(),
            receipt_profile,
            pub_bytes,
            proof_bytes,
        )
        .expect("build SHZW01");
        let env_bytes = env.encode().expect("encode SHZW01");

        let out_p = if shards > 1 {
            let stem = out_env_path.file_stem().unwrap().to_string_lossy();
            out_env_path.with_file_name(format!("{stem}_s{idx}.shzw01"))
        } else {
            out_env_path.clone()
        };
        ensure_parent(&out_p).unwrap();
        fs::write(&out_p, &env_bytes).expect("write shzw01");
        shard_envelope_paths.push(out_p.display().to_string());
        last_env_bytes = env_bytes;
        last_stmt_sha = stmt_sha;
        last_gpu_tel = tel;
    }
    drop(pk);

    let total_prove_ms: f64 = shard_prove_ms.iter().sum();
    let fills_proven = fills_per_shard * total_iters;
    let steady_fills_per_sec = (fills_proven as f64) / (total_prove_ms / 1000.0);
    let mut sorted = shard_prove_ms.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

    println!(
        "{}",
        json!({
            "action": "prove-clearing",
            "status": "proved",
            "variant": variant.kind_str(),
            "relation_id": variant.relation_id(),
            "profile_id": profile.as_str(),
            "soundness_assumption": profile.soundness_assumption_name(),
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_hit": cache_hit,
            "fills_per_shard": fills_per_shard,
            "shards": shards,
            "warm_iters": warm_iters,
            "total_fills_proven": fills_proven,
            "num_cons": num_cons,
            "num_vars": num_vars,
            "nnz": nnz,
            "constraints_per_fill": (num_cons as f64) / (fills_per_shard as f64),
            "synth0_ms": synth0_ms,
            "setup_ms": setup_s * 1000.0,
            "shard_prove_ms": shard_prove_ms,
            "prove_ms_min": sorted[0],
            "prove_ms_median": sorted[sorted.len() / 2],
            "total_prove_ms": total_prove_ms,
            "steady_fills_per_sec": steady_fills_per_sec,
            "vk_bytes": vk_bytes.len(),
            "vk_sha256": hex::encode(vk_sha),
            "last_statement_sha256": hex::encode(last_stmt_sha),
            "shard_proof_bytes": shard_proof_bytes,
            "proof_bytes_per_fill": (shard_proof_bytes[0] as f64) / (fills_per_shard as f64),
            "envelope_bytes": last_env_bytes.len(),
            "envelope_paths": shard_envelope_paths,
            "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
            "peak_vram_mib": extract_peak_vram_mib(&last_gpu_tel),
            "gpu_hydration": gpu_hyd,
            "gpu_telemetry": last_gpu_tel,
        })
    );
}

fn cmd_prove_lnmjnl01(args: &[String]) {
    let rows = flag_opt(args, "--rows")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);
    let out_dir = PathBuf::from(
        flag_opt(args, "--out-dir").unwrap_or_else(|| "/tmp/shz_lnmjnl01".to_owned()),
    );
    let profile_str = flag_opt(args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned());
    let profile = WhirProfile::parse(&profile_str).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let receipt_profile = profile_to_receipt_id(profile).unwrap();
    let backend_str = flag_opt(args, "--backend").unwrap_or_else(|| "cpu".to_owned());
    let vram_cap_mib = flag_opt(args, "--vram-cap-mib")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_VRAM_CAP_MIB);
    let backend = ProverBackend::parse(&backend_str, vram_cap_mib).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });
    let key_cache = flag_opt(args, "--key-cache").map(PathBuf::from);
    let self_verify = has_flag(args, "--self-verify");

    fs::create_dir_all(&out_dir).expect("mkdir out_dir");
    let batch = prepare_demo_batch_file(rows).expect("prepare_demo_batch_file");
    let journal: [u8; 276] = hex::decode(&batch.journal_276b_hex).unwrap().try_into().unwrap();
    let journal_sha: [u8; 32] = hex::decode(&batch.journal_sha256_hex).unwrap().try_into().unwrap();
    let init_chain: [u8; 32] = hex::decode(&batch.initial_chain_hex).unwrap().try_into().unwrap();

    // 1. Journal Anchor
    let (a_shape, a_wit, a_pub) = r1cs::nova_journal_anchor(
        &journal,
        &journal_sha,
        &init_chain,
        batch.rows as u32,
        batch.final_totals,
    );
    validate_satisfaction(&a_shape, &a_wit, &a_pub).expect("anchor R1CS satisfied");
    let a_cfg = spark_config_for_profile(&a_shape, profile).unwrap();
    let a_tag = format!("anchor_{}", profile.cache_tag_suffix());
    let (a_pk, a_vk, a_setup_s, a_hit, _, _) = load_or_setup_active_keys_opts(
        &a_shape,
        &a_cfg,
        &a_tag,
        key_cache.as_deref(),
        backend,
        self_verify,
    )
    .expect("anchor key setup");
    let t_ap = Instant::now();
    let (a_proof, a_tel) = a_pk.prove(a_wit, a_pub.clone()).expect("anchor prove");
    let a_prove_ms = t_ap.elapsed().as_secs_f64() * 1000.0;
    if self_verify {
        a_vk.verify(&a_pub, &a_proof).expect("anchor self-verify");
    }
    drop(a_pk);

    let a_vk_bytes = bincode::serialize(&a_vk).unwrap();
    let a_vk_sha = sha256_bytes(&a_vk_bytes);
    let a_env = Shzw01Envelope::new(
        a_vk_sha,
        journal_sha,
        "lnmarkets/sha256-journal-anchor/v2",
        receipt_profile,
        bincode::serialize(&a_pub).unwrap(),
        bincode::serialize(&a_proof).unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    fs::write(out_dir.join("anchor.vk.bin"), &a_vk_bytes).unwrap();
    fs::write(out_dir.join("anchor.shzw01"), &a_env).unwrap();

    // 2. Chained k=1 Shard(s) reusing ONE resident key across all rows!
    let mut shard_prove_ms = Vec::with_capacity(rows);
    let mut s_setup_s = 0.0;
    let mut s_hit = false;
    let mut s_vk_sha_hex = String::new();
    let mut s_proof_bytes = 0usize;
    let mut last_tel = a_tel;

    let mut resident_pk = None;
    let mut resident_vk = None;
    let mut s_vk_sha = [0u8; 32];

    for (idx, rb) in batch.row_boundaries.iter().enumerate() {
        let tx: [u8; 600] = hex::decode(&rb.transcript_hex).unwrap().try_into().unwrap();
        let tx_sha: [u8; 32] = hex::decode(&rb.transcript_sha256_hex).unwrap().try_into().unwrap();
        let cb: [u8; 32] = hex::decode(&rb.chain_before_hex).unwrap().try_into().unwrap();
        let ca: [u8; 32] = hex::decode(&rb.chain_after_hex).unwrap().try_into().unwrap();
        let (s_shape, s_wit, s_pub, _) = r1cs::nova_shard_rows(
            &[tx],
            &cb,
            &ca,
            rb.totals_before,
            rb.totals_after,
            &[tx_sha],
        );
        validate_satisfaction(&s_shape, &s_wit, &s_pub).expect("shard R1CS satisfied");

        if resident_pk.is_none() {
            let s_cfg = spark_config_for_profile(&s_shape, profile).unwrap();
            let s_tag = format!("shard_k1_{}", profile.cache_tag_suffix());
            let (pk, vk, setup_s, hit, _, _) = load_or_setup_active_keys_opts(
                &s_shape,
                &s_cfg,
                &s_tag,
                key_cache.as_deref(),
                backend,
                self_verify,
            )
            .expect("shard key setup");
            let vkb = bincode::serialize(&vk).unwrap();
            s_vk_sha = sha256_bytes(&vkb);
            s_vk_sha_hex = hex::encode(s_vk_sha);
            fs::write(out_dir.join("shard_k1.vk.bin"), &vkb).unwrap();
            s_setup_s = setup_s;
            s_hit = hit;
            resident_pk = Some(pk);
            resident_vk = Some(vk);
        }

        let t_sp = Instant::now();
        let (s_proof, s_tel) = resident_pk.as_ref().unwrap().prove(s_wit, s_pub.clone()).expect("shard prove");
        shard_prove_ms.push(t_sp.elapsed().as_secs_f64() * 1000.0);
        if self_verify {
            resident_vk.as_ref().unwrap().verify(&s_pub, &s_proof).expect("shard self-verify");
        }
        let sp_bytes = bincode::serialize(&s_proof).unwrap();
        s_proof_bytes = sp_bytes.len();
        let pub_b = bincode::serialize(&s_pub).unwrap();
        let s_env = Shzw01Envelope::new(
            s_vk_sha,
            sha256_bytes(&pub_b),
            "lnmarkets/sha256-transcript-accounting/v2",
            receipt_profile,
            pub_b,
            sp_bytes,
        )
        .unwrap()
        .encode()
        .unwrap();
        fs::write(out_dir.join(format!("shard_{idx}.shzw01")), &s_env).unwrap();
        last_tel = s_tel;
    }

    println!(
        "{}",
        json!({
            "action": "prove-lnmjnl01",
            "status": "proved",
            "rows": rows,
            "profile_id": profile.as_str(),
            "backend": backend.as_str(),
            "anchor_setup_ms": a_setup_s * 1000.0,
            "anchor_cache_hit": a_hit,
            "anchor_prove_ms": a_prove_ms,
            "anchor_vk_sha256": hex::encode(a_vk_sha),
            "shard_setup_ms": s_setup_s * 1000.0,
            "shard_cache_hit": s_hit,
            "shard_prove_ms": shard_prove_ms,
            "shard_vk_sha256": s_vk_sha_hex,
            "shard_proof_bytes": s_proof_bytes,
            "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
            "peak_vram_mib": extract_peak_vram_mib(&last_tel),
        })
    );
}

fn cmd_self_test(args: &[String]) {
    let backend_str = flag_opt(args, "--backend").unwrap_or_else(|| "cpu".to_owned());
    let vram_cap_mib = flag_opt(args, "--vram-cap-mib")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_VRAM_CAP_MIB);
    let backend = ProverBackend::parse(&backend_str, vram_cap_mib).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    });

    let n = 1024usize;
    let mut a = Vec::new();
    let mut b = Vec::new();
    let mut c = Vec::new();
    let mut w = vec![F::ZERO; n];
    let public = vec![F::from_u32(7), F::from_u32(13)];
    for i in 0..n {
        let x = F::from_u32((i as u32) + 3);
        let y = F::from_u32((i as u32) * 5 + 11);
        if i < n / 2 {
            w[i] = x;
            w[i + n / 2] = x * y;
            a.push(SparseMatEntry { row: i, col: i, val: F::ONE });
            b.push(SparseMatEntry { row: i, col: n, val: y });
            c.push(SparseMatEntry { row: i, col: i + n / 2, val: F::ONE });
        } else {
            a.push(SparseMatEntry { row: i, col: n + 1, val: F::ONE });
            b.push(SparseMatEntry { row: i, col: n + 2, val: F::ONE });
            c.push(SparseMatEntry { row: i, col: n, val: F::from_u32(91) });
        }
    }
    let shape = R1csShape {
        num_cons: n,
        num_vars: n,
        num_io: 2,
        a: SparseMatrix { num_rows: n, num_cols: n + 3, entries: a },
        b: SparseMatrix { num_rows: n, num_cols: n + 3, entries: b },
        c: SparseMatrix { num_rows: n, num_cols: n + 3, entries: c },
    };
    let witness = R1csWitness { w };
    validate_satisfaction(&shape, &witness, &public).expect("self-test R1CS satisfied");

    let cfg = spark_config_for_profile(&shape, WhirProfile::R2F64P24).unwrap();
    let (pk, vk, setup_s, _, _, _) =
        load_or_setup_active_keys_opts(&shape, &cfg, "self_test_r2p24", None, backend, true)
            .expect("self-test setup");
    let t_p = Instant::now();
    let (proof, tel) = pk.prove(witness, public.clone()).expect("self-test prove");
    let prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

    let t_v = Instant::now();
    vk.verify(&public, &proof).expect("self-test honest verify");
    let verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;

    // Negative control 1: mutated public input MUST be rejected
    let mut bad_pub = public.clone();
    bad_pub[0] += F::ONE;
    assert!(vk.verify(&bad_pub, &proof).is_err(), "tampered public input MUST fail");

    // Negative control 2: SHZW01 roundtrip + 16 malformed frame parser controls
    let vk_bytes = bincode::serialize(&vk).unwrap();
    let pub_bytes = bincode::serialize(&public).unwrap();
    let proof_bytes = bincode::serialize(&proof).unwrap();
    let env = Shzw01Envelope::new(
        sha256_bytes(&vk_bytes),
        sha256_bytes(&pub_bytes),
        "shz/self-test/v1",
        WhirSecurityProfileId::R2F64P24,
        pub_bytes,
        proof_bytes,
    )
    .unwrap()
    .encode()
    .unwrap();
    let parser_rejected = run_shzw01_parser_controls(&env).expect("16 parser controls");
    assert_eq!(parser_rejected, 16);

    println!(
        "{}",
        json!({
            "action": "self-test",
            "status": "ok",
            "backend": backend.as_str(),
            "setup_ms": setup_s * 1000.0,
            "prove_ms": prove_ms,
            "verify_ms": verify_ms,
            "tampered_public_rejected": true,
            "parser_negatives_rejected": parser_rejected,
            "peak_rss_mib": (peak_rss_bytes() as f64) / (1024.0 * 1024.0),
            "peak_vram_mib": extract_peak_vram_mib(&tel),
        })
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage:\n  shz-whir-prover prove-espresso <record.bin> <out.shzw01> --vk-out <vk.bin> [options]\n  shz-whir-prover prove-clearing --fills M --out <out.shzw01> --vk-out <vk.bin> [options]\n  shz-whir-prover prove-lnmjnl01 --rows R --out-dir <dir> [options]\n  shz-whir-prover self-test [--backend gpu|cpu]"
        );
        process::exit(1);
    }
    match args[1].as_str() {
        "prove-espresso" => cmd_prove_espresso(&args),
        "prove-clearing" => cmd_prove_clearing(&args),
        "prove-lnmjnl01" => cmd_prove_lnmjnl01(&args),
        "self-test" => cmd_self_test(&args),
        other => {
            eprintln!("unknown subcommand '{other}'");
            process::exit(1);
        }
    }
}
