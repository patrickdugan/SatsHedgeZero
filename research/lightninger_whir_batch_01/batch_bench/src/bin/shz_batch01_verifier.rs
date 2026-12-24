//! `shz-batch01-verifier` — Independent pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA
//! verifier for `LIGHTNINGER-WHIR-BATCH-01` supporting:
//! - `cold`: single-shot isolated OS process verification with full sub-stage timing attribution
//!   and strict atomic fail-closed semantics (`applied_settlements == 0` on ANY error).
//! - `serve`: persistent warm-VK JSONL daemon over stdin/stdout (authenticates VK once at startup,
//!   evaluates 4-layer soundness gate once, verifies arbitrary batches with 0 ms RSS hot-path
//!   overhead, and reports peak RSS out-of-band via `STATS`).
#![forbid(unsafe_code)]

use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::PathBuf,
    process,
    time::Instant,
};

use serde::Deserialize;
use serde_json::json;
use shz_pq_proof_settlement::{
    replay::current_process_peak_rss_mib,
    whir_envelope::VerifyExitCode,
};
use shz_whir_batch_01::batch_protocol::{
    BatchVerifyStagesMs, WarmVkHandle, WhirBatch01BundleV1, verify_bundle_cold, verify_bundle_warm,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

#[derive(Deserialize)]
struct ServeRequest {
    req_id: String,
    bundle_path: String,
}

fn run_cold(args: &[String]) -> ! {
    let Some(bundle_path) = flag_opt(args, "--bundle") else {
        eprintln!(
            "Usage: shz-batch01-verifier cold --bundle <bundle.json> --vk <vk.bin> [--out-receipt <r.json>]"
        );
        process::exit(VerifyExitCode::ParserRejected.as_i32());
    };
    let Some(vk_path) = flag_opt(args, "--vk") else {
        eprintln!("Missing --vk <vk.bin>");
        process::exit(VerifyExitCode::ParserRejected.as_i32());
    };
    let out_receipt = flag_opt(args, "--out-receipt").map(PathBuf::from);

    let t_wall = Instant::now();
    let mut stages = BatchVerifyStagesMs::default();

    let t_br = Instant::now();
    let bundle_txt = match fs::read_to_string(&bundle_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read bundle '{bundle_path}': {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    stages.bundle_read_ms = t_br.elapsed().as_secs_f64() * 1000.0;
    let bundle_json_bytes = bundle_txt.len();

    let t_bp = Instant::now();
    let bundle: WhirBatch01BundleV1 = match serde_json::from_str(&bundle_txt) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("invalid batch bundle JSON: {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    stages.bundle_parse_ms = t_bp.elapsed().as_secs_f64() * 1000.0;

    let t_vr = Instant::now();
    let vk_bytes = match fs::read(&vk_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read vk '{vk_path}': {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    stages.vk_read_ms = t_vr.elapsed().as_secs_f64() * 1000.0;
    let vk_bytes_len = vk_bytes.len();

    let report = verify_bundle_cold(&bundle, &vk_bytes, stages);
    // Measure execution wall_ms STRICTLY before calling current_process_peak_rss_mib()
    // so Windows PowerShell RSS polling never inflates cold verification latency.
    let wall_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
    let peak_rss_mib = if has_flag(args, "--no-rss") {
        None
    } else {
        current_process_peak_rss_mib()
    };

    let output = json!({
        "verifier_binary": "shz-batch01-verifier",
        "mode": "cold",
        "separate_process_isolated": true,
        "pure_cpu_zero_cuda": true,
        "bundle_json_bytes": bundle_json_bytes,
        "vk_bytes": vk_bytes_len,
        "wall_ms": wall_ms,
        "peak_rss_mib": peak_rss_mib,
        "report": report,
    });

    if let Some(path) = out_receipt {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, serde_json::to_string_pretty(&output).unwrap());
    }
    println!("{}", serde_json::to_string(&output).unwrap());
    process::exit(report.exit_code);
}

fn run_serve(args: &[String]) -> ! {
    let Some(vk_path) = flag_opt(args, "--vk") else {
        eprintln!(
            "Usage: shz-batch01-verifier serve --vk <vk.bin> --relation-id <id> --profile <prof> [--strict-interactive]"
        );
        process::exit(VerifyExitCode::ParserRejected.as_i32());
    };
    let relation_id = flag_opt(args, "--relation-id")
        .unwrap_or_else(|| "shz/pq-proof-settlement-k1/v1".to_owned());
    let profile_id = flag_opt(args, "--profile").unwrap_or_else(|| "r1_f6_4_p16".to_owned());
    let strict_interactive = has_flag(args, "--strict-interactive");

    let t_boot = Instant::now();
    let t_vr = Instant::now();
    let vk_bytes = match fs::read(&vk_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("serve failed to read vk '{vk_path}': {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    let vk_read_ms = t_vr.elapsed().as_secs_f64() * 1000.0;

    let warm_vk = match WarmVkHandle::load_from_bytes(
        &vk_bytes,
        vk_read_ms,
        &relation_id,
        &profile_id,
        strict_interactive,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("serve startup failed: {msg}");
            process::exit(code.as_i32());
        }
    };
    let startup_total_ms = t_boot.elapsed().as_secs_f64() * 1000.0;

    let mut stdout = io::stdout().lock();
    let ready = json!({
        "event": "READY",
        "verifier_binary": "shz-batch01-verifier",
        "mode": "serve_warm_daemon",
        "pure_cpu_zero_cuda": true,
        "vk_sha256": warm_vk.vk_sha256,
        "vk_bytes": warm_vk.vk_bytes_len,
        "startup_vk_read_ms": warm_vk.startup_vk_read_ms,
        "startup_vk_sha256_ms": warm_vk.startup_vk_sha256_ms,
        "startup_vk_deserialize_ms": warm_vk.startup_vk_deserialize_ms,
        "startup_vk_authenticate_ms": warm_vk.startup_vk_authenticate_ms,
        "startup_soundness_gate_ms": warm_vk.startup_soundness_gate_ms,
        "startup_total_ms": startup_total_ms,
        "soundness_gate_passed": warm_vk.soundness_report.gate_passed,
        "layer1_interactive_bits": warm_vk.soundness_report.layer_1_interactive_rs_iop.interactive_union_bound_bits,
        "layer2_rom_pow_bits": warm_vk.soundness_report.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
        "layer3_quantum_bht_bits": warm_vk.soundness_report.layer_3_hash_commitments.composed_quantum_bht_merkle_bits,
    });
    writeln!(stdout, "{}", serde_json::to_string(&ready).unwrap()).unwrap();
    stdout.flush().unwrap();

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
                "peak_rss_mib": current_process_peak_rss_mib(),
            });
            writeln!(stdout, "{}", serde_json::to_string(&stats).unwrap()).unwrap();
            stdout.flush().unwrap();
            continue;
        }

        let t_req = Instant::now();
        let req: ServeRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = json!({
                    "req_id": "parse_error",
                    "accepted": false,
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("bad JSONL request: {e}"),
                });
                writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
        };

        let mut stages = BatchVerifyStagesMs::default();
        let t_br = Instant::now();
        let bundle_txt = match fs::read_to_string(&req.bundle_path) {
            Ok(s) => s,
            Err(e) => {
                let err_resp = json!({
                    "req_id": req.req_id,
                    "accepted": false,
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("read bundle: {e}"),
                });
                writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
        };
        stages.bundle_read_ms = t_br.elapsed().as_secs_f64() * 1000.0;
        let bundle_json_bytes = bundle_txt.len();

        let t_bp = Instant::now();
        let bundle: WhirBatch01BundleV1 = match serde_json::from_str(&bundle_txt) {
            Ok(b) => b,
            Err(e) => {
                let err_resp = json!({
                    "req_id": req.req_id,
                    "accepted": false,
                    "exit_code": VerifyExitCode::ParserRejected.as_i32(),
                    "error": format!("parse bundle: {e}"),
                });
                writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
        };
        stages.bundle_parse_ms = t_bp.elapsed().as_secs_f64() * 1000.0;

        let report = verify_bundle_warm(&bundle, &warm_vk, stages);
        let req_wall_ms = t_req.elapsed().as_secs_f64() * 1000.0;
        let resp = json!({
            "req_id": req.req_id,
            "mode": "warm",
            "bundle_json_bytes": bundle_json_bytes,
            "req_wall_ms": req_wall_ms,
            "report": report,
        });
        writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
        stdout.flush().unwrap();
    }
    process::exit(0);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("cold") => run_cold(&args[2..]),
        Some("serve") => run_serve(&args[2..]),
        _ => {
            eprintln!(
                "Usage:\n  shz-batch01-verifier cold --bundle <b.json> --vk <vk.bin> [--out-receipt <r.json>]\n  shz-batch01-verifier serve --vk <vk.bin> --relation-id <id> --profile <prof> [--strict-interactive]"
            );
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    }
}
