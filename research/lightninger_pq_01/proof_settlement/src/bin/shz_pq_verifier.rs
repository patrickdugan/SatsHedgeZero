//! `shz-pq-verifier` — Separate pure-CPU, `#![forbid(unsafe_code)]`, zero-CUDA
//! independent verifier binary for `LIGHTNINGER-PQ-01` proof-settlement bundles.
//!
//! Reads a serialized `ProofSettlementBundleV1` JSON and `vk.bin` from disk (zero shared
//! memory with the prover), re-derives every canonical commitment from scratch, checks all
//! four explicit predicates (state validity, participant PQ authorization, PQ oracle
//! evidence, Bitcoin settlement template/anchor), runs the pinned 4-layer WHIR soundness
//! release gate, verifies the unmodified `spartan-whir@14d6da42` proof, and exits with:
//! - `0`: accepted (off-chain 4-predicate + WHIR verified; `custody_authorized` remains `false`)
//! - `2`: parser_rejected
//! - `3`: crypto_rejected
//! - `4`: statement/predicate_rejected
#![forbid(unsafe_code)]

use std::{env, fs, path::PathBuf, process, time::Instant};

use serde_json::json;
use shz_pq_proof_settlement::{
    replay::{
        ProofSettlementBundleV1, current_process_peak_rss_mib, verify_proof_settlement_bundle,
    },
    whir_envelope::VerifyExitCode,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(bundle_path) = flag_opt(&args, "--bundle") else {
        eprintln!("Usage: shz-pq-verifier --bundle <bundle.json> --vk <vk.bin> [--out-receipt <receipt.json>]");
        process::exit(VerifyExitCode::ParserRejected.as_i32());
    };
    let Some(vk_path) = flag_opt(&args, "--vk") else {
        eprintln!("Missing --vk <vk.bin>");
        process::exit(VerifyExitCode::ParserRejected.as_i32());
    };
    let out_receipt = flag_opt(&args, "--out-receipt").map(PathBuf::from);

    let t_wall = Instant::now();
    let bundle_txt = match fs::read_to_string(&bundle_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read bundle '{bundle_path}': {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    let bundle: ProofSettlementBundleV1 = match serde_json::from_str(&bundle_txt) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("invalid bundle JSON: {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };
    let vk_bytes = match fs::read(&vk_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read vk '{vk_path}': {e}");
            process::exit(VerifyExitCode::ParserRejected.as_i32());
        }
    };

    let report = verify_proof_settlement_bundle(&bundle, &vk_bytes);
    let wall_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
    let peak_rss_mib = current_process_peak_rss_mib();

    let output = json!({
        "verifier_binary": "shz-pq-verifier",
        "separate_process_isolated": true,
        "pure_cpu_zero_cuda": true,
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
