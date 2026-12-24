//! `shz-beta01-service` — Reviewable Lightninger Beta-01 Settlement Service Daemon.
//!
//! Runs strictly on `regtest` (or validates `testnet4` config dry-run; live Testnet4 broadcast
//! requires separate deployment approval and mainnet is hard-blocked). Exposes live HTTP/JSON
//! + HTML status UI on `listen_addr` (`GET /`, `GET /status`, `POST /submit`, `GET /receipt/<id>`,
//! `POST /verify-replay`, `POST /shutdown`).
#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::PathBuf,
    process,
    thread,
    time::Duration,
};

use shz_beta_01::{
    config::BetaServiceConfig,
    http_api::BetaHttpServer,
    scheduler::{BetaServiceEngine, RegtestRpcTarget},
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(cfg_path) = flag_opt(&args, "--config") else {
        eprintln!(
            "Usage: shz-beta01-service --config <cfg.json> --data-dir <dir> --worker-bin <shz-batch01-worker> --verifier-bin <shz-batch01-verifier> [--regtest-rpc-json <rpc.json>]"
        );
        process::exit(2);
    };
    let data_dir = PathBuf::from(flag_opt(&args, "--data-dir").expect("Missing --data-dir"));
    let worker_bin = PathBuf::from(flag_opt(&args, "--worker-bin").expect("Missing --worker-bin"));
    let verifier_bin =
        PathBuf::from(flag_opt(&args, "--verifier-bin").expect("Missing --verifier-bin"));

    let cfg_txt = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED: cannot read config '{cfg_path}': {e}");
        process::exit(2);
    });
    let cfg: BetaServiceConfig = serde_json::from_str(&cfg_txt).unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED: invalid config JSON: {e}");
        process::exit(2);
    });
    if let Err(errs) = cfg.validate_fail_closed() {
        eprintln!("FAIL-CLOSED CONFIG REJECTED:");
        for err in errs {
            eprintln!("  - {err}");
        }
        process::exit(3);
    }
    if cfg.network == "testnet4" {
        eprintln!(
            "FAIL-CLOSED: network='testnet4' config passed schema validation, but live Testnet4 execution requires separate deployment approval (BETA-01 runs live on regtest only)."
        );
        process::exit(4);
    }

    let regtest_rpc: Option<RegtestRpcTarget> = flag_opt(&args, "--regtest-rpc-json").map(|p| {
        let s = fs::read_to_string(&p).expect("read --regtest-rpc-json");
        serde_json::from_str(&s).expect("parse --regtest-rpc-json")
    });

    let engine = BetaServiceEngine::start(
        cfg.clone(),
        &data_dir,
        worker_bin,
        verifier_bin,
        regtest_rpc,
        true,
    )
    .unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED ENGINE STARTUP ERROR: {e}");
        process::exit(5);
    });

    let server = BetaHttpServer::start(&cfg.listen_addr, engine.clone()).unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED HTTP BIND ERROR: {e}");
        engine.shutdown_gracefully();
        process::exit(6);
    });

    println!(
        "{}",
        serde_json::json!({
            "event": "SERVICE_READY",
            "service_id": cfg.service_id,
            "network": cfg.network,
            "scheduler_mode": cfg.scheduler_mode.as_str(),
            "listen_addr": server.bound_addr,
            "custody_authorized": false,
            "stock_consensus_verifies_whir_proof": false,
        })
    );

    // Block until `/shutdown` sets server stop flag
    loop {
        thread::sleep(Duration::from_millis(100));
        if shz_beta_01::http_api::http_request(&server.bound_addr, "GET", "/health", None).is_err()
        {
            break;
        }
    }
    engine.shutdown_gracefully();
    server.stop();
}
