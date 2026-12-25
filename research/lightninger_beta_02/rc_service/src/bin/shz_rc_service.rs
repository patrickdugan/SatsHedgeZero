//! `shz-rc-service` — `LIGHTNINGER-BETA-02` Unified Release Candidate Settlement Service Daemon.
//!
//! Runs strictly on `regtest` with selectable zero-swap profiles (`latency_first`, `bandwidth_first`,
//! `fallback_single`). Hard-refuses live startup on `testnet4` (`exit 4`) pending separate human
//! deployment approval, and fails closed on any policy, VK-pin, or zero-swap RSS violation.
#![forbid(unsafe_code)]

use std::{env, fs, path::PathBuf, process, thread, time::Duration};

use shz_beta_02_rc::{
    RcCustodyBoundary,
    config::RcServiceConfig,
    http_api::RcHttpServer,
    profiles::OperationalProfile,
    scheduler::{RcServiceEngine, RegtestRpcTarget},
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn usage() -> &'static str {
    "Usage: shz-rc-service --config <cfg.json> --data-dir <dir> --worker-bin <shz-batch01-worker> --verifier-bin <shz-batch01-verifier> [--profile <latency_first|bandwidth_first|fallback_single>] [--regtest-rpc-json <rpc.json>]"
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(cfg_path) = flag_opt(&args, "--config") else {
        eprintln!("{}", usage());
        process::exit(2);
    };
    let Some(data_dir_arg) = flag_opt(&args, "--data-dir") else {
        eprintln!("FAIL-CLOSED: missing --data-dir\n{}", usage());
        process::exit(2);
    };
    let Some(worker_bin_arg) = flag_opt(&args, "--worker-bin") else {
        eprintln!("FAIL-CLOSED: missing --worker-bin\n{}", usage());
        process::exit(2);
    };
    let Some(verifier_bin_arg) = flag_opt(&args, "--verifier-bin") else {
        eprintln!("FAIL-CLOSED: missing --verifier-bin\n{}", usage());
        process::exit(2);
    };

    let data_dir = PathBuf::from(data_dir_arg);
    let worker_bin = PathBuf::from(worker_bin_arg);
    let verifier_bin = PathBuf::from(verifier_bin_arg);

    let cfg_txt = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED: cannot read config '{cfg_path}': {e}");
        process::exit(2);
    });
    let mut cfg: RcServiceConfig = serde_json::from_str(&cfg_txt).unwrap_or_else(|e| {
        eprintln!("FAIL-CLOSED: invalid config JSON: {e}");
        process::exit(2);
    });

    if let Some(profile_str) = flag_opt(&args, "--profile") {
        let profile = OperationalProfile::parse(&profile_str).unwrap_or_else(|e| {
            eprintln!("FAIL-CLOSED: {e}");
            process::exit(2);
        });
        cfg = cfg.with_profile_override(profile);
    }

    if let Err(errs) = cfg.validate_fail_closed() {
        eprintln!("FAIL-CLOSED CONFIG REJECTED:");
        for err in errs {
            eprintln!("  - {err}");
        }
        process::exit(3);
    }

    if cfg.network == "testnet4" {
        eprintln!(
            "FAIL-CLOSED: network='testnet4' config passed schema validation, but Testnet4 live broadcast is disabled pending separate human deployment approval (LIGHTNINGER-BETA-02 RC runs live on regtest only)."
        );
        process::exit(4);
    }

    let regtest_rpc: Option<RegtestRpcTarget> = flag_opt(&args, "--regtest-rpc-json").map(|p| {
        let s = fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("FAIL-CLOSED: cannot read --regtest-rpc-json '{p}': {e}");
            process::exit(2);
        });
        serde_json::from_str(&s).unwrap_or_else(|e| {
            eprintln!("FAIL-CLOSED: invalid --regtest-rpc-json '{p}': {e}");
            process::exit(2);
        })
    });

    let engine = RcServiceEngine::start(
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

    let server = RcHttpServer::start(&cfg.listen_addr, engine.clone()).unwrap_or_else(|e| {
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
            "profile": cfg.profile.as_str(),
            "allowed_rungs": cfg.allowed_rungs,
            "prewarm_rss_mib": cfg.prewarm_rss_mib(),
            "max_rss_mib_ceiling": cfg.max_rss_mib_ceiling,
            "listen_addr": server.bound_addr,
            "testnet4_broadcast_enabled": cfg.testnet4_broadcast_enabled,
            "custody_boundary": RcCustodyBoundary::default(),
        })
    );

    // Wait cleanly until `/shutdown` sets the server stop flag
    while !server.is_stopping() {
        thread::sleep(Duration::from_millis(100));
    }
    engine.shutdown_gracefully();
    server.stop();
}
