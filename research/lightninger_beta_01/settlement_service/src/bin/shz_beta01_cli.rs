//! `shz-beta01-cli` — User-Facing Operator CLI for `LIGHTNINGER-BETA-01`.
//!
//! Subcommands:
//! - `config-check --config <cfg.json>`                     — Fail-closed config & soundness audit
//! - `status --addr <host:port> [--json]`                   — Live status UI summary from HTTP API
//! - `submit --addr <host:port> --request <req.json>`       — Submit settlement & show admission/backpressure
//! - `receipt --addr <host:port> --batch-id <id>`           — Fetch & summarize verified settlement receipt
//! - `replay-audit --data-dir <dir> --verifier-bin <bin>`   — Offline independent cold replay + DA SHA-256 check
#![forbid(unsafe_code)]

use std::{env, fs, path::PathBuf, process};

use serde_json::{Value, json};
use shz_beta_01::{
    BetaCustodyBoundaryStatus,
    config::BetaServiceConfig,
    http_api::http_request,
    scheduler::run_independent_cold_verifier,
    wal::DurableBetaStore,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn cmd_config_check(args: &[String]) -> ! {
    let Some(path) = flag_opt(args, "--config") else {
        eprintln!("Usage: shz-beta01-cli config-check --config <cfg.json>");
        process::exit(2);
    };
    let txt = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            println!("{}", json!({"valid": false, "error": format!("read config: {e}")}));
            process::exit(2);
        }
    };
    let cfg: BetaServiceConfig = match serde_json::from_str(&txt) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", json!({"valid": false, "error": format!("parse config: {e}")}));
            process::exit(2);
        }
    };
    match cfg.validate_fail_closed() {
        Ok(()) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "valid": true,
                    "service_id": cfg.service_id,
                    "network": cfg.network,
                    "scheduler_mode": cfg.scheduler_mode.as_str(),
                    "whir_profile_id": cfg.whir_profile_id,
                    "max_rss_safe_rung": cfg.max_rss_safe_rung(),
                    "allowed_rungs": cfg.allowed_rungs,
                    "max_queue_depth": cfg.max_queue_depth,
                    "max_settlement_value_sats": cfg.max_settlement_value_sats,
                    "testnet4_deployment_approved": cfg.testnet4_deployment_approved,
                    "custody_boundary": BetaCustodyBoundaryStatus::default(),
                }))
                .unwrap()
            );
            process::exit(0);
        }
        Err(errs) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "valid": false,
                    "violations": errs,
                }))
                .unwrap()
            );
            process::exit(3);
        }
    }
}

fn cmd_status(args: &[String]) -> ! {
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let path = if has_flag(args, "--resources") {
        "/status?resources=1"
    } else {
        "/status"
    };
    let (code, body) = match http_request(&addr, "GET", path, None) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("ERROR contacting {addr}: {e}");
            process::exit(1);
        }
    };
    if has_flag(args, "--json") {
        println!("{body}");
        process::exit(if code == 200 { 0 } else { 1 });
    }
    let v: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({"raw": body}));
    println!("=========================================================================");
    println!(
        " Lightninger Beta-01 Status | {} [{}]",
        v["service_id"].as_str().unwrap_or("?"),
        v["network"].as_str().unwrap_or("?")
    );
    println!("=========================================================================");
    println!(
        " Mode: {} | IdleWindow: {}ms | Rungs: {} (RSS-safe max K={})",
        v["scheduler_mode"].as_str().unwrap_or("?"),
        v["idle_window_ms"].as_u64().unwrap_or(0),
        v["allowed_rungs"],
        v["max_rss_safe_rung"].as_u64().unwrap_or(1)
    );
    println!(
        " Queue: {}/{} (indep={} seq={} in_flight={}) | 429s={} 409s={} 422s={}",
        v["queues"]["total_queued"].as_u64().unwrap_or(0),
        v["queues"]["max_queue_depth"].as_u64().unwrap_or(0),
        v["queues"]["pending_independent"].as_u64().unwrap_or(0),
        v["queues"]["pending_sequential"].as_u64().unwrap_or(0),
        v["queues"]["in_flight_batches"].as_u64().unwrap_or(0),
        v["counters"]["backpressure_429_total"].as_u64().unwrap_or(0),
        v["counters"]["replay_409_total"].as_u64().unwrap_or(0),
        v["counters"]["invalid_422_total"].as_u64().unwrap_or(0),
    );
    println!(
        " Committed: {} settlements in {} batches (rejected={} l1_anchors={})",
        v["counters"]["committed_settlements_total"].as_u64().unwrap_or(0),
        v["counters"]["committed_batches_total"].as_u64().unwrap_or(0),
        v["counters"]["rejected_batches_total"].as_u64().unwrap_or(0),
        v["counters"]["l1_anchors_confirmed_total"].as_u64().unwrap_or(0),
    );
    println!(
        " Live Finality: p50={:.1}ms p95={:.1}ms | WHIR BW={:.1} KB/s | RSS={:.0} MiB | CPU={:.4} h",
        v["performance_live_actual"]["finality_ms"]["p50_ms"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["finality_ms"]["p95_ms"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["whir_bytes_per_settlement_mean"].as_f64().unwrap_or(0.0) / 1024.0,
        v["performance_live_actual"]["peak_combined_rss_mib"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["cumulative_cpu_hours"].as_f64().unwrap_or(0.0),
    );
    println!("-------------------------------------------------------------------------");
    println!(
        " BOUNDARY: custody_authorized={} | stock_consensus_verifies_whir_proof={} | mainnet_allowed={}",
        v["custody_boundary"]["custody_authorized"],
        v["custody_boundary"]["stock_consensus_verifies_whir_proof"],
        v["custody_boundary"]["mainnet_allowed"],
    );
    println!("=========================================================================");
    process::exit(0);
}

fn cmd_submit(args: &[String]) -> ! {
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let req_path = flag_opt(args, "--request").expect("Missing --request <req.json>");
    let body = fs::read(&req_path).expect("read --request file");
    let (code, resp) = http_request(&addr, "POST", "/submit", Some(&body)).expect("POST /submit");
    println!("{resp}");
    process::exit(if code == 202 { 0 } else { 1 });
}

fn cmd_receipt(args: &[String]) -> ! {
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let bid = flag_opt(args, "--batch-id").expect("Missing --batch-id");
    let (code, resp) =
        http_request(&addr, "GET", &format!("/receipt/{bid}"), None).expect("GET /receipt");
    println!("{resp}");
    process::exit(if code == 200 { 0 } else { 1 });
}

fn cmd_replay_audit(args: &[String]) -> ! {
    let data_dir = PathBuf::from(flag_opt(args, "--data-dir").expect("Missing --data-dir"));
    let verifier_bin =
        PathBuf::from(flag_opt(args, "--verifier-bin").expect("Missing --verifier-bin"));
    let store = match DurableBetaStore::open_and_recover(&data_dir, false) {
        Ok(s) => s,
        Err(e) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "audit_passed": false,
                    "fail_closed_error": e,
                    "custody_boundary": BetaCustodyBoundaryStatus::default(),
                }))
                .unwrap()
            );
            process::exit(4);
        }
    };

    let mut checked = 0usize;
    let mut passed = 0usize;
    let mut batch_reports = Vec::new();
    for b in &store.committed_batches {
        let r_path = store.receipt_path(&b.batch_id);
        let r_val: Value =
            serde_json::from_str(&fs::read_to_string(&r_path).expect("read receipt")).unwrap();
        let tmp_b = data_dir
            .join("tmp")
            .join(format!("cli_audit_{}.json", b.batch_id));
        let _ = fs::create_dir_all(data_dir.join("tmp"));
        fs::write(&tmp_b, serde_json::to_string(&r_val["bundle"]).unwrap()).unwrap();
        let vk_p = store.vk_path(b.capacity_k);
        let (rc, cval, cold_ms) = run_independent_cold_verifier(&verifier_bin, &tmp_b, &vk_p);
        let _ = fs::remove_file(&tmp_b);
        checked += 1;
        let ok = rc == 0
            && cval["report"]["accepted"].as_bool() == Some(true)
            && cval["report"]["applied_settlements"].as_u64() == Some(b.active_count as u64);
        if ok {
            passed += 1;
        }
        batch_reports.push(json!({
            "batch_id": b.batch_id,
            "capacity_k": b.capacity_k,
            "active_count": b.active_count,
            "exit_code": rc,
            "cold_verify_ms": cold_ms,
            "accepted": ok,
        }));
    }

    let all_ok = checked == passed;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "audit_passed": all_ok,
            "da_blobs_integrity_verified": store.committed_batches.len(),
            "batches_cold_replayed": checked,
            "batches_passed": passed,
            "pending_recovered_count": store.recovered_pending_count,
            "channel_tips": store.channel_tips.values().collect::<Vec<_>>(),
            "batch_reports": batch_reports,
            "custody_boundary": BetaCustodyBoundaryStatus::default(),
        }))
        .unwrap()
    );
    process::exit(if all_ok { 0 } else { 4 });
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("config-check") => cmd_config_check(&args[2..]),
        Some("status") => cmd_status(&args[2..]),
        Some("submit") => cmd_submit(&args[2..]),
        Some("receipt") => cmd_receipt(&args[2..]),
        Some("replay-audit") => cmd_replay_audit(&args[2..]),
        _ => {
            eprintln!(
                "Usage:\n  shz-beta01-cli config-check --config <cfg.json>\n  shz-beta01-cli status --addr <host:port> [--json] [--resources]\n  shz-beta01-cli submit --addr <host:port> --request <req.json>\n  shz-beta01-cli receipt --addr <host:port> --batch-id <id>\n  shz-beta01-cli replay-audit --data-dir <dir> --verifier-bin <shz-batch01-verifier>"
            );
            process::exit(2);
        }
    }
}
