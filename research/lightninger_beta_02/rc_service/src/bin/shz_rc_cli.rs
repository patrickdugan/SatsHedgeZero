//! `shz-rc-cli` — Operator CLI for `LIGHTNINGER-BETA-02` Release Candidate.
//!
//! Subcommands:
//! - `config-check --config <cfg.json>`                                   — Fail-closed config, VK-pin & zero-swap RSS audit
//! - `status --addr <host:port> [--json] [--resources]`                   — Live status summary from HTTP API
//! - `submit --addr <host:port> --request <req.json>`                     — Submit settlement & show admission/backpressure
//! - `receipt --addr <host:port> --batch-id <id>`                         — Fetch verified settlement receipt JSON
//! - `ledger [--addr <host:port> | --data-dir <dir>]`                     — Inspect online or offline recomputed payout ledger
//! - `assurance --config <cfg.json> [--verifier-bin <bin>]`               — Residual classical dependency & zero-CUDA assurance audit
//! - `replay-audit --data-dir <dir> --verifier-bin <bin>`                 — Offline DA check + cold verifier replay + ledger digest audit
//! - `rollback-plan --data-dir <dir> --config <cfg.json> --verifier-bin <bin> --archive-dir <out_dir>`
//!                                                                        — Fail-closed audit + verified archive + emergency fallback config
#![forbid(unsafe_code)]

use std::{
    env,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process,
};

use serde_json::{Value, json};
use shz_beta_02_rc::{
    RcCustodyBoundary,
    assurance::build_assurance_audit_report,
    config::RcServiceConfig,
    http_api::http_request,
    payout_ledger::{ChannelLifecyclePhase, recompute_ledger_from_receipts},
    scheduler::run_independent_cold_verifier,
    wal::DurableRcStore,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn require_flag(args: &[String], name: &str, usage: &str) -> String {
    match flag_opt(args, name) {
        Some(v) => v,
        None => {
            eprintln!("Missing {name}\nUsage: {usage}");
            process::exit(2);
        }
    }
}

fn load_config(path: &str) -> Result<RcServiceConfig, String> {
    let txt = fs::read_to_string(path).map_err(|e| format!("read config '{path}': {e}"))?;
    serde_json::from_str(&txt).map_err(|e| format!("parse config '{path}': {e}"))
}

fn cmd_config_check(args: &[String]) -> ! {
    let usage = "shz-rc-cli config-check --config <cfg.json>";
    let path = require_flag(args, "--config", usage);
    let cfg = match load_config(&path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", json!({ "valid": false, "error": e }));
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
                    "profile": cfg.profile.as_str(),
                    "whir_profile_id": cfg.whir_profile_id,
                    "enforce_zero_runtime_swap": cfg.enforce_zero_runtime_swap,
                    "allowed_rungs": cfg.allowed_rungs,
                    "independent_workers_p": cfg.independent_workers_p,
                    "threads_per_worker": cfg.threads_per_worker,
                    "idle_window_ms": cfg.idle_window_ms,
                    "prewarm_rss_mib": cfg.prewarm_rss_mib(),
                    "max_rss_mib_ceiling": cfg.max_rss_mib_ceiling,
                    "max_rss_safe_rung": cfg.max_rss_safe_rung(),
                    "max_queue_depth": cfg.max_queue_depth,
                    "max_settlement_value_sats": cfg.max_settlement_value_sats,
                    "max_fee_sats": cfg.max_fee_sats,
                    "testnet4_broadcast_enabled": cfg.testnet4_broadcast_enabled,
                    "testnet4_deployment_approved": cfg.testnet4_deployment_approved,
                    "custody_boundary": RcCustodyBoundary::default(),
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
    let v: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body }));
    let profile = v["profile"]
        .as_str()
        .or_else(|| v["operational_profile"].as_str())
        .unwrap_or("?");
    let swaps = v["counters"]["runtime_cold_rung_swaps"]
        .as_u64()
        .or_else(|| v["performance_live_actual"]["runtime_cold_rung_swaps"].as_u64())
        .or_else(|| v["runtime_cold_rung_swaps"].as_u64())
        .unwrap_or(0);
    println!("=========================================================================");
    println!(
        " LIGHTNINGER-BETA-02 RC Status | {} [{}]",
        v["service_id"].as_str().unwrap_or("?"),
        v["network"].as_str().unwrap_or("?")
    );
    println!("=========================================================================");
    println!(
        " Profile: {} | IdleWindow: {}ms | Rungs: {} | ColdRungSwaps: {}",
        profile,
        v["idle_window_ms"].as_u64().unwrap_or(0),
        v["allowed_rungs"],
        swaps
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
        " Live Finality: p50={:.1}ms p95={:.1}ms | WHIR BW={:.1} KB/settle | RSS={:.0}/{:.0} MiB | CPU={:.4} h",
        v["performance_live_actual"]["finality_ms"]["p50_ms"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["finality_ms"]["p95_ms"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["whir_bytes_per_settlement_mean"].as_f64().unwrap_or(0.0) / 1024.0,
        v["performance_live_actual"]["peak_combined_rss_mib"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["max_rss_mib_ceiling"].as_f64().unwrap_or(0.0),
        v["performance_live_actual"]["cumulative_cpu_hours"].as_f64().unwrap_or(0.0),
    );
    if let Some(dig) = v["payout_ledger"]["ledger_digest_sha256"].as_str() {
        println!(
            " Payout Ledger: digest={} | conservation_exact={}",
            dig, v["payout_ledger"]["conservation_exact"]
        );
    }
    println!("-------------------------------------------------------------------------");
    println!(
        " BOUNDARY: custody_authorized={} | stock_consensus_verifies_whir_proof={} | mainnet_allowed={}",
        v["custody_boundary"]["custody_authorized"],
        v["custody_boundary"]["stock_consensus_verifies_whir_proof"],
        v["custody_boundary"]["mainnet_allowed"],
    );
    println!("=========================================================================");
    process::exit(if code == 200 { 0 } else { 1 });
}

fn cmd_submit(args: &[String]) -> ! {
    let usage = "shz-rc-cli submit --addr <host:port> --request <req.json>";
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let req_path = require_flag(args, "--request", usage);
    let body = match fs::read(&req_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ERROR reading --request '{req_path}': {e}");
            process::exit(2);
        }
    };
    let (code, resp) = match http_request(&addr, "POST", "/submit", Some(&body)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR POST /submit to {addr}: {e}");
            process::exit(1);
        }
    };
    println!("{resp}");
    process::exit(if code == 202 { 0 } else { 1 });
}

fn cmd_receipt(args: &[String]) -> ! {
    let usage = "shz-rc-cli receipt --addr <host:port> --batch-id <id>";
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let bid = require_flag(args, "--batch-id", usage);
    let (code, resp) = match http_request(&addr, "GET", &format!("/receipt/{bid}"), None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR GET /receipt/{bid} from {addr}: {e}");
            process::exit(1);
        }
    };
    println!("{resp}");
    process::exit(if code == 200 { 0 } else { 1 });
}

fn cmd_ledger(args: &[String]) -> ! {
    if let Some(dir) = flag_opt(args, "--data-dir") {
        let data_dir = PathBuf::from(dir);
        match recompute_ledger_from_receipts(&data_dir) {
            Ok(ledger) => {
                let exact = ledger.conservation_exact;
                println!("{}", serde_json::to_string_pretty(&ledger).unwrap());
                process::exit(if exact { 0 } else { 4 });
            }
            Err(e) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "error": e,
                        "custody_boundary": RcCustodyBoundary::default(),
                    }))
                    .unwrap()
                );
                process::exit(4);
            }
        }
    }

    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18449".to_owned());
    let (code, resp) = match http_request(&addr, "GET", "/ledger", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR GET /ledger from {addr}: {e}");
            process::exit(1);
        }
    };
    println!("{resp}");
    process::exit(if code == 200 { 0 } else { 1 });
}

fn cmd_assurance(args: &[String]) -> ! {
    let usage = "shz-rc-cli assurance --config <cfg.json> [--verifier-bin <bin>]";
    let cfg_path = require_flag(args, "--config", usage);
    let cfg = match load_config(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", json!({ "ok": false, "error": e }));
            process::exit(2);
        }
    };
    let verifier_bin = flag_opt(args, "--verifier-bin").map(PathBuf::from);
    let report = build_assurance_audit_report(&cfg, verifier_bin.as_deref());
    let ok = report.whir_soundness_preserved
        && report.pq_auth_preserved
        && report.zero_swap_enforced
        && report.vk_pins_complete
        && (verifier_bin.is_none() || report.independent_verifier_zero_cuda);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    process::exit(if ok { 0 } else { 3 });
}

struct OfflineAuditOutcome {
    batches_cold_replayed: usize,
    batches_passed: usize,
    batch_reports: Vec<Value>,
    wal_ledger_digest_sha256: String,
    recomputed_ledger_digest_sha256: Option<String>,
    ledger_digest_matches: bool,
    conservation_exact: bool,
    payout_entries_count: usize,
    ledger_error: Option<String>,
    all_ok: bool,
}

fn run_offline_cold_replay_and_ledger_check(
    store: &DurableRcStore,
    verifier_bin: &Path,
) -> OfflineAuditOutcome {
    let tmp_dir = store.data_dir.join("tmp");
    let _ = fs::create_dir_all(&tmp_dir);

    let mut checked = 0usize;
    let mut passed = 0usize;
    let mut batch_reports = Vec::new();

    for b in &store.committed_batches {
        checked += 1;
        let r_path = store.receipt_path(&b.batch_id);
        let receipt_txt = match fs::read_to_string(&r_path) {
            Ok(s) => s,
            Err(e) => {
                batch_reports.push(json!({
                    "batch_id": b.batch_id,
                    "capacity_k": b.capacity_k,
                    "active_count": b.active_count,
                    "accepted": false,
                    "error": format!("read receipt {}: {e}", r_path.display()),
                }));
                continue;
            }
        };
        let r_val: Value = match serde_json::from_str(&receipt_txt) {
            Ok(v) => v,
            Err(e) => {
                batch_reports.push(json!({
                    "batch_id": b.batch_id,
                    "capacity_k": b.capacity_k,
                    "active_count": b.active_count,
                    "accepted": false,
                    "error": format!("parse receipt {}: {e}", r_path.display()),
                }));
                continue;
            }
        };
        let tmp_b = tmp_dir.join(format!("cli_audit_{}.json", b.batch_id));
        if let Err(e) = fs::write(&tmp_b, serde_json::to_string(&r_val["bundle"]).unwrap()) {
            batch_reports.push(json!({
                "batch_id": b.batch_id,
                "capacity_k": b.capacity_k,
                "active_count": b.active_count,
                "accepted": false,
                "error": format!("write tmp bundle: {e}"),
            }));
            continue;
        }
        let vk_p = store.vk_path(b.capacity_k);
        if !vk_p.exists() {
            let _ = fs::remove_file(&tmp_b);
            batch_reports.push(json!({
                "batch_id": b.batch_id,
                "capacity_k": b.capacity_k,
                "active_count": b.active_count,
                "accepted": false,
                "error": format!("missing VK file {}", vk_p.display()),
            }));
            continue;
        }
        let (rc, cval, cold_ms) = run_independent_cold_verifier(verifier_bin, &tmp_b, &vk_p);
        let _ = fs::remove_file(&tmp_b);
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
            "rejection_reason": cval["report"]["rejection_reason"],
        }));
    }

    let wal_ledger = store.payout_ledger_snapshot();
    let (recomputed_digest, ledger_digest_matches, conservation_exact, ledger_error) =
        match recompute_ledger_from_receipts(&store.data_dir) {
            Ok(recomp) => {
                let digest_match =
                    recomp.ledger_digest_sha256 == wal_ledger.ledger_digest_sha256
                        && recomp.entries_count == wal_ledger.entries_count;
                let exact = recomp.conservation_exact && wal_ledger.conservation_exact;
                (
                    Some(recomp.ledger_digest_sha256),
                    digest_match,
                    exact,
                    None,
                )
            }
            Err(e) => (None, false, false, Some(e)),
        };

    let all_ok = checked == passed && ledger_digest_matches && conservation_exact;

    OfflineAuditOutcome {
        batches_cold_replayed: checked,
        batches_passed: passed,
        batch_reports,
        wal_ledger_digest_sha256: wal_ledger.ledger_digest_sha256,
        recomputed_ledger_digest_sha256: recomputed_digest,
        ledger_digest_matches,
        conservation_exact,
        payout_entries_count: wal_ledger.entries_count,
        ledger_error,
        all_ok,
    }
}

fn cmd_replay_audit(args: &[String]) -> ! {
    let usage = "shz-rc-cli replay-audit --data-dir <dir> --verifier-bin <shz-batch01-verifier>";
    let data_dir = PathBuf::from(require_flag(args, "--data-dir", usage));
    let verifier_bin = PathBuf::from(require_flag(args, "--verifier-bin", usage));

    let store = match DurableRcStore::open_and_recover(&data_dir, false) {
        Ok(s) => s,
        Err(e) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "audit_passed": false,
                    "fail_closed_error": e,
                    "custody_boundary": RcCustodyBoundary::default(),
                }))
                .unwrap()
            );
            process::exit(4);
        }
    };

    let outcome = run_offline_cold_replay_and_ledger_check(&store, &verifier_bin);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "audit_passed": outcome.all_ok,
            "da_blobs_integrity_verified": store.committed_batches.len(),
            "batches_cold_replayed": outcome.batches_cold_replayed,
            "batches_passed": outcome.batches_passed,
            "pending_recovered_count": store.recovered_pending_count,
            "wal_ledger_digest_sha256": outcome.wal_ledger_digest_sha256,
            "recomputed_ledger_digest_sha256": outcome.recomputed_ledger_digest_sha256,
            "ledger_digest_matches": outcome.ledger_digest_matches,
            "conservation_exact": outcome.conservation_exact,
            "payout_entries_count": outcome.payout_entries_count,
            "ledger_error": outcome.ledger_error,
            "channel_tips": store.channel_tips.values().collect::<Vec<_>>(),
            "batch_reports": outcome.batch_reports,
            "custody_boundary": RcCustodyBoundary::default(),
        }))
        .unwrap()
    );
    process::exit(if outcome.all_ok { 0 } else { 4 });
}

fn cmd_rollback_plan(args: &[String]) -> ! {
    let usage = "shz-rc-cli rollback-plan --data-dir <dir> --config <cfg.json> --verifier-bin <shz-batch01-verifier> --archive-dir <out_dir>";
    let data_dir = PathBuf::from(require_flag(args, "--data-dir", usage));
    let cfg_path = require_flag(args, "--config", usage);
    let verifier_bin = PathBuf::from(require_flag(args, "--verifier-bin", usage));
    let archive_dir = PathBuf::from(require_flag(args, "--archive-dir", usage));

    let cfg = match load_config(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "rollback_ready": false,
                    "fail_closed_error": e,
                    "custody_boundary": RcCustodyBoundary::default(),
                }))
                .unwrap()
            );
            process::exit(4);
        }
    };

    // 1. Open store, verify DA integrity, cold-replay all committed batches, recompute payout ledger
    let store = match DurableRcStore::open_and_recover(&data_dir, false) {
        Ok(s) => s,
        Err(e) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "rollback_ready": false,
                    "fail_closed_error": e,
                    "custody_boundary": RcCustodyBoundary::default(),
                }))
                .unwrap()
            );
            process::exit(4);
        }
    };

    let audit = run_offline_cold_replay_and_ledger_check(&store, &verifier_bin);
    if !audit.all_ok {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "rollback_ready": false,
                "fail_closed_error": "ROLLBACK_PREFLIGHT_AUDIT_FAILED: cold verifier replay or payout ledger verification failed",
                "batches_cold_replayed": audit.batches_cold_replayed,
                "batches_passed": audit.batches_passed,
                "wal_ledger_digest_sha256": audit.wal_ledger_digest_sha256,
                "recomputed_ledger_digest_sha256": audit.recomputed_ledger_digest_sha256,
                "ledger_digest_matches": audit.ledger_digest_matches,
                "conservation_exact": audit.conservation_exact,
                "ledger_error": audit.ledger_error,
                "batch_reports": audit.batch_reports,
                "custody_boundary": RcCustodyBoundary::default(),
            }))
            .unwrap()
        );
        process::exit(4);
    }

    // 2. Create verified rollback archive (wal.jsonl, da_store/, receipts/, vks/)
    let archive_manifest = match store.create_rollback_archive(&archive_dir) {
        Ok(m) => m,
        Err(e) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "rollback_ready": false,
                    "fail_closed_error": e,
                    "custody_boundary": RcCustodyBoundary::default(),
                }))
                .unwrap()
            );
            process::exit(4);
        }
    };

    // 3. Generate and validate emergency fallback_single config inside archive_dir
    let emergency_cfg = cfg.emergency_fallback_from();
    if let Err(errs) = emergency_cfg.validate_fail_closed() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "rollback_ready": false,
                "fail_closed_error": format!("EMERGENCY_FALLBACK_CONFIG_INVALID: {}", errs.join("; ")),
                "custody_boundary": RcCustodyBoundary::default(),
            }))
            .unwrap()
        );
        process::exit(4);
    }

    let emergency_config_path = archive_dir.join("emergency_fallback.json");
    let emergency_tmp = archive_dir.join("emergency_fallback.json.tmp");
    let emergency_json = serde_json::to_string_pretty(&emergency_cfg).unwrap();
    let write_res = (|| -> Result<(), String> {
        let mut f =
            File::create(&emergency_tmp).map_err(|e| format!("create emergency config tmp: {e}"))?;
        f.write_all(emergency_json.as_bytes())
            .map_err(|e| format!("write emergency config tmp: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync emergency config tmp: {e}"))?;
        drop(f);
        fs::rename(&emergency_tmp, &emergency_config_path)
            .map_err(|e| format!("rename emergency_fallback.json: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "rollback_ready": false,
                "fail_closed_error": e,
                "custody_boundary": RcCustodyBoundary::default(),
            }))
            .unwrap()
        );
        process::exit(4);
    }

    // 4. Identify all channels not yet in a terminal on-chain state
    let channels_to_close: Vec<Value> = store
        .channel_tips
        .values()
        .filter(|tip| {
            !matches!(
                tip.lifecycle_phase,
                ChannelLifecyclePhase::FinalSettled | ChannelLifecyclePhase::Disproved
            )
        })
        .map(|tip| {
            json!({
                "channel_key": tip.channel_key,
                "last_seq": tip.last_seq,
                "lifecycle_phase": tip.lifecycle_phase.as_str(),
                "state_root_hex": tip.state_root_hex,
                "last_batch_id": tip.last_batch_id,
                "last_l1_anchor_txid": tip.last_l1_anchor_txid,
            })
        })
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "rollback_ready": true,
            "archive_dir": archive_dir.to_string_lossy(),
            "emergency_config_path": emergency_config_path.to_string_lossy(),
            "emergency_profile": emergency_cfg.profile.as_str(),
            "ledger_digest_sha256": audit.wal_ledger_digest_sha256,
            "conservation_exact": audit.conservation_exact,
            "batches_cold_replayed": audit.batches_cold_replayed,
            "batches_passed": audit.batches_passed,
            "pending_admitted_count": store.recovered_pending_count,
            "channels_to_close": channels_to_close,
            "archive_manifest": archive_manifest,
            "custody_boundary": RcCustodyBoundary::default(),
        }))
        .unwrap()
    );
    process::exit(0);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("config-check") => cmd_config_check(&args[2..]),
        Some("status") => cmd_status(&args[2..]),
        Some("submit") => cmd_submit(&args[2..]),
        Some("receipt") => cmd_receipt(&args[2..]),
        Some("ledger") => cmd_ledger(&args[2..]),
        Some("assurance") => cmd_assurance(&args[2..]),
        Some("replay-audit") => cmd_replay_audit(&args[2..]),
        Some("rollback-plan") => cmd_rollback_plan(&args[2..]),
        _ => {
            eprintln!(
                "Usage:\n  \
                 shz-rc-cli config-check --config <cfg.json>\n  \
                 shz-rc-cli status --addr <host:port> [--json] [--resources]\n  \
                 shz-rc-cli submit --addr <host:port> --request <req.json>\n  \
                 shz-rc-cli receipt --addr <host:port> --batch-id <id>\n  \
                 shz-rc-cli ledger [--addr <host:port> | --data-dir <dir>]\n  \
                 shz-rc-cli assurance --config <cfg.json> [--verifier-bin <bin>]\n  \
                 shz-rc-cli replay-audit --data-dir <dir> --verifier-bin <shz-batch01-verifier>\n  \
                 shz-rc-cli rollback-plan --data-dir <dir> --config <cfg.json> --verifier-bin <shz-batch01-verifier> --archive-dir <out_dir>"
            );
            process::exit(2);
        }
    }
}
