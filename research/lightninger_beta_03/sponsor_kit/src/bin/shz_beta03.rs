//! `shz-beta03` — Unified Sponsor Demo, Qualification, Monitoring & Release-Gate CLI
//! for `LIGHTNINGER-BETA-03`.
//!
//! Subcommands:
//! - `preflight`          — Validate sponsor configs, hostile config gates, zero-CUDA binaries, Core v31.1 & BETA-02 manifest
//! - `health`             — Scrape live service `/health`, `/status?resources=1`, `/ledger` against `HealthSloTargets`
//! - `regtest-demo`       — Run live 8-stage Bitcoin Core v31.1 regtest funded-channel lifecycle, crash recovery, CSV(6), disprove & rollback
//! - `testnet4-dryrun`    — Run controlled Testnet4 dry-run (real ML-DSA-44 + 3/5 oracle + WHIR K=2 proof + exit-4 broadcast lock check, ZERO broadcast)
//! - `perf-frozen`        — Run frozen BETA-02 12-arm workload comparator with full-process-tree RSS & OS Private Commit memory accounting
//! - `dashboard`          — Render offline sponsor HTML dashboard and optionally serve on loopback (`--listen 127.0.0.1:18453`)
//! - `summary`            — Print narrated 5-section CLI sponsor scorecard from verified receipts
//! - `release-gate`       — Execute all 4 independent release gates (historical BETA-02 SHA-256, zero-CUDA, Testnet4 exit-4, receipt audit)
//! - `run-all`            — Execute complete end-to-end BETA-03 qualification, generate dashboard HTML, and pass all independent release gates
#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process, thread,
    time::Duration,
};

use serde_json::{Value, json};
use shz_beta_03_sponsor::{
    deployment::{
        SponsorDeploymentConfig, evaluate_service_health, run_deployment_preflight,
        run_independent_release_gates,
    },
    perf_bench::run_frozen_beta02_perf_comparison,
    settlement_demo::{run_controlled_testnet4_dry_run, run_regtest_settlement_demo},
    sponsor_ux::{
        SponsorDashboardServer, render_sponsor_cli_summary, render_sponsor_dashboard_html,
    },
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn flag_any(args: &[String], names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(v) = flag_opt(args, name) {
            return Some(v);
        }
    }
    None
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn resolve_bin_dir(args: &[String]) -> PathBuf {
    if let Some(d) = flag_any(args, &["--bin-dir", "--target-dir"]) {
        let p = PathBuf::from(d);
        if p.join(exe_name("shz-batch01-verifier")).exists() {
            return p;
        }
        let rel = p.join("release");
        if rel.join(exe_name("shz-batch01-verifier")).exists() {
            return rel;
        }
        return p;
    }
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_release_binaries(bin_dir: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("shz-batch01-worker", bin_dir.join(exe_name("shz-batch01-worker"))),
        ("shz-batch01-verifier", bin_dir.join(exe_name("shz-batch01-verifier"))),
        ("shz-rc-service", bin_dir.join(exe_name("shz-rc-service"))),
        ("shz-rc-cli", bin_dir.join(exe_name("shz-rc-cli"))),
        ("shz-beta03", bin_dir.join(exe_name("shz-beta03"))),
    ]
}

fn read_json_or_empty(path: &Path) -> Value {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_else(|| json!({}))
}

fn load_receipt_bundle(receipts_dir: &Path) -> (Value, Value, Value, Value, Value) {
    let preflight = read_json_or_empty(&receipts_dir.join("beta03_preflight_receipt.json"));
    let regtest = read_json_or_empty(&receipts_dir.join("beta03_settlement_demo_regtest.json"));
    let testnet4 =
        read_json_or_empty(&receipts_dir.join("beta03_settlement_demo_testnet4_dryrun.json"));
    let perf = read_json_or_empty(&receipts_dir.join("beta03_perf_frozen_receipt.json"));
    let gate = read_json_or_empty(&receipts_dir.join("beta03_release_gate_receipt.json"));
    (preflight, regtest, testnet4, perf, gate)
}

fn write_pretty_json(path: &Path, val: &impl serde::Serialize) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let txt = serde_json::to_string_pretty(val).map_err(|e| format!("serialize JSON: {e}"))?;
    fs::write(path, txt).map_err(|e| format!("write {}: {e}", path.display()))
}

fn cmd_preflight(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let config_dir = flag_opt(args, "--config-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/config"));
    let bin_dir = resolve_bin_dir(args);
    let bitcoind = flag_opt(args, "--bitcoind").map(PathBuf::from);
    let binaries = resolve_release_binaries(&bin_dir);

    let report = run_deployment_preflight(&config_dir, &binaries, bitcoind.as_deref(), &repo_root);
    if let Some(out) = flag_opt(args, "--out") {
        if let Err(e) = write_pretty_json(Path::new(&out), &report) {
            eprintln!("ERROR: {e}");
            return 2;
        }
    }
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if report.all_passed { 0 } else { 4 }
}

fn cmd_health(args: &[String]) -> i32 {
    let addr = flag_opt(args, "--addr").unwrap_or_else(|| "127.0.0.1:18450".into());
    let cfg_path = match flag_opt(args, "--config") {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Missing --config <sponsor_deploy_config.json>");
            return 2;
        }
    };
    let cfg = match SponsorDeploymentConfig::load_from_path(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR loading config: {e}");
            return 2;
        }
    };
    match evaluate_service_health(&addr, &cfg.health_slo) {
        Ok(snap) => {
            println!("{}", serde_json::to_string_pretty(&snap).unwrap());
            if snap.healthy { 0 } else { 4 }
        }
        Err(e) => {
            eprintln!("ERROR evaluating service health at {addr}: {e}");
            1
        }
    }
}

fn cmd_regtest_demo(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let bin_dir = resolve_bin_dir(args);
    let bitcoind = match flag_opt(args, "--bitcoind") {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Missing --bitcoind <path_to_bitcoind>");
            return 2;
        }
    };
    let work_dir = flag_opt(args, "--work-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("shz-beta03-regtest-{}", process::id())));
    let out_path = flag_opt(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root.join("research/lightninger_beta_03/receipts/beta03_settlement_demo_regtest.json")
        });

    let beta02_cfg_dir = repo_root.join("research/lightninger_beta_02/config");
    let worker_bin = bin_dir.join(exe_name("shz-batch01-worker"));
    let verifier_bin = bin_dir.join(exe_name("shz-batch01-verifier"));
    let cli_bin = bin_dir.join(exe_name("shz-rc-cli"));

    match run_regtest_settlement_demo(
        &bitcoind,
        &worker_bin,
        &verifier_bin,
        &cli_bin,
        &beta02_cfg_dir,
        &work_dir,
    ) {
        Ok(receipt) => {
            if let Err(e) = write_pretty_json(&out_path, &receipt) {
                eprintln!("ERROR: {e}");
                return 2;
            }
            println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
            let _ = fs::remove_dir_all(&work_dir);
            0
        }
        Err(e) => {
            eprintln!("REGTEST DEMO FAILED: {e}");
            1
        }
    }
}

fn cmd_testnet4_dryrun(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let bin_dir = resolve_bin_dir(args);
    let config_dir = flag_opt(args, "--config-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/config"));
    let work_dir = flag_opt(args, "--work-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("shz-beta03-tn4dry-{}", process::id())));
    let out_path = flag_opt(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root.join(
                "research/lightninger_beta_03/receipts/beta03_settlement_demo_testnet4_dryrun.json",
            )
        });

    let worker_bin = bin_dir.join(exe_name("shz-batch01-worker"));
    let verifier_bin = bin_dir.join(exe_name("shz-batch01-verifier"));
    let service_bin = bin_dir.join(exe_name("shz-rc-service"));

    match run_controlled_testnet4_dry_run(
        &worker_bin,
        &verifier_bin,
        &service_bin,
        &config_dir,
        &work_dir,
    ) {
        Ok(receipt) => {
            if let Err(e) = write_pretty_json(&out_path, &receipt) {
                eprintln!("ERROR: {e}");
                return 2;
            }
            println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
            let _ = fs::remove_dir_all(&work_dir);
            0
        }
        Err(e) => {
            eprintln!("TESTNET4 DRY-RUN FAILED: {e}");
            1
        }
    }
}

fn cmd_perf_frozen(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let bin_dir = resolve_bin_dir(args);
    let bitcoind = match flag_opt(args, "--bitcoind") {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Missing --bitcoind <path_to_bitcoind>");
            return 2;
        }
    };
    let beta02_csv = flag_opt(args, "--beta02-csv")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_02/receipts/rc02_live_frontier.csv"));
    let work_dir = flag_opt(args, "--work-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("shz-beta03-perf-{}", process::id())));
    let out_json = flag_opt(args, "--out-json")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root.join("research/lightninger_beta_03/receipts/beta03_perf_frozen_receipt.json")
        });
    let out_csv = flag_opt(args, "--out-csv")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            repo_root.join("research/lightninger_beta_03/receipts/beta03_perf_frozen_frontier.csv")
        });

    let worker_bin = bin_dir.join(exe_name("shz-batch01-worker"));
    let verifier_bin = bin_dir.join(exe_name("shz-batch01-verifier"));

    match run_frozen_beta02_perf_comparison(
        &bitcoind,
        &worker_bin,
        &verifier_bin,
        &beta02_csv,
        &work_dir,
        &out_csv,
    ) {
        Ok(receipt) => {
            if let Err(e) = write_pretty_json(&out_json, &receipt) {
                eprintln!("ERROR: {e}");
                return 2;
            }
            eprintln!(
                "PERF FROZEN PASS: {} arms, swaps=0, wrote {} & {}",
                receipt.arms.len(),
                out_json.display(),
                out_csv.display()
            );
            let _ = fs::remove_dir_all(&work_dir);
            0
        }
        Err(e) => {
            eprintln!("PERF FROZEN FAILED: {e}");
            1
        }
    }
}

fn cmd_dashboard(args: &[String]) -> i32 {
    let receipts_dir = PathBuf::from(
        flag_opt(args, "--receipts-dir")
            .unwrap_or_else(|| "research/lightninger_beta_03/receipts".into()),
    );
    let (preflight, regtest, testnet4, perf, gate) = load_receipt_bundle(&receipts_dir);
    let html = render_sponsor_dashboard_html(&preflight, &regtest, &testnet4, &perf, &gate);
    let out_html = flag_opt(args, "--out-html")
        .map(PathBuf::from)
        .unwrap_or_else(|| receipts_dir.join("beta03_sponsor_dashboard.html"));
    if let Err(e) = fs::write(&out_html, &html) {
        eprintln!("ERROR writing dashboard HTML {}: {e}", out_html.display());
        return 2;
    }
    eprintln!("Wrote sponsor dashboard HTML ({} bytes) to {}", html.len(), out_html.display());

    if let Some(listen) = flag_opt(args, "--listen") {
        let bundle = json!({
            "preflight": preflight,
            "regtest_demo": regtest,
            "testnet4_dryrun": testnet4,
            "perf_frozen": perf,
            "release_gate": gate,
        });
        let srv = match SponsorDashboardServer::start(&listen, html, bundle) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR binding dashboard server on {listen}: {e}");
                return 1;
            }
        };
        eprintln!(
            "LIGHTNINGER-BETA-03 Sponsor Dashboard serving at http://{}/ (POST /shutdown to exit)",
            srv.bound_addr
        );
        while !srv.is_stopping() {
            thread::sleep(Duration::from_millis(100));
        }
        srv.stop();
    }
    0
}

fn cmd_summary(args: &[String]) -> i32 {
    let receipts_dir = PathBuf::from(
        flag_opt(args, "--receipts-dir")
            .unwrap_or_else(|| "research/lightninger_beta_03/receipts".into()),
    );
    let (preflight, regtest, testnet4, perf, gate) = load_receipt_bundle(&receipts_dir);
    let txt = render_sponsor_cli_summary(&preflight, &regtest, &testnet4, &perf, &gate);
    println!("{txt}");
    0
}

fn cmd_release_gate(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let config_dir = flag_opt(args, "--config-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/config"));
    let receipts_dir = flag_opt(args, "--receipts-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/receipts"));
    let bin_dir = resolve_bin_dir(args);
    let binaries = resolve_release_binaries(&bin_dir);
    let service_bin = bin_dir.join(exe_name("shz-rc-service"));
    let worker_bin = bin_dir.join(exe_name("shz-batch01-worker"));
    let verifier_bin = bin_dir.join(exe_name("shz-batch01-verifier"));

    let report = run_independent_release_gates(
        &repo_root,
        &config_dir,
        &receipts_dir,
        &binaries,
        &service_bin,
        &worker_bin,
        &verifier_bin,
    );
    let out_path = flag_opt(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| receipts_dir.join("beta03_release_gate_receipt.json"));
    if let Err(e) = write_pretty_json(&out_path, &report) {
        eprintln!("ERROR writing release gate receipt: {e}");
        return 2;
    }
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if report.all_gates_passed { 0 } else { 4 }
}

fn cmd_run_all(args: &[String]) -> i32 {
    let repo_root = PathBuf::from(flag_opt(args, "--repo-root").unwrap_or_else(|| ".".into()));
    let config_dir = flag_opt(args, "--config-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/config"));
    let receipts_dir = flag_opt(args, "--receipts-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("research/lightninger_beta_03/receipts"));
    let bin_dir = resolve_bin_dir(args);
    let bitcoind = match flag_opt(args, "--bitcoind") {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Missing --bitcoind <path_to_bitcoind>");
            return 2;
        }
    };
    let work_dir = flag_opt(args, "--work-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("shz-beta03-all-{}", process::id())));
    let _ = fs::create_dir_all(&receipts_dir);
    let _ = fs::create_dir_all(&work_dir);

    let binaries = resolve_release_binaries(&bin_dir);
    let worker_bin = bin_dir.join(exe_name("shz-batch01-worker"));
    let verifier_bin = bin_dir.join(exe_name("shz-batch01-verifier"));
    let service_bin = bin_dir.join(exe_name("shz-rc-service"));
    let cli_bin = bin_dir.join(exe_name("shz-rc-cli"));
    let beta02_cfg_dir = repo_root.join("research/lightninger_beta_02/config");
    let beta02_csv = repo_root.join("research/lightninger_beta_02/receipts/rc02_live_frontier.csv");

    // [1/5] Deployment Preflight
    eprintln!("[1/5] Running deployment preflight (configs, hostile gates, zero-CUDA binaries, Core v31.1, BETA-02 manifest)...");
    let preflight = run_deployment_preflight(&config_dir, &binaries, Some(&bitcoind), &repo_root);
    if let Err(e) = write_pretty_json(&receipts_dir.join("beta03_preflight_receipt.json"), &preflight)
    {
        eprintln!("ERROR: {e}");
        return 2;
    }
    if !preflight.all_passed {
        eprintln!("PREFLIGHT FAILED: {}", serde_json::to_string_pretty(&preflight).unwrap());
        return 4;
    }
    eprintln!(
        "    Preflight PASS ({} checks, {} binaries verified zero-CUDA, Core={})",
        preflight.checks.len(),
        preflight.binary_audits.len(),
        preflight.bitcoind_version.as_deref().unwrap_or("unknown")
    );

    // [2/5] Controlled Testnet4 Dry-Run (fast, ZERO network broadcast, exit-4 gate verification)
    eprintln!("[2/5] Running controlled Testnet4 dry-run (ML-DSA-44 + 3/5 PQ oracle + WHIR K=2 proof + exit-4 gate, ZERO broadcast)...");
    let tn4_work = work_dir.join("testnet4_dryrun");
    let testnet4 = match run_controlled_testnet4_dry_run(
        &worker_bin,
        &verifier_bin,
        &service_bin,
        &config_dir,
        &tn4_work,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("TESTNET4 DRY-RUN FAILED: {e}");
            return 1;
        }
    };
    let _ = fs::remove_dir_all(&tn4_work);
    if let Err(e) = write_pretty_json(
        &receipts_dir.join("beta03_settlement_demo_testnet4_dryrun.json"),
        &testnet4,
    ) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    eprintln!(
        "    Testnet4 Dry-Run PASS (broadcast_attempted={}, cold_verify={}, exit4_both={}, blockers={})",
        testnet4.broadcast_attempted,
        testnet4.whir_cold_verify_accepted,
        testnet4.service_gate_refused_both_fail_closed,
        testnet4.live_network_gate_blockers.len()
    );

    // [3/5] Live Regtest Settlement Demonstration
    eprintln!("[3/5] Running 8-stage live regtest settlement demonstration (funded channel, seq+batched, crash recovery, CSV(6)+reorg, disprove, rollback)...");
    let reg_work = work_dir.join("regtest_demo");
    let regtest = match run_regtest_settlement_demo(
        &bitcoind,
        &worker_bin,
        &verifier_bin,
        &cli_bin,
        &beta02_cfg_dir,
        &reg_work,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("REGTEST DEMO FAILED: {e}");
            return 1;
        }
    };
    let _ = fs::remove_dir_all(&reg_work);
    if let Err(e) = write_pretty_json(
        &receipts_dir.join("beta03_settlement_demo_regtest.json"),
        &regtest,
    ) {
        eprintln!("ERROR: {e}");
        return 2;
    }
    eprintln!(
        "    Regtest Demo PASS (seq_steps={}, ind_batch={}, CSV6={}vB, reorg={}, disprove=PASS, rollback=PASS, ledger_digest={}...)",
        regtest.sequential_steps_committed,
        regtest.independent_batch_settlements,
        regtest.honest_csv6_total_vbytes,
        regtest.honest_csv6_reorg_recovered,
        &regtest.payout_ledger_digest_sha256[..16]
    );

    // [4/5] Frozen BETA-02 Performance Comparison with Full-Process-Tree Memory Accounting
    eprintln!("[4/5] Running frozen BETA-02 12-arm performance comparison (latency_first vs bandwidth_first + full-process-tree RSS & commit)...");
    let perf_work = work_dir.join("perf_frozen");
    let perf_csv = receipts_dir.join("beta03_perf_frozen_frontier.csv");
    let perf = match run_frozen_beta02_perf_comparison(
        &bitcoind,
        &worker_bin,
        &verifier_bin,
        &beta02_csv,
        &perf_work,
        &perf_csv,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("PERF FROZEN FAILED: {e}");
            return 1;
        }
    };
    let _ = fs::remove_dir_all(&perf_work);
    if let Err(e) = write_pretty_json(&receipts_dir.join("beta03_perf_frozen_receipt.json"), &perf)
    {
        eprintln!("ERROR: {e}");
        return 2;
    }
    eprintln!(
        "    Perf Frozen PASS ({} arms, zero_swap={}, conservation={}, cold_replay={}, wall={:.1}s)",
        perf.arms.len(),
        perf.all_runs_zero_runtime_swap,
        perf.all_runs_conservation_exact,
        perf.all_runs_cold_replay_passed,
        perf.total_wall_secs
    );

    // [5/5] Render Sponsor Dashboard + Independent Release Gates (2-pass so dashboard shows final passing gates & gate audits final HTML!)
    eprintln!("[5/5] Rendering sponsor dashboard HTML & running independent release gates...");
    let pre_v = serde_json::to_value(&preflight).unwrap();
    let reg_v = serde_json::to_value(&regtest).unwrap();
    let tn4_v = serde_json::to_value(&testnet4).unwrap();
    let perf_v = serde_json::to_value(&perf).unwrap();

    // Pass 1 dashboard write (satisfies Gate 4 existence before computing release gate)
    let html_pass1 = render_sponsor_dashboard_html(&pre_v, &reg_v, &tn4_v, &perf_v, &json!({}));
    if let Err(e) = fs::write(receipts_dir.join("beta03_sponsor_dashboard.html"), &html_pass1) {
        eprintln!("ERROR writing dashboard pass 1: {e}");
        return 2;
    }
    let gate_pass1 = run_independent_release_gates(
        &repo_root,
        &config_dir,
        &receipts_dir,
        &binaries,
        &service_bin,
        &worker_bin,
        &verifier_bin,
    );
    let gate_v1 = serde_json::to_value(&gate_pass1).unwrap();
    // Pass 2 final dashboard populated with verified release gate metrics, then final audit!
    let html_final = render_sponsor_dashboard_html(&pre_v, &reg_v, &tn4_v, &perf_v, &gate_v1);
    if let Err(e) = fs::write(receipts_dir.join("beta03_sponsor_dashboard.html"), &html_final) {
        eprintln!("ERROR writing final dashboard: {e}");
        return 2;
    }
    let gate_final = run_independent_release_gates(
        &repo_root,
        &config_dir,
        &receipts_dir,
        &binaries,
        &service_bin,
        &worker_bin,
        &verifier_bin,
    );
    if let Err(e) = write_pretty_json(
        &receipts_dir.join("beta03_release_gate_receipt.json"),
        &gate_final,
    ) {
        eprintln!("ERROR writing release gate receipt: {e}");
        return 2;
    }

    let _ = fs::remove_dir_all(&work_dir);

    let gate_vf = serde_json::to_value(&gate_final).unwrap();
    let cli_summary = render_sponsor_cli_summary(&pre_v, &reg_v, &tn4_v, &perf_v, &gate_vf);
    println!("{cli_summary}");

    if gate_final.all_gates_passed {
        eprintln!(
            "DONE! LIGHTNINGER-BETA-03 all {} independent release gates PASSED (BETA-02 historical files verified: {}).",
            gate_final.gates.len(),
            gate_final.historical_beta02_files_verified
        );
        0
    } else {
        eprintln!(
            "RELEASE GATES FAILED: {}",
            serde_json::to_string_pretty(&gate_final).unwrap()
        );
        4
    }
}

fn print_usage() {
    eprintln!(
        "shz-beta03 — LIGHTNINGER-BETA-03 Sponsor-Ready Testnet4 Beta CLI\n\
         Subcommands:\n\
           preflight        --repo-root <dir> --bin-dir <dir> [--bitcoind <path>] [--out <json>]\n\
           health           --addr <host:port> --config <sponsor_config.json>\n\
           regtest-demo     --repo-root <dir> --bin-dir <dir> --bitcoind <path> [--out <json>]\n\
           testnet4-dryrun  --repo-root <dir> --bin-dir <dir> [--out <json>]\n\
           perf-frozen      --repo-root <dir> --bin-dir <dir> --bitcoind <path> [--out-json <json>] [--out-csv <csv>]\n\
           dashboard        --receipts-dir <dir> [--out-html <html>] [--listen <127.0.0.1:port>]\n\
           summary          --receipts-dir <dir>\n\
           release-gate     --repo-root <dir> --bin-dir <dir> [--receipts-dir <dir>] [--out <json>]\n\
           run-all          --repo-root <dir> --bin-dir <dir> --bitcoind <path> [--receipts-dir <dir>] [--work-dir <dir>]"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }
    let code = match args[1].as_str() {
        "preflight" => cmd_preflight(&args[2..]),
        "health" => cmd_health(&args[2..]),
        "regtest-demo" | "demo-regtest" => cmd_regtest_demo(&args[2..]),
        "testnet4-dryrun" | "demo-testnet4-dryrun" => cmd_testnet4_dryrun(&args[2..]),
        "perf-frozen" => cmd_perf_frozen(&args[2..]),
        "dashboard" | "sponsor-dashboard" => cmd_dashboard(&args[2..]),
        "summary" => cmd_summary(&args[2..]),
        "release-gate" | "release-gates" => cmd_release_gate(&args[2..]),
        "run-all" => cmd_run_all(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            2
        }
    };
    process::exit(code);
}
