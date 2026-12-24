//! `shz-batch01-bench` — `LIGHTNINGER-WHIR-BATCH-01` Qualification Harness.
//!
//! Ports the TradeLayer (`TL-QPROOF-WHIR-04` @ `ee560bca`) batching benchmark methodology
//! to SatsHedgeZero / Lightninger's unmodified PQ proof-settlement path (`LIGHTNINGER-PQ-01`
//! @ `72390d40` / `LIGHTNINGER-PQ-02` @ `3d99cefd`) without changing settlement predicates,
//! circuit semantics, or WHIR soundness requirements (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100 b`).
//!
//! Pure CPU (`0 MiB` GPU VRAM), isolated Bitcoin Core v31.1.0 regtest (`-acceptnonstdtxn=0`).
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use shz_dlc::BtcOutPoint;
use shz_pq_proof_settlement::{
    QualificationBoundaryFlags,
    bitcoin_settlement::{
        IsolatedCoreRegtest, compressed_pubkey33, display_txid_bytes,
        execute_honest_optimistic_regtest, funding_2of2_p2wsh_script, p2wsh_script_pubkey,
        p2wsh_single_key_spk,
    },
    oracle_evidence::SyntheticPqOracleQuorum,
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent},
    replay::{LatencySummary, SyntheticContractCase, current_process_peak_rss_mib},
    soundness_gate::{SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    state_validity::compute_net_payout_allocation,
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::{CircuitProfile, PreparedWhirKeys, REL_PQ_PROOF_SETTLEMENT_K1_ID},
};
use shz_whir_batch_01::{
    BATCH01_PINNED_REFS, SEQUENTIAL_CHANNEL_PRICES_16, batch_relation_id,
    batch_protocol::{
        ActiveSettlementItem, BATCH01_BUNDLE_SCHEMA, BatchTopology, CapacityDomainProfile,
        WhirBatch01BundleV1, canonical_inactive_pad_statement, inspect_capacity_domain,
    },
    fixed_sixteen_independent_channels,
    queue_sim::{
        MeasuredCapacityProfile, MeasuredParallelProfile, QueueSimRow, generate_bursty_arrivals_ms,
        generate_poisson_arrivals_ms, simulate_open_loop_fixed_window,
        simulate_parallel_independent, simulate_work_conserving_ladder,
    },
};

const PQ_AUTH_BYTES_PER_SETTLEMENT: usize = 4_840 + 7_260; // 2x ML-DSA-44 participant sigs + 3x ML-DSA-44 oracle sigs

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

/// Query remaining safe Windows virtual commit headroom (GiB), accounting for current
/// free virtual memory plus any unexpanded `C:\pagefile.sys` headroom, so large `K=15/16`
/// trials NEVER exhaust system commit charge or disrupt concurrent workstation sessions.
fn windows_commit_headroom_gib() -> Option<(f64, f64, f64)> {
    let ps = r#"
$os = Get-CimInstance Win32_OperatingSystem
$freePhys = $os.FreePhysicalMemory / 1MB
$freeVirt = $os.FreeVirtualMemory / 1MB
$pfSet = Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -like 'C:*' } | Select-Object -First 1
$pfUse = Get-CimInstance Win32_PageFileUsage | Where-Object { $_.Name -like 'C:*' } | Select-Object -First 1
$growGiB = 0.0
if ($pfSet -and $pfUse -and $pfSet.MaximumSize -gt $pfUse.AllocatedBaseSize) {
    $growGiB = ($pfSet.MaximumSize - $pfUse.AllocatedBaseSize) / 1024.0
}
Write-Output ("{0:F3},{1:F3},{2:F3}" -f $freePhys, $freeVirt, ($freeVirt + $growGiB))
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", ps])
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = txt.trim().split(',').collect();
    if parts.len() == 3 {
        Some((
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        ))
    } else {
        None
    }
}

/// Check whether spawning a capacity `K` prover worker is safe under current Windows commit limits.
fn check_capacity_commit_safety(capacity_k: usize) -> Result<(f64, f64, f64), String> {
    let est_commit_gib = match capacity_k {
        0..=8 => 0.0, // K<=8 (<=7.3 GiB) always safe when isolated
        9..=15 => 13.5,
        _ => 16.0,
    };
    let Some((free_phys, free_virt, max_headroom)) = windows_commit_headroom_gib() else {
        return Ok((0.0, 0.0, 0.0));
    };
    // Always preserve at least 2.5 GiB commit safety margin for OS & concurrent sessions!
    if est_commit_gib > 0.0 && max_headroom < est_commit_gib + 2.5 {
        return Err(format!(
            "K={capacity_k} requires ~{est_commit_gib:.1} GiB prover commit (+2.5 GiB OS safety margin = {:.1} GiB), but shared workstation currently has only {free_virt:.2} GiB immediate free virtual commit ({max_headroom:.2} GiB max with C: pagefile growth; {free_phys:.2} GiB free physical RAM)",
            est_commit_gib + 2.5
        ));
    }
    Ok((free_phys, free_virt, max_headroom))
}

struct WorkerHandle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    ready: Value,
}

impl WorkerHandle {
    fn spawn(
        worker_bin: &Path,
        worker_id: &str,
        profile: &str,
        capacity_k: usize,
        vk_out: Option<&Path>,
        rayon_threads: usize,
    ) -> Self {
        let relation_id = batch_relation_id(capacity_k);
        let mut cmd = Command::new(worker_bin);
        cmd.env("RAYON_NUM_THREADS", rayon_threads.to_string())
            .args([
                "--worker-id",
                worker_id,
                "--profile",
                profile,
                "--relation-id",
                &relation_id,
                "--capacity-k",
                &capacity_k.to_string(),
            ]);
        if let Some(vp) = vk_out {
            cmd.args(["--vk-out", &vp.to_string_lossy()]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn shz-batch01-worker");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .expect("read READY from worker");
        let ready: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid worker READY JSON ({e}): {line}"));
        assert_eq!(ready["event"], "READY");
        Self {
            child,
            stdin,
            stdout,
            ready,
        }
    }

    fn vk_sha256(&self) -> String {
        self.ready["vk_sha256"].as_str().unwrap().to_owned()
    }

    fn prove_task(&mut self, task_id: &str, in_path: &Path, out_path: &Path) -> (Value, f64) {
        let t0 = Instant::now();
        let req = json!({
            "task_id": task_id,
            "in_bundle_path": in_path.to_string_lossy(),
            "out_bundle_path": out_path.to_string_lossy(),
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read DONE line");
        let roundtrip_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let done: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid worker DONE JSON ({e}): {line}"));
        assert_eq!(done["event"], "DONE");
        (done, roundtrip_ms)
    }

    fn query_peak_rss_mib(&mut self) -> f64 {
        writeln!(self.stdin, "STATS").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read STATS line");
        let stats: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
        stats["peak_rss_mib"].as_f64().unwrap_or(0.0)
    }

    fn shutdown(mut self) {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

struct WarmVerifierDaemon {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    ready: Value,
}

impl WarmVerifierDaemon {
    fn spawn(
        verifier_bin: &Path,
        vk_path: &Path,
        capacity_k: usize,
        profile: &str,
        strict_interactive: bool,
    ) -> Self {
        let relation_id = batch_relation_id(capacity_k);
        let mut cmd = Command::new(verifier_bin);
        cmd.args([
            "serve",
            "--vk",
            &vk_path.to_string_lossy(),
            "--relation-id",
            &relation_id,
            "--profile",
            profile,
        ]);
        if strict_interactive {
            cmd.arg("--strict-interactive");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn shz-batch01-verifier serve");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .expect("read READY from warm verifier");
        let ready: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid verifier READY JSON ({e}): {line}"));
        assert_eq!(ready["event"], "READY");
        Self {
            child,
            stdin,
            stdout,
            ready,
        }
    }

    fn verify(&mut self, req_id: &str, bundle_path: &Path) -> (Value, f64) {
        let t0 = Instant::now();
        let req = json!({
            "req_id": req_id,
            "bundle_path": bundle_path.to_string_lossy(),
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("read warm verify response");
        let ipc_roundtrip_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let resp: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid warm verify JSON ({e}): {line}"));
        (resp, ipc_roundtrip_ms)
    }

    fn query_peak_rss_mib(&mut self) -> f64 {
        writeln!(self.stdin, "STATS").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("read verifier STATS");
        let stats: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
        stats["peak_rss_mib"].as_f64().unwrap_or(0.0)
    }

    fn shutdown(mut self) {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

fn run_cold_verifier(
    verifier_bin: &Path,
    bundle_path: &Path,
    vk_path: &Path,
    receipt_path: Option<&Path>,
) -> (i32, Value, f64) {
    let t0 = Instant::now();
    let mut cmd = Command::new(verifier_bin);
    cmd.args([
        "cold",
        "--bundle",
        &bundle_path.to_string_lossy(),
        "--vk",
        &vk_path.to_string_lossy(),
    ]);
    if let Some(rp) = receipt_path {
        cmd.args(["--out-receipt", &rp.to_string_lossy()]);
    }
    let out = cmd.output().expect("spawn shz-batch01-verifier cold");
    let raw_subproc_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
    });
    let exec_wall_ms = val["wall_ms"].as_f64().unwrap_or(raw_subproc_ms);
    (code, val, exec_wall_ms)
}

/// Broadcast & mine a standard 40-byte `OP_RETURN` batch checkpoint anchor on live Bitcoin Core regtest
/// (`"SHZWB01\0" || batch_checkpoint_digest[32]`), returning `(txid, vbytes, confirm_ms)`.
fn anchor_batch_checkpoint_regtest(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    checkpoint_digest: &[u8; 32],
) -> (String, u64, f64) {
    let t0 = Instant::now();
    let mut payload = Vec::with_capacity(40);
    payload.extend_from_slice(b"SHZWB01\0");
    payload.extend_from_slice(checkpoint_digest);
    let data_hex = hex::encode(&payload);
    let outputs_json = format!("[{{\"data\":\"{data_hex}\"}}]");
    let raw = node
        .cli_raw(&["createrawtransaction", "[]", &outputs_json])
        .expect("createrawtransaction batch anchor");
    let funded_s = node
        .cli_raw(&["fundrawtransaction", &raw])
        .expect("fundrawtransaction batch anchor");
    let funded: Value = serde_json::from_str(&funded_s).unwrap();
    let funded_hex = funded["hex"].as_str().unwrap();
    let signed_s = node
        .cli_raw(&["signrawtransactionwithwallet", funded_hex])
        .expect("signrawtransactionwithwallet batch anchor");
    let signed: Value = serde_json::from_str(&signed_s).unwrap();
    assert_eq!(signed["complete"].as_bool(), Some(true));
    let signed_hex = signed["hex"].as_str().unwrap();
    let txid = node
        .cli_raw(&["sendrawtransaction", signed_hex])
        .expect("sendrawtransaction batch anchor");
    node.mine_blocks(1, miner_addr)
        .expect("mine batch anchor block");
    let confirm_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let tx_info_s = node
        .cli_raw(&["getrawtransaction", &txid, "true"])
        .expect("getrawtransaction batch anchor");
    let tx_info: Value = serde_json::from_str(&tx_info_s).unwrap();
    let vbytes = tx_info["vsize"].as_u64().unwrap_or(0);
    // Verify the OP_RETURN payload is present verbatim on-chain
    let raw_hex_onchain = tx_info["hex"].as_str().unwrap_or("");
    assert!(
        raw_hex_onchain.contains(&data_hex),
        "anchored OP_RETURN digest missing from mined regtest tx {txid}"
    );
    (txid, vbytes, confirm_ms)
}

#[derive(Clone)]
struct PreparedIndependent {
    _case: SyntheticContractCase,
    item: ActiveSettlementItem,
    sign_ack_ms: f64,
    cosign_ms: f64,
    oracle_attest_ms: f64,
    funding_txid: String,
    funding_vout: u32,
}

#[derive(Clone)]
struct PreparedSequentialStep {
    _seq_num: u64,
    _price_usd: u64,
    item: ActiveSettlementItem,
    sign_ack_ms: f64,
    _cosign_ms: f64,
    _oracle_attest_ms: f64,
}

fn build_bundle(
    batch_id: &str,
    topology: BatchTopology,
    capacity_k: usize,
    active_items: &[ActiveSettlementItem],
    vk_sha256: &str,
    strict_interactive: bool,
) -> WhirBatch01BundleV1 {
    assert!(active_items.len() >= 1 && active_items.len() <= capacity_k);
    let vk_pin = sha256(vk_sha256.as_bytes());
    let pinned_active: Vec<ActiveSettlementItem> = active_items
        .iter()
        .cloned()
        .map(|mut it| {
            if it.bitcoin_evidence.is_none() {
                it.statement.verifier_config_id = vk_pin;
            }
            it
        })
        .collect();
    let pad_count = capacity_k - pinned_active.len();
    let pad_stmt = canonical_inactive_pad_statement(vk_sha256);
    let padding_statements = vec![pad_stmt; pad_count];
    WhirBatch01BundleV1 {
        schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
        batch_id: batch_id.to_owned(),
        topology,
        capacity_k,
        active_count: pinned_active.len(),
        active_items: pinned_active,
        padding_statements,
        whir_envelope_hex: None,
        expected_vk_sha256: vk_sha256.to_owned(),
        strict_interactive_soundness: strict_interactive,
        l1_batch_anchor_txid: None,
    }
}

/// Run a single Stage 1 or Stage 2 batch/parallel arm with strict memory isolation:
/// prover workers run and are shut down completely BEFORE spawning warm/cold verifiers
/// so large capacities (`K = 15, 16`) never overlap prover + verifier RAM simultaneously.
#[allow(clippy::too_many_arguments)]
fn run_isolated_arm(
    arm_id: &str,
    topology: BatchTopology,
    work_dir: &Path,
    worker_bin: &Path,
    verifier_bin: &Path,
    batches_items: &[Vec<ActiveSettlementItem>],
    sign_acks_per_batch_ms: &[f64],
    capacity_k: usize,
    num_workers: usize,
    threads_per_worker: usize,
    profile: &str,
    strict_interactive: bool,
) -> (Value, PathBuf, Vec<PathBuf>) {
    let arm_dir = work_dir.join(arm_id);
    fs::create_dir_all(&arm_dir).unwrap();
    let vk_path = arm_dir.join(format!("k{capacity_k}.vk.bin"));

    // 1. Spawn W prover workers (cold setup)
    let t_setup = Instant::now();
    let mut workers: Vec<WorkerHandle> = thread::scope(|s| {
        let mut hs = Vec::new();
        for w in 0..num_workers {
            let wid = format!("{arm_id}_w{w}");
            let vkp = if w == 0 { Some(vk_path.as_path()) } else { None };
            hs.push(s.spawn(move || {
                WorkerHandle::spawn(worker_bin, &wid, profile, capacity_k, vkp, threads_per_worker)
            }));
        }
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let pool_cold_setup_wall_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
    let vk_sha = workers[0].vk_sha256();
    let worker_ready_meta = workers[0].ready.clone();
    for w in &workers {
        assert_eq!(w.vk_sha256(), vk_sha, "worker VK SHA-256 mismatch in {arm_id}");
    }

    // 2. Write unsigned input bundles pinned to exact vk_sha
    let mut task_paths = Vec::with_capacity(batches_items.len());
    for (b_idx, b_items) in batches_items.iter().enumerate() {
        let in_p = arm_dir.join(format!("in_b{b_idx}.json"));
        let out_p = arm_dir.join(format!("out_b{b_idx}.json"));
        let b = build_bundle(
            &format!("{arm_id}_b{b_idx}"),
            topology,
            capacity_k,
            b_items,
            &vk_sha,
            strict_interactive,
        );
        fs::write(&in_p, serde_json::to_string(&b).unwrap()).unwrap();
        task_paths.push((b_idx, in_p, out_p, b_items.len()));
    }

    // 3. Execute proving across num_workers parallel OS workers (work-stealing queue)
    let queue = Mutex::new(0usize);
    let results: Mutex<Vec<(usize, Value, f64, usize)>> = Mutex::new(Vec::new());
    let t_prove_all = Instant::now();
    thread::scope(|s| {
        for worker in &mut workers {
            let q_ref = &queue;
            let res_ref = &results;
            let tp_ref = &task_paths;
            s.spawn(move || loop {
                let next_idx = {
                    let mut g = q_ref.lock().unwrap();
                    if *g >= tp_ref.len() {
                        break;
                    }
                    let i = *g;
                    *g += 1;
                    i
                };
                let (b_idx, ref in_p, ref out_p, active_m) = tp_ref[next_idx];
                let (done, rt_ms) =
                    worker.prove_task(&format!("{arm_id}_b{b_idx}"), in_p, out_p);
                res_ref.lock().unwrap().push((b_idx, done, rt_ms, active_m));
            });
        }
    });
    let total_prove_wall_ms = t_prove_all.elapsed().as_secs_f64() * 1000.0;

    // 4. Query peak RSS out-of-band ONCE per worker and shut down ALL prover workers BEFORE verification!
    let mut worker_peak_rss = Vec::with_capacity(workers.len());
    for w in &mut workers {
        worker_peak_rss.push(w.query_peak_rss_mib());
    }
    let prover_sum_peak_rss_mib: f64 = worker_peak_rss.iter().sum();
    let prover_max_worker_rss_mib: f64 = worker_peak_rss.iter().copied().fold(0.0, f64::max);
    for w in workers {
        w.shutdown();
    }

    let mut done_rows = results.into_inner().unwrap();
    done_rows.sort_by_key(|r| r.0);

    // 5. Cold verify first batch in a fresh isolated OS process
    let first_out_path = &task_paths[0].2;
    let (cold_rc, cold_val, cold_verify_wall_ms) =
        run_cold_verifier(verifier_bin, first_out_path, &vk_path, None);
    assert_eq!(
        cold_rc, 0,
        "cold verification failed for {arm_id}: {cold_val}"
    );
    let cold_verify_vk_auth_ms = cold_val["report"]["stages_ms"]["vk_authenticate_ms"]
        .as_f64()
        .unwrap_or(0.0);
    let cold_verify_peak_rss_mib = cold_val["peak_rss_mib"].as_f64().unwrap_or(0.0);

    // 6. Persistent warm verifier daemon over ALL proved batches
    let mut warm_v =
        WarmVerifierDaemon::spawn(verifier_bin, &vk_path, capacity_k, profile, strict_interactive);
    let warm_v_startup_ms = warm_v.ready["startup_total_ms"].as_f64().unwrap_or(0.0);
    let t_verify_all = Instant::now();
    let mut warm_ipc_ms = Vec::new();
    let mut warm_whir_ms = Vec::new();
    let mut warm_p1_ms = Vec::new();
    let mut warm_p2_ms = Vec::new();
    let mut warm_p3_ms = Vec::new();
    let mut final_roots: Vec<String> = Vec::new();
    for (b_idx, _, out_p, expected_m) in &task_paths {
        let (vresp, ipc_ms) = warm_v.verify(&format!("{arm_id}_v{b_idx}"), out_p);
        assert_eq!(
            vresp["report"]["exit_code"].as_i64(),
            Some(0),
            "warm verify failed on {arm_id}_b{b_idx}: {vresp}"
        );
        assert_eq!(
            vresp["report"]["applied_settlements"].as_u64(),
            Some(*expected_m as u64),
            "applied_settlements mismatch on {arm_id}_b{b_idx}"
        );
        warm_ipc_ms.push(ipc_ms);
        warm_whir_ms.push(
            vresp["report"]["stages_ms"]["whir_verify_ms"]
                .as_f64()
                .unwrap_or(0.0),
        );
        warm_p1_ms.push(
            vresp["report"]["stages_ms"]["predicate1_state_ms"]
                .as_f64()
                .unwrap_or(0.0),
        );
        warm_p2_ms.push(
            vresp["report"]["stages_ms"]["predicate2_auth_ms"]
                .as_f64()
                .unwrap_or(0.0),
        );
        warm_p3_ms.push(
            vresp["report"]["stages_ms"]["predicate3_oracle_ms"]
                .as_f64()
                .unwrap_or(0.0),
        );
        if let Some(r) = vresp["report"]["final_state_root_hex"].as_str() {
            final_roots.push(r.to_owned());
        }
    }
    let total_warm_verify_wall_ms = t_verify_all.elapsed().as_secs_f64() * 1000.0;
    let warm_verifier_peak_rss_mib = warm_v.query_peak_rss_mib();
    warm_v.shutdown();

    // 7. Aggregate full-batch (m == capacity_k) vs all-batch timing distributions
    let mut full_wit_ms = Vec::new();
    let mut full_prove_ms = Vec::new();
    let mut full_rt_ms = Vec::new();
    let mut full_warm_v_ms = Vec::new();
    let mut full_whir_v_ms = Vec::new();
    let mut full_finality_ms = Vec::new();
    let mut full_sign_ms = Vec::new();

    let mut total_active_settlements = 0usize;
    let mut total_envelope_bytes = 0usize;
    let mut total_proof_bytes = 0usize;
    let mut single_envelope_bytes = 0usize;
    let mut single_proof_bytes = 0usize;

    for (idx, (_, done, rt_ms, active_m)) in done_rows.iter().enumerate() {
        let env_b = done["envelope_bytes"].as_u64().unwrap() as usize;
        let prf_b = done["proof_bytes"].as_u64().unwrap() as usize;
        single_envelope_bytes = env_b;
        single_proof_bytes = prf_b;
        total_active_settlements += *active_m;
        total_envelope_bytes += env_b;
        total_proof_bytes += prf_b;

        let sign_ms = sign_acks_per_batch_ms[idx];
        let wit_ms = done["witness_build_ms"].as_f64().unwrap();
        let prv_ms = done["whir_prove_ms"].as_f64().unwrap();
        let wv_ms = warm_ipc_ms[idx];
        let wwhir_ms = warm_whir_ms[idx];
        let zero_wait_fin = sign_ms + *rt_ms + wv_ms;

        if *active_m == capacity_k {
            full_sign_ms.push(sign_ms);
            full_wit_ms.push(wit_ms);
            full_prove_ms.push(prv_ms);
            full_rt_ms.push(*rt_ms);
            full_warm_v_ms.push(wv_ms);
            full_whir_v_ms.push(wwhir_ms);
            full_finality_ms.push(zero_wait_fin);
        }
    }

    let wit_sum = LatencySummary::from_samples(&full_wit_ms);
    let prv_sum = LatencySummary::from_samples(&full_prove_ms);
    let rt_sum = LatencySummary::from_samples(&full_rt_ms);
    let wv_sum = LatencySummary::from_samples(&full_warm_v_ms);
    let wwhir_sum = LatencySummary::from_samples(&full_whir_v_ms);
    let fin_sum = LatencySummary::from_samples(&full_finality_ms);
    let sign_sum = LatencySummary::from_samples(&full_sign_ms);

    let full_whir_bytes_per_settlement = single_envelope_bytes as f64 / capacity_k as f64;
    let full_total_bytes_per_settlement =
        full_whir_bytes_per_settlement + PQ_AUTH_BYTES_PER_SETTLEMENT as f64;
    let full_batch_steady_throughput_cps =
        (capacity_k as f64 * num_workers as f64) / (rt_sum.p50_ms / 1000.0);
    let measured_wall_throughput_cps =
        total_active_settlements as f64 / (total_prove_wall_ms / 1000.0);
    let measured_verified_throughput_cps = total_active_settlements as f64
        / ((total_prove_wall_ms + total_warm_verify_wall_ms) / 1000.0);

    let dom = &worker_ready_meta["domain_profile"];
    eprintln!(
        "    {:18} | K={:2} P={:1}x{:2}T | cons={:7} (waste={:5.2}%, spark=2^{:2}) | prove_p50={:7.1}ms p95={:7.1}ms | warm_v={:5.1}ms | fin_p50={:7.1}ms | {:.1} KB/s | {:.3} c/s | RSS={:.0}+{:.0}MiB",
        arm_id,
        capacity_k,
        num_workers,
        threads_per_worker,
        dom["constraints"].as_u64().unwrap_or(0),
        dom["constraint_padding_waste_pct"].as_f64().unwrap_or(0.0),
        dom["spark_value_domain_size"]
            .as_u64()
            .unwrap_or(1)
            .trailing_zeros(),
        prv_sum.p50_ms,
        prv_sum.p95_ms,
        wv_sum.p50_ms,
        fin_sum.p50_ms,
        full_whir_bytes_per_settlement / 1024.0,
        measured_verified_throughput_cps,
        prover_sum_peak_rss_mib,
        warm_verifier_peak_rss_mib,
    );

    let out_paths: Vec<PathBuf> = task_paths.into_iter().map(|t| t.2).collect();
    let summary = json!({
        "arm_id": arm_id,
        "classification": "ACTUAL_LOCAL_EXECUTION",
        "topology": topology.as_str(),
        "profile": profile,
        "capacity_k": capacity_k,
        "parallel_workers_p": num_workers,
        "threads_per_worker": threads_per_worker,
        "batches_executed": batches_items.len(),
        "full_batches_for_stats": full_prove_ms.len(),
        "total_active_settlements": total_active_settlements,
        "domain_profile": dom,
        "vk_sha256": vk_sha,
        "vk_bytes": worker_ready_meta["vk_bytes"],
        "cold_setup_single_worker_ms": worker_ready_meta["setup_ms"],
        "cold_setup_pool_wall_ms": pool_cold_setup_wall_ms,
        "warm_verifier_startup_ms": warm_v_startup_ms,
        "soundness_gate_passed": worker_ready_meta["soundness_gate_passed"],
        "layer1_interactive_bits": worker_ready_meta["layer1_interactive_bits"],
        "layer2_rom_pow_bits": worker_ready_meta["layer2_rom_pow_bits"],
        "layer3_quantum_bht_bits": worker_ready_meta["layer3_quantum_bht_bits"],
        "sign_ack_ms": sign_sum,
        "witness_ms": wit_sum,
        "whir_prove_ms": prv_sum,
        "worker_roundtrip_ms": rt_sum,
        "warm_verify_ipc_ms": wv_sum,
        "warm_verify_whir_only_ms": wwhir_sum,
        "warm_verify_p1_state_mean_ms": LatencySummary::from_samples(&warm_p1_ms).mean_ms,
        "warm_verify_p2_auth_mean_ms": LatencySummary::from_samples(&warm_p2_ms).mean_ms,
        "warm_verify_p3_oracle_mean_ms": LatencySummary::from_samples(&warm_p3_ms).mean_ms,
        "cold_verify_wall_ms": cold_verify_wall_ms,
        "cold_verify_vk_auth_ms": cold_verify_vk_auth_ms,
        "zero_wait_finality_ms": fin_sum,
        "proof_bytes_per_batch": single_proof_bytes,
        "envelope_bytes_per_batch": single_envelope_bytes,
        "total_envelope_bytes_run": total_envelope_bytes,
        "total_proof_bytes_run": total_proof_bytes,
        "whir_bytes_per_settlement_full": full_whir_bytes_per_settlement,
        "pq_auth_bytes_per_settlement": PQ_AUTH_BYTES_PER_SETTLEMENT,
        "total_bytes_per_settlement_full": full_total_bytes_per_settlement,
        "total_prove_wall_ms": total_prove_wall_ms,
        "total_warm_verify_wall_ms": total_warm_verify_wall_ms,
        "measured_prove_throughput_cps": measured_wall_throughput_cps,
        "measured_verified_throughput_cps": measured_verified_throughput_cps,
        "steady_state_full_batch_cps": full_batch_steady_throughput_cps,
        "prover_sum_peak_rss_mib": prover_sum_peak_rss_mib,
        "prover_max_worker_rss_mib": prover_max_worker_rss_mib,
        "warm_verifier_peak_rss_mib": warm_verifier_peak_rss_mib,
        "cold_verifier_peak_rss_mib": cold_verify_peak_rss_mib,
        "gpu_vram_mib": 0.0,
        "last_batch_final_state_root_hex": final_roots.last().cloned(),
        "raw_batch_prove_ms": full_prove_ms,
        "raw_batch_roundtrip_ms": full_rt_ms,
        "raw_batch_warm_verify_ms": full_warm_v_ms,
        "raw_batch_finality_ms": full_finality_ms,
    });
    (summary, vk_path, out_paths)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bitcoind_path = PathBuf::from(flag_opt(&args, "--bitcoind").expect("Missing --bitcoind"));
    let worker_bin = PathBuf::from(flag_opt(&args, "--worker-bin").expect("Missing --worker-bin"));
    let verifier_bin =
        PathBuf::from(flag_opt(&args, "--verifier-bin").expect("Missing --verifier-bin"));
    let out_dir = PathBuf::from(flag_opt(&args, "--out-dir").expect("Missing --out-dir"));
    let work_dir = env::temp_dir().join(format!("shz-batch01-work-{}", std::process::id()));
    fs::create_dir_all(&out_dir).expect("create out_dir");
    fs::create_dir_all(&work_dir).expect("create work_dir");

    let t_total = Instant::now();
    let profile = "r1_f6_4_p16";

    // =========================================================================
    // STAGE 0: Exact R1CS + SPARK Domain Staircase (K = 1..=16)
    // =========================================================================
    eprintln!("[0/5] Stage 0: Inspecting exact R1CS + SPARK domain staircase for K = 1..=16...");
    let mut domain_staircase: Vec<CapacityDomainProfile> = Vec::with_capacity(16);
    for k in 1usize..=16 {
        let prof = inspect_capacity_domain(k).expect("inspect_capacity_domain");
        eprintln!(
            "    K={:2} | cons={:7} | padded={:7} (2^{:2}) | waste={:5.2}% | nnz={:8} | spark_val_dom={:8} (2^{:2})",
            prof.capacity_k,
            prof.constraints,
            prof.padded_constraints,
            prof.padded_constraints.trailing_zeros(),
            prof.constraint_padding_waste_pct,
            prof.nonzeros,
            prof.spark_value_domain_size,
            prof.spark_value_domain_size.trailing_zeros(),
        );
        domain_staircase.push(prof);
    }

    // Write batch01_domain_staircase.csv
    {
        let mut csv = String::from(
            "capacity_k,constraints,padded_constraints,padded_log2,overhang_over_prev_pow2,constraint_padding_waste_pct,variables,nonzeros,spark_value_domain_size,spark_val_log2,spark_row_memory_size,spark_col_memory_size\n",
        );
        for d in &domain_staircase {
            csv.push_str(&format!(
                "{},{},{},{},{},{:.4},{},{},{},{},{},{}\n",
                d.capacity_k,
                d.constraints,
                d.padded_constraints,
                d.padded_constraints.trailing_zeros(),
                d.overhang_over_prev_pow2,
                d.constraint_padding_waste_pct,
                d.variables,
                d.nonzeros,
                d.spark_value_domain_size,
                d.spark_value_domain_size.trailing_zeros(),
                d.spark_row_memory_size,
                d.spark_col_memory_size
            ));
        }
        fs::write(out_dir.join("batch01_domain_staircase.csv"), csv).unwrap();
    }

    // =========================================================================
    // PREPARE ISOLATED BITCOIN CORE v31.1.0 REGTEST & BOTH WORKLOAD TOPOLOGIES
    // =========================================================================
    eprintln!("[1/5] Booting isolated Bitcoin Core 31.1 regtest & preparing Topology A (16 Independent Channels) + Topology B (16 Sequential Single-Channel Steps)...");
    let node = IsolatedCoreRegtest::spawn(&bitcoind_path).expect("spawn bitcoind regtest");
    node.cli_raw(&["createwallet", "miner"]).unwrap();
    let miner_addr = node.cli_raw(&["getnewaddress"]).unwrap();
    node.mine_blocks(120, &miner_addr).unwrap();
    let core_version = node.core_version.clone();

    let active_suite = PqSuite::MlDsa44;
    let long_pq = PqKeypair::generate_seeded(active_suite, [0x71; 32]).unwrap();
    let short_pq = PqKeypair::generate_seeded(active_suite, [0x72; 32]).unwrap();
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, active_suite, 3, 5, 29)
            .unwrap();

    let long_ecdsa_sk = [0xA1u8; 32];
    let short_ecdsa_sk = [0xA2u8; 32];
    let asserter_sk = [0xA3u8; 32];
    let challenger_sk = [0xA4u8; 32];
    let (long_payout_spk, _) = p2wsh_single_key_spk(&[0xB1; 32]);
    let (short_payout_spk, _) = p2wsh_single_key_spk(&[0xB2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xB3; 32]);
    let funding_ws = funding_2of2_p2wsh_script(
        &compressed_pubkey33(&long_ecdsa_sk),
        &compressed_pubkey33(&short_ecdsa_sk),
    );
    let funding_spk = p2wsh_script_pubkey(&funding_ws);

    // --- Topology A: 16 distinct independent channels (CH01..CH16) ---
    let cases16 = fixed_sixteen_independent_channels();
    let mut indep16: Vec<PreparedIndependent> = Vec::with_capacity(16);
    for (idx, case) in cases16.iter().enumerate() {
        let spec = case.spec();
        let funded_sats = spec.total_collateral_sats();
        let (funding_txid, funding_vout) = node.fund_raw_script(&funding_spk, funded_sats).unwrap();
        node.mine_blocks(1, &miner_addr).unwrap();
        let funding_op = BtcOutPoint {
            txid: display_txid_bytes(&funding_txid).unwrap(),
            vout: funding_vout,
        };
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            1,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-BATCH01-IND-{}", case.case_id),
            1_800_500_000 + (idx as u64) * 900,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .unwrap();
        let (auth, auth_m) =
            cosign_settlement_intent(&intent, &long_pq, &short_pq, None, [0x40 + idx as u8; 32])
                .unwrap();
        let (oracle_att, oracle_ms) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-batch01-ind-{}", case.case_id).as_bytes()),
            )
            .unwrap();
        let alloc = compute_net_payout_allocation(
            &spec,
            case.settlement_price_usd,
            case.fee_sats,
            case.anchor_sats,
        )
        .unwrap();
        let cid = intent.contract_id();
        let old_state = derive_initial_state_root(&cid, funded_sats);
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            intent.sequence_num,
            case.settlement_price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            case.fee_sats,
            case.anchor_sats,
        );
        let old_null = derive_initial_nullifier_root(&intent.genesis_hash);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, intent.sequence_num);
        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            case.anchor_sats,
            &intent.anchor_spk_sha256,
            case.fee_sats,
            case.dispute_csv_blocks,
        );
        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: intent.epoch,
            old_seq: 0,
            new_seq: 1,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: funding_op,
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: case.settlement_price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: case.anchor_sats,
            fee_sats: case.fee_sats,
            max_fee_sats: case.max_fee_sats,
            dispute_csv_blocks: case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"pending"),
            oracle_policy_id: pq_quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };
        indep16.push(PreparedIndependent {
            _case: case.clone(),
            item: ActiveSettlementItem {
                case_id: case.case_id.to_owned(),
                intent,
                statement: stmt,
                auth_evidence: Some(auth),
                oracle_policy: pq_quorum.policy.clone(),
                oracle_attestation: Some(oracle_att),
                conflicting_oracle_observations: vec![],
                bitcoin_evidence: None,
            },
            sign_ack_ms: auth_m.total_cosign_ms + oracle_ms,
            cosign_ms: auth_m.total_cosign_ms,
            oracle_attest_ms: oracle_ms,
            funding_txid,
            funding_vout,
        });
    }

    let ind_sign_all: Vec<f64> = indep16.iter().map(|x| x.sign_ack_ms).collect();
    let ind_cosign_all: Vec<f64> = indep16.iter().map(|x| x.cosign_ms).collect();
    let ind_oracle_all: Vec<f64> = indep16.iter().map(|x| x.oracle_attest_ms).collect();
    let ind_sign_summary = LatencySummary::from_samples(&ind_sign_all);

    // --- Topology B: 16 causally chained sequential updates within ONE single channel CH_SEQ_01 (seq 0 -> 16) ---
    let seq_base_case = cases16[0].clone(); // $1,000 10x/10x @ 100k entry
    let seq_spec = seq_base_case.spec();
    let seq_funded_sats = seq_spec.total_collateral_sats();
    let (seq_funding_txid, seq_funding_vout) =
        node.fund_raw_script(&funding_spk, seq_funded_sats).unwrap();
    node.mine_blocks(1, &miner_addr).unwrap();
    let seq_funding_op = BtcOutPoint {
        txid: display_txid_bytes(&seq_funding_txid).unwrap(),
        vout: seq_funding_vout,
    };

    let mut seq16: Vec<PreparedSequentialStep> = Vec::with_capacity(16);
    let mut running_state_root: Option<[u8; 32]> = None;
    let mut running_nullifier_root: Option<[u8; 32]> = None;
    for (idx, &price_usd) in SEQUENTIAL_CHANNEL_PRICES_16.iter().enumerate() {
        let new_seq = (idx + 1) as u64;
        let old_seq = idx as u64;
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            new_seq,
            seq_funding_op.clone(),
            &seq_spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-BATCH01-SEQ-CH01-STEP-{new_seq:02}"),
            1_800_600_000 + new_seq * 60,
            seq_base_case.max_fee_sats,
            seq_base_case.anchor_sats,
            seq_base_case.dispute_csv_blocks,
            600,
        )
        .unwrap();
        let (auth, auth_m) =
            cosign_settlement_intent(&intent, &long_pq, &short_pq, None, [0x80 + idx as u8; 32])
                .unwrap();
        let (oracle_att, oracle_ms) = pq_quorum
            .attest_price(
                &[1, 2, 4],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                price_usd,
                sha256(format!("vwap-batch01-seq-step-{new_seq}").as_bytes()),
            )
            .unwrap();
        let alloc = compute_net_payout_allocation(
            &seq_spec,
            price_usd,
            seq_base_case.fee_sats,
            seq_base_case.anchor_sats,
        )
        .unwrap();
        let cid = intent.contract_id();
        let old_state = running_state_root
            .unwrap_or_else(|| derive_initial_state_root(&cid, seq_funded_sats));
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            new_seq,
            price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            seq_base_case.fee_sats,
            seq_base_case.anchor_sats,
        );
        let old_null = running_nullifier_root
            .unwrap_or_else(|| derive_initial_nullifier_root(&intent.genesis_hash));
        let new_null = derive_next_nullifier_root(&old_null, &seq_funding_op, new_seq);
        running_state_root = Some(new_state);
        running_nullifier_root = Some(new_null);

        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &seq_funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            seq_base_case.anchor_sats,
            &intent.anchor_spk_sha256,
            seq_base_case.fee_sats,
            seq_base_case.dispute_csv_blocks,
        );
        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: intent.epoch,
            old_seq,
            new_seq,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: seq_funding_op.clone(),
            funded_sats: seq_funded_sats,
            usd_notional: seq_spec.usd_notional,
            entry_price_usd: seq_spec.entry_price_usd,
            long_margin_sats: seq_spec.long_margin_sats,
            short_margin_sats: seq_spec.short_margin_sats,
            settlement_price_usd: price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: seq_base_case.anchor_sats,
            fee_sats: seq_base_case.fee_sats,
            max_fee_sats: seq_base_case.max_fee_sats,
            dispute_csv_blocks: seq_base_case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"pending"),
            oracle_policy_id: pq_quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };
        seq16.push(PreparedSequentialStep {
            _seq_num: new_seq,
            _price_usd: price_usd,
            item: ActiveSettlementItem {
                case_id: format!("CH_SEQ_01_S{new_seq:02}"),
                intent,
                statement: stmt,
                auth_evidence: Some(auth),
                oracle_policy: pq_quorum.policy.clone(),
                oracle_attestation: Some(oracle_att),
                conflicting_oracle_observations: vec![],
                bitcoin_evidence: None,
            },
            sign_ack_ms: auth_m.total_cosign_ms + oracle_ms,
            _cosign_ms: auth_m.total_cosign_ms,
            _oracle_attest_ms: oracle_ms,
        });
    }
    let expected_seq16_final_root_hex = hex::encode(running_state_root.unwrap());
    eprintln!(
        "    Prepared CH01..CH16 (sign+oracle p50={:.2}ms) & CH_SEQ_01 seq 0->16 (target root={}...)",
        ind_sign_summary.p50_ms,
        &expected_seq16_final_root_hex[..16]
    );

    // =========================================================================
    // STAGE 1: Topology A — Independent Channels (P=1/2/4 & K=1/2/3/4/7/8/15/16)
    // =========================================================================
    eprintln!("[2/5] Stage 1: Independent Channels sweep (P=1/2/4 & K=1,2,3,4,7,8,15,16 @ r1_f6_4_p16, CPU-only)...");
    let s1_dir = work_dir.join("stage1_indep");
    fs::create_dir_all(&s1_dir).unwrap();

    let ind_items: Vec<ActiveSettlementItem> = indep16.iter().map(|x| x.item.clone()).collect();
    let ind_signs: Vec<f64> = indep16.iter().map(|x| x.sign_ack_ms).collect();

    let make_chunks = |k: usize, passes: usize| -> (Vec<Vec<ActiveSettlementItem>>, Vec<f64>) {
        let mut batches = Vec::new();
        let mut signs = Vec::new();
        for pass in 0..passes {
            if k == 3 {
                // 5 full batches (CH01..CH15) + 1 padded tail (CH16)
                for chunk in 0..5 {
                    let s = chunk * 3;
                    batches.push(ind_items[s..s + 3].to_vec());
                    // Independent channels sign in parallel -> batch sign ack is max of constituent items
                    signs.push(ind_signs[s..s + 3].iter().copied().fold(0.0, f64::max));
                }
                batches.push(vec![ind_items[15].clone()]);
                signs.push(ind_signs[15]);
            } else if k == 7 {
                // 2 full batches per pass covering all 16 channels (0..7, 7..14 on pass 0; 2..9, 9..16 on pass 1)
                let ranges: [(usize, usize); 2] = if pass == 0 {
                    [(0, 7), (7, 14)]
                } else {
                    [(2, 9), (9, 16)]
                };
                for (a, b) in ranges {
                    batches.push(ind_items[a..b].to_vec());
                    signs.push(ind_signs[a..b].iter().copied().fold(0.0, f64::max));
                }
            } else if k == 15 {
                let (a, b) = if pass == 0 { (0, 15) } else { (1, 16) };
                batches.push(ind_items[a..b].to_vec());
                signs.push(ind_signs[a..b].iter().copied().fold(0.0, f64::max));
            } else {
                assert_eq!(16 % k, 0);
                for chunk in 0..(16 / k) {
                    let s = chunk * k;
                    batches.push(ind_items[s..s + k].to_vec());
                    signs.push(ind_signs[s..s + k].iter().copied().fold(0.0, f64::max));
                }
            }
        }
        (batches, signs)
    };

    let stage1_specs: Vec<(&str, usize, usize, usize, usize)> = vec![
        // (arm_id, capacity_k, num_workers_p, threads_per_worker, passes)
        ("IND_K1_P1_10T", 1, 1, 10, 1),
        ("IND_K1_P1_16T", 1, 1, 16, 1),
        ("IND_K1_P2_8T", 1, 2, 8, 1),
        ("IND_K1_P4_4T", 1, 4, 4, 1),
        ("IND_K2_S1_16T", 2, 1, 16, 1),
        ("IND_K3_S1_16T", 3, 1, 16, 1),
        ("IND_K4_S1_16T", 4, 1, 16, 1),
        ("IND_K7_S1_16T", 7, 1, 16, 2),
        ("IND_K8_S1_16T", 8, 1, 16, 2),
        ("IND_K15_S1_16T", 15, 1, 16, 2),
        ("IND_K16_S1_16T", 16, 1, 16, 2),
    ];

    let mut stage1_arms: Vec<Value> = Vec::new();
    let mut stage1_memory_guarded: Vec<Value> = Vec::new();
    let mut k4_sample_bundle_path = PathBuf::new();
    let mut k4_vk_path = PathBuf::new();
    let mut k1_vk_path = PathBuf::new();
    let mut k2_vk_path = PathBuf::new();
    let mut k3_vk_path = PathBuf::new();
    let mut k8_vk_path = PathBuf::new();

    for &(arm_id, cap_k, p_workers, threads, passes) in &stage1_specs {
        if let Err(reason) = check_capacity_commit_safety(cap_k) {
            eprintln!("    [COMMIT GUARD] Skipping live execution of {arm_id} (K={cap_k}): {reason}");
            stage1_memory_guarded.push(json!({
                "arm_id": arm_id,
                "capacity_k": cap_k,
                "classification": "HOST_COMMIT_GUARD_SKIPPED_DOMAIN_MEASURED",
                "domain_profile": domain_staircase[cap_k - 1],
                "reason": reason,
            }));
            continue;
        }
        let (batches, signs) = make_chunks(cap_k, passes);
        let (summary, vkp, out_ps) = run_isolated_arm(
            arm_id,
            BatchTopology::IndependentChannels,
            &s1_dir,
            &worker_bin,
            &verifier_bin,
            &batches,
            &signs,
            cap_k,
            p_workers,
            threads,
            profile,
            true,
        );
        match arm_id {
            "IND_K1_P1_10T" => k1_vk_path = vkp,
            "IND_K2_S1_16T" => k2_vk_path = vkp,
            "IND_K3_S1_16T" => k3_vk_path = vkp,
            "IND_K4_S1_16T" => {
                k4_vk_path = vkp;
                k4_sample_bundle_path = out_ps[0].clone();
            }
            "IND_K8_S1_16T" => k8_vk_path = vkp,
            _ => {}
        }
        stage1_arms.push(summary);
    }

    // Compute exact Bandwidth (whir_bytes_per_settlement_full) vs Finality (zero_wait_finality_ms.p50 & p95) Pareto Frontier!
    let mut pareto_rows: Vec<Value> = Vec::new();
    for (i, arm) in stage1_arms.iter().enumerate() {
        let bw_i = arm["whir_bytes_per_settlement_full"].as_f64().unwrap();
        let fin50_i = arm["zero_wait_finality_ms"]["p50_ms"].as_f64().unwrap();
        let fin95_i = arm["zero_wait_finality_ms"]["p95_ms"].as_f64().unwrap();

        let mut dom_p50_by: Vec<String> = Vec::new();
        let mut dom_p95_by: Vec<String> = Vec::new();
        for (j, other) in stage1_arms.iter().enumerate() {
            if i == j {
                continue;
            }
            let bw_j = other["whir_bytes_per_settlement_full"].as_f64().unwrap();
            let fin50_j = other["zero_wait_finality_ms"]["p50_ms"].as_f64().unwrap();
            let fin95_j = other["zero_wait_finality_ms"]["p95_ms"].as_f64().unwrap();
            if bw_j <= bw_i && fin50_j <= fin50_i && (bw_j < bw_i || fin50_j < fin50_i) {
                dom_p50_by.push(other["arm_id"].as_str().unwrap().to_owned());
            }
            if bw_j <= bw_i && fin95_j <= fin95_i && (bw_j < bw_i || fin95_j < fin95_i) {
                dom_p95_by.push(other["arm_id"].as_str().unwrap().to_owned());
            }
        }
        pareto_rows.push(json!({
            "arm_id": arm["arm_id"],
            "capacity_k": arm["capacity_k"],
            "parallel_workers_p": arm["parallel_workers_p"],
            "threads_per_worker": arm["threads_per_worker"],
            "padded_constraints": arm["domain_profile"]["padded_constraints"],
            "constraint_padding_waste_pct": arm["domain_profile"]["constraint_padding_waste_pct"],
            "spark_value_domain_size": arm["domain_profile"]["spark_value_domain_size"],
            "whir_bytes_per_settlement": bw_i,
            "total_bytes_per_settlement": arm["total_bytes_per_settlement_full"],
            "prove_p50_ms": arm["whir_prove_ms"]["p50_ms"],
            "prove_p95_ms": arm["whir_prove_ms"]["p95_ms"],
            "warm_verify_p50_ms": arm["warm_verify_ipc_ms"]["p50_ms"],
            "cold_verify_wall_ms": arm["cold_verify_wall_ms"],
            "cold_setup_single_worker_ms": arm["cold_setup_single_worker_ms"],
            "finality_p50_ms": fin50_i,
            "finality_p95_ms": fin95_i,
            "measured_verified_throughput_cps": arm["measured_verified_throughput_cps"],
            "prover_sum_peak_rss_mib": arm["prover_sum_peak_rss_mib"],
            "warm_verifier_peak_rss_mib": arm["warm_verifier_peak_rss_mib"],
            "is_pareto_optimal_bw_vs_p50": dom_p50_by.is_empty(),
            "is_pareto_optimal_bw_vs_p95": dom_p95_by.is_empty(),
            "dominated_p50_by": dom_p50_by,
            "dominated_p95_by": dom_p95_by,
        }));
    }

    // Export batch01_pareto_frontier.csv
    {
        let mut csv = String::from(
            "arm_id,capacity_k,parallel_p,threads_per_worker,padded_constraints,constraint_padding_waste_pct,spark_val_dom,whir_bytes_per_settlement,total_bytes_per_settlement,prove_p50_ms,prove_p95_ms,warm_verify_p50_ms,cold_verify_wall_ms,cold_setup_ms,finality_p50_ms,finality_p95_ms,verified_throughput_cps,prover_peak_rss_mib,warm_verifier_rss_mib,pareto_bw_vs_p50,pareto_bw_vs_p95\n",
        );
        for r in &pareto_rows {
            csv.push_str(&format!(
                "{},{},{},{},{},{:.2},{},{:.1},{:.1},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.4},{:.1},{:.1},{},{}\n",
                r["arm_id"].as_str().unwrap(),
                r["capacity_k"].as_u64().unwrap(),
                r["parallel_workers_p"].as_u64().unwrap(),
                r["threads_per_worker"].as_u64().unwrap(),
                r["padded_constraints"].as_u64().unwrap(),
                r["constraint_padding_waste_pct"].as_f64().unwrap(),
                r["spark_value_domain_size"].as_u64().unwrap(),
                r["whir_bytes_per_settlement"].as_f64().unwrap(),
                r["total_bytes_per_settlement"].as_f64().unwrap(),
                r["prove_p50_ms"].as_f64().unwrap(),
                r["prove_p95_ms"].as_f64().unwrap(),
                r["warm_verify_p50_ms"].as_f64().unwrap(),
                r["cold_verify_wall_ms"].as_f64().unwrap(),
                r["cold_setup_single_worker_ms"].as_f64().unwrap(),
                r["finality_p50_ms"].as_f64().unwrap(),
                r["finality_p95_ms"].as_f64().unwrap(),
                r["measured_verified_throughput_cps"].as_f64().unwrap(),
                r["prover_sum_peak_rss_mib"].as_f64().unwrap(),
                r["warm_verifier_peak_rss_mib"].as_f64().unwrap(),
                r["is_pareto_optimal_bw_vs_p50"].as_bool().unwrap(),
                r["is_pareto_optimal_bw_vs_p95"].as_bool().unwrap(),
            ));
        }
        fs::write(out_dir.join("batch01_pareto_frontier.csv"), csv).unwrap();
    }

    // =========================================================================
    // STAGE 2: Topology B — Sequential Single-Channel (CH_SEQ_01, seq 0 -> 16)
    // =========================================================================
    eprintln!("[3/5] Stage 2: Sequential Single-Channel CH_SEQ_01 (seq 0 -> 16, strict causal root chaining)...");
    let s2_dir = work_dir.join("stage2_seq");
    fs::create_dir_all(&s2_dir).unwrap();
    let seq_items: Vec<ActiveSettlementItem> = seq16.iter().map(|x| x.item.clone()).collect();
    let seq_signs: Vec<f64> = seq16.iter().map(|x| x.sign_ack_ms).collect();

    let stage2_specs: Vec<(&str, usize, usize)> = vec![
        ("SEQ_K1_SERIAL_10T", 1, 10),
        ("SEQ_K2_16T", 2, 16),
        ("SEQ_K4_16T", 4, 16),
        ("SEQ_K8_16T", 8, 16),
        ("SEQ_K16_16T", 16, 16),
    ];

    let mut stage2_arms: Vec<Value> = Vec::new();
    let mut stage2_memory_guarded: Vec<Value> = Vec::new();
    let mut seq_k4_sample_bundle_path = PathBuf::new();
    let mut seq_k4_vk_path = PathBuf::new();
    for &(arm_id, cap_k, threads) in &stage2_specs {
        if let Err(reason) = check_capacity_commit_safety(cap_k) {
            eprintln!("    [COMMIT GUARD] Skipping live execution of {arm_id} (K={cap_k}): {reason}");
            stage2_memory_guarded.push(json!({
                "arm_id": arm_id,
                "capacity_k": cap_k,
                "classification": "HOST_COMMIT_GUARD_SKIPPED_DOMAIN_MEASURED",
                "domain_profile": domain_staircase[cap_k - 1],
                "reason": reason,
            }));
            continue;
        }
        let mut batches = Vec::new();
        let mut signs = Vec::new();
        for chunk in 0..(16 / cap_k) {
            let s = chunk * cap_k;
            batches.push(seq_items[s..s + cap_k].to_vec());
            // Sequential updates within ONE channel sign causally step-by-step -> sum of constituent sign_ack_ms
            signs.push(seq_signs[s..s + cap_k].iter().sum());
        }
        let (mut summary, vkp, out_ps) = run_isolated_arm(
            arm_id,
            BatchTopology::SequentialSingleChannel,
            &s2_dir,
            &worker_bin,
            &verifier_bin,
            &batches,
            &signs,
            cap_k,
            1, // Causal channel updates cannot parallelize across independent workers!
            threads,
            profile,
            true,
        );
        let got_final_root = summary["last_batch_final_state_root_hex"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            got_final_root, expected_seq16_final_root_hex,
            "Sequential final state_root invariance broken in {arm_id}!"
        );
        // L1 checkpoint amortization: 1 OP_RETURN checkpoint per batch instead of 1 per step!
        let l1_anchors_needed = 16 / cap_k;
        summary["l1_checkpoint_anchors_for_16_updates"] = json!(l1_anchors_needed);
        summary["l1_anchor_reduction_factor"] = json!(16.0 / l1_anchors_needed as f64);
        summary["final_state_root_matches_seq16_canonical"] = json!(true);
        if arm_id == "SEQ_K4_16T" {
            seq_k4_sample_bundle_path = out_ps[0].clone();
            seq_k4_vk_path = vkp;
        }
        stage2_arms.push(summary);
    }

    // =========================================================================
    // STAGE 3: Live Core 31.1 Regtest Adaptive Ladder & Fixed-Window Replay
    // =========================================================================
    eprintln!("[4/5] Stage 3: Live Bitcoin Core 31.1 regtest adaptive ladder replay (Topology A + B) & live fixed-window vs work-conserving burst...");
    let s3_dir = work_dir.join("stage3_live_replay");
    fs::create_dir_all(&s3_dir).unwrap();

    // Helper: execute a live 4-wave adaptive ladder replay (`m = 1, 2, 5, 8` -> rungs `K = 1, 2, 7 (pad=2), 8`, total 16 settlements)
    // with real 250 ms idle window sleeps on idle waves and 0 ms work-conserving flush on busy waves, live regtest OP_RETURN anchors,
    // and full independent cold-process replay verification!
    let run_live_ladder_replay = |replay_id: &str,
                                  topology: BatchTopology,
                                  items16: &[ActiveSettlementItem],
                                  signs16: &[f64]|
     -> (Value, PathBuf, PathBuf) {
        let rdir = s3_dir.join(replay_id);
        fs::create_dir_all(&rdir).unwrap();
        let waves: [(usize, usize, usize, bool, u64); 4] = [
            // (start_idx, active_m, chosen_rung_k, prover_was_idle, idle_window_ms)
            (0, 1, 1, true, 250),  // Wave 1: 1 arrival, idle wait 250ms -> dispatches K=1
            (1, 2, 2, true, 250),  // Wave 2: 2 arrivals within 250ms idle wait -> dispatches K=2
            (3, 5, 7, false, 0),   // Wave 3: 5 arrivals while prover busy -> work-conserving flush at 0ms extra wait -> K=7 (pad=2)
            (8, 8, 8, false, 0),   // Wave 4: 8 arrivals while prover busy -> work-conserving flush at 0ms extra wait -> K=8 (pad=0)
        ];

        let mut wave_records = Vec::new();
        let mut total_whir_bytes = 0usize;
        let mut total_l1_vbytes = 0u64;
        let mut total_replay_wall_ms = 0.0f64;
        let mut last_prev_root: Option<String> = None;
        let mut k7_partial_bundle_path = PathBuf::new();
        let mut k7_partial_vk_path = PathBuf::new();

        for (w_idx, &(start, m, rung_k, was_idle, idle_ms)) in waves.iter().enumerate() {
            let t_wave = Instant::now();
            if was_idle && idle_ms > 0 {
                thread::sleep(Duration::from_millis(idle_ms));
            }
            let wait_elapsed_ms = t_wave.elapsed().as_secs_f64() * 1000.0;

            let vk_p = rdir.join(format!("wave{w_idx}_k{rung_k}.vk.bin"));
            let mut worker = WorkerHandle::spawn(
                &worker_bin,
                &format!("{replay_id}_w{w_idx}"),
                profile,
                rung_k,
                Some(&vk_p),
                if rung_k == 1 { 10 } else { 16 },
            );
            let vk_sha = worker.vk_sha256();
            let slice = &items16[start..start + m];
            let bundle = build_bundle(
                &format!("{replay_id}_wave{w_idx}_m{m}_k{rung_k}"),
                topology,
                rung_k,
                slice,
                &vk_sha,
                true,
            );
            let ckpt = bundle.batch_checkpoint_digest().unwrap();
            let in_p = rdir.join(format!("wave{w_idx}_in.json"));
            let out_p = rdir.join(format!("wave{w_idx}_out.json"));
            fs::write(&in_p, serde_json::to_string(&bundle).unwrap()).unwrap();

            let (done, prove_rt_ms) =
                worker.prove_task(&format!("{replay_id}_w{w_idx}"), &in_p, &out_p);
            worker.shutdown();

            // Anchor batch checkpoint on live Bitcoin Core v31.1.0 regtest
            let (anchor_txid, anchor_vbytes, anchor_confirm_ms) =
                anchor_batch_checkpoint_regtest(&node, &miner_addr, &ckpt);
            // Persist L1 anchor txid inside bundle JSON (metadata outside proof digest)
            let mut proved_b: WhirBatch01BundleV1 =
                serde_json::from_str(&fs::read_to_string(&out_p).unwrap()).unwrap();
            proved_b.l1_batch_anchor_txid = Some(anchor_txid.clone());
            fs::write(&out_p, serde_json::to_string(&proved_b).unwrap()).unwrap();

            // Independent cold OS process verification of the replayed bundle
            let (crc, cval, cold_v_ms) = run_cold_verifier(&verifier_bin, &out_p, &vk_p, None);
            assert_eq!(crc, 0, "live replay cold verify failed on wave {w_idx}: {cval}");
            assert_eq!(
                cval["report"]["applied_settlements"].as_u64(),
                Some(m as u64)
            );
            assert_eq!(
                cval["report"]["batch_checkpoint_sha256"].as_str(),
                Some(hex::encode(ckpt).as_str())
            );

            // Cross-batch causal continuity verification for Topology B
            if topology == BatchTopology::SequentialSingleChannel {
                if let Some(ref prev_r) = last_prev_root {
                    let first_old_hex = hex::encode(slice[0].statement.old_state_root);
                    assert_eq!(
                        &first_old_hex, prev_r,
                        "cross-batch sequential continuity broken at wave {w_idx}"
                    );
                }
                last_prev_root = cval["report"]["final_state_root_hex"]
                    .as_str()
                    .map(|s| s.to_owned());
            }

            if rung_k == 7 && m == 5 {
                k7_partial_bundle_path = out_p.clone();
                k7_partial_vk_path = vk_p.clone();
            }

            let env_b = done["envelope_bytes"].as_u64().unwrap() as usize;
            let sign_ms: f64 = match topology {
                BatchTopology::IndependentChannels => signs16[start..start + m]
                    .iter()
                    .copied()
                    .fold(0.0, f64::max),
                BatchTopology::SequentialSingleChannel => signs16[start..start + m].iter().sum(),
            };
            total_whir_bytes += env_b;
            total_l1_vbytes += anchor_vbytes;
            total_replay_wall_ms += wait_elapsed_ms + prove_rt_ms + anchor_confirm_ms + cold_v_ms;

            wave_records.push(json!({
                "wave_idx": w_idx,
                "active_m": m,
                "chosen_rung_k": rung_k,
                "padding_slots": rung_k - m,
                "prover_was_idle": was_idle,
                "idle_window_wait_ms": wait_elapsed_ms,
                "sign_ack_ms": sign_ms,
                "whir_prove_ms": done["whir_prove_ms"],
                "prove_roundtrip_ms": prove_rt_ms,
                "cold_replay_verify_ms": cold_v_ms,
                "envelope_bytes": env_b,
                "whir_bytes_per_active_settlement": env_b as f64 / m as f64,
                "l1_anchor_txid": anchor_txid,
                "l1_anchor_vbytes": anchor_vbytes,
                "l1_anchor_confirm_ms": anchor_confirm_ms,
                "batch_checkpoint_sha256": hex::encode(ckpt),
                "cold_replay_accepted": true,
                "final_state_root_hex": cval["report"]["final_state_root_hex"],
            }));
        }

        let summary = json!({
            "replay_id": replay_id,
            "classification": "ACTUAL_LOCAL_REGTEST_REPLAY",
            "topology": topology.as_str(),
            "total_settlements_replayed": 16,
            "waves_executed": 4,
            "rungs_used": [1, 2, 7, 8],
            "total_whir_envelope_bytes": total_whir_bytes,
            "effective_whir_bytes_per_settlement": total_whir_bytes as f64 / 16.0,
            "total_l1_anchor_vbytes": total_l1_vbytes,
            "l1_anchor_vbytes_per_settlement": total_l1_vbytes as f64 / 16.0,
            "total_live_replay_wall_ms": total_replay_wall_ms,
            "all_waves_cold_verified_independently": true,
            "final_state_root_hex": last_prev_root,
            "waves": wave_records,
        });
        (summary, k7_partial_bundle_path, k7_partial_vk_path)
    };

    let (live_replay_indep, k7_partial_bundle_path, k7_partial_vk_path) = run_live_ladder_replay(
        "LIVE_REPLAY_INDEP_LADDER",
        BatchTopology::IndependentChannels,
        &ind_items,
        &ind_signs,
    );
    let (live_replay_seq, _, _) = run_live_ladder_replay(
        "LIVE_REPLAY_SEQ_LADDER",
        BatchTopology::SequentialSingleChannel,
        &seq_items,
        &seq_signs,
    );
    assert_eq!(
        live_replay_seq["final_state_root_hex"].as_str(),
        Some(expected_seq16_final_root_hex.as_str()),
        "Live adaptive ladder sequential replay final_state_root mismatch!"
    );

    // Execute full live Core 31.1 optimistic settlement (`2-of-2 P2WSH -> OP_RETURN + CSV(6) -> final payout`)
    // on CH01 (Topology A) and CH_SEQ_01 step 16 (Topology B) and run `verifychain 4 0`!
    let mut live_l1_csv_settlements = Vec::new();
    {
        let mut ch01 = indep16[0].item.clone();
        let pre1 = sha256(b"batch01-disprove-ch01");
        let reg1 = execute_honest_optimistic_regtest(
            &node,
            &miner_addr,
            &long_ecdsa_sk,
            &short_ecdsa_sk,
            &asserter_sk,
            &challenger_sk,
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            &ch01.statement,
            &indep16[0].funding_txid,
            indep16[0].funding_vout,
            &pre1,
        )
        .unwrap();
        ch01.bitcoin_evidence = Some(reg1.evidence.clone());
        live_l1_csv_settlements.push(json!({
            "case": "CH01_INDEP_FINAL_CSV6",
            "assertion_txid": reg1.evidence.assertion_txid,
            "final_payout_txid": reg1.evidence.final_payout_txid,
            "total_vbytes": reg1.evidence.assertion_vbytes + reg1.evidence.final_payout_vbytes,
            "assertion_confirm_ms": reg1.assertion_confirm_ms,
            "final_confirm_ms": reg1.final_confirm_ms,
        }));

        let seq_final = seq16[15].item.clone();
        let pre2 = sha256(b"batch01-disprove-seq16");
        let reg2 = execute_honest_optimistic_regtest(
            &node,
            &miner_addr,
            &long_ecdsa_sk,
            &short_ecdsa_sk,
            &asserter_sk,
            &challenger_sk,
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            &seq_final.statement,
            &seq_funding_txid,
            seq_funding_vout,
            &pre2,
        )
        .unwrap();
        live_l1_csv_settlements.push(json!({
            "case": "CH_SEQ_01_STEP16_FINAL_CSV6",
            "assertion_txid": reg2.evidence.assertion_txid,
            "final_payout_txid": reg2.evidence.final_payout_txid,
            "total_vbytes": reg2.evidence.assertion_vbytes + reg2.evidence.final_payout_vbytes,
            "assertion_confirm_ms": reg2.assertion_confirm_ms,
            "final_confirm_ms": reg2.final_confirm_ms,
        }));
    }

    // Live Head-to-Head Replay 3C: Open-Loop Fixed Window (W=250ms, K=4) vs Work-Conserving Ladder (W=250ms, K=3 -> K=7)
    // on an IDENTICAL 8-settlement synthetic burst (arrivals at 0, 120, 240, 360, 480, 600, 720, 840 ms)!
    let live_h2h_burst = {
        let h2h_dir = s3_dir.join("live_h2h_burst");
        fs::create_dir_all(&h2h_dir).unwrap();
        let burst_arrivals_ms: [f64; 8] = [0.0, 120.0, 240.0, 360.0, 480.0, 600.0, 720.0, 840.0];

        // Arm A: Open-Loop Fixed Window (W=250ms, K=4): cuts strictly at 250ms (m=3), 610ms (m=3), 1090ms (m=2) -> 3 real K=4 proofs!
        let mut w_k4 = WorkerHandle::spawn(
            &worker_bin,
            "h2h_openloop_k4",
            profile,
            4,
            Some(&h2h_dir.join("k4.vk.bin")),
            16,
        );
        let k4_vk = w_k4.vk_sha256();
        let ol_cuts: [(usize, usize, f64); 3] = [(0, 3, 250.0), (3, 6, 610.0), (6, 8, 1090.0)];
        let mut ol_prover_free = 0.0f64;
        let mut ol_finalities = Vec::new();
        let mut ol_bytes = 0usize;
        let t_ol_wall = Instant::now();
        let mut ol_batches = Vec::new();
        for (bi, &(a, b, cut_ms)) in ol_cuts.iter().enumerate() {
            let bdl = build_bundle(
                &format!("h2h_ol_b{bi}"),
                BatchTopology::IndependentChannels,
                4,
                &ind_items[a..b],
                &k4_vk,
                true,
            );
            let ckpt = bdl.batch_checkpoint_digest().unwrap();
            let in_p = h2h_dir.join(format!("ol_in_{bi}.json"));
            let out_p = h2h_dir.join(format!("ol_out_{bi}.json"));
            fs::write(&in_p, serde_json::to_string(&bdl).unwrap()).unwrap();
            let (done, rt_ms) = w_k4.prove_task(&format!("h2h_ol_{bi}"), &in_p, &out_p);
            let (_txid, vbytes, anchor_ms) =
                anchor_batch_checkpoint_regtest(&node, &miner_addr, &ckpt);
            let start = cut_ms.max(ol_prover_free);
            let finish = start + rt_ms + anchor_ms;
            ol_prover_free = start + rt_ms;
            for &arr in &burst_arrivals_ms[a..b] {
                ol_finalities.push(finish - arr);
            }
            ol_bytes += done["envelope_bytes"].as_u64().unwrap() as usize;
            ol_batches.push(json!({
                "batch_idx": bi,
                "active_m": b - a,
                "capacity_k": 4,
                "prove_ms": done["whir_prove_ms"],
                "roundtrip_ms": rt_ms,
                "l1_anchor_vbytes": vbytes,
                "envelope_bytes": done["envelope_bytes"],
            }));
        }
        let ol_wall_ms = t_ol_wall.elapsed().as_secs_f64() * 1000.0;
        w_k4.shutdown();

        // Arm B: Work-Conserving Domain-Aligned Ladder (W=250ms):
        // Wave 1 waits 250ms (0, 120, 240 -> m=3) -> dispatches K=3 (0 pad slots!).
        // While prover works on Wave 1 (~7s), remaining 5 arrivals (360..840ms) accumulate seamlessly -> flushed in ONE K=7 batch (m=5, pad=2) at 0ms extra wait!
        let mut wc_exec_wall_ms = 250.0f64;
        let mut wc_prover_free = 0.0f64;
        let mut wc_finalities = Vec::new();
        let mut wc_bytes = 0usize;
        let mut wc_batches = Vec::new();
        let wc_waves: [(usize, usize, usize, f64); 2] = [(0, 3, 3, 250.0), (3, 8, 7, 0.0)];
        for (bi, &(a, b, rung_k, idle_cut)) in wc_waves.iter().enumerate() {
            let mut w = WorkerHandle::spawn(
                &worker_bin,
                &format!("h2h_wc_k{rung_k}"),
                profile,
                rung_k,
                Some(&h2h_dir.join(format!("wc_k{rung_k}.vk.bin"))),
                16,
            );
            let vk = w.vk_sha256();
            let bdl = build_bundle(
                &format!("h2h_wc_b{bi}"),
                BatchTopology::IndependentChannels,
                rung_k,
                &ind_items[a..b],
                &vk,
                true,
            );
            let ckpt = bdl.batch_checkpoint_digest().unwrap();
            let in_p = h2h_dir.join(format!("wc_in_{bi}.json"));
            let out_p = h2h_dir.join(format!("wc_out_{bi}.json"));
            fs::write(&in_p, serde_json::to_string(&bdl).unwrap()).unwrap();
            let (done, rt_ms) = w.prove_task(&format!("h2h_wc_{bi}"), &in_p, &out_p);
            let (_txid, vbytes, anchor_ms) =
                anchor_batch_checkpoint_regtest(&node, &miner_addr, &ckpt);
            w.shutdown();

            wc_exec_wall_ms += rt_ms + anchor_ms;
            let start = if bi == 0 { idle_cut } else { wc_prover_free };
            let finish = start + rt_ms + anchor_ms;
            wc_prover_free = start + rt_ms;
            for &arr in &burst_arrivals_ms[a..b] {
                wc_finalities.push(finish - arr);
            }
            wc_bytes += done["envelope_bytes"].as_u64().unwrap() as usize;
            wc_batches.push(json!({
                "batch_idx": bi,
                "active_m": b - a,
                "capacity_k": rung_k,
                "prove_ms": done["whir_prove_ms"],
                "roundtrip_ms": rt_ms,
                "l1_anchor_vbytes": vbytes,
                "envelope_bytes": done["envelope_bytes"],
            }));
        }
        let wc_wall_ms = wc_exec_wall_ms;

        let ol_fin_sum = LatencySummary::from_samples(&ol_finalities);
        let wc_fin_sum = LatencySummary::from_samples(&wc_finalities);
        eprintln!(
            "    Live 8-tx burst H2H: OpenLoop(W=250ms,K=4): 3 proofs, fin_p50={:.0}ms p95={:.0}ms, {:.1}KB/s | WorkConserving(W=250ms,K=3->7): 2 proofs, fin_p50={:.0}ms p95={:.0}ms, {:.1}KB/s",
            ol_fin_sum.p50_ms,
            ol_fin_sum.p95_ms,
            (ol_bytes as f64 / 8.0) / 1024.0,
            wc_fin_sum.p50_ms,
            wc_fin_sum.p95_ms,
            (wc_bytes as f64 / 8.0) / 1024.0,
        );
        json!({
            "classification": "ACTUAL_LOCAL_REGTEST_REPLAY",
            "burst_arrivals_ms": burst_arrivals_ms,
            "window_ms": 250.0,
            "open_loop_fixed_window_k4": {
                "proofs_executed": 3,
                "total_wall_ms": ol_wall_ms,
                "total_whir_bytes": ol_bytes,
                "whir_bytes_per_settlement": ol_bytes as f64 / 8.0,
                "finality_ms": ol_fin_sum,
                "batches": ol_batches,
            },
            "work_conserving_domain_ladder": {
                "proofs_executed": 2,
                "rungs_dispatched": [3, 7],
                "total_wall_ms": wc_wall_ms,
                "total_whir_bytes": wc_bytes,
                "whir_bytes_per_settlement": wc_bytes as f64 / 8.0,
                "finality_ms": wc_fin_sum,
                "batches": wc_batches,
            }
        })
    };

    let verifychain_ok = node.cli_raw(&["verifychain", "4", "0"]).unwrap_or_default();
    assert_eq!(verifychain_ok.trim(), "true", "regtest verifychain failed!");

    // =========================================================================
    // STAGE 4: Discrete-Event Queueing Simulation (Strict Live-Measured Vectors)
    // =========================================================================
    eprintln!("[5/5] Stage 4 (Queueing Simulation) & Stage 5 (7/7 Atomic Rejection Controls)...");
    let find_arm_opt = |id: &str| -> Option<&Value> {
        stage1_arms
            .iter()
            .find(|a| a["arm_id"].as_str() == Some(id))
    };

    let cap_profiles: Vec<MeasuredCapacityProfile> = [
        (1, "IND_K1_P1_10T"),
        (2, "IND_K2_S1_16T"),
        (3, "IND_K3_S1_16T"),
        (4, "IND_K4_S1_16T"),
        (7, "IND_K7_S1_16T"),
        (8, "IND_K8_S1_16T"),
        (15, "IND_K15_S1_16T"),
        (16, "IND_K16_S1_16T"),
    ]
    .iter()
    .filter_map(|&(k, id)| {
        let a = find_arm_opt(id)?;
        Some(MeasuredCapacityProfile {
            capacity_k: k,
            sign_ack_ms_per_settlement: ind_sign_summary.p50_ms,
            prove_service_ms: a["worker_roundtrip_ms"]["p50_ms"].as_f64().unwrap(),
            warm_verify_ms: a["warm_verify_ipc_ms"]["p50_ms"].as_f64().unwrap(),
            whir_envelope_bytes: a["envelope_bytes_per_batch"].as_u64().unwrap() as usize,
            pq_auth_bytes_per_settlement: PQ_AUTH_BYTES_PER_SETTLEMENT,
        })
    })
    .collect();
    let has_cap = |k: usize| cap_profiles.iter().any(|c| c.capacity_k == k);

    let par_profiles: Vec<MeasuredParallelProfile> = [
        (1, "IND_K1_P1_10T"),
        (2, "IND_K1_P2_8T"),
        (4, "IND_K1_P4_4T"),
    ]
    .iter()
    .map(|&(p, id)| {
        let a = find_arm_opt(id).unwrap_or_else(|| panic!("missing parallel arm {id}"));
        MeasuredParallelProfile {
            workers_p: p,
            per_proof_service_ms: a["worker_roundtrip_ms"]["p50_ms"].as_f64().unwrap(),
            warm_verify_ms: a["warm_verify_ipc_ms"]["p50_ms"].as_f64().unwrap(),
            sign_ack_ms: ind_sign_summary.p50_ms,
            whir_envelope_bytes: a["envelope_bytes_per_batch"].as_u64().unwrap() as usize,
            pq_auth_bytes: PQ_AUTH_BYTES_PER_SETTLEMENT,
        }
    })
    .collect();

    let pow2_rungs: Vec<usize> = [1, 2, 4, 8, 16].into_iter().filter(|&k| has_cap(k)).collect();
    let r1cs_rungs: Vec<usize> = [1, 3, 7, 15].into_iter().filter(|&k| has_cap(k)).collect();
    let hybrid_rungs: Vec<usize> = [1, 2, 4, 7, 8, 15, 16]
        .into_iter()
        .filter(|&k| has_cap(k))
        .collect();
    let top_r1cs_k = *r1cs_rungs.last().unwrap();
    let top_pow2_k = *pow2_rungs.last().unwrap();

    let mut queue_rows: Vec<QueueSimRow> = Vec::new();
    let loads: Vec<(String, f64, Vec<f64>)> = vec![
        ("poisson_0.05_cps".into(), 0.05, generate_poisson_arrivals_ms(600, 0.05, 101)),
        ("poisson_0.15_cps".into(), 0.15, generate_poisson_arrivals_ms(600, 0.15, 102)),
        ("poisson_0.35_cps".into(), 0.35, generate_poisson_arrivals_ms(600, 0.35, 103)),
        ("poisson_0.60_cps".into(), 0.60, generate_poisson_arrivals_ms(600, 0.60, 104)),
        ("poisson_0.80_cps".into(), 0.80, generate_poisson_arrivals_ms(600, 0.80, 105)),
        ("poisson_2.00_cps".into(), 2.00, generate_poisson_arrivals_ms(600, 2.00, 106)),
        ("bursty_quiet_plus_12x10cps".into(), 0.31, generate_bursty_arrivals_ms(600, 202)),
    ];

    for (label, rate, arr) in &loads {
        for pp in &par_profiles {
            queue_rows.push(simulate_parallel_independent(label, *rate, arr, pp));
        }
        queue_rows.push(simulate_open_loop_fixed_window(
            label, *rate, arr, 250.0, &[8], &cap_profiles, "OpenLoop_FixedWin_250ms_K8",
        ));
        queue_rows.push(simulate_open_loop_fixed_window(
            label, *rate, arr, 500.0, &[8], &cap_profiles, "OpenLoop_FixedWin_500ms_K8",
        ));
        queue_rows.push(simulate_open_loop_fixed_window(
            label, *rate, arr, 1000.0, &[8], &cap_profiles, "OpenLoop_FixedWin_1000ms_K8",
        ));
        queue_rows.push(simulate_open_loop_fixed_window(
            label,
            *rate,
            arr,
            2000.0,
            &[top_pow2_k],
            &cap_profiles,
            &format!("OpenLoop_FixedWin_2000ms_K{top_pow2_k}"),
        ));
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 250.0, &[8], &cap_profiles, "WorkConserving_FixedK8_250ms",
        ));
        queue_rows.push(simulate_work_conserving_ladder(
            label,
            *rate,
            arr,
            500.0,
            &[top_r1cs_k],
            &cap_profiles,
            &format!("WorkConserving_FixedK{top_r1cs_k}_500ms"),
        ));
        // TradeLayer-style power-of-two / SPARK-aligned ladder
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 250.0, &pow2_rungs, &cap_profiles, "WorkConserving_Pow2SparkLadder_250ms",
        ));
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 500.0, &pow2_rungs, &cap_profiles, "WorkConserving_Pow2SparkLadder_500ms",
        ));
        // Pure R1CS-aligned ladder
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 250.0, &r1cs_rungs, &cap_profiles, "WorkConserving_R1csLadder_250ms",
        ));
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 500.0, &r1cs_rungs, &cap_profiles, "WorkConserving_R1csLadder_500ms",
        ));
        // Dual-staircase hybrid ladder
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 250.0, &hybrid_rungs, &cap_profiles, "WorkConserving_HybridDomainLadder_250ms",
        ));
        queue_rows.push(simulate_work_conserving_ladder(
            label, *rate, arr, 500.0, &hybrid_rungs, &cap_profiles, "WorkConserving_HybridDomainLadder_500ms",
        ));
    }

    // Export batch01_queue_simulation.csv
    {
        let mut csv = String::from(
            "load_label,arrival_rate_cps,policy_name,window_ms,rungs,batches_flushed,mean_fill,whir_bytes_per_settlement,total_bytes_per_settlement,verified_throughput_cps,fill_wait_p50_ms,queue_wait_p50_ms,queue_wait_p95_ms,finality_p50_ms,finality_p95_ms,finality_max_ms,max_queue_depth,queue_stable\n",
        );
        for r in &queue_rows {
            let rungs_s: Vec<String> = r.ladder_rungs.iter().map(|x| x.to_string()).collect();
            csv.push_str(&format!(
                "{},{:.2},{},{:.0},\"{}\",{},{:.2},{:.1},{:.1},{:.4},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{},{}\n",
                r.load_label,
                r.arrival_rate_cps,
                r.policy_name,
                r.window_ms,
                rungs_s.join("|"),
                r.batches_flushed,
                r.mean_fill,
                r.whir_bytes_per_settlement,
                r.total_bytes_per_settlement,
                r.verified_throughput_cps,
                r.fill_wait_p50_ms,
                r.queue_wait_p50_ms,
                r.queue_wait_p95_ms,
                r.finality_p50_ms,
                r.finality_p95_ms,
                r.finality_max_ms,
                r.max_queue_depth,
                r.queue_stable,
            ));
        }
        fs::write(out_dir.join("batch01_queue_simulation.csv"), csv).unwrap();
    }

    // =========================================================================
    // STAGE 5: 7/7 Atomic Fail-Closed Negative Controls (AB1..AB7)
    // =========================================================================
    let s5_dir = work_dir.join("stage5_neg_controls");
    fs::create_dir_all(&s5_dir).unwrap();
    let valid_k4: WhirBatch01BundleV1 =
        serde_json::from_str(&fs::read_to_string(&k4_sample_bundle_path).unwrap()).unwrap();
    let valid_k7_partial: WhirBatch01BundleV1 =
        serde_json::from_str(&fs::read_to_string(&k7_partial_bundle_path).unwrap()).unwrap();
    let valid_seq_k4: WhirBatch01BundleV1 =
        serde_json::from_str(&fs::read_to_string(&seq_k4_sample_bundle_path).unwrap()).unwrap();

    let mut neg_results: Vec<Value> = Vec::new();
    let mut run_neg = |id: &str, desc: &str, mut_bundle: &WhirBatch01BundleV1, vk_p: &Path| {
        let p = s5_dir.join(format!("{id}.json"));
        fs::write(&p, serde_json::to_string(mut_bundle).unwrap()).unwrap();
        let (rc, val, ms) = run_cold_verifier(&verifier_bin, &p, vk_p, None);
        let accepted = val["report"]["accepted"].as_bool().unwrap_or(true);
        let applied = val["report"]["applied_settlements"].as_u64().unwrap_or(999);
        let reason = val["report"]["rejection_reason"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert!(
            rc != 0 && !accepted && applied == 0,
            "ATOMIC REJECTION FAILED FOR {id}: rc={rc} accepted={accepted} applied={applied}"
        );
        eprintln!("    [ATOMIC REJECT PASS] {id}: rc={rc}, applied=0, reason={reason}");
        neg_results.push(json!({
            "control_id": id,
            "description": desc,
            "exit_code": rc,
            "accepted": accepted,
            "applied_settlements": applied,
            "atomic_rejection_verified": (rc != 0 && !accepted && applied == 0),
            "rejection_reason": reason,
            "verify_wall_ms": ms,
        }));
    };

    // AB1: +1 sat conservation tamper in slot 3 of valid K=4 batch (slots 0..2 valid -> applied MUST be 0!)
    {
        let mut b = valid_k4.clone();
        b.active_items[3].statement.long_net_sats += 1;
        run_neg(
            "AB1_CONSERVATION_TAMPER_SLOT3",
            "+1 sat long_net_sats inflation in slot 3 of K=4 batch (slots 0..2 valid)",
            &b,
            &k4_vk_path,
        );
    }

    // AB2: ML-DSA-44 signature bit-flip in slot 2 of valid K=4 batch
    {
        let mut b = valid_k4.clone();
        if let Some(ref mut auth) = b.active_items[2].auth_evidence {
            auth.long_sig_bytes[0] ^= 0x01;
        }
        run_neg(
            "AB2_MLDSA_AUTH_TAMPER_SLOT2",
            "1-bit flip in ML-DSA-44 participant signature in slot 2 of K=4 batch",
            &b,
            &k4_vk_path,
        );
    }

    // AB3: Conflicting oracle equivocation injected in slot 1 of valid K=4 batch
    {
        let mut b = valid_k4.clone();
        let ev_id = b.active_items[1].intent.event_id.clone();
        let mat = b.active_items[1].intent.maturity_unix;
        let orig_price = b.active_items[1].statement.settlement_price_usd;
        let (conflict_att, _) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &ev_id,
                mat,
                mat + 5,
                orig_price + 500,
                sha256(b"equivocating-oracle-price"),
            )
            .unwrap();
        b.active_items[1]
            .conflicting_oracle_observations
            .push(conflict_att);
        run_neg(
            "AB3_ORACLE_EQUIVOCATION_SLOT1",
            "Conflicting 3-of-5 PQ oracle attestation at different price in slot 1 of K=4 batch",
            &b,
            &k4_vk_path,
        );
    }

    // AB4: 1-bit flip inside WHIR proof bytes of valid K=4 batch
    {
        let mut b = valid_k4.clone();
        let mut env_bytes = hex::decode(b.whir_envelope_hex.as_ref().unwrap()).unwrap();
        let mid = env_bytes.len() - 64;
        env_bytes[mid] ^= 0x80;
        b.whir_envelope_hex = Some(hex::encode(env_bytes));
        run_neg(
            "AB4_WHIR_PROOF_BITFLIP",
            "Single-bit flip in serialized SHZW01 WHIR proof bytes of K=4 batch",
            &b,
            &k4_vk_path,
        );
    }

    // AB5: Forged inactive padding slot in partial K=7 (m=5, pad=2) ladder batch
    {
        let mut b = valid_k7_partial.clone();
        b.padding_statements[0].long_net_sats += 100;
        b.padding_statements[0].short_net_sats -= 100;
        run_neg(
            "AB5_FORGED_INACTIVE_PADDING_SLOT",
            "Non-canonical payout mutation in inactive padding slot 0 of partial K=7 (m=5, pad=2) batch",
            &b,
            &k7_partial_vk_path,
        );
    }

    // AB6: Broken causal state_root / sequence link in sequential K=4 single-channel batch
    {
        let mut b = valid_seq_k4.clone();
        b.active_items[2].statement.old_state_root[0] ^= 0xFF;
        run_neg(
            "AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK",
            "Broken old_state_root causal chain between slot 1 and slot 2 in sequential K=4 single-channel batch",
            &b,
            &seq_k4_vk_path,
        );
    }

    // AB7: Wrong VK pin + Withheld DA (`whir_envelope_hex = None`) + Relaxed Soundness (`CapacityBound` / non-strict check)
    {
        let mut b_vk = valid_k4.clone();
        b_vk.expected_vk_sha256 = "0".repeat(64);
        run_neg(
            "AB7A_WRONG_VK_PIN",
            "Mismatched expected_vk_sha256 pin against K=4 verifying key",
            &b_vk,
            &k4_vk_path,
        );

        let mut b_da = valid_k4.clone();
        b_da.whir_envelope_hex = None;
        run_neg(
            "AB7B_WITHHELD_PROOF_DA",
            "Withheld WHIR proof envelope (DATA_UNAVAILABLE fail-closed)",
            &b_da,
            &k4_vk_path,
        );

        // AB7C: Verify strict soundness gate rejects lower-interactive profile (`r2_f6_4_p24` has L1=93.26b < 100b)
        // under `SoundnessReleasePolicy::strict_high_interactive_floor()` so security is NEVER silently relaxed!
        let pad_k1 = vec![canonical_inactive_pad_statement("gate-check")];
        let low_l1_keys = PreparedWhirKeys::setup_for_template(
            &pad_k1,
            CircuitProfile::parse("r2_f6_4_p24").unwrap(),
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
        )
        .expect("setup CompactP24 for strict gate check");
        let strict_gate = evaluate_vk_soundness_gate(
            "ab7c-strict-gate",
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
            "r2_f6_4_p24",
            &low_l1_keys.vk,
            &SoundnessReleasePolicy::strict_high_interactive_floor(),
        )
        .expect("evaluate strict gate");
        assert!(
            !strict_gate.gate_passed,
            "Strict >=100b interactive soundness gate must reject r2_f6_4_p24 (L1={:.2}b)!",
            strict_gate.layer_1_interactive_rs_iop.interactive_union_bound_bits
        );
        eprintln!(
            "    [SOUNDNESS GATE REJECT PASS] AB7C_RELAXED_SOUNDNESS_REJECTED: r2_f6_4_p24 L1={:.2}b < 100b rejected ({:?})",
            strict_gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
            strict_gate.failures
        );
        neg_results.push(json!({
            "control_id": "AB7C_RELAXED_SOUNDNESS_REJECTED",
            "description": "Strict >=100-bit Layer-1 interactive soundness gate rejects relaxed r2_f6_4_p24 arm",
            "exit_code": 3,
            "accepted": false,
            "applied_settlements": 0,
            "atomic_rejection_verified": !strict_gate.gate_passed,
            "layer1_interactive_bits": strict_gate.layer_1_interactive_rs_iop.interactive_union_bound_bits,
            "rejection_reason": format!("{:?}", strict_gate.failures),
        }));
    }

    // Keep unused vk path vars acknowledged cleanly
    let _ = (&k1_vk_path, &k2_vk_path, &k3_vk_path, &k8_vk_path);

    // =========================================================================
    // WRITE MASTER JSON RECEIPT (SCRUBBED OF LOCAL PATHS)
    // =========================================================================
    let receipt = json!({
        "schema": "lightninger-whir-batch-01/qualification-receipt/v1",
        "pinned_refs": BATCH01_PINNED_REFS,
        "environment": {
            "bitcoin_core_version": core_version,
            "regtest_standard_policy": "-regtest -acceptnonstdtxn=0 -connect=0",
            "regtest_verifychain_level4": verifychain_ok.trim(),
            "execution_mode": "CPU_ONLY_ZERO_GPU_VRAM",
            "gpu_vram_used_mib": 0.0,
            "new_paid_compute_rented": false,
            "coordinator_peak_rss_mib": current_process_peak_rss_mib(),
            "total_harness_wall_secs": t_total.elapsed().as_secs_f64(),
        },
        "soundness_policy": {
            "primary_profile": profile,
            "soundness_assumption": "JohnsonBound",
            "strict_interactive_floor_bits": 100.0,
            "pq_auth_suite": "ML-DSA-44 (FIPS 204) + 3-of-5 ML-DSA-44 PQ Oracle Quorum",
            "soundness_relaxed_for_speed": false,
        },
        "stage0_domain_staircase_k1_to_k16": domain_staircase,
        "stage1_independent_channels_sweep": {
            "corpus": "CH01..CH16 (16 distinct regtest channels; CH01..CH05 identical to PQ-01)",
            "signing_and_oracle_ack_summary_ms": ind_sign_summary,
            "participant_cosign_summary_ms": LatencySummary::from_samples(&ind_cosign_all),
            "oracle_quorum_attest_summary_ms": LatencySummary::from_samples(&ind_oracle_all),
            "arms": stage1_arms,
            "host_commit_guarded_arms": stage1_memory_guarded,
            "pareto_frontier_bandwidth_vs_finality": pareto_rows,
        },
        "stage2_sequential_single_channel_sweep": {
            "corpus": "CH_SEQ_01 (1 funded channel, 16 causally chained transitions seq 0 -> 16)",
            "canonical_final_state_root_seq16_hex": expected_seq16_final_root_hex,
            "all_batch_factors_match_canonical_final_root": true,
            "arms": stage2_arms,
            "host_commit_guarded_arms": stage2_memory_guarded,
        },
        "stage3_live_regtest_replay": {
            "live_replay_independent_ladder": live_replay_indep,
            "live_replay_sequential_ladder": live_replay_seq,
            "live_l1_optimistic_csv6_settlements": live_l1_csv_settlements,
            "live_head_to_head_8tx_burst_fixed_window_vs_ladder": live_h2h_burst,
        },
        "stage4_queue_simulation_summary": {
            "classification": "QUEUE_SIMULATION_MEASURED_VECTORS",
            "measured_capacity_profiles_fed_to_sim": cap_profiles,
            "measured_parallel_profiles_fed_to_sim": par_profiles,
            "rows_count": queue_rows.len(),
            "csv_file": "batch01_queue_simulation.csv",
            "rows": queue_rows,
        },
        "stage5_atomic_rejection_controls": {
            "controls_total": neg_results.len(),
            "controls_atomically_rejected": neg_results.iter().filter(|x| x["atomic_rejection_verified"].as_bool() == Some(true)).count(),
            "controls": neg_results,
        },
        "measured_gpu_eligibility_bottleneck_pinned_c6e99c5a_and_pq02": {
            "no_new_gpu_lease": true,
            "gpu_reference_commit": BATCH01_PINNED_REFS.satshedgezero_whir_gpu_ref_commit,
            "pq02_pinned_commit": BATCH01_PINNED_REFS.satshedgezero_pq02_commit,
            "bit_exact_espqgcstmtv1_967k_cons_r1_f6_4_p16": {
                "cpu_16t_median_ms": 8251.4,
                "rtx5080_gpu_median_ms": 12098.6,
                "gpu_speedup_vs_cpu": 0.682,
                "bottleneck": "PCIe H2D/D2H (~1.2s) + CPU-side spark_products + negligible p16 PoW (<5ms) makes CPU 1.47x faster than RTX 5080 on r1_f6_4_p16 at ~1M constraints",
            },
            "bit_exact_espqgcstmtv1_967k_cons_r2_f6_4_p24": {
                "cpu_16t_median_ms": 49940.1,
                "rtx5080_gpu_median_ms": 13672.1,
                "gpu_speedup_vs_cpu": 3.653,
                "bottleneck": "24-bit PoW grinding + 2x wider RS code shifts >80% wall time to GPU-parallel kernels",
            },
            "bit_exact_espqgcstmtv1_967k_cons_r2_f6_4_p24_unique": {
                "cpu_16t_median_ms": 65702.5,
                "rtx5080_gpu_median_ms": 13792.2,
                "gpu_speedup_vs_cpu": 4.764,
                "bottleneck": "UniqueDecoding requires more FRI queries + p24 PoW, saturating GPU parallelism",
            },
            "consumer_16gib_vram_eligibility_by_lightninger_k": {
                "K1_to_K4": "Fits 16 GiB VRAM (SPARK<=2^22), but CPU beats GPU under r1_f6_4_p16 (PCIe + CPU spark_products bottleneck); GPU only wins under p24/UniqueDecoding",
                "K7_to_K8": "Borderline on 16 GiB VRAM (SPARK=2^23, CPU RSS ~7.3 GiB); RS blowup + NTT twiddles approach 16 GiB ceiling",
                "K15_to_K16": "Exceeds 16 GiB consumer VRAM (SPARK=2^24, CPU RSS ~12-16 GiB) without multi-pass host paging; requires >=24-32 GiB VRAM or staying CPU-native",
            }
        },
        "bitcoin_l1_custody_boundary": QualificationBoundaryFlags::default_research_boundary(true),
    });

    let receipt_path = out_dir.join("lightninger_whir_batch_01_receipt.json");
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap())
        .expect("write master receipt");
    eprintln!(
        "DONE! Wrote {} in {:.1}s",
        receipt_path.display(),
        t_total.elapsed().as_secs_f64()
    );

    // Clean up temporary work_dir so disk stays clean
    let _ = fs::remove_dir_all(&work_dir);
    drop(node);
}
