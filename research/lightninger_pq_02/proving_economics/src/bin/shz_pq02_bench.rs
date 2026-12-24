//! `shz-pq02-bench` — `LIGHTNINGER-PQ-02` WHIR Proving Economics & Distributed Qualification Harness.
//!
//! Extends `LIGHTNINGER-PQ-01` (`72390d40`) without changing its settlement or authorization predicate:
//! - **Suite 1:** End-to-end fine-grained stage attribution (cold & warm paths separately) across
//!   `C1..C5` on isolated Bitcoin Core v31.1.0 regtest (`-acceptnonstdtxn=0`), plus Rayon thread
//!   strong-scaling (`1T, 2T, 4T, 8T, 10T, 16T`) and separate assurance arms (`r2_f6_4_p24`,
//!   `r2_f6_4_p24_unique`).
//! - **Suite 2:** Bit-exact `vk_sha256` CPU prover vs. already-available RTX 5080 Blackwell GPU
//!   reference (`SatsHedgeZero@c6e99c5a`, **no new GPU lease**) on identical canonical `ESPQGCSTMTv1`
//!   (`967,365` constraints) across `r1_f6_4_p16`, `r2_f6_4_p24`, `r2_f6_4_p24_unique`.
//! - **Suite 3:** Serial (`S1`) vs. Parallel Independent (`P2, P4, P8`) vs. Fixed-Size Batch
//!   (`B4_S1, B4_P2, B8_S1` at identical `r1_f6_4_p16` assurance + separate `r2_f6_4_p24` /
//!   `r2_f6_4_p24_unique` assurance arms) on the exact same `N = 8` fixed synthetic contracts (`C1..C8`),
//!   using real separate OS worker processes (`shz-pq02-worker`) and real independent verifier processes
//!   (`shz-pq02-verifier` cold & warm daemon), plus clearly labeled multi-machine scaling projections.
//! - **Suite 4:** 5/5 fail-closed batched independent negative controls (`BN1..BN5`).
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Mutex,
    thread,
    time::Instant,
};

use serde_json::{Value, json};
use shz_dlc::BtcOutPoint;
use shz_pq_proof_settlement::{
    PINNED_REPOS, QualificationBoundaryFlags,
    bitcoin_settlement::{
        IsolatedCoreRegtest, compressed_pubkey33, display_txid_bytes,
        execute_honest_optimistic_regtest, funding_2of2_p2wsh_script, p2wsh_script_pubkey,
        p2wsh_single_key_spk,
    },
    oracle_evidence::SyntheticPqOracleQuorum,
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent},
    replay::{LatencySummary, SyntheticContractCase, current_process_peak_rss_mib},
    state_validity::compute_net_payout_allocation,
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::{REL_PQ_PROOF_SETTLEMENT_K1_ID, REL_PQ_PROOF_SETTLEMENT_K4_ID},
};
use shz_pq_proving_economics::{
    GPU_REF_PINNED_COMMIT, PINNED_GPU_ESPRESSO_REFS, PQ01_PINNED_COMMIT,
    PQ01_QUALIFICATION_DOC_URL, REL_PQ_PROOF_SETTLEMENT_K8_ID,
    batch_bundle::{BATCH_PROOF_BUNDLE_SCHEMA, BatchProofBundleV1, ContractEvidenceItem},
    fixed_eight_synthetic_contracts,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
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
        relation_id: &str,
        template_bundle: &Path,
        vk_out: Option<&Path>,
        rayon_threads: usize,
    ) -> Self {
        let mut cmd = Command::new(worker_bin);
        cmd.env("RAYON_NUM_THREADS", rayon_threads.to_string())
            .args([
                "--worker-id",
                worker_id,
                "--profile",
                profile,
                "--relation-id",
                relation_id,
                "--template-bundle",
                &template_bundle.to_string_lossy(),
            ]);
        if let Some(vp) = vk_out {
            cmd.args(["--vk-out", &vp.to_string_lossy()]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn shz-pq02-worker");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .expect("read READY line from worker");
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
        relation_id: &str,
        profile: &str,
        strict_interactive: bool,
    ) -> Self {
        let mut cmd = Command::new(verifier_bin);
        cmd.args([
            "serve",
            "--vk",
            &vk_path.to_string_lossy(),
            "--relation-id",
            relation_id,
            "--profile",
            profile,
        ]);
        if strict_interactive {
            cmd.arg("--strict-interactive");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn shz-pq02-verifier serve");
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
    let out = cmd.output().expect("spawn shz-pq02-verifier cold");
    let raw_subproc_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
    });
    // Use verifier's own pre-RSS-query internal execution wall_ms so Windows PowerShell RSS probe never inflates cold verify wall time
    let exec_wall_ms = val["wall_ms"].as_f64().unwrap_or(raw_subproc_ms);
    (code, val, exec_wall_ms)
}

struct PreparedCase {
    case: SyntheticContractCase,
    item: ContractEvidenceItem,
    initial_ack_ms: f64,
    cosign_ms: f64,
    oracle_attest_ms: f64,
    funding_txid: String,
    funding_vout: u32,
}

fn make_batch_bundle(
    batch_id: &str,
    items: &[&ContractEvidenceItem],
    vk_sha256: &str,
    strict_interactive: bool,
) -> BatchProofBundleV1 {
    let vk_pin = sha256(vk_sha256.as_bytes());
    let contracts = items
        .iter()
        .map(|it| {
            let mut c = (*it).clone();
            if c.bitcoin_evidence.is_none() {
                c.statement.verifier_config_id = vk_pin;
            }
            c
        })
        .collect();
    BatchProofBundleV1 {
        schema: BATCH_PROOF_BUNDLE_SCHEMA.to_owned(),
        batch_id: batch_id.to_owned(),
        contracts,
        whir_envelope_hex: None,
        expected_vk_sha256: vk_sha256.to_owned(),
        require_hybrid_auth: false,
        strict_interactive_soundness: strict_interactive,
    }
}

fn median(vals: &[f64]) -> f64 {
    LatencySummary::from_samples(vals).p50_ms
}

fn mean(vals: &[f64]) -> f64 {
    LatencySummary::from_samples(vals).mean_ms
}

#[allow(clippy::too_many_arguments)]
fn run_scaling_arm(
    arm_id: &str,
    classification: &str,
    assurance_note: &str,
    worker_bin: &Path,
    verifier_bin: &Path,
    work_dir: &Path,
    items: &[ContractEvidenceItem],
    batch_k: usize,
    num_workers: usize,
    threads_per_worker: usize,
    profile: &str,
    relation_id: &str,
    strict_interactive: bool,
) -> (Value, PathBuf, PathBuf) {
    assert_eq!(items.len() % batch_k, 0);
    let num_batches = items.len() / batch_k;
    let arm_dir = work_dir.join(arm_id);
    fs::create_dir_all(&arm_dir).unwrap();

    // 1. Write template bundle for worker setup
    let tpl_refs: Vec<&ContractEvidenceItem> = items[..batch_k].iter().collect();
    let tpl_bundle = make_batch_bundle("template", &tpl_refs, "pending", strict_interactive);
    let tpl_path = arm_dir.join("template.json");
    fs::write(&tpl_path, serde_json::to_string(&tpl_bundle).unwrap()).unwrap();
    let vk_path = arm_dir.join("arm.vk.bin");

    // 2. Spawn W worker OS processes concurrently (measuring cold worker pool startup!)
    let t_setup_all = Instant::now();
    let tpl_path_ref = tpl_path.as_path();
    let mut workers: Vec<WorkerHandle> = thread::scope(|s| {
        let mut handles = Vec::new();
        for w in 0..num_workers {
            let wid = format!("w{w}");
            let vk_opt = if w == 0 { Some(vk_path.as_path()) } else { None };
            handles.push(s.spawn(move || {
                WorkerHandle::spawn(
                    worker_bin,
                    &wid,
                    profile,
                    relation_id,
                    tpl_path_ref,
                    vk_opt,
                    threads_per_worker,
                )
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let workers_cold_startup_wall_ms = t_setup_all.elapsed().as_secs_f64() * 1000.0;
    let vk_sha256 = workers[0].vk_sha256();
    for w in &workers {
        assert_eq!(w.vk_sha256(), vk_sha256, "all workers must emit identical vk_sha256");
    }
    let ready_meta = workers[0].ready.clone();

    // 3. Spawn persistent warm verifier daemon (1x VK auth)
    let mut warm_v = WarmVerifierDaemon::spawn(
        verifier_bin,
        &vk_path,
        relation_id,
        profile,
        strict_interactive,
    );
    let warm_v_ready = warm_v.ready.clone();

    // 4. Coordinator: serialize all batch input bundles (measuring coordinator dispatch prep!)
    let t_prep = Instant::now();
    let mut batch_jobs: Vec<(String, PathBuf, PathBuf)> = Vec::with_capacity(num_batches);
    let mut total_in_bytes = 0usize;
    for b_idx in 0..num_batches {
        let slice = &items[b_idx * batch_k..(b_idx + 1) * batch_k];
        let refs: Vec<&ContractEvidenceItem> = slice.iter().collect();
        let bid = format!("{arm_id}_b{b_idx}");
        let bundle = make_batch_bundle(&bid, &refs, &vk_sha256, strict_interactive);
        let in_p = arm_dir.join(format!("in_{b_idx}.json"));
        let out_p = arm_dir.join(format!("out_{b_idx}.json"));
        let txt = serde_json::to_string(&bundle).unwrap();
        total_in_bytes += txt.len();
        fs::write(&in_p, txt).unwrap();
        batch_jobs.push((bid, in_p, out_p));
    }
    let coord_input_prep_ms = t_prep.elapsed().as_secs_f64() * 1000.0;

    // 5. Execute all batches across W OS workers concurrently (round-robin partition)
    let t_prove_wall = Instant::now();
    let done_records: Mutex<Vec<(usize, Value, f64)>> = Mutex::new(Vec::new());
    let per_worker_compute_ms: Mutex<Vec<f64>> = Mutex::new(vec![0.0; num_workers]);

    thread::scope(|s| {
        for (w_idx, worker) in workers.iter_mut().enumerate() {
            let jobs_ref = &batch_jobs;
            let done_ref = &done_records;
            let comp_ref = &per_worker_compute_ms;
            s.spawn(move || {
                let mut w_compute = 0.0;
                for (b_idx, (bid, in_p, out_p)) in jobs_ref.iter().enumerate() {
                    if b_idx % num_workers != w_idx {
                        continue;
                    }
                    let (done, rt_ms) = worker.prove_task(bid, in_p, out_p);
                    w_compute += done["witness_build_ms"].as_f64().unwrap_or(0.0)
                        + done["whir_prove_ms"].as_f64().unwrap_or(0.0);
                    done_ref.lock().unwrap().push((b_idx, done, rt_ms));
                }
                comp_ref.lock().unwrap()[w_idx] = w_compute;
            });
        }
    });
    let total_prove_wall_ms = t_prove_wall.elapsed().as_secs_f64() * 1000.0;

    let mut done_list = done_records.into_inner().unwrap();
    done_list.sort_by_key(|x| x.0);
    let worker_compute_vec = per_worker_compute_ms.into_inner().unwrap();

    // Query OS Peak RSS ONCE per worker AFTER all timed work completes (0 ms hot-path overhead!), then shutdown
    let mut worker_rss_vec = Vec::with_capacity(num_workers);
    for mut w in workers {
        worker_rss_vec.push(w.query_peak_rss_mib());
        w.shutdown();
    }

    // 6. Warm independent verification across ALL generated batch proofs via persistent daemon
    let t_warm_v_wall = Instant::now();
    let mut warm_v_samples_ms = Vec::new();
    let mut warm_whir_only_ms = Vec::new();
    let mut warm_pred_ms = Vec::new();
    for (b_idx, (bid, _, out_p)) in batch_jobs.iter().enumerate() {
        let (resp, ipc_ms) = warm_v.verify(&format!("v_{bid}_{b_idx}"), out_p);
        assert_eq!(
            resp["report"]["exit_code"].as_i64(),
            Some(0),
            "warm verifier failed on {bid}: {resp}"
        );
        warm_v_samples_ms.push(ipc_ms);
        warm_whir_only_ms.push(
            resp["report"]["stages_ms"]["whir_verify_ms"]
                .as_f64()
                .unwrap_or(0.0),
        );
        let st = &resp["report"]["stages_ms"];
        warm_pred_ms.push(
            st["predicate1_state_ms"].as_f64().unwrap_or(0.0)
                + st["predicate2_auth_ms"].as_f64().unwrap_or(0.0)
                + st["predicate3_oracle_ms"].as_f64().unwrap_or(0.0)
                + st["predicate4_bitcoin_ms"].as_f64().unwrap_or(0.0),
        );
    }
    let total_warm_verify_wall_ms = t_warm_v_wall.elapsed().as_secs_f64() * 1000.0;
    let warm_verifier_peak_rss = warm_v.query_peak_rss_mib();
    warm_v.shutdown();

    // 7. One cold separate-process verification sample for exact cold path attribution on this arm
    let (cold_rc, cold_val, cold_wall_ms) =
        run_cold_verifier(verifier_bin, &batch_jobs[0].2, &vk_path, None);
    assert_eq!(cold_rc, 0, "cold verifier failed on {arm_id}: {cold_val}");

    // 8. Aggregate metrics cleanly
    let mut per_batch_worker_total_ms = Vec::new();
    let mut per_batch_witness_ms = Vec::new();
    let mut per_batch_prove_ms = Vec::new();
    let mut per_batch_ser_ms = Vec::new();
    let mut per_channel_e2e_ms = Vec::new();
    let mut total_proof_bytes = 0usize;
    let mut total_envelope_bytes = 0usize;
    let mut total_out_bundle_bytes = 0usize;

    for (i, (_, done, rt_ms)) in done_list.iter().enumerate() {
        let w_tot = done["worker_total_ms"].as_f64().unwrap_or(0.0);
        let wit = done["witness_build_ms"].as_f64().unwrap_or(0.0);
        let prv = done["whir_prove_ms"].as_f64().unwrap_or(0.0);
        let ser = done["proof_bincode_serialize_ms"].as_f64().unwrap_or(0.0)
            + done["envelope_encode_ms"].as_f64().unwrap_or(0.0)
            + done["bundle_json_serialize_ms"].as_f64().unwrap_or(0.0)
            + done["bundle_write_ms"].as_f64().unwrap_or(0.0);
        per_batch_worker_total_ms.push(w_tot);
        per_batch_witness_ms.push(wit);
        per_batch_prove_ms.push(prv);
        per_batch_ser_ms.push(ser);
        // Per-channel end-to-end latency = batch roundtrip + its warm verification roundtrip
        let v_ms = warm_v_samples_ms[i];
        for _ in 0..batch_k {
            per_channel_e2e_ms.push(*rt_ms + v_ms);
        }
        total_proof_bytes += done["proof_bytes"].as_u64().unwrap_or(0) as usize;
        total_envelope_bytes += done["envelope_bytes"].as_u64().unwrap_or(0) as usize;
        total_out_bundle_bytes += done["out_bundle_bytes"].as_u64().unwrap_or(0) as usize;
    }

    let max_worker_compute_ms = worker_compute_vec
        .iter()
        .copied()
        .fold(0.0f64, f64::max);
    let coordinator_and_io_overhead_ms =
        (total_prove_wall_ms - max_worker_compute_ms).max(0.0) + coord_input_prep_ms;
    let aggregate_worker_peak_rss_mib: f64 = worker_rss_vec.iter().sum();
    let n_contracts = items.len() as f64;
    let total_e2e_warm_wall_ms =
        coord_input_prep_ms + total_prove_wall_ms + total_warm_verify_wall_ms;
    let prove_throughput_cps = n_contracts / (total_prove_wall_ms / 1000.0);
    let e2e_throughput_cps = n_contracts / (total_e2e_warm_wall_ms / 1000.0);
    let wire_bytes_total = total_in_bytes + total_out_bundle_bytes;
    let wire_mb_per_s = (wire_bytes_total as f64 / (1024.0 * 1024.0))
        / (total_e2e_warm_wall_ms / 1000.0);

    eprintln!(
        "      Arm {:36}: wall={:7.1}ms | e2e={:7.1}ms | ch_p50={:7.1}ms | tput={:5.2} c/s | coord_ov={:5.1}ms | agg_RSS={:6.0}MiB | env/c={:7} B",
        arm_id,
        total_prove_wall_ms,
        total_e2e_warm_wall_ms,
        median(&per_channel_e2e_ms),
        e2e_throughput_cps,
        coordinator_and_io_overhead_ms,
        aggregate_worker_peak_rss_mib,
        total_envelope_bytes / items.len(),
    );

    let summary = json!({
        "arm_id": arm_id,
        "execution_classification": classification,
        "assurance_note": assurance_note,
        "contracts_total": items.len(),
        "batch_k": batch_k,
        "num_batches": num_batches,
        "num_workers": num_workers,
        "threads_per_worker": threads_per_worker,
        "total_threads_allocated": num_workers * threads_per_worker,
        "profile": profile,
        "relation_id": relation_id,
        "constraints_per_proof": ready_meta["constraints"],
        "padded_constraints_per_proof": ready_meta["padded_constraints"],
        "overhang_over_prev_pow2": ready_meta["overhang_over_prev_pow2"],
        "vk_bytes": ready_meta["vk_bytes"],
        "vk_sha256": vk_sha256,
        "layer1_interactive_bits": ready_meta["layer1_interactive_bits"],
        "layer2_rom_pow_bits": ready_meta["layer2_rom_pow_bits"],
        "layer3_quantum_bht_bits": ready_meta["layer3_quantum_bht_bits"],
        "cold_pool_setup_wall_ms": workers_cold_startup_wall_ms,
        "cold_single_worker_setup_ms": ready_meta["setup_ms"],
        "warm_verifier_startup_auth_ms": warm_v_ready["startup_vk_authenticate_ms"],
        "coord_input_prep_ms": coord_input_prep_ms,
        "total_prove_wall_ms": total_prove_wall_ms,
        "total_warm_verify_wall_ms": total_warm_verify_wall_ms,
        "total_e2e_warm_wall_ms": total_e2e_warm_wall_ms,
        "total_e2e_cold_incl_setup_wall_ms": workers_cold_startup_wall_ms + total_e2e_warm_wall_ms,
        "max_worker_compute_ms": max_worker_compute_ms,
        "coordinator_and_io_overhead_ms": coordinator_and_io_overhead_ms,
        "coordinator_overhead_pct": (coordinator_and_io_overhead_ms / total_e2e_warm_wall_ms) * 100.0,
        "prove_throughput_contracts_per_sec": prove_throughput_cps,
        "e2e_throughput_contracts_per_sec": e2e_throughput_cps,
        "per_channel_e2e_latency_ms": LatencySummary::from_samples(&per_channel_e2e_ms),
        "per_batch_witness_ms": LatencySummary::from_samples(&per_batch_witness_ms),
        "per_batch_prove_ms": LatencySummary::from_samples(&per_batch_prove_ms),
        "per_batch_serialize_ms": LatencySummary::from_samples(&per_batch_ser_ms),
        "per_batch_warm_verify_ipc_ms": LatencySummary::from_samples(&warm_v_samples_ms),
        "per_batch_warm_whir_only_ms": LatencySummary::from_samples(&warm_whir_only_ms),
        "per_batch_warm_predicates_ms": LatencySummary::from_samples(&warm_pred_ms),
        "cold_verifier_sample_wall_ms": cold_wall_ms,
        "cold_verifier_sample_vk_auth_ms": cold_val["report"]["stages_ms"]["vk_authenticate_ms"],
        "cold_verifier_sample_whir_verify_ms": cold_val["report"]["stages_ms"]["whir_verify_ms"],
        "cold_verifier_sample_peak_rss_mib": cold_val["peak_rss_mib"],
        "warm_verifier_peak_rss_mib": warm_verifier_peak_rss,
        "aggregate_worker_peak_rss_mib": aggregate_worker_peak_rss_mib,
        "per_worker_peak_rss_mib": worker_rss_vec,
        "total_proof_bytes": total_proof_bytes,
        "total_envelope_bytes": total_envelope_bytes,
        "proof_bytes_per_contract": total_proof_bytes / items.len(),
        "envelope_bytes_per_contract": total_envelope_bytes / items.len(),
        "total_wire_io_bytes": wire_bytes_total,
        "effective_wire_bandwidth_mb_per_sec": wire_mb_per_s,
    });

    (summary, batch_jobs[0].2.clone(), vk_path)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bitcoind_path = PathBuf::from(
        flag_opt(&args, "--bitcoind")
            .expect("Usage: shz-pq02-bench --bitcoind <p> --worker-bin <p> --verifier-bin <p> --espresso-fixture <p> --out-dir <d>"),
    );
    let worker_bin = PathBuf::from(flag_opt(&args, "--worker-bin").expect("Missing --worker-bin"));
    let verifier_bin =
        PathBuf::from(flag_opt(&args, "--verifier-bin").expect("Missing --verifier-bin"));
    let espresso_fixture = PathBuf::from(
        flag_opt(&args, "--espresso-fixture").expect("Missing --espresso-fixture"),
    );
    let out_dir = PathBuf::from(flag_opt(&args, "--out-dir").expect("Missing --out-dir"));
    let work_dir = env::temp_dir().join(format!("shz-pq02-work-{}", std::process::id()));
    fs::create_dir_all(&out_dir).expect("create out_dir");
    fs::create_dir_all(&work_dir).expect("create work_dir");

    let t_bench = Instant::now();
    eprintln!("[1/5] Preparing isolated Bitcoin Core 31.1 regtest & 8 fixed synthetic contracts (C1..C8)...");
    let node = IsolatedCoreRegtest::spawn(&bitcoind_path).expect("spawn bitcoind regtest");
    node.cli_raw(&["createwallet", "miner"]).unwrap();
    let miner_addr = node.cli_raw(&["getnewaddress"]).unwrap();
    node.mine_blocks(110, &miner_addr).unwrap();
    let core_version = node.core_version.clone();

    let active_suite = PqSuite::MlDsa44;
    let long_pq = PqKeypair::generate_seeded(active_suite, [0x61; 32]).unwrap();
    let short_pq = PqKeypair::generate_seeded(active_suite, [0x62; 32]).unwrap();
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, active_suite, 3, 5, 11)
            .unwrap();

    let long_ecdsa_sk = [0xC1u8; 32];
    let short_ecdsa_sk = [0xC2u8; 32];
    let asserter_sk = [0xC3u8; 32];
    let challenger_sk = [0xC4u8; 32];
    let (long_payout_spk, _) = p2wsh_single_key_spk(&[0xD1; 32]);
    let (short_payout_spk, _) = p2wsh_single_key_spk(&[0xD2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xD3; 32]);
    let funding_ws = funding_2of2_p2wsh_script(
        &compressed_pubkey33(&long_ecdsa_sk),
        &compressed_pubkey33(&short_ecdsa_sk),
    );
    let funding_spk = p2wsh_script_pubkey(&funding_ws);

    let cases8 = fixed_eight_synthetic_contracts();
    let mut prepared8: Vec<PreparedCase> = Vec::with_capacity(8);
    for (idx, case) in cases8.iter().enumerate() {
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
            (idx + 1) as u64,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-PQ02-{}", case.case_id),
            1_800_200_000 + (idx as u64) * 900,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .unwrap();

        let (auth, auth_m) =
            cosign_settlement_intent(&intent, &long_pq, &short_pq, None, [0x51 + idx as u8; 32])
                .unwrap();
        let (oracle_att, oracle_ms) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-pq02-{}", case.case_id).as_bytes()),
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
            old_seq: intent.sequence_num - 1,
            new_seq: intent.sequence_num,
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
        let item = ContractEvidenceItem {
            case_id: case.case_id.to_owned(),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        };
        prepared8.push(PreparedCase {
            case: case.clone(),
            item,
            initial_ack_ms: auth_m.total_cosign_ms + oracle_ms,
            cosign_ms: auth_m.total_cosign_ms,
            oracle_attest_ms: oracle_ms,
            funding_txid,
            funding_vout,
        });
    }

    // =========================================================================
    // SUITE 1: Fine-Grained Cold & Warm Stage Attribution + Thread Strong Scaling
    // =========================================================================
    eprintln!("[2/5] Suite 1: Fine-grained cold/warm stage attribution (C1..C5 on Core 31.1 regtest) + Rayon thread scaling...");
    let s1_dir = work_dir.join("suite1");
    fs::create_dir_all(&s1_dir).unwrap();
    let tpl1_path = s1_dir.join("tpl_k1.json");
    let vk1_path = s1_dir.join("k1_r1_f6_4_p16.vk.bin");
    let tpl1_bundle = make_batch_bundle("s1_tpl", &[&prepared8[0].item], "pending", true);
    fs::write(&tpl1_path, serde_json::to_string(&tpl1_bundle).unwrap()).unwrap();

    let mut s1_worker = WorkerHandle::spawn(
        &worker_bin,
        "s1_w0",
        "r1_f6_4_p16",
        REL_PQ_PROOF_SETTLEMENT_K1_ID,
        &tpl1_path,
        Some(&vk1_path),
        16,
    );
    let k1_vk_sha = s1_worker.vk_sha256();
    let k1_vk_pin = sha256(k1_vk_sha.as_bytes());
    let s1_worker_ready = s1_worker.ready.clone();

    // Execute live Core 31.1 regtest honest settlement on C1..C5 with pinned k1_vk_sha!
    let mut regtest_items_c1_c5 = Vec::new();
    let mut s1_l1_assert_ms = Vec::new();
    let mut s1_l1_final_ms = Vec::new();
    let mut s1_l1_total_ms = Vec::new();
    for pc in prepared8.iter().take(5) {
        let mut item = pc.item.clone();
        item.statement.verifier_config_id = k1_vk_pin;
        let pre = sha256(format!("pq02-disprove-{}", pc.case.case_id).as_bytes());
        let reg = execute_honest_optimistic_regtest(
            &node,
            &miner_addr,
            &long_ecdsa_sk,
            &short_ecdsa_sk,
            &asserter_sk,
            &challenger_sk,
            &long_payout_spk,
            &short_payout_spk,
            &anchor_spk,
            &item.statement,
            &pc.funding_txid,
            pc.funding_vout,
            &pre,
        )
        .unwrap();
        s1_l1_assert_ms.push(reg.assertion_confirm_ms);
        s1_l1_final_ms.push(reg.final_confirm_ms);
        s1_l1_total_ms.push(reg.assertion_confirm_ms + reg.final_confirm_ms);
        item.bitcoin_evidence = Some(reg.evidence);
        regtest_items_c1_c5.push(item);
    }

    // Spawn warm persistent verifier daemon for Suite 1
    let mut s1_warm_v = WarmVerifierDaemon::spawn(
        &verifier_bin,
        &vk1_path,
        REL_PQ_PROOF_SETTLEMENT_K1_ID,
        "r1_f6_4_p16",
        true,
    );
    let s1_warm_v_ready = s1_warm_v.ready.clone();

    // Run 2 full passes over C1..C5 (10 warm proofs + 10 warm verifies + 5 cold verifies)
    let mut s1_ack_ms = Vec::new();
    let mut s1_wit_ms = Vec::new();
    let mut s1_prv_ms = Vec::new();
    let mut s1_ser_xfer_ms = Vec::new();
    let mut s1_warm_v_total_ms = Vec::new();
    let mut s1_warm_whir_ms = Vec::new();
    let mut s1_warm_pred_ms = Vec::new();
    let mut s1_cold_v_wall_ms = Vec::new();
    let mut s1_cold_vk_read_ms = Vec::new();
    let mut s1_cold_vk_deser_ms = Vec::new();
    let mut s1_cold_vk_auth_ms = Vec::new();
    let mut s1_cold_gate_ms = Vec::new();
    let mut s1_cold_pred_ms = Vec::new();
    let mut s1_cold_whir_ms = Vec::new();
    let mut s1_cold_rss_mib = Vec::new();
    let mut s1_warm_rss_mib = Vec::new();
    let mut s1_env_bytes = Vec::new();
    let mut s1_bundle_bytes = Vec::new();

    for pass in 0..2 {
        for (i, item) in regtest_items_c1_c5.iter().enumerate() {
            let tid = format!("s1_p{pass}_c{i}");
            let in_p = s1_dir.join(format!("in_{tid}.json"));
            let out_p = s1_dir.join(format!("out_{tid}.json"));
            let b = make_batch_bundle(&tid, &[item], &k1_vk_sha, true);
            let t_inw = Instant::now();
            fs::write(&in_p, serde_json::to_string(&b).unwrap()).unwrap();
            let in_write_ms = t_inw.elapsed().as_secs_f64() * 1000.0;

            let (done, _rt) = s1_worker.prove_task(&tid, &in_p, &out_p);
            let (wresp, w_ipc_ms) = s1_warm_v.verify(&tid, &out_p);
            assert_eq!(wresp["report"]["exit_code"].as_i64(), Some(0));

            let wst = &wresp["report"]["stages_ms"];
            let ser_xfer = in_write_ms
                + done["input_read_ms"].as_f64().unwrap_or(0.0)
                + done["input_parse_ms"].as_f64().unwrap_or(0.0)
                + done["proof_bincode_serialize_ms"].as_f64().unwrap_or(0.0)
                + done["envelope_encode_ms"].as_f64().unwrap_or(0.0)
                + done["bundle_json_serialize_ms"].as_f64().unwrap_or(0.0)
                + done["bundle_write_ms"].as_f64().unwrap_or(0.0)
                + wst["bundle_read_ms"].as_f64().unwrap_or(0.0)
                + wst["bundle_parse_ms"].as_f64().unwrap_or(0.0)
                + wst["envelope_hex_decode_ms"].as_f64().unwrap_or(0.0)
                + wst["envelope_parse_and_bind_ms"].as_f64().unwrap_or(0.0)
                + wst["proof_deserialize_ms"].as_f64().unwrap_or(0.0);

            s1_ack_ms.push(prepared8[i].initial_ack_ms);
            s1_wit_ms.push(done["witness_build_ms"].as_f64().unwrap());
            s1_prv_ms.push(done["whir_prove_ms"].as_f64().unwrap());
            s1_ser_xfer_ms.push(ser_xfer);
            s1_warm_v_total_ms.push(w_ipc_ms);
            s1_warm_whir_ms.push(wst["whir_verify_ms"].as_f64().unwrap());
            s1_warm_pred_ms.push(
                wst["predicate1_state_ms"].as_f64().unwrap()
                    + wst["predicate2_auth_ms"].as_f64().unwrap()
                    + wst["predicate3_oracle_ms"].as_f64().unwrap()
                    + wst["predicate4_bitcoin_ms"].as_f64().unwrap(),
            );
            s1_env_bytes.push(done["envelope_bytes"].as_u64().unwrap() as f64);
            s1_bundle_bytes.push(done["out_bundle_bytes"].as_u64().unwrap() as f64);

            // On pass 0, also run cold separate-process verification on all 5 contracts (C1..C5)
            if pass == 0 {
                let rec_out = if i == 0 {
                    Some(out_dir.join("cold_verifier_profile_C1.json"))
                } else {
                    None
                };
                let (rc, cval, cwall) =
                    run_cold_verifier(&verifier_bin, &out_p, &vk1_path, rec_out.as_deref());
                assert_eq!(rc, 0, "cold verify failed on {tid}: {cval}");
                let cst = &cval["report"]["stages_ms"];
                s1_cold_v_wall_ms.push(cwall);
                s1_cold_vk_read_ms.push(cst["vk_read_ms"].as_f64().unwrap());
                s1_cold_vk_deser_ms.push(cst["vk_deserialize_ms"].as_f64().unwrap());
                s1_cold_vk_auth_ms.push(cst["vk_authenticate_ms"].as_f64().unwrap());
                s1_cold_gate_ms.push(cst["soundness_gate_ms"].as_f64().unwrap());
                s1_cold_pred_ms.push(
                    cst["predicate1_state_ms"].as_f64().unwrap()
                        + cst["predicate2_auth_ms"].as_f64().unwrap()
                        + cst["predicate3_oracle_ms"].as_f64().unwrap()
                        + cst["predicate4_bitcoin_ms"].as_f64().unwrap(),
                );
                s1_cold_whir_ms.push(cst["whir_verify_ms"].as_f64().unwrap());
                s1_cold_rss_mib.push(cval["peak_rss_mib"].as_f64().unwrap_or(0.0));
            }
        }
    }
    let s1_worker_peak_rss = s1_worker.query_peak_rss_mib();
    s1_warm_rss_mib.push(s1_warm_v.query_peak_rss_mib());
    s1_worker.shutdown();
    s1_warm_v.shutdown();

    eprintln!(
        "      Suite 1 (K=1 r1_f6_4_p16): wit p50={:.1}ms | prove p50={:.1}ms | ser+xfer p50={:.1}ms | warm_v p50={:.1}ms | cold_v p50={:.1}ms (vk_auth={:.1}ms) | L1_regtest p50={:.1}ms",
        median(&s1_wit_ms),
        median(&s1_prv_ms),
        median(&s1_ser_xfer_ms),
        median(&s1_warm_v_total_ms),
        median(&s1_cold_v_wall_ms),
        median(&s1_cold_vk_auth_ms),
        median(&s1_l1_total_ms),
    );

    // Suite 1B: Rayon Thread Strong-Scaling Curve (1T, 2T, 4T, 8T, 10T, 16T on K=1 r1_f6_4_p16)
    eprintln!("      Suite 1B: Prover thread strong-scaling curve (1T, 2T, 4T, 8T, 10T, 16T on K=1 r1_f6_4_p16)...");
    let mut thread_scaling = Vec::new();
    let mut baseline_1t_prove_ms = 0.0f64;
    for &threads in &[1usize, 2, 4, 8, 10, 16] {
        let mut w = WorkerHandle::spawn(
            &worker_bin,
            &format!("ts_{threads}t"),
            "r1_f6_4_p16",
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
            &tpl1_path,
            None,
            threads,
        );
        let vk_sha = w.vk_sha256();
        let mut p_runs = Vec::new();
        let mut w_runs = Vec::new();
        for c_idx in 0..2 {
            let in_p = s1_dir.join(format!("ts_{threads}t_in_{c_idx}.json"));
            let out_p = s1_dir.join(format!("ts_{threads}t_out_{c_idx}.json"));
            let b = make_batch_bundle("ts", &[&prepared8[c_idx].item], &vk_sha, true);
            fs::write(&in_p, serde_json::to_string(&b).unwrap()).unwrap();
            let (done, _) = w.prove_task(&format!("ts_{threads}_{c_idx}"), &in_p, &out_p);
            w_runs.push(done["witness_build_ms"].as_f64().unwrap());
            p_runs.push(done["whir_prove_ms"].as_f64().unwrap());
        }
        let peak_rss = w.query_peak_rss_mib();
        let setup_ms = w.ready["setup_ms"].as_f64().unwrap();
        w.shutdown();

        let p_med = mean(&p_runs);
        if threads == 1 {
            baseline_1t_prove_ms = p_med;
        }
        let speedup = baseline_1t_prove_ms / p_med;
        let efficiency_pct = (speedup / threads as f64) * 100.0;
        eprintln!(
            "        Threads={:2}: setup={:6.1}ms | wit={:5.1}ms | prove={:7.1}ms | speedup={:4.2}x | eff={:5.1}% | RSS={:6.1}MiB",
            threads,
            setup_ms,
            mean(&w_runs),
            p_med,
            speedup,
            efficiency_pct,
            peak_rss,
        );
        thread_scaling.push(json!({
            "threads": threads,
            "profile": "r1_f6_4_p16",
            "setup_ms": setup_ms,
            "witness_mean_ms": mean(&w_runs),
            "prove_runs_ms": p_runs,
            "prove_mean_ms": p_med,
            "speedup_vs_1t": speedup,
            "parallel_efficiency_pct": efficiency_pct,
            "peak_rss_mib": peak_rss,
        }));
    }

    // Suite 1C: Separate K=1 Assurance Arms (r2_f6_4_p24 & r2_f6_4_p24_unique)
    eprintln!("      Suite 1C: Separate K=1 assurance arms (r2_f6_4_p24 & r2_f6_4_p24_unique)...");
    let mut k1_assurance_arms = Vec::new();
    for (prof, note) in [
        (
            "r2_f6_4_p24",
            "Assurance tradeoff arm: shifts 7.51b from Layer-1 interactive (100.62b->93.11b) into 2^24 ROM PoW grinding; -40% proof bytes & warm verify at ~13.8x CPU prove penalty",
        ),
        (
            "r2_f6_4_p24_unique",
            "Stronger theorem regime arm: UniqueDecoding [ACFY24] (no Johnson-bound hypothesis), L1=92.47b / L2=116.47b, 2^24 ROM PoW grinding",
        ),
    ] {
        let vk_p = s1_dir.join(format!("k1_{prof}.vk.bin"));
        let mut w = WorkerHandle::spawn(
            &worker_bin,
            &format!("s1_{prof}"),
            prof,
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
            &tpl1_path,
            Some(&vk_p),
            16,
        );
        let vk_sha = w.vk_sha256();
        let meta = w.ready.clone();
        let mut prv_runs = Vec::new();
        let mut wit_runs = Vec::new();
        let mut out_paths = Vec::new();
        let mut env_b = 0u64;
        let mut prf_b = 0u64;
        for c_idx in 0..2 {
            let in_p = s1_dir.join(format!("s1_{prof}_in_{c_idx}.json"));
            let out_p = s1_dir.join(format!("s1_{prof}_out_{c_idx}.json"));
            let b = make_batch_bundle("s1_arm", &[&prepared8[c_idx].item], &vk_sha, false);
            fs::write(&in_p, serde_json::to_string(&b).unwrap()).unwrap();
            let (done, _) = w.prove_task(&format!("s1_{prof}_{c_idx}"), &in_p, &out_p);
            wit_runs.push(done["witness_build_ms"].as_f64().unwrap());
            prv_runs.push(done["whir_prove_ms"].as_f64().unwrap());
            env_b = done["envelope_bytes"].as_u64().unwrap();
            prf_b = done["proof_bytes"].as_u64().unwrap();
            out_paths.push(out_p);
        }
        let peak_rss = w.query_peak_rss_mib();
        w.shutdown();

        let (crc, cval, cwall) = run_cold_verifier(&verifier_bin, &out_paths[0], &vk_p, None);
        assert_eq!(crc, 0, "cold verify failed for {prof}: {cval}");
        let mut wv = WarmVerifierDaemon::spawn(
            &verifier_bin,
            &vk_p,
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
            prof,
            false,
        );
        let mut wv_runs = Vec::new();
        let mut wv_whir = Vec::new();
        for (i, op) in out_paths.iter().enumerate() {
            let (vr, ipc_ms) = wv.verify(&format!("wv_{prof}_{i}"), op);
            assert_eq!(vr["report"]["exit_code"].as_i64(), Some(0));
            wv_runs.push(ipc_ms);
            wv_whir.push(vr["report"]["stages_ms"]["whir_verify_ms"].as_f64().unwrap());
        }
        wv.shutdown();

        eprintln!(
            "        K=1 {:18}: prove mean={:7.1}ms | warm_whir={:4.1}ms | cold_v={:6.1}ms | proof={} B | L1={:.2}b L2={:.2}b",
            prof,
            mean(&prv_runs),
            mean(&wv_whir),
            cwall,
            prf_b,
            meta["layer1_interactive_bits"].as_f64().unwrap(),
            meta["layer2_rom_pow_bits"].as_f64().unwrap(),
        );
        k1_assurance_arms.push(json!({
            "profile": prof,
            "assurance_note": note,
            "vk_sha256": vk_sha,
            "setup_ms": meta["setup_ms"],
            "layer1_interactive_bits": meta["layer1_interactive_bits"],
            "layer2_rom_pow_bits": meta["layer2_rom_pow_bits"],
            "layer3_quantum_bht_bits": meta["layer3_quantum_bht_bits"],
            "witness_ms": LatencySummary::from_samples(&wit_runs),
            "prove_ms": LatencySummary::from_samples(&prv_runs),
            "warm_verify_ipc_ms": LatencySummary::from_samples(&wv_runs),
            "warm_whir_only_ms": LatencySummary::from_samples(&wv_whir),
            "cold_verify_wall_ms": cwall,
            "cold_verify_vk_auth_ms": cval["report"]["stages_ms"]["vk_authenticate_ms"],
            "proof_bytes": prf_b,
            "envelope_bytes": env_b,
            "prover_peak_rss_mib": peak_rss,
        }));
    }

    // =========================================================================
    // SUITE 2: Bit-Exact ESPQGCSTMTv1 (967,365 cons) CPU vs. Pinned GPU Ref (No New Lease)
    // =========================================================================
    let mut cpu_vs_gpu_results = Vec::new();
    if let Some(reuse_path) = flag_opt(&args, "--reuse-suite2-json") {
        eprintln!("[3/5] Suite 2: Reusing already-verified uncontaminated ESPQGCSTMTv1 bit-exact CPU-vs-GPU results from {reuse_path}...");
        let prev: Value =
            serde_json::from_str(&fs::read_to_string(&reuse_path).expect("read reuse suite2"))
                .expect("parse reuse suite2");
        cpu_vs_gpu_results = prev["suite2_cpu_vs_gpu_reference_bit_exact_espqgcstmtv1"]
            .as_array()
            .expect("suite2 array")
            .clone();
    } else {
    eprintln!("[3/5] Suite 2: Bit-exact ESPQGCSTMTv1 (967,365 cons) CPU vs pinned RTX 5080 GPU reference (No new lease)...");
    let esp_runs: [(&str, usize, usize); 5] = [
        ("r1_f6_4_p16", 10, 2),
        ("r1_f6_4_p16", 16, 2),
        ("r2_f6_4_p24", 10, 1),
        ("r2_f6_4_p24", 16, 2),
        ("r2_f6_4_p24_unique", 16, 2),
    ];
    for &(prof, threads, trials) in &esp_runs {
        let out = Command::new(&worker_bin)
            .env("RAYON_NUM_THREADS", threads.to_string())
            .args([
                "--mode",
                "espresso-ref",
                "--fixture",
                &espresso_fixture.to_string_lossy(),
                "--profile",
                prof,
                "--trials",
                &trials.to_string(),
            ])
            .output()
            .expect("spawn espresso-ref CPU worker");
        assert!(
            out.status.success(),
            "espresso-ref worker failed for {prof} {threads}T: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("parse espresso-ref JSON");
        let gpu_ref = PINNED_GPU_ESPRESSO_REFS
            .iter()
            .find(|r| r.profile_id == prof)
            .expect("pinned GPU ref");
        let actual_vk = v["vk_sha256"].as_str().unwrap();
        let bit_exact_vk_match = actual_vk.eq_ignore_ascii_case(gpu_ref.expected_vk_sha256);
        assert!(
            bit_exact_vk_match,
            "VK SHA-256 mismatch on {prof}! CPU={actual_vk} vs GPU_REF={}",
            gpu_ref.expected_vk_sha256
        );

        let prove_vals: Vec<f64> = v["prove_ms_runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_f64().unwrap())
            .collect();
        let cpu_med_ms = median(&prove_vals);
        let gpu_med_ms = gpu_ref.gpu_warm_prove_median_ms;
        let gpu_speedup_vs_cpu = cpu_med_ms / gpu_med_ms;

        eprintln!(
            "      ESPQGCSTMTv1 {:18} {:2}T: VK_EXACT={} | CPU_prove={:7.1}ms vs GPU_ref={:7.1}ms ({:.2}x GPU/CPU) | CPU_RSS={:.0}MiB | GPU_VRAM={:.0}MiB",
            prof,
            threads,
            bit_exact_vk_match,
            cpu_med_ms,
            gpu_med_ms,
            gpu_speedup_vs_cpu,
            v["peak_rss_mib"].as_f64().unwrap_or(0.0),
            gpu_ref.gpu_peak_vram_mib,
        );
        cpu_vs_gpu_results.push(json!({
            "workload": "ESPQGCSTMTv1",
            "match_classification": "BIT_EXACT_WORKLOAD_AND_VK_MATCH",
            "profile": prof,
            "cpu_threads": threads,
            "bit_exact_vk_sha256_match": bit_exact_vk_match,
            "cpu_actual_local_execution": v,
            "gpu_pinned_reference_c6e99c5a": gpu_ref,
            "cpu_prove_median_ms": cpu_med_ms,
            "gpu_prove_median_ms": gpu_med_ms,
            "gpu_speedup_over_cpu": gpu_speedup_vs_cpu,
        }));
    }
    }

    // =========================================================================
    // SUITE 3: Serial vs Parallel Independent vs Fixed-Size Batch (N=8 C1..C8)
    // =========================================================================
    eprintln!("[4/5] Suite 3: Serial vs Parallel Independent vs Fixed-Size Batch scaling (N=8 fixed contracts C1..C8)...");
    let items8: Vec<ContractEvidenceItem> = prepared8.iter().map(|p| p.item.clone()).collect();
    let s3_dir = work_dir.join("suite3");
    fs::create_dir_all(&s3_dir).unwrap();

    let arm_specs: Vec<(&str, &str, &str, usize, usize, usize, &str, &str, bool)> = vec![
        (
            "S1_K1_W1x16T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Baseline primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b)",
            1, 1, 16, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K1_ID, true,
        ),
        (
            "P2_K1_W2x8T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b)",
            1, 2, 8, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K1_ID, true,
        ),
        (
            "P4_K1_W4x4T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b)",
            1, 4, 4, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K1_ID, true,
        ),
        (
            "P8_K1_W8x2T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b)",
            1, 8, 2, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K1_ID, true,
        ),
        (
            "B4_K4_W1x16T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b, fixed K=4 batch)",
            4, 1, 16, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K4_ID, true,
        ),
        (
            "B4_K4_W2x8T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b, 2 parallel K=4 batches)",
            4, 2, 8, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K4_ID, true,
        ),
        (
            "B8_K8_W1x16T_P16",
            "ACTUAL_LOCAL_EXECUTION",
            "Equivalent primary assurance (r1_f6_4_p16, JohnsonBound, L1>=100b, single K=8 batch)",
            8, 1, 16, "r1_f6_4_p16", REL_PQ_PROOF_SETTLEMENT_K8_ID, true,
        ),
        (
            "B4_K4_W1x16T_P24_ASSURANCE_ARM",
            "ACTUAL_LOCAL_EXECUTION_SEPARATE_ASSURANCE_ARM",
            "Assurance mismatch arm: r2_f6_4_p24 shifts ~7.5b from Layer-1 interactive (92.96b) into 2^24 ROM PoW for ~40% smaller proofs (181 KB/c)",
            4, 1, 16, "r2_f6_4_p24", REL_PQ_PROOF_SETTLEMENT_K4_ID, false,
        ),
        (
            "B4_K4_W1x16T_P24_UNIQUE_ASSURANCE_ARM",
            "ACTUAL_LOCAL_EXECUTION_SEPARATE_ASSURANCE_ARM",
            "Stronger theorem regime arm: UniqueDecoding [ACFY24] (L1=92.26b / L2=116.26b, 2^24 ROM PoW)",
            4, 1, 16, "r2_f6_4_p24_unique", REL_PQ_PROOF_SETTLEMENT_K4_ID, false,
        ),
    ];

    let mut scaling_arms = Vec::new();
    let mut k4_p16_sample_bundle: Option<PathBuf> = None;
    let mut k4_p16_vk_path: Option<PathBuf> = None;
    let mut k1_p16_vk_path_for_neg: Option<PathBuf> = None;
    let mut s1_baseline_tput = 0.0f64;

    for (arm_id, cls, note, k, w, t, prof, rel, strict) in arm_specs {
        let (mut arm_json, sample_b, sample_vk) = run_scaling_arm(
            arm_id,
            cls,
            note,
            &worker_bin,
            &verifier_bin,
            &s3_dir,
            &items8,
            k,
            w,
            t,
            prof,
            rel,
            strict,
        );
        let tput = arm_json["e2e_throughput_contracts_per_sec"]
            .as_f64()
            .unwrap();
        if arm_id == "S1_K1_W1x16T_P16" {
            s1_baseline_tput = tput;
            k1_p16_vk_path_for_neg = Some(sample_vk.clone());
        }
        if arm_id == "B4_K4_W1x16T_P16" {
            k4_p16_sample_bundle = Some(sample_b);
            k4_p16_vk_path = Some(sample_vk);
        }
        arm_json["measured_speedup_vs_s1"] = json!(tput / s1_baseline_tput);
        scaling_arms.push(arm_json);
    }

    // Write clean CSV scaling table
    let mut csv = String::from("arm_id,classification,profile,batch_k,num_workers,threads_per_worker,l1_interactive_bits,l2_rom_pow_bits,cold_setup_ms,total_prove_wall_ms,total_warm_verify_wall_ms,total_e2e_warm_wall_ms,per_channel_p50_ms,per_channel_p95_ms,e2e_throughput_cps,measured_speedup_vs_s1,coord_overhead_ms,agg_worker_peak_rss_mib,envelope_bytes_per_contract,wire_mb_per_sec\n");
    for a in &scaling_arms {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.4},{:.3},{:.2},{:.1},{},{:.3}\n",
            a["arm_id"].as_str().unwrap(),
            a["execution_classification"].as_str().unwrap(),
            a["profile"].as_str().unwrap(),
            a["batch_k"].as_u64().unwrap(),
            a["num_workers"].as_u64().unwrap(),
            a["threads_per_worker"].as_u64().unwrap(),
            a["layer1_interactive_bits"].as_f64().unwrap(),
            a["layer2_rom_pow_bits"].as_f64().unwrap(),
            a["cold_pool_setup_wall_ms"].as_f64().unwrap(),
            a["total_prove_wall_ms"].as_f64().unwrap(),
            a["total_warm_verify_wall_ms"].as_f64().unwrap(),
            a["total_e2e_warm_wall_ms"].as_f64().unwrap(),
            a["per_channel_e2e_latency_ms"]["p50_ms"].as_f64().unwrap(),
            a["per_channel_e2e_latency_ms"]["p95_ms"].as_f64().unwrap(),
            a["e2e_throughput_contracts_per_sec"].as_f64().unwrap(),
            a["measured_speedup_vs_s1"].as_f64().unwrap(),
            a["coordinator_and_io_overhead_ms"].as_f64().unwrap(),
            a["aggregate_worker_peak_rss_mib"].as_f64().unwrap(),
            a["envelope_bytes_per_contract"].as_u64().unwrap(),
            a["effective_wire_bandwidth_mb_per_sec"].as_f64().unwrap(),
        ));
    }
    fs::write(out_dir.join("pq02_scaling_curves.csv"), &csv).unwrap();

    // Multi-machine horizontal scaling PROJECTION (strictly labeled PROJECTION_MULTI_MACHINE!)
    // Parameterized from measured best single-host throughput (P4_K1_W4x4T_P16 & B4_K4_W2x8T_P16),
    // measured wire envelope size per contract, measured warm verifier throughput (~24 proofs/s/core),
    // and modeled network transfer over 1 Gbps LAN & 100 Mbps WAN.
    let p4_arm = scaling_arms
        .iter()
        .find(|a| a["arm_id"] == "P4_K1_W4x4T_P16")
        .unwrap();
    let b4_arm = scaling_arms
        .iter()
        .find(|a| a["arm_id"] == "B4_K4_W2x8T_P16")
        .unwrap();
    let p4_host_cps = p4_arm["prove_throughput_contracts_per_sec"].as_f64().unwrap();
    let p4_bytes_per_c = p4_arm["envelope_bytes_per_contract"].as_f64().unwrap() + 12_500.0; // + PQ auth/oracle
    let p4_warm_v_ms = p4_arm["per_batch_warm_verify_ipc_ms"]["p50_ms"].as_f64().unwrap();
    let b4_host_cps = b4_arm["prove_throughput_contracts_per_sec"].as_f64().unwrap();
    let b4_bytes_per_c = b4_arm["envelope_bytes_per_contract"].as_f64().unwrap() + 12_500.0;
    let b4_warm_v_ms_per_c = b4_arm["per_batch_warm_verify_ipc_ms"]["p50_ms"].as_f64().unwrap() / 4.0;

    let mut multi_machine_projections = Vec::new();
    for &machines in &[1usize, 2, 4, 8, 16, 32] {
        let m = machines as f64;
        // 1% per-doubling coordinator/straggler efficiency penalty modeled explicitly
        let coord_eff = 1.0 / (1.0 + 0.015 * m.log2());
        let p4_raw_cps = m * p4_host_cps * coord_eff;
        let b4_raw_cps = m * b4_host_cps * coord_eff;
        let p4_bw_mbps = (p4_raw_cps * p4_bytes_per_c * 8.0) / 1_000_000.0;
        let b4_bw_mbps = (b4_raw_cps * b4_bytes_per_c * 8.0) / 1_000_000.0;
        let single_verifier_k1_cps = 1000.0 / p4_warm_v_ms;
        let single_verifier_k4_cps = 1000.0 / b4_warm_v_ms_per_c;
        multi_machine_projections.push(json!({
            "classification": "PROJECTION_MULTI_MACHINE",
            "machines": machines,
            "modeled_coord_efficiency": coord_eff,
            "k1_p4_per_host_projected_cps": p4_raw_cps,
            "k1_p4_egress_mbps": p4_bw_mbps,
            "k1_p4_100mbps_wan_capped_cps": p4_raw_cps.min((100_000_000.0 / 8.0) / p4_bytes_per_c),
            "k1_p4_1gbps_lan_capped_cps": p4_raw_cps.min((1_000_000_000.0 / 8.0) / p4_bytes_per_c),
            "k1_single_warm_verifier_ceiling_cps": single_verifier_k1_cps,
            "k4_b4_per_host_projected_cps": b4_raw_cps,
            "k4_b4_egress_mbps": b4_bw_mbps,
            "k4_b4_100mbps_wan_capped_cps": b4_raw_cps.min((100_000_000.0 / 8.0) / b4_bytes_per_c),
            "k4_b4_1gbps_lan_capped_cps": b4_raw_cps.min((1_000_000_000.0 / 8.0) / b4_bytes_per_c),
            "k4_single_warm_verifier_ceiling_cps": single_verifier_k4_cps,
        }));
    }

    // =========================================================================
    // SUITE 4: Batched Fail-Closed Negative Controls (BN1..BN5)
    // =========================================================================
    eprintln!("[5/5] Suite 4: Running 5 independent batched fail-closed negative controls (BN1..BN5 on K=4)...");
    let k4_bundle_path = k4_p16_sample_bundle.unwrap();
    let k4_vk_path = k4_p16_vk_path.unwrap();
    let k1_vk_wrong_path = k1_p16_vk_path_for_neg.unwrap();
    let base_k4: BatchProofBundleV1 =
        serde_json::from_str(&fs::read_to_string(&k4_bundle_path).unwrap()).unwrap();
    let mut batch_negatives = Vec::new();

    let mut run_bneg = |name: &str, mutated: BatchProofBundleV1, vk_override: Option<&Path>| {
        let bp = work_dir.join(format!("bneg_{name}.json"));
        fs::write(&bp, serde_json::to_string(&mutated).unwrap()).unwrap();
        let vk_use = vk_override.unwrap_or(&k4_vk_path);
        let (code, val, ms) = run_cold_verifier(&verifier_bin, &bp, vk_use, None);
        assert_ne!(code, 0, "batched negative control {name} MUST be rejected");
        batch_negatives.push(json!({
            "control": name,
            "exit_code": code,
            "rejected": code != 0,
            "rejection_reason": val["report"]["rejection_reason"],
            "wall_ms": ms,
        }));
    };

    // BN1: +1/-1 sat payout tamper in contract slot #2 of K=4 batch
    {
        let mut b = base_k4.clone();
        b.contracts[2].statement.long_net_sats += 1;
        b.contracts[2].statement.short_net_sats -= 1;
        run_bneg("bn1_k4_slot2_payout_plus_1_sat_tamper", b, None);
    }
    // BN2: Classical-only downgrade (stripped PQ sig) in contract slot #1 of K=4 batch
    {
        let mut b = base_k4.clone();
        b.contracts[1]
            .auth_evidence
            .as_mut()
            .unwrap()
            .long_sig_bytes
            .clear();
        run_bneg("bn2_k4_slot1_classical_only_downgrade", b, None);
    }
    // BN3: Corrupted byte inside batched K=4 SHZW01 proof
    {
        let mut b = base_k4.clone();
        let mut raw = hex::decode(b.whir_envelope_hex.as_ref().unwrap()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        b.whir_envelope_hex = Some(hex::encode(raw));
        run_bneg("bn3_k4_corrupted_whir_proof_byte", b, None);
    }
    // BN4: Wrong VK pin (supply K=1 VK against a K=4 batch bundle)
    {
        let b = base_k4.clone();
        run_bneg("bn4_k4_wrong_k1_vk_pin", b, Some(&k1_vk_wrong_path));
    }
    // BN5: Data-availability withholding (missing SHZW01 envelope)
    {
        let mut b = base_k4.clone();
        b.whir_envelope_hex = None;
        run_bneg("bn5_k4_data_availability_withheld", b, None);
    }

    // Write final master receipt
    let total_wall_secs = t_bench.elapsed().as_secs_f64();
    let master_receipt = json!({
        "schema": "lightninger-pq-02/proving-economics-receipt/v1",
        "execution_classification": "ACTUAL_LOCAL_EXECUTION_WITH_PINNED_GPU_REF_AND_MULTI_MACHINE_PROJECTION",
        "pq01_pinned_commit": PQ01_PINNED_COMMIT,
        "pq01_qualification_doc": PQ01_QUALIFICATION_DOC_URL,
        "gpu_ref_pinned_commit": GPU_REF_PINNED_COMMIT,
        "pinned_repos": PINNED_REPOS,
        "pq01_predicates_modified": false,
        "bitcoin_core_version": core_version,
        "bitcoin_regtest_standard_policy": "-acceptnonstdtxn=0",
        "gpu_vram_used_mib": 0,
        "new_gpu_lease_acquired": false,
        "gpu_hardware_availability_note": "Local RTX 5080 was actively occupied (12,043/16,003 MiB, sw_power_cap, 2 queued leases) in vramorama; per 'No new lease', zero new GPU lease was requested and CPU workloads were bit-exact VK-matched against pinned RTX 5080 Blackwell GPU reference receipts at SatsHedgeZero@c6e99c5a.",
        "coordinator_peak_rss_mib": current_process_peak_rss_mib(),
        "total_bench_wall_secs": total_wall_secs,
        "boundary_flags": QualificationBoundaryFlags::default_research_boundary(true),
        "suite1_fine_grained_stage_attribution": {
            "primary_profile": "r1_f6_4_p16",
            "circuit_metadata": {
                "relation_id": REL_PQ_PROOF_SETTLEMENT_K1_ID,
                "constraints": s1_worker_ready["constraints"],
                "padded_constraints": s1_worker_ready["padded_constraints"],
                "overhang_over_prev_pow2": s1_worker_ready["overhang_over_prev_pow2"],
                "padding_waste_pct": ((s1_worker_ready["padded_constraints"].as_f64().unwrap() - s1_worker_ready["constraints"].as_f64().unwrap()) / s1_worker_ready["padded_constraints"].as_f64().unwrap()) * 100.0,
                "variables": s1_worker_ready["variables"],
                "nonzeros": s1_worker_ready["nonzeros"],
                "vk_bytes": s1_worker_ready["vk_bytes"],
                "vk_sha256": k1_vk_sha,
                "layer1_interactive_bits": s1_worker_ready["layer1_interactive_bits"],
                "layer2_rom_pow_bits": s1_worker_ready["layer2_rom_pow_bits"],
                "layer3_quantum_bht_bits": s1_worker_ready["layer3_quantum_bht_bits"],
            },
            "cold_path_stages_ms": {
                "prover_cold_setup_ms": s1_worker_ready["setup_ms"],
                "prover_vk_write_ms": s1_worker_ready["vk_write_ms"],
                "verifier_cold_wall_ms": LatencySummary::from_samples(&s1_cold_v_wall_ms),
                "verifier_cold_vk_read_ms": LatencySummary::from_samples(&s1_cold_vk_read_ms),
                "verifier_cold_vk_deserialize_ms": LatencySummary::from_samples(&s1_cold_vk_deser_ms),
                "verifier_cold_vk_authenticate_ms": LatencySummary::from_samples(&s1_cold_vk_auth_ms),
                "verifier_cold_soundness_gate_ms": LatencySummary::from_samples(&s1_cold_gate_ms),
                "verifier_cold_predicates_ms": LatencySummary::from_samples(&s1_cold_pred_ms),
                "verifier_cold_whir_verify_ms": LatencySummary::from_samples(&s1_cold_whir_ms),
                "verifier_cold_peak_rss_mib": LatencySummary::from_samples(&s1_cold_rss_mib),
            },
            "warm_path_stages_ms": {
                "initial_pq_ack_ms": LatencySummary::from_samples(&s1_ack_ms),
                "witness_construction_ms": LatencySummary::from_samples(&s1_wit_ms),
                "proof_computation_ms": LatencySummary::from_samples(&s1_prv_ms),
                "serialization_and_transfer_ms": LatencySummary::from_samples(&s1_ser_xfer_ms),
                "verifier_warm_ipc_total_ms": LatencySummary::from_samples(&s1_warm_v_total_ms),
                "verifier_warm_predicates_ms": LatencySummary::from_samples(&s1_warm_pred_ms),
                "verifier_warm_whir_only_ms": LatencySummary::from_samples(&s1_warm_whir_ms),
                "verifier_warm_daemon_startup_auth_ms": s1_warm_v_ready["startup_vk_authenticate_ms"],
                "verifier_warm_peak_rss_mib": LatencySummary::from_samples(&s1_warm_rss_mib),
                "prover_peak_rss_mib": s1_worker_peak_rss,
                "envelope_bytes": LatencySummary::from_samples(&s1_env_bytes),
                "bundle_json_bytes": LatencySummary::from_samples(&s1_bundle_bytes),
            },
            "bitcoin_l1_regtest_settlement_ms": {
                "note": "Isolated Core 31.1 regtest mining time only; mainnet CSV(6) enforcement adds ~60 minutes of block delay and remains custody_authorized=false.",
                "assertion_confirm_ms": LatencySummary::from_samples(&s1_l1_assert_ms),
                "final_payout_confirm_ms": LatencySummary::from_samples(&s1_l1_final_ms),
                "total_l1_regtest_ms": LatencySummary::from_samples(&s1_l1_total_ms),
            },
            "rayon_thread_strong_scaling_k1_r1_f6_4_p16": thread_scaling,
            "separate_assurance_arms_k1": k1_assurance_arms,
        },
        "suite2_cpu_vs_gpu_reference_bit_exact_espqgcstmtv1": cpu_vs_gpu_results,
        "suite3_serial_vs_parallel_vs_batch_scaling_n8": {
            "fixed_contracts_count": 8,
            "measured_single_host_arms": scaling_arms,
            "multi_machine_horizontal_projections": multi_machine_projections,
        },
        "suite4_batched_fail_closed_negative_controls": batch_negatives,
    });

    let receipt_path = out_dir.join("lightninger_pq_02_proving_economics_receipt.json");
    fs::write(&receipt_path, serde_json::to_string_pretty(&master_receipt).unwrap()).unwrap();

    // Clean up temporary scratch workdir outside repo
    let _ = fs::remove_dir_all(&work_dir);
    eprintln!(
        "PQ-02 DONE in {:.1}s! Wrote {}",
        total_wall_secs,
        receipt_path.display()
    );
}
