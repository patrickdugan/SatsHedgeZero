//! Zero-swap work-conserving settlement scheduler engine for `LIGHTNINGER-BETA-02`.
//!
//! Integrates unmodified `shz-batch01-worker` (prover workers) and unmodified
//! `shz-batch01-verifier` (independent pure-CPU verifier, zero CUDA DLLs) behind three
//! explicit zero-swap operational profiles:
//! - `OperationalProfile::LatencyFirst`: `P` (`1..=4`) pre-warmed `K = 1` workers (`0 ms` idle
//!   wait) serving independent channels in parallel while strictly serializing sequential
//!   single-channel causal updates via `seq_channels_in_flight`.
//! - `OperationalProfile::BandwidthFirst`: EVERY rung in `config.allowed_rungs` (default
//!   `{1, 2, 4}`, `9,050 MiB <= 10,240 MiB`) pre-warmed at startup with a work-conserving idle
//!   window (`250 ms` default) and ZERO runtime rung spawns or evictions
//!   (`runtime_cold_rung_swaps == 0` hard invariant).
//! - `OperationalProfile::FallbackSingle`: single pre-warmed `K = 1` worker (`0 ms` wait) for
//!   minimal-footprint deterministic fallback and rollback.
//!
//! Every committed batch is:
//! 1. Proved by an isolated unmodified `shz-batch01-worker`,
//! 2. Independently verified by an unmodified `shz-batch01-verifier serve`,
//! 3. Optionally anchored on isolated Bitcoin Core regtest via a serialized `SHZRC02\0` + 32-byte
//!    checkpoint `OP_RETURN` transaction (`rpc_lock`),
//! 4. Independently checked for exact zero-fee satoshi conservation (`verify_and_record_settlement_entry`),
//! 5. Persisted atomically to fsync'd `da_store/<sha256>.shzw01`, receipt JSON, and append-only WAL.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write as FmtWrite,
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shz_margin::{CollateralAsset, InverseContractSpec, ZeroFeePolicy};
use shz_pq_proof_settlement::{
    oracle_evidence::verify_oracle_evidence_predicate,
    pq_auth::verify_participant_auth_predicate,
    replay::LatencySummary,
    state_validity::{compute_net_payout_allocation, verify_state_validity_predicate},
    statement::{
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, sha256,
    },
    whir_envelope::sha256_hex,
};
use shz_whir_batch_01::{
    batch_protocol::{
        ActiveSettlementItem, BATCH01_BUNDLE_SCHEMA, BatchTopology, WhirBatch01BundleV1,
        canonical_inactive_pad_statement,
    },
    batch_relation_id,
};

use crate::{
    ProcessResourceSample, RC02_PINNED_REFS, RcCustodyBoundary,
    assurance::{AssuranceAuditReport, build_assurance_audit_report},
    config::RcServiceConfig,
    current_unix_ms,
    payout_ledger::{
        ChannelLifecyclePhase, ChannelPayoutEntry, PayoutAccountingLedger,
        recompute_ledger_from_receipts, verify_and_record_settlement_entry,
    },
    profiles::{OperationalProfile, select_zero_swap_rung, total_prewarm_rss_mib},
    query_process_resources,
    wal::{AdmittedSettlement, CommittedBatchMeta, DurableRcStore, channel_key_for_item},
};

pub const RC02_OP_RETURN_TAG: &[u8; 8] = b"SHZRC02\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitSettlementRequest {
    pub topology: BatchTopology,
    pub item: ActiveSettlementItem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionOutcome {
    pub http_status: u16,
    pub code: String,
    pub admission_id: Option<String>,
    pub queue_depth: usize,
    pub max_queue_depth: usize,
    pub retry_after_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegtestRpcTarget {
    pub bitcoin_cli_path: PathBuf,
    pub datadir: PathBuf,
    pub rpc_port: u16,
    pub rpc_user: String,
    pub rpc_password: String,
    pub miner_addr: String,
}

impl RegtestRpcTarget {
    fn cli(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.bitcoin_cli_path)
            .arg("-regtest")
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg(format!("-rpcport={}", self.rpc_port))
            .arg(format!("-rpcuser={}", self.rpc_user))
            .arg(format!("-rpcpassword={}", self.rpc_password))
            .args(args)
            .output()
            .map_err(|e| format!("spawn bitcoin-cli: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "bitcoin-cli {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Broadcasts and mines a 40-byte `OP_RETURN` checkpoint (`b"SHZRC02\0"` + 32-byte digest)
    /// on isolated Bitcoin Core regtest.
    pub fn anchor_op_return_checkpoint(
        &self,
        checkpoint_digest: &[u8; 32],
    ) -> Result<(String, u64, f64), String> {
        let t0 = Instant::now();
        let mut payload = Vec::with_capacity(40);
        payload.extend_from_slice(RC02_OP_RETURN_TAG);
        payload.extend_from_slice(checkpoint_digest);
        let data_hex = hex::encode(&payload);
        let outputs_json = format!("[{{\"data\":\"{data_hex}\"}}]");
        let raw = self.cli(&["createrawtransaction", "[]", &outputs_json])?;
        let funded_s = self.cli(&["fundrawtransaction", &raw])?;
        let funded: Value = serde_json::from_str(&funded_s).map_err(|e| e.to_string())?;
        let funded_hex = funded["hex"].as_str().ok_or("missing funded hex")?;
        let signed_s = self.cli(&["signrawtransactionwithwallet", funded_hex])?;
        let signed: Value = serde_json::from_str(&signed_s).map_err(|e| e.to_string())?;
        if signed["complete"].as_bool() != Some(true) {
            return Err("incomplete wallet signature on batch anchor tx".into());
        }
        let signed_hex = signed["hex"].as_str().ok_or("missing signed hex")?;
        let txid = self.cli(&["sendrawtransaction", signed_hex])?;
        self.cli(&["generatetoaddress", "1", &self.miner_addr])?;
        let confirm_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let tx_info_s = self.cli(&["getrawtransaction", &txid, "true"])?;
        let tx_info: Value = serde_json::from_str(&tx_info_s).map_err(|e| e.to_string())?;
        let vbytes = tx_info["vsize"].as_u64().unwrap_or(0);
        let raw_onchain = tx_info["hex"].as_str().unwrap_or("");
        if !raw_onchain.contains(&data_hex) {
            return Err(format!("anchored OP_RETURN missing in mined tx {txid}"));
        }
        Ok((txid, vbytes, confirm_ms))
    }
}

struct ManagedWorker {
    capacity_k: usize,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    vk_sha256: String,
    setup_ms: f64,
}

impl ManagedWorker {
    fn spawn(
        worker_bin: &Path,
        worker_id: &str,
        profile: &str,
        capacity_k: usize,
        vk_path: &Path,
        threads: usize,
        expected_vk_pin: Option<&str>,
    ) -> Result<Self, String> {
        let relation_id = batch_relation_id(capacity_k);
        let mut cmd = Command::new(worker_bin);
        cmd.env("RAYON_NUM_THREADS", threads.to_string())
            .args([
                "--worker-id",
                worker_id,
                "--profile",
                profile,
                "--relation-id",
                &relation_id,
                "--capacity-k",
                &capacity_k.to_string(),
                "--vk-out",
                &vk_path.to_string_lossy(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn shz-batch01-worker K={capacity_k}: {e}"))?;
        let stdin = child.stdin.take().ok_or("worker missing stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or("worker missing stdout")?);
        let mut line = String::new();
        if let Err(e) = stdout.read_line(&mut line) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("read worker READY: {e}"));
        }
        let ready: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("parse worker READY ({e}): {line}"));
            }
        };
        if ready["event"] != "READY" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("unexpected worker startup message: {ready}"));
        }
        let Some(vk_sha256) = ready["vk_sha256"].as_str().map(str::to_owned) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("worker READY missing vk_sha256".into());
        };
        if let Some(pin) = expected_vk_pin
            && !vk_sha256.eq_ignore_ascii_case(pin)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "VK_PIN_MISMATCH K={capacity_k}: worker produced {vk_sha256}, config pins {pin}"
            ));
        }
        let setup_ms = ready["setup_ms"].as_f64().unwrap_or(0.0);
        Ok(Self {
            capacity_k,
            child,
            stdin,
            stdout,
            vk_sha256,
            setup_ms,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn prove_task(
        &mut self,
        task_id: &str,
        in_path: &Path,
        out_path: &Path,
    ) -> Result<(Value, f64), String> {
        let t0 = Instant::now();
        let req = json!({
            "task_id": task_id,
            "in_bundle_path": in_path.to_string_lossy(),
            "out_bundle_path": out_path.to_string_lossy(),
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap())
            .map_err(|e| format!("write worker task: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("flush worker task: {e}"))?;
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(|e| format!("read worker DONE: {e}"))?;
        let rt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let done: Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("parse worker DONE ({e}): {line}"))?;
        if done["event"] != "DONE" {
            return Err(format!("worker returned non-DONE: {done}"));
        }
        Ok((done, rt_ms))
    }

    fn shutdown_with_accounting(mut self) -> ProcessResourceSample {
        let sample = query_process_resources(self.child.id());
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
        sample
    }
}

struct ManagedWarmVerifier {
    capacity_k: usize,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    vk_sha256: String,
}

impl ManagedWarmVerifier {
    fn spawn(
        verifier_bin: &Path,
        vk_path: &Path,
        capacity_k: usize,
        profile: &str,
        strict_interactive: bool,
    ) -> Result<Self, String> {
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
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn shz-batch01-verifier serve K={capacity_k}: {e}"))?;
        let stdin = child.stdin.take().ok_or("verifier missing stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or("verifier missing stdout")?);
        let mut line = String::new();
        if let Err(e) = stdout.read_line(&mut line) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("read verifier READY: {e}"));
        }
        let ready: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("parse verifier READY ({e}): {line}"));
            }
        };
        if ready["event"] != "READY" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("verifier startup failed: {ready}"));
        }
        let Some(vk_sha256) = ready["vk_sha256"].as_str().map(str::to_owned) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("verifier READY missing vk_sha256".into());
        };
        Ok(Self {
            capacity_k,
            child,
            stdin,
            stdout,
            vk_sha256,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn verify(&mut self, req_id: &str, bundle_path: &Path) -> Result<(Value, f64), String> {
        let t0 = Instant::now();
        let req = json!({
            "req_id": req_id,
            "bundle_path": bundle_path.to_string_lossy(),
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap())
            .map_err(|e| format!("write verifier req: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("flush verifier req: {e}"))?;
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(|e| format!("read verifier resp: {e}"))?;
        let ipc_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let resp: Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("parse verifier resp ({e}): {line}"))?;
        Ok((resp, ipc_ms))
    }

    fn shutdown_with_accounting(mut self) -> ProcessResourceSample {
        let sample = query_process_resources(self.child.id());
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
        sample
    }
}

/// Executes unmodified `shz-batch01-verifier cold` in a fresh OS process to independently
/// audit a persisted batch bundle against its pinned verifying key.
pub fn run_independent_cold_verifier(
    verifier_bin: &Path,
    bundle_path: &Path,
    vk_path: &Path,
) -> (i32, Value, f64) {
    let t0 = Instant::now();
    let out = match Command::new(verifier_bin)
        .args([
            "cold",
            "--bundle",
            &bundle_path.to_string_lossy(),
            "--vk",
            &vk_path.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            let raw_ms = t0.elapsed().as_secs_f64() * 1000.0;
            return (
                -1,
                json!({
                    "error": format!("spawn shz-batch01-verifier cold: {e}"),
                }),
                raw_ms,
            );
        }
    };
    let raw_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
    });
    let wall_ms = val["wall_ms"].as_f64().unwrap_or(raw_ms);
    (code, val, wall_ms)
}

#[derive(Default)]
struct ResourceAccounting {
    retired_cpu_seconds: f64,
    peak_combined_rss_mib: f64,
    live_worker_pids: BTreeSet<u32>,
    live_verifier_pids: BTreeSet<u32>,
}

struct EngineState {
    store: DurableRcStore,
    indep_queue: VecDeque<AdmittedSettlement>,
    seq_queues: BTreeMap<String, VecDeque<AdmittedSettlement>>,
    /// Per-channel causal lock: prevents >1 in-flight batch for the same sequential channel!
    seq_channels_in_flight: BTreeSet<String>,
    /// Queued/in-flight replay deduplication before WAL commit
    active_contract_ids: BTreeSet<String>,
    active_nullifier_roots: BTreeSet<String>,
    /// Tracks latest admitted/queued tip per sequential channel so multi-step bursts validate cleanly
    expected_seq_tip: BTreeMap<String, (u64, [u8; 32], [u8; 32])>,
    in_flight_batches: usize,
    seq_counter: u64,
    batch_counter: u64,
    admitted_total: u64,
    backpressure_429_total: u64,
    replay_409_total: u64,
    invalid_422_total: u64,
    l1_anchors_confirmed_total: u64,
    /// Hard zero-swap invariant counter: MUST remain 0 across the entire process lifetime!
    runtime_cold_rung_swaps: u64,
    /// Sorted unique capacity rungs pre-warmed in RAM at startup.
    prewarmed_rungs: Vec<usize>,
    /// Measured startup pre-warm setup time (ms) per rung capacity `K`.
    prewarm_setup_ms_by_rung: BTreeMap<usize, f64>,
    prover_busy_until_ms: u64,
    rungs_dispatched_counts: BTreeMap<usize, u64>,
    accounting: ResourceAccounting,
}

fn parse_admission_seq(admission_id: &str) -> Option<u64> {
    admission_id.strip_prefix("adm_")?.parse::<u64>().ok()
}

fn parse_batch_seq(batch_id: &str) -> Option<u64> {
    let rest = batch_id.strip_prefix("batch_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u64>().ok()
}

impl EngineState {
    fn total_queued(&self) -> usize {
        self.indep_queue.len()
            + self.seq_queues.values().map(VecDeque::len).sum::<usize>()
    }

    fn rebuild_live_indexes_from_store(&mut self) {
        self.indep_queue.clear();
        self.seq_queues.clear();
        self.active_contract_ids.clear();
        self.active_nullifier_roots.clear();
        self.expected_seq_tip.clear();

        // Populate expected_seq_tip from committed channel tips first (skipping uninitialized seq=0 records)
        for (ckey, tip) in &self.store.channel_tips {
            if tip.last_seq > 0
                && let (Ok(sr), Ok(nr)) = (
                    hex::decode(&tip.state_root_hex),
                    hex::decode(&tip.nullifier_root_hex),
                )
                && sr.len() == 32
                && nr.len() == 32
            {
                let mut sr_arr = [0u8; 32];
                let mut nr_arr = [0u8; 32];
                sr_arr.copy_from_slice(&sr);
                nr_arr.copy_from_slice(&nr);
                self.expected_seq_tip
                    .insert(ckey.clone(), (tip.last_seq, sr_arr, nr_arr));
            }
        }

        // Preserve monotonic admission & batch ID counters across crash restarts (zero ID collisions)
        let mut max_adm_seq = 0u64;
        let mut max_batch_seq =
            (self.store.committed_batches.len() + self.store.rejected_batches_count) as u64;
        for b in &self.store.committed_batches {
            if let Some(n) = parse_batch_seq(&b.batch_id) {
                max_batch_seq = max_batch_seq.max(n);
            }
            for adm_id in &b.admission_ids {
                if let Some(n) = parse_admission_seq(adm_id) {
                    max_adm_seq = max_adm_seq.max(n);
                }
            }
        }

        // Re-enqueue recovered pending items in deterministic admission order
        let mut pending: Vec<AdmittedSettlement> =
            self.store.pending_admitted.values().cloned().collect();
        pending.sort_by_key(|p| (p.admitted_at_ms, p.admission_id.clone()));
        for req in pending {
            if let Some(n) = parse_admission_seq(&req.admission_id) {
                max_adm_seq = max_adm_seq.max(n);
            }
            self.active_contract_ids
                .insert(hex::encode(req.item.statement.contract_id));
            self.active_nullifier_roots
                .insert(hex::encode(req.item.statement.new_nullifier_root));
            match req.topology {
                BatchTopology::IndependentChannels => self.indep_queue.push_back(req),
                BatchTopology::SequentialSingleChannel => {
                    self.expected_seq_tip.insert(
                        req.channel_key.clone(),
                        (
                            req.item.statement.new_seq,
                            req.item.statement.new_state_root,
                            req.item.statement.new_nullifier_root,
                        ),
                    );
                    self.seq_queues
                        .entry(req.channel_key.clone())
                        .or_default()
                        .push_back(req);
                }
            }
        }
        self.seq_counter = max_adm_seq;
        self.batch_counter = max_batch_seq;
    }
}

pub struct RcServiceEngine {
    pub config: RcServiceConfig,
    pub worker_bin: PathBuf,
    pub verifier_bin: PathBuf,
    pub regtest_rpc: Option<RegtestRpcTarget>,
    rpc_lock: Mutex<()>,
    state: Mutex<EngineState>,
    queue_cv: Condvar,
    shutdown: AtomicBool,
    started_at: Instant,
    pool_handles: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl RcServiceEngine {
    pub fn start(
        config: RcServiceConfig,
        data_dir: &Path,
        worker_bin: PathBuf,
        verifier_bin: PathBuf,
        regtest_rpc: Option<RegtestRpcTarget>,
        start_dispatchers: bool,
    ) -> Result<Arc<Self>, String> {
        if let Err(errs) = config.validate_fail_closed() {
            return Err(format!("CONFIG_VALIDATION_FAILED: {}", errs.join("; ")));
        }
        let needed_rss = total_prewarm_rss_mib(
            config.profile,
            &config.allowed_rungs,
            config.independent_workers_p,
        );
        if needed_rss > config.max_rss_mib_ceiling {
            return Err(format!(
                "ZERO_SWAP_RSS_EXCEEDED: profile '{}' prewarm requires {needed_rss} MiB > max_rss_mib_ceiling={}",
                config.profile.as_str(),
                config.max_rss_mib_ceiling
            ));
        }

        let store = DurableRcStore::open_and_recover(data_dir, config.require_da_fsync)?;
        let mut engine_state = EngineState {
            store,
            indep_queue: VecDeque::new(),
            seq_queues: BTreeMap::new(),
            seq_channels_in_flight: BTreeSet::new(),
            active_contract_ids: BTreeSet::new(),
            active_nullifier_roots: BTreeSet::new(),
            expected_seq_tip: BTreeMap::new(),
            in_flight_batches: 0,
            seq_counter: 0,
            batch_counter: 0,
            admitted_total: 0,
            backpressure_429_total: 0,
            replay_409_total: 0,
            invalid_422_total: 0,
            l1_anchors_confirmed_total: 0,
            runtime_cold_rung_swaps: 0,
            prewarmed_rungs: Vec::new(),
            prewarm_setup_ms_by_rung: BTreeMap::new(),
            prover_busy_until_ms: 0,
            rungs_dispatched_counts: BTreeMap::new(),
            accounting: ResourceAccounting::default(),
        };
        engine_state.rebuild_live_indexes_from_store();
        engine_state.l1_anchors_confirmed_total = engine_state
            .store
            .committed_batches
            .iter()
            .filter(|b| b.l1_anchor_txid.is_some())
            .count() as u64;

        let engine = Arc::new(Self {
            config,
            worker_bin,
            verifier_bin,
            regtest_rpc,
            rpc_lock: Mutex::new(()),
            state: Mutex::new(engine_state),
            queue_cv: Condvar::new(),
            shutdown: AtomicBool::new(false),
            started_at: Instant::now(),
            pool_handles: Mutex::new(Vec::new()),
        });

        if start_dispatchers {
            engine.spawn_dispatch_threads()?;
        }
        Ok(engine)
    }

    fn spawn_pair_checked(
        &self,
        worker_id: &str,
        capacity_k: usize,
        vk_path: &Path,
    ) -> Result<(ManagedWorker, ManagedWarmVerifier), String> {
        let pin = self
            .config
            .pinned_vk_sha256_by_k
            .get(&capacity_k.to_string())
            .cloned()
            .ok_or_else(|| {
                format!("MISSING_VK_PIN: no pinned VK SHA-256 configured for K={capacity_k}")
            })?;
        let worker = ManagedWorker::spawn(
            &self.worker_bin,
            worker_id,
            &self.config.whir_profile_id,
            capacity_k,
            vk_path,
            self.config.threads_per_worker,
            Some(pin.as_str()),
        )?;
        let verifier = match ManagedWarmVerifier::spawn(
            &self.verifier_bin,
            vk_path,
            capacity_k,
            &self.config.whir_profile_id,
            self.config.strict_interactive_soundness,
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = worker.shutdown_with_accounting();
                return Err(e);
            }
        };
        if verifier.capacity_k != worker.capacity_k
            || !verifier.vk_sha256.eq_ignore_ascii_case(&worker.vk_sha256)
        {
            let err = format!(
                "VERIFIER_VK_MISMATCH K={capacity_k}: worker vk={} != verifier vk={}",
                worker.vk_sha256, verifier.vk_sha256
            );
            let _ = worker.shutdown_with_accounting();
            let _ = verifier.shutdown_with_accounting();
            return Err(err);
        }
        Ok((worker, verifier))
    }

    fn spawn_dispatch_threads(self: &Arc<Self>) -> Result<(), String> {
        let mut handles = self.pool_handles.lock().unwrap();
        match self.config.profile {
            OperationalProfile::FallbackSingle => {
                let vk_path = {
                    let g = self.state.lock().unwrap();
                    g.store.vk_path(1)
                };
                let (worker, verifier) = self.spawn_pair_checked("rc02_fb_k1_w0", 1, &vk_path)?;
                {
                    let mut g = self.state.lock().unwrap();
                    g.prewarmed_rungs = vec![1];
                    g.prewarm_setup_ms_by_rung.insert(1, worker.setup_ms);
                    g.accounting.live_worker_pids.insert(worker.pid());
                    g.accounting.live_verifier_pids.insert(verifier.pid());
                }
                let eng = Arc::clone(self);
                handles.push(thread::spawn(move || {
                    eng.run_k1_worker_loop(0, worker, verifier);
                }));
            }
            OperationalProfile::LatencyFirst => {
                let p = self.config.independent_workers_p;
                let base_vk_path = {
                    let g = self.state.lock().unwrap();
                    g.store.vk_path(1)
                };
                let mut pairs: Vec<(usize, ManagedWorker, ManagedWarmVerifier)> =
                    Vec::with_capacity(p);
                for w_idx in 0..p {
                    let w_vk_path = if w_idx == 0 {
                        base_vk_path.clone()
                    } else {
                        base_vk_path.with_file_name(format!("vk_k1_w{w_idx}.bin"))
                    };
                    match self.spawn_pair_checked(&format!("rc02_lat_k1_w{w_idx}"), 1, &w_vk_path) {
                        Ok((w, v)) => pairs.push((w_idx, w, v)),
                        Err(e) => {
                            for (_, old_w, old_v) in pairs {
                                let _ = old_w.shutdown_with_accounting();
                                let _ = old_v.shutdown_with_accounting();
                            }
                            return Err(e);
                        }
                    }
                }
                {
                    let mut g = self.state.lock().unwrap();
                    g.prewarmed_rungs = vec![1];
                    if let Some((_, first_w, _)) = pairs.first() {
                        g.prewarm_setup_ms_by_rung.insert(1, first_w.setup_ms);
                    }
                    for (_, w, v) in &pairs {
                        g.accounting.live_worker_pids.insert(w.pid());
                        g.accounting.live_verifier_pids.insert(v.pid());
                    }
                }
                for (w_idx, worker, verifier) in pairs {
                    let eng = Arc::clone(self);
                    handles.push(thread::spawn(move || {
                        eng.run_k1_worker_loop(w_idx, worker, verifier);
                    }));
                }
            }
            OperationalProfile::BandwidthFirst => {
                // HARD ZERO-SWAP INVARIANT:
                // Pre-warm EVERY unique rung in `config.allowed_rungs` at startup after verifying
                // `total_prewarm_rss_mib <= max_rss_mib_ceiling`. At runtime, dispatch ONLY selects
                // from `warm_pool` and NEVER spawns or evicts any rung (`runtime_cold_rung_swaps == 0`).
                let sorted_rungs: Vec<usize> = self
                    .config
                    .allowed_rungs
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let needed_rss =
                    total_prewarm_rss_mib(OperationalProfile::BandwidthFirst, &sorted_rungs, 1);
                if needed_rss > self.config.max_rss_mib_ceiling {
                    return Err(format!(
                        "ZERO_SWAP_RSS_EXCEEDED: bandwidth_first rungs {sorted_rungs:?} require {needed_rss} MiB > max_rss_mib_ceiling={}",
                        self.config.max_rss_mib_ceiling
                    ));
                }

                let mut warm_pool: BTreeMap<usize, (ManagedWorker, ManagedWarmVerifier)> =
                    BTreeMap::new();
                for &k in &sorted_rungs {
                    let vk_path = {
                        let g = self.state.lock().unwrap();
                        g.store.vk_path(k)
                    };
                    match self.spawn_pair_checked(&format!("rc02_bw_k{k}"), k, &vk_path) {
                        Ok((w, v)) => {
                            warm_pool.insert(k, (w, v));
                        }
                        Err(e) => {
                            for (_, (old_w, old_v)) in warm_pool {
                                let _ = old_w.shutdown_with_accounting();
                                let _ = old_v.shutdown_with_accounting();
                            }
                            return Err(e);
                        }
                    }
                }
                {
                    let mut g = self.state.lock().unwrap();
                    g.prewarmed_rungs = sorted_rungs.clone();
                    for (&k, (w, v)) in &warm_pool {
                        g.prewarm_setup_ms_by_rung.insert(k, w.setup_ms);
                        g.accounting.live_worker_pids.insert(w.pid());
                        g.accounting.live_verifier_pids.insert(v.pid());
                    }
                }
                let eng = Arc::clone(self);
                handles.push(thread::spawn(move || {
                    eng.run_zero_swap_ladder_loop(sorted_rungs, warm_pool);
                }));
            }
        }
        Ok(())
    }

    /// Pre-admission fail-closed gate: bounded queue backpressure, value/fee budget, replay
    /// protection, independent PQ auth & oracle validation, sequential causal tip validation,
    /// and fsync'd WAL persistence BEFORE returning `202 Accepted`.
    pub fn submit_settlement(&self, req: SubmitSettlementRequest) -> AdmissionOutcome {
        let mut g = self.state.lock().unwrap();
        let depth = g.total_queued();
        if self.shutdown.load(Ordering::SeqCst) {
            return AdmissionOutcome {
                http_status: 503,
                code: "SERVICE_SHUTTING_DOWN".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: Some(1_000),
                detail: "service is shutting down gracefully and no longer admitting settlements"
                    .into(),
            };
        }
        if depth >= self.config.max_queue_depth {
            g.backpressure_429_total += 1;
            return AdmissionOutcome {
                http_status: 429,
                code: "BACKPRESSURE_QUEUE_FULL".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: Some(self.config.idle_window_ms.max(500)),
                detail: format!(
                    "bounded queue ceiling reached ({depth}/{})",
                    self.config.max_queue_depth
                ),
            };
        }

        let item = req.item;
        let topology = req.topology;
        let expected_net = match self.config.parsed_network() {
            Ok(n) => n,
            Err(e) => {
                g.invalid_422_total += 1;
                return AdmissionOutcome {
                    http_status: 422,
                    code: "INVALID_NETWORK".into(),
                    admission_id: None,
                    queue_depth: depth,
                    max_queue_depth: self.config.max_queue_depth,
                    retry_after_ms: None,
                    detail: e,
                };
            }
        };

        if item.statement.network != expected_net || item.intent.network != expected_net {
            g.invalid_422_total += 1;
            return AdmissionOutcome {
                http_status: 422,
                code: "NETWORK_MISMATCH".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail: format!(
                    "statement network '{}' does not match pinned service network '{}'",
                    item.statement.network.as_str(),
                    expected_net.as_str()
                ),
            };
        }

        if item.statement.funded_sats > self.config.max_settlement_value_sats {
            g.invalid_422_total += 1;
            return AdmissionOutcome {
                http_status: 422,
                code: "BUDGET_EXCEEDED".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail: format!(
                    "funded_sats {} exceeds RC test-only ceiling {}",
                    item.statement.funded_sats, self.config.max_settlement_value_sats
                ),
            };
        }
        if item.statement.fee_sats > self.config.max_fee_sats {
            g.invalid_422_total += 1;
            return AdmissionOutcome {
                http_status: 422,
                code: "FEE_BUDGET_EXCEEDED".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail: format!(
                    "fee_sats {} exceeds RC ceiling {}",
                    item.statement.fee_sats, self.config.max_fee_sats
                ),
            };
        }

        // Replay protection across BOTH committed WAL and active in-memory queues
        let cid_hex = hex::encode(item.statement.contract_id);
        let null_hex = hex::encode(item.statement.new_nullifier_root);
        if g.store.spent_contract_ids.contains(&cid_hex)
            || g.active_contract_ids.contains(&cid_hex)
            || g.store.spent_nullifier_roots.contains(&null_hex)
            || g.active_nullifier_roots.contains(&null_hex)
        {
            g.replay_409_total += 1;
            return AdmissionOutcome {
                http_status: 409,
                code: "REPLAY_REJECTED".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail: format!(
                    "duplicate/replayed contract_id or nullifier_root (cid={}...)",
                    &cid_hex[..16]
                ),
            };
        }

        let ckey = channel_key_for_item(&item);
        if topology == BatchTopology::SequentialSingleChannel {
            let chan_depth = g.seq_queues.get(&ckey).map(VecDeque::len).unwrap_or(0);
            if chan_depth >= self.config.max_sequential_queue_per_channel {
                g.backpressure_429_total += 1;
                return AdmissionOutcome {
                    http_status: 429,
                    code: "BACKPRESSURE_CHANNEL_QUEUE_FULL".into(),
                    admission_id: None,
                    queue_depth: depth,
                    max_queue_depth: self.config.max_queue_depth,
                    retry_after_ms: Some(500),
                    detail: format!(
                        "per-channel sequential queue full ({chan_depth}/{})",
                        self.config.max_sequential_queue_per_channel
                    ),
                };
            }
        }

        // Independent pre-admission semantic, conservation, causal state binding, PQ auth, and oracle checks
        if let Err((code, detail)) =
            Self::validate_item_pre_admission(topology, &item, g.expected_seq_tip.get(&ckey).copied())
        {
            g.invalid_422_total += 1;
            return AdmissionOutcome {
                http_status: 422,
                code,
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail,
            };
        }

        g.seq_counter += 1;
        let admission_id = format!("adm_{:06}", g.seq_counter);
        let admitted = AdmittedSettlement {
            admission_id: admission_id.clone(),
            topology,
            channel_key: ckey.clone(),
            admitted_at_ms: current_unix_ms(),
            item: item.clone(),
        };

        if let Err(e) = g
            .store
            .record_admission(admitted.clone(), self.config.require_da_fsync)
        {
            return AdmissionOutcome {
                http_status: 500,
                code: "WAL_PERSIST_FAILED".into(),
                admission_id: None,
                queue_depth: depth,
                max_queue_depth: self.config.max_queue_depth,
                retry_after_ms: None,
                detail: e,
            };
        }

        g.admitted_total += 1;
        g.active_contract_ids.insert(cid_hex);
        g.active_nullifier_roots.insert(null_hex);
        match topology {
            BatchTopology::IndependentChannels => g.indep_queue.push_back(admitted),
            BatchTopology::SequentialSingleChannel => {
                g.expected_seq_tip.insert(
                    ckey.clone(),
                    (
                        item.statement.new_seq,
                        item.statement.new_state_root,
                        item.statement.new_nullifier_root,
                    ),
                );
                g.seq_queues.entry(ckey).or_default().push_back(admitted);
            }
        }
        let new_depth = g.total_queued();
        self.queue_cv.notify_all();

        AdmissionOutcome {
            http_status: 202,
            code: "ADMITTED".into(),
            admission_id: Some(admission_id),
            queue_depth: new_depth,
            max_queue_depth: self.config.max_queue_depth,
            retry_after_ms: None,
            detail: format!("persisted to WAL in {} lane", topology.as_str()),
        }
    }

    fn validate_item_pre_admission(
        topology: BatchTopology,
        item: &ActiveSettlementItem,
        expected_seq_tip: Option<(u64, [u8; 32], [u8; 32])>,
    ) -> Result<(), (String, String)> {
        // 1. Predicate 1 (State validity + conservation + causal chain)
        match topology {
            BatchTopology::IndependentChannels => {
                verify_state_validity_predicate(&item.intent, &item.statement)
                    .map_err(|e| ("STATE_VALIDITY_FAILED".into(), e.to_string()))?;
            }
            BatchTopology::SequentialSingleChannel => {
                item.intent
                    .validate()
                    .map_err(|e| ("STATE_VALIDITY_FAILED".into(), e.to_string()))?;
                item.statement
                    .validate()
                    .map_err(|e| ("STATE_VALIDITY_FAILED".into(), e.to_string()))?;
                let spec = InverseContractSpec {
                    usd_notional: item.intent.usd_notional,
                    entry_price_usd: item.intent.entry_price_usd,
                    long_margin_sats: item.intent.long_margin_sats,
                    short_margin_sats: item.intent.short_margin_sats,
                    collateral: CollateralAsset::VanillaBtc,
                    fee_policy: ZeroFeePolicy::ZERO,
                };
                let alloc = compute_net_payout_allocation(
                    &spec,
                    item.statement.settlement_price_usd,
                    item.statement.fee_sats,
                    item.statement.anchor_sats,
                )
                .map_err(|e| ("CONSERVATION_FAILED".into(), e.to_string()))?;
                if item.statement.long_net_sats != alloc.long_net_sats
                    || item.statement.short_net_sats != alloc.short_net_sats
                {
                    return Err((
                        "CONSERVATION_FAILED".into(),
                        "net payout allocation mismatch".into(),
                    ));
                }
                let expected_cid = item.intent.contract_id();
                if item.statement.contract_id != expected_cid {
                    return Err(("BROKEN_STATE_BINDING".into(), "contract_id mismatch".into()));
                }
                match expected_seq_tip {
                    Some((prev_seq, prev_state, prev_null)) => {
                        if item.statement.old_seq != prev_seq
                            || item.statement.new_seq != prev_seq + 1
                        {
                            return Err((
                                "BROKEN_STATE_BINDING".into(),
                                format!(
                                    "sequential sequence mismatch: expected old_seq={prev_seq}, got old_seq={} new_seq={}",
                                    item.statement.old_seq, item.statement.new_seq
                                ),
                            ));
                        }
                        if item.statement.old_state_root != prev_state {
                            return Err((
                                "BROKEN_STATE_BINDING".into(),
                                "sequential old_state_root does not match channel tip".into(),
                            ));
                        }
                        if item.statement.old_nullifier_root != prev_null {
                            return Err((
                                "BROKEN_STATE_BINDING".into(),
                                "sequential old_nullifier_root does not match channel tip".into(),
                            ));
                        }
                    }
                    None => {
                        if item.statement.old_seq != 0 || item.statement.new_seq != 1 {
                            return Err((
                                "BROKEN_STATE_BINDING".into(),
                                format!(
                                    "new sequential channel must start at seq 0->1, got {}->{}",
                                    item.statement.old_seq, item.statement.new_seq
                                ),
                            ));
                        }
                        let init_state =
                            derive_initial_state_root(&expected_cid, item.intent.funded_sats);
                        let init_null = derive_initial_nullifier_root(&item.intent.genesis_hash);
                        if item.statement.old_state_root != init_state
                            || item.statement.old_nullifier_root != init_null
                        {
                            return Err((
                                "BROKEN_STATE_BINDING".into(),
                                "initial sequential roots do not match genesis derivation".into(),
                            ));
                        }
                    }
                }
                let exp_new_state = derive_settled_state_root(
                    &item.statement.old_state_root,
                    &expected_cid,
                    item.statement.new_seq,
                    item.statement.settlement_price_usd,
                    item.statement.long_net_sats,
                    item.statement.short_net_sats,
                    item.statement.fee_sats,
                    item.statement.anchor_sats,
                );
                let exp_new_null = derive_next_nullifier_root(
                    &item.statement.old_nullifier_root,
                    &item.intent.funding_outpoint,
                    item.statement.new_seq,
                );
                if item.statement.new_state_root != exp_new_state
                    || item.statement.new_nullifier_root != exp_new_null
                {
                    return Err((
                        "BROKEN_STATE_BINDING".into(),
                        "new_state_root or new_nullifier_root derivation mismatch".into(),
                    ));
                }
            }
        }

        // 2. Predicate 2 (ML-DSA-44 participant co-signing)
        let auth = item.auth_evidence.as_ref().ok_or_else(|| {
            (
                "DATA_UNAVAILABLE".into(),
                "missing ML-DSA-44 participant auth evidence".into(),
            )
        })?;
        verify_participant_auth_predicate(
            &item.intent,
            auth,
            &item.statement.auth_commitment_digest,
            false,
        )
        .map_err(|e| ("PQ_AUTH_FAILED".into(), e.to_string()))?;

        // 3. Predicate 3 (3-of-5 PQ oracle quorum + anti-equivocation)
        let att = item.oracle_attestation.as_ref().ok_or_else(|| {
            (
                "DATA_UNAVAILABLE".into(),
                "missing 3-of-5 PQ oracle attestation".into(),
            )
        })?;
        verify_oracle_evidence_predicate(
            &item.oracle_policy,
            att,
            &item.intent.event_id,
            item.intent.maturity_unix,
            item.statement.settlement_price_usd,
            &item.statement.oracle_evidence_digest,
            &item.conflicting_oracle_observations,
        )
        .map_err(|e| ("ORACLE_EVIDENCE_FAILED".into(), e.to_string()))?;

        Ok(())
    }

    fn run_k1_worker_loop(
        &self,
        worker_idx: usize,
        mut worker: ManagedWorker,
        mut verifier: ManagedWarmVerifier,
    ) {
        let w_pid = worker.pid();
        let v_pid = verifier.pid();
        loop {
            let next_job = {
                let mut g = self.state.lock().unwrap();
                loop {
                    if self.shutdown.load(Ordering::SeqCst) {
                        break None;
                    }
                    // Priority 1: independent channel item (0 ms wait, full parallelism across P workers)
                    if let Some(req) = g.indep_queue.pop_front() {
                        g.in_flight_batches += 1;
                        g.store.in_flight_ids.insert(req.admission_id.clone());
                        g.batch_counter += 1;
                        *g.rungs_dispatched_counts.entry(1).or_insert(0) += 1;
                        let bid = format!("batch_{:05}_k1_w{worker_idx}", g.batch_counter);
                        break Some((bid, BatchTopology::IndependentChannels, None, vec![req]));
                    }
                    // Priority 2: sequential channel item whose channel is NOT currently in flight
                    let ready_chan = g
                        .seq_queues
                        .iter()
                        .find(|(ck, q)| !q.is_empty() && !g.seq_channels_in_flight.contains(*ck))
                        .map(|(ck, _)| ck.clone());
                    if let Some(ck) = ready_chan {
                        let req = g.seq_queues.get_mut(&ck).unwrap().pop_front().unwrap();
                        g.seq_channels_in_flight.insert(ck.clone());
                        g.in_flight_batches += 1;
                        g.store.in_flight_ids.insert(req.admission_id.clone());
                        g.batch_counter += 1;
                        *g.rungs_dispatched_counts.entry(1).or_insert(0) += 1;
                        let bid = format!("batch_{:05}_seq_k1_w{worker_idx}", g.batch_counter);
                        break Some((
                            bid,
                            BatchTopology::SequentialSingleChannel,
                            Some(ck),
                            vec![req],
                        ));
                    }
                    let (ng, _) = self
                        .queue_cv
                        .wait_timeout(g, Duration::from_millis(25))
                        .unwrap();
                    g = ng;
                }
            };

            let Some((batch_id, topology, seq_ckey, reqs)) = next_job else {
                break;
            };
            self.execute_batch(
                &batch_id,
                topology,
                seq_ckey.as_deref(),
                &reqs,
                &mut worker,
                &mut verifier,
            );
        }

        let w_res = worker.shutdown_with_accounting();
        let v_res = verifier.shutdown_with_accounting();
        let mut g = self.state.lock().unwrap();
        g.accounting.live_worker_pids.remove(&w_pid);
        g.accounting.live_verifier_pids.remove(&v_pid);
        g.accounting.retired_cpu_seconds += w_res.cpu_seconds + v_res.cpu_seconds;
        g.accounting.peak_combined_rss_mib = g
            .accounting
            .peak_combined_rss_mib
            .max(w_res.peak_rss_mib + v_res.peak_rss_mib);
    }

    /// Zero-swap work-conserving SPARK ladder loop (`OperationalProfile::BandwidthFirst`).
    ///
    /// Dispatches ONLY against pre-warmed rungs in `warm_pool` via `select_zero_swap_rung`.
    /// Never spawns or evicts workers at runtime (`runtime_cold_rung_swaps == 0`).
    fn run_zero_swap_ladder_loop(
        &self,
        prewarmed_sorted: Vec<usize>,
        mut warm_pool: BTreeMap<usize, (ManagedWorker, ManagedWarmVerifier)>,
    ) {
        let max_prewarmed_k = *prewarmed_sorted.last().unwrap_or(&1);

        loop {
            let next_job = {
                let mut g = self.state.lock().unwrap();
                loop {
                    if self.shutdown.load(Ordering::SeqCst) {
                        break None;
                    }
                    let has_indep = !g.indep_queue.is_empty();
                    let ready_seq = g
                        .seq_queues
                        .iter()
                        .find(|(ck, q)| !q.is_empty() && !g.seq_channels_in_flight.contains(*ck))
                        .map(|(ck, _)| ck.clone());

                    if !has_indep && ready_seq.is_none() {
                        let (ng, _) = self
                            .queue_cv
                            .wait_timeout(g, Duration::from_millis(25))
                            .unwrap();
                        g = ng;
                        continue;
                    }

                    let (topology, seq_ckey, first_arr_ms, cur_len) = if has_indep {
                        (
                            BatchTopology::IndependentChannels,
                            None,
                            g.indep_queue.front().unwrap().admitted_at_ms,
                            g.indep_queue.len(),
                        )
                    } else {
                        let ck = ready_seq.unwrap();
                        let q = g.seq_queues.get(&ck).unwrap();
                        (
                            BatchTopology::SequentialSingleChannel,
                            Some(ck),
                            q.front().unwrap().admitted_at_ms,
                            q.len(),
                        )
                    };

                    // Work-conserving window:
                    // - If prover was IDLE (`first_arr_ms >= prover_busy_until_ms`) and `cur_len < max_prewarmed_k`,
                    //   coalesce up to `first_arr_ms + idle_window_ms` (or early-flush as soon as `max_prewarmed_k` arrives).
                    // - If prover was BUSY when the first item arrived, flush IMMEDIATELY (`0 ms` extra idle wait).
                    let now_ms = current_unix_ms();
                    let prover_was_idle = first_arr_ms >= g.prover_busy_until_ms;
                    if prover_was_idle && cur_len < max_prewarmed_k && self.config.idle_window_ms > 0
                    {
                        let deadline_ms = first_arr_ms.saturating_add(self.config.idle_window_ms);
                        if now_ms < deadline_ms {
                            let rem = (deadline_ms - now_ms).min(25);
                            let (ng, _) = self
                                .queue_cv
                                .wait_timeout(g, Duration::from_millis(rem))
                                .unwrap();
                            g = ng;
                            continue;
                        }
                    }

                    // Drain up to `max_prewarmed_k` items from the selected lane
                    let mut reqs = Vec::new();
                    match topology {
                        BatchTopology::IndependentChannels => {
                            let take = g.indep_queue.len().min(max_prewarmed_k);
                            for _ in 0..take {
                                if let Some(r) = g.indep_queue.pop_front() {
                                    g.store.in_flight_ids.insert(r.admission_id.clone());
                                    reqs.push(r);
                                }
                            }
                        }
                        BatchTopology::SequentialSingleChannel => {
                            let ck = seq_ckey.as_ref().unwrap();
                            g.seq_channels_in_flight.insert(ck.clone());
                            let drained: Vec<AdmittedSettlement> = {
                                let q = g.seq_queues.get_mut(ck).unwrap();
                                let take = q.len().min(max_prewarmed_k);
                                (0..take).filter_map(|_| q.pop_front()).collect()
                            };
                            for r in drained {
                                g.store.in_flight_ids.insert(r.admission_id.clone());
                                reqs.push(r);
                            }
                        }
                    }

                    let chosen_k = select_zero_swap_rung(&prewarmed_sorted, reqs.len());
                    g.in_flight_batches += 1;
                    g.batch_counter += 1;
                    *g.rungs_dispatched_counts.entry(chosen_k).or_insert(0) += 1;
                    let bid = format!(
                        "batch_{:05}_{}_k{chosen_k}_m{}",
                        g.batch_counter,
                        if topology == BatchTopology::IndependentChannels {
                            "ind"
                        } else {
                            "seq"
                        },
                        reqs.len()
                    );
                    break Some((bid, topology, seq_ckey, chosen_k, reqs));
                }
            };

            let Some((batch_id, topology, seq_ckey, chosen_k, reqs)) = next_job else {
                break;
            };

            // HARD ZERO-SWAP INVARIANT: NEVER spawn or evict at runtime!
            let Some((w, v)) = warm_pool.get_mut(&chosen_k) else {
                self.fail_batch_atomically(
                    &batch_id,
                    seq_ckey.as_deref(),
                    &reqs,
                    format!(
                        "ZERO_SWAP_INVARIANT_ERROR: rung K={chosen_k} not pre-warmed (runtime spawn prohibited)"
                    ),
                );
                continue;
            };
            self.execute_batch(&batch_id, topology, seq_ckey.as_deref(), &reqs, w, v);
        }

        // Clean shutdown & exact kernel CPU-time accounting for all pre-warmed workers & verifiers
        let mut total_ret_cpu = 0.0;
        let mut sum_rss = 0.0;
        let mut old_pids = Vec::new();
        for (_k, (w, v)) in warm_pool {
            old_pids.push(w.pid());
            old_pids.push(v.pid());
            let rw = w.shutdown_with_accounting();
            let rv = v.shutdown_with_accounting();
            total_ret_cpu += rw.cpu_seconds + rv.cpu_seconds;
            sum_rss += rw.peak_rss_mib + rv.peak_rss_mib;
        }
        let mut g = self.state.lock().unwrap();
        for p in old_pids {
            g.accounting.live_worker_pids.remove(&p);
            g.accounting.live_verifier_pids.remove(&p);
        }
        g.accounting.retired_cpu_seconds += total_ret_cpu;
        g.accounting.peak_combined_rss_mib = g.accounting.peak_combined_rss_mib.max(sum_rss);
    }

    fn execute_batch(
        &self,
        batch_id: &str,
        topology: BatchTopology,
        seq_ckey: Option<&str>,
        reqs: &[AdmittedSettlement],
        worker: &mut ManagedWorker,
        verifier: &mut ManagedWarmVerifier,
    ) {
        let cap_k = worker.capacity_k;
        let vk_sha = worker.vk_sha256.clone();
        let vk_pin = sha256(vk_sha.as_bytes());
        let active_items: Vec<ActiveSettlementItem> = reqs
            .iter()
            .map(|r| {
                let mut it = r.item.clone();
                if it.bitcoin_evidence.is_none() {
                    it.statement.verifier_config_id = vk_pin;
                }
                it
            })
            .collect();
        let pad_count = cap_k - active_items.len();
        let pad_stmt = canonical_inactive_pad_statement(&vk_sha);
        let bundle = WhirBatch01BundleV1 {
            schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
            batch_id: batch_id.to_owned(),
            topology,
            capacity_k: cap_k,
            active_count: active_items.len(),
            active_items: active_items.clone(),
            padding_statements: vec![pad_stmt; pad_count],
            whir_envelope_hex: None,
            expected_vk_sha256: vk_sha.clone(),
            strict_interactive_soundness: self.config.strict_interactive_soundness,
            l1_batch_anchor_txid: None,
        };
        let ckpt = match bundle.batch_checkpoint_digest() {
            Ok(d) => d,
            Err(e) => {
                self.fail_batch_atomically(
                    batch_id,
                    seq_ckey,
                    reqs,
                    format!("checkpoint digest: {e}"),
                );
                return;
            }
        };

        let tmp_dir = {
            let g = self.state.lock().unwrap();
            g.store.data_dir.join("tmp")
        };
        let _ = fs::create_dir_all(&tmp_dir);
        let in_p = tmp_dir.join(format!("{batch_id}.in.json"));
        let out_p = tmp_dir.join(format!("{batch_id}.out.json"));
        if let Err(e) = fs::write(&in_p, serde_json::to_string(&bundle).unwrap()) {
            self.fail_batch_atomically(batch_id, seq_ckey, reqs, format!("write in bundle: {e}"));
            return;
        }

        // 1. Prove via isolated unmodified `shz-batch01-worker`
        let (done, prove_rt_ms) = match worker.prove_task(batch_id, &in_p, &out_p) {
            Ok(x) => x,
            Err(e) => {
                let _ = fs::remove_file(&in_p);
                let _ = fs::remove_file(&out_p);
                self.fail_batch_atomically(batch_id, seq_ckey, reqs, format!("prove failed: {e}"));
                return;
            }
        };
        let prove_done_ms = current_unix_ms();
        {
            let mut g = self.state.lock().unwrap();
            g.prover_busy_until_ms = g.prover_busy_until_ms.max(prove_done_ms);
        }

        // 2. Mandatory independent verification via unmodified `shz-batch01-verifier serve`
        let (vresp, warm_verify_ms) = match verifier.verify(batch_id, &out_p) {
            Ok(x) => x,
            Err(e) => {
                let _ = fs::remove_file(&in_p);
                let _ = fs::remove_file(&out_p);
                self.fail_batch_atomically(
                    batch_id,
                    seq_ckey,
                    reqs,
                    format!("verifier IPC failed: {e}"),
                );
                return;
            }
        };
        let exit_code = vresp["report"]["exit_code"].as_i64().unwrap_or(-1);
        let accepted = vresp["report"]["accepted"].as_bool().unwrap_or(false);
        let applied = vresp["report"]["applied_settlements"].as_u64().unwrap_or(0) as usize;
        if exit_code != 0 || !accepted || applied != active_items.len() {
            let reason = vresp["report"]["rejection_reason"]
                .as_str()
                .unwrap_or("independent verifier rejected batch")
                .to_owned();
            let _ = fs::remove_file(&in_p);
            let _ = fs::remove_file(&out_p);
            self.fail_batch_atomically(
                batch_id,
                seq_ckey,
                reqs,
                format!("ATOMIC_VERIFY_REJECT: {reason}"),
            );
            return;
        }

        // 3. Parse proved bundle & extract SHZW01 envelope bytes
        let proved_txt = match fs::read_to_string(&out_p) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&in_p);
                let _ = fs::remove_file(&out_p);
                self.fail_batch_atomically(
                    batch_id,
                    seq_ckey,
                    reqs,
                    format!("read proved bundle: {e}"),
                );
                return;
            }
        };
        let mut proved_bundle: WhirBatch01BundleV1 = match serde_json::from_str(&proved_txt) {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&in_p);
                let _ = fs::remove_file(&out_p);
                self.fail_batch_atomically(
                    batch_id,
                    seq_ckey,
                    reqs,
                    format!("parse proved bundle: {e}"),
                );
                return;
            }
        };
        let env_bytes = match proved_bundle
            .whir_envelope_hex
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
        {
            Some(b) => b,
            None => {
                let _ = fs::remove_file(&in_p);
                let _ = fs::remove_file(&out_p);
                self.fail_batch_atomically(
                    batch_id,
                    seq_ckey,
                    reqs,
                    "DATA_UNAVAILABLE: missing SHZW01 hex".into(),
                );
                return;
            }
        };
        let env_sha = sha256_hex(&env_bytes);

        // 4. Optional live regtest L1 OP_RETURN checkpoint anchor (serialized via rpc_lock)
        let (l1_txid, l1_vbytes) = if let Some(rpc) = self.regtest_rpc.as_ref() {
            let _rpc_guard = self.rpc_lock.lock().unwrap();
            match rpc.anchor_op_return_checkpoint(&ckpt) {
                Ok((txid, vb, _ms)) => {
                    proved_bundle.l1_batch_anchor_txid = Some(txid.clone());
                    (Some(txid), Some(vb))
                }
                Err(e) => {
                    let _ = fs::remove_file(&in_p);
                    let _ = fs::remove_file(&out_p);
                    self.fail_batch_atomically(
                        batch_id,
                        seq_ckey,
                        reqs,
                        format!("L1_REGTEST_ANCHOR_FAILED: {e}"),
                    );
                    return;
                }
            }
        } else {
            (None, None)
        };

        // 5. Independent zero-fee payoff & satoshi conservation verification per active item
        let entry_phase = if l1_txid.is_some() {
            ChannelLifecyclePhase::BatchAnchored
        } else {
            ChannelLifecyclePhase::ActiveSequential
        };
        let mut payout_entries: Vec<ChannelPayoutEntry> = Vec::with_capacity(active_items.len());
        for it in &active_items {
            match verify_and_record_settlement_entry(
                it,
                topology,
                batch_id,
                l1_txid.clone(),
                entry_phase,
            ) {
                Ok(entry) => payout_entries.push(entry),
                Err(e) => {
                    let _ = fs::remove_file(&in_p);
                    let _ = fs::remove_file(&out_p);
                    self.fail_batch_atomically(
                        batch_id,
                        seq_ckey,
                        reqs,
                        format!("PAYOUT_LEDGER_CONSERVATION_FAILED: {e}"),
                    );
                    return;
                }
            }
        }

        let commit_now_ms = current_unix_ms();
        let individual_finalities_ms: Vec<f64> = reqs
            .iter()
            .map(|r| commit_now_ms.saturating_sub(r.admitted_at_ms) as f64)
            .collect();
        let fin_sum = LatencySummary::from_samples(&individual_finalities_ms);

        let meta = CommittedBatchMeta {
            batch_id: batch_id.to_owned(),
            topology,
            capacity_k: cap_k,
            active_count: active_items.len(),
            admission_ids: reqs.iter().map(|r| r.admission_id.clone()).collect(),
            envelope_sha256: env_sha.clone(),
            envelope_bytes: env_bytes.len(),
            proof_bytes: done["proof_bytes"].as_u64().unwrap_or(0) as usize,
            vk_sha256: vk_sha.clone(),
            batch_checkpoint_sha256: hex::encode(ckpt),
            l1_anchor_txid: l1_txid.clone(),
            l1_anchor_vbytes: l1_vbytes,
            committed_at_ms: commit_now_ms,
            prove_ms: prove_rt_ms,
            warm_verify_ms,
            batch_finality_p50_ms: fin_sum.p50_ms,
            batch_finality_p95_ms: fin_sum.p95_ms,
            individual_finalities_ms,
        };

        let full_receipt = json!({
            "schema": "lightninger-beta-02-rc/settlement-receipt/v1",
            "pinned_refs": RC02_PINNED_REFS,
            "meta": meta,
            "bundle": proved_bundle,
            "payout_entries": &payout_entries,
            "independent_verifier_report": vresp["report"],
            "custody_boundary": RcCustodyBoundary::default(),
        });

        // 6. Atomically persist DA blob + receipt JSON + payout ledger + WAL commit
        let mut g = self.state.lock().unwrap();
        if let Err(e) =
            g.store
                .persist_da_blob_atomic(&env_bytes, &env_sha, self.config.require_da_fsync)
        {
            drop(g);
            let _ = fs::remove_file(&in_p);
            let _ = fs::remove_file(&out_p);
            self.fail_batch_atomically(batch_id, seq_ckey, reqs, e);
            return;
        }
        if let Err(e) = g.store.record_commit(
            meta,
            &active_items,
            payout_entries,
            &full_receipt,
            self.config.require_da_fsync,
        ) {
            drop(g);
            let _ = fs::remove_file(&in_p);
            let _ = fs::remove_file(&out_p);
            self.fail_batch_atomically(batch_id, seq_ckey, reqs, format!("WAL_COMMIT_FAILED: {e}"));
            return;
        }
        for it in &active_items {
            g.active_contract_ids
                .remove(&hex::encode(it.statement.contract_id));
            g.active_nullifier_roots
                .remove(&hex::encode(it.statement.new_nullifier_root));
        }
        if l1_txid.is_some() {
            g.l1_anchors_confirmed_total += 1;
        }
        if let Some(ck) = seq_ckey {
            g.seq_channels_in_flight.remove(ck);
        }
        g.in_flight_batches = g.in_flight_batches.saturating_sub(1);
        self.queue_cv.notify_all();
        drop(g);

        let _ = fs::remove_file(&in_p);
        let _ = fs::remove_file(&out_p);
    }

    fn fail_batch_atomically(
        &self,
        batch_id: &str,
        seq_ckey: Option<&str>,
        reqs: &[AdmittedSettlement],
        reason: String,
    ) {
        let mut g = self.state.lock().unwrap();
        let adm_ids: Vec<String> = reqs.iter().map(|r| r.admission_id.clone()).collect();
        let _ = g
            .store
            .record_rejection(batch_id, adm_ids, reason, self.config.require_da_fsync);
        for r in reqs {
            g.active_contract_ids
                .remove(&hex::encode(r.item.statement.contract_id));
            g.active_nullifier_roots
                .remove(&hex::encode(r.item.statement.new_nullifier_root));
        }
        if let Some(ck) = seq_ckey {
            g.seq_channels_in_flight.remove(ck);
            // Restore expected_seq_tip cleanly from durable committed store tip
            let restored = g.store.channel_tips.get(ck).and_then(|tip| {
                if tip.last_seq == 0 {
                    return None;
                }
                let sr = hex::decode(&tip.state_root_hex).ok()?;
                let nr = hex::decode(&tip.nullifier_root_hex).ok()?;
                if sr.len() == 32 && nr.len() == 32 {
                    let mut sra = [0u8; 32];
                    let mut nra = [0u8; 32];
                    sra.copy_from_slice(&sr);
                    nra.copy_from_slice(&nr);
                    Some((tip.last_seq, sra, nra))
                } else {
                    None
                }
            });
            if let Some(tuple) = restored {
                g.expected_seq_tip.insert(ck.to_owned(), tuple);
            } else {
                g.expected_seq_tip.remove(ck);
            }
        }
        g.in_flight_batches = g.in_flight_batches.saturating_sub(1);
        self.queue_cv.notify_all();
    }

    pub fn is_idle(&self) -> bool {
        let g = self.state.lock().unwrap();
        g.total_queued() == 0 && g.in_flight_batches == 0
    }

    /// Wait until all queued & in-flight batches drain (or timeout).
    pub fn wait_until_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_idle() {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.is_idle()
    }

    /// Records a durable post-commit channel lifecycle transition (e.g. `OptimisticDisputeWindow`,
    /// `Disproved`, or `FinalSettled`) into `wal.jsonl`.
    pub fn record_channel_lifecycle(
        &self,
        channel_key: &str,
        new_phase: ChannelLifecyclePhase,
        l1_final_txid: Option<String>,
    ) -> Result<(), String> {
        let mut g = self.state.lock().unwrap();
        g.store.record_channel_lifecycle(
            channel_key,
            new_phase,
            l1_final_txid,
            self.config.require_da_fsync,
        )
    }

    /// Creates a self-contained, verified rollback archive from the live store.
    pub fn create_rollback_archive(&self, archive_dir: &Path) -> Result<Value, String> {
        let g = self.state.lock().unwrap();
        g.store.create_rollback_archive(archive_dir)
    }

    pub fn status_snapshot(&self, sample_live_os_resources: bool) -> Value {
        struct StatusData {
            recovered_from_wal: bool,
            recovered_pending: usize,
            pending_indep: usize,
            pending_seq: usize,
            total_queued: usize,
            in_flight_batches: usize,
            admitted_total: u64,
            committed_settlements: usize,
            committed_batches_len: usize,
            rejected_batches_count: usize,
            backpressure_429: u64,
            replay_409: u64,
            invalid_422: u64,
            l1_anchors_confirmed: u64,
            runtime_cold_rung_swaps: u64,
            prewarmed_rungs: Vec<usize>,
            prewarm_setup_ms_by_rung: BTreeMap<usize, f64>,
            rungs_dispatched_counts: BTreeMap<usize, u64>,
            fin_summary: LatencySummary,
            whir_bytes_per_settlement: f64,
            total_whir_bytes: usize,
            retired_cpu_seconds: f64,
            cached_peak_rss_mib: f64,
            live_pids: Vec<u32>,
            channel_tips_val: Value,
            recent_batches_val: Value,
            ledger: PayoutAccountingLedger,
        }

        let snap = {
            let g = self.state.lock().unwrap();
            let mut all_fin: Vec<f64> = Vec::new();
            let mut total_settlements = 0usize;
            let mut total_whir_bytes = 0usize;
            for b in &g.store.committed_batches {
                total_settlements += b.active_count;
                total_whir_bytes += b.envelope_bytes;
                all_fin.extend_from_slice(&b.individual_finalities_ms);
            }
            let fin_summary = if all_fin.is_empty() {
                LatencySummary {
                    samples: 0,
                    min_ms: 0.0,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    max_ms: 0.0,
                    mean_ms: 0.0,
                }
            } else {
                LatencySummary::from_samples(&all_fin)
            };
            let whir_bytes_per_settlement = if total_settlements > 0 {
                total_whir_bytes as f64 / total_settlements as f64
            } else {
                0.0
            };
            let live_pids: Vec<u32> = g
                .accounting
                .live_worker_pids
                .iter()
                .chain(g.accounting.live_verifier_pids.iter())
                .copied()
                .collect();
            let channel_tips_val =
                serde_json::to_value(g.store.channel_tips.values().collect::<Vec<_>>())
                    .unwrap_or_else(|_| json!([]));
            let recent_batches_val = serde_json::to_value(
                g.store
                    .committed_batches
                    .iter()
                    .rev()
                    .take(12)
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| json!([]));
            let ledger = g.store.payout_ledger_snapshot();
            StatusData {
                recovered_from_wal: g.store.recovered_from_existing_wal,
                recovered_pending: g.store.recovered_pending_count,
                pending_indep: g.indep_queue.len(),
                pending_seq: g.seq_queues.values().map(VecDeque::len).sum::<usize>(),
                total_queued: g.total_queued(),
                in_flight_batches: g.in_flight_batches,
                admitted_total: g.admitted_total,
                committed_settlements: total_settlements,
                committed_batches_len: g.store.committed_batches.len(),
                rejected_batches_count: g.store.rejected_batches_count,
                backpressure_429: g.backpressure_429_total,
                replay_409: g.replay_409_total,
                invalid_422: g.invalid_422_total,
                l1_anchors_confirmed: g.l1_anchors_confirmed_total,
                runtime_cold_rung_swaps: g.runtime_cold_rung_swaps,
                prewarmed_rungs: g.prewarmed_rungs.clone(),
                prewarm_setup_ms_by_rung: g.prewarm_setup_ms_by_rung.clone(),
                rungs_dispatched_counts: g.rungs_dispatched_counts.clone(),
                fin_summary,
                whir_bytes_per_settlement,
                total_whir_bytes,
                retired_cpu_seconds: g.accounting.retired_cpu_seconds,
                cached_peak_rss_mib: g.accounting.peak_combined_rss_mib,
                live_pids,
                channel_tips_val,
                recent_batches_val,
                ledger,
            }
        };

        // Sample out-of-band OS kernel CPU/RSS outside the engine state lock
        let mut total_cpu_secs = snap.retired_cpu_seconds;
        let mut live_rss_sum = 0.0;
        if sample_live_os_resources {
            let self_res = query_process_resources(std::process::id());
            total_cpu_secs += self_res.cpu_seconds;
            live_rss_sum += self_res.peak_rss_mib;
            for pid in snap.live_pids {
                let s = query_process_resources(pid);
                total_cpu_secs += s.cpu_seconds;
                live_rss_sum += s.peak_rss_mib;
            }
            if live_rss_sum > snap.cached_peak_rss_mib {
                let mut g = self.state.lock().unwrap();
                g.accounting.peak_combined_rss_mib =
                    g.accounting.peak_combined_rss_mib.max(live_rss_sum);
            }
        }
        let peak_rss_mib = snap.cached_peak_rss_mib.max(live_rss_sum);
        let payout_summary = json!({
            "entries_count": snap.ledger.entries_count,
            "total_funded_sats": snap.ledger.total_funded_sats,
            "total_long_net_sats": snap.ledger.total_long_net_sats,
            "total_short_net_sats": snap.ledger.total_short_net_sats,
            "total_anchor_sats": snap.ledger.total_anchor_sats,
            "total_fee_sats": snap.ledger.total_fee_sats,
            "total_fees_sats": snap.ledger.total_fee_sats,
            "conservation_delta_sats": snap.ledger.max_abs_conservation_delta_sats,
            "max_abs_conservation_delta_sats": snap.ledger.max_abs_conservation_delta_sats,
            "conservation_exact": snap.ledger.conservation_exact,
            "ledger_digest_sha256": snap.ledger.ledger_digest_sha256,
        });

        json!({
            "schema": "lightninger-beta-02-rc/status/v1",
            "service_id": self.config.service_id,
            "network": self.config.network,
            "operational_profile": self.config.profile.as_str(),
            "profile": self.config.profile.as_str(),
            "profile_description": self.config.profile.description(),
            "testnet4_broadcast_enabled": self.config.testnet4_broadcast_enabled,
            "enforce_zero_runtime_swap": self.config.enforce_zero_runtime_swap,
            "runtime_cold_rung_swaps": snap.runtime_cold_rung_swaps,
            "idle_window_ms": self.config.idle_window_ms,
            "allowed_rungs": self.config.allowed_rungs,
            "prewarmed_rungs": snap.prewarmed_rungs,
            "prewarm_setup_ms_by_rung": snap.prewarm_setup_ms_by_rung,
            "prewarm_rss_mib": self.config.prewarm_rss_mib(),
            "max_rss_safe_rung": self.config.max_rss_safe_rung(),
            "uptime_secs": self.started_at.elapsed().as_secs_f64(),
            "recovered_from_existing_wal": snap.recovered_from_wal,
            "recovered_pending_count": snap.recovered_pending,
            "queues": {
                "pending_independent": snap.pending_indep,
                "pending_sequential": snap.pending_seq,
                "total_queued": snap.total_queued,
                "max_queue_depth": self.config.max_queue_depth,
                "in_flight_batches": snap.in_flight_batches,
                "max_in_flight_batches": self.config.max_in_flight_batches,
            },
            "counters": {
                "admitted_total": snap.admitted_total,
                "committed_settlements_total": snap.committed_settlements,
                "committed_batches_total": snap.committed_batches_len,
                "rejected_batches_total": snap.rejected_batches_count,
                "backpressure_429_total": snap.backpressure_429,
                "replay_409_total": snap.replay_409,
                "invalid_422_total": snap.invalid_422,
                "l1_anchors_confirmed_total": snap.l1_anchors_confirmed,
                "runtime_cold_rung_swaps": snap.runtime_cold_rung_swaps,
                "rungs_dispatched_counts": snap.rungs_dispatched_counts,
            },
            "performance_live_actual": {
                "finality_ms": snap.fin_summary,
                "whir_bytes_per_settlement_mean": snap.whir_bytes_per_settlement,
                "total_whir_bytes": snap.total_whir_bytes,
                "cumulative_cpu_seconds": total_cpu_secs,
                "cumulative_cpu_hours": total_cpu_secs / 3600.0,
                "peak_combined_rss_mib": peak_rss_mib,
                "max_rss_mib_ceiling": self.config.max_rss_mib_ceiling,
                "gpu_vram_used_mib": 0.0,
            },
            "channel_tips": snap.channel_tips_val,
            "recent_batches": snap.recent_batches_val,
            "payout_ledger_summary": payout_summary.clone(),
            "payout_ledger": payout_summary,
            "pinned_refs": RC02_PINNED_REFS,
            "custody_boundary": RcCustodyBoundary::default(),
        })
    }

    /// Exports live RC service metrics in standard Prometheus text exposition format (`0.0.4`).
    pub fn prometheus_metrics_text(&self) -> String {
        let g = self.state.lock().unwrap();
        let mut all_fin: Vec<f64> = Vec::new();
        let mut total_settlements = 0usize;
        let mut total_whir_bytes = 0usize;
        for b in &g.store.committed_batches {
            total_settlements += b.active_count;
            total_whir_bytes += b.envelope_bytes;
            all_fin.extend_from_slice(&b.individual_finalities_ms);
        }
        let fin = if all_fin.is_empty() {
            LatencySummary {
                samples: 0,
                min_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                max_ms: 0.0,
                mean_ms: 0.0,
            }
        } else {
            LatencySummary::from_samples(&all_fin)
        };
        let bw_mean = if total_settlements > 0 {
            total_whir_bytes as f64 / total_settlements as f64
        } else {
            0.0
        };
        let ledger = g.store.payout_ledger_snapshot();
        let pending_indep = g.indep_queue.len();
        let pending_seq = g.seq_queues.values().map(VecDeque::len).sum::<usize>();
        let total_queued = pending_indep + pending_seq;
        let uptime_secs = self.started_at.elapsed().as_secs_f64();
        let profile = self.config.profile.as_str();
        let network = self.config.network.as_str();

        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP shz_rc_service_info LIGHTNINGER-BETA-02 RC service identity and profile."
        );
        let _ = writeln!(out, "# TYPE shz_rc_service_info gauge");
        let _ = writeln!(
            out,
            "shz_rc_service_info{{network=\"{network}\",profile=\"{profile}\"}} 1"
        );
        let _ = writeln!(out, "# HELP shz_rc_uptime_seconds Process uptime in seconds.");
        let _ = writeln!(out, "# TYPE shz_rc_uptime_seconds gauge");
        let _ = writeln!(out, "shz_rc_uptime_seconds {uptime_secs:.3}");

        let _ = writeln!(
            out,
            "# HELP shz_rc_queue_depth Current queued settlements across independent and sequential lanes."
        );
        let _ = writeln!(out, "# TYPE shz_rc_queue_depth gauge");
        let _ = writeln!(out, "shz_rc_queue_depth{{lane=\"total\"}} {total_queued}");
        let _ = writeln!(
            out,
            "shz_rc_queue_depth{{lane=\"independent\"}} {pending_indep}"
        );
        let _ = writeln!(out, "shz_rc_queue_depth{{lane=\"sequential\"}} {pending_seq}");

        let _ = writeln!(out, "# HELP shz_rc_queue_max_depth Configured hard bounded queue depth.");
        let _ = writeln!(out, "# TYPE shz_rc_queue_max_depth gauge");
        let _ = writeln!(out, "shz_rc_queue_max_depth {}", self.config.max_queue_depth);

        let _ = writeln!(
            out,
            "# HELP shz_rc_in_flight_batches Batches currently executing in prover/verifier workers."
        );
        let _ = writeln!(out, "# TYPE shz_rc_in_flight_batches gauge");
        let _ = writeln!(out, "shz_rc_in_flight_batches {}", g.in_flight_batches);

        let _ = writeln!(
            out,
            "# HELP shz_rc_admitted_total Total settlements persisted to WAL and admitted."
        );
        let _ = writeln!(out, "# TYPE shz_rc_admitted_total counter");
        let _ = writeln!(out, "shz_rc_admitted_total {}", g.admitted_total);

        let _ = writeln!(
            out,
            "# HELP shz_rc_committed_settlements_total Total active settlements committed."
        );
        let _ = writeln!(out, "# TYPE shz_rc_committed_settlements_total counter");
        let _ = writeln!(out, "shz_rc_committed_settlements_total {total_settlements}");

        let _ = writeln!(
            out,
            "# HELP shz_rc_committed_batches_total Total verified batches committed."
        );
        let _ = writeln!(out, "# TYPE shz_rc_committed_batches_total counter");
        let _ = writeln!(
            out,
            "shz_rc_committed_batches_total {}",
            g.store.committed_batches.len()
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_rejected_batches_total Total batches failed closed and rejected."
        );
        let _ = writeln!(out, "# TYPE shz_rc_rejected_batches_total counter");
        let _ = writeln!(
            out,
            "shz_rc_rejected_batches_total {}",
            g.store.rejected_batches_count
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_backpressure_429_total Total HTTP 429 bounded-queue rejections."
        );
        let _ = writeln!(out, "# TYPE shz_rc_backpressure_429_total counter");
        let _ = writeln!(out, "shz_rc_backpressure_429_total {}", g.backpressure_429_total);

        let _ = writeln!(
            out,
            "# HELP shz_rc_replay_409_total Total HTTP 409 duplicate/replay rejections."
        );
        let _ = writeln!(out, "# TYPE shz_rc_replay_409_total counter");
        let _ = writeln!(out, "shz_rc_replay_409_total {}", g.replay_409_total);

        let _ = writeln!(
            out,
            "# HELP shz_rc_invalid_422_total Total HTTP 422 pre-admission semantic/PQ rejections."
        );
        let _ = writeln!(out, "# TYPE shz_rc_invalid_422_total counter");
        let _ = writeln!(out, "shz_rc_invalid_422_total {}", g.invalid_422_total);

        let _ = writeln!(
            out,
            "# HELP shz_rc_l1_anchors_confirmed_total Total confirmed regtest L1 OP_RETURN anchors."
        );
        let _ = writeln!(out, "# TYPE shz_rc_l1_anchors_confirmed_total counter");
        let _ = writeln!(
            out,
            "shz_rc_l1_anchors_confirmed_total {}",
            g.l1_anchors_confirmed_total
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_runtime_cold_rung_swaps_total Runtime cold rung spawns or evictions (hard invariant: MUST be 0)."
        );
        let _ = writeln!(out, "# TYPE shz_rc_runtime_cold_rung_swaps_total counter");
        let _ = writeln!(
            out,
            "shz_rc_runtime_cold_rung_swaps_total {}",
            g.runtime_cold_rung_swaps
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_prewarmed_rungs_count Number of distinct capacity rungs pre-warmed at startup."
        );
        let _ = writeln!(out, "# TYPE shz_rc_prewarmed_rungs_count gauge");
        let _ = writeln!(out, "shz_rc_prewarmed_rungs_count {}", g.prewarmed_rungs.len());

        let _ = writeln!(
            out,
            "# HELP shz_rc_rungs_dispatched_total Dispatched batches broken down by capacity K."
        );
        let _ = writeln!(out, "# TYPE shz_rc_rungs_dispatched_total counter");
        for (&k, &count) in &g.rungs_dispatched_counts {
            let _ = writeln!(
                out,
                "shz_rc_rungs_dispatched_total{{capacity_k=\"{k}\"}} {count}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP shz_rc_finality_ms Settlement admission-to-commit finality latency in milliseconds."
        );
        let _ = writeln!(out, "# TYPE shz_rc_finality_ms gauge");
        let _ = writeln!(out, "shz_rc_finality_ms{{quantile=\"0.5\"}} {:.3}", fin.p50_ms);
        let _ = writeln!(out, "shz_rc_finality_ms{{quantile=\"0.95\"}} {:.3}", fin.p95_ms);
        let _ = writeln!(out, "shz_rc_finality_ms{{stat=\"mean\"}} {:.3}", fin.mean_ms);

        let _ = writeln!(
            out,
            "# HELP shz_rc_whir_bytes_per_settlement_mean Mean SHZW01 envelope bytes per active settlement."
        );
        let _ = writeln!(out, "# TYPE shz_rc_whir_bytes_per_settlement_mean gauge");
        let _ = writeln!(out, "shz_rc_whir_bytes_per_settlement_mean {bw_mean:.3}");

        let _ = writeln!(
            out,
            "# HELP shz_rc_total_whir_bytes Cumulative SHZW01 envelope bytes persisted to DA store."
        );
        let _ = writeln!(out, "# TYPE shz_rc_total_whir_bytes counter");
        let _ = writeln!(out, "shz_rc_total_whir_bytes {total_whir_bytes}");

        let _ = writeln!(
            out,
            "# HELP shz_rc_peak_combined_rss_mib Peak observed combined prover+verifier RSS in MiB."
        );
        let _ = writeln!(out, "# TYPE shz_rc_peak_combined_rss_mib gauge");
        let _ = writeln!(
            out,
            "shz_rc_peak_combined_rss_mib {:.3}",
            g.accounting.peak_combined_rss_mib
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_max_rss_mib_ceiling Configured hard RSS ceiling in MiB."
        );
        let _ = writeln!(out, "# TYPE shz_rc_max_rss_mib_ceiling gauge");
        let _ = writeln!(
            out,
            "shz_rc_max_rss_mib_ceiling {}",
            self.config.max_rss_mib_ceiling
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_retired_cpu_seconds Cumulative retired worker+verifier OS CPU seconds."
        );
        let _ = writeln!(out, "# TYPE shz_rc_retired_cpu_seconds counter");
        let _ = writeln!(
            out,
            "shz_rc_retired_cpu_seconds {:.6}",
            g.accounting.retired_cpu_seconds
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_gpu_vram_used_mib Discrete GPU VRAM used by CPU-first RC service (always 0)."
        );
        let _ = writeln!(out, "# TYPE shz_rc_gpu_vram_used_mib gauge");
        let _ = writeln!(out, "shz_rc_gpu_vram_used_mib 0");

        let _ = writeln!(
            out,
            "# HELP shz_rc_payout_ledger_entries_total Total conservation-verified payout entries."
        );
        let _ = writeln!(out, "# TYPE shz_rc_payout_ledger_entries_total gauge");
        let _ = writeln!(
            out,
            "shz_rc_payout_ledger_entries_total {}",
            ledger.entries_count
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_payout_ledger_conservation_exact 1 if exact zero-satoshi conservation holds across all entries, 0 otherwise."
        );
        let _ = writeln!(out, "# TYPE shz_rc_payout_ledger_conservation_exact gauge");
        let _ = writeln!(
            out,
            "shz_rc_payout_ledger_conservation_exact {}",
            u8::from(ledger.conservation_exact)
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_payout_ledger_max_abs_conservation_delta_sats Maximum absolute satoshi conservation error across payout ledger."
        );
        let _ = writeln!(
            out,
            "# TYPE shz_rc_payout_ledger_max_abs_conservation_delta_sats gauge"
        );
        let _ = writeln!(
            out,
            "shz_rc_payout_ledger_max_abs_conservation_delta_sats {}",
            ledger.max_abs_conservation_delta_sats
        );

        let _ = writeln!(
            out,
            "# HELP shz_rc_custody_authorized Non-custodial trust-boundary flag (always 0 in BETA-02 RC)."
        );
        let _ = writeln!(out, "# TYPE shz_rc_custody_authorized gauge");
        let _ = writeln!(out, "shz_rc_custody_authorized 0");

        let _ = writeln!(
            out,
            "# HELP shz_rc_stock_consensus_verifies_whir_proof Whether stock Bitcoin L1 consensus verifies WHIR proofs (always 0)."
        );
        let _ = writeln!(out, "# TYPE shz_rc_stock_consensus_verifies_whir_proof gauge");
        let _ = writeln!(out, "shz_rc_stock_consensus_verifies_whir_proof 0");

        out
    }

    pub fn get_receipt(&self, batch_id: &str) -> Option<Value> {
        let path = {
            let g = self.state.lock().unwrap();
            g.store.receipt_path(batch_id)
        };
        let txt = fs::read_to_string(path).ok()?;
        serde_json::from_str(&txt).ok()
    }

    /// Returns per-channel causal tips, lifecycle phases, sequential queue depths, and latest
    /// payout conservation metrics.
    pub fn channels_snapshot(&self) -> Value {
        let g = self.state.lock().unwrap();

        let mut latest_entry_by_channel: BTreeMap<&str, &ChannelPayoutEntry> = BTreeMap::new();
        for entry in &g.store.payout_entries {
            let replace = latest_entry_by_channel
                .get(entry.channel_key.as_str())
                .map(|prev| entry.seq_num >= prev.seq_num)
                .unwrap_or(true);
            if replace {
                latest_entry_by_channel.insert(entry.channel_key.as_str(), entry);
            }
        }

        let mut channels = Vec::with_capacity(g.store.channel_tips.len());
        for (ckey, tip) in &g.store.channel_tips {
            let pending_seq_depth = g.seq_queues.get(ckey).map(VecDeque::len).unwrap_or(0);
            let in_flight = g.seq_channels_in_flight.contains(ckey);
            let latest_payout = latest_entry_by_channel.get(ckey.as_str()).map(|e| {
                json!({
                    "case_id": e.case_id,
                    "topology": e.topology.as_str(),
                    "funded_sats": e.funded_sats,
                    "long_net_sats": e.long_net_sats,
                    "short_net_sats": e.short_net_sats,
                    "anchor_sats": e.anchor_sats,
                    "fee_sats": e.fee_sats,
                    "conservation_delta_sats": e.conservation_delta_sats,
                    "protocol_fee_sats": e.protocol_fee_sats,
                })
            });
            channels.push(json!({
                "channel_key": tip.channel_key,
                "lifecycle_phase": tip.lifecycle_phase.as_str(),
                "lifecycle_state": tip.lifecycle_phase.as_str(),
                "last_seq": tip.last_seq,
                "state_root_hex": tip.state_root_hex,
                "nullifier_root_hex": tip.nullifier_root_hex,
                "last_batch_id": tip.last_batch_id,
                "last_l1_anchor_txid": tip.last_l1_anchor_txid,
                "updated_at_ms": tip.updated_at_ms,
                "pending_seq_queue_depth": pending_seq_depth,
                "in_flight": in_flight,
                "latest_payout": latest_payout,
            }));
        }

        json!({
            "schema": "lightninger-beta-02-rc/channels/v1",
            "channels_count": channels.len(),
            "in_flight_sequential_channels": g.seq_channels_in_flight.iter().cloned().collect::<Vec<_>>(),
            "channels": channels,
            "custody_boundary": RcCustodyBoundary::default(),
        })
    }

    pub fn payout_ledger_snapshot(&self) -> PayoutAccountingLedger {
        let g = self.state.lock().unwrap();
        g.store.payout_ledger_snapshot()
    }

    pub fn assurance_report(&self) -> AssuranceAuditReport {
        build_assurance_audit_report(&self.config, Some(self.verifier_bin.as_path()))
    }

    /// Independently cold-replays ALL committed batches (or a specific `batch_id`) via unmodified
    /// `shz-batch01-verifier cold`, auditing DA blob SHA-256 integrity, conservation, PQ auth,
    /// WHIR proof validity, and bit-exact payout ledger digest reproducibility.
    pub fn cold_replay_audit(&self, target_batch_id: Option<&str>) -> Result<Value, String> {
        let (da_count, batches, data_dir, live_ledger) = {
            let g = self.state.lock().unwrap();
            let c = g.store.verify_all_da_blobs_fail_closed()?;
            (
                c,
                g.store.committed_batches.clone(),
                g.store.data_dir.clone(),
                g.store.payout_ledger_snapshot(),
            )
        };

        let mut checked = 0usize;
        let mut passed = 0usize;
        let mut details = Vec::new();
        for b in &batches {
            if let Some(tid) = target_batch_id
                && b.batch_id != tid
            {
                continue;
            }
            let r_path = data_dir
                .join("receipts")
                .join(format!("{}.json", b.batch_id));
            let r_val: Value = serde_json::from_str(
                &fs::read_to_string(&r_path)
                    .map_err(|e| format!("read receipt {}: {e}", b.batch_id))?,
            )
            .map_err(|e| format!("parse receipt {}: {e}", b.batch_id))?;
            let tmp_b = data_dir.join("tmp").join(format!("audit_{}.json", b.batch_id));
            let _ = fs::create_dir_all(data_dir.join("tmp"));
            fs::write(&tmp_b, serde_json::to_string(&r_val["bundle"]).unwrap())
                .map_err(|e| e.to_string())?;
            let vk_p = data_dir.join("vks").join(format!("vk_k{}.bin", b.capacity_k));
            let (rc, cval, cold_ms) =
                run_independent_cold_verifier(&self.verifier_bin, &tmp_b, &vk_p);
            let _ = fs::remove_file(&tmp_b);
            checked += 1;
            let ok = rc == 0
                && cval["report"]["accepted"].as_bool() == Some(true)
                && cval["report"]["applied_settlements"].as_u64() == Some(b.active_count as u64);
            if ok {
                passed += 1;
            }
            details.push(json!({
                "batch_id": b.batch_id,
                "capacity_k": b.capacity_k,
                "active_count": b.active_count,
                "exit_code": rc,
                "cold_verify_ms": cold_ms,
                "accepted": ok,
                "rejection_reason": cval["report"]["rejection_reason"],
            }));
        }

        if let Some(tid) = target_batch_id
            && checked == 0
        {
            return Err(format!("BATCH_NOT_FOUND: '{tid}'"));
        }

        let (ledger_digest_matches, ledger_conservation_exact, recomputed_digest) =
            if target_batch_id.is_none() {
                let recomputed = recompute_ledger_from_receipts(&data_dir)?;
                let matches = recomputed.ledger_digest_sha256 == live_ledger.ledger_digest_sha256;
                (
                    matches,
                    recomputed.conservation_exact,
                    recomputed.ledger_digest_sha256,
                )
            } else {
                (
                    true,
                    live_ledger.conservation_exact,
                    live_ledger.ledger_digest_sha256.clone(),
                )
            };

        let all_passed = checked == passed && ledger_digest_matches && ledger_conservation_exact;
        Ok(json!({
            "schema": "lightninger-beta-02-rc/cold-replay-audit/v1",
            "da_blobs_verified": da_count,
            "batches_cold_replayed": checked,
            "batches_passed": passed,
            "payout_ledger_digest_sha256": recomputed_digest,
            "payout_ledger_digest_matches": ledger_digest_matches,
            "payout_ledger_conservation_exact": ledger_conservation_exact,
            "all_passed": all_passed,
            "details": details,
            "pinned_refs": RC02_PINNED_REFS,
            "custody_boundary": RcCustodyBoundary::default(),
        }))
    }

    pub fn shutdown_gracefully(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.queue_cv.notify_all();
        let handles: Vec<thread::JoinHandle<()>> = {
            let mut h = self.pool_handles.lock().unwrap();
            std::mem::take(&mut *h)
        };
        for jh in handles {
            let _ = jh.join();
        }
    }
}
