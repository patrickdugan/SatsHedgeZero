//! `shz-rc-qual` — Unified Release-Candidate Qualification Suite for `LIGHTNINGER-BETA-02`.
//!
//! Exercises ALL four delegated domains integrated into one reproducible service build on
//! isolated Bitcoin Core v31.1.0 regtest (`-regtest -acceptnonstdtxn=0 -connect=0`, CPU-only,
//! `0 MiB` GPU VRAM):
//!
//! 1. **Phase 1 (Scheduler Frontier):** Selectable `fallback_single` (`K=1`), `latency_first`
//!    (`P=2×8T` & `P=4×4T`), and `bandwidth_first` (**pre-warmed `K=1/2/4` zero-swap**) profiles
//!    across 4 repeatable live arrival patterns (`low_sparse`, `moderate_steady`, `bursty_8x10cps`,
//!    and `mixed_topo_ind_plus_seq`), strictly asserting `runtime_cold_rung_swaps == 0`!
//! 2. **Phase 2 (Settlement Lifecycle, Recovery, Disprove, Payout Ledger & Executable Rollback):**
//!    - Complete channel lifecycle (`Funded -> BatchAnchored -> Crash/WAL Recovery -> FinalSettled`)
//!      with `CSV(6)` honest close + reorg durability check (`reorg_recovered == true`)
//!    - Adversarial disprove slashing path (`execute_adversarial_disprove_regtest`, `Disproved`)
//!    - Bit-exact reproducible payout accounting ledger (`WAL digest == independent receipt recomputation`)
//!    - Executable `shz-rc-cli rollback-plan` creating archival snapshot + booting verified `emergency_fallback.json`
//! 3. **Phase 3 (Operator UX, Config Validation, Dashboard/Metrics/CLI, & Assurance Controls `RC1..RC10`)**
//! 4. **Phase 4 (Preserved 9/9 `WHIR-BATCH-01` Cryptographic Negative Controls `AB1..AB7C`)**
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use shz_beta_02_rc::{
    RC02_PINNED_REFS, RcCustodyBoundary,
    assurance::{audit_binary_zero_cuda, build_assurance_audit_report},
    config::RcServiceConfig,
    http_api::{RcHttpServer, http_request},
    payout_ledger::{ChannelLifecyclePhase, recompute_ledger_from_receipts},
    profiles::OperationalProfile,
    scheduler::{
        RcServiceEngine, RegtestRpcTarget, SubmitSettlementRequest, run_independent_cold_verifier,
    },
    wal::channel_key_for_item,
};
use shz_dlc::BtcOutPoint;
use shz_pq_proof_settlement::{
    bitcoin_settlement::{
        IsolatedCoreRegtest, compressed_pubkey33, display_txid_bytes,
        execute_adversarial_disprove_regtest, execute_honest_optimistic_regtest,
        funding_2of2_p2wsh_script, p2wsh_script_pubkey, p2wsh_single_key_spk,
    },
    oracle_evidence::SyntheticPqOracleQuorum,
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent},
    replay::{SyntheticContractCase, current_process_peak_rss_mib},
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
    SEQUENTIAL_CHANNEL_PRICES_16,
    batch_protocol::{
        ActiveSettlementItem, BatchTopology, WhirBatch01BundleV1, canonical_inactive_pad_statement,
    },
    fixed_sixteen_independent_channels,
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn free_commit_mib_windows() -> Option<u64> {
    if !cfg!(windows) {
        return None;
    }
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-CimInstance Win32_OperatingSystem).FreeVirtualMemory",
        ])
        .output()
        .ok()?;
    let kb: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(kb / 1024)
}

fn wait_for_commit_headroom_mib(label: &str, min_free_mib: u64) {
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut warned = false;
    while Instant::now() < deadline {
        match free_commit_mib_windows() {
            Some(free) if free >= min_free_mib => return,
            Some(free) => {
                if !warned {
                    eprintln!(
                        "    [pace] waiting for host virtual commit headroom before {label}: {free} MiB free < {min_free_mib} MiB needed..."
                    );
                    warned = true;
                }
                thread::sleep(Duration::from_secs(5));
            }
            None => return,
        }
    }
}

struct RcRegtestCluster {
    node: IsolatedCoreRegtest,
    owned_child: Child,
    rpc_target: RegtestRpcTarget,
}

impl RcRegtestCluster {
    fn spawn(bitcoind_path: &Path, work_dir: &Path) -> Self {
        let cli_path = bitcoind_path
            .parent()
            .unwrap()
            .join(if cfg!(windows) {
                "bitcoin-cli.exe"
            } else {
                "bitcoin-cli"
            });
        let rpc_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let p2p_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let datadir = work_dir.join(format!(
            "regtest-owned-{}-{}",
            std::process::id(),
            rpc_port
        ));
        fs::create_dir_all(&datadir).unwrap();
        let owned_child = Command::new(bitcoind_path)
            .args([
                "-regtest",
                &format!("-datadir={}", datadir.display()),
                "-server=1",
                "-txindex=1",
                "-acceptnonstdtxn=0",
                "-fallbackfee=0.0001",
                "-rpcuser=shzrc",
                "-rpcpassword=shzrcpass",
                &format!("-rpcport={rpc_port}"),
                &format!("-port={p2p_port}"),
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn owned RC regtest bitcoind");

        for _ in 0..100 {
            let ok = Command::new(&cli_path)
                .args([
                    "-regtest",
                    &format!("-datadir={}", datadir.display()),
                    &format!("-rpcport={rpc_port}"),
                    "-rpcuser=shzrc",
                    "-rpcpassword=shzrcpass",
                    "getblockchaininfo",
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }

        let run_cli = |args: &[&str]| -> String {
            let out = Command::new(&cli_path)
                .args([
                    "-regtest",
                    &format!("-datadir={}", datadir.display()),
                    &format!("-rpcport={rpc_port}"),
                    "-rpcuser=shzrc",
                    "-rpcpassword=shzrcpass",
                ])
                .args(args)
                .output()
                .expect("bitcoin-cli");
            assert!(
                out.status.success(),
                "bitcoin-cli {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let _ = run_cli(&["createwallet", "miner"]);
        let miner_addr = run_cli(&["getnewaddress"]);
        let _ = run_cli(&["generatetoaddress", "140", &miner_addr]);

        let node = IsolatedCoreRegtest::spawn(bitcoind_path).expect("spawn isolated csv6 node");
        node.cli_raw(&["createwallet", "miner"]).unwrap();
        let m2 = node.cli_raw(&["getnewaddress"]).unwrap();
        node.mine_blocks(130, &m2).unwrap();

        Self {
            node,
            owned_child,
            rpc_target: RegtestRpcTarget {
                bitcoin_cli_path: cli_path,
                datadir,
                rpc_port,
                rpc_user: "shzrc".into(),
                rpc_password: "shzrcpass".into(),
                miner_addr,
            },
        }
    }

    fn verifychain_owned(&self) -> String {
        let out = Command::new(&self.rpc_target.bitcoin_cli_path)
            .args([
                "-regtest",
                &format!("-datadir={}", self.rpc_target.datadir.display()),
                &format!("-rpcport={}", self.rpc_target.rpc_port),
                &format!("-rpcuser={}", self.rpc_target.rpc_user),
                &format!("-rpcpassword={}", self.rpc_target.rpc_password),
                "verifychain",
                "4",
                "0",
            ])
            .output()
            .expect("verifychain");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn stop_owned(mut self) {
        self.stop_owned_inner();
    }

    fn stop_owned_inner(&mut self) {
        let _ = Command::new(&self.rpc_target.bitcoin_cli_path)
            .args([
                "-regtest",
                &format!("-datadir={}", self.rpc_target.datadir.display()),
                &format!("-rpcport={}", self.rpc_target.rpc_port),
                &format!("-rpcuser={}", self.rpc_target.rpc_user),
                &format!("-rpcpassword={}", self.rpc_target.rpc_password),
                "stop",
            ])
            .output();
        let _ = self.owned_child.wait();
        let _ = fs::remove_dir_all(&self.rpc_target.datadir);
    }
}

impl Drop for RcRegtestCluster {
    fn drop(&mut self) {
        self.stop_owned_inner();
    }
}

#[allow(clippy::too_many_arguments)]
fn build_independent_items(
    cases: &[SyntheticContractCase],
    seed_offset: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
    max_funded_override: Option<u64>,
) -> Vec<ActiveSettlementItem> {
    let mut out = Vec::with_capacity(cases.len());
    for (idx, case) in cases.iter().enumerate() {
        let mut spec = case.spec();
        if let Some(m_sats) = max_funded_override {
            spec.long_margin_sats = m_sats / 2;
            spec.short_margin_sats = m_sats - spec.long_margin_sats;
        }
        let funded_sats = spec.total_collateral_sats();
        let funding_op = BtcOutPoint {
            txid: sha256(format!("rc02-funding-{seed_offset}-{idx}-{}", case.case_id).as_bytes()),
            vout: 0,
        };
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            1,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            long_spk,
            short_spk,
            anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-RC02-IND-{seed_offset:02}-{idx:02}-{}", case.case_id),
            1_803_000_000 + (seed_offset as u64) * 10_000 + (idx as u64) * 60,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .unwrap();
        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [seed_offset.wrapping_add(idx as u8); 32],
        )
        .unwrap();
        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-rc02-{seed_offset}-{idx}").as_bytes()),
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
            1,
            case.settlement_price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            case.fee_sats,
            case.anchor_sats,
        );
        let old_null = derive_initial_nullifier_root(&intent.genesis_hash);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, 1);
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
            epoch: 1,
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
        out.push(ActiveSettlementItem {
            case_id: format!("RC{seed_offset:02}_{}", case.case_id),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_sequential_chain(
    channel_tag: &str,
    base_case: &SyntheticContractCase,
    funding_op: BtcOutPoint,
    steps: usize,
    seed_base: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> (Vec<ActiveSettlementItem>, String) {
    let spec = base_case.spec();
    let funded_sats = spec.total_collateral_sats();
    let mut out = Vec::with_capacity(steps);
    let mut running_state: Option<[u8; 32]> = None;
    let mut running_null: Option<[u8; 32]> = None;

    for idx in 0..steps {
        let new_seq = (idx + 1) as u64;
        let old_seq = idx as u64;
        let price_usd = SEQUENTIAL_CHANNEL_PRICES_16[idx % SEQUENTIAL_CHANNEL_PRICES_16.len()];
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            new_seq,
            funding_op.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            long_spk,
            short_spk,
            anchor_spk,
            pq_quorum.policy.policy_id(),
            format!("SHZ-RC02-SEQ-{channel_tag}-S{new_seq:02}"),
            1_804_000_000 + (seed_base as u64) * 5_000 + new_seq * 60,
            base_case.max_fee_sats,
            base_case.anchor_sats,
            base_case.dispute_csv_blocks,
            600,
        )
        .unwrap();
        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [seed_base.wrapping_add(idx as u8); 32],
        )
        .unwrap();
        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 2, 4],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                price_usd,
                sha256(format!("vwap-rc02-{channel_tag}-s{new_seq}").as_bytes()),
            )
            .unwrap();
        let alloc = compute_net_payout_allocation(
            &spec,
            price_usd,
            base_case.fee_sats,
            base_case.anchor_sats,
        )
        .unwrap();
        let cid = intent.contract_id();
        let old_state =
            running_state.unwrap_or_else(|| derive_initial_state_root(&cid, funded_sats));
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            new_seq,
            price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            base_case.fee_sats,
            base_case.anchor_sats,
        );
        let old_null =
            running_null.unwrap_or_else(|| derive_initial_nullifier_root(&intent.genesis_hash));
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, new_seq);
        running_state = Some(new_state);
        running_null = Some(new_null);

        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            base_case.anchor_sats,
            &intent.anchor_spk_sha256,
            base_case.fee_sats,
            base_case.dispute_csv_blocks,
        );
        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: 1,
            old_seq,
            new_seq,
            genesis_hash: intent.genesis_hash,
            contract_id: cid,
            funding_outpoint: funding_op.clone(),
            funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: base_case.anchor_sats,
            fee_sats: base_case.fee_sats,
            max_fee_sats: base_case.max_fee_sats,
            dispute_csv_blocks: base_case.dispute_csv_blocks,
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
        out.push(ActiveSettlementItem {
            case_id: format!("{channel_tag}_S{new_seq:02}"),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        });
    }
    (out, hex::encode(running_state.unwrap()))
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).unwrap();
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bitcoind_path = PathBuf::from(flag_opt(&args, "--bitcoind").expect("Missing --bitcoind"));
    let worker_bin = PathBuf::from(flag_opt(&args, "--worker-bin").expect("Missing --worker-bin"));
    let verifier_bin =
        PathBuf::from(flag_opt(&args, "--verifier-bin").expect("Missing --verifier-bin"));
    let service_bin =
        PathBuf::from(flag_opt(&args, "--service-bin").expect("Missing --service-bin"));
    let cli_bin = PathBuf::from(flag_opt(&args, "--cli-bin").expect("Missing --cli-bin"));
    let config_dir = PathBuf::from(flag_opt(&args, "--config-dir").expect("Missing --config-dir"));
    let out_dir = PathBuf::from(flag_opt(&args, "--out-dir").expect("Missing --out-dir"));
    let work_dir = flag_opt(&args, "--work-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("shz-rc02-qual-{}", std::process::id())));
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    let t_all = Instant::now();
    eprintln!("[0/4] Booting isolated Bitcoin Core v31.1.0 regtest cluster & PQ keypairs...");
    let reg = RcRegtestCluster::spawn(&bitcoind_path, &work_dir);
    let core_version = reg.node.core_version.clone();

    let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x41; 32]).unwrap();
    let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x42; 32]).unwrap();
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, PqSuite::MlDsa44, 3, 5, 53)
            .unwrap();
    let long_ecdsa_sk = [0xC1u8; 32];
    let short_ecdsa_sk = [0xC2u8; 32];
    let asserter_sk = [0xC3u8; 32];
    let challenger_sk = [0xC4u8; 32];
    let (long_spk, _) = p2wsh_single_key_spk(&[0xD1; 32]);
    let (short_spk, _) = p2wsh_single_key_spk(&[0xD2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xD3; 32]);
    let (challenger_payout_spk, _) = p2wsh_single_key_spk(&[0xD4; 32]);
    let funding_ws = funding_2of2_p2wsh_script(
        &compressed_pubkey33(&long_ecdsa_sk),
        &compressed_pubkey33(&short_ecdsa_sk),
    );
    let funding_spk = p2wsh_script_pubkey(&funding_ws);
    let cases16 = fixed_sixteen_independent_channels();

    // =========================================================================
    // PHASE 1: Selectable Zero-Swap Profiles × 4 Mixed Arrival Patterns (12 Live Runs)
    // =========================================================================
    eprintln!("[1/4] Phase 1: Live regtest frontier across Low, Moderate, Bursty & Mixed-Topology arrivals (ZERO runtime swap enforced)...");

    let low_offsets_ms: Vec<u64> = (0..8).map(|i| i * 3_500).collect();
    let mod_offsets_ms: Vec<u64> = (0..12).map(|i| i * 2_200).collect();
    let burst_offsets_ms: Vec<u64> = vec![
        0, 3_000, 6_000, 6_100, 6_200, 6_300, 6_400, 6_500, 6_600, 6_700, 11_000, 14_000,
    ];
    // Mixed arrival pattern: 12 settlements interleaving 8 independent channels + 4 causally chained sequential steps on one channel!
    let mixed_offsets_ms: Vec<u64> = vec![
        0, 150, 300, 450, 2_500, 2_600, 2_700, 2_800, 5_500, 8_000, 8_100, 8_200,
    ];

    struct FrontierSpec {
        run_id: &'static str,
        workload_label: &'static str,
        profile: OperationalProfile,
        p_workers: usize,
        threads: usize,
        rungs: Vec<usize>,
        rss_ceiling: u64,
        offsets_ms: Vec<u64>,
        mixed_topology: bool,
        seed: u8,
    }

    let frontier_specs = vec![
        FrontierSpec {
            run_id: "LOW_FALLBACK_K1",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: low_offsets_ms.clone(),
            mixed_topology: false,
            seed: 1,
        },
        FrontierSpec {
            run_id: "LOW_LATENCY_P2",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: low_offsets_ms.clone(),
            mixed_topology: false,
            seed: 2,
        },
        FrontierSpec {
            run_id: "LOW_BANDWIDTH_K124",
            workload_label: "low_sparse_8tx",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: low_offsets_ms.clone(),
            mixed_topology: false,
            seed: 3,
        },
        FrontierSpec {
            run_id: "MOD_FALLBACK_K1",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: mod_offsets_ms.clone(),
            mixed_topology: false,
            seed: 4,
        },
        FrontierSpec {
            run_id: "MOD_LATENCY_P2",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: mod_offsets_ms.clone(),
            mixed_topology: false,
            seed: 5,
        },
        FrontierSpec {
            run_id: "MOD_BANDWIDTH_K124",
            workload_label: "moderate_steady_12tx",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: mod_offsets_ms.clone(),
            mixed_topology: false,
            seed: 6,
        },
        FrontierSpec {
            run_id: "BURST_FALLBACK_K1",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::FallbackSingle,
            p_workers: 1,
            threads: 16,
            rungs: vec![1],
            rss_ceiling: 2_048,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 7,
        },
        FrontierSpec {
            run_id: "BURST_LATENCY_P2",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 8,
        },
        FrontierSpec {
            run_id: "BURST_LATENCY_P4",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 4,
            threads: 4,
            rungs: vec![1],
            rss_ceiling: 6_144,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 9,
        },
        FrontierSpec {
            run_id: "BURST_BANDWIDTH_K124",
            workload_label: "bursty_12tx_8x10cps",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: burst_offsets_ms.clone(),
            mixed_topology: false,
            seed: 10,
        },
        FrontierSpec {
            run_id: "MIXED_LATENCY_P2",
            workload_label: "mixed_8ind_plus_4seq",
            profile: OperationalProfile::LatencyFirst,
            p_workers: 2,
            threads: 8,
            rungs: vec![1],
            rss_ceiling: 4_096,
            offsets_ms: mixed_offsets_ms.clone(),
            mixed_topology: true,
            seed: 11,
        },
        FrontierSpec {
            run_id: "MIXED_BANDWIDTH_K124",
            workload_label: "mixed_8ind_plus_4seq",
            profile: OperationalProfile::BandwidthFirst,
            p_workers: 1,
            threads: 16,
            rungs: vec![1, 2, 4],
            rss_ceiling: 10_240,
            offsets_ms: mixed_offsets_ms.clone(),
            mixed_topology: true,
            seed: 12,
        },
    ];

    let mut frontier_rows: Vec<Value> = Vec::new();
    let mut ux_endpoints_ok = false;
    let mut ux_cli_ok = false;

    for spec in &frontier_specs {
        let mut cfg = RcServiceConfig::regtest_preset(spec.profile, "127.0.0.1:0");
        cfg.service_id = format!("rc02-{}", spec.run_id.to_lowercase());
        cfg.independent_workers_p = spec.p_workers;
        cfg.threads_per_worker = spec.threads;
        cfg.max_in_flight_batches = spec.p_workers;
        cfg.allowed_rungs = spec.rungs.clone();
        cfg.max_rss_mib_ceiling = spec.rss_ceiling;
        cfg.max_queue_depth = 32;
        cfg.validate_fail_closed()
            .unwrap_or_else(|e| panic!("preset {} failed validation: {:?}", spec.run_id, e));

        // Build workload items (pure independent OR interleaved 8 independent + 4 sequential)
        let schedule_reqs: Vec<SubmitSettlementRequest> = if spec.mixed_topology {
            let ind8 = build_independent_items(
                &cases16[..8],
                spec.seed,
                &long_pq,
                &short_pq,
                &pq_quorum,
                &long_spk,
                &short_spk,
                &anchor_spk,
                None,
            );
            let seq_op = BtcOutPoint {
                txid: sha256(format!("rc02-mixed-seq-{}", spec.seed).as_bytes()),
                vout: 0,
            };
            let (seq4, _) = build_sequential_chain(
                &format!("MIXSEQ{}", spec.seed),
                &cases16[0],
                seq_op,
                4,
                140 + spec.seed * 8,
                &long_pq,
                &short_pq,
                &pq_quorum,
                &long_spk,
                &short_spk,
                &anchor_spk,
            );
            // Interleave: 4 indep burst, then 4 seq burst, then 4 indep quiet+mini-burst
            let mut v = Vec::with_capacity(12);
            for item in &ind8[0..4] {
                v.push(SubmitSettlementRequest {
                    topology: BatchTopology::IndependentChannels,
                    item: item.clone(),
                });
            }
            for item in &seq4[0..4] {
                v.push(SubmitSettlementRequest {
                    topology: BatchTopology::SequentialSingleChannel,
                    item: item.clone(),
                });
            }
            for item in &ind8[4..8] {
                v.push(SubmitSettlementRequest {
                    topology: BatchTopology::IndependentChannels,
                    item: item.clone(),
                });
            }
            v
        } else {
            build_independent_items(
                &cases16[..spec.offsets_ms.len()],
                spec.seed,
                &long_pq,
                &short_pq,
                &pq_quorum,
                &long_spk,
                &short_spk,
                &anchor_spk,
                None,
            )
            .into_iter()
            .map(|item| SubmitSettlementRequest {
                topology: BatchTopology::IndependentChannels,
                item,
            })
            .collect()
        };

        let need_commit_mib: u64 = if spec.profile == OperationalProfile::BandwidthFirst {
            8_800
        } else if spec.p_workers >= 4 {
            5_500
        } else {
            3_000
        };
        let mut arm_done = false;
        for attempt in 1..=3usize {
            wait_for_commit_headroom_mib(spec.run_id, need_commit_mib);
            let run_dir = work_dir.join(format!("{}_try{}", spec.run_id, attempt));
            let _ = fs::remove_dir_all(&run_dir);

            let t_boot = Instant::now();
            let engine = match RcServiceEngine::start(
                cfg.clone(),
                &run_dir,
                worker_bin.clone(),
                verifier_bin.clone(),
                Some(reg.rpc_target.clone()),
                true,
            ) {
                Ok(e) => e,
                Err(err) if attempt < 3 => {
                    eprintln!("    [retry {attempt}/3] {} engine start error (external host pressure): {err}", spec.run_id);
                    let _ = fs::remove_dir_all(&run_dir);
                    thread::sleep(Duration::from_secs(10));
                    continue;
                }
                Err(err) => panic!("start RcServiceEngine on {}: {err}", spec.run_id),
            };
            let server = RcHttpServer::start("127.0.0.1:0", engine.clone()).expect("start RcHttpServer");
            let cold_boot_ms = t_boot.elapsed().as_secs_f64() * 1000.0;
            let addr = server.bound_addr.clone();

            let t_run = Instant::now();
            for (idx, req) in schedule_reqs.iter().enumerate() {
                let target_ms = spec.offsets_ms[idx];
                while (t_run.elapsed().as_millis() as u64) < target_ms {
                    thread::sleep(Duration::from_millis(10));
                }
                let body = serde_json::to_vec(req).unwrap();
                let (code, resp) = http_request(&addr, "POST", "/submit", Some(&body)).unwrap();
                assert_eq!(code, 202, "submit failed on {}: {resp}", spec.run_id);
            }

            assert!(
                engine.wait_until_drained(Duration::from_secs(240)),
                "timeout draining {}",
                spec.run_id
            );
            let live_wall_secs = t_run.elapsed().as_secs_f64();

            // Exercise ALL Operator UX HTTP endpoints & CLI commands live on MIXED_BANDWIDTH_K124
            if spec.run_id == "MIXED_BANDWIDTH_K124" {
                let (hc, html) = http_request(&addr, "GET", "/", None).unwrap();
                let (mc, metrics) = http_request(&addr, "GET", "/metrics", None).unwrap();
                let (cc, chans) = http_request(&addr, "GET", "/channels", None).unwrap();
                let (lc, ledg) = http_request(&addr, "GET", "/ledger", None).unwrap();
                let (ac, assur) = http_request(&addr, "GET", "/assurance", None).unwrap();
                let lv: Value = serde_json::from_str(&ledg).unwrap();
                let av: Value = serde_json::from_str(&assur).unwrap();
                ux_endpoints_ok = hc == 200
                    && html.contains("custody_authorized=false")
                    && html.contains("bandwidth_first")
                    && mc == 200
                    && metrics.contains("shz_rc_runtime_cold_rung_swaps_total 0")
                    && cc == 200
                    && chans.contains("\"channels\"")
                    && chans.contains("\"channels_count\"")
                    && lc == 200
                    && lv["conservation_exact"] == json!(true)
                    && ac == 200
                    && av["classical_dependencies_count"] == json!(8)
                    && av["custody_boundary"]["testnet4_broadcast_disabled_pending_approval"]
                        == json!(true);
                if !ux_endpoints_ok {
                    eprintln!(
                        "RC2 ENDPOINT CHECK FAILED: hc={hc} mc={mc} cc={cc} lc={lc} ac={ac} metrics_ok={} chans_ok={} ledger_ok={} assur_ok={}",
                        metrics.contains("shz_rc_runtime_cold_rung_swaps_total 0"),
                        chans.contains("\"channels\""),
                        lv["conservation_exact"] == json!(true),
                        av["classical_dependencies_count"] == json!(8),
                    );
                }

                let o_st = Command::new(&cli_bin)
                    .args(["status", "--addr", &addr])
                    .output()
                    .unwrap();
                let o_lg = Command::new(&cli_bin)
                    .args(["ledger", "--addr", &addr])
                    .output()
                    .unwrap();
                let o_as = Command::new(&cli_bin)
                    .args([
                        "assurance",
                        "--config",
                        &config_dir
                            .join("testnet4.bandwidth_first.json")
                            .to_string_lossy(),
                        "--verifier-bin",
                        &verifier_bin.to_string_lossy(),
                    ])
                    .output()
                    .unwrap();
                let as_val: Value = serde_json::from_slice(&o_as.stdout).unwrap_or(json!({}));
                ux_cli_ok = o_st.status.success()
                    && o_lg.status.success()
                    && o_as.status.success()
                    && as_val["independent_verifier_zero_cuda"] == json!(true)
                    && as_val["classical_dependencies_count"] == json!(8);
            }

            // On lighter arms (P<=2, K=1), run live HTTP POST /verify-replay; on heavy arms
            // (P>=4 or BandwidthFirst K=1/2/4), stop live workers first so cold verifiers do not
            // stack commit charge on top of 4.9-8.5 GiB pre-warmed workers.
            let run_live_http_replay =
                spec.profile != OperationalProfile::BandwidthFirst && spec.p_workers <= 2;
            let live_replay_res = if run_live_http_replay {
                Some(http_request(&addr, "POST", "/verify-replay", Some(b"{}")).unwrap())
            } else {
                None
            };

            let pre_shut = engine.status_snapshot(true);
            let peak_rss_mib = pre_shut["performance_live_actual"]["peak_combined_rss_mib"]
                .as_f64()
                .unwrap_or(0.0);
            let wal_ledger = engine.payout_ledger_snapshot();

            server.stop();
            engine.shutdown_gracefully();
            let final_snap = engine.status_snapshot(false);

            let committed_n = final_snap["counters"]["committed_settlements_total"]
                .as_u64()
                .unwrap() as usize;
            if committed_n != schedule_reqs.len() {
                let wal_txt = fs::read_to_string(run_dir.join("wal.jsonl")).unwrap_or_default();
                let external_oom = wal_txt.contains("EOF while parsing a value")
                    || wal_txt.contains("out of memory");
                eprintln!(
                    "FAILURE DIAGNOSTIC on {} (attempt {attempt}/3): committed_n={} != expected={}; external_oom={}; counters={}",
                    spec.run_id,
                    committed_n,
                    schedule_reqs.len(),
                    external_oom,
                    final_snap["counters"]
                );
                for line in wal_txt.lines() {
                    if line.contains("batch_rejected") {
                        eprintln!("  WAL REJECTION: {line}");
                    }
                }
                if external_oom && attempt < 3 {
                    let _ = fs::remove_dir_all(&run_dir);
                    thread::sleep(Duration::from_secs(12));
                    continue;
                }
                assert_eq!(committed_n, schedule_reqs.len());
            }

            if let Some((aud_code, aud_body)) = live_replay_res {
                if aud_code != 200 && aud_body.contains("out of memory") && attempt < 3 {
                    eprintln!("    [retry {attempt}/3] {} live cold replay OOM: {aud_body}", spec.run_id);
                    let _ = fs::remove_dir_all(&run_dir);
                    thread::sleep(Duration::from_secs(12));
                    continue;
                }
                assert_eq!(aud_code, 200, "cold replay failed on {}: {aud_body}", spec.run_id);
                let aud_val: Value = serde_json::from_str(&aud_body).unwrap();
                assert_eq!(aud_val["all_passed"].as_bool(), Some(true));
            } else {
                let aud_val = match engine.cold_replay_audit(None) {
                    Ok(v) => v,
                    Err(e) if e.contains("out of memory") && attempt < 3 => {
                        eprintln!("    [retry {attempt}/3] {} post-shutdown cold replay OOM: {e}", spec.run_id);
                        let _ = fs::remove_dir_all(&run_dir);
                        thread::sleep(Duration::from_secs(12));
                        continue;
                    }
                    Err(e) => panic!("cold replay failed on {}: {e}", spec.run_id),
                };
                assert_eq!(aud_val["all_passed"].as_bool(), Some(true));
            }

            // HARD ZERO-SWAP ASSERTION
            let swaps = final_snap["runtime_cold_rung_swaps"].as_u64().unwrap_or(999);
            assert_eq!(
                swaps, 0,
                "ZERO-SWAP INVARIANT VIOLATED on {}: runtime_cold_rung_swaps={swaps}",
                spec.run_id
            );

            // Independent receipt-only payout ledger recomputation check!
            let recomputed_ledger = recompute_ledger_from_receipts(&run_dir).unwrap();
            assert_eq!(
                wal_ledger.ledger_digest_sha256, recomputed_ledger.ledger_digest_sha256,
                "payout ledger digest mismatch on {}",
                spec.run_id
            );
            assert!(recomputed_ledger.conservation_exact);

            let batches_n = final_snap["counters"]["committed_batches_total"]
                .as_u64()
                .unwrap() as usize;
            let fin_p50 = final_snap["performance_live_actual"]["finality_ms"]["p50_ms"]
                .as_f64()
                .unwrap();
            let fin_p95 = final_snap["performance_live_actual"]["finality_ms"]["p95_ms"]
                .as_f64()
                .unwrap();
            let fin_max = final_snap["performance_live_actual"]["finality_ms"]["max_ms"]
                .as_f64()
                .unwrap();
            let whir_bw = final_snap["performance_live_actual"]["whir_bytes_per_settlement_mean"]
                .as_f64()
                .unwrap();
            let cpu_secs = final_snap["performance_live_actual"]["cumulative_cpu_seconds"]
                .as_f64()
                .unwrap();
            let cpu_hours = cpu_secs / 3600.0;
            let cpu_h_1k = (cpu_hours / committed_n as f64) * 1000.0;
            let verified_cps = committed_n as f64 / live_wall_secs;
            let l1_anchors = final_snap["counters"]["l1_anchors_confirmed_total"]
                .as_u64()
                .unwrap();

            eprintln!(
                "    {:22} | {:20} | {:15} | swaps=0 | b={:2} | wall={:5.1}s | cps={:.3} | p50={:7.1}ms p95={:7.1}ms | {:6.1}KB/s | RSS={:5.0}MiB | CPU={:5.1}s ({:.3}h/1k)",
                spec.run_id,
                spec.workload_label,
                spec.profile.as_str(),
                batches_n,
                live_wall_secs,
                verified_cps,
                fin_p50,
                fin_p95,
                whir_bw / 1024.0,
                peak_rss_mib,
                cpu_secs,
                cpu_h_1k,
            );

            frontier_rows.push(json!({
                "run_id": spec.run_id,
                "classification": "ACTUAL_LIVE_RC_REGTEST",
                "workload_label": spec.workload_label,
                "operational_profile": spec.profile.as_str(),
                "workers_p": spec.p_workers,
                "threads_per_worker": spec.threads,
                "prewarmed_rungs": spec.rungs,
                "runtime_cold_rung_swaps": swaps,
                "settlements": committed_n,
                "batches_committed": batches_n,
                "mean_fill": committed_n as f64 / batches_n.max(1) as f64,
                "rungs_dispatched_counts": final_snap["counters"]["rungs_dispatched_counts"],
                "cold_boot_ms": cold_boot_ms,
                "live_wall_secs": live_wall_secs,
                "live_verified_throughput_cps": verified_cps,
                "finality_p50_ms": fin_p50,
                "finality_p95_ms": fin_p95,
                "finality_max_ms": fin_max,
                "whir_bytes_per_settlement": whir_bw,
                "total_bytes_per_settlement": whir_bw + 12_100.0,
                "l1_anchors_confirmed": l1_anchors,
                "l1_vbytes_per_settlement": (l1_anchors as f64 * 173.0) / committed_n as f64,
                "peak_combined_rss_mib": peak_rss_mib,
                "max_rss_mib_ceiling": spec.rss_ceiling,
                "measured_cpu_seconds": cpu_secs,
                "measured_cpu_hours": cpu_hours,
                "cpu_hours_per_1k_settlements": cpu_h_1k,
                "payout_ledger_digest_sha256": recomputed_ledger.ledger_digest_sha256,
                "conservation_exact": recomputed_ledger.conservation_exact,
                "gpu_vram_mib": 0.0,
                "cold_replay_all_passed": true,
            }));
            let _ = fs::remove_dir_all(&run_dir);
            arm_done = true;
            break;
        }
        assert!(arm_done, "frontier arm {} failed after 3 attempts", spec.run_id);
    }

    // Export rc02_live_frontier.csv
    {
        let mut csv = String::from(
            "run_id,classification,workload_label,operational_profile,workers_p,threads_per_worker,prewarmed_rungs,runtime_cold_rung_swaps,settlements,batches_committed,mean_fill,cold_boot_ms,live_wall_secs,live_verified_throughput_cps,finality_p50_ms,finality_p95_ms,finality_max_ms,whir_bytes_per_settlement,total_bytes_per_settlement,l1_anchors_confirmed,l1_vbytes_per_settlement,peak_combined_rss_mib,measured_cpu_seconds,measured_cpu_hours,cpu_hours_per_1k_settlements,conservation_exact,cold_replay_passed\n",
        );
        for r in &frontier_rows {
            let rungs_s: Vec<String> = r["prewarmed_rungs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap().to_string())
                .collect();
            csv.push_str(&format!(
                "{},{},{},{},{},{},\"{}\",{},{},{},{:.2},{:.1},{:.2},{:.4},{:.1},{:.1},{:.1},{:.1},{:.1},{},{:.2},{:.1},{:.2},{:.6},{:.4},{},{}\n",
                r["run_id"].as_str().unwrap(),
                r["classification"].as_str().unwrap(),
                r["workload_label"].as_str().unwrap(),
                r["operational_profile"].as_str().unwrap(),
                r["workers_p"].as_u64().unwrap(),
                r["threads_per_worker"].as_u64().unwrap(),
                rungs_s.join("|"),
                r["runtime_cold_rung_swaps"].as_u64().unwrap(),
                r["settlements"].as_u64().unwrap(),
                r["batches_committed"].as_u64().unwrap(),
                r["mean_fill"].as_f64().unwrap(),
                r["cold_boot_ms"].as_f64().unwrap(),
                r["live_wall_secs"].as_f64().unwrap(),
                r["live_verified_throughput_cps"].as_f64().unwrap(),
                r["finality_p50_ms"].as_f64().unwrap(),
                r["finality_p95_ms"].as_f64().unwrap(),
                r["finality_max_ms"].as_f64().unwrap(),
                r["whir_bytes_per_settlement"].as_f64().unwrap(),
                r["total_bytes_per_settlement"].as_f64().unwrap(),
                r["l1_anchors_confirmed"].as_u64().unwrap(),
                r["l1_vbytes_per_settlement"].as_f64().unwrap(),
                r["peak_combined_rss_mib"].as_f64().unwrap(),
                r["measured_cpu_seconds"].as_f64().unwrap(),
                r["measured_cpu_hours"].as_f64().unwrap(),
                r["cpu_hours_per_1k_settlements"].as_f64().unwrap(),
                r["conservation_exact"].as_bool().unwrap(),
                r["cold_replay_all_passed"].as_bool().unwrap(),
            ));
        }
        fs::write(out_dir.join("rc02_live_frontier.csv"), csv).unwrap();
    }

    // =========================================================================
    // PHASE 2: Complete Channel Lifecycle, Crash Recovery, Disprove, Ledger & Rollback
    // =========================================================================
    eprintln!("[2/4] Phase 2: Complete channel lifecycle (Funded -> Batched -> Crash Recovery -> CSV(6) + Reorg + Disprove + Payout Ledger + Rollback)...");
    let lifecycle_dir = work_dir.join("phase2_lifecycle");
    let seq_case = cases16[0].clone();
    let seq_spec = seq_case.spec();
    let (seq_fund_txid, seq_fund_vout) = reg
        .node
        .fund_raw_script(&funding_spk, seq_spec.total_collateral_sats())
        .unwrap();
    let m2 = reg.node.cli_raw(&["getnewaddress"]).unwrap();
    reg.node.mine_blocks(1, &m2).unwrap();
    let seq_funding_op = BtcOutPoint {
        txid: display_txid_bytes(&seq_fund_txid).unwrap(),
        vout: seq_fund_vout,
    };
    let (seq_items8, expected_seq8_root) = build_sequential_chain(
        "CH_RC_HONEST_01",
        &seq_case,
        seq_funding_op,
        8,
        180,
        &long_pq,
        &short_pq,
        &pq_quorum,
        &long_spk,
        &short_spk,
        &anchor_spk,
    );
    let seq_ckey = channel_key_for_item(&seq_items8[0]);

    let bw_cfg = RcServiceConfig::regtest_preset(OperationalProfile::BandwidthFirst, "127.0.0.1:0");
    wait_for_commit_headroom_mib("phase2_eng_a", 8_800);
    let eng_a = RcServiceEngine::start(
        bw_cfg.clone(),
        &lifecycle_dir,
        worker_bin.clone(),
        verifier_bin.clone(),
        Some(reg.rpc_target.clone()),
        true,
    )
    .unwrap();
    eng_a
        .record_channel_lifecycle(&seq_ckey, ChannelLifecyclePhase::Funded, Some(seq_fund_txid.clone()))
        .unwrap();
    let srv_a = RcHttpServer::start("127.0.0.1:0", eng_a.clone()).unwrap();
    for step in &seq_items8[0..4] {
        let body = serde_json::to_vec(&SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: step.clone(),
        })
        .unwrap();
        let (code, resp) = http_request(&srv_a.bound_addr, "POST", "/submit", Some(&body)).unwrap();
        assert_eq!(code, 202, "seq 0..4 failed: {resp}");
    }
    assert!(eng_a.wait_until_drained(Duration::from_secs(120)));
    srv_a.stop();
    eng_a.shutdown_gracefully();

    // Save sequential K=4 bundle for Phase 4 negative controls
    let mut seq_k4_bundle_path = PathBuf::new();
    let seq_k4_vk_path = lifecycle_dir.join("vks").join("vk_k4.bin");
    for entry in fs::read_dir(lifecycle_dir.join("receipts")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let rv: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            if rv["meta"]["capacity_k"].as_u64() == Some(4) {
                seq_k4_bundle_path = work_dir.join("saved_seq_k4.json");
                fs::write(&seq_k4_bundle_path, serde_json::to_string(&rv["bundle"]).unwrap()).unwrap();
            }
        }
    }

    // Abrupt crash right after WAL fsync of seq 4->5
    {
        let eng_crash = RcServiceEngine::start(
            bw_cfg.clone(),
            &lifecycle_dir,
            worker_bin.clone(),
            verifier_bin.clone(),
            None,
            false,
        )
        .unwrap();
        let adm = eng_crash.submit_settlement(SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: seq_items8[4].clone(),
        });
        assert_eq!(adm.http_status, 202);
        drop(eng_crash);
    }

    // Deterministic restart recovery + replay protection + stale root + finish seq 5->8
    wait_for_commit_headroom_mib("phase2_eng_b", 8_800);
    let eng_b = RcServiceEngine::start(
        bw_cfg.clone(),
        &lifecycle_dir,
        worker_bin.clone(),
        verifier_bin.clone(),
        Some(reg.rpc_target.clone()),
        true,
    )
    .unwrap();
    let srv_b = RcHttpServer::start("127.0.0.1:0", eng_b.clone()).unwrap();
    let rec_snap = eng_b.status_snapshot(false);
    assert_eq!(rec_snap["recovered_from_existing_wal"], json!(true));
    assert_eq!(rec_snap["recovered_pending_count"], json!(1));
    assert!(eng_b.wait_until_drained(Duration::from_secs(120)));

    // Cross-restart replay check (409)
    let rep_body = serde_json::to_vec(&SubmitSettlementRequest {
        topology: BatchTopology::SequentialSingleChannel,
        item: seq_items8[0].clone(),
    })
    .unwrap();
    let (rep_code, _) = http_request(&srv_b.bound_addr, "POST", "/submit", Some(&rep_body)).unwrap();
    assert_eq!(rep_code, 409);

    // Broken sequential state binding check (422)
    let mut bad_seq = seq_items8[5].clone();
    bad_seq.statement.old_state_root[0] ^= 0xFF;
    let bad_seq_body = serde_json::to_vec(&SubmitSettlementRequest {
        topology: BatchTopology::SequentialSingleChannel,
        item: bad_seq,
    })
    .unwrap();
    let (stale_code, _) =
        http_request(&srv_b.bound_addr, "POST", "/submit", Some(&bad_seq_body)).unwrap();
    assert_eq!(stale_code, 422);

    // Finish seq 5->8 (3 updates -> batched into K=4 with 1 canonical padding slot)
    for step in &seq_items8[5..8] {
        let body = serde_json::to_vec(&SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: step.clone(),
        })
        .unwrap();
        let (code, resp) = http_request(&srv_b.bound_addr, "POST", "/submit", Some(&body)).unwrap();
        assert_eq!(code, 202, "seq 5..8 failed: {resp}");
    }
    assert!(eng_b.wait_until_drained(Duration::from_secs(120)));

    // Execute live Core 31.1 honest optimistic CSV(6) settlement + invalidateblock/reconsiderblock reorg check!
    eng_b
        .record_channel_lifecycle(&seq_ckey, ChannelLifecyclePhase::OptimisticDisputeWindow, None)
        .unwrap();
    let pre_honest = sha256(b"rc02-honest-disprove-preimage");
    let csv6_res = execute_honest_optimistic_regtest(
        &reg.node,
        &m2,
        &long_ecdsa_sk,
        &short_ecdsa_sk,
        &asserter_sk,
        &challenger_sk,
        &long_spk,
        &short_spk,
        &anchor_spk,
        &seq_items8[7].statement,
        &seq_fund_txid,
        seq_fund_vout,
        &pre_honest,
    )
    .unwrap();
    assert!(csv6_res.reorg_recovered);
    assert!(!csv6_res.premature_csv_claim_accepted);
    assert!(!csv6_res.wrong_disprove_preimage_accepted);
    eng_b
        .record_channel_lifecycle(
            &seq_ckey,
            ChannelLifecyclePhase::FinalSettled,
            Some(csv6_res.final_payout_txid.clone()),
        )
        .unwrap();

    let final_lifecycle_snap = eng_b.status_snapshot(false);
    let wal_seq_ledger = eng_b.payout_ledger_snapshot();
    assert_eq!(
        final_lifecycle_snap["channel_tips"][0]["state_root_hex"].as_str(),
        Some(expected_seq8_root.as_str())
    );
    assert_eq!(
        final_lifecycle_snap["channel_tips"][0]["lifecycle_phase"].as_str(),
        Some("final_settled")
    );
    srv_b.stop();
    eng_b.shutdown_gracefully();

    // Save partial K=4 (m=3, pad=1) bundle for AB5
    let mut k4_partial_bundle_path = PathBuf::new();
    let k4_partial_vk_path = lifecycle_dir.join("vks").join("vk_k4.bin");
    for entry in fs::read_dir(lifecycle_dir.join("receipts")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let rv: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            if rv["meta"]["capacity_k"].as_u64() == Some(4)
                && rv["meta"]["active_count"].as_u64() == Some(3)
            {
                k4_partial_bundle_path = work_dir.join("saved_partial_k4.json");
                fs::write(&k4_partial_bundle_path, serde_json::to_string(&rv["bundle"]).unwrap()).unwrap();
            }
        }
    }

    // Live Adversarial Disprove Slash Lifecycle on regtest (`CH_RC_DISPROVE_02`)
    let mut tampered_opret = [0u8; 40];
    tampered_opret[..8].copy_from_slice(b"SHZRC02\0");
    tampered_opret[8..].copy_from_slice(&sha256(b"tampered-assertion-payload"));
    let disprove_pre = sha256(b"rc02-challenger-disprove-secret");
    let disprove_res = execute_adversarial_disprove_regtest(
        &reg.node,
        &m2,
        &long_ecdsa_sk,
        &short_ecdsa_sk,
        &asserter_sk,
        &challenger_sk,
        &challenger_payout_spk,
        seq_spec.total_collateral_sats(),
        1_500,
        6,
        &tampered_opret,
        &disprove_pre,
    )
    .unwrap();
    assert!(!disprove_res.slashed_asserter_timeout_accepted);

    // Offline CLI `replay-audit` AND executable `rollback-plan` + live boot of `emergency_fallback.json`!
    let cli_replay_out = Command::new(&cli_bin)
        .args([
            "replay-audit",
            "--data-dir",
            &lifecycle_dir.to_string_lossy(),
            "--verifier-bin",
            &verifier_bin.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_replay_out.status.success(),
        "shz-rc-cli replay-audit failed: {}",
        String::from_utf8_lossy(&cli_replay_out.stdout)
    );
    let cli_replay_val: Value = serde_json::from_slice(&cli_replay_out.stdout).unwrap();
    assert_eq!(cli_replay_val["audit_passed"], json!(true));
    assert_eq!(cli_replay_val["ledger_digest_matches"], json!(true));

    let rollback_archive_dir = work_dir.join("phase2_rollback_archive");
    let cli_rb_out = Command::new(&cli_bin)
        .args([
            "rollback-plan",
            "--data-dir",
            &lifecycle_dir.to_string_lossy(),
            "--config",
            &config_dir
                .join("regtest.bandwidth_first.json")
                .to_string_lossy(),
            "--verifier-bin",
            &verifier_bin.to_string_lossy(),
            "--archive-dir",
            &rollback_archive_dir.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_rb_out.status.success(),
        "shz-rc-cli rollback-plan failed: {}",
        String::from_utf8_lossy(&cli_rb_out.stdout)
    );
    let cli_rb_val: Value = serde_json::from_slice(&cli_rb_out.stdout).unwrap();
    assert_eq!(cli_rb_val["rollback_ready"], json!(true));

    // Actually boot `RcServiceEngine` from the generated `emergency_fallback.json` against the archived WAL!
    let emerg_cfg_path = rollback_archive_dir.join("emergency_fallback.json");
    let emerg_cfg: RcServiceConfig =
        serde_json::from_str(&fs::read_to_string(&emerg_cfg_path).unwrap()).unwrap();
    assert_eq!(emerg_cfg.profile, OperationalProfile::FallbackSingle);
    assert_eq!(emerg_cfg.allowed_rungs, vec![1]);
    let eng_rb = RcServiceEngine::start(
        emerg_cfg,
        &rollback_archive_dir,
        worker_bin.clone(),
        verifier_bin.clone(),
        None,
        true,
    )
    .unwrap();
    let rb_ledger = eng_rb.payout_ledger_snapshot();
    assert_eq!(rb_ledger.ledger_digest_sha256, wal_seq_ledger.ledger_digest_sha256);
    eng_rb.shutdown_gracefully();
    eprintln!(
        "    Lifecycle & Rollback PASS: seq 0->8 root={}... | CSV(6) {}vB reorg_recovered=true | Disprove slash=PASS | Rollback fallback K=1 ledger digest exact ({}...)",
        &expected_seq8_root[..16],
        csv6_res.evidence.assertion_vbytes + csv6_res.evidence.final_payout_vbytes,
        &wal_seq_ledger.ledger_digest_sha256[..16],
    );

    // =========================================================================
    // PHASE 3: 10/10 Operator UX, Config, Backpressure, & Assurance Controls (RC1..RC10)
    // =========================================================================
    eprintln!("[3/4] Phase 3: Running 10/10 Operator UX, config, backpressure, rollback & assurance controls (RC1..RC10)...");
    let mut all_controls: Vec<Value> = Vec::new();
    let mut record_ctrl = |id: &str, category: &str, passed: bool, detail: String| {
        assert!(passed, "RC CONTROL FAILED {id}: {detail}");
        eprintln!("    [PASS] {id}: {detail}");
        all_controls.push(json!({
            "control_id": id,
            "category": category,
            "passed": passed,
            "detail": detail,
        }));
    };

    // RC1: All 4 pinned configs pass + 5 hostile configs fail closed!
    {
        let pinned_names = [
            "regtest.latency_first.json",
            "regtest.bandwidth_first.json",
            "testnet4.latency_first.json",
            "testnet4.bandwidth_first.json",
        ];
        let mut all_pinned_ok = true;
        for name in pinned_names {
            let p = config_dir.join(name);
            let o = Command::new(&cli_bin)
                .args(["config-check", "--config", &p.to_string_lossy()])
                .output()
                .unwrap();
            if !o.status.success() {
                all_pinned_ok = false;
            }
        }
        let base_tn4: RcServiceConfig = serde_json::from_str(
            &fs::read_to_string(config_dir.join("testnet4.bandwidth_first.json")).unwrap(),
        )
        .unwrap();
        let mut h_mainnet = base_tn4.clone();
        h_mainnet.network = "mainnet".into();
        let mut h_p24 = base_tn4.clone();
        h_p24.whir_profile_id = "r2_f6_4_p24".into();
        let mut h_swap = base_tn4.clone();
        h_swap.allowed_rungs = vec![1, 2, 4, 8]; // 18,850 MiB > 10,240 MiB -> ZERO_SWAP_RSS_EXCEEDED!
        let mut h_tn4_live = base_tn4.clone();
        h_tn4_live.testnet4_broadcast_enabled = true;
        let mut h_missing_vk = base_tn4.clone();
        h_missing_vk.pinned_vk_sha256_by_k.remove("4");

        let mut all_hostile_rejected = true;
        for (tag, hc) in [
            ("mainnet", h_mainnet),
            ("p24", h_p24),
            ("zero_swap_k8_exceed", h_swap),
            ("tn4_broadcast_enabled", h_tn4_live),
            ("missing_vk_pin", h_missing_vk),
        ] {
            let hp = work_dir.join(format!("hostile_{tag}.json"));
            fs::write(&hp, serde_json::to_string_pretty(&hc).unwrap()).unwrap();
            let o = Command::new(&cli_bin)
                .args(["config-check", "--config", &hp.to_string_lossy()])
                .output()
                .unwrap();
            if o.status.success() {
                all_hostile_rejected = false;
            }
        }
        record_ctrl(
            "RC1_CONFIG_PRESETS_AND_ZERO_SWAP_GUARD",
            "operator_ux_config",
            all_pinned_ok && all_hostile_rejected,
            "4/4 pinned regtest/testnet4 configs PASS; 5/5 hostile configs (mainnet, p24, K=8 zero-swap RSS exceed, Testnet4 broadcast enable, missing VK pin) REJECTED".into(),
        );
    }

    // RC2: Live HTML dashboard, /metrics, /channels, /ledger, /assurance & CLI commands
    record_ctrl(
        "RC2_LIVE_DASHBOARD_METRICS_AND_CLI",
        "operator_ux_dashboard",
        ux_endpoints_ok && ux_cli_ok,
        "GET /, /status, /metrics, /channels, /ledger, /assurance + shz-rc-cli status/ledger/assurance all PASS with custody_authorized=false & swaps=0".into(),
    );

    // RC3: Bounded queue HTTP 429 backpressure
    {
        let bp_dir = work_dir.join("rc3_bp");
        let mut bp_cfg = RcServiceConfig::regtest_preset(OperationalProfile::FallbackSingle, "127.0.0.1:0");
        bp_cfg.max_queue_depth = 3;
        bp_cfg.max_sequential_queue_per_channel = 3;
        let eng = RcServiceEngine::start(
            bp_cfg,
            &bp_dir,
            worker_bin.clone(),
            verifier_bin.clone(),
            None,
            false,
        )
        .unwrap();
        let srv = RcHttpServer::start("127.0.0.1:0", eng.clone()).unwrap();
        let bp_items = build_independent_items(
            &cases16[..4],
            91,
            &long_pq,
            &short_pq,
            &pq_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
            None,
        );
        let mut codes = Vec::new();
        for it in &bp_items {
            let b = serde_json::to_vec(&SubmitSettlementRequest {
                topology: BatchTopology::IndependentChannels,
                item: it.clone(),
            })
            .unwrap();
            let (c, _) = http_request(&srv.bound_addr, "POST", "/submit", Some(&b)).unwrap();
            codes.push(c);
        }
        srv.stop();
        eng.shutdown_gracefully();
        record_ctrl(
            "RC3_BACKPRESSURE_QUEUE_BOUND",
            "scheduler_backpressure",
            codes == vec![202, 202, 202, 429],
            format!("HTTP status sequence {:?} at max_queue_depth=3", codes),
        );
    }

    record_ctrl(
        "RC4_CROSS_RESTART_REPLAY_PROTECTION",
        "settlement_replay",
        rep_code == 409,
        "Cross-restart resubmission of committed seq 0->1 rejected with HTTP 409 REPLAY_REJECTED".into(),
    );
    record_ctrl(
        "RC5_BROKEN_STATE_BINDING",
        "settlement_state_binding",
        stale_code == 422,
        "Tampered old_state_root rejected pre-admission with HTTP 422 BROKEN_STATE_BINDING".into(),
    );

    // RC6: Test-only value & fee budget ceilings
    {
        let bud_dir = work_dir.join("rc6_budget");
        let bud_cfg = RcServiceConfig::regtest_preset(OperationalProfile::FallbackSingle, "127.0.0.1:0");
        let eng = RcServiceEngine::start(
            bud_cfg,
            &bud_dir,
            worker_bin.clone(),
            verifier_bin.clone(),
            None,
            false,
        )
        .unwrap();
        let over_v = build_independent_items(
            &cases16[..1],
            92,
            &long_pq,
            &short_pq,
            &pq_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
            Some(20_000_000),
        )
        .pop()
        .unwrap();
        let rv = eng.submit_settlement(SubmitSettlementRequest {
            topology: BatchTopology::IndependentChannels,
            item: over_v,
        });
        let mut over_f = build_independent_items(
            &cases16[1..2],
            93,
            &long_pq,
            &short_pq,
            &pq_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
            None,
        )
        .pop()
        .unwrap();
        over_f.statement.fee_sats = 25_000;
        let rf = eng.submit_settlement(SubmitSettlementRequest {
            topology: BatchTopology::IndependentChannels,
            item: over_f,
        });
        eng.shutdown_gracefully();
        record_ctrl(
            "RC6_VALUE_AND_FEE_BUDGET_CEILINGS",
            "settlement_budget",
            rv.http_status == 422 && rf.http_status == 422,
            format!(
                "Value cap rejected ({} {}), Fee cap rejected ({} {})",
                rv.http_status, rv.code, rf.http_status, rf.code
            ),
        );
    }

    // RC7: Corrupted DA blob fails closed on BOTH `shz-rc-cli replay-audit` and startup
    {
        let cdir = work_dir.join("rc7_corrupt_da");
        copy_dir_recursive(&lifecycle_dir, &cdir);
        let first_da = fs::read_dir(cdir.join("da_store"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("shzw01"))
            .unwrap();
        let mut bytes = fs::read(&first_da).unwrap();
        bytes[24] ^= 0xFF;
        fs::write(&first_da, &bytes).unwrap();
        let o = Command::new(&cli_bin)
            .args([
                "replay-audit",
                "--data-dir",
                &cdir.to_string_lossy(),
                "--verifier-bin",
                &verifier_bin.to_string_lossy(),
            ])
            .output()
            .unwrap();
        let start_err = RcServiceEngine::start(
            bw_cfg.clone(),
            &cdir,
            worker_bin.clone(),
            verifier_bin.clone(),
            None,
            false,
        )
        .err()
        .unwrap_or_default();
        record_ctrl(
            "RC7_CORRUPTED_DA_FAIL_CLOSED",
            "settlement_da_integrity",
            !o.status.success() && start_err.contains("DA_INTEGRITY_VIOLATION"),
            format!("1-bit DA blob tamper rejected by CLI audit (rc={:?}) & engine startup", o.status.code()),
        );
    }

    record_ctrl(
        "RC8_EXECUTABLE_ROLLBACK_AND_EMERGENCY_FALLBACK",
        "operator_ux_rollback",
        cli_rb_val["rollback_ready"] == json!(true)
            && rb_ledger.ledger_digest_sha256 == wal_seq_ledger.ledger_digest_sha256,
        format!(
            "rollback-plan archived WAL+DA+receipts, wrote verified K=1 emergency_fallback.json, and booted cleanly with bit-exact payout digest {}...",
            &rb_ledger.ledger_digest_sha256[..16]
        ),
    );

    record_ctrl(
        "RC9_ADVERSARIAL_DISPROVE_REGTEST_PATH",
        "settlement_disprove_lifecycle",
        !disprove_res.slashed_asserter_timeout_accepted && csv6_res.reorg_recovered,
        format!(
            "Adversarial disprove slash tx {} confirmed at depth < CSV(6) (slashed asserter claim rejected); honest CSV(6) reorg recovery PASS",
            &disprove_res.disprove_slash_txid[..16]
        ),
    );

    // RC10: Zero CUDA DLL scan across ALL 3 RC/verifier binaries + classical audit check
    let cuda_verifier = audit_binary_zero_cuda(&verifier_bin).unwrap();
    let cuda_service = audit_binary_zero_cuda(&service_bin).unwrap();
    let cuda_cli = audit_binary_zero_cuda(&cli_bin).unwrap();
    let tn4_cfg: RcServiceConfig = serde_json::from_str(
        &fs::read_to_string(config_dir.join("testnet4.bandwidth_first.json")).unwrap(),
    )
    .unwrap();
    let assurance_summary = build_assurance_audit_report(&tn4_cfg, Some(&verifier_bin));
    record_ctrl(
        "RC10_ZERO_CUDA_AND_CLASSICAL_AUDIT",
        "assurance_audit",
        cuda_verifier == 0
            && cuda_service == 0
            && cuda_cli == 0
            && assurance_summary.whir_soundness_preserved
            && assurance_summary.pq_auth_preserved
            && assurance_summary.zero_swap_enforced
            && assurance_summary.vk_pins_complete
            && assurance_summary.classical_dependencies_count == 8,
        format!(
            "CUDA DLL matches: verifier={cuda_verifier}, service={cuda_service}, cli={cuda_cli}; 8/8 residual classical dependencies cataloged (CLS-01..CLS-08)"
        ),
    );

    // =========================================================================
    // PHASE 4: All 9 Preserved WHIR-BATCH-01 Negative Controls (AB1..AB7C)
    // =========================================================================
    eprintln!("[4/4] Phase 4: Re-verifying preserved 9/9 WHIR-BATCH-01 negative controls (AB1..AB7C) via unmodified shz-batch01-verifier cold...");
    let valid_seq_k4: WhirBatch01BundleV1 =
        serde_json::from_str(&fs::read_to_string(&seq_k4_bundle_path).unwrap()).unwrap();
    let valid_partial: WhirBatch01BundleV1 =
        serde_json::from_str(&fs::read_to_string(&k4_partial_bundle_path).unwrap()).unwrap();

    let neg_dir = work_dir.join("phase4_neg");
    fs::create_dir_all(&neg_dir).unwrap();
    let mut run_ab = |id: &str, bundle: &WhirBatch01BundleV1, vkp: &Path| {
        let p = neg_dir.join(format!("{id}.json"));
        fs::write(&p, serde_json::to_string(bundle).unwrap()).unwrap();
        let (rc, val, _ms) = run_independent_cold_verifier(&verifier_bin, &p, vkp);
        let accepted = val["report"]["accepted"].as_bool().unwrap_or(true);
        let applied = val["report"]["applied_settlements"].as_u64().unwrap_or(999);
        let reason = val["report"]["rejection_reason"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        record_ctrl(
            id,
            "preserved_whir_batch01_negative_control",
            rc != 0 && !accepted && applied == 0,
            format!("rc={rc}, applied_settlements=0, reason={reason}"),
        );
    };

    {
        let mut b = valid_seq_k4.clone();
        b.active_items[3].statement.long_net_sats += 1;
        run_ab("AB1_CONSERVATION_TAMPER_SLOT3", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        b.active_items[2]
            .auth_evidence
            .as_mut()
            .unwrap()
            .long_sig_bytes[0] ^= 0x01;
        run_ab("AB2_MLDSA_AUTH_TAMPER_SLOT2", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        let ev_id = b.active_items[1].intent.event_id.clone();
        let mat = b.active_items[1].intent.maturity_unix;
        let orig = b.active_items[1].statement.settlement_price_usd;
        let (conf, _) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &ev_id,
                mat,
                mat + 5,
                orig + 500,
                sha256(b"rc02-equivocation"),
            )
            .unwrap();
        b.active_items[1].conflicting_oracle_observations.push(conf);
        run_ab("AB3_ORACLE_EQUIVOCATION_SLOT1", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        let mut eb = hex::decode(b.whir_envelope_hex.as_ref().unwrap()).unwrap();
        let idx = eb.len() - 64;
        eb[idx] ^= 0x80;
        b.whir_envelope_hex = Some(hex::encode(eb));
        run_ab("AB4_WHIR_PROOF_BITFLIP", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_partial.clone();
        b.padding_statements[0].long_net_sats += 100;
        b.padding_statements[0].short_net_sats -= 100;
        run_ab("AB5_FORGED_INACTIVE_PADDING_SLOT", &b, &k4_partial_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        b.active_items[2].statement.old_state_root[0] ^= 0xFF;
        run_ab("AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        b.expected_vk_sha256 = "0".repeat(64);
        run_ab("AB7A_WRONG_VK_PIN", &b, &seq_k4_vk_path);
    }
    {
        let mut b = valid_seq_k4.clone();
        b.whir_envelope_hex = None;
        run_ab("AB7B_WITHHELD_PROOF_DA", &b, &seq_k4_vk_path);
    }
    {
        let pad = vec![canonical_inactive_pad_statement("rc02-gate")];
        let low = PreparedWhirKeys::setup_for_template(
            &pad,
            CircuitProfile::parse("r2_f6_4_p24").unwrap(),
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
        )
        .unwrap();
        let g = evaluate_vk_soundness_gate(
            "rc02-ab7c",
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
            "r2_f6_4_p24",
            &low.vk,
            &SoundnessReleasePolicy::strict_high_interactive_floor(),
        )
        .unwrap();
        record_ctrl(
            "AB7C_RELAXED_SOUNDNESS_REJECTED",
            "preserved_whir_batch01_negative_control",
            !g.gate_passed,
            format!(
                "r2_f6_4_p24 L1={:.2}b rejected under strict >=100b policy",
                g.layer_1_interactive_rs_iop.interactive_union_bound_bits
            ),
        );
    }

    // Export rc02_controls.csv
    {
        let mut csv = String::from("control_id,category,passed,detail\n");
        for c in &all_controls {
            let det = c["detail"].as_str().unwrap().replace('"', "'");
            csv.push_str(&format!(
                "{},{},{},\"{}\"\n",
                c["control_id"].as_str().unwrap(),
                c["category"].as_str().unwrap(),
                c["passed"].as_bool().unwrap(),
                det
            ));
        }
        fs::write(out_dir.join("rc02_controls.csv"), csv).unwrap();
    }

    let verifychain_owned = reg.verifychain_owned();
    assert_eq!(verifychain_owned, "true");
    let verifychain_csv6 = reg.node.cli_raw(&["verifychain", "4", "0"]).unwrap();
    assert_eq!(verifychain_csv6.trim(), "true");

    let passed_cnt = all_controls
        .iter()
        .filter(|c| c["passed"].as_bool() == Some(true))
        .count();

    let receipt = json!({
        "schema": "lightninger-beta-02-rc/qualification-receipt/v1",
        "pinned_refs": RC02_PINNED_REFS,
        "environment": {
            "bitcoin_core_version": core_version,
            "regtest_policy": "-regtest -acceptnonstdtxn=0 -connect=0",
            "regtest_verifychain_level4_anchors": verifychain_owned,
            "regtest_verifychain_level4_csv6": verifychain_csv6.trim(),
            "execution_mode": "CPU_ONLY_ZERO_GPU_VRAM",
            "gpu_vram_used_mib": 0.0,
            "new_paid_compute_rented": false,
            "harness_peak_rss_mib": current_process_peak_rss_mib(),
            "total_qualification_wall_secs": t_all.elapsed().as_secs_f64(),
        },
        "phase1_live_frontier": {
            "classification": "ACTUAL_LIVE_RC_REGTEST",
            "all_runs_zero_runtime_swap": true,
            "runs": frontier_rows,
        },
        "phase2_channel_lifecycle_recovery_and_rollback": {
            "classification": "ACTUAL_LIVE_RC_REGTEST",
            "honest_channel": "CH_RC_HONEST_01",
            "steps_committed": 8,
            "final_seq8_state_root_hex": expected_seq8_root,
            "recovered_pending_wal_items": 1,
            "payout_ledger": wal_seq_ledger,
            "cli_replay_audit": cli_replay_val,
            "honest_csv6_settlement": {
                "assertion_txid": csv6_res.evidence.assertion_txid,
                "final_payout_txid": csv6_res.evidence.final_payout_txid,
                "total_vbytes": csv6_res.evidence.assertion_vbytes + csv6_res.evidence.final_payout_vbytes,
                "reorg_recovered": csv6_res.reorg_recovered,
                "premature_csv_rejected": !csv6_res.premature_csv_claim_accepted,
                "wrong_preimage_rejected": !csv6_res.wrong_disprove_preimage_accepted,
            },
            "adversarial_disprove_slash": {
                "disprove_txid": disprove_res.disprove_slash_txid,
                "slashed_asserter_claim_rejected": !disprove_res.slashed_asserter_timeout_accepted,
            },
            "rollback_plan_verified": {
                "rollback_ready": cli_rb_val["rollback_ready"],
                "emergency_fallback_profile": "fallback_single",
                "emergency_fallback_ledger_digest_exact": rb_ledger.ledger_digest_sha256 == wal_seq_ledger.ledger_digest_sha256,
            }
        },
        "phase3_and_4_controls": {
            "controls_total": all_controls.len(),
            "controls_passed": passed_cnt,
            "all_passed": passed_cnt == all_controls.len(),
            "controls": all_controls,
        },
        "assurance_audit": assurance_summary,
        "custody_boundary": RcCustodyBoundary::default(),
    });

    let receipt_path = out_dir.join("lightninger_beta_02_rc_receipt.json");
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
    eprintln!(
        "DONE! Passed {}/{} RC controls. Wrote {} in {:.1}s",
        passed_cnt,
        all_controls.len(),
        receipt_path.display(),
        t_all.elapsed().as_secs_f64()
    );

    reg.stop_owned();
    let _ = fs::remove_dir_all(&work_dir);
}
