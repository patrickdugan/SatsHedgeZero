//! End-to-End Settlement Demonstration & Controlled Testnet4 Dry-Run Verification
//! for `LIGHTNINGER-BETA-03`.
//!
//! Provides:
//! 1. Network-parameterized independent and causally chained sequential settlement builders
//!    supporting both `SettlementNetwork::Regtest` and `SettlementNetwork::Testnet4` with strict
//!    genesis-hash domain separation.
//! 2. `run_regtest_settlement_demo`: complete 8-stage live sponsor demonstration on isolated
//!    Bitcoin Core v31.1.0 regtest (`-regtest -acceptnonstdtxn=0 -connect=0`, CPU-only, `0 MiB`
//!    GPU VRAM, `runtime_cold_rung_swaps == 0`), exercising independent & sequential `K=4`
//!    batching, crash/WAL recovery, cross-restart `409`/`422` guards, honest `CSV(6)` close +
//!    reorg recovery, adversarial disprove slashing, offline `shz-rc-cli replay-audit`,
//!    executable `rollback-plan` + `K=1` fallback boot, and `verifychain 4 0` on both nodes.
//! 3. `run_controlled_testnet4_dry_run`: zero-broadcast (`broadcast_attempted = false`) Testnet4
//!    rehearsal proving fail-closed `exit 4` network gating on both sponsor profiles, real
//!    `ML-DSA-44` + `3-of-5` PQ oracle signing over `TESTNET4_GENESIS_HASH`, real `K=2` WHIR
//!    proving & independent cold verification (`r1_f6_4_p16`, `L1 >= 100.36 b`), canonical
//!    40-byte `SHZRC02\0` `OP_RETURN` anchor + 2-of-2 P2WSH + `CSV(36)` challenge scripts, exact
//!    payout conservation, and explicit live-network gate blockers pending operator approval.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shz_beta_02_rc::{
    PINNED_VK_SHA256_K2,
    config::RcServiceConfig,
    http_api::{RcHttpServer, http_request},
    payout_ledger::{
        ChannelLifecyclePhase, build_payout_ledger, recompute_ledger_from_receipts,
        verify_and_record_settlement_entry,
    },
    profiles::OperationalProfile,
    scheduler::{
        RC02_OP_RETURN_TAG, RcServiceEngine, RegtestRpcTarget, SubmitSettlementRequest,
        run_independent_cold_verifier,
    },
    wal::channel_key_for_item,
};
use shz_dlc::BtcOutPoint;
use shz_pq_proof_settlement::{
    bitcoin_settlement::{
        IsolatedCoreRegtest, compressed_pubkey33, display_txid_bytes,
        execute_adversarial_disprove_regtest, execute_honest_optimistic_regtest,
        funding_2of2_p2wsh_script, optimistic_challenge_p2wsh_script, p2wsh_script_pubkey,
        p2wsh_single_key_spk,
    },
    oracle_evidence::{SyntheticPqOracleQuorum, verify_oracle_evidence_predicate},
    pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent, verify_participant_auth_predicate},
    replay::SyntheticContractCase,
    state_validity::compute_net_payout_allocation,
    statement::{
        SettlementIntentV1, SettlementNetwork, SettlementStatementV1, TESTNET4_GENESIS_HASH,
        derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
        derive_settled_state_root, derive_tx_template_digest, sha256,
    },
    whir_circuit::REL_PQ_PROOF_SETTLEMENT_K1_ID,
};
use shz_whir_batch_01::{
    SEQUENTIAL_CHANNEL_PRICES_16,
    batch_protocol::{
        ActiveSettlementItem, BATCH01_BUNDLE_SCHEMA, BatchTopology, WhirBatch01BundleV1,
    },
    batch_relation_id, fixed_sixteen_independent_channels,
};

use crate::{
    BETA03_PINNED_REFS, Beta03PinnedRefs, Beta03ReleaseBoundary, query_host_memory_headroom_mib,
};

pub const REGTEST_SETTLEMENT_DEMO_SCHEMA: &str = "lightninger-beta-03/regtest-settlement-demo/v1";
pub const REGTEST_SETTLEMENT_DEMO_CLASSIFICATION: &str = "ACTUAL_LIVE_REGTEST_SETTLEMENT_DEMO";
pub const TESTNET4_DRY_RUN_SCHEMA: &str = "lightninger-beta-03/testnet4-dry-run/v1";
pub const TESTNET4_DRY_RUN_CLASSIFICATION: &str = "CONTROLLED_TESTNET4_DRY_RUN_NO_BROADCAST";

const TESTNET4_DISPUTE_CSV_BLOCKS: u16 = 36;
const TESTNET4_MAX_SYNTHETIC_CHANNEL_SATS: u64 = 5_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoStepLog {
    pub step_number: usize,
    pub stage: String,
    pub passed: bool,
    pub elapsed_ms: f64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegtestSettlementDemoReceipt {
    pub schema: &'static str,
    pub classification: &'static str,
    pub bitcoin_core_version: String,
    pub verifychain_level4_anchors: String,
    pub verifychain_level4_csv6: String,
    pub honest_channel_id: String,
    pub funding_txid: String,
    pub independent_batch_settlements: usize,
    pub sequential_steps_committed: usize,
    pub recovered_pending_wal_items: usize,
    pub cross_restart_replay_rejected_409: bool,
    pub broken_state_binding_rejected_422: bool,
    pub final_seq8_state_root_hex: String,
    pub honest_csv6_assertion_txid: String,
    pub honest_csv6_final_payout_txid: String,
    pub honest_csv6_total_vbytes: u64,
    pub honest_csv6_reorg_recovered: bool,
    pub honest_csv6_premature_rejected: bool,
    pub honest_csv6_wrong_preimage_rejected: bool,
    pub adversarial_disprove_txid: String,
    pub adversarial_slashed_asserter_rejected: bool,
    pub payout_ledger_entries_count: usize,
    pub payout_ledger_conservation_exact: bool,
    pub payout_ledger_max_abs_delta_sats: i64,
    pub payout_ledger_digest_sha256: String,
    pub cli_replay_audit_passed: bool,
    pub cli_replay_batches_verified: usize,
    pub rollback_ready: bool,
    pub rollback_fallback_digest_exact: bool,
    pub runtime_cold_rung_swaps: u64,
    pub gpu_vram_used_mib: f64,
    pub total_wall_secs: f64,
    pub steps: Vec<DemoStepLog>,
    pub pinned_refs: Beta03PinnedRefs,
    pub boundary: Beta03ReleaseBoundary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveNetworkGateBlocker {
    pub blocker_id: String,
    pub category: String,
    pub severity: String,
    pub description: String,
    pub exit_criterion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Testnet4DryRunReceipt {
    pub schema: &'static str,
    pub classification: &'static str,
    pub network: String,
    pub network_genesis_hash_hex: String,
    pub dispute_csv_blocks: u32,
    pub synthetic_balances_only: bool,
    pub broadcast_attempted: bool,
    pub testnet4_broadcast_enabled: bool,
    pub operator_approval_granted: bool,
    pub service_gate_latency_first_exit_code: i32,
    pub service_gate_bandwidth_first_exit_code: i32,
    pub service_gate_refused_both_fail_closed: bool,
    pub pq_mldsa44_cosigned: bool,
    pub pq_oracle_3of5_verified: bool,
    pub whir_profile_id: String,
    pub whir_batch_k: usize,
    pub whir_active_count: usize,
    pub whir_vk_sha256: String,
    pub whir_prove_ms: f64,
    pub whir_cold_verify_exit_code: i32,
    pub whir_cold_verify_accepted: bool,
    pub whir_cold_verify_ms: f64,
    pub whir_envelope_bytes: usize,
    pub op_return_checkpoint_hex: String,
    pub funding_p2wsh_script_bytes: usize,
    pub optimistic_challenge_script_bytes: usize,
    pub payout_conservation_exact: bool,
    pub gpu_vram_used_mib: f64,
    pub live_network_gate_status: String,
    pub live_network_gate_blockers: Vec<LiveNetworkGateBlocker>,
    pub steps: Vec<DemoStepLog>,
    pub pinned_refs: Beta03PinnedRefs,
    pub boundary: Beta03ReleaseBoundary,
}

/// Returns the 5 explicit blockers preventing live Testnet4 broadcast without human operator sign-off.
pub fn default_testnet4_live_gate_blockers() -> Vec<LiveNetworkGateBlocker> {
    vec![
        LiveNetworkGateBlocker {
            blocker_id: "TN4-GATE-01".to_owned(),
            category: "governance_operator_approval".to_owned(),
            severity: "BLOCKER".to_owned(),
            description: "Explicit human operator deployment approval has not been granted; both testnet4_broadcast_enabled and testnet4_deployment_approved remain false and shz-rc-service fails closed with exit code 4 on network='testnet4'.".to_owned(),
            exit_criterion: "Recorded human operator sign-off authorizing controlled synthetic-balance Testnet4 rehearsal with explicit value caps (<= 5,000,000 sats) and rollback authority.".to_owned(),
        },
        LiveNetworkGateBlocker {
            blocker_id: "TN4-GATE-02".to_owned(),
            category: "bitcoin_core_infrastructure".to_owned(),
            severity: "BLOCKER".to_owned(),
            description: "Dedicated synced Bitcoin Core v31.1+ Testnet4 node (-testnet4 -txindex=1 -acceptnonstdtxn=0) with authenticated RPC credentials is not provisioned for this zero-broadcast dry run.".to_owned(),
            exit_criterion: "Fully synced Bitcoin Core v31.1+ Testnet4 node passing getblockchaininfo (chain='testnet4', initialblockdownload=false, blocks==headers) and verifychain checks over authenticated loopback/private RPC.".to_owned(),
        },
        LiveNetworkGateBlocker {
            blocker_id: "TN4-GATE-03".to_owned(),
            category: "funding_utxo_hygiene".to_owned(),
            severity: "BLOCKER".to_owned(),
            description: "Only synthetic unfunded outpoints were exercised in the dry run; no faucet-only Testnet4 tBTC funding UTXOs have been provisioned or isolated from real-value wallets.".to_owned(),
            exit_criterion: "Dedicated faucet-only Testnet4 wallet holding confirmed tBTC UTXOs strictly bounded below the 5,000,000 sat per-channel rehearsal cap (mainnet_allowed=false, real_value_use_authorized=false).".to_owned(),
        },
        LiveNetworkGateBlocker {
            blocker_id: "TN4-GATE-04".to_owned(),
            category: "watchtower_liveness_and_cpfp".to_owned(),
            severity: "BLOCKER".to_owned(),
            description: "Optimistic disprove safety depends on active challenger/watchtower liveness (relies_on_optimistic_challenger_liveness=true); multi-host watchtower redundancy and CSV>=36 CPFP fee-bumping under Testnet4 mempool variance are not yet live-rehearsed.".to_owned(),
            exit_criterion: "At least two independent watchtower/challenger hosts verified against live Testnet4 CSV>=36 challenge escrows with successful CPFP anchor bumping and sub-window disprove slash confirmation.".to_owned(),
        },
        LiveNetworkGateBlocker {
            blocker_id: "TN4-GATE-05".to_owned(),
            category: "network_transport_security".to_owned(),
            severity: "BLOCKER".to_owned(),
            description: "shz-rc-service serves plaintext HTTP/1.1 strictly on 127.0.0.1 loopback; exposing operator or submission endpoints off-loopback without authenticated transport would allow MITM interception and submission flooding.".to_owned(),
            exit_criterion: "Keep service strictly loopback-bound or terminate non-loopback traffic behind a hardened hybrid PQ-TLS (X25519MLKEM768) mTLS reverse proxy with client certificate pinning and rate limits.".to_owned(),
        },
    ]
}

fn wait_for_commit_headroom_mib(label: &str, min_free_mib: u64) {
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut warned = false;
    while Instant::now() < deadline {
        match query_host_memory_headroom_mib() {
            Some((_free_phys, _total_phys, free_commit, _total_commit))
                if free_commit >= min_free_mib =>
            {
                return;
            }
            Some((_free_phys, _total_phys, free_commit, _total_commit)) => {
                if !warned {
                    eprintln!(
                        "  [beta03:pace] waiting for host virtual commit headroom before {label}: {free_commit} MiB free < {min_free_mib} MiB needed..."
                    );
                    warned = true;
                }
                thread::sleep(Duration::from_secs(5));
            }
            None => return,
        }
    }
}

struct OwnedBitcoindNode {
    child: Child,
    rpc_target: RegtestRpcTarget,
}

impl OwnedBitcoindNode {
    fn cli(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.rpc_target.bitcoin_cli_path)
            .args([
                "-regtest",
                &format!("-datadir={}", self.rpc_target.datadir.display()),
                &format!("-rpcport={}", self.rpc_target.rpc_port),
                &format!("-rpcuser={}", self.rpc_target.rpc_user),
                &format!("-rpcpassword={}", self.rpc_target.rpc_password),
            ])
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
}

impl Drop for OwnedBitcoindNode {
    fn drop(&mut self) {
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
        for _ in 0..40 {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.rpc_target.datadir);
    }
}

struct DemoRegtestCluster {
    node: IsolatedCoreRegtest,
    owned: OwnedBitcoindNode,
    csv6_miner_addr: String,
}

impl DemoRegtestCluster {
    fn spawn(bitcoind_path: &Path, work_dir: &Path) -> Result<Self, String> {
        let cli_path = bitcoind_path
            .parent()
            .ok_or_else(|| "missing bitcoind parent directory".to_owned())?
            .join(if cfg!(windows) {
                "bitcoin-cli.exe"
            } else {
                "bitcoin-cli"
            });
        if !cli_path.exists() {
            return Err("bitcoin-cli executable not found next to bitcoind".to_owned());
        }

        let rpc_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("allocate regtest rpc port: {e}"))?
            .local_addr()
            .map_err(|e| format!("read regtest rpc port: {e}"))?
            .port();
        let p2p_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("allocate regtest p2p port: {e}"))?
            .local_addr()
            .map_err(|e| format!("read regtest p2p port: {e}"))?
            .port();
        let datadir = work_dir.join(format!(
            "regtest-beta03-anchors-{}-{}",
            std::process::id(),
            rpc_port
        ));
        fs::create_dir_all(&datadir).map_err(|e| format!("create anchor bitcoind datadir: {e}"))?;

        let child = Command::new(bitcoind_path)
            .args([
                "-regtest",
                &format!("-datadir={}", datadir.display()),
                "-server=1",
                "-txindex=1",
                "-acceptnonstdtxn=0",
                "-fallbackfee=0.0001",
                "-rpcuser=shzdemo",
                "-rpcpassword=shzdemopass",
                &format!("-rpcport={rpc_port}"),
                &format!("-port={p2p_port}"),
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn owned regtest bitcoind: {e}"))?;

        let mut owned = OwnedBitcoindNode {
            child,
            rpc_target: RegtestRpcTarget {
                bitcoin_cli_path: cli_path,
                datadir,
                rpc_port,
                rpc_user: "shzdemo".to_owned(),
                rpc_password: "shzdemopass".to_owned(),
                miner_addr: String::new(),
            },
        };

        let mut ready = false;
        for _ in 0..150 {
            if owned.cli(&["getblockchaininfo"]).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }
        if !ready {
            return Err("owned anchor regtest bitcoind RPC failed to become ready".to_owned());
        }

        let _ = owned.cli(&["createwallet", "miner"]);
        let miner_addr = owned.cli(&["getnewaddress"])?;
        owned.cli(&["generatetoaddress", "140", &miner_addr])?;
        owned.rpc_target.miner_addr = miner_addr;

        let node = IsolatedCoreRegtest::spawn(bitcoind_path)
            .map_err(|e| format!("spawn isolated CSV(6) regtest bitcoind: {e}"))?;
        node.cli_raw(&["createwallet", "miner"])
            .map_err(|e| format!("createwallet on CSV(6) node: {e}"))?;
        let csv6_miner_addr = node
            .cli_raw(&["getnewaddress"])
            .map_err(|e| format!("getnewaddress on CSV(6) node: {e}"))?;
        node.mine_blocks(130, &csv6_miner_addr)
            .map_err(|e| format!("mine initial 130 blocks on CSV(6) node: {e}"))?;

        Ok(Self {
            node,
            owned,
            csv6_miner_addr,
        })
    }

    fn verifychain_anchors(&self) -> Result<String, String> {
        self.owned.cli(&["verifychain", "4", "0"])
    }

    fn verifychain_csv6(&self) -> Result<String, String> {
        self.node
            .cli_raw(&["verifychain", "4", "0"])
            .map_err(|e| format!("verifychain 4 0 on CSV(6) node: {e}"))
    }
}

struct LiveServiceGuard {
    server: Option<RcHttpServer>,
    engine: Arc<RcServiceEngine>,
    stopped: bool,
}

impl LiveServiceGuard {
    fn new(engine: Arc<RcServiceEngine>, server: RcHttpServer) -> Self {
        Self {
            server: Some(server),
            engine,
            stopped: false,
        }
    }

    fn addr(&self) -> &str {
        &self.server.as_ref().expect("HTTP server active").bound_addr
    }

    fn engine(&self) -> &Arc<RcServiceEngine> {
        &self.engine
    }

    fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.stopped {
            self.stopped = true;
            if let Some(srv) = self.server.take() {
                srv.stop();
            }
            self.engine.shutdown_gracefully();
        }
    }
}

impl Drop for LiveServiceGuard {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

struct EngineOnlyGuard {
    engine: Arc<RcServiceEngine>,
    stopped: bool,
}

impl EngineOnlyGuard {
    fn new(engine: Arc<RcServiceEngine>) -> Self {
        Self {
            engine,
            stopped: false,
        }
    }

    fn engine(&self) -> &Arc<RcServiceEngine> {
        &self.engine
    }

    fn shutdown(mut self) {
        if !self.stopped {
            self.stopped = true;
            self.engine.shutdown_gracefully();
        }
    }
}

impl Drop for EngineOnlyGuard {
    fn drop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.engine.shutdown_gracefully();
        }
    }
}

struct ChildProcessGuard {
    child: Option<Child>,
}

impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn wait_clean(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Builds domain-separated independent channel settlement items for `SettlementNetwork::Regtest`
/// or `SettlementNetwork::Testnet4`, pinning `network.genesis_hash()` cleanly across intent,
/// `ML-DSA-44` co-signatures, `3-of-5` PQ oracle quorum attestations, nullifier roots, and tx templates.
#[allow(clippy::too_many_arguments)]
pub fn build_network_independent_items(
    network: SettlementNetwork,
    cases: &[SyntheticContractCase],
    seed_offset: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> Vec<ActiveSettlementItem> {
    assert_eq!(
        pq_quorum.policy.network, network,
        "PQ oracle quorum network mismatch"
    );
    assert_eq!(
        pq_quorum.policy.genesis_hash,
        network.genesis_hash(),
        "PQ oracle quorum genesis_hash mismatch"
    );

    let genesis = network.genesis_hash();
    let mut out = Vec::with_capacity(cases.len());

    for (idx, case) in cases.iter().enumerate() {
        let spec = case.spec();
        let funded_sats = spec.total_collateral_sats();
        let funding_op = BtcOutPoint {
            txid: sha256(
                format!(
                    "beta03-{}-funding-{seed_offset}-{idx}-{}",
                    network.as_str(),
                    case.case_id
                )
                .as_bytes(),
            ),
            vout: 0,
        };
        let intent = SettlementIntentV1::from_spec(
            network,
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
            format!(
                "SHZ-BETA03-{}-IND-{:02}-S{seed_offset:02}-{}",
                network.as_str().to_uppercase(),
                idx + 1,
                case.case_id
            ),
            1_805_000_000 + (seed_offset as u64) * 10_000 + (idx as u64) * 60,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            600,
        )
        .expect("valid network independent SettlementIntentV1");

        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [seed_offset.wrapping_add(idx as u8); 32],
        )
        .expect("ML-DSA-44 intent cosign");

        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(format!("vwap-beta03-{}-{seed_offset}-{idx}", network.as_str()).as_bytes()),
            )
            .expect("3-of-5 PQ oracle price attestation");

        let alloc = compute_net_payout_allocation(
            &spec,
            case.settlement_price_usd,
            case.fee_sats,
            case.anchor_sats,
        )
        .expect("net payout allocation");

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
        let old_null = derive_initial_nullifier_root(&genesis);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, 1);
        let tx_tpl = derive_tx_template_digest(
            network,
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
            network,
            epoch: 1,
            old_seq: 0,
            new_seq: 1,
            genesis_hash: genesis,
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
        stmt.validate()
            .expect("valid network independent SettlementStatementV1");

        out.push(ActiveSettlementItem {
            case_id: format!("IND_{:02}_{}", idx + 1, case.case_id),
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

/// Builds a causally chained sequence of `steps` single-channel settlement transitions
/// (`seq 0 -> steps`) pinned to `network` and `network.genesis_hash()`, returning
/// `(items, final_state_root_hex)`.
#[allow(clippy::too_many_arguments)]
pub fn build_network_sequential_chain(
    network: SettlementNetwork,
    channel_prefix: &str,
    base_case: &SyntheticContractCase,
    funding_outpoint: BtcOutPoint,
    steps: usize,
    base_seed: u8,
    long_pq: &PqKeypair,
    short_pq: &PqKeypair,
    pq_quorum: &SyntheticPqOracleQuorum,
    long_spk: &[u8],
    short_spk: &[u8],
    anchor_spk: &[u8],
) -> (Vec<ActiveSettlementItem>, String) {
    assert_eq!(
        pq_quorum.policy.network, network,
        "PQ oracle quorum network mismatch"
    );
    assert_eq!(
        pq_quorum.policy.genesis_hash,
        network.genesis_hash(),
        "PQ oracle quorum genesis_hash mismatch"
    );
    if steps == 0 {
        return (Vec::new(), String::new());
    }

    let genesis = network.genesis_hash();
    let spec = base_case.spec();
    let funded_sats = spec.total_collateral_sats();
    let mut out = Vec::with_capacity(steps);
    let mut running_state: Option<[u8; 32]> = None;
    let mut running_null: Option<[u8; 32]> = None;

    for idx in 0..steps {
        let old_seq = idx as u64;
        let new_seq = (idx + 1) as u64;
        let price_usd = SEQUENTIAL_CHANNEL_PRICES_16[idx % SEQUENTIAL_CHANNEL_PRICES_16.len()];

        let intent = SettlementIntentV1::from_spec(
            network,
            1,
            new_seq,
            funding_outpoint.clone(),
            &spec,
            long_pq.pk_sha256(),
            short_pq.pk_sha256(),
            long_spk,
            short_spk,
            anchor_spk,
            pq_quorum.policy.policy_id(),
            format!(
                "SHZ-BETA03-{}-SEQ-{channel_prefix}-S{new_seq:02}",
                network.as_str().to_uppercase()
            ),
            1_806_000_000 + (base_seed as u64) * 5_000 + new_seq * 60,
            base_case.max_fee_sats,
            base_case.anchor_sats,
            base_case.dispute_csv_blocks,
            600,
        )
        .expect("valid sequential SettlementIntentV1");

        let (auth, _) = cosign_settlement_intent(
            &intent,
            long_pq,
            short_pq,
            None,
            [base_seed.wrapping_add(idx as u8); 32],
        )
        .expect("ML-DSA-44 sequential intent cosign");

        let (oracle_att, _) = pq_quorum
            .attest_price(
                &[1, 2, 4],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                price_usd,
                sha256(
                    format!(
                        "vwap-beta03-{}-{channel_prefix}-s{new_seq}",
                        network.as_str()
                    )
                    .as_bytes(),
                ),
            )
            .expect("3-of-5 PQ oracle sequential attestation");

        let alloc = compute_net_payout_allocation(
            &spec,
            price_usd,
            base_case.fee_sats,
            base_case.anchor_sats,
        )
        .expect("sequential net payout allocation");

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
        let old_null = running_null.unwrap_or_else(|| derive_initial_nullifier_root(&genesis));
        let new_null = derive_next_nullifier_root(&old_null, &funding_outpoint, new_seq);
        running_state = Some(new_state);
        running_null = Some(new_null);

        let tx_tpl = derive_tx_template_digest(
            network,
            &funding_outpoint,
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
            network,
            epoch: 1,
            old_seq,
            new_seq,
            genesis_hash: genesis,
            contract_id: cid,
            funding_outpoint: funding_outpoint.clone(),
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
        stmt.validate()
            .expect("valid sequential SettlementStatementV1");

        out.push(ActiveSettlementItem {
            case_id: format!("{channel_prefix}_S{new_seq:02}"),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: pq_quorum.policy.clone(),
            oracle_attestation: Some(oracle_att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: None,
        });
    }

    (out, hex::encode(running_state.expect("steps >= 1")))
}

fn record_step(
    steps: &mut Vec<DemoStepLog>,
    step_number: usize,
    stage: &str,
    t0: Instant,
    summary: String,
) {
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("  [step {step_number}] {stage} PASS ({elapsed_ms:.1} ms): {summary}");
    steps.push(DemoStepLog {
        step_number,
        stage: stage.to_owned(),
        passed: true,
        elapsed_ms,
        summary,
    });
}

/// Executes the full 8-stage `LIGHTNINGER-BETA-03` Sponsor Regtest Settlement Demonstration
/// on isolated Bitcoin Core v31.1.0 regtest (`-regtest -acceptnonstdtxn=0 -connect=0`,
/// pure CPU, `0 MiB` GPU VRAM, `runtime_cold_rung_swaps == 0`).
pub fn run_regtest_settlement_demo(
    bitcoind_path: &Path,
    worker_bin: &Path,
    verifier_bin: &Path,
    cli_bin: &Path,
    beta02_config_dir: &Path,
    work_dir: &Path,
) -> Result<RegtestSettlementDemoReceipt, String> {
    let t_total = Instant::now();
    fs::create_dir_all(work_dir).map_err(|e| format!("create work_dir: {e}"))?;

    let demo_data_dir = work_dir.join("beta03_regtest_demo_data");
    if demo_data_dir.exists() {
        let _ = fs::remove_dir_all(&demo_data_dir);
    }
    let rollback_archive_dir = work_dir.join("beta03_regtest_rollback_archive");
    if rollback_archive_dir.exists() {
        let _ = fs::remove_dir_all(&rollback_archive_dir);
    }

    let mut steps: Vec<DemoStepLog> = Vec::with_capacity(8);
    let honest_channel_id = "CH_BETA03_SPONSOR_01".to_owned();

    let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x41; 32])
        .map_err(|e| format!("generate long ML-DSA-44 keypair: {e}"))?;
    let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x42; 32])
        .map_err(|e| format!("generate short ML-DSA-44 keypair: {e}"))?;
    let pq_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, PqSuite::MlDsa44, 3, 5, 53)
            .map_err(|e| format!("generate regtest 3-of-5 PQ oracle quorum: {e}"))?;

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
    let seq_case = cases16[0].clone();
    let seq_spec = seq_case.spec();
    if seq_spec.total_collateral_sats() != 200_000 {
        return Err(format!(
            "unexpected CH_BETA03_SPONSOR_01 collateral {} (expected 200000 sats)",
            seq_spec.total_collateral_sats()
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 1: Boot isolated Bitcoin Core regtest, fund 2-of-2 P2WSH channel
    //          CH_BETA03_SPONSOR_01 (200,000 sats), start BandwidthFirst (K=1/2/4)
    // -------------------------------------------------------------------------
    let t_s1 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 1/8: Booting isolated Bitcoin Core regtest & pre-warming BandwidthFirst (K=1/2/4)...");
    let reg = DemoRegtestCluster::spawn(bitcoind_path, work_dir)?;
    let bitcoin_core_version = reg.node.core_version.clone();

    let (funding_txid, funding_vout) = reg
        .node
        .fund_raw_script(&funding_spk, seq_spec.total_collateral_sats())
        .map_err(|e| format!("fund 2-of-2 P2WSH channel CH_BETA03_SPONSOR_01: {e}"))?;
    reg.node
        .mine_blocks(1, &reg.csv6_miner_addr)
        .map_err(|e| format!("mine funding confirmation block: {e}"))?;
    let funding_op = BtcOutPoint {
        txid: display_txid_bytes(&funding_txid).map_err(|e| format!("parse funding txid: {e}"))?,
        vout: funding_vout,
    };

    let ind_items4 = build_network_independent_items(
        SettlementNetwork::Regtest,
        &cases16[0..4],
        31,
        &long_pq,
        &short_pq,
        &pq_quorum,
        &long_spk,
        &short_spk,
        &anchor_spk,
    );
    let (seq_items8, expected_seq8_root) = build_network_sequential_chain(
        SettlementNetwork::Regtest,
        &honest_channel_id,
        &seq_case,
        funding_op,
        8,
        181,
        &long_pq,
        &short_pq,
        &pq_quorum,
        &long_spk,
        &short_spk,
        &anchor_spk,
    );
    let seq_ckey = channel_key_for_item(&seq_items8[0]);

    let bw_cfg = RcServiceConfig::regtest_preset(OperationalProfile::BandwidthFirst, "127.0.0.1:0");
    wait_for_commit_headroom_mib("beta03_regtest_demo_stage1_bw", 8_800);
    let eng_a = RcServiceEngine::start(
        bw_cfg.clone(),
        &demo_data_dir,
        worker_bin.to_path_buf(),
        verifier_bin.to_path_buf(),
        Some(reg.owned.rpc_target.clone()),
        true,
    )?;
    eng_a.record_channel_lifecycle(
        &seq_ckey,
        ChannelLifecyclePhase::Funded,
        Some(funding_txid.clone()),
    )?;
    let srv_a = match RcHttpServer::start("127.0.0.1:0", eng_a.clone()) {
        Ok(s) => s,
        Err(e) => {
            eng_a.shutdown_gracefully();
            return Err(format!("start Stage 1 HTTP server: {e}"));
        }
    };
    let live_a = LiveServiceGuard::new(eng_a, srv_a);
    record_step(
        &mut steps,
        1,
        "boot_regtest_fund_channel_and_start_service",
        t_s1,
        format!(
            "{} | funded {} (200,000 sats, txid={}...) | BandwidthFirst K=1/2/4 pre-warmed",
            bitcoin_core_version,
            honest_channel_id,
            &funding_txid[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 2: Settle 4 independent channels (IND_01..IND_04, K=4) + first 4
    //          sequential updates of CH_BETA03_SPONSOR_01 (seq 0->4, K=4 m=4)
    // -------------------------------------------------------------------------
    let t_s2 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 2/8: Settling IND_01..IND_04 (K=4) & CH_BETA03_SPONSOR_01 seq 0->4 (K=4, m=4)...");
    for item in &ind_items4 {
        let body = serde_json::to_vec(&SubmitSettlementRequest {
            topology: BatchTopology::IndependentChannels,
            item: item.clone(),
        })
        .map_err(|e| format!("serialize independent submit: {e}"))?;
        let (code, resp) = http_request(live_a.addr(), "POST", "/submit", Some(&body))?;
        if code != 202 {
            return Err(format!(
                "independent submit {} expected HTTP 202, got {code}: {resp}",
                item.case_id
            ));
        }
    }
    if !live_a.engine().wait_until_drained(Duration::from_secs(120)) {
        return Err("timeout draining IND_01..IND_04 batch".to_owned());
    }

    for step in &seq_items8[0..4] {
        let body = serde_json::to_vec(&SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: step.clone(),
        })
        .map_err(|e| format!("serialize seq 0..4 submit: {e}"))?;
        let (code, resp) = http_request(live_a.addr(), "POST", "/submit", Some(&body))?;
        if code != 202 {
            return Err(format!(
                "sequential submit {} expected HTTP 202, got {code}: {resp}",
                step.case_id
            ));
        }
    }
    if !live_a.engine().wait_until_drained(Duration::from_secs(120)) {
        return Err("timeout draining CH_BETA03_SPONSOR_01 seq 0->4 batch".to_owned());
    }

    let snap_a = live_a.engine().status_snapshot(false);
    let swaps_a = snap_a["counters"]["runtime_cold_rung_swaps"]
        .as_u64()
        .unwrap_or(u64::MAX);
    let committed_a = snap_a["counters"]["committed_settlements_total"]
        .as_u64()
        .unwrap_or(0);
    let rejected_a = snap_a["counters"]["rejected_batches_total"]
        .as_u64()
        .unwrap_or(u64::MAX);
    if swaps_a != 0 {
        return Err(format!(
            "ZERO_SWAP_INVARIANT_VIOLATED in Stage 2: runtime_cold_rung_swaps={swaps_a}"
        ));
    }
    if committed_a != 8 || rejected_a != 0 {
        return Err(format!(
            "Stage 2 expected 8 committed settlements and 0 rejected batches, got committed={committed_a}, rejected={rejected_a}"
        ));
    }
    let rungs_a = snap_a["counters"]["rungs_dispatched_counts"].clone();
    live_a.shutdown();
    record_step(
        &mut steps,
        2,
        "settle_independent_k4_and_sequential_seq0_to_4",
        t_s2,
        format!(
            "4 independent (IND_01..IND_04) + 4 sequential (seq 0->4) committed | swaps=0 | rungs={rungs_a}"
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 3: Simulate abrupt crash after WAL fsync of seq 4->5, restart,
    //          verify recovery + 409 replay + 422 state-binding + complete seq 5->8
    // -------------------------------------------------------------------------
    let t_s3 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 3/8: Simulating abrupt crash after WAL fsync (seq 4->5), restarting & completing seq 5->8...");
    {
        let eng_crash = RcServiceEngine::start(
            bw_cfg.clone(),
            &demo_data_dir,
            worker_bin.to_path_buf(),
            verifier_bin.to_path_buf(),
            None,
            false,
        )?;
        let adm = eng_crash.submit_settlement(SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: seq_items8[4].clone(),
        });
        if adm.http_status != 202 {
            return Err(format!(
                "WAL admit before simulated crash expected 202, got {} ({})",
                adm.http_status, adm.detail
            ));
        }
        drop(eng_crash);
    }

    wait_for_commit_headroom_mib("beta03_regtest_demo_stage3_recovery", 8_800);
    let eng_b = RcServiceEngine::start(
        bw_cfg.clone(),
        &demo_data_dir,
        worker_bin.to_path_buf(),
        verifier_bin.to_path_buf(),
        Some(reg.owned.rpc_target.clone()),
        true,
    )?;
    let srv_b = match RcHttpServer::start("127.0.0.1:0", eng_b.clone()) {
        Ok(s) => s,
        Err(e) => {
            eng_b.shutdown_gracefully();
            return Err(format!("start Stage 3 HTTP server: {e}"));
        }
    };
    let live_b = LiveServiceGuard::new(eng_b, srv_b);

    let rec_snap = live_b.engine().status_snapshot(false);
    let recovered_from_wal = rec_snap["recovered_from_existing_wal"]
        .as_bool()
        .unwrap_or(false);
    let recovered_pending_wal_items = rec_snap["recovered_pending_count"]
        .as_u64()
        .unwrap_or(0) as usize;
    if !recovered_from_wal || recovered_pending_wal_items != 1 {
        return Err(format!(
            "Stage 3 expected recovered_from_existing_wal=true and recovered_pending_count=1, got ({recovered_from_wal}, {recovered_pending_wal_items})"
        ));
    }
    if !live_b.engine().wait_until_drained(Duration::from_secs(120)) {
        return Err("timeout draining recovered seq 4->5 item after restart".to_owned());
    }

    // Cross-restart replay check (HTTP 409)
    let rep_body = serde_json::to_vec(&SubmitSettlementRequest {
        topology: BatchTopology::SequentialSingleChannel,
        item: seq_items8[0].clone(),
    })
    .map_err(|e| format!("serialize replay probe: {e}"))?;
    let (rep_code, rep_resp) = http_request(live_b.addr(), "POST", "/submit", Some(&rep_body))?;
    let cross_restart_replay_rejected_409 = rep_code == 409;
    if !cross_restart_replay_rejected_409 {
        return Err(format!(
            "cross-restart replay expected HTTP 409, got {rep_code}: {rep_resp}"
        ));
    }

    // Broken sequential state binding check (HTTP 422)
    let mut bad_seq = seq_items8[5].clone();
    bad_seq.statement.old_state_root[0] ^= 0xFF;
    let bad_seq_body = serde_json::to_vec(&SubmitSettlementRequest {
        topology: BatchTopology::SequentialSingleChannel,
        item: bad_seq,
    })
    .map_err(|e| format!("serialize tampered state-root probe: {e}"))?;
    let (stale_code, stale_resp) =
        http_request(live_b.addr(), "POST", "/submit", Some(&bad_seq_body))?;
    let broken_state_binding_rejected_422 = stale_code == 422;
    if !broken_state_binding_rejected_422 {
        return Err(format!(
            "broken sequential state binding expected HTTP 422, got {stale_code}: {stale_resp}"
        ));
    }

    // Complete seq 5->8 (3 updates batched into K=4 with 1 canonical padding slot)
    for step in &seq_items8[5..8] {
        let body = serde_json::to_vec(&SubmitSettlementRequest {
            topology: BatchTopology::SequentialSingleChannel,
            item: step.clone(),
        })
        .map_err(|e| format!("serialize seq 5..8 submit: {e}"))?;
        let (code, resp) = http_request(live_b.addr(), "POST", "/submit", Some(&body))?;
        if code != 202 {
            return Err(format!(
                "sequential submit {} expected HTTP 202, got {code}: {resp}",
                step.case_id
            ));
        }
    }
    if !live_b.engine().wait_until_drained(Duration::from_secs(120)) {
        return Err("timeout draining CH_BETA03_SPONSOR_01 seq 5->8 batch".to_owned());
    }
    record_step(
        &mut steps,
        3,
        "crash_wal_recovery_replay_guards_and_seq5_to_8",
        t_s3,
        format!(
            "recovered_pending=1 | 409 replay rejected | 422 tampered old_state_root rejected | seq 5->8 committed (root={}...)",
            &expected_seq8_root[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 4: Honest CSV(6) optimistic closure + reorg recovery -> FinalSettled
    // -------------------------------------------------------------------------
    let t_s4 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 4/8: Executing honest CSV(6) optimistic closure + reorg recovery on live Core v31.1...");
    live_b.engine().record_channel_lifecycle(
        &seq_ckey,
        ChannelLifecyclePhase::OptimisticDisputeWindow,
        None,
    )?;
    let pre_honest = sha256(b"beta03-honest-disprove-preimage");
    let csv6_res = execute_honest_optimistic_regtest(
        &reg.node,
        &reg.csv6_miner_addr,
        &long_ecdsa_sk,
        &short_ecdsa_sk,
        &asserter_sk,
        &challenger_sk,
        &long_spk,
        &short_spk,
        &anchor_spk,
        &seq_items8[7].statement,
        &funding_txid,
        funding_vout,
        &pre_honest,
    )
    .map_err(|e| format!("execute_honest_optimistic_regtest failed: {e}"))?;

    let honest_csv6_reorg_recovered = csv6_res.reorg_recovered;
    let honest_csv6_premature_rejected = !csv6_res.premature_csv_claim_accepted;
    let honest_csv6_wrong_preimage_rejected = !csv6_res.wrong_disprove_preimage_accepted;
    let honest_csv6_total_vbytes =
        (csv6_res.evidence.assertion_vbytes + csv6_res.evidence.final_payout_vbytes) as u64;

    if !honest_csv6_reorg_recovered
        || !honest_csv6_premature_rejected
        || !honest_csv6_wrong_preimage_rejected
    {
        return Err(format!(
            "honest CSV(6) closure invariant failed: reorg_recovered={honest_csv6_reorg_recovered}, premature_rejected={honest_csv6_premature_rejected}, wrong_preimage_rejected={honest_csv6_wrong_preimage_rejected}"
        ));
    }

    live_b.engine().record_channel_lifecycle(
        &seq_ckey,
        ChannelLifecyclePhase::FinalSettled,
        Some(csv6_res.final_payout_txid.clone()),
    )?;

    let final_snap = live_b.engine().status_snapshot(false);
    let runtime_cold_rung_swaps = final_snap["counters"]["runtime_cold_rung_swaps"]
        .as_u64()
        .unwrap_or(u64::MAX);
    if runtime_cold_rung_swaps != 0 {
        return Err(format!(
            "ZERO_SWAP_INVARIANT_VIOLATED after restart: runtime_cold_rung_swaps={runtime_cold_rung_swaps}"
        ));
    }

    let seq_tip = final_snap["channel_tips"]
        .as_array()
        .and_then(|tips| {
            tips.iter()
                .find(|t| t["channel_key"].as_str() == Some(seq_ckey.as_str()))
        })
        .ok_or_else(|| format!("missing channel tip for {honest_channel_id} ({seq_ckey})"))?;
    let observed_seq8_root = seq_tip["state_root_hex"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if observed_seq8_root != expected_seq8_root {
        return Err(format!(
            "final seq8 state_root_hex mismatch: observed={observed_seq8_root}, expected={expected_seq8_root}"
        ));
    }
    if seq_tip["lifecycle_phase"].as_str() != Some("final_settled") {
        return Err(format!(
            "expected CH_BETA03_SPONSOR_01 lifecycle_phase='final_settled', got {:?}",
            seq_tip["lifecycle_phase"]
        ));
    }

    let wal_ledger = live_b.engine().payout_ledger_snapshot();
    let independent_batch_settlements = wal_ledger
        .entries
        .iter()
        .filter(|e| e.topology == BatchTopology::IndependentChannels)
        .count();
    let sequential_steps_committed = wal_ledger
        .entries
        .iter()
        .filter(|e| e.topology == BatchTopology::SequentialSingleChannel)
        .count();
    if independent_batch_settlements != 4 || sequential_steps_committed != 8 {
        return Err(format!(
            "unexpected ledger counts: independent={independent_batch_settlements} (expected 4), sequential={sequential_steps_committed} (expected 8)"
        ));
    }
    if !wal_ledger.conservation_exact || wal_ledger.max_abs_conservation_delta_sats != 0 {
        return Err(format!(
            "payout ledger conservation failed: exact={}, max_abs_delta={}",
            wal_ledger.conservation_exact, wal_ledger.max_abs_conservation_delta_sats
        ));
    }

    live_b.shutdown();
    record_step(
        &mut steps,
        4,
        "honest_csv6_optimistic_close_and_reorg_recovery",
        t_s4,
        format!(
            "CSV(6) closed ({honest_csv6_total_vbytes} vB, final_txid={}...) | premature_rejected=true | wrong_preimage_rejected=true | reorg_recovered=true | phase=final_settled",
            &csv6_res.final_payout_txid[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 5: Adversarial disprove slash (CH_BETA03_DISPROVE_02)
    // -------------------------------------------------------------------------
    let t_s5 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 5/8: Executing adversarial disprove slash (CH_BETA03_DISPROVE_02)...");
    let mut tampered_opret = [0u8; 40];
    tampered_opret[..8].copy_from_slice(RC02_OP_RETURN_TAG);
    tampered_opret[8..].copy_from_slice(&sha256(b"beta03-CH_BETA03_DISPROVE_02-tampered-assertion"));
    let disprove_pre = sha256(b"beta03-CH_BETA03_DISPROVE_02-challenger-secret");
    let disprove_res = execute_adversarial_disprove_regtest(
        &reg.node,
        &reg.csv6_miner_addr,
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
    .map_err(|e| format!("execute_adversarial_disprove_regtest failed: {e}"))?;

    let adversarial_slashed_asserter_rejected = !disprove_res.slashed_asserter_timeout_accepted;
    if !adversarial_slashed_asserter_rejected {
        return Err("adversarial disprove invariant failed: slashed asserter timeout was unexpectedly accepted".to_owned());
    }
    record_step(
        &mut steps,
        5,
        "adversarial_disprove_slash_ch_beta03_disprove_02",
        t_s5,
        format!(
            "CH_BETA03_DISPROVE_02 slashed (txid={}..., {} vB) | slashed_asserter_timeout_accepted=false",
            &disprove_res.disprove_slash_txid[..16],
            disprove_res.disprove_slash_vbytes
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 6: Independent offline `shz-rc-cli replay-audit`
    // -------------------------------------------------------------------------
    let t_s6 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 6/8: Running independent offline `shz-rc-cli replay-audit`...");
    let cli_replay_out = Command::new(cli_bin)
        .args([
            "replay-audit",
            "--data-dir",
            &demo_data_dir.to_string_lossy(),
            "--verifier-bin",
            &verifier_bin.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("spawn shz-rc-cli replay-audit: {e}"))?;
    if !cli_replay_out.status.success() {
        return Err(format!(
            "shz-rc-cli replay-audit exited {:?}: {}",
            cli_replay_out.status.code(),
            String::from_utf8_lossy(&cli_replay_out.stdout)
        ));
    }
    let cli_replay_val: Value = serde_json::from_slice(&cli_replay_out.stdout)
        .map_err(|e| format!("parse shz-rc-cli replay-audit JSON: {e}"))?;
    let cli_replay_audit_passed = cli_replay_val["audit_passed"].as_bool() == Some(true)
        && cli_replay_val["ledger_digest_matches"].as_bool() == Some(true)
        && cli_replay_val["conservation_exact"].as_bool() == Some(true)
        && cli_replay_val["wal_ledger_digest_sha256"].as_str()
            == Some(wal_ledger.ledger_digest_sha256.as_str());
    let cli_replay_batches_verified = cli_replay_val["batches_passed"].as_u64().unwrap_or(0) as usize;
    let cli_replay_batches_total = cli_replay_val["batches_cold_replayed"]
        .as_u64()
        .unwrap_or(0) as usize;
    if !cli_replay_audit_passed
        || cli_replay_batches_verified == 0
        || cli_replay_batches_verified != cli_replay_batches_total
    {
        return Err(format!(
            "shz-rc-cli replay-audit failed validation: passed={cli_replay_audit_passed}, verified={cli_replay_batches_verified}/{cli_replay_batches_total}"
        ));
    }

    let recomputed_ledger = recompute_ledger_from_receipts(&demo_data_dir)?;
    if recomputed_ledger.ledger_digest_sha256 != wal_ledger.ledger_digest_sha256
        || !recomputed_ledger.conservation_exact
    {
        return Err("independent recompute_ledger_from_receipts diverged from WAL ledger".to_owned());
    }
    record_step(
        &mut steps,
        6,
        "independent_offline_cli_replay_audit",
        t_s6,
        format!(
            "{cli_replay_batches_verified}/{cli_replay_batches_total} batches cold-verified | DA blobs intact | ledger digest={}... (delta=0 sats)",
            &wal_ledger.ledger_digest_sha256[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 7: Executable `shz-rc-cli rollback-plan` + fresh K=1 fallback boot
    // -------------------------------------------------------------------------
    let t_s7 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 7/8: Executing `shz-rc-cli rollback-plan` & booting fresh K=1 fallback engine on archive...");
    let bw_cfg_path = beta02_config_dir.join("regtest.bandwidth_first.json");
    if !bw_cfg_path.exists() {
        return Err(
            "missing pinned regtest.bandwidth_first.json in beta02_config_dir for rollback-plan"
                .to_owned(),
        );
    }
    let cli_rb_out = Command::new(cli_bin)
        .args([
            "rollback-plan",
            "--data-dir",
            &demo_data_dir.to_string_lossy(),
            "--config",
            &bw_cfg_path.to_string_lossy(),
            "--verifier-bin",
            &verifier_bin.to_string_lossy(),
            "--archive-dir",
            &rollback_archive_dir.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("spawn shz-rc-cli rollback-plan: {e}"))?;
    if !cli_rb_out.status.success() {
        return Err(format!(
            "shz-rc-cli rollback-plan exited {:?}: {}",
            cli_rb_out.status.code(),
            String::from_utf8_lossy(&cli_rb_out.stdout)
        ));
    }
    let cli_rb_val: Value = serde_json::from_slice(&cli_rb_out.stdout)
        .map_err(|e| format!("parse shz-rc-cli rollback-plan JSON: {e}"))?;
    let rollback_ready = cli_rb_val["rollback_ready"].as_bool() == Some(true);
    if !rollback_ready {
        return Err(format!("rollback-plan reported rollback_ready=false: {cli_rb_val}"));
    }

    let emerg_cfg_path = rollback_archive_dir.join("emergency_fallback.json");
    let emerg_cfg_raw = fs::read_to_string(&emerg_cfg_path)
        .map_err(|e| format!("read emergency_fallback.json: {e}"))?;
    let emerg_cfg: RcServiceConfig = serde_json::from_str(&emerg_cfg_raw)
        .map_err(|e| format!("parse emergency_fallback.json: {e}"))?;
    if let Err(errs) = emerg_cfg.validate_fail_closed() {
        return Err(format!(
            "generated emergency_fallback.json failed validation: {}",
            errs.join("; ")
        ));
    }
    if emerg_cfg.profile != OperationalProfile::FallbackSingle || emerg_cfg.allowed_rungs != vec![1]
    {
        return Err(format!(
            "emergency_fallback.json expected FallbackSingle K=[1], got {:?} {:?}",
            emerg_cfg.profile, emerg_cfg.allowed_rungs
        ));
    }

    wait_for_commit_headroom_mib("beta03_regtest_demo_stage7_fallback", 2_048);
    let eng_rb = EngineOnlyGuard::new(RcServiceEngine::start(
        emerg_cfg,
        &rollback_archive_dir,
        worker_bin.to_path_buf(),
        verifier_bin.to_path_buf(),
        None,
        true,
    )?);
    let rb_ledger = eng_rb.engine().payout_ledger_snapshot();
    eng_rb.shutdown();

    let rollback_fallback_digest_exact = rb_ledger.ledger_digest_sha256
        == wal_ledger.ledger_digest_sha256
        && rb_ledger.conservation_exact
        && rb_ledger.entries_count == wal_ledger.entries_count;
    if !rollback_fallback_digest_exact {
        return Err(format!(
            "rollback fallback K=1 ledger digest mismatch: archive={} vs live={}",
            rb_ledger.ledger_digest_sha256, wal_ledger.ledger_digest_sha256
        ));
    }
    record_step(
        &mut steps,
        7,
        "executable_rollback_plan_and_k1_fallback_boot",
        t_s7,
        format!(
            "rollback_ready=true | booted emergency_fallback.json (K=1) on archive | ledger digest bit-exact ({}...)",
            &rb_ledger.ledger_digest_sha256[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Stage 8: Bitcoin Core `verifychain 4 0` on both regtest nodes
    // -------------------------------------------------------------------------
    let t_s8 = Instant::now();
    eprintln!("[beta03:regtest-demo] Stage 8/8: Running `verifychain 4 0` on both Bitcoin Core regtest nodes...");
    let verifychain_level4_anchors = reg.verifychain_anchors()?;
    let verifychain_level4_csv6 = reg.verifychain_csv6()?;
    if verifychain_level4_anchors != "true" || verifychain_level4_csv6 != "true" {
        return Err(format!(
            "verifychain 4 0 failed: anchors={verifychain_level4_anchors}, csv6={verifychain_level4_csv6}"
        ));
    }
    record_step(
        &mut steps,
        8,
        "bitcoin_core_verifychain_level4_both_nodes",
        t_s8,
        format!(
            "verifychain(4, 0) anchors={verifychain_level4_anchors} | csv6={verifychain_level4_csv6}"
        ),
    );

    drop(reg);

    Ok(RegtestSettlementDemoReceipt {
        schema: REGTEST_SETTLEMENT_DEMO_SCHEMA,
        classification: REGTEST_SETTLEMENT_DEMO_CLASSIFICATION,
        bitcoin_core_version,
        verifychain_level4_anchors,
        verifychain_level4_csv6,
        honest_channel_id,
        funding_txid,
        independent_batch_settlements,
        sequential_steps_committed,
        recovered_pending_wal_items,
        cross_restart_replay_rejected_409,
        broken_state_binding_rejected_422,
        final_seq8_state_root_hex: observed_seq8_root,
        honest_csv6_assertion_txid: csv6_res.assertion_txid,
        honest_csv6_final_payout_txid: csv6_res.final_payout_txid,
        honest_csv6_total_vbytes,
        honest_csv6_reorg_recovered,
        honest_csv6_premature_rejected,
        honest_csv6_wrong_preimage_rejected,
        adversarial_disprove_txid: disprove_res.disprove_slash_txid,
        adversarial_slashed_asserter_rejected,
        payout_ledger_entries_count: wal_ledger.entries_count,
        payout_ledger_conservation_exact: wal_ledger.conservation_exact,
        payout_ledger_max_abs_delta_sats: wal_ledger.max_abs_conservation_delta_sats,
        payout_ledger_digest_sha256: wal_ledger.ledger_digest_sha256,
        cli_replay_audit_passed,
        cli_replay_batches_verified,
        rollback_ready,
        rollback_fallback_digest_exact,
        runtime_cold_rung_swaps,
        gpu_vram_used_mib: 0.0,
        total_wall_secs: t_total.elapsed().as_secs_f64(),
        steps,
        pinned_refs: BETA03_PINNED_REFS,
        boundary: Beta03ReleaseBoundary::default(),
    })
}

fn load_and_gate_check_testnet4_sponsor_config(
    beta03_config_dir: &Path,
    cfg_filename: &str,
    service_bin: &Path,
    worker_bin: &Path,
    verifier_bin: &Path,
    dry_dir: &Path,
    tag: &str,
) -> Result<(RcServiceConfig, i32), String> {
    let cfg_path = beta03_config_dir.join(cfg_filename);
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("read Testnet4 sponsor config '{cfg_filename}': {e}"))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse Testnet4 sponsor config '{cfg_filename}': {e}"))?;
    let inner_val = val.get("service_config").ok_or_else(|| {
        format!("Testnet4 sponsor config '{cfg_filename}' missing inner 'service_config' field")
    })?;
    let svc_cfg: RcServiceConfig = serde_json::from_value(inner_val.clone()).map_err(|e| {
        format!("deserialize inner 'service_config' from '{cfg_filename}': {e}")
    })?;

    if let Err(errs) = svc_cfg.validate_fail_closed() {
        return Err(format!(
            "inner service_config in '{cfg_filename}' failed validation: {}",
            errs.join("; ")
        ));
    }
    if svc_cfg.network != "testnet4" {
        return Err(format!(
            "config '{cfg_filename}' expected network='testnet4', got '{}'",
            svc_cfg.network
        ));
    }
    if svc_cfg.testnet4_broadcast_enabled || svc_cfg.testnet4_deployment_approved {
        return Err(format!(
            "FAIL-CLOSED VIOLATION in '{cfg_filename}': testnet4_broadcast_enabled={} testnet4_deployment_approved={} (both MUST be false)",
            svc_cfg.testnet4_broadcast_enabled, svc_cfg.testnet4_deployment_approved
        ));
    }
    if svc_cfg.whir_profile_id != "r1_f6_4_p16" || !svc_cfg.strict_interactive_soundness {
        return Err(format!(
            "config '{cfg_filename}' violated pinned WHIR soundness profile r1_f6_4_p16"
        ));
    }

    let tmp_cfg_path = dry_dir.join(format!("extracted_{tag}_service_config.json"));
    let tmp_data_dir = dry_dir.join(format!("gate_probe_{tag}_data"));
    fs::write(
        &tmp_cfg_path,
        serde_json::to_string_pretty(&svc_cfg)
            .map_err(|e| format!("serialize extracted {tag} service config: {e}"))?,
    )
    .map_err(|e| format!("write extracted {tag} service config: {e}"))?;

    let out = Command::new(service_bin)
        .args([
            "--config",
            &tmp_cfg_path.to_string_lossy(),
            "--data-dir",
            &tmp_data_dir.to_string_lossy(),
            "--worker-bin",
            &worker_bin.to_string_lossy(),
            "--verifier-bin",
            &verifier_bin.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("spawn shz-rc-service network-gate probe ({tag}): {e}"))?;
    let exit_code = out.status.code().unwrap_or(-1);
    Ok((svc_cfg, exit_code))
}

/// Executes the controlled, zero-broadcast (`broadcast_attempted = false`) Testnet4 dry-run
/// rehearsal: verifies hard `exit 4` service gating on both sponsor Testnet4 configs, generates
/// and cold-verifies a real `K=2` WHIR proof over `TESTNET4_GENESIS_HASH`-pinned `ML-DSA-44` +
/// `3-of-5` PQ oracle settlements, constructs exact 40-byte `SHZRC02\0` `OP_RETURN`, 2-of-2 P2WSH,
/// and `CSV(36)` scripts, audits exact payout conservation, and enumerates all 5 live-network
/// gate blockers pending explicit human operator approval.
pub fn run_controlled_testnet4_dry_run(
    worker_bin: &Path,
    verifier_bin: &Path,
    service_bin: &Path,
    beta03_config_dir: &Path,
    work_dir: &Path,
) -> Result<Testnet4DryRunReceipt, String> {
    fs::create_dir_all(work_dir).map_err(|e| format!("create work_dir: {e}"))?;
    let dry_dir = work_dir.join("beta03_testnet4_dry_run");
    if dry_dir.exists() {
        let _ = fs::remove_dir_all(&dry_dir);
    }
    fs::create_dir_all(&dry_dir).map_err(|e| format!("create testnet4 dry-run dir: {e}"))?;

    wait_for_commit_headroom_mib("beta03_testnet4_dry_run", 4_096);

    let mut steps: Vec<DemoStepLog> = Vec::with_capacity(5);

    // -------------------------------------------------------------------------
    // Step 1: Audit Testnet4 sponsor configs & enforce hard `exit 4` service gate
    // -------------------------------------------------------------------------
    let t_s1 = Instant::now();
    eprintln!("[beta03:testnet4-dry-run] Step 1/5: Auditing Testnet4 sponsor configs & verifying fail-closed `shz-rc-service` exit code 4...");
    let (lat_cfg, lat_exit_code) = load_and_gate_check_testnet4_sponsor_config(
        beta03_config_dir,
        "testnet4.sponsor_latency_first.json",
        service_bin,
        worker_bin,
        verifier_bin,
        &dry_dir,
        "tn4_latency_first",
    )?;
    let (bw_cfg, bw_exit_code) = load_and_gate_check_testnet4_sponsor_config(
        beta03_config_dir,
        "testnet4.sponsor_bandwidth_first.json",
        service_bin,
        worker_bin,
        verifier_bin,
        &dry_dir,
        "tn4_bandwidth_first",
    )?;

    let service_gate_refused_both_fail_closed = lat_exit_code == 4 && bw_exit_code == 4;
    if !service_gate_refused_both_fail_closed {
        return Err(format!(
            "Testnet4 hard service gate failed: latency_first exit={lat_exit_code}, bandwidth_first exit={bw_exit_code} (expected both == 4)"
        ));
    }
    record_step(
        &mut steps,
        1,
        "testnet4_config_audit_and_service_gate_exit4",
        t_s1,
        format!(
            "both testnet4 sponsor configs validated (broadcast_enabled=false, deployment_approved=false) | shz-rc-service refused both fail-closed (exit={lat_exit_code}, exit={bw_exit_code})"
        ),
    );

    // -------------------------------------------------------------------------
    // Step 2: Build 2 synthetic Testnet4 contracts (TESTNET4_GENESIS_HASH, 200k sats, CSV 36)
    //         signed with real ML-DSA-44 + 3-of-5 PQ oracle quorum
    // -------------------------------------------------------------------------
    let t_s2 = Instant::now();
    eprintln!("[beta03:testnet4-dry-run] Step 2/5: Building 2 synthetic Testnet4 contracts with real ML-DSA-44 + 3-of-5 PQ oracle quorum...");
    let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x61; 32])
        .map_err(|e| format!("generate Testnet4 long ML-DSA-44 keypair: {e}"))?;
    let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x62; 32])
        .map_err(|e| format!("generate Testnet4 short ML-DSA-44 keypair: {e}"))?;
    let tn4_quorum =
        SyntheticPqOracleQuorum::generate(SettlementNetwork::Testnet4, PqSuite::MlDsa44, 3, 5, 74)
            .map_err(|e| format!("generate Testnet4 3-of-5 PQ oracle quorum: {e}"))?;
    let (long_spk, _) = p2wsh_single_key_spk(&[0xE1; 32]);
    let (short_spk, _) = p2wsh_single_key_spk(&[0xE2; 32]);
    let (anchor_spk, _) = p2wsh_single_key_spk(&[0xE3; 32]);

    let cases16 = fixed_sixteen_independent_channels();
    let mut case_a = cases16[0].clone();
    let mut case_b = cases16[2].clone();
    case_a.dispute_csv_blocks = TESTNET4_DISPUTE_CSV_BLOCKS;
    case_b.dispute_csv_blocks = TESTNET4_DISPUTE_CSV_BLOCKS;
    let tn4_cases = vec![case_a, case_b];

    for c in &tn4_cases {
        let funded = c.spec().total_collateral_sats();
        if funded != 200_000
            || funded > TESTNET4_MAX_SYNTHETIC_CHANNEL_SATS
            || funded > lat_cfg.max_settlement_value_sats
            || funded > bw_cfg.max_settlement_value_sats
        {
            return Err(format!(
                "Testnet4 dry-run case {} collateral {funded} violates 200,000 sat fixture / <= 5,000,000 sat cap",
                c.case_id
            ));
        }
    }

    let mut tn4_items = build_network_independent_items(
        SettlementNetwork::Testnet4,
        &tn4_cases,
        74,
        &long_pq,
        &short_pq,
        &tn4_quorum,
        &long_spk,
        &short_spk,
        &anchor_spk,
    );

    let mut pq_mldsa44_cosigned = true;
    let mut pq_oracle_3of5_verified = true;
    for item in &tn4_items {
        if item.statement.network != SettlementNetwork::Testnet4
            || item.statement.genesis_hash != TESTNET4_GENESIS_HASH
            || item.statement.dispute_csv_blocks != TESTNET4_DISPUTE_CSV_BLOCKS
        {
            return Err(format!(
                "Testnet4 domain separation check failed on {}",
                item.case_id
            ));
        }
        let auth = item
            .auth_evidence
            .as_ref()
            .ok_or_else(|| format!("missing ML-DSA-44 auth evidence on {}", item.case_id))?;
        let auth_v = verify_participant_auth_predicate(
            &item.intent,
            auth,
            &item.statement.auth_commitment_digest,
            false,
        )
        .map_err(|e| format!("ML-DSA-44 auth verification failed on {}: {e}", item.case_id))?;
        pq_mldsa44_cosigned &= auth_v.passed && auth_v.suite == "ml-dsa-44";

        let att = item
            .oracle_attestation
            .as_ref()
            .ok_or_else(|| format!("missing PQ oracle attestation on {}", item.case_id))?;
        let oracle_v = verify_oracle_evidence_predicate(
            &item.oracle_policy,
            att,
            &item.intent.event_id,
            item.intent.maturity_unix,
            item.statement.settlement_price_usd,
            &item.statement.oracle_evidence_digest,
            &item.conflicting_oracle_observations,
        )
        .map_err(|e| format!("3-of-5 PQ oracle verification failed on {}: {e}", item.case_id))?;
        pq_oracle_3of5_verified &=
            oracle_v.passed && oracle_v.threshold == 3 && oracle_v.valid_votes == 3;
    }
    if !pq_mldsa44_cosigned || !pq_oracle_3of5_verified {
        return Err("Testnet4 dry-run PQ auth or 3-of-5 oracle verification failed".to_owned());
    }
    record_step(
        &mut steps,
        2,
        "build_and_verify_testnet4_pq_contracts",
        t_s2,
        format!(
            "2 synthetic Testnet4 contracts (200,000 sats each <= 5,000,000 sat cap, CSV={TESTNET4_DISPUTE_CSV_BLOCKS}, genesis={}...) | ML-DSA-44 + 3-of-5 PQ oracle verified",
            &hex::encode(TESTNET4_GENESIS_HASH)[..16]
        ),
    );

    // -------------------------------------------------------------------------
    // Step 3: Prove K=2, m=2 Testnet4 batch via unmodified `shz-batch01-worker`
    //         and verify offline via unmodified `shz-batch01-verifier cold`
    // -------------------------------------------------------------------------
    let t_s3 = Instant::now();
    eprintln!("[beta03:testnet4-dry-run] Step 3/5: Proving K=2 Testnet4 batch via unmodified `shz-batch01-worker` & cold-verifying via `shz-batch01-verifier`...");
    let vk_k2_path = dry_dir.join("vk_k2_testnet4_dry_run.bin");
    let in_bundle_path = dry_dir.join("testnet4_dry_run_k2_in.json");
    let out_bundle_path = dry_dir.join("testnet4_dry_run_k2_out.json");
    let relation_id_k2 = batch_relation_id(2);
    let worker_threads = bw_cfg.threads_per_worker.clamp(1, 16);

    let mut worker_child = Command::new(worker_bin)
        .env("RAYON_NUM_THREADS", worker_threads.to_string())
        .args([
            "--worker-id",
            "beta03_tn4_dry_k2",
            "--profile",
            "r1_f6_4_p16",
            "--relation-id",
            &relation_id_k2,
            "--capacity-k",
            "2",
            "--vk-out",
            &vk_k2_path.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn shz-batch01-worker K=2 for Testnet4 dry run: {e}"))?;

    let mut worker_stdin = worker_child
        .stdin
        .take()
        .ok_or_else(|| "shz-batch01-worker missing stdin".to_owned())?;
    let mut worker_stdout = BufReader::new(
        worker_child
            .stdout
            .take()
            .ok_or_else(|| "shz-batch01-worker missing stdout".to_owned())?,
    );
    let worker_guard = ChildProcessGuard::new(worker_child);

    let mut ready_line = String::new();
    worker_stdout
        .read_line(&mut ready_line)
        .map_err(|e| format!("read shz-batch01-worker READY line: {e}"))?;
    let ready_val: Value = serde_json::from_str(ready_line.trim())
        .map_err(|e| format!("parse shz-batch01-worker READY JSON ({e}): {ready_line}"))?;
    if ready_val["event"] != "READY" {
        return Err(format!("unexpected shz-batch01-worker READY event: {ready_val}"));
    }
    if ready_val["soundness_gate_passed"].as_bool() != Some(true) {
        return Err(format!(
            "shz-batch01-worker K=2 soundness gate failed: {ready_val}"
        ));
    }
    let whir_vk_sha256 = ready_val["vk_sha256"]
        .as_str()
        .ok_or_else(|| "worker READY missing vk_sha256".to_owned())?
        .to_owned();
    if !whir_vk_sha256.eq_ignore_ascii_case(PINNED_VK_SHA256_K2) {
        return Err(format!(
            "VK_PIN_MISMATCH K=2: worker produced {whir_vk_sha256}, expected {PINNED_VK_SHA256_K2}"
        ));
    }

    let vk_pin = sha256(whir_vk_sha256.as_bytes());
    for item in &mut tn4_items {
        item.statement.verifier_config_id = vk_pin;
    }

    let bundle = WhirBatch01BundleV1 {
        schema: BATCH01_BUNDLE_SCHEMA.to_owned(),
        batch_id: "beta03_testnet4_dry_run_k2_m2".to_owned(),
        topology: BatchTopology::IndependentChannels,
        capacity_k: 2,
        active_count: tn4_items.len(),
        active_items: tn4_items.clone(),
        padding_statements: Vec::new(),
        whir_envelope_hex: None,
        expected_vk_sha256: whir_vk_sha256.clone(),
        strict_interactive_soundness: true,
        l1_batch_anchor_txid: None,
    };

    fs::write(
        &in_bundle_path,
        serde_json::to_string(&bundle).map_err(|e| format!("serialize Testnet4 K=2 bundle: {e}"))?,
    )
    .map_err(|e| format!("write Testnet4 K=2 input bundle: {e}"))?;

    let task_req = json!({
        "task_id": "beta03_tn4_dry_k2_m2",
        "in_bundle_path": in_bundle_path.to_string_lossy(),
        "out_bundle_path": out_bundle_path.to_string_lossy(),
    });
    writeln!(
        worker_stdin,
        "{}",
        serde_json::to_string(&task_req).map_err(|e| format!("encode worker task: {e}"))?
    )
    .map_err(|e| format!("write worker task: {e}"))?;
    worker_stdin
        .flush()
        .map_err(|e| format!("flush worker task: {e}"))?;

    let mut done_line = String::new();
    worker_stdout
        .read_line(&mut done_line)
        .map_err(|e| format!("read shz-batch01-worker DONE line: {e}"))?;
    let done_val: Value = serde_json::from_str(done_line.trim())
        .map_err(|e| format!("parse shz-batch01-worker DONE JSON ({e}): {done_line}"))?;
    if done_val["event"] != "DONE" {
        return Err(format!("shz-batch01-worker returned non-DONE: {done_val}"));
    }
    let whir_prove_ms = done_val["whir_prove_ms"].as_f64().unwrap_or(0.0);
    let whir_envelope_bytes = done_val["envelope_bytes"].as_u64().unwrap_or(0) as usize;

    let _ = writeln!(worker_stdin, "QUIT");
    let _ = worker_stdin.flush();
    drop(worker_stdin);
    drop(worker_stdout);
    worker_guard.wait_clean();

    let (whir_cold_verify_exit_code, cold_val, whir_cold_verify_ms) =
        run_independent_cold_verifier(verifier_bin, &out_bundle_path, &vk_k2_path);
    let whir_cold_verify_accepted = whir_cold_verify_exit_code == 0
        && cold_val["report"]["accepted"].as_bool() == Some(true)
        && cold_val["report"]["applied_settlements"].as_u64() == Some(2)
        && cold_val["report"]["soundness_gate_passed"].as_bool() == Some(true);
    if !whir_cold_verify_accepted {
        return Err(format!(
            "unmodified shz-batch01-verifier cold rejected Testnet4 K=2 dry-run bundle (exit={whir_cold_verify_exit_code}): {cold_val}"
        ));
    }
    record_step(
        &mut steps,
        3,
        "whir_k2_prove_and_cold_verify_testnet4_batch",
        t_s3,
        format!(
            "r1_f6_4_p16 K=2 m=2 proved ({whir_prove_ms:.1} ms, {whir_envelope_bytes} B SHZW01) & cold-verified (exit=0, accepted=true, applied=2, {whir_cold_verify_ms:.1} ms)"
        ),
    );

    // -------------------------------------------------------------------------
    // Step 4: Build 40-byte SHZRC02\0 OP_RETURN payload, 2-of-2 P2WSH & CSV(36)
    //         challenge scripts, and verify exact payout conservation (ZERO broadcast)
    // -------------------------------------------------------------------------
    let t_s4 = Instant::now();
    eprintln!("[beta03:testnet4-dry-run] Step 4/5: Building 40B SHZRC02\\0 OP_RETURN, 2-of-2 P2WSH, CSV(36) scripts & auditing payout conservation (NO broadcast)...");
    let ckpt = bundle.batch_checkpoint_digest()?;
    let mut opret_payload = [0u8; 40];
    opret_payload[..8].copy_from_slice(RC02_OP_RETURN_TAG);
    opret_payload[8..].copy_from_slice(&ckpt);
    let op_return_checkpoint_hex = hex::encode(opret_payload);

    let pk_long = compressed_pubkey33(&[0xE4u8; 32]);
    let pk_short = compressed_pubkey33(&[0xE5u8; 32]);
    let pk_asserter = compressed_pubkey33(&[0xE6u8; 32]);
    let pk_challenger = compressed_pubkey33(&[0xE7u8; 32]);
    let funding_script = funding_2of2_p2wsh_script(&pk_long, &pk_short);
    let h_disprove = sha256(b"beta03-testnet4-dry-run-disprove-preimage");
    let challenge_script = optimistic_challenge_p2wsh_script(
        TESTNET4_DISPUTE_CSV_BLOCKS,
        &pk_asserter,
        &h_disprove,
        &pk_challenger,
    );

    let mut payout_entries = Vec::with_capacity(tn4_items.len());
    for item in &tn4_items {
        let entry = verify_and_record_settlement_entry(
            item,
            BatchTopology::IndependentChannels,
            &bundle.batch_id,
            None,
            ChannelLifecyclePhase::BatchAnchored,
        )?;
        payout_entries.push(entry);
    }
    let dry_ledger = build_payout_ledger(&payout_entries);
    if !dry_ledger.conservation_exact || dry_ledger.max_abs_conservation_delta_sats != 0 {
        return Err(format!(
            "Testnet4 dry-run payout conservation violation: delta={}",
            dry_ledger.max_abs_conservation_delta_sats
        ));
    }
    record_step(
        &mut steps,
        4,
        "build_testnet4_scripts_opreturn_and_verify_conservation",
        t_s4,
        format!(
            "OP_RETURN 40B (SHZRC02\\0 + ckpt) | funding P2WSH={} B | CSV(36) challenge={} B | payout conservation exact (delta=0 sats, broadcast_attempted=false)",
            funding_script.len(),
            challenge_script.len()
        ),
    );

    // -------------------------------------------------------------------------
    // Step 5: Record explicit 5-item live-network gate blockers pending approval
    // -------------------------------------------------------------------------
    let t_s5 = Instant::now();
    let live_network_gate_blockers = default_testnet4_live_gate_blockers();
    record_step(
        &mut steps,
        5,
        "enumerate_testnet4_live_network_gate_blockers",
        t_s5,
        format!(
            "{} explicit live-network gate blockers recorded (TN4-GATE-01..TN4-GATE-05); live Testnet4 broadcast remains LOCKED",
            live_network_gate_blockers.len()
        ),
    );

    Ok(Testnet4DryRunReceipt {
        schema: TESTNET4_DRY_RUN_SCHEMA,
        classification: TESTNET4_DRY_RUN_CLASSIFICATION,
        network: "testnet4".to_owned(),
        network_genesis_hash_hex: hex::encode(TESTNET4_GENESIS_HASH),
        dispute_csv_blocks: u32::from(TESTNET4_DISPUTE_CSV_BLOCKS),
        synthetic_balances_only: true,
        broadcast_attempted: false,
        testnet4_broadcast_enabled: false,
        operator_approval_granted: false,
        service_gate_latency_first_exit_code: lat_exit_code,
        service_gate_bandwidth_first_exit_code: bw_exit_code,
        service_gate_refused_both_fail_closed,
        pq_mldsa44_cosigned,
        pq_oracle_3of5_verified,
        whir_profile_id: "r1_f6_4_p16".to_owned(),
        whir_batch_k: 2,
        whir_active_count: tn4_items.len(),
        whir_vk_sha256,
        whir_prove_ms,
        whir_cold_verify_exit_code,
        whir_cold_verify_accepted,
        whir_cold_verify_ms,
        whir_envelope_bytes,
        op_return_checkpoint_hex,
        funding_p2wsh_script_bytes: funding_script.len(),
        optimistic_challenge_script_bytes: challenge_script.len(),
        payout_conservation_exact: dry_ledger.conservation_exact,
        gpu_vram_used_mib: 0.0,
        live_network_gate_status: "LOCKED_FAIL_CLOSED_PENDING_OPERATOR_APPROVAL".to_owned(),
        live_network_gate_blockers,
        steps,
        pinned_refs: BETA03_PINNED_REFS,
        boundary: Beta03ReleaseBoundary::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use shz_pq_proof_settlement::statement::REGTEST_GENESIS_HASH;

    #[test]
    fn testnet4_domain_separation_is_distinct_from_regtest() {
        let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x71; 32]).unwrap();
        let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x72; 32]).unwrap();
        let reg_quorum =
            SyntheticPqOracleQuorum::generate(SettlementNetwork::Regtest, PqSuite::MlDsa44, 3, 5, 11)
                .unwrap();
        let tn4_quorum = SyntheticPqOracleQuorum::generate(
            SettlementNetwork::Testnet4,
            PqSuite::MlDsa44,
            3,
            5,
            11,
        )
        .unwrap();
        let (long_spk, _) = p2wsh_single_key_spk(&[0x91; 32]);
        let (short_spk, _) = p2wsh_single_key_spk(&[0x92; 32]);
        let (anchor_spk, _) = p2wsh_single_key_spk(&[0x93; 32]);

        let cases = fixed_sixteen_independent_channels();
        let reg_ind = build_network_independent_items(
            SettlementNetwork::Regtest,
            &cases[0..1],
            7,
            &long_pq,
            &short_pq,
            &reg_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        );
        let tn4_ind = build_network_independent_items(
            SettlementNetwork::Testnet4,
            &cases[0..1],
            7,
            &long_pq,
            &short_pq,
            &tn4_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        );

        assert_eq!(reg_ind[0].statement.genesis_hash, REGTEST_GENESIS_HASH);
        assert_eq!(tn4_ind[0].statement.genesis_hash, TESTNET4_GENESIS_HASH);
        assert_ne!(
            reg_ind[0].statement.genesis_hash,
            tn4_ind[0].statement.genesis_hash
        );
        assert_ne!(
            reg_ind[0].statement.contract_id,
            tn4_ind[0].statement.contract_id
        );
        assert_ne!(
            reg_ind[0].intent.intent_digest_sha256(),
            tn4_ind[0].intent.intent_digest_sha256()
        );
        assert_ne!(
            reg_ind[0].statement.tx_template_digest,
            tn4_ind[0].statement.tx_template_digest
        );

        // Even with an identical funding outpoint, sequential Regtest vs Testnet4 chains diverge completely.
        let shared_op = BtcOutPoint {
            txid: sha256(b"shared-outpoint-domain-separation-test"),
            vout: 0,
        };
        let (reg_seq, reg_root) = build_network_sequential_chain(
            SettlementNetwork::Regtest,
            "CH_DOMAIN",
            &cases[0],
            shared_op.clone(),
            2,
            19,
            &long_pq,
            &short_pq,
            &reg_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        );
        let (tn4_seq, tn4_root) = build_network_sequential_chain(
            SettlementNetwork::Testnet4,
            "CH_DOMAIN",
            &cases[0],
            shared_op,
            2,
            19,
            &long_pq,
            &short_pq,
            &tn4_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        );
        assert_ne!(reg_seq[0].statement.contract_id, tn4_seq[0].statement.contract_id);
        assert_ne!(reg_seq[0].statement.genesis_hash, tn4_seq[0].statement.genesis_hash);
        assert_ne!(reg_root, tn4_root);

        // Cross-network oracle attestation replay MUST fail closed.
        let reg_att = reg_ind[0].oracle_attestation.as_ref().unwrap();
        assert!(
            verify_oracle_evidence_predicate(
                &tn4_ind[0].oracle_policy,
                reg_att,
                &tn4_ind[0].intent.event_id,
                tn4_ind[0].intent.maturity_unix,
                tn4_ind[0].statement.settlement_price_usd,
                &tn4_ind[0].statement.oracle_evidence_digest,
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn testnet4_payout_conservation_is_exact_and_fails_closed_on_1sat_tamper() {
        let long_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x81; 32]).unwrap();
        let short_pq = PqKeypair::generate_seeded(PqSuite::MlDsa44, [0x82; 32]).unwrap();
        let tn4_quorum = SyntheticPqOracleQuorum::generate(
            SettlementNetwork::Testnet4,
            PqSuite::MlDsa44,
            3,
            5,
            29,
        )
        .unwrap();
        let (long_spk, _) = p2wsh_single_key_spk(&[0xA1; 32]);
        let (short_spk, _) = p2wsh_single_key_spk(&[0xA2; 32]);
        let (anchor_spk, _) = p2wsh_single_key_spk(&[0xA3; 32]);

        let cases = fixed_sixteen_independent_channels();
        let mut c0 = cases[0].clone();
        let mut c2 = cases[2].clone();
        c0.dispute_csv_blocks = TESTNET4_DISPUTE_CSV_BLOCKS;
        c2.dispute_csv_blocks = TESTNET4_DISPUTE_CSV_BLOCKS;

        let items = build_network_independent_items(
            SettlementNetwork::Testnet4,
            &[c0, c2],
            42,
            &long_pq,
            &short_pq,
            &tn4_quorum,
            &long_spk,
            &short_spk,
            &anchor_spk,
        );

        let mut entries = Vec::new();
        for item in &items {
            let e = verify_and_record_settlement_entry(
                item,
                BatchTopology::IndependentChannels,
                "batch_tn4_test",
                None,
                ChannelLifecyclePhase::BatchAnchored,
            )
            .expect("honest Testnet4 payout entry must verify");
            assert_eq!(e.conservation_delta_sats, 0);
            assert_eq!(e.protocol_fee_sats, 0);
            entries.push(e);
        }
        let ledger = build_payout_ledger(&entries);
        assert_eq!(ledger.entries_count, 2);
        assert_eq!(ledger.total_funded_sats, 400_000);
        assert!(ledger.conservation_exact);
        assert_eq!(ledger.max_abs_conservation_delta_sats, 0);

        // 1-satoshi tamper must fail closed.
        let mut tampered = items[0].clone();
        tampered.statement.long_net_sats += 1;
        assert!(
            verify_and_record_settlement_entry(
                &tampered,
                BatchTopology::IndependentChannels,
                "batch_tn4_tampered",
                None,
                ChannelLifecyclePhase::BatchAnchored,
            )
            .is_err()
        );

        // Verify canonical 2-of-2 P2WSH (71 B) and CSV(36) challenge (112 B) scripts.
        let pk_a = compressed_pubkey33(&[0xB1u8; 32]);
        let pk_b = compressed_pubkey33(&[0xB2u8; 32]);
        let pk_c = compressed_pubkey33(&[0xB3u8; 32]);
        let pk_d = compressed_pubkey33(&[0xB4u8; 32]);
        assert_eq!(funding_2of2_p2wsh_script(&pk_a, &pk_b).len(), 71);
        assert_eq!(
            optimistic_challenge_p2wsh_script(
                TESTNET4_DISPUTE_CSV_BLOCKS,
                &pk_c,
                &sha256(b"disprove-pre"),
                &pk_d
            )
            .len(),
            112
        );
    }

    #[test]
    fn live_network_gate_blockers_are_complete_and_boundary_flags_locked() {
        let blockers = default_testnet4_live_gate_blockers();
        assert_eq!(blockers.len(), 5);
        let ids: Vec<&str> = blockers.iter().map(|b| b.blocker_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "TN4-GATE-01",
                "TN4-GATE-02",
                "TN4-GATE-03",
                "TN4-GATE-04",
                "TN4-GATE-05",
            ]
        );
        for b in &blockers {
            assert_eq!(b.severity, "BLOCKER");
            assert!(!b.category.is_empty());
            assert!(!b.description.is_empty());
            assert!(!b.exit_criterion.is_empty());
        }

        let boundary = Beta03ReleaseBoundary::default();
        assert!(boundary.testnet4_broadcast_locked);
        assert!(!boundary.operator_approval_granted);
        assert!(boundary.synthetic_or_testnet_balances_only);
        assert!(boundary.cpu_only_zero_gpu_vram);
        let rc = &boundary.rc_custody_boundary;
        assert!(!rc.custody_authorized);
        assert!(!rc.stock_consensus_verifies_whir_proof);
        assert!(!rc.bitvm3_onchain_verified);
        assert!(!rc.output_binding_under_ecc_compromise_solved);
        assert!(!rc.whir_poseidon2_meets_128bit_pq_collision_bound);
        assert!(!rc.mainnet_allowed);
        assert!(!rc.real_value_use_authorized);
        assert!(rc.testnet4_broadcast_disabled_pending_approval);
    }
}
