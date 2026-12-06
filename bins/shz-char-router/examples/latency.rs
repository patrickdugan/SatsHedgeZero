//! Bounded, local comparison on an identical deterministic Process trace.
//! Native consensus and network delay are absent from measured samples.
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use shz_char::signer::{DurableSigner, SignerIdentity};
use shz_char::{
    BitcoinAnchor, Certificate, CommandBatch, Electorate, Hash, JournalCheckpoint, Proposal,
    ProposalContext, StakeMember, verify_certificate,
};
use shz_dex::routing::char::{AuthenticatedCommand, EvidenceMode, GateConfig, RouterEvent};
use shz_dex::routing::char_shadow::ShadowMirror;
use shz_dex::routing::durable::FeeRecipients;
use shz_dex::routing::tiered::{Arm, ExecutionPolicy, RevenuePolicy, TariffSchedule, TieredConfig};
use shz_dex::routing::tiered_durable::DurableTieredRouter;
use shz_dex::routing::{Policy, Registry, public};
use shz_dlc::tagged_hash;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const WARMUP: usize = 10;
const WINDOWS: [u64; 5] = [100, 250, 500, 1000, 2000];
const MODES: [&str; 4] = [
    "single_router",
    "static_application_quorum",
    "durable_shadow",
    "char_gated_mock_native",
];

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn configuration() -> (Registry, TieredConfig, FeeRecipients, GateConfig) {
    let network = [9; 32];
    let scope = Policy {
        network,
        epoch: 1,
        relay_keys: [public(&[4; 32]), public(&[5; 32])],
    }
    .scope();
    let registry = Registry::new(scope, public(&[8; 32]), vec![]).unwrap();
    let config = TieredConfig {
        scope,
        router: 1,
        entitlement_key: public(&[9; 32]),
        tariff: TariffSchedule::default_candidate(),
        execution: ExecutionPolicy::defaults(Arm::FeedOnly),
        revenue: RevenuePolicy::default(),
    };
    let members = (0u8..5)
        .map(|i| StakeMember {
            anchor: [i + 1; 32],
            operator: public(&[20 + i; 32]),
            weight: 1,
        })
        .collect();
    let electorate = Electorate::new(
        network,
        [10; 32],
        [11; 32],
        BitcoinAnchor {
            height: 100,
            block_hash: [12; 32],
        },
        members,
    )
    .unwrap();
    let gate = GateConfig {
        electorate,
        mode: EvidenceMode::MockRegtest,
        first_ballot: 1,
        oracle_key: public(&[7; 32]),
        min_confirmations: 1,
        max_clock_step_us: 60_000_000,
        ingress_policy: None,
        certified_window: None,
    };
    (
        registry,
        config,
        FeeRecipients {
            oracle: public(&[10; 32]),
            router: public(&[11; 32]),
        },
        gate,
    )
}

fn distribution(values: &[f64]) -> Value {
    let mut ordered = values.to_vec();
    ordered.sort_by(f64::total_cmp);
    let percentile =
        |q: f64| ordered[((q * ordered.len() as f64).ceil() as usize).saturating_sub(1)];
    json!({"samples":ordered.len(),"min_ms":ordered[0],"p50_ms":percentile(0.50),
        "p95_ms":percentile(0.95),"p99_ms":percentile(0.99),"max_ms":ordered[ordered.len()-1]})
}

fn static_proposal(
    router: &DurableTieredRouter,
    gate: &GateConfig,
    batch: &CommandBatch,
    index: u64,
    parent: Hash,
    window: (u64, u64),
) -> Result<Proposal> {
    let seed = tagged_hash(
        b"SHZ/CHAR/BENCH-STATIC-PREFIX/V1",
        &[parent.as_slice(), &batch.canonical_bytes()?].concat(),
    );
    let before = JournalCheckpoint {
        records: index,
        digest: tagged_hash(b"SHZ/CHAR/BENCH-STATIC-PREVIOUS/V1", &parent),
    };
    let after = JournalCheckpoint {
        records: index + 1,
        digest: seed,
    };
    Ok(Proposal::new(
        ProposalContext {
            network: gate.electorate.network(),
            venue: gate.electorate.venue(),
            domain: gate.electorate.domain(),
            ballot: index + 1,
            snapshot: gate.electorate.id(),
            anchor: gate.electorate.anchor(),
            parent,
            config: router.config_hash(),
            execution_policy: router.router()?.execution_policy_id(),
            tariff: router.router()?.tariff().id(),
        },
        batch,
        window,
        before.digest,
        after.digest,
        before,
        after,
    )?)
}

fn run_arm(root: &Path, mode: &str, window_ms: u64, samples: usize) -> Result<Value> {
    let directory = root.join(format!("{mode}-{window_ms}"));
    fs::create_dir(&directory)?;
    let (registry, config, recipients, gate) = configuration();
    let mut router = DurableTieredRouter::create(
        &directory.join("router.wal"),
        &registry,
        config,
        vec![],
        recipients,
    )?;
    if mode == "char_gated_mock_native" {
        router.enable_char(gate.clone())?;
    }
    let mut shadow = if mode == "durable_shadow" {
        let mut mirror =
            ShadowMirror::open(directory.join("router.wal"), directory.join("shadow"))?;
        mirror.checkpoint(&router.char_shadow_checkpoint()?)?;
        Some(mirror)
    } else {
        None
    };
    let mut signers = Vec::new();
    if mode == "static_application_quorum" || mode == "char_gated_mock_native" {
        for (index, member) in gate.electorate.members().iter().enumerate() {
            signers.push(DurableSigner::create(
                &directory.join(format!("signer-{index}.wal")),
                SignerIdentity {
                    network: gate.electorate.network(),
                    venue: gate.electorate.venue(),
                    domain: gate.electorate.domain(),
                    namespace: [13; 32],
                    operator_anchor: member.anchor,
                    operator_key: member.operator,
                },
            )?);
        }
    }
    let mut observed = Vec::with_capacity(samples);
    let mut trace = Vec::new();
    let mut parent = [0; 32];
    for index in 0..(samples + WARMUP) {
        let now = 1_000_000 + (index as u64) * window_ms * 1000;
        let window = (now, now + window_ms * 1000);
        let command = AuthenticatedCommand::new(RouterEvent::Process { now }).command(now)?;
        let batch = CommandBatch::new(vec![command])?;
        trace.extend(batch.canonical_bytes()?);
        let start = Instant::now();
        match mode {
            "single_router" => {
                assert!(router.process_one(now)?.is_none());
            }
            "durable_shadow" => {
                assert!(router.process_one(now)?.is_none());
                shadow
                    .as_mut()
                    .unwrap()
                    .checkpoint(&router.char_shadow_checkpoint()?)?;
            }
            "static_application_quorum" | "char_gated_mock_native" => {
                let proposal = if mode == "char_gated_mock_native" {
                    router.char_propose(&batch, window)?
                } else {
                    static_proposal(&router, &gate, &batch, index as u64, parent, window)?
                };
                let digest = proposal.digest()?;
                let votes = signers
                    .iter_mut()
                    .enumerate()
                    .map(|(i, signer)| signer.sign(&proposal, digest, &[20 + i as u8; 32]))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let certificate = Certificate::new(digest, votes.into_iter().take(4).collect());
                if mode == "char_gated_mock_native" {
                    let receipt = router.char_apply_mock(proposal, batch, certificate)?;
                    assert!(receipt.outcomes[0].accepted);
                } else {
                    verify_certificate(&proposal, &certificate, &gate.electorate)?;
                    proposal.validate_payload(&batch)?;
                    assert!(router.process_one(now)?.is_none());
                }
                parent = digest;
            }
            _ => unreachable!(),
        }
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        if index >= WARMUP {
            observed.push(elapsed);
        }
    }
    let state = router.char_shadow_checkpoint()?;
    let final_clock = router.router()?.clock_us();
    assert_eq!(
        final_clock,
        1_000_000 + ((samples + WARMUP - 1) as u64) * window_ms * 1000
    );
    let hops = if signers.is_empty() { 1 } else { 3 };
    let mut scenarios = Vec::new();
    for delay_ms in [10u64, 25, 100] {
        for tail in [false, true] {
            let modeled: Vec<_> = observed
                .iter()
                .enumerate()
                .map(|(index, local)| {
                    // Fixed arrival phase and tail placement keep the scenario reproducible.
                    let arrival = ((index as u64) * 65537 + 17) % (window_ms * 1000);
                    let batch_wait = (window_ms * 1000 - arrival) as f64 / 1000.0;
                    let extra = if tail && index % 20 == 19 {
                        4 * delay_ms
                    } else {
                        0
                    };
                    local + batch_wait + (hops * delay_ms + extra) as f64
                })
                .collect();
            scenarios.push(json!({"one_way_delay_ms":delay_ms,"control_message_hops":hops,
                "tail_every_20th_sample_extra_hops":if tail{4}else{0},"modeled_ms":distribution(&modeled)}));
        }
    }
    Ok(
        json!({"mode":mode,"window_ms":window_ms,"warmup_batches":WARMUP,"measured":distribution(&observed),
        "samples_ms":observed,"modeled_scenarios":scenarios,
        "trace_commitment":tagged_hash(b"SHZ/CHAR/BENCH-FROZEN-TRACE/V1",&trace),
        "final_clock_us":final_clock,"risk_root":state.risk_root,"batches_root":state.batches_root,"clearing_root":state.clearing_root,
        "journal_records":router.tip()?.records}),
    )
}

fn main() -> Result<()> {
    let mut samples = 200usize;
    let mut output = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--samples" => samples = args.next().ok_or("missing samples")?.parse()?,
            "--output" => output = Some(PathBuf::from(args.next().ok_or("missing output")?)),
            _ => return Err("usage: shz_char_latency [--samples 100..1000] --output FILE".into()),
        }
    }
    if !(100..=1000).contains(&samples) {
        return Err("samples must be in 100..1000".into());
    }
    let output = output.ok_or("--output is required")?;
    let temporary = Temporary(std::env::temp_dir().join(format!(
        "shz-char-bench-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    )));
    fs::create_dir(&temporary.0)?;
    let mut rows = Vec::new();
    let mut comparisons = Vec::new();
    for window in WINDOWS {
        let mut arms = Vec::new();
        for mode in MODES {
            arms.push(run_arm(&temporary.0, mode, window, samples)?);
        }
        for arm in &arms[1..] {
            for field in [
                "trace_commitment",
                "final_clock_us",
                "risk_root",
                "batches_root",
                "clearing_root",
            ] {
                if arm[field] != arms[0][field] {
                    return Err(format!("frozen trace mismatch in {field}").into());
                }
            }
        }
        let baseline = arms[0]["measured"]["p50_ms"].as_f64().unwrap();
        comparisons.push(json!({"window_ms":window,"p50_over_single_router":arms.iter().map(|arm|json!({"mode":arm["mode"],
            "ratio":arm["measured"]["p50_ms"].as_f64().unwrap()/baseline,
            "additional_ms":arm["measured"]["p50_ms"].as_f64().unwrap()-baseline})).collect::<Vec<_>>()}));
        rows.extend(arms);
    }
    let receipt = json!({"schema":"shz-char-local-latency/v1","success":true,"native_char_executed":false,
        "measured_samples_per_arm_per_window":samples,"total_measured_samples":samples*MODES.len()*WINDOWS.len(),
        "profile":if cfg!(debug_assertions){"debug"}else{"release"},"architecture":std::env::consts::ARCH,
        "checked_at_unix_seconds":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        "frozen_trace_equal_across_arms":true,"comparisons":comparisons,"rows":rows,
        "scope":"Measured samples execute identical Process clock commands on local storage. Static quorum signs a command-prefix commitment and verifies four of five durable application votes before legacy router apply. Gated mode performs full deterministic replay with explicit mock native evidence. Shadow mode copies committed WAL frames and fsyncs checkpoints. Timings exclude native Char, network, matching, trader approvals and settlement.",
        "scenario_model":"Modeled scenarios add deterministic batch-window wait, one ingress hop for direct/shadow or three control hops for quorum/gated, and optional four extra one-way hops every twentieth sample. No delay is injected or measured; native protocol latency and loss are outside the model."});
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&output, serde_json::to_vec_pretty(&receipt)?)?;
    println!(
        "{}",
        json!({"success":true,"output":output,"measured_samples":samples*MODES.len()*WINDOWS.len()})
    );
    Ok(())
}
