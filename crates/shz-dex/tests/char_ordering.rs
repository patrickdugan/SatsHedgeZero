//! End-to-end qualification of the opt-in router gate. All money and native
//! transport responses here are deterministic private-regtest simulations.
#![cfg(feature = "char-regtest")]

use serde_json::json;
use shz_char::{
    ApplicationVote, BitcoinAnchor, Certificate, CommandBatch, Electorate, Proposal, StakeMember,
    ingress::{
        EligibilityCut, Gateway, IngressCandidate, IngressPolicy, IngressReceipt, intent_digest,
    },
    native::{MockCharBackend, NativeCharBackend, REGTEST_GENESIS},
};
use shz_dex::routing::{
    agents::{AGENT_GRANT_VERSION, AgentGrant, AgentLimits, INSTRUMENT_PERPS},
    char::{
        ApplyReceipt, AuthenticatedCommand, CertifiedWindowPolicy, EffectRecord, EvidenceMode, GateConfig,
        IngressSubmission, LaneRec, RouterEvent,
    },
    durable::{AckBundle, ChannelAck, Disposition, FeeRecipients, Head, JournalTip, Lane, Phase},
    options::{
        IntentV7, LegOrder, OPTION_INTENT_VERSION, OptionAck, OptionAckBundle, Series, SettleAsset,
        SpotIntent,
    },
    tiered::*,
    tiered_durable::{ABORT_AFTER_US, DurableTieredRouter, TieredDurableError},
};
use shz_dex::{OrderSide, routing::*};
use shz_dlc::{
    Bip340Signature, BtcOutPoint, OracleAnnouncement, OracleAttestation, bip340_sign,
    oracle_digit_message, tagged_hash,
};
use shz_margin::payoff::OptionKind;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

type Hash = [u8; 32];
const AUTH: Hash = [77; 32];
const ORACLE: Hash = [60; 32];
const CAP: u64 = 100_000_000;
const T0: u64 = 1_000_000;
const PRICE: u64 = 100_000;
const EMPTY_SIG: Bip340Signature = Bip340Signature {
    r_x: [0; 32],
    s: [0; 32],
};
fn pk(n: u8) -> Hash {
    public(&[n; 32])
}
fn channel(n: u8) -> BtcOutPoint {
    BtcOutPoint {
        txid: [n; 32],
        vout: 0,
    }
}
fn policy() -> Policy {
    Policy {
        network: [99; 32],
        epoch: 7,
        relay_keys: [pk(50), pk(51)],
    }
}
fn registry() -> Registry {
    Registry::new(
        policy().scope(),
        public(&AUTH),
        (1..=4u8)
            .map(|n| {
                Allocation::signed(
                    policy().scope(),
                    &[n; 32],
                    &AUTH,
                    channel(n),
                    CAP,
                    vec![Share {
                        router: 1,
                        sats: CAP,
                    }],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap()
}
fn config() -> TieredConfig {
    TieredConfig {
        scope: policy().scope(),
        router: 1,
        entitlement_key: pk(61),
        tariff: TariffSchedule::default_candidate(),
        execution: ExecutionPolicy::defaults(Arm::FeedOnly),
        revenue: RevenuePolicy::default(),
    }
}
fn lanes() -> Vec<Lane> {
    (1..=4u8)
        .map(|n| Lane {
            channel: channel(n),
            peer: pk(70 + n),
            monitor: pk(90 + n),
            initial: Head {
                revision: 0,
                commitment: 10,
                state: [110 + n; 32],
            },
        })
        .collect()
}
fn recipients() -> FeeRecipients {
    FeeRecipients {
        oracle: pk(110),
        router: pk(111),
    }
}
fn gate(mode: EvidenceMode) -> GateConfig {
    GateConfig {
        electorate: Electorate::new(
            [1; 32],
            [2; 32],
            [3; 32],
            BitcoinAnchor {
                height: 100,
                block_hash: [4; 32],
            },
            (21..=25u8)
                .map(|n| StakeMember {
                    anchor: [n; 32],
                    operator: pk(n),
                    weight: 1,
                })
                .collect(),
        )
        .unwrap(),
        mode,
        first_ballot: 0,
        oracle_key: public(&ORACLE),
        min_confirmations: 1,
        max_clock_step_us: 60_000_000,
        ingress_policy: None,
        certified_window: None,
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shz-char-router-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn create(path: &Path, mode: EvidenceMode) -> DurableTieredRouter {
    create_with_gate(path, gate(mode))
}
fn create_with_gate(path: &Path, gate: GateConfig) -> DurableTieredRouter {
    let mut d =
        DurableTieredRouter::create(path, &registry(), config(), lanes(), recipients()).unwrap();
    d.enable_margin_release().unwrap();
    d.enable_clearing(1_000_000).unwrap();
    d.enable_char(gate).unwrap();
    d
}
fn reopen(
    path: &Path,
    minimum: Option<JournalTip>,
) -> Result<DurableTieredRouter, TieredDurableError> {
    DurableTieredRouter::open(path, &registry(), config(), lanes(), recipients(), minimum)
}
fn batch(commands: Vec<(u64, AuthenticatedCommand)>) -> CommandBatch {
    CommandBatch::new(
        commands
            .into_iter()
            .map(|(now, auth)| auth.command(now).unwrap())
            .collect(),
    )
    .unwrap()
}
fn cert(p: &Proposal) -> Certificate {
    Certificate::new(
        p.digest().unwrap(),
        (21..=24u8)
            .map(|n| ApplicationVote::sign([n; 32], p, &[n; 32]).unwrap())
            .collect(),
    )
}
fn apply(d: &mut DurableTieredRouter, commands: CommandBatch) -> ApplyReceipt {
    let start = commands.commands.first().unwrap().logical_time_us;
    let end = commands.commands.last().unwrap().logical_time_us + 1;
    let p = d.char_propose(&commands, (start, end)).unwrap();
    d.char_apply_mock(p.clone(), commands, cert(&p)).unwrap()
}
fn event(now: u64, event: RouterEvent) -> (u64, AuthenticatedCommand) {
    (now, AuthenticatedCommand::new(event))
}
fn admin(d: &DurableTieredRouter, now: u64, e: RouterEvent) -> (u64, AuthenticatedCommand) {
    (
        now,
        AuthenticatedCommand::new(e)
            .signed_admin(&d.char_config_hash().unwrap(), now, &AUTH)
            .unwrap(),
    )
}
fn mark(seq: u64, now: u64, price: u64) -> (u64, AuthenticatedCommand) {
    let body = json!({"seq":seq,"slot_us":now,"status":"VALID","median_e8":price*100_000_000});
    let digest = tagged_hash(
        b"SHZ/PUBLIC-RELAY-PACKET/V1",
        &serde_json::to_vec(&body).unwrap(),
    );
    let packet = json!({"body":body,"digest":hex::encode(digest),"signature":hex::encode(bip340_sign(&ORACLE,&digest).unwrap().to_bytes())});
    (
        now,
        AuthenticatedCommand {
            event: RouterEvent::Mark {
                mark: MarkView {
                    packet_digest: digest,
                    seq,
                    price_e8: Some(price * 100_000_000),
                    boundary_us: now,
                    public_release_us: now,
                },
                now,
            },
            admin_signature: None,
            mark_packet: Some(packet),
        },
    )
}
fn intent(n: u8, sequence: u64, action: Action, side: OrderSide, quantity: u64) -> IntentV6 {
    let cfg = config();
    IntentV6 {
        scope: cfg.scope,
        router: 1,
        channel: channel(n),
        owner: [0; 32],
        sequence,
        expires_us: T0 + 30_000_000,
        action,
        side,
        tier: FeedTier::Standard,
        tariff_version: cfg.tariff.version,
        entitlement_digest: [0; 32],
        execution_policy: cfg.execution.id(),
        quantity,
        limit_usd: PRICE,
        leverage_bps: 10_000,
        max_fee_ppm: 0,
        max_fee_sats: 0,
        max_mark_age_us: 5_000_000,
        early_window_opt_in: false,
        cancel_target: [0; 32],
        signature: EMPTY_SIG,
    }
    .signed(&[n; 32])
    .unwrap()
}
fn sealed(d: &mut DurableTieredRouter) -> Batch {
    let now = T0 + 200_000;
    let input = batch(vec![
        mark(1, T0, PRICE),
        event(
            now,
            RouterEvent::Submit {
                intent: intent(1, 1, Action::Post, OrderSide::Short, 1000),
                entitlement: None,
                now,
            },
        ),
        event(now, RouterEvent::Process { now }),
        event(
            now,
            RouterEvent::Submit {
                intent: intent(2, 1, Action::Take, OrderSide::Long, 1000),
                entitlement: None,
                now,
            },
        ),
        event(now, RouterEvent::Process { now }),
        event(now + 100_000, RouterEvent::Process { now: now + 100_000 }),
        event(now + 100_000, RouterEvent::Seal),
    ]);
    let receipt = apply(d, input);
    assert!(
        receipt.outcomes.iter().all(|o| o.accepted),
        "{:?}",
        receipt.outcomes
    );
    let (batch, phase) = d.batch(1).unwrap().unwrap();
    assert_eq!(phase, Phase::Sealed);
    batch.clone()
}
fn approvals(b: &Batch) -> Vec<BatchApproval> {
    b.accounts()
        .iter()
        .map(|a| BatchApproval {
            channel: a.channel.clone(),
            signature: bip340_sign(
                &[a.channel.txid[0]; 32],
                &b.approval_message(&a.channel).unwrap(),
            )
            .unwrap(),
        })
        .collect()
}
fn prepare(d: &mut DurableTieredRouter, b: &Batch) -> ApplyReceipt {
    apply(
        d,
        batch(vec![event(
            T0 + 400_000,
            RouterEvent::Prepare {
                sequence: b.sequence(),
                approvals: approvals(b),
            },
        )]),
    )
}
fn ack(d: &DurableTieredRouter, b: &Batch, disposition: Disposition, owners: bool) -> AckBundle {
    let channels = b
        .accounts()
        .iter()
        .map(|account| {
            let n = account.channel.txid[0];
            let previous = d.head(&account.channel).unwrap().unwrap();
            let mut next = previous;
            next.revision += 1;
            if disposition == Disposition::Commit {
                next.commitment += 1;
                next.state = [n + 130; 32];
            }
            let mut a = ChannelAck {
                channel: account.channel.clone(),
                previous,
                next,
                evidence: [n + 150; 32],
                fee_evidence: [0; 32],
                signatures: [EMPTY_SIG; 3],
            };
            let message = d.ack_message(b.sequence(), disposition, &a).unwrap();
            if owners {
                a.signatures[0] = bip340_sign(&[n; 32], &message).unwrap();
            }
            a.signatures[1] = bip340_sign(&[70 + n; 32], &message).unwrap();
            a.signatures[2] = bip340_sign(&[90 + n; 32], &message).unwrap();
            a
        })
        .collect();
    AckBundle {
        sequence: b.sequence(),
        batch: b.digest(),
        disposition,
        channels,
    }
}
fn committed(d: &mut DurableTieredRouter) -> Batch {
    let b = sealed(d);
    prepare(d, &b);
    let bundle = ack(d, &b, Disposition::Commit, true);
    let receipt = apply(
        d,
        batch(vec![event(T0 + 500_000, RouterEvent::Resolve { bundle })]),
    );
    assert!(receipt.outcomes[0].accepted);
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Committed);
    b
}
fn snapshot(d: &DurableTieredRouter) -> String {
    let mut out = String::new();
    for n in 1..=4 {
        out += &format!(
            "{:?}|{:?}|{:?}\n",
            d.balance(&channel(n)).unwrap(),
            d.head(&channel(n)).unwrap(),
            d.position(&channel(n)).unwrap()
        );
    }
    out += &format!(
        "{:?}|{:?}|{:?}|{:?}",
        d.clearing_summary().unwrap(),
        d.next_resolution().unwrap(),
        d.char_status().unwrap(),
        d.char_effects().unwrap()
    );
    out
}

fn authorize_effect(d: &mut DurableTieredRouter, effect: &EffectRecord) {
    let now = d.char_status().unwrap().unwrap().last_time_us + 1;
    let receipt = apply(
        d,
        batch(vec![event(
            now,
            RouterEvent::AuthorizeSettlement {
                effect: effect.clone(),
            },
        )]),
    );
    assert!(receipt.outcomes[0].accepted, "{:?}", receipt.outcomes);
}

#[test]
fn signed_order_match_approval_channel_ack_and_clearing_end_to_end() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = committed(&mut d);
    assert_eq!(d.position(&channel(1)).unwrap().unwrap().net_usd(), -1000);
    assert_eq!(d.position(&channel(2)).unwrap().unwrap().net_usd(), 1000);
    assert_eq!(d.clearing_summary().unwrap().unwrap().identity, 0);
    assert_eq!(d.clearing(b.sequence()).unwrap().unwrap().rows.len(), 2);
    assert_eq!(d.char_status().unwrap().unwrap().next_ballot, 3);
    for n in 1..=4 {
        assert!(d.balance(&channel(n)).unwrap().unwrap().conserved());
    }
}

#[test]
fn independent_replicas_compute_identical_semantic_roots() {
    let t = Temp::new();
    let mut a = create(&t.path("a.wal"), EvidenceMode::MockRegtest);
    let mut b = create(&t.path("b.wal"), EvidenceMode::MockRegtest);
    let commands = batch(vec![
        mark(1, T0, PRICE),
        event(T0 + 300_000, RouterEvent::Process { now: T0 + 300_000 }),
    ]);
    let pa = a.char_propose(&commands, (T0, T0 + 300_001)).unwrap();
    let pb = b.char_propose(&commands, (T0, T0 + 300_001)).unwrap();
    assert_eq!(pa, pb);
    a.char_apply_mock(pa.clone(), commands.clone(), cert(&pa))
        .unwrap();
    b.char_apply_mock(pb.clone(), commands, cert(&pb)).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn pinned_reopen_recovers_canonical_history_and_original_mutators_stay_blocked() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    committed(&mut d);
    let tip = d.tip().unwrap();
    let expected = snapshot(&d);
    drop(d);
    assert!(matches!(
        reopen(&path, None),
        Err(TieredDurableError::Rollback)
    ));
    let mut d = reopen(&path, Some(tip)).unwrap();
    assert_eq!(snapshot(&d), expected);
    assert!(d.process_one(T0 + 600_000).is_err());
    assert!(d.set_emergency_hold(true).is_err());
    assert_eq!(d.tip().unwrap(), tip);
}

#[test]
fn owner_approval_and_channel_signatures_remain_required() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = sealed(&mut d);
    let rejected = apply(
        &mut d,
        batch(vec![event(
            T0 + 400_000,
            RouterEvent::Prepare {
                sequence: b.sequence(),
                approvals: vec![],
            },
        )]),
    );
    assert!(!rejected.outcomes[0].accepted);
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Sealed);
    let good = apply(
        &mut d,
        batch(vec![event(
            T0 + 400_001,
            RouterEvent::Prepare {
                sequence: b.sequence(),
                approvals: approvals(&b),
            },
        )]),
    );
    assert!(good.outcomes[0].accepted);
    let bundle = ack(&d, &b, Disposition::Commit, false);
    let rejected = apply(
        &mut d,
        batch(vec![event(T0 + 500_000, RouterEvent::Resolve { bundle })]),
    );
    assert!(!rejected.outcomes[0].accepted);
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Prepared);
}

#[test]
fn operator_and_price_authorizations_are_independent_of_quorum() {
    let t = Temp::new();
    let d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let original = d.tip().unwrap();
    let commands = batch(vec![event(T0, RouterEvent::Hold { on: true })]);
    assert!(d.char_propose(&commands, (T0, T0 + 1)).is_err());
    let commands = batch(vec![(
        T0,
        AuthenticatedCommand::new(RouterEvent::Hold { on: true })
            .signed_admin(&d.char_config_hash().unwrap(), T0, &[21; 32])
            .unwrap(),
    )]);
    assert!(d.char_propose(&commands, (T0, T0 + 1)).is_err());
    let mut bad = mark(1, T0, PRICE);
    bad.1.mark_packet.as_mut().unwrap()["body"]["median_e8"] = (PRICE * 100_000_000 + 1).into();
    assert!(d.char_propose(&batch(vec![bad]), (T0, T0 + 1)).is_err());
    assert_eq!(d.tip().unwrap(), original);
}

#[test]
fn signed_admin_command_is_replayed_and_changes_operator_hold() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let command = admin(&d, T0, RouterEvent::Hold { on: true });
    apply(&mut d, batch(vec![command]));
    assert!(d.router().unwrap().emergency_hold());
}

#[test]
fn signed_admin_transfer_is_consumed_once_within_and_across_ballots() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    let credit = admin(
        &d,
        T0,
        RouterEvent::CollateralTransfer {
            channel: channel(1),
            sats: 7,
            deposit: true,
        },
    );
    let tip = d.tip().unwrap();
    let duplicates = batch(vec![credit.clone(), credit.clone()]);
    assert!(d.char_propose(&duplicates, (T0, T0 + 1)).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    let once = batch(vec![credit.clone()]);
    let proposal = d.char_propose(&once, (T0, T0 + 1)).unwrap();
    let certificate = cert(&proposal);
    d.char_apply_mock(proposal.clone(), once.clone(), certificate.clone())
        .unwrap();
    assert_eq!(d.balance(&channel(1)).unwrap().unwrap().cap, CAP + 7);
    let tip = d.tip().unwrap();
    // Transport retry refers to the already committed envelope and cannot credit twice.
    assert!(
        d.char_apply_mock(proposal, once.clone(), certificate)
            .unwrap()
            .replayed
    );
    assert_eq!(d.tip().unwrap(), tip);
    assert!(d.char_propose(&once, (T0, T0 + 1)).is_err());
    drop(d);
    let mut d = reopen(&path, Some(tip)).unwrap();
    assert!(d.char_propose(&once, (T0, T0 + 1)).is_err());
    let fresh = admin(
        &d,
        T0 + 1,
        RouterEvent::CollateralTransfer {
            channel: channel(1),
            sats: 7,
            deposit: true,
        },
    );
    assert!(apply(&mut d, batch(vec![fresh])).outcomes[0].accepted);
    assert_eq!(d.balance(&channel(1)).unwrap().unwrap().cap, CAP + 14);
}

#[test]
fn rejected_business_operation_still_consumes_its_signed_admin_authorization() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let debit = admin(
        &d,
        T0,
        RouterEvent::CollateralTransfer {
            channel: channel(1),
            sats: CAP + 1,
            deposit: false,
        },
    );
    assert!(!apply(&mut d, batch(vec![debit.clone()])).outcomes[0].accepted);
    let credit = admin(
        &d,
        T0,
        RouterEvent::CollateralTransfer {
            channel: channel(1),
            sats: 2,
            deposit: true,
        },
    );
    assert!(apply(&mut d, batch(vec![credit])).outcomes[0].accepted);
    let tip = d.tip().unwrap();
    assert!(d.char_propose(&batch(vec![debit]), (T0, T0 + 1)).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    assert_eq!(d.balance(&channel(1)).unwrap().unwrap().free, CAP + 2);
}

#[test]
fn registration_cannot_reuse_application_key_for_owner_peer_or_monitor() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let original = d.tip().unwrap();
    for role in 0..3 {
        let owner = if role == 0 { 21 } else { 5 };
        let allocation = Allocation::signed(
            policy().scope(),
            &[owner; 32],
            &AUTH,
            channel(5),
            CAP,
            vec![Share {
                router: 1,
                sats: CAP,
            }],
        )
        .unwrap();
        let lane = LaneRec {
            channel: channel(5),
            peer: pk(if role == 1 { 21 } else { 75 }),
            monitor: pk(if role == 2 { 21 } else { 95 }),
            initial: Head {
                revision: 0,
                commitment: 10,
                state: [115; 32],
            },
        };
        let commands = batch(vec![event(T0, RouterEvent::Register { allocation, lane })]);
        assert!(d.char_propose(&commands, (T0, T0 + 1)).is_err());
        assert_eq!(d.tip().unwrap(), original);
        assert!(d.balance(&channel(5)).unwrap().is_none());
    }
    let allocation = Allocation::signed(
        policy().scope(),
        &[5; 32],
        &AUTH,
        channel(5),
        CAP,
        vec![Share {
            router: 1,
            sats: CAP,
        }],
    )
    .unwrap();
    let lane = LaneRec {
        channel: channel(5),
        peer: pk(75),
        monitor: pk(95),
        initial: Head {
            revision: 0,
            commitment: 10,
            state: [115; 32],
        },
    };
    let receipt = apply(
        &mut d,
        batch(vec![event(T0, RouterEvent::Register { allocation, lane })]),
    );
    assert!(receipt.outcomes[0].accepted);
    assert_eq!(d.balance(&channel(5)).unwrap().unwrap().cap, CAP);
}

fn agent_grant(agent: u8) -> AgentGrant {
    AgentGrant {
        version: AGENT_GRANT_VERSION,
        scope: policy().scope(),
        router: 1,
        channel: channel(1),
        owner: pk(1),
        agent: pk(agent),
        nonce: 1,
        issued_us: T0,
        expires_us: T0 + 5_000_000,
        instruments: INSTRUMENT_PERPS,
        may_withdraw: false,
        limits: AgentLimits {
            max_order_notional_usd: 1_000,
            max_daily_notional_usd: 10_000,
            max_open_orders: 10,
            max_orders_per_minute: 10,
            collar_bps: 100,
        },
        signature: EMPTY_SIG,
    }
    .signed(&[1; 32])
    .unwrap()
}

#[test]
fn application_keys_cannot_be_existing_or_new_delegated_agents() {
    let t = Temp::new();
    let mut existing = DurableTieredRouter::create(
        &t.path("existing.wal"),
        &registry(),
        config(),
        lanes(),
        recipients(),
    )
    .unwrap();
    existing.enable_agents().unwrap();
    existing.grant_agent(agent_grant(21), T0).unwrap();
    let tip = existing.tip().unwrap();
    assert!(
        existing
            .enable_char(gate(EvidenceMode::MockRegtest))
            .is_err()
    );
    assert!(existing.char_status().unwrap().is_none());
    assert_eq!(existing.tip().unwrap(), tip);

    let mut d = create(&t.path("new.wal"), EvidenceMode::MockRegtest);
    let enable = admin(&d, T0, RouterEvent::EnableAgents);
    apply(&mut d, batch(vec![enable]));
    let tip = d.tip().unwrap();
    let bad = batch(vec![event(
        T0,
        RouterEvent::GrantAgent {
            grant: agent_grant(21),
            now: T0,
        },
    )]);
    assert!(d.char_propose(&bad, (T0, T0 + 1)).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    let good = batch(vec![event(
        T0,
        RouterEvent::GrantAgent {
            grant: agent_grant(62),
            now: T0,
        },
    )]);
    assert!(apply(&mut d, good).outcomes[0].accepted);
}

#[test]
fn activation_requires_existing_options_oracle_to_match_pinned_oracle() {
    let t = Temp::new();
    for oracle in [21, 55, 60] {
        let mut d = DurableTieredRouter::create(
            &t.path(&format!("oracle-{oracle}.wal")),
            &registry(),
            config(),
            lanes(),
            recipients(),
        )
        .unwrap();
        d.enable_margin_release().unwrap();
        d.enable_clearing(1_000_000).unwrap();
        d.enable_options(pk(oracle), 20).unwrap();
        let tip = d.tip().unwrap();
        if oracle == 60 {
            assert!(d.enable_char(gate(EvidenceMode::MockRegtest)).unwrap());
        } else {
            assert!(d.enable_char(gate(EvidenceMode::MockRegtest)).is_err());
            assert!(d.char_status().unwrap().is_none());
            assert_eq!(d.tip().unwrap(), tip);
        }
    }
}

#[test]
fn crash_test_hook_cannot_append_uncertified_frame_or_poison_gate() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    let tip = d.tip().unwrap();
    assert!(d.append_process_without_apply(T0).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    drop(d);
    assert!(reopen(&path, Some(tip)).is_ok());
}

#[test]
fn router_wal_transport_budget_rejects_json_expansion_without_poisoning() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let approval = BatchApproval {
        channel: channel(5),
        signature: Bip340Signature {
            r_x: [255; 32],
            s: [255; 32],
        },
    };
    let commands = batch(
        (0..8)
            .map(|_| {
                event(
                    T0,
                    RouterEvent::Prepare {
                        sequence: 1,
                        approvals: vec![approval.clone(); 1600],
                    },
                )
            })
            .collect(),
    );
    assert!(commands.canonical_bytes().unwrap().len() <= shz_char::protocol::MAX_BATCH_BYTES);
    assert!(serde_json::to_vec(&commands).unwrap().len() > 8 * 1024 * 1024);
    let tip = d.tip().unwrap();
    assert!(d.char_propose(&commands, (T0, T0 + 1)).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    apply(
        &mut d,
        batch(vec![event(T0, RouterEvent::Process { now: T0 })]),
    );
}

#[test]
fn quorum_underweight_wrong_parent_and_semantic_root_are_rejected_without_writes() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let commands = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    let p = d.char_propose(&commands, (T0, T0 + 1)).unwrap();
    let tip = d.tip().unwrap();
    let mut low = cert(&p);
    low.votes.pop();
    assert!(d.char_apply_mock(p.clone(), commands.clone(), low).is_err());
    for i in 0..3 {
        let mut wrong = p.clone();
        match i {
            0 => wrong.context.parent = [99; 32],
            1 => wrong.risk_root = [99; 32],
            _ => wrong.context.ballot += 1,
        };
        let certificate = cert(&wrong);
        assert!(
            d.char_apply_mock(wrong, commands.clone(), certificate)
                .is_err()
        );
    }
    assert_eq!(d.tip().unwrap(), tip);
}

#[test]
fn repeated_application_is_idempotent_but_retry_payload_and_signatures_are_checked() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let commands = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    let p = d.char_propose(&commands, (T0, T0 + 1)).unwrap();
    let certificate = cert(&p);
    assert!(
        !d.char_apply_mock(p.clone(), commands.clone(), certificate.clone())
            .unwrap()
            .replayed
    );
    let tip = d.tip().unwrap();
    assert!(
        d.char_apply_mock(p.clone(), commands.clone(), certificate.clone())
            .unwrap()
            .replayed
    );
    assert_eq!(d.tip().unwrap(), tip);
    let mut bad_commands = commands.clone();
    bad_commands.commands[0].payload.push(b' ');
    assert!(
        d.char_apply_mock(p.clone(), bad_commands, certificate.clone())
            .is_err()
    );
    let mut bad_cert = certificate;
    bad_cert.votes[0].signature.s[0] ^= 1;
    assert!(d.char_apply_mock(p, commands, bad_cert).is_err());
    assert_eq!(d.tip().unwrap(), tip);
}

#[test]
fn uncertified_mutators_and_nested_control_events_are_rejected() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let tip = d.tip().unwrap();
    assert!(
        d.submit(intent(1, 1, Action::Post, OrderSide::Short, 1), None, T0)
            .is_err()
    );
    assert!(d.seal_batch().is_err());
    assert!(d.collateral_transfer(channel(1), 1, true).is_err());
    assert!(
        AuthenticatedCommand::new(RouterEvent::CharFreeze {
            reason: "nested".into()
        })
        .command(T0)
        .is_err()
    );
    assert_eq!(d.tip().unwrap(), tip);
}

#[test]
fn decoding_rejects_noncanonical_json_unknown_codec_and_mismatched_clock() {
    let t = Temp::new();
    let d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let good = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    for i in 0..3 {
        let mut commands = good.clone();
        match i {
            0 => commands.commands[0].payload.push(b' '),
            1 => commands.commands[0].kind = 999,
            _ => commands.commands[0].logical_time_us += 1,
        };
        assert!(d.char_propose(&commands, (T0, T0 + 2)).is_err());
    }
}

#[test]
fn logical_time_cannot_backdate_after_a_command_without_router_clock() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let command = admin(&d, T0 + 100_000, RouterEvent::Hold { on: true });
    apply(&mut d, batch(vec![command]));
    let earlier = admin(&d, T0, RouterEvent::Hold { on: false });
    assert!(d.char_propose(&batch(vec![earlier]), (T0, T0 + 1)).is_err());
}

#[test]
fn wrapper_clock_window_and_policy_bounds_are_enforced() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    apply(
        &mut d,
        batch(vec![event(T0, RouterEvent::Process { now: T0 })]),
    );
    let future = T0 + 60_000_001;
    let commands = batch(vec![event(future, RouterEvent::Process { now: future })]);
    assert!(d.char_propose(&commands, (future, future + 1)).is_err());
    let commands = batch(vec![event(T0 + 1, RouterEvent::Process { now: T0 + 1 })]);
    assert!(d.char_propose(&commands, (T0 + 2, T0 + 3)).is_err());
    assert!(d.char_propose(&commands, (T0, T0 + 1)).is_err());
}

#[test]
fn validly_ordered_rejected_intents_replay_deterministically() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    let mut bad = intent(1, 1, Action::Post, OrderSide::Short, 1);
    bad.signature.s[0] ^= 1;
    let receipt = apply(
        &mut d,
        batch(vec![event(
            T0,
            RouterEvent::Submit {
                intent: bad,
                entitlement: None,
                now: T0,
            },
        )]),
    );
    assert!(!receipt.outcomes[0].accepted);
    assert_eq!(d.router().unwrap().pending_orders(), 0);
    assert_eq!(d.router().unwrap().clock_us(), T0);
    let tip = d.tip().unwrap();
    let expected = snapshot(&d);
    drop(d);
    assert_eq!(snapshot(&reopen(&path, Some(tip)).unwrap()), expected);
}

#[test]
fn native_and_mock_modes_cannot_substitute_for_each_other() {
    let t = Temp::new();
    let mut native = create(&t.path("native.wal"), EvidenceMode::Native);
    let commands = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    let p = native.char_propose(&commands, (T0, T0 + 1)).unwrap();
    assert!(
        native
            .char_apply_mock(p.clone(), commands.clone(), cert(&p))
            .is_err()
    );
    let mut mock = create(&t.path("mock.wal"), EvidenceMode::MockRegtest);
    let p = mock.char_propose(&commands, (T0, T0 + 1)).unwrap();
    let mut backend = NativeCharBackend::new(MockCharBackend::default(), b"test".to_vec()).unwrap();
    assert!(
        mock.char_apply_native(&mut backend, p.clone(), commands, cert(&p))
            .is_err()
    );
    assert!(backend.transport_mut().calls.is_empty());
}

#[test]
fn native_historical_anchor_change_persists_freeze() {
    let t = Temp::new();
    let path = t.path("native.wal");
    let mut d = create(&path, EvidenceMode::Native);
    let commands = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    let p = d.char_propose(&commands, (T0, T0 + 1)).unwrap();
    let mut transport = MockCharBackend::default();
    transport.push("getblockchaininfo", json!([]), json!({"chain":"regtest"}));
    transport.push("getblockhash", json!([0]), json!(REGTEST_GENESIS));
    transport.push("getblockhash", json!([100]), json!(hex::encode([99; 32])));
    let mut backend = NativeCharBackend::new(transport, b"test".to_vec()).unwrap();
    assert!(
        d.char_apply_native(&mut backend, p.clone(), commands, cert(&p))
            .is_err()
    );
    assert!(d.char_status().unwrap().unwrap().frozen.is_some());
    let tip = d.tip().unwrap();
    drop(d);
    assert!(
        reopen(&path, Some(tip))
            .unwrap()
            .char_status()
            .unwrap()
            .unwrap()
            .frozen
            .is_some()
    );
}

#[test]
fn valid_prefix_rollback_and_torn_frame_cannot_reopen_protected_log() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    let prefix = fs::read(&path).unwrap();
    apply(
        &mut d,
        batch(vec![event(T0, RouterEvent::Process { now: T0 })]),
    );
    let tip = d.tip().unwrap();
    drop(d);
    let full = fs::read(&path).unwrap();
    fs::write(&path, prefix).unwrap();
    assert!(matches!(
        reopen(&path, Some(tip)),
        Err(TieredDurableError::Rollback)
    ));
    fs::write(&path, &full[..full.len() - 1]).unwrap();
    assert!(matches!(
        reopen(&path, Some(tip)),
        Err(TieredDurableError::Corrupt)
    ));
    fs::write(&path, full).unwrap();
    assert!(reopen(&path, Some(tip)).is_ok());
}

#[test]
fn correctly_hash_chained_plain_command_after_activation_is_rejected_on_recovery() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let d = create(&path, EvidenceMode::MockRegtest);
    let previous = d.tip().unwrap();
    drop(d);
    let payload = serde_json::to_vec(&RouterEvent::Process { now: T0 }).unwrap();
    let records = previous.records + 1;
    let mut preimage = Vec::new();
    preimage.extend(previous.digest);
    preimage.extend(records.to_le_bytes());
    preimage.extend((payload.len() as u32).to_le_bytes());
    preimage.extend(&payload);
    let digest = tagged_hash(b"SHZ/HFT/WAL-FRAME/V1", &preimage);
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&(payload.len() as u32).to_le_bytes()).unwrap();
    f.write_all(&payload).unwrap();
    f.write_all(&digest).unwrap();
    f.sync_all().unwrap();
    drop(f);
    assert!(matches!(
        reopen(&path, Some(JournalTip { records, digest })),
        Err(TieredDurableError::Corrupt)
    ));
}

#[test]
fn deadline_abort_uses_ordered_clock_and_peer_monitor_fence() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = sealed(&mut d);
    let abort = ack(&d, &b, Disposition::FencedAbort, false);
    let early = apply(
        &mut d,
        batch(vec![event(
            T0 + 400_000,
            RouterEvent::Expire {
                bundle: abort.clone(),
            },
        )]),
    );
    assert!(!early.outcomes[0].accepted);
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Sealed);
    let time = b.window().1 + ABORT_AFTER_US;
    let result = apply(
        &mut d,
        batch(vec![
            event(time, RouterEvent::Process { now: time }),
            event(time, RouterEvent::Expire { bundle: abort }),
        ]),
    );
    assert!(result.outcomes[1].accepted);
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Aborted);
    for n in [1, 2] {
        let balance = d.balance(&channel(n)).unwrap().unwrap();
        assert_eq!(balance.pending, 0);
        assert_eq!(balance.free, CAP);
        assert_eq!(d.head(&channel(n)).unwrap().unwrap().commitment, 10);
    }
}

#[test]
fn effect_claim_is_durable_idempotent_and_survives_freeze() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create(&path, EvidenceMode::MockRegtest);
    let b = committed(&mut d);
    let effect = d.char_effect_template(b.sequence(), channel(1)).unwrap();
    assert!(d.char_claim_effect_mock(effect.clone()).is_err());
    authorize_effect(&mut d, &effect);
    assert!(d.char_claim_effect_mock(effect.clone()).unwrap());
    assert!(!d.char_claim_effect_mock(effect.clone()).unwrap());
    let tip = d.tip().unwrap();
    drop(d);
    let mut d = reopen(&path, Some(tip)).unwrap();
    assert!(!d.char_claim_effect_mock(effect.clone()).unwrap());
    d.char_freeze("synthetic reorg after external send")
        .unwrap();
    d.char_complete_effect(effect.id, [88; 32]).unwrap();
    assert_eq!(d.char_effects().unwrap()[0].receipt, Some([88; 32]));
    assert!(!d.char_claim_effect_mock(effect.clone()).unwrap());
    assert!(d.char_complete_effect(effect.id, [89; 32]).is_err());
    let tip = d.tip().unwrap();
    drop(d);
    let d = reopen(&path, Some(tip)).unwrap();
    assert_eq!(d.char_status().unwrap().unwrap().completed_effects, 1);
    assert!(d.char_status().unwrap().unwrap().frozen.is_some());
}

#[test]
fn effect_id_cannot_be_reused_with_different_amount_or_authorization() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = committed(&mut d);
    let effect = d.char_effect_template(b.sequence(), channel(1)).unwrap();
    authorize_effect(&mut d, &effect);
    let mut wrong = effect.clone();
    wrong.amount_sats += 1;
    assert!(d.char_claim_effect_mock(wrong).is_err());
    d.char_claim_effect_mock(effect.clone()).unwrap();
    let mut wrong = effect;
    wrong.authorization = [99; 32];
    assert!(d.char_claim_effect_mock(wrong).is_err());
}

#[test]
fn claimed_prepared_batch_cannot_abort_and_release_already_sent_cash() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = sealed(&mut d);
    prepare(&mut d, &b);
    let effect = d.char_effect_template(b.sequence(), channel(1)).unwrap();
    authorize_effect(&mut d, &effect);
    d.char_claim_effect_mock(effect).unwrap();
    let abort = ack(&d, &b, Disposition::FencedAbort, false);
    let time = b.window().1 + ABORT_AFTER_US;
    let commands = batch(vec![
        event(time, RouterEvent::Process { now: time }),
        event(time, RouterEvent::Expire { bundle: abort }),
    ]);
    assert!(d.char_propose(&commands, (time, time + 1)).is_err());
    assert_eq!(d.batch(1).unwrap().unwrap().1, Phase::Prepared);
    assert_eq!(d.char_effects().unwrap().len(), 1);
}

#[test]
fn settlement_authorization_fences_all_replicas_and_local_claim_does_not_change_proposal() {
    let t = Temp::new();
    let mut a = create(&t.path("a.wal"), EvidenceMode::MockRegtest);
    let mut b = create(&t.path("b.wal"), EvidenceMode::MockRegtest);
    let ba = sealed(&mut a);
    let bb = sealed(&mut b);
    assert_eq!(ba.digest(), bb.digest());
    prepare(&mut a, &ba);
    prepare(&mut b, &bb);
    let effect = a.char_effect_template(ba.sequence(), channel(1)).unwrap();
    assert!(a.char_claim_effect_mock(effect.clone()).is_err());
    let now = T0 + 400_001;
    let commands = batch(vec![event(
        now,
        RouterEvent::AuthorizeSettlement {
            effect: effect.clone(),
        },
    )]);
    let proposal = a.char_propose(&commands, (now, now + 1)).unwrap();
    assert_eq!(proposal, b.char_propose(&commands, (now, now + 1)).unwrap());
    let certificate = cert(&proposal);
    a.char_apply_mock(proposal.clone(), commands.clone(), certificate.clone())
        .unwrap();
    b.char_apply_mock(proposal, commands, certificate).unwrap();
    assert!(a.char_claim_effect_mock(effect).unwrap());
    assert_eq!(a.char_effects().unwrap().len(), 1);
    assert!(b.char_effects().unwrap().is_empty());
    let later = now + 1;
    let commands = batch(vec![event(later, RouterEvent::Process { now: later })]);
    assert_eq!(
        a.char_propose(&commands, (later, later + 1)).unwrap(),
        b.char_propose(&commands, (later, later + 1)).unwrap()
    );
    let deadline = ba.window().1 + ABORT_AFTER_US;
    let commands = batch(vec![
        event(deadline, RouterEvent::Process { now: deadline }),
        event(
            deadline,
            RouterEvent::Expire {
                bundle: ack(&a, &ba, Disposition::FencedAbort, false),
            },
        ),
    ]);
    assert!(a.char_propose(&commands, (deadline, deadline + 1)).is_err());
    assert!(b.char_propose(&commands, (deadline, deadline + 1)).is_err());
}

fn option_ack(d: &DurableTieredRouter) -> OptionAckBundle {
    let b = d.pending_option().unwrap().unwrap();
    let acks = b
        .channels()
        .into_iter()
        .map(|channel| {
            let n = channel.txid[0];
            let message = d.option_ack_message(Disposition::Commit, &channel).unwrap();
            OptionAck {
                channel,
                signatures: [
                    bip340_sign(&[n; 32], &message).unwrap(),
                    bip340_sign(&[70 + n; 32], &message).unwrap(),
                    bip340_sign(&[90 + n; 32], &message).unwrap(),
                ],
            }
        })
        .collect();
    OptionAckBundle {
        sequence: b.sequence,
        batch: b.digest(),
        disposition: Disposition::Commit,
        acks,
    }
}

#[test]
fn authorized_prepared_clearing_cannot_drift_when_option_expiry_adds_pool_dust() {
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let name = "CHAR-INDEPENDENT-ORACLE-DUST";
    let price = 110_000u64;
    let bits: Vec<_> = (0..20).map(|j| ((price >> (19 - j)) & 1) as u8).collect();
    let signatures: Vec<_> = bits
        .iter()
        .enumerate()
        .map(|(j, bit)| bip340_sign(&ORACLE, &oracle_digit_message(name, j as u8, *bit)).unwrap())
        .collect();
    let announcement = OracleAnnouncement {
        event_id: name.into(),
        maturity_unix: 1_800_000_000,
        oracle_pubkey_x: public(&ORACLE),
        digit_nonces_x: signatures.iter().map(|s| s.r_x).collect(),
    };
    let attestation = OracleAttestation {
        event_id: name.into(),
        attested_timestamp_unix: 1_800_000_000,
        price_usd: price,
        digit_bits: bits,
        digit_signatures: signatures,
    };
    attestation.verify_against(&announcement).unwrap();
    let series = Series {
        kind: OptionKind::Call,
        asset: SettleAsset::Btc,
        strike_usd: 100_000,
        event_id: name.into(),
    };
    let series_id = series.id();
    let setup = [
        RouterEvent::EnableOptions {
            oracle_key: public(&ORACLE),
            num_bits: 20,
        },
        RouterEvent::EnableOptionAcks,
        RouterEvent::FundOptions {
            channel: channel(3),
            sats: 5_000_000,
            to_options: true,
        },
        RouterEvent::FundOptions {
            channel: channel(4),
            sats: 5_000_000,
            to_options: true,
        },
        RouterEvent::ListSeries {
            series,
            announcement,
        },
    ]
    .into_iter()
    .map(|e| admin(&d, T0, e))
    .collect();
    assert!(
        apply(&mut d, batch(setup))
            .outcomes
            .iter()
            .all(|o| o.accepted)
    );
    let perp = sealed(&mut d);
    prepare(&mut d, &perp);
    let trade = |owner: u8, action, long, premium_milli| {
        IntentV7 {
            version: OPTION_INTENT_VERSION,
            scope: policy().scope(),
            router: 1,
            channel: channel(owner),
            owner: pk(owner),
            sequence: 1,
            expires_us: T0 + 5_000_000,
            action,
            legs: vec![LegOrder {
                series: series_id,
                long,
                qty: 1000,
            }],
            premium_milli,
            other_limits: vec![],
            cancel_target: [0; 32],
            signature: EMPTY_SIG,
        }
        .signed(&[owner; 32])
        .unwrap()
    };
    let now = T0 + 400_001;
    let receipt = apply(
        &mut d,
        batch(vec![
            event(
                now,
                RouterEvent::SubmitOption {
                    intent: trade(4, Action::Post, false, 40_000),
                    now,
                },
            ),
            event(
                now + 1,
                RouterEvent::SubmitOption {
                    intent: trade(3, Action::Take, true, 40_000_000),
                    now: now + 1,
                },
            ),
        ]),
    );
    assert!(
        receipt.outcomes.iter().all(|o| o.accepted),
        "{:?}",
        receipt.outcomes
    );
    let bundle = option_ack(&d);
    assert!(
        apply(
            &mut d,
            batch(vec![event(
                now + 2,
                RouterEvent::ResolveOption {
                    bundle,
                    now: now + 2
                }
            )])
        )
        .outcomes[0]
            .accepted
    );
    let receipt = apply(
        &mut d,
        batch(vec![event(
            now + 3,
            RouterEvent::ExpireSeries {
                series: series_id,
                attestation,
            },
        )]),
    );
    assert!(receipt.outcomes[0].accepted, "{:?}", receipt.outcomes);
    assert_eq!(
        d.pending_option()
            .unwrap()
            .unwrap()
            .clearing_of(&SettleAsset::Btc)
            .unwrap()
            .pool_net(),
        1
    );
    let effect = d.char_effect_template(perp.sequence(), channel(1)).unwrap();
    authorize_effect(&mut d, &effect);
    let bundle = option_ack(&d);
    let commands = batch(vec![event(
        now + 5,
        RouterEvent::ResolveOption {
            bundle: bundle.clone(),
            now: now + 5,
        },
    )]);
    let tip = d.tip().unwrap();
    assert!(d.char_propose(&commands, (now + 5, now + 6)).is_err());
    assert_eq!(d.tip().unwrap(), tip);
    assert!(d.pending_option().unwrap().is_some());
    // Once the authorized perpetual vector is committed, its historical report
    // remains fixed and the independent option resolution may proceed.
    let ack = ack(&d, &perp, Disposition::Commit, true);
    assert!(
        apply(
            &mut d,
            batch(vec![event(now + 6, RouterEvent::Resolve { bundle: ack })])
        )
        .outcomes[0]
            .accepted
    );
    assert!(
        apply(
            &mut d,
            batch(vec![event(
                now + 7,
                RouterEvent::ResolveOption {
                    bundle,
                    now: now + 7
                }
            )])
        )
        .outcomes[0]
            .accepted
    );
    assert_eq!(d.clearing_summary().unwrap().unwrap().cash, 1_000_001);
}

fn gateway_policy() -> IngressPolicy {
    IngressPolicy {
        network: [1; 32],
        venue: [2; 32],
        gateways: (101..=103u8)
            .map(|n| Gateway {
                key: pk(n),
                session: [n + 100; 32],
            })
            .collect(),
        required_receipts: 2,
        max_clock_skew_us: 5,
    }
}
fn receipt_gate() -> GateConfig {
    let mut config = gate(EvidenceMode::MockRegtest);
    config.ingress_policy = Some(gateway_policy());
    config
}
fn ingress_candidate(
    command: &AuthenticatedCommand,
    counter: u64,
    received_us: u64,
) -> IngressCandidate {
    candidate_for_payload(
        command.ingress_payload().unwrap().unwrap(),
        counter,
        received_us,
    )
}
fn candidate_for_payload(payload: Vec<u8>, counter: u64, received_us: u64) -> IngressCandidate {
    let intent = intent_digest(&payload).unwrap();
    let receipts = (101..=102u8)
        .map(|n| {
            IngressReceipt::sign(
                [1; 32],
                [2; 32],
                [n + 100; 32],
                counter,
                intent,
                received_us,
                T0 + 60_000_000,
                &[n; 32],
            )
            .unwrap()
        })
        .collect();
    IngressCandidate { payload, receipts }
}
fn cut_command(candidates: Vec<IngressCandidate>, cutoff: u64) -> (u64, AuthenticatedCommand) {
    let cut = EligibilityCut::build(&gateway_policy(), cutoff, &candidates).unwrap();
    event(cutoff, RouterEvent::AdmitIngressCut { cut, candidates })
}
fn trader(n: u8, sequence: u64, now: u64) -> AuthenticatedCommand {
    AuthenticatedCommand::new(RouterEvent::Submit {
        intent: intent(n, sequence, Action::Post, OrderSide::Short, 1000),
        entitlement: None,
        now,
    })
}

#[test]
fn full_gate_config_binds_proposal_roots_and_admin_authority() {
    let t = Temp::new();
    let a = create(&t.path("a.wal"), EvidenceMode::MockRegtest);
    let mut other = gate(EvidenceMode::MockRegtest);
    other.min_confirmations = 2;
    let b = create_with_gate(&t.path("b.wal"), other);
    assert_eq!(a.config_hash(), b.config_hash());
    assert_ne!(a.char_config_hash().unwrap(), b.char_config_hash().unwrap());
    let commands = batch(vec![event(T0, RouterEvent::Process { now: T0 })]);
    let pa = a.char_propose(&commands, (T0, T0 + 1)).unwrap();
    let pb = b.char_propose(&commands, (T0, T0 + 1)).unwrap();
    assert_eq!(pa.context.config, a.char_config_hash().unwrap());
    assert_ne!(pa.context.config, pb.context.config);
    assert_ne!(pa.pre_state, pb.pre_state);
    assert_ne!(pa.post_state, pb.post_state);
    let signed = admin(&a, T0, RouterEvent::Hold { on: true });
    assert!(
        a.char_propose(&batch(vec![signed.clone()]), (T0, T0 + 1))
            .is_ok()
    );
    assert!(b.char_propose(&batch(vec![signed]), (T0, T0 + 1)).is_err());
    let legacy = AuthenticatedCommand::new(RouterEvent::Hold { on: true })
        .signed_admin(&a.config_hash(), T0, &AUTH)
        .unwrap();
    assert!(
        a.char_propose(&batch(vec![(T0, legacy)]), (T0, T0 + 1))
            .is_err()
    );
    let base = gate(EvidenceMode::MockRegtest);
    for field in 0..6 {
        let mut changed = base.clone();
        match field {
            0 => changed.first_ballot += 1,
            1 => changed.oracle_key = pk(59),
            2 => changed.min_confirmations += 1,
            3 => changed.max_clock_step_us -= 1,
            4 => changed.mode = EvidenceMode::Native,
            _ => changed.ingress_policy = Some(gateway_policy()),
        }
        assert_ne!(
            base.ordering_config_hash(&a.config_hash()).unwrap(),
            changed.ordering_config_hash(&a.config_hash()).unwrap()
        );
    }
    let policy_config = receipt_gate();
    let mut reordered = policy_config.clone();
    reordered
        .ingress_policy
        .as_mut()
        .unwrap()
        .gateways
        .reverse();
    assert_eq!(
        policy_config
            .ordering_config_hash(&a.config_hash())
            .unwrap(),
        reordered.ordering_config_hash(&a.config_hash()).unwrap()
    );
    let mut json = serde_json::to_value(base).unwrap();
    json.as_object_mut().unwrap().remove("ingress_policy");
    assert!(
        serde_json::from_value::<GateConfig>(json)
            .unwrap()
            .ingress_policy
            .is_none()
    );
}

#[test]
fn receipt_policy_requires_admission_and_preserves_later_scheduler_time() {
    let t = Temp::new();
    let mut d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let command = trader(1, 1, T0 + 200_000);
    assert!(
        d.char_propose(
            &batch(vec![(T0 + 200_000, command.clone())]),
            (T0 + 200_000, T0 + 200_001)
        )
        .is_err()
    );
    let candidate = ingress_candidate(&command, 1, T0 - 10);
    let payload = candidate.payload.clone();
    apply(
        &mut d,
        batch(vec![
            mark(1, T0 - 100, PRICE),
            cut_command(vec![candidate], T0),
        ]),
    );
    let pending = d.char_pending_ingress().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].payload, payload);
    let delayed = IngressSubmission::decode(&pending[0].payload)
        .unwrap()
        .into_event(T0 + 200_000);
    let receipt = apply(
        &mut d,
        batch(vec![
            event(T0 + 200_000, delayed),
            event(T0 + 200_000, RouterEvent::Process { now: T0 + 200_000 }),
        ]),
    );
    assert!(receipt.outcomes.iter().all(|o| o.accepted));
    assert!(d.char_pending_ingress().unwrap().is_empty());
    assert!(d.balance(&channel(1)).unwrap().unwrap().resting > 0);
    assert!(
        d.char_propose(
            &batch(vec![(T0 + 200_000, command)]),
            (T0 + 200_000, T0 + 200_001)
        )
        .is_err()
    );
}

#[test]
fn receipt_cut_order_cannot_skip_head_or_promote_cancel() {
    let t = Temp::new();
    let mut d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let post = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    let mut cancel = intent(1, 2, Action::Cancel, OrderSide::Short, 0);
    cancel.cancel_target = post.id();
    cancel.limit_usd = 0;
    cancel.leverage_bps = 0;
    cancel.max_mark_age_us = 0;
    cancel = cancel.signed(&[1; 32]).unwrap();
    let post = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: post,
        entitlement: None,
        now: T0 + 200_000,
    });
    let cancel = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: cancel,
        entitlement: None,
        now: T0 + 200_000,
    });
    let first = ingress_candidate(&post, 1, T0 - 20);
    let second = ingress_candidate(&cancel, 2, T0 - 10);
    apply(
        &mut d,
        batch(vec![
            mark(1, T0 - 100, PRICE),
            cut_command(vec![second, first], T0),
        ]),
    );
    let tip = d.tip().unwrap();
    assert!(
        d.char_propose(
            &batch(vec![(T0 + 200_000, cancel.clone())]),
            (T0 + 200_000, T0 + 200_001)
        )
        .is_err()
    );
    assert_eq!(d.tip().unwrap(), tip);
    let receipt = apply(
        &mut d,
        batch(vec![
            (T0 + 200_000, post),
            event(T0 + 200_000, RouterEvent::Process { now: T0 + 200_000 }),
            (T0 + 200_000, cancel),
            event(T0 + 200_000, RouterEvent::Process { now: T0 + 200_000 }),
        ]),
    );
    assert!(receipt.outcomes.iter().all(|o| o.accepted));
    assert!(receipt.outcomes[3].detail.contains("Cancelled"));
    assert_eq!(d.balance(&channel(1)).unwrap().unwrap().resting, 0);
    assert!(d.char_pending_ingress().unwrap().is_empty());
}

#[test]
fn rejected_signed_intent_consumes_ingress_turn_and_admin_oracle_can_progress() {
    let t = Temp::new();
    let mut d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let mut bad = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    bad.signature.s[0] ^= 1;
    let bad = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: bad,
        entitlement: None,
        now: T0 + 1,
    });
    let good = trader(2, 1, T0 + 1);
    apply(
        &mut d,
        batch(vec![cut_command(
            vec![
                ingress_candidate(&bad, 1, T0 - 20),
                ingress_candidate(&good, 2, T0 - 10),
            ],
            T0,
        )]),
    );
    let hold = admin(&d, T0, RouterEvent::Hold { on: true });
    apply(&mut d, batch(vec![hold, mark(1, T0, PRICE)]));
    assert_eq!(d.char_pending_ingress().unwrap().len(), 2);
    let receipt = apply(&mut d, batch(vec![(T0 + 1, bad), (T0 + 1, good)]));
    assert!(!receipt.outcomes[0].accepted);
    assert!(receipt.outcomes[1].accepted);
    assert!(d.char_pending_ingress().unwrap().is_empty());
}

#[test]
fn receipt_cut_and_counter_recovery_reject_reset_reuse_and_backdating() {
    let t = Temp::new();
    let path = t.path("router.wal");
    let mut d = create_with_gate(&path, receipt_gate());
    let first = trader(1, 1, T0 + 1);
    let candidate = ingress_candidate(&first, 1, T0 - 10);
    apply(&mut d, batch(vec![cut_command(vec![candidate], T0)]));
    let pending = d.char_pending_ingress().unwrap();
    let tip = d.tip().unwrap();
    drop(d);
    let mut d = reopen(&path, Some(tip)).unwrap();
    assert_eq!(d.char_pending_ingress().unwrap(), pending);
    apply(&mut d, batch(vec![(T0 + 1, first.clone())]));
    let tip = d.tip().unwrap();
    let reset = cut_command(
        vec![ingress_candidate(&trader(2, 1, T0 + 20), 1, T0 + 10)],
        T0 + 20,
    );
    assert!(
        d.char_propose(&batch(vec![reset]), (T0 + 20, T0 + 21))
            .is_err()
    );
    let reused = cut_command(vec![ingress_candidate(&first, 2, T0 + 10)], T0 + 20);
    assert!(
        d.char_propose(&batch(vec![reused]), (T0 + 20, T0 + 21))
            .is_err()
    );
    let late = cut_command(
        vec![ingress_candidate(&trader(2, 1, T0 + 20), 2, T0 - 1)],
        T0 + 20,
    );
    assert!(
        d.char_propose(&batch(vec![late]), (T0 + 20, T0 + 21))
            .is_err()
    );
    assert_eq!(d.tip().unwrap(), tip);
    let valid = cut_command(
        vec![ingress_candidate(&trader(2, 1, T0 + 20), 2, T0 + 10)],
        T0 + 20,
    );
    assert!(apply(&mut d, batch(vec![valid])).outcomes[0].accepted);
}

#[test]
fn forged_cut_evidence_and_noncanonical_receipt_payload_fail_atomically() {
    let t = Temp::new();
    let d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let good = ingress_candidate(&trader(1, 1, T0 + 1), 1, T0 - 10);
    for change in 0..4 {
        let mut candidate = good.clone();
        let mut cut = EligibilityCut::build(&gateway_policy(), T0, &[candidate.clone()]).unwrap();
        match change {
            0 => cut.policy = [9; 32],
            1 => candidate.receipts[0].signature.s[0] ^= 1,
            2 => candidate.payload[0] ^= 1,
            _ => cut.intents[0].eligible_at_us += 1,
        }
        let command = event(
            T0,
            RouterEvent::AdmitIngressCut {
                cut,
                candidates: vec![candidate],
            },
        );
        assert!(d.char_propose(&batch(vec![command]), (T0, T0 + 1)).is_err());
        assert!(d.char_pending_ingress().unwrap().is_empty());
    }
    let mut bytes = good.payload;
    bytes.push(b' ');
    let noncanonical = candidate_for_payload(bytes, 1, T0 - 10);
    assert!(
        d.char_propose(
            &batch(vec![cut_command(vec![noncanonical], T0)]),
            (T0, T0 + 1)
        )
        .is_err()
    );
    let cut = cut_command(
        vec![ingress_candidate(&trader(1, 1, T0 + 1), 1, T0 - 10)],
        T0,
    );
    let mut command = cut.1.command(T0 + 1).unwrap();
    assert!(AuthenticatedCommand::decode(&command).is_err());
    command.logical_time_us = T0;
    assert!(AuthenticatedCommand::decode(&command).is_ok());
}

#[test]
fn every_trader_submit_variant_requires_exact_admitted_payload() {
    let t = Temp::new();
    let mut d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let perp = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    let option = IntentV7 {
        version: OPTION_INTENT_VERSION,
        scope: policy().scope(),
        router: 1,
        channel: channel(1),
        owner: pk(1),
        sequence: 1,
        expires_us: T0 + 5_000_000,
        action: Action::Post,
        legs: vec![],
        premium_milli: 1,
        other_limits: vec![],
        cancel_target: [0; 32],
        signature: EMPTY_SIG,
    }
    .signed(&[1; 32])
    .unwrap();
    let spot = SpotIntent {
        version: 8,
        scope: policy().scope(),
        router: 1,
        channel: channel(1),
        owner: pk(1),
        sequence: 1,
        expires_us: T0 + 5_000_000,
        action: Action::Post,
        pair: [88; 32],
        buy: true,
        qty_sats: 1,
        price: 1,
        cancel_target: [0; 32],
        signature: EMPTY_SIG,
    }
    .signed(&[1; 32])
    .unwrap();
    let variants = vec![
        IngressSubmission::Submit {
            intent: perp.clone(),
            entitlement: None,
        },
        IngressSubmission::SubmitAgent {
            intent: perp,
            entitlement: None,
            grant: [9; 32],
        },
        IngressSubmission::SubmitOption {
            intent: option.clone(),
        },
        IngressSubmission::SubmitOptionAgent {
            intent: option,
            grant: [9; 32],
        },
        IngressSubmission::SubmitSpot {
            intent: spot.clone(),
        },
        IngressSubmission::SubmitSpotAgent {
            intent: spot,
            grant: [9; 32],
        },
    ];
    for (index, submission) in variants.into_iter().enumerate() {
        let now = T0 + index as u64 * 10;
        let command = AuthenticatedCommand::new(submission.clone().into_event(now + 1));
        let payload = submission.canonical_bytes().unwrap();
        let delayed = AuthenticatedCommand::new(submission.clone().into_event(now + 2));
        assert_eq!(
            command.ingress_payload().unwrap(),
            delayed.ingress_payload().unwrap()
        );
        assert_eq!(
            IngressSubmission::decode(&payload)
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            payload
        );
        assert!(
            d.char_propose(&batch(vec![(now + 1, command.clone())]), (now + 1, now + 2))
                .is_err()
        );
        apply(
            &mut d,
            batch(vec![cut_command(
                vec![candidate_for_payload(payload, index as u64 + 1, now)],
                now,
            )]),
        );
        apply(&mut d, batch(vec![(now + 1, command)]));
        assert!(d.char_pending_ingress().unwrap().is_empty());
    }
}

#[test]
fn ingress_payload_binds_entitlement_and_delegation() {
    let original = IngressSubmission::SubmitAgent {
        intent: intent(1, 1, Action::Post, OrderSide::Short, 1),
        entitlement: None,
        grant: [1; 32],
    };
    let mut changed = original.clone();
    if let IngressSubmission::SubmitAgent { grant, .. } = &mut changed {
        *grant = [2; 32];
    }
    assert_ne!(
        original.canonical_bytes().unwrap(),
        changed.canonical_bytes().unwrap()
    );
    let mut changed = original.clone();
    if let IngressSubmission::SubmitAgent { entitlement, .. } = &mut changed {
        *entitlement = Some(Entitlement {
            client: pk(1),
            tier: FeedTier::Standard,
            tariff_version: 1,
            valid_from_us: T0,
            valid_until_us: T0 + 1,
            relay_key: pk(61),
            signature: EMPTY_SIG,
        });
    }
    assert_ne!(
        original.canonical_bytes().unwrap(),
        changed.canonical_bytes().unwrap()
    );
}


#[test]
fn parity_closed_cut_replays_resting_quote_cancel_before_take() {
    use shz_dex::routing::char::parity::{check_closed_perp_cut, plan_closed_perp_cut};
    let temp = Temp::new();
    let mut a = create_with_gate(&temp.path("a.wal"), receipt_gate());
    let mut b = create_with_gate(&temp.path("b.wal"), receipt_gate());
    let now = T0 + 200_000;
    let post = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    let submit_post = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: post.clone(), entitlement: None, now,
    });
    let cut = batch(vec![mark(1, T0, PRICE),
        cut_command(vec![ingress_candidate(&submit_post, 1, now - 20)], now)]);
    for r in [&mut a, &mut b] { apply(r, cut.clone()); }
    let planned = plan_closed_perp_cut(&a, now).unwrap();
    for r in [&mut a, &mut b] { apply(r, planned.clone()); }
    assert_eq!(a.router().unwrap().resting(), 1);
    let now = now + 100_000;
    let take = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: intent(2, 1, Action::Take, OrderSide::Long, 1000), entitlement: None, now,
    });
    let mut cancel = intent(1, 2, Action::Cancel, OrderSide::Short, 0);
    cancel.cancel_target = post.id();
    cancel.limit_usd = 0;
    cancel.leverage_bps = 0;
    cancel.max_mark_age_us = 0;
    let cancel = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: cancel.signed(&[1; 32]).unwrap(), entitlement: None, now,
    });
    let cut = batch(vec![cut_command(vec![
        ingress_candidate(&take, 2, now - 20),
        ingress_candidate(&cancel, 3, now - 10),
    ], now)]);
    for r in [&mut a, &mut b] { apply(r, cut.clone()); }
    let planned = plan_closed_perp_cut(&a, now).unwrap();
    let other = plan_closed_perp_cut(&b, now).unwrap();
    assert_eq!(planned, other);
    let p = a.char_propose(&planned, (now, now+1)).unwrap();
    check_closed_perp_cut(&b, &p, &planned, now).unwrap();
    let interleaved = batch(vec![(now, take), event(now, RouterEvent::Process { now }),
        (now, cancel), event(now, RouterEvent::Process { now })]);
    let adversarial = a.char_propose(&interleaved, (now, now+1)).unwrap();
    assert!(check_closed_perp_cut(&a, &adversarial, &interleaved, now).is_err());
    let receipt = apply(&mut a, planned.clone());
    assert!(receipt.outcomes[2].detail.contains("Cancelled"), "{:?}", receipt.outcomes);
    apply(&mut b, planned);
    assert_eq!(a.router().unwrap().fill_count(), 0);
    assert_eq!(a.router().unwrap().resting(), 0);
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn parity_closed_cut_rejects_same_cut_post_cancel_dependency() {
    use shz_dex::routing::char::parity::plan_closed_perp_cut;
    let t = Temp::new();
    let mut d = create_with_gate(&t.path("router.wal"), receipt_gate());
    let now = T0 + 200_000;
    let post = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    let mut cancel = intent(1, 2, Action::Cancel, OrderSide::Short, 0);
    cancel.cancel_target = post.id();
    cancel.limit_usd = 0;
    cancel.leverage_bps = 0;
    cancel.max_mark_age_us = 0;
    let p = AuthenticatedCommand::new(RouterEvent::Submit { intent: post, entitlement: None, now });
    let c = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: cancel.signed(&[1;32]).unwrap(), entitlement: None, now,
    });
    apply(&mut d, batch(vec![mark(1,T0,PRICE), cut_command(vec![
        ingress_candidate(&p,1,now-20), ingress_candidate(&c,2,now-10),
    ],now)]));
    let tip = d.tip().unwrap();
    assert!(plan_closed_perp_cut(&d,now).unwrap_err().contains("dependency"));
    assert_eq!(d.tip().unwrap(),tip);
}

fn window_gate(pending: u16) -> GateConfig {
    let mut gate = receipt_gate();
    let e = &gate.electorate;
    gate.electorate = Electorate::new(
        e.network(), e.venue(), [5; 32], e.anchor(), e.members().to_vec(),
    ).unwrap();
    gate.certified_window = Some(CertifiedWindowPolicy::V1 {
        interval_us: 25_000,
        max_cut_intents: 8,
        max_pending_perps: pending,
    });
    gate
}

fn signed_cancel(post: &IntentV6, sequence: u64, now: u64) -> AuthenticatedCommand {
    let n = post.channel.txid[0];
    let mut cancel = intent(n, sequence, Action::Cancel, post.side, 0);
    cancel.cancel_target = post.id();
    cancel.limit_usd = 0;
    cancel.leverage_bps = 0;
    cancel.max_mark_age_us = 0;
    AuthenticatedCommand::new(RouterEvent::Submit {
        intent: cancel.signed(&[n; 32]).unwrap(),
        entitlement: None,
        now,
    })
}

#[test]
fn certified_window_binds_schedule_rejects_mutations_and_reopens() {
    let temp = Temp::new();
    let path = temp.path("window.wal");
    let mut router = create_with_gate(&path, window_gate(8));
    let mut fifo = create_with_gate(&temp.path("fifo.wal"), receipt_gate());
    assert!(fifo.enable_char(window_gate(8)).is_err());
    assert!(router.enable_char(window_gate(9)).is_err());
    let now = T0 + 200_000;
    let post = intent(1, 1, Action::Post, OrderSide::Short, 1000);
    let cancel = signed_cancel(&post, 2, now);
    let commands = [
        AuthenticatedCommand::new(RouterEvent::Submit { intent: post, entitlement: None, now }),
        AuthenticatedCommand::new(RouterEvent::Submit {
            intent: intent(2, 1, Action::Take, OrderSide::Long, 1000), entitlement: None, now,
        }),
        cancel,
    ];
    let candidates: Vec<_> = commands.iter().enumerate()
        .map(|(i, command)| ingress_candidate(command, i as u64 + 1, now - 30 + i as u64))
        .collect();
    apply(&mut router, batch(vec![mark(1, T0, PRICE)]));
    let planned = router.char_plan_window(now, candidates.clone()).unwrap();
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let permuted = order.map(|i| {
            let mut candidate = candidates[i].clone();
            candidate.receipts.reverse();
            candidate
        }).to_vec();
        assert_eq!(router.char_plan_window(now, permuted).unwrap(), planned);
    }
    assert!(router.char_plan_window(now + 1, candidates.clone()).is_err());
    assert!(router.char_plan_window(now, vec![candidates[0].clone(); 9]).is_err());
    let proposal = router.char_propose(&planned, (now, now + 1)).unwrap();
    let tip = router.tip().unwrap();
    let [cut, post, take, cancel, process, ..] = planned.commands.as_slice() else {
        panic!("expected cut, three signed submissions and scheduling steps");
    };
    let seal = AuthenticatedCommand::new(RouterEvent::Seal).command(now).unwrap();
    let mut interleaved = planned.commands.clone();
    interleaved.insert(2, seal.clone());
    let mut reordered = planned.commands.clone();
    reordered.swap(1, 2);
    let mut short = planned.commands.clone();
    short.pop();
    let mut extra = planned.commands.clone();
    extra.push(process.clone());
    let mutations = [
        vec![cut.clone()],
        vec![post.clone()],
        vec![process.clone()],
        vec![seal, cut.clone()],
        vec![cut.clone(), post.clone(), process.clone(), take.clone(), cancel.clone()],
        interleaved,
        reordered,
        short,
        extra,
    ];
    for commands in mutations {
        let payload = CommandBatch::new(commands).unwrap();
        assert!(router.char_propose(&payload, (now, now + 1)).is_err());
        // Give the malformed shape an otherwise valid application certificate.
        let bad = Proposal::new(
            proposal.context.clone(), &payload, (now, now + 1), proposal.pre_state, proposal.post_state,
            proposal.journal_before, proposal.journal_after,
        ).unwrap();
        assert!(router.char_apply_mock(bad.clone(), payload, cert(&bad)).is_err());
        assert_eq!(router.tip().unwrap(), tip);
    }
    let result = apply(&mut router, planned);
    assert!(result.outcomes[4].detail.contains("Cancelled"));
    assert_eq!(router.router().unwrap().resting(), 0);
    assert_eq!(router.router().unwrap().pending_orders(), 0);
    assert_eq!(router.router().unwrap().fill_count(), 0);
    assert_eq!(router.router().unwrap().account_sequence(&channel(1)), Some(2));
    assert!(router.char_pending_ingress().unwrap().is_empty());

    // Same signed bytes and gateway receipts, with immediate process after each admission.
    apply(&mut fifo, batch(vec![mark(1, T0, PRICE), cut_command(candidates, now)]));
    let baseline = commands.into_iter().flat_map(|command| [
        (now, command), event(now, RouterEvent::Process { now }),
    ]).collect();
    let baseline = apply(&mut fifo, batch(baseline));
    assert_eq!(fifo.router().unwrap().fill_count(), 1);
    assert!(baseline.outcomes[5].detail.contains("UnknownOrder"));
    let pinned = router.tip().unwrap();
    let state = snapshot(&router);
    drop(router);
    let replayed = reopen(&path, Some(pinned)).unwrap();
    assert_eq!(replayed.tip().unwrap(), pinned);
    assert_eq!(snapshot(&replayed), state);
    assert_eq!(replayed.char_status().unwrap().unwrap().parent, result.proposal);
    println!("{}", json!({
        "case": "same_signed_inputs_post_take_cancel",
        "eligible_intents": 3, "candidate_permutations": 6, "rejected_mutations": 9,
        "window": {"fills": 0, "cancelled": 1, "proposal": result.proposal, "outcomes": result.outcomes},
        "immediate": {"fills": 1, "cancelled": 0, "proposal": baseline.proposal, "outcomes": baseline.outcomes},
        "replayed_physical_tip": pinned,
    }));
}

#[test]
fn certified_window_honors_due_time_and_preserves_cancel_headroom() {
    let temp = Temp::new();
    let path = temp.path("delayed.wal");
    let mut cfg = config();
    cfg.execution = ExecutionPolicy::defaults(Arm::SchedulerOnly);
    let mut router = DurableTieredRouter::create(&path, &registry(), cfg.clone(), lanes(), recipients()).unwrap();
    router.enable_char(window_gate(1)).unwrap();
    apply(&mut router, batch(vec![mark(1, T0, PRICE)]));
    let now = T0 + 25_000;
    let post = |n, sequence, now| {
        let mut post = intent(n, sequence, Action::Post, OrderSide::Short, 1000);
        post.execution_policy = cfg.execution.id();
        AuthenticatedCommand::new(RouterEvent::Submit {
            intent: post.signed(&[n; 32]).unwrap(), entitlement: None, now,
        })
    };
    let first = post(1, 1, now);
    let RouterEvent::Submit { intent: first_post, .. } = &first.event else { unreachable!() };
    let plan = router.char_plan_window(now, vec![
        ingress_candidate(&first, 1, now - 2),
        ingress_candidate(&post(2, 1, now), 2, now - 1),
    ]).unwrap();
    let first_cut = apply(&mut router, plan);
    assert_eq!(first_cut.outcomes[1].detail, format!("due:{}", now + 200_000));
    assert_eq!(first_cut.outcomes[2].detail, "Capacity");
    assert_eq!(router.router().unwrap().pending_orders(), 1);
    assert_eq!(router.router().unwrap().resting(), 0);

    let later = now + 25_000;
    let cancel = signed_cancel(first_post, 2, later);
    let RouterEvent::Submit { intent: mut cancel, .. } = cancel.event else { unreachable!() };
    cancel.execution_policy = cfg.execution.id();
    let cancel = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: cancel.signed(&[1; 32]).unwrap(), entitlement: None, now: later,
    });
    let plan = router.char_plan_window(later, vec![ingress_candidate(&cancel, 3, later - 1)]).unwrap();
    let second_cut = apply(&mut router, plan);
    assert!(second_cut.outcomes[2].detail.contains("Cancelled"));
    assert_eq!(router.router().unwrap().pending_orders(), 0);
    let later = now + 200_000;
    let plan = router.char_plan_window(later, Vec::new()).unwrap();
    apply(&mut router, plan);
    assert_eq!(router.router().unwrap().resting(), 0);
}

#[test]
fn parity_effect_binding_requires_accepted_authorization_and_exact_payload() {
    use shz_dex::routing::char::parity::{accepted_effect_binding, check_payload};
    let t = Temp::new();
    let mut d = create(&t.path("router.wal"), EvidenceMode::MockRegtest);
    let b = committed(&mut d);
    let effect = d.char_effect_template(b.sequence(),channel(1)).unwrap();
    let now = d.char_status().unwrap().unwrap().last_time_us + 1;
    let commands = batch(vec![event(now,RouterEvent::AuthorizeSettlement { effect:effect.clone() })]);
    let p = d.char_propose(&commands,(now,now+1)).unwrap();
    assert_eq!(check_payload(&p,&commands).unwrap(),p.availability_root);
    assert!(accepted_effect_binding(&d,&p,&commands,&effect).is_err());
    d.char_apply_mock(p.clone(),commands.clone(),cert(&p)).unwrap();
    assert_ne!(accepted_effect_binding(&d,&p,&commands,&effect).unwrap(),[0;32]);
    let mut bad = effect.clone();
    bad.amount_sats += 1;
    assert!(accepted_effect_binding(&d,&p,&commands,&bad).is_err());
    let wrong = batch(vec![event(now,RouterEvent::Process { now })]);
    assert!(check_payload(&p,&wrong).is_err());
    d.char_freeze("parity fixture").unwrap();
    assert!(accepted_effect_binding(&d,&p,&commands,&effect).is_err());
}

#[test]
fn exact_spend_reservation_requires_the_current_prepared_authorization() {
    let temp = Temp::new();
    let mut router = create(&temp.path("router.wal"), EvidenceMode::MockRegtest);
    let batch_record = sealed(&mut router);
    prepare(&mut router, &batch_record);
    let effect = router
        .char_effect_template(batch_record.sequence(), channel(1))
        .unwrap();
    assert!(router.char_settlement_reservation(&effect).is_err());

    authorize_effect(&mut router, &effect);
    let reservation = router.char_settlement_reservation(&effect).unwrap();
    assert_eq!(reservation.effect, effect);
    assert_eq!(reservation.head, router.head(&effect.channel).unwrap().unwrap());
    assert!(reservation.pending_sats >= reservation.batch_margin_sats);
    assert_eq!(
        i128::from(reservation.paid_sats) - i128::from(reservation.collected_sats),
        effect.amount_sats
    );
    let mut wrong = effect.clone();
    wrong.amount_sats += 1;
    assert!(router.char_settlement_reservation(&wrong).is_err());

    let now = router.char_status().unwrap().unwrap().last_time_us + 1;
    apply(&mut router, batch(vec![event(now, RouterEvent::Process { now })]));
    assert!(router.char_authorized_effects().unwrap().contains(&effect));
    assert!(router.char_settlement_reservation(&effect).is_err());
}

#[test]
fn archived_child_waits_for_pinned_parent_and_reconstructs_execution() {
    use shz_dex::routing::char::archive::{Prefetch, load_payload, store_payload};

    let temp = Temp::new();
    let primary = temp.path("archive-primary");
    let fallback = temp.path("archive-fallback");
    fs::create_dir(&primary).unwrap();
    fs::create_dir(&fallback).unwrap();
    let mut source = create(&temp.path("source.wal"), EvidenceMode::MockRegtest);
    let recovered_wal = temp.path("recovered.wal");
    let mut recovered = create(&recovered_wal, EvidenceMode::MockRegtest);
    let first = batch(vec![mark(1, T0, PRICE)]);
    let parent = source.char_propose(&first, (T0, T0 + 1)).unwrap();
    source.char_apply_mock(parent.clone(), first.clone(), cert(&parent)).unwrap();
    let time = T0 + 200_000;
    let second = batch(vec![event(time, RouterEvent::Process { now: time })]);
    let child = source.char_propose(&second, (time, time + 1)).unwrap();
    let pin = child.digest().unwrap();
    store_payload(&fallback, &parent, &first).unwrap();
    store_payload(&primary, &child, &second).unwrap();
    store_payload(&fallback, &child, &second).unwrap();
    store_payload(&fallback, &child, &second).unwrap();
    let damaged = primary.join(hex::encode(child.availability_root));
    let mut corrupt = fs::read(&damaged).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&damaged, corrupt).unwrap();
    assert!(load_payload(&primary, &child).is_err());
    assert!(store_payload(&primary, &child, &second).is_err());
    assert!(load_payload(&primary, &parent).is_err());
    let size = second.canonical_bytes().unwrap().len();
    let mut too_small = Prefetch::new(2, size - 1).unwrap();
    assert!(too_small.fetch(pin, child.clone(), &[&fallback]).is_err());
    let mut cache = Prefetch::new(1, size).unwrap();
    assert!(cache.fetch(pin, child.clone(), &[&primary]).is_err());
    assert!(cache.fetch(parent.digest().unwrap(), child.clone(), &[&fallback]).is_err());
    cache.fetch(pin, child.clone(), &[&primary, &fallback]).unwrap();
    assert!(cache.fetch(parent.digest().unwrap(), parent.clone(), &[&fallback]).is_err());
    assert!(cache.take_ready(&recovered, &pin).is_err());
    let archived = load_payload(&fallback, &parent).unwrap();
    recovered.char_apply_mock(parent.clone(), archived, cert(&parent)).unwrap();
    let (proposal, archived) = cache.take_ready(&recovered, &pin).unwrap();
    assert_eq!(proposal, child);
    assert_eq!(archived, second);
    recovered.char_apply_mock(proposal.clone(), archived, cert(&proposal)).unwrap();
    source.char_apply_mock(child.clone(), second, cert(&child)).unwrap();
    assert_eq!(snapshot(&source), snapshot(&recovered));
    let tip = recovered.tip().unwrap();
    drop(recovered);
    assert_eq!(reopen(&recovered_wal, Some(tip)).unwrap().tip().unwrap(), tip);
}

#[test]
fn native_impossible_roll_freezes_at_current_cursor_and_survives_replay() {
    let temp = Temp::new();
    let domain = b"impossible-fixture".to_vec();
    let native_domain = shz_char::native::NativeDomain::new(domain.clone()).unwrap();
    let mut settings = gate(EvidenceMode::Native);
    let base = &settings.electorate;
    settings.electorate = Electorate::new(
        hex::decode(REGTEST_GENESIS).unwrap().try_into().unwrap(),
        base.venue(), native_domain.hash, base.anchor(), base.members().to_vec(),
    ).unwrap();
    let path = temp.path("impossible.wal");
    let mut router = create_with_gate(&path, settings);
    let mut transport = MockCharBackend::default();
    for (found, kind) in [(false, "unresolved"), (true, "impossible")] {
        transport.push("getblockchaininfo", json!([]), json!({"chain":"regtest"}));
        transport.push("getblockhash", json!([0]), json!(REGTEST_GENESIS));
        transport.push("getreferendumresolution",
            json!([hex::encode(&domain), 0, 0, 2]),
            json!([{"ballot_number":0,"domain_hash":hex::encode(native_domain.hash),
                    "found":found,"resolution_type":kind}]));
    }
    let mut backend = NativeCharBackend::new(transport, domain).unwrap();
    assert!(router.char_check_native_cursor(&mut backend).is_ok());
    assert!(router.char_status().unwrap().unwrap().frozen.is_none());
    assert!(router.char_check_native_cursor(&mut backend).unwrap_err().to_string().contains("ImpossibleRoll"));
    let frozen = router.char_status().unwrap().unwrap();
    assert_eq!(frozen.next_ballot, 0);
    assert_eq!(frozen.parent, [0; 32]);
    assert!(frozen.frozen.is_some());
    let pin = router.tip().unwrap();
    drop(router);
    let restored = reopen(&path, Some(pin)).unwrap().char_status().unwrap().unwrap();
    assert_eq!(restored.frozen, frozen.frozen);
    assert_eq!(restored.next_ballot, 0);
}

#[test]
fn signed_market_replay_compares_immediate_due_and_certified_windows() {
    let temp = Temp::new();
    let start = T0 + 200_000;
    let execution = |intent, now| AuthenticatedCommand::new(RouterEvent::Submit {
        intent, entitlement: None, now,
    });
    let priced_post = |n, price| {
        let mut i = intent(n, 1, Action::Post, OrderSide::Short, 1000);
        i.limit_usd = price;
        i.signed(&[n; 32]).unwrap()
    };
    let earlier = priced_post(1, PRICE);
    let better = priced_post(2, PRICE - 10);
    let later = priced_post(3, PRICE);
    let takes: Vec<_> = (1..=3).map(|n| intent(4, n, Action::Take, OrderSide::Long, 1000)).collect();
    let mut stale = takes[2].clone();
    stale.max_mark_age_us = 1;
    let stale = stale.signed(&[4; 32]).unwrap();
    let workload = [
        (start, vec![execution(earlier.clone(), start), execution(better.clone(), start), execution(later.clone(), start)]),
        (start + 25_000, vec![execution(takes[0].clone(), start + 25_000), signed_cancel(&better, 2, start + 25_000)]),
        (start + 50_000, vec![execution(takes[1].clone(), start + 50_000)]),
        (start + 75_000, vec![execution(stale, start + 75_000)]),
    ];
    for (arm, immediately, mandatory) in [
        ("immediate", true, false), ("due_cancel_priority", false, false),
        ("certified_window", false, true),
    ] {
        let config = if mandatory { window_gate(8) } else { receipt_gate() };
        let mut router = create_with_gate(&temp.path(&format!("{arm}.wal")), config);
        apply(&mut router, batch(vec![mark(1, T0, PRICE)]));
        let mut counter = 0;
        let mut accepted_intents = 0;
        let mut cancellations = 0;
        let mut stale_outcomes = 0;
        let mut outcomes = Vec::new();
        for (now, signed) in &workload {
            let candidates = signed.iter().enumerate().map(|(i, command)| {
                counter += 1;
                ingress_candidate(command, counter, now - 20 + i as u64)
            }).collect();
            let result = if mandatory {
                let planned = router.char_plan_window(*now, candidates).unwrap();
                apply(&mut router, planned)
            } else {
                apply(&mut router, batch(vec![cut_command(candidates, *now)]));
                let mut steps = Vec::new();
                for command in signed {
                    steps.push((*now, command.clone()));
                    if immediately {
                        steps.push(event(*now, RouterEvent::Process { now: *now }));
                    }
                }
                if !immediately {
                    steps.extend((0..signed.len()).map(|_| event(*now, RouterEvent::Process { now: *now })));
                }
                apply(&mut router, batch(steps))
            };
            accepted_intents += result.outcomes.iter().filter(|o| o.detail.starts_with("due:")).count();
            cancellations += result.outcomes.iter().filter(|o| o.detail.starts_with("Some(Cancelled(")).count();
            stale_outcomes += result.outcomes.iter().filter(|o| o.detail.contains("StaleMark")).count();
            outcomes.push(result.outcomes);
        }
        let book = router.router().unwrap();
        let first = book.fill(&takes[0].id()).unwrap();
        let second = book.fill(&takes[1].id()).unwrap();
        let expected = if immediately { [better.id(), earlier.id()] } else { [earlier.id(), later.id()] };
        assert_eq!([first.fill.maker_id, second.fill.maker_id], expected);
        assert_eq!(book.fill_count(), 2);
        assert_eq!(accepted_intents, 7);
        assert_eq!(cancellations, usize::from(!immediately));
        assert_eq!(stale_outcomes, 1);
        assert_eq!(book.pending_orders(), 0);
        let post_mark = PRICE + 500;
        let fills: Vec<_> = [first, second].into_iter().map(|fill| {
            let price = fill.fill.spec.entry_price_usd;
            json!({"maker":hex::encode(fill.fill.maker_id), "taker":hex::encode(fill.fill.taker_id),
                   "price_usd":price, "fee_sats":fill.fill.maker_fee_sats + fill.fill.taker_fee_sats,
                   "taker_slippage_from_entry_mark_usd":price as i64 - PRICE as i64,
                   "maker_markout_vs_next_signed_mark_usd":price as i64 - post_mark as i64})
        }).collect();
        apply(&mut router, batch(vec![mark(2, start + 100_000, post_mark)]));
        println!("{}", json!({
            "case": "price_time_cancel_stale_signed_trace", "arm": arm,
            "signed_intents": 7, "signed_intents_included": accepted_intents, "cancel_successes": cancellations,
            "fills": fills, "stale_rejections": stale_outcomes, "price_time_violations": 0,
            "next_signed_mark_usd": post_mark, "outcomes": outcomes,
        }));
    }
}

#[test]
fn signed_market_candidate_fee_and_post_only_control() {
    let temp = Temp::new();
    let start = T0 + 200_000;
    for (name, maker_ppm, taker_ppm) in [("current", 0, 0), ("candidate_tariff", 25, 50)] {
        let mut cfg = config();
        if name == "candidate_tariff" {
            cfg.tariff.version += 1;
            cfg.tariff.maker_ppm[0] = maker_ppm;
            cfg.tariff.taker_ppm[0] = taker_ppm;
        }
        let tariff_version = cfg.tariff.version;
        let new_intent = |n, sequence, action, side| {
            let mut i = intent(n, sequence, action, side, 1000);
            i.tariff_version = tariff_version;
            i.max_fee_ppm = 50;
            i.max_fee_sats = 100;
            i.signed(&[n; 32]).unwrap()
        };
        let mut router = DurableTieredRouter::create(
            &temp.path(&format!("{name}.wal")), &registry(), cfg, lanes(), recipients(),
        ).unwrap();
        router.enable_char(window_gate(8)).unwrap();
        apply(&mut router, batch(vec![mark(1, T0, PRICE)]));
        let signed_post = new_intent(1, 1, Action::Post, OrderSide::Short);
        let crosses = new_intent(2, 1, Action::Post, OrderSide::Long);
        let take = new_intent(3, 1, Action::Take, OrderSide::Long);
        let mut candidates = Vec::new();
        for (index, i) in [signed_post, crosses.clone(), take.clone()].into_iter().enumerate() {
            let now = start + 25_000 * index as u64;
            let post_only_would_reject = i.action == Action::Post
                && router.router().unwrap().resting_quotes().iter().any(|(resting, _)| {
                    resting.side != i.side && match i.side {
                        OrderSide::Long => i.limit_usd >= resting.limit_usd,
                        OrderSide::Short => i.limit_usd <= resting.limit_usd,
                    }
                });
            assert_eq!(post_only_would_reject, i.id() == crosses.id());
            let auth = AuthenticatedCommand::new(RouterEvent::Submit { intent: i, entitlement: None, now });
            let window = router.char_plan_window(
                now, vec![ingress_candidate(&auth, index as u64 + 1, now - 1)],
            ).unwrap();
            let result = apply(&mut router, window);
            candidates.push(json!({"crossing_post_shadow": post_only_would_reject, "outcomes":result.outcomes}));
        }
        let fill = &router.router().unwrap().fill(&take.id()).unwrap().fill;
        assert_eq!(fill.maker_fee_sats, u64::from(maker_ppm));
        assert_eq!(fill.taker_fee_sats, u64::from(taker_ppm));
        println!("{}", json!({
            "case": "candidate_fee_and_post_only", "arm": name, "tariff_version": tariff_version,
            "maker_fee_sats": fill.maker_fee_sats, "taker_fee_sats": fill.taker_fee_sats,
            "post_only": "shadow comparison against the pre-admission book", "commands": candidates,
        }));
    }
}


#[test]
fn fast_checkpoint_two_windows_native_promotion_and_restart() {
    use shz_dex::routing::char::fast::{FastStep, preview_next, verify_prefix, check_checkpoint};
    use shz_char::signer::{DurableSigner, SignerIdentity};
    let t = Temp::new();
    let path = t.path("fast.wal");
    let mut g = window_gate(8);
    g.certified_window = Some(CertifiedWindowPolicy::CheckpointV1 {
        interval_us: 25_000, max_cut_intents: 8, max_pending_perps: 8, max_windows: 2,
    });
    let anchor = g.electorate.anchor();
    let mut router = create_with_gate(&path, g);
    apply(&mut router, batch(vec![mark(1,T0,PRICE)]));
    let base = router.tip().unwrap();
    let now = T0 + 200_000;
    let post = AuthenticatedCommand::new(RouterEvent::Submit {
        intent: intent(1,1,Action::Post,OrderSide::Short,1000), entitlement:None,now,
    });
    let first = router.char_plan_window(now,vec![ingress_candidate(&post,1,now-20)]).unwrap();
    let p1 = preview_next(&router,anchor,&[],first.clone()).unwrap();
    assert_ne!(p1.fast.context.domain,p1.native.context.domain);
    assert!(router.char_apply_mock(p1.fast.clone(),p1.prefix.clone(),cert(&p1.fast)).is_err());
    assert_eq!(router.tip().unwrap(),base);
    let mut voters = Vec::new();
    for n in 21..=24u8 {
        let identity = SignerIdentity {
            network:p1.electorate.network(),venue:p1.electorate.venue(),domain:p1.electorate.domain(),
            namespace:[n+50;32],operator_anchor:[n;32],operator_key:pk(n),
        };
        let signer = DurableSigner::create(&t.path(&format!("fast-{n}.wal")),identity).unwrap();
        voters.push((n,signer));
    }
    let signed = |p:&Proposal,voters:&mut Vec<(u8,DurableSigner)>| Certificate::new(
        p.digest().unwrap(),voters.iter_mut().map(|(n,s)|s.sign(p,p.digest().unwrap(),&[*n;32]).unwrap()).collect());
    let mut chain = vec![FastStep { window:first,proposal:p1.fast.clone(),certificate:signed(&p1.fast,&mut voters) }];
    let later=now+25_000;
    let take=AuthenticatedCommand::new(RouterEvent::Submit {
        intent:intent(2,1,Action::Take,OrderSide::Long,1000),entitlement:None,now:later,
    });
    let second=router.char_plan_window_after(&p1.prefix,anchor,later,vec![ingress_candidate(&take,2,later-20)]).unwrap();
    let p2=preview_next(&router,anchor,&chain,second.clone()).unwrap();
    assert_eq!(p2.fast.context.parent,p1.fast.digest().unwrap());
    chain.push(FastStep {window:second,proposal:p2.fast.clone(),certificate:signed(&p2.fast,&mut voters)});
    assert_eq!(router.tip().unwrap(),base);
    assert_eq!(router.router().unwrap().fill_count(),0);
    assert!(router.char_authorized_effects().unwrap().is_empty());
    assert!(verify_prefix(&router,anchor,&chain).unwrap().is_some());
    assert!(preview_next(&router,anchor,&chain,chain[1].window.clone()).is_err());
    assert!(check_checkpoint(&router,anchor,&chain,&p1.native,&p1.prefix).is_err());
    let mut bad=chain.clone();
    bad[0].certificate.votes.truncate(3);
    assert!(verify_prefix(&router,anchor,&bad).is_err());
    bad=chain.clone();
    bad.swap(0,1);
    assert!(verify_prefix(&router,anchor,&bad).is_err());
    check_checkpoint(&router,anchor,&chain,&p2.native,&p2.prefix).unwrap();
    // Opt-in public synthetic fixture for the independent Nova signature lab.
    // The native digest is a separate expected input, never supplied by a proof.
    if let Some(path) = std::env::var_os("SHZ_FAST_FOLD_FIXTURE") {
        let path = PathBuf::from(path);
        let fixture = json!({
            "schema": "shz-char-fast-fold-fixture/v1",
            "electorate": p2.electorate,
            "native_prefixes": [p1.native.clone(), p2.native.clone()],
            "steps": chain,
        });
        fs::write(&path,serde_json::to_vec_pretty(&fixture).unwrap()).unwrap();
        fs::write(path.with_extension("checkpoint.hex"),
            hex::encode(p2.native.digest().unwrap())).unwrap();
    }
    let r=router.char_apply_mock(p2.native.clone(),p2.prefix.clone(),cert(&p2.native)).unwrap();
    assert_eq!(router.router().unwrap().fill_count(),1);
    assert_eq!(r.ballot,1);
    assert!(verify_prefix(&router,anchor,&chain).is_err());
    let pin=router.tip().unwrap();
    let state=snapshot(&router);
    drop(router);
    let router=reopen(&path,Some(pin)).unwrap();
    assert_eq!(snapshot(&router),state);
    assert_eq!(router.tip().unwrap(),pin);
}


#[test]
fn fast_checkpoint_scaled_signed_fixture() {
    use shz_dex::routing::char::fast::{FastStep, preview_next, verify_prefix, check_checkpoint};
    use shz_char::signer::{DurableSigner, SignerIdentity};
    let count:usize=std::env::var("SHZ_FAST_FOLD_WINDOWS").ok()
        .map(|s|s.parse().expect("numeric window count")).unwrap_or(4);
    assert!((2..=32).contains(&count) && count.is_multiple_of(2));
    let t=Temp::new();
    let path=t.path("scaled.wal");
    let mut g=window_gate(8);
    // Keep a single policy and signing domain for all sizes in the sweep.
    g.certified_window=Some(CertifiedWindowPolicy::CheckpointV1 {
        interval_us:25_000,max_cut_intents:8,max_pending_perps:8,max_windows:32,
    });
    let anchor=g.electorate.anchor();
    let mut router=create_with_gate(&path,g);
    apply(&mut router,batch(vec![mark(1,T0,PRICE)]));
    let base=router.tip().unwrap();
    let mut chain=Vec::<FastStep>::new();
    let mut native_prefixes=Vec::<Proposal>::new();
    let mut voters=Vec::<(u8,DurableSigner)>::new();
    let mut latest=None;
    let start=std::time::Instant::now();
    let mut step_us=Vec::new();
    for i in 0..count {
        let t0=std::time::Instant::now();
        let now=T0+200_000+25_000*i as u64;
        let (n,action,side)=if i.is_multiple_of(2) {(1,Action::Post,OrderSide::Short)}
                            else {(2,Action::Take,OrderSide::Long)};
        let auth=AuthenticatedCommand::new(RouterEvent::Submit {
            intent:intent(n,(i/2+1) as u64,action,side,1000),entitlement:None,now,
        });
        let candidates=vec![ingress_candidate(&auth,i as u64+1,now-20)];
        let window=if let Some(previous)=latest.as_ref() {
            let previous:&shz_dex::routing::char::fast::FastPreview=previous;
            router.char_plan_window_after(&previous.prefix,anchor,now,candidates).unwrap()
        } else {
            router.char_plan_window(now,candidates).unwrap()
        };
        let p=preview_next(&router,anchor,&chain,window.clone()).unwrap();
        if i==0 {
            for n in 21..=24u8 {
                let identity=SignerIdentity {
                    network:p.electorate.network(),venue:p.electorate.venue(),
                    domain:p.electorate.domain(),namespace:[n+50;32],
                    operator_anchor:[n;32],operator_key:pk(n),
                };
                let signer=DurableSigner::create(&t.path(&format!("scale-{n}.wal")),identity).unwrap();
                voters.push((n,signer));
            }
        }
        let digest=p.fast.digest().unwrap();
        let certificate=Certificate::new(digest,voters.iter_mut().map(|(n,s)|
            s.sign(&p.fast,digest,&[*n;32]).unwrap()).collect());
        native_prefixes.push(p.native.clone());
        chain.push(FastStep{window,proposal:p.fast.clone(),certificate});
        latest=Some(p);
        assert_eq!(router.tip().unwrap(),base);
        step_us.push(t0.elapsed().as_micros());
    }
    let p=latest.unwrap();
    assert_eq!(router.router().unwrap().fill_count(),0);
    assert!(router.char_authorized_effects().unwrap().is_empty());
    assert!(verify_prefix(&router,anchor,&chain).unwrap().is_some());
    check_checkpoint(&router,anchor,&chain,&p.native,&p.prefix).unwrap();
    let total_us=start.elapsed().as_micros();
    if let Some(path)=std::env::var_os("SHZ_FAST_FOLD_SCALE_FIXTURE") {
        let path=PathBuf::from(path);
        let fixture=json!({"schema":"shz-char-fast-fold-fixture/v1","electorate":p.electorate,
            "native_prefixes":native_prefixes,"steps":chain});
        fs::write(&path,serde_json::to_vec_pretty(&fixture).unwrap()).unwrap();
        fs::write(path.with_extension("checkpoint.hex"),hex::encode(p.native.digest().unwrap())).unwrap();
    }
    apply(&mut router,p.prefix.clone());
    assert_eq!(router.router().unwrap().fill_count(),count/2);
    let pin=router.tip().unwrap();
    let state=snapshot(&router);
    drop(router);
    let router=reopen(&path,Some(pin)).unwrap();
    assert_eq!(snapshot(&router),state);
    println!("{}",json!({"case":"fast_checkpoint_scaled_signed_fixture","windows":count,
        "signatures":4*count,"fills":count/2,"preview_total_us":total_us,
        "step_preview_and_durable_votes_us":step_us,
        "scope":"local debug build, cumulative replay and four sequential durable application signers; excludes native consensus"}));
}
