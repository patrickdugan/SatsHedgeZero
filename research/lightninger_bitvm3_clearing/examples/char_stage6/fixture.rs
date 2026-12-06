//! Signed orders and live native acceptance on the same chain as the collateral.
use serde_json::{json, Value};
use shz_char::{
    ingress::{intent_digest, Gateway, IngressCandidate, IngressPolicy, IngressReceipt},
    native::{parse_hash, CookieRpcTransport, NativeCharBackend, NativeResolution},
    ApplicationVote, Certificate, CommandBatch, Electorate, StakeMember,
};
use shz_dex::{
    routing::{
        char::{
            AuthenticatedCommand, CertifiedWindowPolicy, EffectRecord, EvidenceMode, GateConfig,
            RouterEvent,
        },
        durable::{AckBundle, ChannelAck, Disposition, FeeRecipients, Head, JournalTip, Lane},
        public,
        tiered::{
            Arm, ExecutionPolicy, FeedTier, IntentV6, MarkView, RevenuePolicy, TariffSchedule,
            TieredConfig,
        },
        tiered_durable::DurableTieredRouter,
        Action, Allocation, BatchApproval, Policy, Registry, Share,
    },
    OrderSide,
};
use shz_dlc::{bip340_sign, tagged_hash, Bip340Signature, BtcOutPoint};
use shz_mnr05_bitvm3_ln_dlc::core_regtest::IsolatedCoreNode;
use shz_utxoref::mnr02::Mnr02TaprootTree;
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub const CAP: u64 = 8_000_000;
const AUTH: [u8; 32] = [77; 32];
const ORACLE: [u8; 32] = [60; 32];
const EMPTY: Bip340Signature = Bip340Signature {
    r_x: [0; 32],
    s: [0; 32],
};
pub type Backend = NativeCharBackend<CookieRpcTransport>;
pub type Lab<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone)]
pub struct Seat {
    pub channel: BtcOutPoint,
    pub keys: [[u8; 32]; 3],
    pub tree: Mnr02TaprootTree,
}

pub struct Fixture {
    pub seats: [Seat; 2],
    pub router: DurableTieredRouter,
    pub backend: Backend,
    registry: Registry,
    config: TieredConfig,
    lanes: Vec<Lane>,
    recipients: FeeRecipients,
    ingress: IngressPolicy,
    anchors: Vec<[u8; 32]>,
    pub events: Vec<Value>,
}

impl Fixture {
    pub fn new(node: &IsolatedCoreNode, address: &str, wal: &Path) -> Lab<Self> {
        let (rpc, cookie) = node.cookie_transport()?;
        let transport = CookieRpcTransport::new(rpc, cookie, Duration::from_secs(15))?;
        let mut backend =
            NativeCharBackend::new(transport, b"SHZ-CHAR-02/private/stage6/v1".to_vec())?;
        let network = backend.check_regtest()?;
        let mut seats = Vec::new();
        for n in [1u8, 2] {
            let keys = [[n; 32], [n + 70; 32], [n + 90; 32]];
            let [owner, peer, monitor] = keys.map(|key| public(&key));
            let tree = Mnr02TaprootTree::build(owner, peer, monitor, 180, 6, 144)?;
            let (txid, vout) = node.fund_p2tr_script(&tree.script_pubkey, CAP);
            seats.push(Seat {
                channel: BtcOutPoint {
                    txid: parse_hash(&txid)?,
                    vout,
                },
                keys,
                tree,
            });
        }
        let seats: [Seat; 2] = seats.try_into().map_err(|_| "seat count")?;
        let mut anchors = Vec::new();
        for _ in 0..5 {
            let bond = node.cli_json(&["walletcreatetaprootoutputforcharbond"])?;
            let txid = bond["txid"].as_str().ok_or("bond txid")?;
            node.cli_json(&["fundcharstake", txid, "0.1"])?;
            anchors.push(parse_hash(txid)?);
        }
        node.mine_blocks(1, address);
        let height = node.height();
        let active = height.div_ceil(18) * 18 + 36;
        node.mine_blocks(active - height, address);
        let anchor = backend.current_anchor()?;
        let venue = tagged_hash(b"SHZ/CHAR/REGTEST/VENUE", b"bounded BTC settlement");
        let electorate = Electorate::new(
            network,
            venue,
            backend.domain().hash,
            anchor,
            anchors
                .iter()
                .enumerate()
                .map(|(i, a)| StakeMember {
                    anchor: *a,
                    operator: public(&[21 + i as u8; 32]),
                    weight: 10_000_000,
                })
                .collect(),
        )?;
        let deadline = Instant::now() + Duration::from_secs(40);
        while let Err(error) = backend.verify_electorate(&electorate) {
            if Instant::now() >= deadline {
                return Err(error.into());
            }
            thread::sleep(Duration::from_millis(250));
        }
        let scope = Policy {
            network,
            epoch: 1,
            relay_keys: [public(&[51; 32]), public(&[52; 32])],
        }
        .scope();
        let ingress = IngressPolicy {
            network,
            venue,
            required_receipts: 2,
            max_clock_skew_us: 5,
            gateways: [101, 102]
                .into_iter()
                .map(|n| Gateway {
                    key: public(&[n; 32]),
                    session: [n + 5; 32],
                })
                .collect(),
        };
        let config = TieredConfig {
            scope,
            router: 1,
            entitlement_key: public(&[61; 32]),
            tariff: TariffSchedule::default_candidate(),
            execution: ExecutionPolicy::defaults(Arm::FeedOnly),
            revenue: RevenuePolicy::default(),
        };
        let allocations = seats
            .iter()
            .map(|s| {
                Allocation::signed(
                    scope,
                    &s.keys[0],
                    &AUTH,
                    s.channel.clone(),
                    CAP,
                    vec![Share {
                        router: 1,
                        sats: CAP,
                    }],
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{e:?}"))?;
        let registry =
            Registry::new(scope, public(&AUTH), allocations).map_err(|e| format!("{e:?}"))?;
        let lanes: Vec<_> = seats
            .iter()
            .map(|s| Lane {
                channel: s.channel.clone(),
                peer: public(&s.keys[1]),
                monitor: public(&s.keys[2]),
                initial: Head {
                    revision: 0,
                    commitment: 10,
                    state: tagged_hash(b"SHZ/REGTEST/LANE", &s.channel.txid),
                },
            })
            .collect();
        let recipients = FeeRecipients {
            oracle: public(&[110; 32]),
            router: public(&[111; 32]),
        };
        let mut router =
            DurableTieredRouter::create(wal, &registry, config.clone(), lanes.clone(), recipients)?;
        router.enable_margin_release()?;
        router.enable_clearing(1_000_000)?;
        router.enable_char(GateConfig {
            electorate,
            mode: EvidenceMode::Native,
            first_ballot: 0,
            oracle_key: public(&ORACLE),
            min_confirmations: 1,
            max_clock_step_us: 20_000_000,
            ingress_policy: Some(ingress.clone()),
            certified_window: Some(CertifiedWindowPolicy::V1 {
                interval_us: 100_000,
                max_cut_intents: 4,
                max_pending_perps: 8,
            }),
        })?;
        if !backend.schedule_domain("SHZ-CHAR-02 private BTC settlement")? {
            return Err("failed to register private native domain".into());
        }
        Ok(Self {
            seats,
            router,
            backend,
            registry,
            config,
            lanes,
            recipients,
            ingress,
            anchors,
            events: Vec::new(),
        })
    }

    pub fn recover(self, wal: &Path, tip: JournalTip) -> Lab<(DurableTieredRouter, Backend)> {
        drop(self.router);
        let router = DurableTieredRouter::open(
            wal,
            &self.registry,
            self.config,
            self.lanes,
            self.recipients,
            Some(tip),
        )?;
        Ok((router, self.backend))
    }

    fn apply(&mut self, commands: CommandBatch) -> Lab<()> {
        let now = commands.commands[0].logical_time_us;
        let proposal = self.router.char_propose(&commands, (now, now + 1))?;
        let digest = proposal.digest()?;
        let votes = self
            .anchors
            .iter()
            .enumerate()
            .map(|(i, a)| ApplicationVote::sign(*a, &proposal, &[21 + i as u8; 32]))
            .collect::<Result<Vec<_>, _>>()?;
        let certificate = Certificate::new(digest, votes);
        if !self
            .backend
            .publish_expected(proposal.context.ballot, digest)?
        {
            return Err("native proposal not staged".into());
        }
        self.backend.request_attestation()?;
        let deadline = Instant::now() + Duration::from_secs(80);
        loop {
            let decision = self
                .backend
                .resolutions(proposal.context.ballot, proposal.context.ballot)?
                .pop();
            match decision {
                Some(NativeResolution::Decision(d)) if d.payload == digest => break,
                Some(NativeResolution::Unresolved { .. }) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(100));
                }
                _ => {
                    return Err(format!(
                        "native ballot {} failed to certify exact payload",
                        proposal.context.ballot
                    )
                    .into())
                }
            }
        }
        let receipt =
            self.router
                .char_apply_native(&mut self.backend, proposal, commands, certificate)?;
        eprintln!(
            "native ballot {}: {}",
            receipt.ballot,
            receipt
                .outcomes
                .iter()
                .map(|o| o.detail.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if receipt
            .outcomes
            .iter()
            .any(|o| !o.accepted || o.detail.contains("Rejected("))
        {
            return Err(format!("ordered command was rejected: {:?}", receipt.outcomes).into());
        }
        self.events
            .push(json!({"envelope":self.router.char_current_envelope()?, "receipt":receipt}));
        Ok(())
    }

    fn events(&mut self, time: u64, events: Vec<RouterEvent>) -> Lab<()> {
        let commands = events
            .into_iter()
            .map(|e| AuthenticatedCommand::new(e).command(time))
            .collect::<Result<Vec<_>, _>>()?;
        self.apply(CommandBatch::new(commands)?)
    }

    fn trade(&mut self, round: u64, price: u64, cutoff: u64) -> Lab<()> {
        let now = cutoff - 300_000;
        let mark =
            json!({"seq":round,"slot_us":now,"status":"VALID","median_e8":price * 100_000_000});
        let mark_digest = tagged_hash(b"SHZ/PUBLIC-RELAY-PACKET/V1", &serde_json::to_vec(&mark)?);
        let signed = AuthenticatedCommand {
            event: RouterEvent::Mark {
                mark: MarkView {
                    packet_digest: mark_digest,
                    seq: round,
                    price_e8: Some(price * 100_000_000),
                    boundary_us: now,
                    public_release_us: now,
                },
                now,
            },
            admin_signature: None,
            mark_packet: Some(json!({"body":mark, "digest":hex::encode(mark_digest),
                "signature":hex::encode(bip340_sign(&ORACLE, &mark_digest)?.to_bytes())})),
        };
        self.apply(CommandBatch::new(vec![signed.command(now)?])?)?;
        let mut candidates = Vec::new();
        for (i, seat) in self.seats.iter().enumerate() {
            let side = if (round == 1) == (i == 0) {
                OrderSide::Short
            } else {
                OrderSide::Long
            };
            let intent = IntentV6 {
                scope: self.config.scope,
                router: 1,
                channel: seat.channel.clone(),
                owner: [0; 32],
                sequence: round,
                expires_us: cutoff + 10_000_000,
                action: if i == 0 { Action::Post } else { Action::Take },
                side,
                tier: FeedTier::Standard,
                tariff_version: self.config.tariff.version,
                entitlement_digest: [0; 32],
                execution_policy: self.config.execution.id(),
                quantity: 1000,
                limit_usd: price,
                leverage_bps: 10_000,
                max_fee_ppm: 0,
                max_fee_sats: 0,
                max_mark_age_us: 1_000_000,
                early_window_opt_in: false,
                cancel_target: [0; 32],
                signature: EMPTY,
            }
            .signed(&seat.keys[0])
            .map_err(|e| format!("{e:?}"))?;
            let payload = AuthenticatedCommand::new(RouterEvent::Submit {
                intent,
                entitlement: None,
                now: cutoff,
            })
            .ingress_payload()?
            .ok_or("ingress payload missing")?;
            let id = intent_digest(&payload)?;
            let receipts = [101, 102]
                .into_iter()
                .map(|n| {
                    IngressReceipt::sign(
                        self.ingress.network,
                        self.ingress.venue,
                        [n + 5; 32],
                        (round - 1) * 2 + i as u64 + 1,
                        id,
                        cutoff - 10 + i as u64,
                        cutoff + 10_000_000,
                        &[n; 32],
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            candidates.push(IngressCandidate { payload, receipts });
        }
        self.apply(self.router.char_plan_window(cutoff, candidates)?)?;
        let end = cutoff + 100_000;
        self.apply(self.router.char_plan_window(end, Vec::new())?)?;
        self.events(end + 1, vec![RouterEvent::Seal])?;
        let (batch, _) = self
            .router
            .batch(round)?
            .ok_or_else(|| format!("no signed fill to seal in round {round}"))?;
        let approvals = self
            .seats
            .iter()
            .map(|s| -> Lab<_> {
                Ok(BatchApproval {
                    channel: s.channel.clone(),
                    signature: bip340_sign(
                        &s.keys[0],
                        &batch
                            .approval_message(&s.channel)
                            .ok_or("no approved lane")?,
                    )?,
                })
            })
            .collect::<Lab<Vec<_>>>()?;
        self.events(
            end + 2,
            vec![RouterEvent::Prepare {
                sequence: round,
                approvals,
            }],
        )
    }

    pub fn prepare_close(&mut self) -> Lab<[EffectRecord; 2]> {
        self.trade(1, 100_000, 1_000_000)?;
        let (batch, _) = self.router.batch(1)?.ok_or("missing open batch")?;
        let mut channels = Vec::new();
        for account in batch.accounts() {
            let seat = self
                .seats
                .iter()
                .find(|seat| seat.channel == account.channel)
                .ok_or("missing original custody lane")?;
            let previous = self.router.head(&seat.channel)?.ok_or("no head")?;
            let mut ack = ChannelAck {
                channel: seat.channel.clone(),
                previous,
                next: Head {
                    revision: 1,
                    commitment: 11,
                    state: tagged_hash(b"SHZ/REGTEST/NEXT-LANE", &seat.channel.txid),
                },
                evidence: tagged_hash(b"SHZ/REGTEST/OPEN-ACK", &seat.channel.txid),
                fee_evidence: [0; 32],
                signatures: [EMPTY; 3],
            };
            let message = self.router.ack_message(1, Disposition::Commit, &ack)?;
            for (key, sig) in seat.keys.iter().zip(&mut ack.signatures) {
                *sig = bip340_sign(key, &message)?;
            }
            channels.push(ack);
        }
        let bundle = AckBundle {
            sequence: 1,
            batch: batch.digest(),
            disposition: Disposition::Commit,
            channels,
        };
        self.events(1_100_003, vec![RouterEvent::Resolve { bundle }])?;
        self.trade(2, 125_000, 1_600_000)?;
        let mut effects = self
            .seats
            .iter()
            .map(|s| self.router.char_effect_template(2, s.channel.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        effects.sort_by_key(|e| (e.channel.txid, e.channel.vout));
        let effects: [EffectRecord; 2] = effects
            .try_into()
            .map_err(|_| "close requires two effects")?;
        if effects[0].amount_sats == 0 || effects[0].amount_sats + effects[1].amount_sats != 0 {
            return Err("fixture requires a nonzero, balanced real clearing net".into());
        }
        self.events(
            1_700_003,
            effects
                .iter()
                .cloned()
                .map(|effect| RouterEvent::AuthorizeSettlement { effect })
                .collect(),
        )?;
        Ok(effects)
    }
}
