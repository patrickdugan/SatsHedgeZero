//! A local operator service. Native mode is the default; the mock path requires
//! both an explicit Cargo feature and an explicit invocation flag.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shz_char::ingress::{EligibilityCut, IngressCandidate, IngressPolicy, intent_digest};
use shz_char::native::{CookieRpcTransport, NativeCharBackend, UPSTREAM_REVISION};
use shz_char::signer::{DurableSigner, SignerIdentity, SignerTip};
use shz_char::{Certificate, CommandBatch, Hash, Proposal};
use shz_dex::routing::char::{
    AuthenticatedCommand, EffectRecord, EvidenceMode, GateConfig, IngressSubmission, LaneRec,
    RouterEvent,
};
use shz_dex::routing::char::archive::{Prefetch, store_payload};
use shz_dex::routing::durable::{ChannelAck, Disposition, FeeRecipients, JournalTip, Lane};
use shz_dex::routing::tiered::{ExecutionPolicy, RevenuePolicy, TariffSchedule, TieredConfig};
use shz_dex::routing::tiered_durable::DurableTieredRouter;
use shz_dex::routing::{Allocation, Registry, Scope};
use shz_dlc::BtcOutPoint;
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(feature = "mock-regtest")]
mod demo;

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
type Result<T> = std::result::Result<T, String>;
type Native = NativeCharBackend<CookieRpcTransport>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    pub scope: Scope,
    pub router: u32,
    pub entitlement_key: Hash,
    pub tariff: TariffSchedule,
    pub execution: ExecutionPolicy,
    pub revenue: RevenuePolicy,
}
impl RouterConfig {
    fn runtime(&self) -> TieredConfig {
        TieredConfig {
            scope: self.scope,
            router: self.router,
            entitlement_key: self.entitlement_key,
            tariff: self.tariff,
            execution: self.execution,
            revenue: self.revenue,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    pub authority: Hash,
    pub allocations: Vec<Allocation>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientsConfig {
    pub oracle: Hash,
    pub router: Hash,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeConfig {
    pub address: SocketAddr,
    pub cookie_file: PathBuf,
    pub domain_preimage_hex: String,
    pub timeout_ms: u64,
    /// Optional bounded JSON-RPC read batching; default preserves serial RPC.
    #[serde(default)]
    pub batch_rpc_reads: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    pub identity: SignerIdentity,
    pub secret_file: PathBuf,
    pub journal: PathBuf,
    /// Read from independent storage on every process start.
    pub minimum_tip_file: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub registry: RegistryConfig,
    pub router: RouterConfig,
    pub lanes: Vec<LaneRec>,
    pub fee_recipients: RecipientsConfig,
    pub gate: GateConfig,
    pub native: Option<NativeConfig>,
    pub signer: Option<SignerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveConfig>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveConfig {
    pub replicas: Vec<PathBuf>,
    pub max_entries: usize,
    pub max_bytes: usize,
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    id: u64,
    #[serde(flatten)]
    command: Action,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Status {},
    EncodeCommand {
        command: AuthenticatedCommand,
        logical_time_us: u64,
    },
    IngressPayload {
        command: AuthenticatedCommand,
    },
    IngressCut {
        candidates: Vec<IngressCandidate>,
        cutoff_us: u64,
    },
    IngressCommand {
        payload: Vec<u8>,
        logical_time_us: u64,
    },
    PlanWindow {
        candidates: Vec<IngressCandidate>,
        cutoff_us: u64,
    },
    ArchivePayload {
        proposal: Proposal,
        commands: CommandBatch,
    },
    Prefetch {
        pin: Hash,
        proposal: Proposal,
    },
    TakePrefetch {
        pin: Hash,
    },
    PendingIngress {},
    Propose {
        commands: CommandBatch,
        window: [u64; 2],
    },
    Vote {
        proposal: Proposal,
        commands: CommandBatch,
    },
    Apply {
        proposal: Proposal,
        commands: CommandBatch,
        certificate: Certificate,
    },
    Publish {
        proposal: Proposal,
        commands: CommandBatch,
    },
    NativeStatus {},
    RequestAttestation {},
    ScheduleDomain {
        info: String,
    },
    Poll {
        start: u64,
        end: u64,
    },
    Freeze {
        reason: String,
    },
    Effects {},
    AuthorizedEffects {},
    Account {
        channel: BtcOutPoint,
    },
    Batch {
        sequence: u64,
    },
    AckMessage {
        sequence: u64,
        disposition: Disposition,
        ack: ChannelAck,
    },
    EffectTemplate {
        sequence: u64,
        channel: BtcOutPoint,
    },
    ClaimEffect {
        effect: EffectRecord,
    },
    CompleteEffect {
        effect_id: Hash,
        receipt: Hash,
    },
}

struct ActiveSigner {
    signer: DurableSigner,
    secret_file: PathBuf,
}
struct Service {
    router: DurableTieredRouter,
    native: Option<Native>,
    signer: Option<ActiveSigner>,
    ingress_policy: Option<IngressPolicy>,
    archive: Option<(Vec<PathBuf>, Prefetch)>,
}

fn relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    }
}

fn bounded_file(path: &Path, bound: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .map_err(|_| "cannot open configured file")?
        .take((bound + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read configured file")?;
    if data.len() > bound {
        return Err("configured file exceeds size limit".into());
    }
    Ok(data)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&bounded_file(path, MAX_INPUT_BYTES)?)
        .map_err(|_| "configured JSON has an invalid schema".into())
}

fn read_secret(path: &Path) -> Result<Hash> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)
            .map_err(|_| "cannot inspect application key file")?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err("application key file must be private to its owner".into());
        }
    }
    let mut data = bounded_file(path, 128)?;
    let parsed = std::str::from_utf8(&data)
        .ok()
        .and_then(|value| hex::decode(value.trim()).ok())
        .and_then(|bytes| bytes.try_into().ok());
    data.fill(0);
    parsed.ok_or_else(|| "invalid application key file".into())
}

fn open_signer_journal(
    path: &Path,
    identity: SignerIdentity,
    minimum: Option<&Path>,
) -> Result<DurableSigner> {
    if path.try_exists().map_err(|_| "cannot inspect signer WAL")? {
        let minimum =
            minimum.ok_or("existing signer WAL requires an independently pinned minimum tip")?;
        let tip: SignerTip = read_json(minimum)?;
        DurableSigner::open(path, identity, Some(tip)).map_err(|error| error.to_string())
    } else {
        if minimum.is_some() {
            return Err("missing signer WAL cannot satisfy a pre-existing minimum tip".into());
        }
        DurableSigner::create(path, identity).map_err(|error| error.to_string())
    }
}

impl Service {
    fn open(
        config_path: &Path,
        journal: &Path,
        minimum: Option<&Path>,
        mock: bool,
    ) -> Result<Self> {
        let config: Config = read_json(config_path)?;
        if config.version != 1 {
            return Err("unsupported configuration version".into());
        }
        config.gate.validate()?;
        if mock {
            #[cfg(not(feature = "mock-regtest"))]
            return Err("--mock-regtest requires the mock-regtest Cargo feature".into());
            #[cfg(feature = "mock-regtest")]
            if config.gate.mode != EvidenceMode::MockRegtest {
                return Err("mock invocation requires a mock_regtest gate".into());
            }
        } else if config.gate.mode != EvidenceMode::Native {
            return Err("native invocation requires a native gate".into());
        }
        let base = config_path.parent().unwrap_or(Path::new("."));
        let archive = config.archive.as_ref().map(|settings| {
            if settings.replicas.is_empty() || settings.replicas.len() > 8 {
                return Err("one to eight archive replica directories are required".to_string());
            }
            let replicas = settings.replicas.iter().map(|p| relative(base, p)).collect();
            let queue = Prefetch::new(settings.max_entries, settings.max_bytes)?;
            Ok((replicas, queue))
        }).transpose()?;
        let native = if mock {
            None
        } else {
            let settings = config
                .native
                .as_ref()
                .ok_or("native settings are required")?;
            if settings.domain_preimage_hex.len() > 512 {
                return Err("domain preimage exceeds bounds".into());
            }
            let domain = hex::decode(&settings.domain_preimage_hex)
                .map_err(|_| "invalid domain preimage hex")?;
            let transport = CookieRpcTransport::new(
                settings.address,
                relative(base, &settings.cookie_file),
                Duration::from_millis(settings.timeout_ms),
            )
            .map_err(|error| error.to_string())?
            .with_read_batching(settings.batch_rpc_reads);
            let mut backend =
                NativeCharBackend::new(transport, domain).map_err(|error| error.to_string())?;
            if backend.domain().hash != config.gate.electorate.domain() {
                return Err("native domain differs from pinned electorate".into());
            }
            if config.gate.certified_window.is_some() && !journal.exists() {
                backend.check_regtest().map_err(|error| error.to_string())?;
                let info = backend.get_domain_info().map_err(|error| error.to_string())?;
                if info.get("next_ballot").and_then(Value::as_u64) != Some(0) {
                    return Err("new certified-window WAL requires an unused native domain".into());
                }
            }
            Some(backend)
        };
        let registry = Registry::new(
            config.router.scope,
            config.registry.authority,
            config.registry.allocations.clone(),
        )
        .map_err(|error| format!("invalid registry: {error:?}"))?;
        let lanes = config
            .lanes
            .iter()
            .map(|lane| Lane {
                channel: lane.channel.clone(),
                peer: lane.peer,
                monitor: lane.monitor,
                initial: lane.initial,
            })
            .collect();
        let recipients = FeeRecipients {
            oracle: config.fee_recipients.oracle,
            router: config.fee_recipients.router,
        };
        let mut router = if journal.exists() {
            let minimum = minimum
                .ok_or("existing router WAL requires --minimum-tip from independent storage")?;
            let tip: JournalTip = read_json(minimum)?;
            DurableTieredRouter::open(
                journal,
                &registry,
                config.router.runtime(),
                lanes,
                recipients,
                Some(tip),
            )
            .map_err(|error| error.to_string())?
        } else {
            if minimum.is_some() {
                return Err("a new router WAL cannot satisfy a pre-existing minimum tip".into());
            }
            DurableTieredRouter::create(
                journal,
                &registry,
                config.router.runtime(),
                lanes,
                recipients,
            )
            .map_err(|error| error.to_string())?
        };
        router
            .enable_char(config.gate.clone())
            .map_err(|error| error.to_string())?;
        let signer = match &config.signer {
            None => None,
            Some(settings) => {
                let identity = &settings.identity;
                let electorate = &config.gate.electorate;
                let member = electorate
                    .member(&identity.operator_anchor)
                    .ok_or("signer anchor absent from electorate")?;
                if identity.network != electorate.network()
                    || identity.venue != electorate.venue()
                    || identity.domain != electorate.domain()
                    || identity.operator_key != member.operator
                {
                    return Err("signer identity differs from pinned electorate".into());
                }
                let secret_file = relative(base, &settings.secret_file);
                let mut secret = read_secret(&secret_file)?;
                let matches =
                    shz_dlc::pubkey_x_from_secret(&secret).ok() == Some(identity.operator_key);
                secret.fill(0);
                if !matches {
                    return Err("application key differs from signer identity".into());
                }
                let path = relative(base, &settings.journal);
                let minimum = settings
                    .minimum_tip_file
                    .as_ref()
                    .map(|path| relative(base, path));
                let signer = open_signer_journal(&path, identity.clone(), minimum.as_deref())?;
                Some(ActiveSigner {
                    signer,
                    secret_file,
                })
            }
        };
        Ok(Self {
            router,
            native,
            signer,
            ingress_policy: config.gate.ingress_policy.clone(),
            archive,
        })
    }

    fn native(&mut self) -> Result<&mut Native> {
        self.native
            .as_mut()
            .ok_or_else(|| "native action unavailable in mock mode".into())
    }

    fn propose(&mut self, commands: &CommandBatch, window: (u64, u64)) -> Result<Proposal> {
        match self.native.as_mut() {
            None => self
                .router
                .char_propose(commands, window)
                .map_err(|error| error.to_string()),
            Some(backend) => {
                self.router
                    .char_check_native_history(backend)
                    .map_err(|error| error.to_string())?;
                self.router
                    .char_check_native_cursor(backend)
                    .map_err(|error| error.to_string())?;
                let anchor = backend
                    .current_anchor()
                    .map_err(|error| error.to_string())?;
                let electorate = self
                    .router
                    .char_electorate_at(anchor)
                    .map_err(|error| error.to_string())?;
                backend
                    .verify_electorate(&electorate)
                    .map_err(|error| error.to_string())?;
                self.router
                    .char_propose_at(commands, window, anchor)
                    .map_err(|error| error.to_string())
            }
        }
    }

    fn replay_proposal(&mut self, proposal: &Proposal, commands: &CommandBatch) -> Result<Hash> {
        if let Some(backend) = self.native.as_mut() {
            self.router
                .char_check_native_history(backend)
                .map_err(|error| error.to_string())?;
            self.router
                .char_check_native_cursor(backend)
                .map_err(|error| error.to_string())?;
            let electorate = self
                .router
                .char_electorate_at(proposal.context.anchor)
                .map_err(|error| error.to_string())?;
            backend
                .verify_electorate(&electorate)
                .map_err(|error| error.to_string())?;
        }
        let expected = self
            .router
            .char_propose_at(
                commands,
                (proposal.window_start_us, proposal.window_end_us),
                proposal.context.anchor,
            )
            .map_err(|error| error.to_string())?;
        if expected != *proposal {
            return Err("proposal differs from local deterministic replay".into());
        }
        proposal.digest().map_err(|error| error.to_string())
    }

    fn handle(&mut self, action: Action) -> Result<Value> {
        match action {
            Action::Status {} => Ok(
                json!({"gate":self.router.char_status().map_err(|e| e.to_string())?,
                "journal_tip":self.router.tip().map_err(|e| e.to_string())?, "config_hash":self.router.config_hash(),
                "ordering_config_hash":self.router.char_config_hash().map_err(|e|e.to_string())?,
                "upstream_revision":UPSTREAM_REVISION,
                "signer_tip":self.signer.as_ref().map(|s| s.signer.tip()).transpose().map_err(|e| e.to_string())?}),
            ),
            Action::EncodeCommand {
                command,
                logical_time_us,
            } => Ok(json!({"command":command.command(logical_time_us)?})),
            Action::IngressPayload { command } => {
                let payload = command
                    .ingress_payload()?
                    .ok_or("command carries no ingress submission")?;
                let digest = intent_digest(&payload).map_err(|e| e.to_string())?;
                Ok(json!({"payload":payload,"intent":digest}))
            }
            Action::IngressCut {
                candidates,
                cutoff_us,
            } => {
                let policy = self
                    .ingress_policy
                    .as_ref()
                    .ok_or("ingress policy is inactive")?;
                let cut = EligibilityCut::build(policy, cutoff_us, &candidates)
                    .map_err(|e| e.to_string())?;
                let command = AuthenticatedCommand::new(RouterEvent::AdmitIngressCut {
                    cut: cut.clone(),
                    candidates,
                })
                .command(cutoff_us)?;
                Ok(json!({"cut":cut,"command":command}))
            }
            Action::IngressCommand {
                payload,
                logical_time_us,
            } => {
                let event = IngressSubmission::decode(&payload)?.into_event(logical_time_us);
                Ok(json!({"command":AuthenticatedCommand::new(event).command(logical_time_us)?}))
            }
            Action::PendingIngress {} => {
                Ok(json!({"pending":self.router.char_pending_ingress().map_err(|e|e.to_string())?}))
            }
            Action::PlanWindow { candidates, cutoff_us } => Ok(json!(
                self.router.char_plan_window(cutoff_us, candidates).map_err(|e| e.to_string())?
            )),
            Action::ArchivePayload { proposal, commands } => {
                let (replicas, _) = self.archive.as_ref().ok_or("archive is inactive")?;
                for replica in replicas {
                    store_payload(replica, &proposal, &commands)?;
                }
                Ok(json!({"availability_root":proposal.availability_root, "replicas":replicas.len()}))
            }
            Action::Prefetch { pin, proposal } => {
                let (replicas, queue) = self.archive.as_mut().ok_or("archive is inactive")?;
                let dirs: Vec<_> = replicas.iter().map(PathBuf::as_path).collect();
                queue.fetch(pin, proposal, &dirs)?;
                Ok(json!({"pin":pin}))
            }
            Action::TakePrefetch { pin } => {
                let (_, queue) = self.archive.as_mut().ok_or("archive is inactive")?;
                let (proposal, commands) = queue.take_ready(&self.router, &pin)?;
                Ok(json!({"proposal":proposal,"commands":commands}))
            }
            Action::Propose { commands, window } => {
                let proposal = self.propose(&commands, (window[0], window[1]))?;
                Ok(
                    json!({"digest":proposal.digest().map_err(|e| e.to_string())?, "proposal":proposal}),
                )
            }
            Action::Vote { proposal, commands } => {
                let digest = self.replay_proposal(&proposal, &commands)?;
                let active = self
                    .signer
                    .as_mut()
                    .ok_or("application signer is not configured")?;
                let mut secret = read_secret(&active.secret_file)?;
                let vote = active
                    .signer
                    .sign(&proposal, digest, &secret)
                    .map_err(|error| error.to_string());
                secret.fill(0);
                Ok(
                    json!({"vote":vote?, "signer_tip":active.signer.tip().map_err(|e| e.to_string())?}),
                )
            }
            Action::Apply {
                proposal,
                commands,
                certificate,
            } => {
                let receipt = if let Some(backend) = self.native.as_mut() {
                    self.router
                        .char_apply_native(backend, proposal, commands, certificate)
                        .map_err(|error| error.to_string())?
                } else {
                    #[cfg(feature = "mock-regtest")]
                    {
                        self.router
                            .char_apply_mock(proposal, commands, certificate)
                            .map_err(|error| error.to_string())?
                    }
                    #[cfg(not(feature = "mock-regtest"))]
                    {
                        return Err("mock path was excluded at compilation".into());
                    }
                };
                Ok(
                    json!({"receipt":receipt, "journal_tip":self.router.tip().map_err(|e| e.to_string())?}),
                )
            }
            Action::Publish { proposal, commands } => {
                let digest = self.replay_proposal(&proposal, &commands)?;
                let ballot = proposal.context.ballot;
                let published = self
                    .native()?
                    .publish_expected(ballot, digest)
                    .map_err(|error| error.to_string())?;
                if published {
                    self.native()?
                        .request_attestation()
                        .map_err(|error| error.to_string())?;
                }
                Ok(
                    json!({"published":published,"ballot":ballot,"digest":digest,"provisional":true,"attestation_requested":published}),
                )
            }
            Action::RequestAttestation {} => {
                self.native()?
                    .request_attestation()
                    .map_err(|error| error.to_string())?;
                Ok(json!({"requested":true}))
            }
            Action::NativeStatus {} => {
                self.native()?
                    .check_regtest()
                    .map_err(|error| error.to_string())?;
                Ok(
                    json!({"domain":self.native()?.get_domain_info().map_err(|error| error.to_string())?}),
                )
            }
            Action::ScheduleDomain { info } => Ok(
                json!({"scheduled":self.native()?.schedule_domain(&info).map_err(|error| error.to_string())?}),
            ),
            Action::Poll { start, end } => {
                self.native()?
                    .check_regtest()
                    .map_err(|error| error.to_string())?;
                Ok(
                    json!({"resolutions":self.native()?.resolutions(start,end).map_err(|error| error.to_string())?}),
                )
            }
            Action::Freeze { reason } => {
                self.router
                    .char_freeze(&reason)
                    .map_err(|error| error.to_string())?;
                Ok(
                    json!({"gate":self.router.char_status().map_err(|e| e.to_string())?,"journal_tip":self.router.tip().map_err(|e| e.to_string())?}),
                )
            }
            Action::Effects {} => {
                Ok(json!({"effects":self.router.char_effects().map_err(|e| e.to_string())?}))
            }
            Action::AuthorizedEffects {} => Ok(
                json!({"effects":self.router.char_authorized_effects().map_err(|e| e.to_string())?}),
            ),
            Action::Account { channel } => {
                let balance=self.router.balance(&channel).map_err(|e|e.to_string())?.map(|b|json!({
                    "cap":b.cap,"free":b.free,"resting":b.resting,"pending":b.pending,"committed":b.committed,
                    "paid_fees":b.paid_fees,"realized_pnl":b.realized_pnl,"conserved":b.conserved()}));
                Ok(
                    json!({"balance":balance,"head":self.router.head(&channel).map_err(|e|e.to_string())?}),
                )
            }
            Action::Batch { sequence } => {
                let batch=self.router.batch(sequence).map_err(|e|e.to_string())?.map(|(batch,phase)|json!({
                    "sequence":batch.sequence(),"digest":batch.digest(),"phase":format!("{phase:?}"),
                    "scope":batch.scope(),"router":batch.router(),"window":batch.window(),"previous":batch.previous(),
                    "leg_count":batch.legs().len(),"oracle_due_sats":batch.oracle_due_sats(),"router_due_sats":batch.router_due_sats(),
                    "accounts":batch.accounts().iter().map(|a|json!({"channel":a.channel,"owner":a.owner,
                        "margin_sats":a.margin_sats,"fee_sats":a.fee_sats,"approval_message":batch.approval_message(&a.channel)})).collect::<Vec<_>>()}));
                Ok(
                    json!({"batch":batch,"acknowledgement":self.router.acknowledgement(sequence).map_err(|e|e.to_string())?,
                    "clearing":self.router.clearing(sequence).map_err(|e|e.to_string())?}),
                )
            }
            Action::AckMessage {
                sequence,
                disposition,
                ack,
            } => Ok(
                json!({"message":self.router.ack_message(sequence,disposition,&ack).map_err(|e|e.to_string())?}),
            ),
            Action::EffectTemplate { sequence, channel } => Ok(
                json!({"effect":self.router.char_effect_template(sequence,channel).map_err(|e| e.to_string())?}),
            ),
            Action::ClaimEffect { effect } => {
                let newly_claimed = if let Some(backend) = self.native.as_mut() {
                    self.router
                        .char_claim_effect_native(backend, effect)
                        .map_err(|error| error.to_string())?
                } else {
                    #[cfg(feature = "mock-regtest")]
                    {
                        self.router
                            .char_claim_effect_mock(effect)
                            .map_err(|error| error.to_string())?
                    }
                    #[cfg(not(feature = "mock-regtest"))]
                    {
                        return Err("mock path was excluded at compilation".into());
                    }
                };
                Ok(
                    json!({"newly_claimed":newly_claimed,"action":if newly_claimed {"claimed_before_external_effect"} else {"reconcile_existing_effect"},
                    "journal_tip":self.router.tip().map_err(|e| e.to_string())?}),
                )
            }
            Action::CompleteEffect { effect_id, receipt } => {
                self.router
                    .char_complete_effect(effect_id, receipt)
                    .map_err(|error| error.to_string())?;
                Ok(
                    json!({"recorded":true,"journal_tip":self.router.tip().map_err(|e| e.to_string())?}),
                )
            }
        }
    }
}

fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    (&mut *reader)
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)
        .map_err(|_| "cannot read request")?;
    if line.len() > MAX_INPUT_BYTES {
        return Err("request line exceeds size limit".into());
    }
    if line.is_empty() {
        Ok(None)
    } else {
        Ok(Some(line))
    }
}

fn write_response<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(|_| "cannot encode response")?;
    writer
        .write_all(b"\n")
        .map_err(|_| "cannot write response")?;
    writer.flush().map_err(|_| "cannot flush response".into())
}

fn serve(service: &mut Service) -> Result<()> {
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = io::BufWriter::new(io::stdout().lock());
    while let Some(line) = bounded_line(&mut input)? {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let request = match serde_json::from_slice::<Request>(&line) {
            Ok(value) => value,
            Err(_) => {
                write_response(
                    &mut output,
                    &json!({"id":null,"ok":false,"error":{"code":"invalid_request","message":"request has an invalid schema"}}),
                )?;
                continue;
            }
        };
        let response = match service.handle(request.command) {
            Ok(value) => json!({"id":request.id,"ok":true,"result":value}),
            Err(message) => {
                json!({"id":request.id,"ok":false,"error":{"code":"rejected","message":message}})
            }
        };
        write_response(&mut output, &response)?;
    }
    Ok(())
}

fn usage() -> &'static str {
    "shz-char-router --config FILE --journal FILE [--minimum-tip FILE] [--mock-regtest]\n\
Reads bounded JSON requests from stdin, one per line. Native mode requires a private-regtest Char node.\n\
With cargo feature mock-regtest: --make-regtest-demo DIRECTORY writes deterministic public demo keys and configs."
}

fn run() -> Result<()> {
    let mut config = None;
    let mut journal = None;
    let mut minimum = None;
    let mut mock = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", usage());
                return Ok(());
            }
            "--config" => {
                if config.is_some() {
                    return Err("duplicate --config".into());
                }
                config = Some(PathBuf::from(args.next().ok_or("missing config path")?));
            }
            "--journal" => {
                if journal.is_some() {
                    return Err("duplicate --journal".into());
                }
                journal = Some(PathBuf::from(args.next().ok_or("missing journal path")?));
            }
            "--minimum-tip" => {
                if minimum.is_some() {
                    return Err("duplicate --minimum-tip".into());
                }
                minimum = Some(PathBuf::from(
                    args.next().ok_or("missing minimum-tip path")?,
                ));
            }
            "--mock-regtest" => {
                if mock {
                    return Err("duplicate --mock-regtest".into());
                }
                mock = true;
            }
            "--make-regtest-demo" => {
                #[cfg(feature = "mock-regtest")]
                {
                    let target = PathBuf::from(args.next().ok_or("missing demo directory")?);
                    if args.next().is_some()
                        || config.is_some()
                        || journal.is_some()
                        || minimum.is_some()
                        || mock
                    {
                        return Err("--make-regtest-demo is a standalone command".into());
                    }
                    demo::write(&target)?;
                    println!(
                        "{}",
                        json!({"created":target,"mode":"mock_regtest","public_demo_keys":true})
                    );
                    return Ok(());
                }
                #[cfg(not(feature = "mock-regtest"))]
                return Err("demo generator requires the mock-regtest Cargo feature".into());
            }
            _ => return Err("unknown command-line argument".into()),
        }
    }
    let config = config.ok_or("--config is required")?;
    let journal = journal.ok_or("--journal is required")?;
    let mut service = Service::open(&config, &journal, minimum.as_deref(), mock)?;
    serve(&mut service)
}

fn main() {
    if let Err(error) = run() {
        eprintln!("shz-char-router: {error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_request_schema() {
        assert!(serde_json::from_str::<Request>(r#"{"id":4,"action":"status"}"#).is_ok());
        assert!(
            serde_json::from_str::<Request>(r#"{"id":4,"action":"status","secret":"unexpected"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"action":"apply","proposal":{}}"#).is_err());
        assert!(
            serde_json::from_str::<Request>(r#"{"action":"arbitrary_rpc","method":"stop"}"#)
                .is_err()
        );
    }
    #[test]
    fn input_is_bounded_before_json_allocation() {
        let mut valid = io::Cursor::new(b"{\"action\":\"status\"}\n".to_vec());
        assert!(bounded_line(&mut valid).unwrap().is_some());
        assert!(bounded_line(&mut valid).unwrap().is_none());
        let mut oversized = io::Cursor::new(vec![b'x'; MAX_INPUT_BYTES + 1]);
        assert!(bounded_line(&mut oversized).is_err());
    }
    #[test]
    fn missing_signer_journal_cannot_reset_an_independent_pin() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let folder = std::env::temp_dir().join(format!(
            "shz-char-signing-pin-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&folder).unwrap();
        let journal = folder.join("signer.wal");
        let minimum = folder.join("minimum.json");
        let identity = SignerIdentity {
            network: [1; 32],
            venue: [2; 32],
            domain: [3; 32],
            namespace: [4; 32],
            operator_anchor: [5; 32],
            operator_key: shz_dlc::pubkey_x_from_secret(&[20; 32]).unwrap(),
        };
        assert!(open_signer_journal(&journal, identity.clone(), Some(&minimum)).is_err());
        assert!(!journal.exists());
        let signer = open_signer_journal(&journal, identity.clone(), None).unwrap();
        fs::write(
            &minimum,
            serde_json::to_vec(&signer.tip().unwrap()).unwrap(),
        )
        .unwrap();
        drop(signer);
        fs::remove_file(&journal).unwrap();
        assert!(open_signer_journal(&journal, identity, Some(&minimum)).is_err());
        assert!(!journal.exists());
        fs::remove_dir_all(folder).unwrap();
    }
}
