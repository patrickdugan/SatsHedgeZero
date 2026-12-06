//! Opt-in Char ordering for the durable router.
//!
//! The application electorate and mark key are operator-pinned inputs. Certificates
//! use separate application keys. Native Char rolls are verified through a local
//! source-pinned full node; the pinned release has no application validation hook.
//! Every authoritative segment is replayed before the router appends one WAL frame.

use super::tiered_durable::Event;
use serde::{Deserialize, Serialize};
use shz_char::ingress::IngressPolicy;
use shz_char::{
    Certificate, Command, CommandBatch, Electorate, Hash, JournalCheckpoint, Proposal, ZERO,
};
use shz_dlc::{Bip340Signature, BtcOutPoint, bip340_sign, bip340_verify, tagged_hash};
use std::collections::{BTreeMap, BTreeSet};

#[path = "char_ingress.rs"]
mod ingress;
#[path = "char_parity.rs"]
pub mod parity;
#[path = "char_archive.rs"]
pub mod archive;
#[path = "char_fast.rs"]
pub mod fast;
#[path = "char_window.rs"]
pub(crate) mod window;
pub(crate) use ingress::IngressState;
pub use ingress::{IngressStatus, IngressSubmission, PendingIngress};
pub use window::CertifiedWindowPolicy;

pub use super::tiered_durable::{Event as RouterEvent, LaneRec};

pub const ROUTER_COMMAND_CODEC: u16 = 1;
/// Consumer transport budget, reserving half a WAL frame for native evidence.
pub const MAX_ROUTER_COMMAND_JSON_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn ensure_json_bound<T: Serialize>(value: &T, maximum: usize) -> Result<(), String> {
    struct Counter {
        count: usize,
        maximum: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.count = self
                .count
                .checked_add(bytes.len())
                .filter(|n| *n <= self.maximum)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Char JSON transport limit exceeded",
                    )
                })?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(&mut Counter { count: 0, maximum }, value).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMode {
    Native,
    MockRegtest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateConfig {
    pub electorate: Electorate,
    pub mode: EvidenceMode,
    pub first_ballot: u64,
    /// Independent oracle key. This is never inferred from a sequencer vote.
    pub oracle_key: Hash,
    /// Chain depth required before a native observation is accepted.
    pub min_confirmations: u64,
    /// Bounds each logical time step. The node also validates native chain ancestry.
    pub max_clock_step_us: u64,
    /// Optional gateway receipt policy. Its complete commitment is part of the
    /// ordering configuration; None preserves direct certified trader admission.
    #[serde(default)]
    pub ingress_policy: Option<IngressPolicy>,
    /// Mandatory closed-window execution for newly enrolled domains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_window: Option<CertifiedWindowPolicy>,
}

impl GateConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.electorate.validate().map_err(|e| e.to_string())?;
        if self
            .electorate
            .members()
            .iter()
            .any(|m| m.operator == self.oracle_key)
        {
            return Err("application and oracle keys must be independent".into());
        }
        shz_dlc::lift_x_even(&self.oracle_key).map_err(|_| "invalid oracle key")?;
        if self.min_confirmations == 0
            || self.max_clock_step_us == 0
            || self.max_clock_step_us > 60_000_000
        {
            return Err("invalid confirmation or logical clock bounds".into());
        }
        #[cfg(not(feature = "char-regtest"))]
        if self.mode == EvidenceMode::MockRegtest {
            return Err("mock mode requires char-regtest feature".into());
        }
        if let Some(policy) = &self.ingress_policy {
            policy.validate().map_err(|e| e.to_string())?;
            if policy.network != self.electorate.network()
                || policy.venue != self.electorate.venue()
            {
                return Err("ingress policy differs from pinned network or venue".into());
            }
        }
        if let Some(window) = self.certified_window {
            window.validate(self.max_clock_step_us)?;
            if self.first_ballot != 0 || self.ingress_policy.is_none() {
                return Err("certified windows require a fresh receipt-enabled domain".into());
            }
        }
        Ok(())
    }

    /// Canonical configuration commitment includes every gate field. Hashes of
    /// nested canonical policies preserve their full contents and key ordering.
    pub fn ordering_config_hash(&self, router_config: &Hash) -> Result<Hash, String> {
        self.validate()?;
        let electorate = self
            .electorate
            .canonical_bytes()
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        bytes.extend(router_config);
        let version = if self.certified_window.is_some() { 2u16 } else { 1 };
        bytes.extend(version.to_le_bytes());
        bytes.extend((electorate.len() as u32).to_le_bytes());
        bytes.extend(electorate);
        bytes.push(match self.mode {
            EvidenceMode::Native => 1,
            EvidenceMode::MockRegtest => 2,
        });
        bytes.extend(self.first_ballot.to_le_bytes());
        bytes.extend(self.oracle_key);
        bytes.extend(self.min_confirmations.to_le_bytes());
        bytes.extend(self.max_clock_step_us.to_le_bytes());
        match &self.ingress_policy {
            None => bytes.push(0),
            Some(policy) => {
                bytes.push(1);
                bytes.extend(policy.digest().map_err(|e| e.to_string())?);
            }
        }
        if let Some(window) = self.certified_window {
            window.encode(&mut bytes);
            Ok(tagged_hash(b"SHZ/CHAR/ORDERING-CONFIG/V2", &bytes))
        } else {
            Ok(tagged_hash(b"SHZ/CHAR/ORDERING-CONFIG/V1", &bytes))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedBatch {
    pub proposal: Proposal,
    pub commands: CommandBatch,
    pub certificate: Certificate,
    pub evidence: NativeEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeEvidence {
    Node {
        observation: Box<shz_char::native::NativeObservation>,
    },
    /// Accepted only by explicitly enabled private-regtest gates.
    MockRegtest { proposal: Hash },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandOutcome {
    pub index: usize,
    pub accepted: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyReceipt {
    pub ballot: u64,
    pub proposal: Hash,
    pub logical_tip: JournalCheckpoint,
    pub physical_records: u64,
    pub physical_digest: Hash,
    pub replayed: bool,
    pub outcomes: Vec<CommandOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRecord {
    /// Derived from the venue, batch and lane, never a Char ballot or block hash.
    pub id: Hash,
    pub batch_sequence: u64,
    pub batch: Hash,
    pub channel: BtcOutPoint,
    pub authorization: Hash,
    pub amount_sats: i128,
    pub receipt: Option<Hash>,
}

/// Read-only export of the exact owner-approved reservation. A payment adapter
/// must still check chain ancestry and claim the operation before dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementReservation {
    pub effect: EffectRecord,
    pub owner: Hash,
    pub peer: Hash,
    pub monitor: Hash,
    pub head: super::durable::Head,
    pub collateral_sats: u64,
    pub pending_sats: u64,
    pub batch_margin_sats: u64,
    pub batch_fee_sats: u64,
    pub collected_sats: u64,
    pub paid_sats: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct GateState {
    pub config: GateConfig,
    pub ordering_config: Hash,
    pub ingress: Option<IngressState>,
    pub next_ballot: u64,
    pub last_time_us: u64,
    pub parent: Hash,
    pub logical_tip: JournalCheckpoint,
    pub frozen: Option<String>,
    pub admin_commands: BTreeSet<Hash>,
    pub authorizations: BTreeMap<Hash, EffectRecord>,
    pub effects: BTreeMap<Hash, EffectRecord>,
    pub last: Option<ApplyReceipt>,
    pub last_envelope: Option<SequencedBatch>,
    pub anchors: BTreeMap<u64, Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateStatus {
    pub mode: EvidenceMode,
    pub next_ballot: u64,
    pub last_time_us: u64,
    pub parent: Hash,
    pub logical_tip: JournalCheckpoint,
    pub frozen: Option<String>,
    pub authorized_effects: usize,
    pub pending_effects: usize,
    pub completed_effects: usize,
    pub production_ready: bool,
    pub ingress: Option<IngressStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_window: Option<CertifiedWindowPolicy>,
}

/// The inner event uses the existing WAL codec. Its exact canonical JSON bytes
/// are committed by CommandBatch's length-delimited binary encoding. Unknown or
/// noncanonical fields fail the round-trip check before execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedCommand {
    pub event: Event,
    pub admin_signature: Option<Bip340Signature>,
    /// Exact signed public-relay packet, including its canonical body.
    pub mark_packet: Option<serde_json::Value>,
}

impl AuthenticatedCommand {
    pub fn new(event: Event) -> Self {
        Self {
            event,
            admin_signature: None,
            mark_packet: None,
        }
    }

    pub fn ingress_payload(&self) -> Result<Option<Vec<u8>>, String> {
        IngressSubmission::from_event(&self.event)
            .map(|value| value.canonical_bytes())
            .transpose()
    }

    pub fn admin_message(&self, config: &Hash, logical_time_us: u64) -> Result<Hash, String> {
        let bytes = serde_json::to_vec(&self.event).map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        data.extend(config);
        data.extend(logical_time_us.to_le_bytes());
        data.extend((bytes.len() as u64).to_le_bytes());
        data.extend(bytes);
        Ok(tagged_hash(b"SHZ/CHAR/ADMIN-COMMAND/V1", &data))
    }

    pub fn signed_admin(mut self, config: &Hash, now: u64, secret: &Hash) -> Result<Self, String> {
        self.admin_signature = Some(
            bip340_sign(secret, &self.admin_message(config, now)?).map_err(|e| e.to_string())?,
        );
        Ok(self)
    }

    pub fn command(&self, logical_time_us: u64) -> Result<Command, String> {
        if self.is_control() {
            return Err("nested Char control event".into());
        }
        Ok(Command {
            kind: ROUTER_COMMAND_CODEC,
            logical_time_us,
            payload: serde_json::to_vec(self).map_err(|e| e.to_string())?,
        })
    }

    pub fn decode(command: &Command) -> Result<Self, String> {
        if command.kind != ROUTER_COMMAND_CODEC {
            return Err("unknown router command codec".into());
        }
        let value: Self = serde_json::from_slice(&command.payload).map_err(|e| e.to_string())?;
        if value.is_control()
            || serde_json::to_vec(&value).map_err(|e| e.to_string())? != command.payload
        {
            return Err("noncanonical or nested router command".into());
        }
        if value
            .event_time()
            .is_some_and(|now| now != command.logical_time_us)
        {
            return Err("event clock differs from certified logical time".into());
        }
        Ok(value)
    }

    fn is_control(&self) -> bool {
        matches!(
            self.event,
            Event::CharActivate { .. }
                | Event::CharApply { .. }
                | Event::CharFreeze { .. }
                | Event::CharEffectClaim { .. }
                | Event::CharEffectComplete { .. }
        )
    }

    pub fn event_time(&self) -> Option<u64> {
        match &self.event {
            Event::AdmitIngressCut { cut, .. } => Some(cut.cutoff_us),
            Event::Mark { now, .. }
            | Event::Submit { now, .. }
            | Event::Process { now }
            | Event::ResolveOption { now, .. }
            | Event::SubmitOption { now, .. }
            | Event::SubmitSpot { now, .. }
            | Event::GrantAgent { now, .. }
            | Event::RevokeAgent { now, .. }
            | Event::SubmitAgent { now, .. }
            | Event::SubmitOptionAgent { now, .. }
            | Event::SubmitSpotAgent { now, .. }
            | Event::ResolveOptionDelegated { now, .. } => Some(*now),
            Event::CharActivate { .. }
            | Event::CharApply { .. }
            | Event::CharFreeze { .. }
            | Event::CharEffectClaim { .. }
            | Event::CharEffectComplete { .. }
            | Event::AuthorizeSettlement { .. }
            | Event::Hold { .. }
            | Event::Register { .. }
            | Event::Seal
            | Event::Prepare { .. }
            | Event::Resolve { .. }
            | Event::Expire { .. }
            | Event::EnableMarginRelease
            | Event::EnableClearing { .. }
            | Event::EnableClosingLoans
            | Event::EnableOptions { .. }
            | Event::ListSeries { .. }
            | Event::EnableOptionAcks
            | Event::RegisterStable { .. }
            | Event::StableTransfer { .. }
            | Event::EnableCombos
            | Event::FundOptions { .. }
            | Event::ExpireSeries { .. }
            | Event::VoidUnattestable { .. }
            | Event::EnableOwnerlessExpiry
            | Event::EnableSpot
            | Event::ListSpotPair { .. }
            | Event::EnableAgents
            | Event::PrepareDelegated { .. }
            | Event::ResolveDelegated { .. }
            | Event::CollateralTransfer { .. } => None,
        }
    }

    /// Commands carrying their own owner/oracle authorization retain it in replay.
    /// Operator mutations require the allocation authority's extra signature.
    pub fn requires_admin(&self) -> bool {
        match &self.event {
            Event::Hold { .. }
            | Event::EnableMarginRelease
            | Event::EnableClearing { .. }
            | Event::EnableClosingLoans
            | Event::EnableOptions { .. }
            | Event::EnableOptionAcks
            | Event::RegisterStable { .. }
            | Event::StableTransfer { .. }
            | Event::EnableCombos
            | Event::ListSeries { .. }
            | Event::FundOptions { .. }
            | Event::EnableOwnerlessExpiry
            | Event::EnableSpot
            | Event::ListSpotPair { .. }
            | Event::EnableAgents
            | Event::CollateralTransfer { .. } => true,
            Event::Mark { .. }
            | Event::Register { .. }
            | Event::Submit { .. }
            | Event::Process { .. }
            | Event::Seal
            | Event::Prepare { .. }
            | Event::Resolve { .. }
            | Event::Expire { .. }
            | Event::ResolveOption { .. }
            | Event::SubmitOption { .. }
            | Event::ExpireSeries { .. }
            | Event::VoidUnattestable { .. }
            | Event::SubmitSpot { .. }
            | Event::GrantAgent { .. }
            | Event::RevokeAgent { .. }
            | Event::SubmitAgent { .. }
            | Event::SubmitOptionAgent { .. }
            | Event::SubmitSpotAgent { .. }
            | Event::PrepareDelegated { .. }
            | Event::ResolveDelegated { .. }
            | Event::ResolveOptionDelegated { .. }
            | Event::CharActivate { .. }
            | Event::CharApply { .. }
            | Event::CharFreeze { .. }
            | Event::CharEffectClaim { .. }
            | Event::CharEffectComplete { .. }
            | Event::AuthorizeSettlement { .. } => false,
            Event::AdmitIngressCut { .. } => false,
        }
    }

    pub fn authenticate(
        &self,
        command: &Command,
        config: &Hash,
        authority: &Hash,
        oracle: &Hash,
    ) -> Result<(), String> {
        if self.requires_admin() {
            let sig = self
                .admin_signature
                .as_ref()
                .ok_or("missing operator authorization")?;
            bip340_verify(
                authority,
                &self.admin_message(config, command.logical_time_us)?,
                sig,
            )
            .map_err(|_| "invalid operator authorization")?;
        } else if self.admin_signature.is_some() {
            return Err("unexpected operator signature".into());
        }
        match &self.event {
            Event::Mark { mark, now } => {
                let packet = self
                    .mark_packet
                    .as_ref()
                    .ok_or("missing signed oracle packet")?;
                let body = packet.get("body").ok_or("missing oracle body")?;
                let canonical = serde_json::to_vec(body).map_err(|e| e.to_string())?;
                let digest = tagged_hash(b"SHZ/PUBLIC-RELAY-PACKET/V1", &canonical);
                let raw = hex::decode(
                    packet["signature"]
                        .as_str()
                        .ok_or("missing oracle signature")?,
                )
                .map_err(|_| "bad oracle signature")?;
                if raw.len() != 64 {
                    return Err("bad oracle signature length".into());
                }
                let signature = Bip340Signature {
                    r_x: raw[..32].try_into().unwrap(),
                    s: raw[32..].try_into().unwrap(),
                };
                bip340_verify(oracle, &digest, &signature)
                    .map_err(|_| "oracle signature failed")?;
                let seq = body["seq"].as_u64().ok_or("missing oracle sequence")?;
                let slot = body["slot_us"].as_u64().ok_or("missing oracle time")?;
                let price = match body["status"].as_str() {
                    Some("VALID") => Some(body["median_e8"].as_u64().ok_or("missing valid price")?),
                    Some("HOLD") => None,
                    _ => return Err("unknown oracle status".into()),
                };
                if mark.packet_digest != digest
                    || mark.seq != seq
                    || mark.price_e8 != price
                    || slot > *now
                    || mark.boundary_us != slot
                    || mark.public_release_us != slot
                    || packet["digest"].as_str() != Some(hex::encode(digest).as_str())
                {
                    return Err("mark differs from independently signed oracle body".into());
                }
            }
            _ if self.mark_packet.is_some() => return Err("unexpected mark proof".into()),
            _ => (),
        }
        Ok(())
    }
}

pub fn execution_root(config: &Hash, checkpoint: JournalCheckpoint) -> Hash {
    let mut data = Vec::new();
    data.extend(config);
    data.extend(checkpoint.records.to_le_bytes());
    data.extend(checkpoint.digest);
    tagged_hash(b"SHZ/CHAR/EXECUTION-PREFIX/V1", &data)
}

pub fn advance_log(
    mut checkpoint: JournalCheckpoint,
    commands: &CommandBatch,
) -> Result<JournalCheckpoint, String> {
    for command in &commands.commands {
        let bytes = command.canonical_bytes().map_err(|e| e.to_string())?;
        checkpoint.records = checkpoint
            .records
            .checked_add(1)
            .ok_or("logical log overflow")?;
        let mut data = Vec::new();
        data.extend(checkpoint.digest);
        data.extend(checkpoint.records.to_le_bytes());
        data.extend((bytes.len() as u64).to_le_bytes());
        data.extend(bytes);
        checkpoint.digest = tagged_hash(b"SHZ/CHAR/EXECUTION-ENTRY/V1", &data);
    }
    Ok(checkpoint)
}

pub fn effect_id(venue: &Hash, config: &Hash, batch: &Hash, channel: &BtcOutPoint) -> Hash {
    let mut data = Vec::new();
    data.extend(venue);
    data.extend(config);
    data.extend(batch);
    data.extend(channel.txid);
    data.extend(channel.vout.to_le_bytes());
    tagged_hash(b"SHZ/CHAR/SETTLEMENT-OPERATION/V1", &data)
}

pub fn bounded_reason(reason: &str) -> String {
    reason.chars().take(512).collect()
}

pub fn empty_hash() -> Hash {
    ZERO
}
