//! Receipt admission follows the certified cut order. Gateway clocks and the
//! completeness of each agreed cut remain assumptions of the pinned policy.

use super::{Event, ensure_json_bound};
use crate::routing::{
    options::{IntentV7, SpotIntent},
    tiered::{Entitlement, IntentV6},
};
use serde::{Deserialize, Serialize};
use shz_char::{
    Hash,
    ingress::{EligibilityCut, IngressCandidate, IngressPolicy, ReceiptTracker, intent_digest},
    protocol::{MAX_BATCH_BYTES, MAX_COMMAND_BYTES, MAX_COMMANDS},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Canonical receipt payload. Scheduler time is assigned after admission and
/// therefore cannot change an intent's receipt identity. Entitlements and agent
/// grants are part of the payload, alongside the complete signed trader intent.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IngressSubmission {
    Submit {
        intent: IntentV6,
        entitlement: Option<Entitlement>,
    },
    SubmitAgent {
        intent: IntentV6,
        entitlement: Option<Entitlement>,
        grant: Hash,
    },
    SubmitOption {
        intent: IntentV7,
    },
    SubmitOptionAgent {
        intent: IntentV7,
        grant: Hash,
    },
    SubmitSpot {
        intent: SpotIntent,
    },
    SubmitSpotAgent {
        intent: SpotIntent,
        grant: Hash,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: u16,
    submission: IngressSubmission,
}

impl IngressSubmission {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let value = Payload {
            version: 1,
            submission: self.clone(),
        };
        ensure_json_bound(&value, MAX_COMMAND_BYTES)?;
        serde_json::to_vec(&value).map_err(|e| e.to_string())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_COMMAND_BYTES {
            return Err("ingress payload exceeds bounds".into());
        }
        let value: Payload = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if value.version != 1 || value.submission.canonical_bytes()? != bytes {
            return Err("noncanonical ingress payload or unsupported version".into());
        }
        Ok(value.submission)
    }

    pub fn from_event(event: &Event) -> Option<Self> {
        match event {
            Event::Submit {
                intent,
                entitlement,
                ..
            } => Some(Self::Submit {
                intent: intent.clone(),
                entitlement: entitlement.clone(),
            }),
            Event::SubmitAgent {
                intent,
                entitlement,
                grant,
                ..
            } => Some(Self::SubmitAgent {
                intent: intent.clone(),
                entitlement: entitlement.clone(),
                grant: *grant,
            }),
            Event::SubmitOption { intent, .. } => Some(Self::SubmitOption {
                intent: intent.clone(),
            }),
            Event::SubmitOptionAgent { intent, grant, .. } => Some(Self::SubmitOptionAgent {
                intent: intent.clone(),
                grant: *grant,
            }),
            Event::SubmitSpot { intent, .. } => Some(Self::SubmitSpot {
                intent: intent.clone(),
            }),
            Event::SubmitSpotAgent { intent, grant, .. } => Some(Self::SubmitSpotAgent {
                intent: intent.clone(),
                grant: *grant,
            }),
            Event::AdmitIngressCut { .. }
            | Event::Mark { .. }
            | Event::Process { .. }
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
            | Event::ResolveOption { .. }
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
            | Event::GrantAgent { .. }
            | Event::RevokeAgent { .. }
            | Event::PrepareDelegated { .. }
            | Event::ResolveDelegated { .. }
            | Event::ResolveOptionDelegated { .. }
            | Event::CollateralTransfer { .. }
            | Event::CharActivate { .. }
            | Event::CharApply { .. }
            | Event::CharFreeze { .. }
            | Event::CharEffectClaim { .. }
            | Event::CharEffectComplete { .. }
            | Event::AuthorizeSettlement { .. } => None,
        }
    }

    pub fn into_event(self, now: u64) -> Event {
        match self {
            Self::Submit {
                intent,
                entitlement,
            } => Event::Submit {
                intent,
                entitlement,
                now,
            },
            Self::SubmitAgent {
                intent,
                entitlement,
                grant,
            } => Event::SubmitAgent {
                intent,
                entitlement,
                grant,
                now,
            },
            Self::SubmitOption { intent } => Event::SubmitOption { intent, now },
            Self::SubmitOptionAgent { intent, grant } => {
                Event::SubmitOptionAgent { intent, grant, now }
            }
            Self::SubmitSpot { intent } => Event::SubmitSpot { intent, now },
            Self::SubmitSpotAgent { intent, grant } => {
                Event::SubmitSpotAgent { intent, grant, now }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingIngress {
    pub intent: Hash,
    pub eligible_at_us: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressStatus {
    pub policy: Hash,
    pub cutoff_us: Option<u64>,
    pub last_cut: Option<Hash>,
    pub pending: usize,
    pub pending_bytes: usize,
    pub head: Option<Hash>,
    pub admitted: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct IngressState {
    tracker: ReceiptTracker,
    cutoff_us: Option<u64>,
    last_cut: Option<Hash>,
    admitted: BTreeSet<Hash>,
    pending: VecDeque<PendingIngress>,
    pending_bytes: usize,
}

impl IngressState {
    pub(crate) fn status(&self, policy: &IngressPolicy) -> Result<IngressStatus, String> {
        Ok(IngressStatus {
            policy: policy.digest().map_err(|e| e.to_string())?,
            cutoff_us: self.cutoff_us,
            last_cut: self.last_cut,
            pending: self.pending.len(),
            pending_bytes: self.pending_bytes,
            head: self.pending.front().map(|entry| entry.intent),
            admitted: self.admitted.len(),
        })
    }

    pub(crate) fn pending(&self) -> Vec<PendingIngress> {
        self.pending.iter().cloned().collect()
    }

    pub(crate) fn admit(
        &mut self,
        policy: &IngressPolicy,
        cut: &EligibilityCut,
        candidates: &[IngressCandidate],
        now: u64,
    ) -> Result<(), String> {
        if cut.cutoff_us != now || self.cutoff_us.is_some_and(|last| cut.cutoff_us <= last) {
            return Err("ingress cut must advance at its certified logical time".into());
        }
        let expected =
            EligibilityCut::build(policy, cut.cutoff_us, candidates).map_err(|e| e.to_string())?;
        if expected != *cut {
            return Err("ingress cut differs from complete receipt evidence".into());
        }
        if self
            .pending
            .len()
            .checked_add(cut.intents.len())
            .is_none_or(|len| len > MAX_COMMANDS)
        {
            return Err("pending ingress count exceeds bounds".into());
        }
        let mut pending_bytes = self.pending_bytes;
        let mut payloads = BTreeMap::new();
        for candidate in candidates {
            IngressSubmission::decode(&candidate.payload)?;
            pending_bytes = pending_bytes
                .checked_add(candidate.payload.len())
                .ok_or("pending ingress byte overflow")?;
            if pending_bytes > MAX_BATCH_BYTES {
                return Err("pending ingress bytes exceed bounds".into());
            }
            let id = intent_digest(&candidate.payload).map_err(|e| e.to_string())?;
            if self.admitted.contains(&id) {
                return Err("ingress payload was already admitted".into());
            }
            payloads.insert(id, &candidate.payload);
        }
        for eligible in &cut.intents {
            if self
                .cutoff_us
                .is_some_and(|last| eligible.eligible_at_us <= last)
            {
                return Err("new ingress eligibility predates the finalized cut".into());
            }
        }
        let receipts: Vec<_> = candidates
            .iter()
            .flat_map(|candidate| candidate.receipts.iter().cloned())
            .collect();
        // Batch observation validates the policy once and is atomic on failure.
        self.tracker
            .observe_batch(&receipts, policy, cut.cutoff_us)
            .map_err(|e| e.to_string())?;
        for eligible in &cut.intents {
            let payload = payloads
                .get(&eligible.intent)
                .ok_or("missing canonical ingress payload")?;
            self.admitted.insert(eligible.intent);
            self.pending.push_back(PendingIngress {
                intent: eligible.intent,
                eligible_at_us: eligible.eligible_at_us,
                payload: (*payload).clone(),
            });
        }
        self.pending_bytes = pending_bytes;
        self.cutoff_us = Some(cut.cutoff_us);
        self.last_cut = Some(cut.digest().map_err(|e| e.to_string())?);
        Ok(())
    }

    /// Admission order applies to attempts. A signed intent rejected by business
    /// validation consumes its turn so an invalid head cannot block the queue.
    pub(crate) fn consume(&mut self, payload: &[u8], now: u64) -> Result<(), String> {
        let first = self
            .pending
            .front()
            .ok_or("trader command has no certified ingress admission")?;
        if first.payload != payload || first.eligible_at_us > now {
            return Err("trader command bypasses the next eligible ingress intent".into());
        }
        self.pending_bytes = self
            .pending_bytes
            .checked_sub(first.payload.len())
            .ok_or("pending ingress byte invariant")?;
        self.pending.pop_front();
        Ok(())
    }
}
