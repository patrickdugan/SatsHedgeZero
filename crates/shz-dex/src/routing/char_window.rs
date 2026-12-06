//! Canonical command shape for a gated receipt window.

use super::{AuthenticatedCommand, IngressSubmission, RouterEvent};
use serde::{Deserialize, Serialize};
use shz_char::{
    CommandBatch,
    ingress::{EligibilityCut, IngressCandidate, intent_digest},
    protocol::MAX_COMMANDS,
};
use std::collections::BTreeMap;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "version", rename_all = "snake_case", deny_unknown_fields)]
pub enum CertifiedWindowPolicy {
    V1 {
        interval_us: u64,
        max_cut_intents: u16,
        max_pending_perps: u16,
    },
    /// Fresh-domain opt-in: several exact receipt windows may share one
    /// native decision. Every constituent window must replay canonically.
    CheckpointV1 {
        interval_us: u64,
        max_cut_intents: u16,
        max_pending_perps: u16,
        max_windows: u16,
    },
}

pub const MAX_FAST_WINDOWS: u16 = 32;

impl CertifiedWindowPolicy {
    fn limits(self) -> (u64, u16, u16) {
        match self {
            Self::V1 { interval_us, max_cut_intents, max_pending_perps }
            | Self::CheckpointV1 { interval_us, max_cut_intents, max_pending_perps, .. } =>
                (interval_us, max_cut_intents, max_pending_perps),
        }
    }

    pub fn checkpoint_windows(self) -> usize {
        match self {
            Self::V1 { .. } => 1,
            Self::CheckpointV1 { max_windows, .. } => usize::from(max_windows),
        }
    }

    pub(crate) fn is_checkpoint(self) -> bool {
        matches!(self, Self::CheckpointV1 { .. })
    }

    pub(crate) fn validate(self, max_clock_step_us: u64) -> Result<(), String> {
        let (interval_us, max_cut_intents, max_pending_perps) = self.limits();
        if interval_us == 0
            || interval_us > max_clock_step_us
            || max_cut_intents == 0
            || max_pending_perps == 0
            || self.checkpoint_windows() == 0
            || self.checkpoint_windows() > usize::from(MAX_FAST_WINDOWS)
            || (1 + 2 * usize::from(max_cut_intents) + usize::from(max_pending_perps))
                * self.checkpoint_windows() > MAX_COMMANDS
        {
            return Err("invalid certified window interval or command budget".into());
        }
        Ok(())
    }

    pub(crate) fn encode(self, bytes: &mut Vec<u8>) {
        let (interval_us, max_cut_intents, max_pending_perps) = self.limits();
        bytes.extend(if self.is_checkpoint() { 2u16 } else { 1u16 }.to_le_bytes());
        bytes.extend(interval_us.to_le_bytes());
        bytes.extend(max_cut_intents.to_le_bytes());
        bytes.extend(max_pending_perps.to_le_bytes());
        if let Self::CheckpointV1 { max_windows, .. } = self {
            bytes.extend(max_windows.to_le_bytes());
        }
    }

    pub(crate) fn max_pending_perps(self) -> usize {
        usize::from(self.limits().2)
    }

    pub(crate) fn check_cut(self, cutoff_us: u64, candidate_count: usize) -> Result<(), String> {
        let (interval_us, max_cut_intents, _) = self.limits();
        if cutoff_us == 0 || !cutoff_us.is_multiple_of(interval_us) {
            return Err("cutoff is not an aligned certified window boundary".into());
        }
        if candidate_count > usize::from(max_cut_intents) {
            return Err("certified window candidate limit exceeded".into());
        }
        Ok(())
    }

    /// Build the only permissible command sequence for the declared cut. Receipt
    /// authentication and cutoff advancement still belong to IngressState::admit.
    pub(crate) fn plan(
        self,
        cut: EligibilityCut,
        candidates: Vec<IngressCandidate>,
        pending_due: usize,
    ) -> Result<CommandBatch, String> {
        let now = cut.cutoff_us;
        self.check_cut(now, candidates.len())?;
        if cut.intents.len() != candidates.len() {
            return Err("certified window requires a candidate for each eligible intent".into());
        }
        let mut ordered = BTreeMap::new();
        for mut candidate in candidates {
            candidate
                .receipts
                .sort_by_key(|r| (r.gateway, r.session, r.counter));
            let id = intent_digest(&candidate.payload).map_err(|e| e.to_string())?;
            if ordered.insert(id, candidate).is_some() {
                return Err("duplicate certified window candidate".into());
            }
        }
        let mut submissions = Vec::with_capacity(cut.intents.len());
        let mut process_steps = pending_due;
        for eligible in &cut.intents {
            let payload = &ordered
                .get(&eligible.intent)
                .ok_or("missing certified window candidate")?
                .payload;
            let submission = IngressSubmission::decode(payload)?;
            if self.is_checkpoint() && !matches!(
                &submission, IngressSubmission::Submit { .. } | IngressSubmission::SubmitAgent { .. }
            ) {
                return Err("checkpoint policy supports perpetual windows only".into());
            }
            if matches!(
                submission,
                IngressSubmission::Submit { .. } | IngressSubmission::SubmitAgent { .. }
            ) {
                process_steps += 1;
            }
            submissions.push(AuthenticatedCommand::new(submission.into_event(now)).command(now)?);
        }
        let cut_command = AuthenticatedCommand::new(RouterEvent::AdmitIngressCut {
            cut,
            candidates: ordered.into_values().collect(),
        })
        .command(now)?;
        let process = AuthenticatedCommand::new(RouterEvent::Process { now }).command(now)?;
        // A scheduler step also expires resting perpetual quotes on an empty cut.
        let mut commands = vec![cut_command];
        commands.extend(submissions);
        commands.extend(std::iter::repeat_n(process, process_steps.max(1)));
        CommandBatch::new(commands).map_err(|e| e.to_string())
    }
}
