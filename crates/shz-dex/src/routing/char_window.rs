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
}

impl CertifiedWindowPolicy {
    pub(crate) fn validate(self, max_clock_step_us: u64) -> Result<(), String> {
        let Self::V1 {
            interval_us,
            max_cut_intents,
            max_pending_perps,
        } = self;
        if interval_us == 0
            || interval_us > max_clock_step_us
            || max_cut_intents == 0
            || max_pending_perps == 0
            || 1 + 2 * usize::from(max_cut_intents) + usize::from(max_pending_perps) > MAX_COMMANDS
        {
            return Err("invalid certified window interval or command budget".into());
        }
        Ok(())
    }

    pub(crate) fn encode(self, bytes: &mut Vec<u8>) {
        let Self::V1 {
            interval_us,
            max_cut_intents,
            max_pending_perps,
        } = self;
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(interval_us.to_le_bytes());
        bytes.extend(max_cut_intents.to_le_bytes());
        bytes.extend(max_pending_perps.to_le_bytes());
    }

    pub(crate) fn max_pending_perps(self) -> usize {
        let Self::V1 {
            max_pending_perps, ..
        } = self;
        usize::from(max_pending_perps)
    }

    pub(crate) fn check_cut(self, cutoff_us: u64, candidate_count: usize) -> Result<(), String> {
        let Self::V1 {
            interval_us,
            max_cut_intents,
            ..
        } = self;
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
