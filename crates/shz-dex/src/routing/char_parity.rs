//! Research-only helpers for a closed receipt cut and proof handoff.
//! These helpers do not alter V1 consensus or authorize external payments.
use super::{AuthenticatedCommand, EffectRecord, IngressSubmission, RouterEvent};
use crate::routing::{Action, tiered_durable::DurableTieredRouter};
use shz_char::{CommandBatch, Hash, Proposal};
use shz_char::protocol::MAX_COMMANDS;
use shz_dlc::tagged_hash;
use std::collections::BTreeSet;

/// Compose all currently admitted perpetual submissions in their original
/// receipt order, followed by one process attempt per submission. The router
/// itself drains due cancels first. Restrict the initial policy to a freshly
/// closed cut, an empty old execution queue, and zero-delay intents. Reject
/// post/cancel dependencies inside the cut instead of creating a ghost quote.
/// This is an opt-in proposer/checker API, not a V1 consensus rule.
pub fn plan_closed_perp_cut(
    router: &DurableTieredRouter,
    now: u64,
) -> Result<CommandBatch, String> {
    let status = router.char_status().map_err(|e| e.to_string())?
        .ok_or("Char inactive")?;
    let ingress = status.ingress.ok_or("receipt admission inactive")?;
    if status.frozen.is_some() || ingress.cutoff_us != Some(now) || status.last_time_us != now {
        return Err("requires unfrozen freshly certified cut at its cutoff".into());
    }
    let engine = router.router().map_err(|e| e.to_string())?;
    if engine.pending_orders() != 0 {
        return Err("prior execution queue must be empty".into());
    }
    let pending = router.char_pending_ingress().map_err(|e| e.to_string())?;
    if pending.is_empty() || pending.len() > MAX_COMMANDS / 2 {
        return Err("cut exceeds command budget or is empty".into());
    }
    let mut posts = BTreeSet::new();
    let mut cancels = BTreeSet::new();
    let mut commands = Vec::with_capacity(pending.len() * 2);
    for entry in &pending {
        if entry.eligible_at_us > now {
            return Err("intent is not yet eligible".into());
        }
        let submission = IngressSubmission::decode(&entry.payload)?;
        let intent = match &submission {
            IngressSubmission::Submit { intent, .. } |
            IngressSubmission::SubmitAgent { intent, .. } => intent,
            _ => return Err("closed-cut planner supports perpetuals only".into()),
        };
        if engine.due_delay_us(intent.tier, intent.action) != 0 {
            return Err("closed-cut planner requires zero execution delay".into());
        }
        match intent.action {
            Action::Post => { posts.insert(intent.id()); }
            Action::Cancel => { cancels.insert(intent.cancel_target); }
            Action::Take => {}
        }
        commands.push(AuthenticatedCommand::new(submission.into_event(now)).command(now)?);
    }
    if !posts.is_disjoint(&cancels) {
        return Err("same-cut post/cancel dependency requires separate causal policy".into());
    }
    for _ in &pending {
        commands.push(AuthenticatedCommand::new(RouterEvent::Process { now }).command(now)?);
    }
    CommandBatch::new(commands).map_err(|e| e.to_string())
}

/// A signer choosing this opt-in policy must compare the exact command bytes
/// before normal replay and voting. The caller still has to invoke the V1 gate.
pub fn check_closed_perp_cut(
    router: &DurableTieredRouter,
    proposal: &Proposal,
    candidate: &CommandBatch,
    now: u64,
) -> Result<(), String> {
    proposal.validate_payload(candidate).map_err(|e| e.to_string())?;
    let planned = plan_closed_perp_cut(router, now)?;
    if planned.canonical_bytes().map_err(|e| e.to_string())?
        != candidate.canonical_bytes().map_err(|e| e.to_string())? {
        return Err("candidate differs from closed-cut plan".into());
    }
    let replayed = router.char_propose_at(
        candidate, (proposal.window_start_us, proposal.window_end_us), proposal.context.anchor,
    ).map_err(|e| e.to_string())?;
    if replayed != *proposal {
        return Err("candidate differs from local replay".into());
    }
    Ok(())
}

/// Stateless archive prefetch may run before parent acceptance. This verifies
/// data commitment only; callers authenticate archive identities and retention.
pub fn check_payload(proposal: &Proposal, batch: &CommandBatch) -> Result<Hash, String> {
    proposal.validate_payload(batch).map_err(|e| e.to_string())?;
    batch.availability_root().map_err(|e| e.to_string())
}

/// Versioned handoff digest for a future proof of matching/clearing execution.
/// This is a statement commitment, NOT a Nova/BitVM validity proof, and is not
/// accepted by the settlement adapter as a payment instruction.
pub fn accepted_effect_binding(
    router: &DurableTieredRouter,
    proposal: &Proposal,
    batch: &CommandBatch,
    effect: &EffectRecord,
) -> Result<Hash, String> {
    proposal.validate_payload(batch).map_err(|e| e.to_string())?;
    let digest = proposal.digest().map_err(|e| e.to_string())?;
    let status = router.char_status().map_err(|e| e.to_string())?
        .ok_or("Char inactive")?;
    if status.frozen.is_some() || status.parent != digest ||
        proposal.context.ballot.checked_add(1) != Some(status.next_ballot) ||
        status.logical_tip != proposal.journal_after ||
        effect.receipt.is_some() {
        return Err("requires current accepted, unfrozen authorization proposal".into());
    }
    let mut authorized_here = false;
    for command in &batch.commands {
        let auth = AuthenticatedCommand::decode(command)?;
        if let RouterEvent::AuthorizeSettlement { effect: candidate } = auth.event
            && candidate == *effect
        {
            authorized_here = true;
        }
    }
    let accepted = router.char_authorized_effects().map_err(|e| e.to_string())?;
    if !authorized_here || !accepted.iter().any(|e| e == effect) {
        return Err("effect lacks matching replicated authorization".into());
    }
    let mut bytes = Vec::new();
    bytes.extend(digest);
    bytes.extend(proposal.context.network);
    bytes.extend(proposal.context.venue);
    bytes.extend(proposal.context.config);
    bytes.extend(proposal.commands_root);
    bytes.extend(proposal.pre_state);
    bytes.extend(proposal.post_state);
    bytes.extend(proposal.clearing_root);
    bytes.extend(effect.id);
    bytes.extend(effect.batch_sequence.to_le_bytes());
    bytes.extend(effect.batch);
    bytes.extend(effect.channel.txid);
    bytes.extend(effect.channel.vout.to_le_bytes());
    bytes.extend(effect.authorization);
    bytes.extend(effect.amount_sats.to_le_bytes());
    Ok(tagged_hash(b"SHZ/CHAR/EFFECT-PROOF-BINDING/V1", &bytes))
}
