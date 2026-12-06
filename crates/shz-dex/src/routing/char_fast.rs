//! Provisional application certificates over cumulative trading prefixes.
//!
//! This is a read-only research API. Fast votes use a separate domain and
//! cannot authorize native application, an owner acknowledgement or a send.
//! A caller must preserve the durable signer journal and validate each parent.
//! Native admission still requires the original native + app certificates.
use super::{AuthenticatedCommand, CertifiedWindowPolicy, RouterEvent};
use crate::routing::tiered_durable::DurableTieredRouter;
use serde::{Deserialize, Serialize};
use shz_char::{BitcoinAnchor, Certificate, CommandBatch, Electorate, Hash, Proposal, verify_certificate};
use shz_dlc::tagged_hash;

const SLOTS: u64 = super::window::MAX_FAST_WINDOWS as u64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastStep {
    pub window: CommandBatch,
    /// Commits to all window bytes from the native base, not only this step.
    pub proposal: Proposal,
    pub certificate: Certificate,
}

#[derive(Debug, Clone)]
pub struct FastPreview {
    pub fast: Proposal,
    pub native: Proposal,
    pub prefix: CommandBatch,
    pub electorate: Electorate,
}

fn one_window(window: &CommandBatch) -> Result<(), String> {
    window.validate().map_err(|e| e.to_string())?;
    let mut cuts = 0;
    for (i, command) in window.commands.iter().enumerate() {
        let auth = AuthenticatedCommand::decode(command)?;
        if matches!(auth.event, RouterEvent::AdmitIngressCut { .. }) {
            if i != 0 { return Err("fast step must contain exactly one trading window".into()); }
            cuts += 1;
        }
    }
    if cuts != 1 { return Err("fast step must begin with a trading cut".into()); }
    Ok(())
}

fn derive(router: &DurableTieredRouter, prefix: CommandBatch, anchor: BitcoinAnchor,
          index: usize, parent: Option<Hash>) -> Result<FastPreview, String> {
    let start = prefix.commands.first().ok_or("empty fast prefix")?.logical_time_us;
    let end = prefix.commands.last().ok_or("empty fast prefix")?.logical_time_us
        .checked_add(1).ok_or("clock overflow")?;
    let native = router.char_propose_at(&prefix, (start, end), anchor)
        .map_err(|e| e.to_string())?;
    let enrolled = router.char_electorate_at(anchor).map_err(|e| e.to_string())?;
    let mut context = Vec::new();
    context.extend(native.context.network);
    context.extend(native.context.venue);
    context.extend(native.context.domain);
    context.extend(native.context.config);
    // Stable across anchors and native checkpoints. Use a dedicated durable
    // signer namespace and never reset its journal at an epoch boundary.
    let domain = tagged_hash(b"SHZ/CHAR/FAST-DOMAIN/V1", &context);
    let electorate = Electorate::new(enrolled.network(), enrolled.venue(), domain,
        anchor, enrolled.members().to_vec()).map_err(|e| e.to_string())?;
    let slot = native.context.ballot.checked_mul(SLOTS)
        .and_then(|n| n.checked_add(index as u64)).ok_or("fast slot overflow")?;
    let mut fast = native.clone();
    fast.context.domain = domain;
    fast.context.snapshot = electorate.id();
    fast.context.ballot = slot;
    fast.context.parent = parent.unwrap_or(native.context.parent);
    fast.validate_payload(&prefix).map_err(|e| e.to_string())?;
    Ok(FastPreview { fast, native, prefix, electorate })
}

fn window_limit(router: &DurableTieredRouter) -> Result<usize, String> {
    let status = router.char_status().map_err(|e| e.to_string())?.ok_or("Char inactive")?;
    if status.frozen.is_some() { return Err("native gate frozen".into()); }
    match status.certified_window {
        Some(policy @ CertifiedWindowPolicy::CheckpointV1 { .. }) => Ok(policy.checkpoint_windows()),
        _ => Err("checkpoint policy inactive".into()),
    }
}

/// Validate an existing chain against the current authoritative native base.
/// Replays every cumulative prefix. Deliberately bounded, not an optimized BFT
/// network or view-change protocol. Receipts may be discarded after a stall;
/// their signers must never sign an alternative for the same slot.
pub fn verify_prefix(router: &DurableTieredRouter, anchor: BitcoinAnchor,
                     steps: &[FastStep]) -> Result<Option<FastPreview>, String> {
    if steps.len() > window_limit(router)? { return Err("fast window bound".into()); }
    let mut commands = Vec::new();
    let mut latest: Option<FastPreview> = None;
    for (index, step) in steps.iter().enumerate() {
        one_window(&step.window)?;
        commands.extend(step.window.commands.iter().cloned());
        let prefix = CommandBatch::new(commands.clone()).map_err(|e| e.to_string())?;
        let parent = latest.as_ref().map(|p| p.fast.digest().map_err(|e| e.to_string())).transpose()?;
        let expected = derive(router, prefix, anchor, index, parent)?;
        if expected.fast != step.proposal { return Err("fast prefix replay mismatch".into()); }
        verify_certificate(&expected.fast, &step.certificate, &expected.electorate)
            .map_err(|e| e.to_string())?;
        latest = Some(expected);
    }
    Ok(latest)
}

pub fn preview_next(router: &DurableTieredRouter, anchor: BitcoinAnchor,
                    steps: &[FastStep], window: CommandBatch) -> Result<FastPreview, String> {
    if steps.len() >= window_limit(router)? { return Err("fast window bound".into()); }
    one_window(&window)?;
    let previous = verify_prefix(router, anchor, steps)?;
    let mut commands = previous.as_ref().map_or_else(Vec::new, |p| p.prefix.commands.clone());
    commands.extend(window.commands);
    let parent = previous.as_ref().map(|p| p.fast.digest().map_err(|e| e.to_string())).transpose()?;
    derive(router, CommandBatch::new(commands).map_err(|e| e.to_string())?, anchor,
           steps.len(), parent)
}

/// Provisional clients can demand exact promotion of their accepted prefix.
/// Must run before native apply. Does not supply a native proof or replace any
/// existing certificate/custody check. The native gate does not currently
/// require fast certificates; conflicting native history invalidates preview.
pub fn check_checkpoint(router: &DurableTieredRouter, anchor: BitcoinAnchor,
                        steps: &[FastStep], proposal: &Proposal,
                        payload: &CommandBatch) -> Result<(), String> {
    let latest = verify_prefix(router, anchor, steps)?.ok_or("empty fast checkpoint")?;
    if latest.native != *proposal || latest.prefix != *payload {
        return Err("native checkpoint differs from provisional prefix".into());
    }
    Ok(())
}
