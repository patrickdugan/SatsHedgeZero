//! Settlement authorization checks run before append and again during replay.
use super::super::pq_orders::{MAX_ENVELOPE_BYTES, SettlementAction};
use super::{
    AckBundle, BatchApproval, BtcOutPoint, Disposition, DurableTieredRouter, Event, Key,
    OptionAckBundle, OptionBatchKind, Outpoint, Reply, SettlementEvidence, State, TierReject,
    ZERO_SIG, op, option_ack_message,
};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, TierReject>;
type Evidence<'a> = BTreeMap<Outpoint, &'a str>;

impl State {
    pub(super) fn check_pq_settlement(&self, event: &Event) -> Result<()> {
        let wrapped = matches!(event, Event::PqSettlement { .. });
        let (event, evidence) = match event {
            Event::PqSettlement { event, evidence }
                if self.pq_settlement && !evidence.is_empty() =>
            {
                (event.as_ref(), evidence.as_slice())
            }
            Event::PqSettlement { .. } => return Err(TierReject::Signature),
            _ if !self.pq_settlement => return Ok(()),
            _ => (event, &[][..]),
        };

        let mut authorizations = BTreeMap::new();
        for item in evidence {
            if item.authorization.len() > 2 * MAX_ENVELOPE_BYTES
                || authorizations
                    .insert(op(&item.channel), item.authorization.as_str())
                    .is_some()
            {
                return Err(TierReject::Signature);
            }
        }
        match event {
            Event::Prepare { sequence, .. } => {
                self.check_pq_approvals(*sequence, &[], &mut authorizations)?;
            }
            Event::PrepareDelegated {
                sequence,
                delegated,
                ..
            } => {
                self.check_pq_approvals(*sequence, delegated, &mut authorizations)?;
            }
            Event::Resolve { bundle } | Event::Expire { bundle } => {
                self.check_pq_acks(bundle, &[], &mut authorizations)?;
            }
            Event::ResolveDelegated { bundle, delegated } => {
                self.check_pq_acks(bundle, delegated, &mut authorizations)?;
            }
            Event::ResolveOption { bundle, .. } => {
                self.check_pq_option_acks(bundle, &[], &mut authorizations)?;
            }
            Event::ResolveOptionDelegated {
                bundle, delegated, ..
            } => {
                self.check_pq_option_acks(bundle, delegated, &mut authorizations)?;
            }
            _ if wrapped => return Err(TierReject::Signature),
            _ => {}
        }
        if !authorizations.is_empty() {
            return Err(TierReject::Signature);
        }
        Ok(())
    }

    fn check_pq_approvals(
        &self,
        sequence: u64,
        delegated: &[(BtcOutPoint, Key)],
        evidence: &mut Evidence<'_>,
    ) -> Result<()> {
        let batch = &self
            .batches
            .get(&sequence)
            .ok_or(TierReject::UnknownOrder)?
            .batch;
        for lane in batch.accounts() {
            if self.pq_orders.contains_key(&lane.owner) {
                let message = batch
                    .approval_message(&lane.channel)
                    .ok_or(TierReject::Allocation)?;
                self.check_pq_slot(
                    lane.owner,
                    &lane.channel,
                    SettlementAction::BatchApproval,
                    &message,
                    delegated,
                    evidence,
                )?;
            }
        }
        Ok(())
    }

    fn check_pq_acks(
        &self,
        bundle: &AckBundle,
        delegated: &[(BtcOutPoint, Key)],
        evidence: &mut Evidence<'_>,
    ) -> Result<()> {
        let entry = self
            .batches
            .get(&bundle.sequence)
            .ok_or(TierReject::UnknownOrder)?;
        if entry.ack.as_ref() == Some(bundle) {
            return Ok(()); // Exact classical bundle retries have no effect, even after key rotation.
        }
        let mut relevant = entry
            .batch
            .accounts()
            .iter()
            .zip(&bundle.channels)
            .filter(|(lane, ack)| {
                self.pq_orders.contains_key(&lane.owner)
                    && (bundle.disposition == Disposition::Commit || ack.signatures[0] != ZERO_SIG)
            })
            .peekable();
        if relevant.peek().is_none() {
            return Ok(());
        }
        let clearing = self.plan_clearing(&entry.batch, bundle.disposition)?;
        for (lane, ack) in relevant {
            if lane.channel != ack.channel {
                return Err(TierReject::Allocation);
            }
            let message = self.lane_message(
                bundle.sequence,
                &entry.batch,
                bundle.disposition,
                ack,
                clearing.as_ref(),
            )?;
            self.check_pq_slot(
                lane.owner,
                &lane.channel,
                SettlementAction::ChannelAcknowledgement,
                &message,
                delegated,
                evidence,
            )?;
        }
        Ok(())
    }

    fn check_pq_option_acks(
        &self,
        bundle: &OptionAckBundle,
        delegated: &[(BtcOutPoint, Key)],
        evidence: &mut Evidence<'_>,
    ) -> Result<()> {
        let Some(pending) = self.pending_option.as_ref().filter(|pending| {
            bundle.sequence == pending.batch.sequence && bundle.batch == pending.batch.digest()
        }) else {
            if self.last_option_resolution.as_ref() == Some(bundle) {
                return Ok(());
            }
            return Err(TierReject::Replay);
        };
        let owner_optional = bundle.disposition == Disposition::FencedAbort
            || (self.ownerless_expiry
                && matches!(pending.batch.kind, OptionBatchKind::Expiry { .. }));
        for ack in &bundle.acks {
            if owner_optional && ack.signatures[0] == ZERO_SIG {
                continue;
            }
            let owner = self
                .router
                .account_owner(&op(&ack.channel))
                .ok_or(TierReject::Allocation)?;
            if self.pq_orders.contains_key(&owner) {
                let message = option_ack_message(
                    &self.config,
                    &pending.batch,
                    bundle.disposition,
                    &ack.channel,
                )?;
                self.check_pq_slot(
                    owner,
                    &ack.channel,
                    SettlementAction::ChannelAcknowledgement,
                    &message,
                    delegated,
                    evidence,
                )?;
            }
        }
        Ok(())
    }

    fn check_pq_slot(
        &self,
        owner: Key,
        channel: &BtcOutPoint,
        action: SettlementAction,
        message: &Key,
        delegated: &[(BtcOutPoint, Key)],
        evidence: &mut Evidence<'_>,
    ) -> Result<()> {
        if delegated.iter().any(|(other, _)| other == channel) {
            return Err(TierReject::Signature);
        }
        self.pq_orders[&owner]
            .verify_intent(
                &action.intent(self.config, owner, message),
                evidence.remove(&op(channel)).ok_or(TierReject::Signature)?,
            )
            .map_err(|_| TierReject::Signature)
    }
}

fn with_evidence(event: Event, evidence: Vec<SettlementEvidence>) -> Event {
    if evidence.is_empty() {
        event
    } else {
        Event::PqSettlement {
            event: Box::new(event),
            evidence,
        }
    }
}

impl DurableTieredRouter {
    /// Enable once, after replaying the historical order-only policy.
    pub fn enable_pq_settlement(&mut self) -> super::D<bool> {
        self.ready()?;
        if self.state.pq_settlement {
            return Ok(false);
        }
        self.record(Event::EnablePqSettlement)?;
        Ok(true)
    }

    pub fn pq_settlement_required(&self, owner: &Key) -> super::D<bool> {
        self.ready()?;
        Ok(self.state.pq_settlement && self.state.pq_orders.contains_key(owner))
    }

    /// Preflight a pending UI signature. The durable event checks it against the
    /// actual batch, disposition and current epoch a second time before append.
    pub fn check_pq_settlement_signature(
        &self,
        owner: Key,
        action: SettlementAction,
        message: &Key,
        authorization: Option<&str>,
    ) -> super::D<()> {
        let required = self.pq_settlement_required(&owner)?;
        match (required, authorization) {
            (false, None) => Ok(()),
            (true, Some(encoded)) => {
                self.state.pq_orders[&owner]
                    .verify_intent(&action.intent(self.state.config, owner, message), encoded)
                    .map_err(|_| TierReject::Signature)?;
                Ok(())
            }
            _ => Err(TierReject::Signature.into()),
        }
    }

    pub fn prepare_pq(
        &mut self,
        sequence: u64,
        approvals: Vec<BatchApproval>,
        delegated: Vec<(BtcOutPoint, Key)>,
        evidence: Vec<SettlementEvidence>,
    ) -> super::D<()> {
        let event = if delegated.is_empty() {
            Event::Prepare {
                sequence,
                approvals,
            }
        } else {
            Event::PrepareDelegated {
                sequence,
                approvals,
                delegated,
            }
        };
        self.record(with_evidence(event, evidence)).map(|_| ())
    }

    pub fn resolve_pq(
        &mut self,
        bundle: AckBundle,
        delegated: Vec<(BtcOutPoint, Key)>,
        evidence: Vec<SettlementEvidence>,
    ) -> super::D<bool> {
        if self.acknowledgement(bundle.sequence)? == Some(&bundle) {
            return Ok(false);
        }
        let event = if delegated.is_empty() {
            Event::Resolve { bundle }
        } else {
            Event::ResolveDelegated { bundle, delegated }
        };
        match self.record(with_evidence(event, evidence))? {
            Reply::Resolved(applied) => Ok(applied),
            _ => unreachable!(),
        }
    }

    pub fn resolve_option_pq(
        &mut self,
        bundle: OptionAckBundle,
        now: u64,
        delegated: Vec<(BtcOutPoint, Key)>,
        evidence: Vec<SettlementEvidence>,
    ) -> super::D<bool> {
        self.ready()?;
        if self.state.last_option_resolution.as_ref() == Some(&bundle) {
            return Ok(false);
        }
        let event = if delegated.is_empty() {
            Event::ResolveOption { bundle, now }
        } else {
            Event::ResolveOptionDelegated {
                bundle,
                now,
                delegated,
            }
        };
        match self.record(with_evidence(event, evidence))? {
            Reply::Resolved(applied) => Ok(applied),
            _ => unreachable!(),
        }
    }
}
