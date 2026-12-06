//! Char integration shares the router's WAL lock and atomic frame boundary.
use super::*;
use crate::routing::char::*;
use shz_char::ingress::{EligibilityCut, IngressCandidate};
use shz_char::native::{NativeCharBackend, NativeError, NativeResolution, RpcTransport};
use shz_char::{
    BitcoinAnchor, Certificate, CommandBatch, Electorate, JournalCheckpoint, Proposal,
    ProposalContext, verify_certificate,
};

fn fault(error: impl std::fmt::Display) -> TieredDurableError {
    TieredDurableError::Char(error.to_string())
}

fn electorate_at(config: &GateConfig, anchor: BitcoinAnchor) -> Result<Electorate, String> {
    let e = &config.electorate;
    Electorate::new(
        e.network(),
        e.venue(),
        e.domain(),
        anchor,
        e.members().to_vec(),
    )
    .map_err(|e| e.to_string())
}

impl State {
    pub(super) fn apply(&mut self, event: Event) -> Result<Reply, TierReject> {
        match event {
            Event::CharActivate { config, base } => {
                if self.char_gate.is_some() || config.validate().is_err() || base.digest == [0; 32]
                {
                    return Err(TierReject::Scope);
                }
                if config.certified_window.is_some() && self.router.pending_orders() != 0 {
                    return Err(TierReject::Scope);
                }
                if self
                    .options
                    .as_ref()
                    .is_some_and(|desk| desk.oracle != config.oracle_key)
                {
                    return Err(TierReject::Scope);
                }
                for member in config.electorate.members() {
                    if member.operator == self.router.authority()
                        || self
                            .lanes
                            .values()
                            .any(|l| member.operator == l.peer || member.operator == l.monitor)
                        || self.router.account_books().any(|(key, _, _)| {
                            self.router.account_owner(key) == Some(member.operator)
                        })
                        || self.agents.as_ref().is_some_and(|agents| {
                            agents
                                .grants()
                                .any(|(_, state)| state.grant.agent == member.operator)
                        })
                    {
                        return Err(TierReject::Scope);
                    }
                }
                let first = config.first_ballot;
                let ordering_config = config
                    .ordering_config_hash(&self.config)
                    .map_err(|_| TierReject::Scope)?;
                let ingress = config
                    .ingress_policy
                    .as_ref()
                    .map(|_| IngressState::default());
                let mut anchors = BTreeMap::new();
                anchors.insert(
                    config.electorate.anchor().height,
                    config.electorate.anchor().block_hash,
                );
                self.char_gate = Some(GateState {
                    config,
                    ordering_config,
                    ingress,
                    next_ballot: first,
                    last_time_us: self.router.clock_us(),
                    parent: [0; 32],
                    logical_tip: JournalCheckpoint {
                        records: base.records,
                        digest: base.digest,
                    },
                    frozen: None,
                    admin_commands: BTreeSet::new(),
                    authorizations: BTreeMap::new(),
                    effects: BTreeMap::new(),
                    last: None,
                    last_envelope: None,
                    anchors,
                });
                Ok(Reply::Unit)
            }
            Event::CharApply { envelope } => {
                let (next, _) = self
                    .validate_segment(&envelope)
                    .map_err(|_| TierReject::Scope)?;
                *self = next;
                Ok(Reply::Unit)
            }
            Event::CharFreeze { reason } => {
                let gate = self.char_gate.as_mut().ok_or(TierReject::Scope)?;
                gate.frozen = Some(bounded_reason(&reason));
                Ok(Reply::Unit)
            }
            Event::CharEffectClaim { effect } => {
                self.validate_effect(&effect)
                    .map_err(|_| TierReject::Scope)?;
                self.char_gate
                    .as_mut()
                    .unwrap()
                    .effects
                    .insert(effect.id, effect);
                Ok(Reply::Unit)
            }
            Event::CharEffectComplete { id, receipt } => {
                if receipt == [0; 32] {
                    return Err(TierReject::Scope);
                }
                let old = self
                    .char_gate
                    .as_mut()
                    .ok_or(TierReject::Scope)?
                    .effects
                    .get_mut(&id)
                    .ok_or(TierReject::Replay)?;
                if old.receipt.is_some_and(|r| r != receipt) {
                    return Err(TierReject::Replay);
                }
                old.receipt = Some(receipt);
                Ok(Reply::Unit)
            }
            _ if self.char_gate.is_some() => Err(TierReject::Scope),
            _ => self.apply_plain(event),
        }
    }

    fn proposal_for(
        &self,
        batch: &CommandBatch,
        window: (u64, u64),
        anchor: BitcoinAnchor,
    ) -> Result<(Proposal, Self, Vec<CommandOutcome>), String> {
        let gate = self.char_gate.as_ref().ok_or("Char gate is inactive")?;
        if let Some(reason) = &gate.frozen {
            return Err(format!("sequencer frozen: {reason}"));
        }
        batch.validate().map_err(|e| e.to_string())?;
        ensure_json_bound(batch, MAX_ROUTER_COMMAND_JSON_BYTES)?;
        let authenticated = batch
            .commands
            .iter()
            .map(AuthenticatedCommand::decode)
            .collect::<Result<Vec<_>, _>>()?;
        let trading_policy = gate.config.certified_window.filter(|_| {
            matches!(&authenticated[0].event, Event::AdmitIngressCut { .. })
        });
        if gate.config.certified_window.is_some() && trading_policy.is_none()
            && authenticated.iter().any(|command| {
                matches!(command.event, Event::AdmitIngressCut { .. } | Event::Process { .. })
                    || IngressSubmission::from_event(&command.event).is_some()
            }) {
            return Err("trading and scheduling require a dedicated certified window".into());
        }
        if gate
            .anchors
            .get(&anchor.height)
            .is_some_and(|hash| *hash != anchor.block_hash)
        {
            return Err("conflicting historical block anchor".into());
        }
        if anchor.height < gate.config.electorate.anchor().height {
            return Err("anchor precedes enrollment".into());
        }
        let electorate = electorate_at(&gate.config, anchor)?;
        let before = gate.logical_tip;
        let after = advance_log(before, batch)?;
        let context = ProposalContext {
            network: electorate.network(),
            venue: electorate.venue(),
            domain: electorate.domain(),
            ballot: gate.next_ballot,
            snapshot: electorate.id(),
            anchor,
            parent: gate.parent,
            config: gate.ordering_config,
            execution_policy: self.router.execution_policy_id(),
            tariff: self.router.tariff().id(),
        };
        let mut next = self.clone();
        let mut outcomes = Vec::new();
        let mut logical = self.router.clock_us().max(gate.last_time_us);
        let mut marks = Vec::new();
        let mut window_end = 0usize;
        let mut window_count = 0usize;
        for (index, (command, auth)) in batch.commands.iter().zip(authenticated).enumerate() {
            if let Some(policy) = trading_policy
                && index == window_end {
                let Event::AdmitIngressCut { cut, candidates } = &auth.event else {
                    return Err("checkpoint contains interleaved control or scheduling command".into());
                };
                window_count += 1;
                if window_count > policy.checkpoint_windows() {
                    return Err("checkpoint window count exceeds pinned policy".into());
                }
                let expected = policy.plan(
                    cut.clone(), candidates.clone(), next.router.pending_due(cut.cutoff_us),
                )?;
                window_end = index.checked_add(expected.commands.len())
                    .ok_or("checkpoint command overflow")?;
                if batch.commands.get(index..window_end) != Some(expected.commands.as_slice()) {
                    return Err("proposal differs from the mandatory certified window".into());
                }
            }
            if command.logical_time_us < logical
                || (logical != 0
                    && command.logical_time_us - logical > gate.config.max_clock_step_us)
            {
                return Err(
                    "certified logical clock is backdated or advances beyond policy".into(),
                );
            }
            logical = command.logical_time_us;
            auth.authenticate(
                command,
                &gate.ordering_config,
                &self.router.authority(),
                &gate.config.oracle_key,
            )?;
            if auth.requires_admin() {
                let digest = auth.admin_message(&gate.ordering_config, command.logical_time_us)?;
                if !next
                    .char_gate
                    .as_mut()
                    .unwrap()
                    .admin_commands
                    .insert(digest)
                {
                    return Err("operator authorization has already been consumed".into());
                }
            }
            if let Event::Mark { mark, .. } = &auth.event {
                marks.extend(mark.packet_digest);
            }
            match &auth.event {
                Event::Register { allocation, lane }
                    if gate.config.electorate.members().iter().any(|m| {
                        [allocation.owner, lane.peer, lane.monitor].contains(&m.operator)
                    }) =>
                {
                    return Err(
                        "application signer cannot become a trader or lane custody key".into(),
                    );
                }
                Event::EnableOptions { oracle_key, .. }
                    if *oracle_key != gate.config.oracle_key =>
                {
                    return Err("options oracle differs from independent pinned oracle".into());
                }
                Event::GrantAgent { grant, .. }
                    if gate
                        .config
                        .electorate
                        .members()
                        .iter()
                        .any(|member| member.operator == grant.agent) =>
                {
                    return Err(
                        "application signer cannot become a delegated trader or approval key"
                            .into(),
                    );
                }
                _ => (),
            }
            // Event clocks and scheduler steps remain explicit. A timestamp alone
            // does not drain queues or process a cancel ahead of a certified take.
            let abort_sequence = match &auth.event {
                Event::Expire { bundle }
                | Event::Resolve { bundle }
                | Event::ResolveDelegated { bundle, .. }
                    if bundle.disposition == Disposition::FencedAbort =>
                {
                    Some(bundle.sequence)
                }
                _ => None,
            };
            if abort_sequence.is_some_and(|seq| {
                next.char_gate
                    .as_ref()
                    .unwrap()
                    .authorizations
                    .values()
                    .any(|effect| effect.batch_sequence == seq)
            }) {
                return Err("cannot abort a batch with an ordered settlement authorization".into());
            }
            if let Some(payload) = auth.ingress_payload()?
                && let Some(ingress) = next.char_gate.as_mut().unwrap().ingress.as_mut()
            {
                ingress.consume(&payload, command.logical_time_us)?;
            }
            let result = match auth.event {
                Event::AuthorizeSettlement { effect } => {
                    next.authorize_effect(effect)?;
                    Ok(Reply::Unit)
                }
                Event::AdmitIngressCut { cut, candidates } => {
                    let gate = next.char_gate.as_mut().unwrap();
                    let policy = gate
                        .config
                        .ingress_policy
                        .as_ref()
                        .ok_or("ingress policy is inactive")?;
                    gate.ingress
                        .as_mut()
                        .ok_or("ingress state is inactive")?
                        .admit(policy, &cut, &candidates, command.logical_time_us)?;
                    Ok(Reply::Unit)
                }
                event => next.apply_plain(event),
            };
            let (accepted, detail) = match result {
                Ok(reply) => (true, describe_reply(reply)),
                Err(reason) => (false, format!("{reason:?}")),
            };
            outcomes.push(CommandOutcome {
                index,
                accepted,
                detail,
            });
            if trading_policy.is_some_and(|policy| policy.is_checkpoint())
                && index + 1 == window_end {
                next.validate_replay_invariants()?;
            }
        }
        if trading_policy.is_some() && window_end != batch.commands.len() {
            return Err("incomplete certified checkpoint".into());
        }
        next.validate_replay_invariants()?;
        let mut proposal = Proposal::new(
            context,
            batch,
            window,
            execution_root(&gate.ordering_config, before),
            execution_root(&gate.ordering_config, after),
            before,
            after,
        )
        .map_err(|e| e.to_string())?;
        proposal.mark_root = tagged_hash(b"SHZ/CHAR/MARK-INPUTS/V1", &marks);
        proposal.risk_root = next.risk_root();
        proposal.batch_root = next.batches_root();
        proposal.clearing_root = next.clearing_root()?;
        Ok((proposal, next, outcomes))
    }

    fn validate_replay_invariants(&self) -> Result<(), String> {
        // A claimed external send permanently pins its approved clearing vector.
        // Check after every command batch, including changes in other asset desks.
        for effect in self.char_gate.as_ref().unwrap().authorizations.values() {
            self.validate_effect_authorization(effect)?;
        }
        // Every account and the multilateral pool must still conserve satoshis.
        for (_, _, balance) in self.router.account_books() {
            if !balance.conserved() {
                return Err("account conservation failed".into());
            }
        }
        let book: i128 = self
            .router
            .account_books()
            .map(|(_, p, _)| p.book_value())
            .sum();
        if self
            .clearing
            .as_ref()
            .is_some_and(|c| c.summary(book).identity != 0)
        {
            return Err("clearing identity failed".into());
        }
        Ok(())
    }

    fn risk_root(&self) -> Key {
        let mut bytes = Vec::new();
        for ((txid, vout), position, balance) in self.router.account_books() {
            bytes.extend(txid);
            bytes.extend(vout.to_le_bytes());
            for n in [
                balance.cap,
                balance.free,
                balance.resting,
                balance.pending,
                balance.committed,
                balance.paid_fees,
            ] {
                bytes.extend(n.to_le_bytes());
            }
            bytes.extend(balance.realized_pnl.to_le_bytes());
            let lots: Vec<_> = position.lots().collect();
            bytes.extend((lots.len() as u64).to_le_bytes());
            for lot in lots {
                bytes.push(if lot.side == crate::OrderSide::Long {
                    1
                } else {
                    2
                });
                for n in [lot.qty, lot.price, lot.margin, lot.opp_margin] {
                    bytes.extend(n.to_le_bytes());
                }
            }
        }
        tagged_hash(b"SHZ/CHAR/PERP-RISK/V1", &bytes)
    }
    fn batches_root(&self) -> Key {
        let mut bytes = Vec::new();
        bytes.extend(self.next_resolution.to_le_bytes());
        for (sequence, entry) in &self.batches {
            bytes.extend(sequence.to_le_bytes());
            bytes.extend(entry.batch.digest());
            bytes.push(match entry.phase {
                Phase::Sealed => 1,
                Phase::Prepared => 2,
                Phase::Committed => 3,
                Phase::Aborted => 4,
            });
        }
        if let Some(pending) = &self.pending_option {
            bytes.push(5);
            bytes.extend(pending.batch.digest());
        }
        tagged_hash(b"SHZ/CHAR/BATCHES/V1", &bytes)
    }
    fn clearing_root(&self) -> Result<Key, String> {
        // ClearingState contains tuple-key maps, so serialize each canonical row.
        let mut bytes = Vec::new();
        let book: i128 = self
            .router
            .account_books()
            .map(|(_, p, _)| p.book_value())
            .sum();
        if let Some(state) = &self.clearing {
            bytes.extend(serde_json::to_vec(&state.summary(book)).map_err(|e| e.to_string())?);
            for ((txid, vout), _, _) in self.router.account_books() {
                bytes.extend(txid);
                bytes.extend(vout.to_le_bytes());
                bytes.extend(
                    state
                        .claim(&BtcOutPoint {
                            txid: *txid,
                            vout: *vout,
                        })
                        .to_le_bytes(),
                );
            }
        }
        for entry in self.batches.values() {
            if let Some(report) = &entry.clearing {
                bytes.extend(report.digest());
            }
        }
        Ok(tagged_hash(b"SHZ/CHAR/CLEARING/V1", &bytes))
    }

    fn validate_segment(
        &self,
        envelope: &SequencedBatch,
    ) -> Result<(Self, Vec<CommandOutcome>), String> {
        let gate = self.char_gate.as_ref().ok_or("Char gate inactive")?;
        let p = &envelope.proposal;
        p.validate_payload(&envelope.commands)
            .map_err(|e| e.to_string())?;
        let electorate = electorate_at(&gate.config, p.context.anchor)?;
        verify_certificate(p, &envelope.certificate, &electorate).map_err(|e| e.to_string())?;
        match (&gate.config.mode, &envelope.evidence) {
            (EvidenceMode::Native, NativeEvidence::Node { observation }) => {
                observation.verify_binding(p).map_err(|e| e.to_string())?;
                if observation.confirmations < gate.config.min_confirmations
                    || observation.genesis != p.context.network
                    || observation.total_weight as u128
                        != electorate.total_weight().map_err(|e| e.to_string())?
                {
                    return Err("native stake enrollment or confirmation mismatch".into());
                }
                for (anchor, weight) in &observation.members {
                    if electorate
                        .member(anchor)
                        .is_none_or(|m| m.weight != *weight)
                    {
                        return Err("native voter differs from pinned enrollment".into());
                    }
                }
            }
            #[cfg(feature = "char-regtest")]
            (EvidenceMode::MockRegtest, NativeEvidence::MockRegtest { proposal })
                if *proposal == p.digest().map_err(|e| e.to_string())? => {}
            _ => return Err("native evidence mode mismatch".into()),
        }
        let (expected, mut next, outcomes) = self.proposal_for(
            &envelope.commands,
            (p.window_start_us, p.window_end_us),
            p.context.anchor,
        )?;
        if expected != *p {
            return Err("proposal differs from deterministic router replay".into());
        }
        let next_gate = next.char_gate.as_mut().unwrap();
        next_gate.next_ballot = gate.next_ballot.checked_add(1).ok_or("ballot overflow")?;
        next_gate.parent = p.digest().map_err(|e| e.to_string())?;
        next_gate.logical_tip = p.journal_after;
        next_gate.last_time_us = envelope.commands.commands.last().unwrap().logical_time_us;
        next_gate
            .anchors
            .insert(p.context.anchor.height, p.context.anchor.block_hash);
        next_gate.last = Some(ApplyReceipt {
            ballot: p.context.ballot,
            proposal: next_gate.parent,
            logical_tip: p.journal_after,
            physical_records: 0,
            physical_digest: [0; 32],
            replayed: false,
            outcomes: outcomes.clone(),
        });
        next_gate.last_envelope = Some(envelope.clone());
        Ok((next, outcomes))
    }

    fn validate_effect(&self, effect: &EffectRecord) -> Result<(), String> {
        let gate = self.char_gate.as_ref().ok_or("Char gate inactive")?;
        if gate.frozen.is_some() || gate.last.is_none() {
            return Err("sequencer has no live authorization".into());
        }
        if gate.effects.contains_key(&effect.id) || effect.receipt.is_some() {
            return Err("operation already claimed".into());
        }
        if gate.authorizations.get(&effect.id) != Some(effect) {
            return Err("payment lacks prior ordered settlement authorization".into());
        }
        self.validate_effect_authorization(effect)
    }
    fn authorize_effect(&mut self, effect: EffectRecord) -> Result<(), String> {
        if effect.receipt.is_some() {
            return Err("settlement authorization cannot contain a send receipt".into());
        }
        self.validate_effect_authorization(&effect)?;
        let gate = self.char_gate.as_mut().ok_or("Char gate inactive")?;
        if gate
            .authorizations
            .get(&effect.id)
            .is_some_and(|old| *old != effect)
        {
            return Err("settlement authorization ID conflict".into());
        }
        gate.authorizations.insert(effect.id, effect);
        Ok(())
    }
    fn validate_effect_authorization(&self, effect: &EffectRecord) -> Result<(), String> {
        let gate = self.char_gate.as_ref().ok_or("Char gate inactive")?;
        let entry = self
            .batches
            .get(&effect.batch_sequence)
            .ok_or("unknown batch")?;
        if !matches!(entry.phase, Phase::Prepared | Phase::Committed)
            || entry.batch.digest() != effect.batch
        {
            return Err("batch lacks owner approvals".into());
        }
        let clearing = match entry.phase {
            Phase::Prepared => self
                .plan_clearing(&entry.batch, Disposition::Commit)
                .map_err(|e| format!("{e:?}"))?
                .map(|p| p.report),
            _ => entry.clearing.clone(),
        }
        .ok_or("effect requires multilateral clearing")?;
        let row = clearing
            .rows
            .iter()
            .find(|r| r.channel == effect.channel)
            .ok_or("missing clearing lane")?;
        if effect.id
            != effect_id(
                &gate.config.electorate.venue(),
                &self.config,
                &effect.batch,
                &effect.channel,
            )
            || effect.authorization != clearing.digest()
            || effect.amount_sats != row.net as i128
        {
            return Err("effect differs from authorized clearing vector".into());
        }
        Ok(())
    }
}

fn describe_reply(reply: Reply) -> String {
    match reply {
        Reply::Due(due) => format!("due:{due}"),
        Reply::Outcome(out) => format!("{out:?}"),
        Reply::Batch(batch) => batch.map_or("no_batch".into(), |b| {
            format!("sealed:{}:{}", b.sequence(), hex::encode(b.digest()))
        }),
        Reply::Unit => "accepted".into(),
        Reply::Resolved(changed) => format!("resolved:{changed}"),
        Reply::Key(key) => hex::encode(key),
        Reply::Option(out) => format!("{out:?}"),
        Reply::OptionBatch(batch) => format!("option_batch:{}", hex::encode(batch.digest())),
        Reply::Pulled(a, b) => format!("pulled:{}:{}", a.len(), b.len()),
    }
}

impl DurableTieredRouter {
    /// Assemble a V2 trading ballot. Proposers, voters and consumers still
    /// validate it against their own journal, including receipt verification.
    pub fn char_plan_window(
        &self,
        cutoff_us: u64,
        candidates: Vec<IngressCandidate>,
    ) -> D<CommandBatch> {
        self.ready()?;
        let gate = self.state.char_gate.as_ref().ok_or_else(|| fault("Char inactive"))?;
        if let Some(reason) = &gate.frozen {
            return Err(fault(format!("sequencer frozen: {reason}")));
        }
        let policy = gate.config.certified_window
            .ok_or_else(|| fault("certified window policy is inactive"))?;
        policy.check_cut(cutoff_us, candidates.len()).map_err(fault)?;
        let receipt_policy = gate.config.ingress_policy.as_ref()
            .ok_or_else(|| fault("ingress policy is inactive"))?;
        let cut = EligibilityCut::build(receipt_policy, cutoff_us, &candidates).map_err(fault)?;
        policy.plan(cut, candidates, self.state.router.pending_due(cutoff_us)).map_err(fault)
    }

    /// Compute the next window against a read-only replay of the complete
    /// pending prefix. Only the checkpoint policy can use this API.
    pub fn char_plan_window_after(
        &self,
        prefix: &CommandBatch,
        anchor: BitcoinAnchor,
        cutoff_us: u64,
        candidates: Vec<IngressCandidate>,
    ) -> D<CommandBatch> {
        self.ready()?;
        let gate = self.state.char_gate.as_ref().ok_or_else(|| fault("Char inactive"))?;
        let policy = gate.config.certified_window
            .filter(|policy| policy.is_checkpoint())
            .ok_or_else(|| fault("checkpoint policy is inactive"))?;
        let first = prefix.commands.first().ok_or_else(|| fault("empty prefix"))?;
        let last = prefix.commands.last().ok_or_else(|| fault("empty prefix"))?;
        if cutoff_us <= last.logical_time_us {
            return Err(fault("window does not follow prefix"));
        }
        let start = first.logical_time_us;
        let end = last.logical_time_us.checked_add(1).ok_or_else(|| fault("clock overflow"))?;
        if !matches!(AuthenticatedCommand::decode(first).map_err(fault)?.event, Event::AdmitIngressCut { .. }) {
            return Err(fault("prefix must contain only trading windows"));
        }
        let (_, shadow, _) = self.state.proposal_for(prefix, (start, end), anchor).map_err(fault)?;
        policy.check_cut(cutoff_us, candidates.len()).map_err(fault)?;
        let receipt_policy = gate.config.ingress_policy.as_ref()
            .ok_or_else(|| fault("ingress policy is inactive"))?;
        let cut = EligibilityCut::build(receipt_policy, cutoff_us, &candidates).map_err(fault)?;
        let planned = policy.plan(cut, candidates, shadow.router.pending_due(cutoff_us)).map_err(fault)?;
        let mut all = prefix.commands.clone();
        all.extend(planned.commands.iter().cloned());
        let all = CommandBatch::new(all).map_err(fault)?;
        self.state.proposal_for(&all, (start, cutoff_us.checked_add(1).ok_or_else(|| fault("clock overflow"))?), anchor)
            .map_err(fault)?;
        Ok(planned)
    }

    /// Persist the pinned committee before accepting any Char-ordered operations.
    /// After activation ordinary mutators reject; re-opening requires a pinned WAL tip.
    pub fn enable_char(&mut self, config: GateConfig) -> D<bool> {
        self.ready()?;
        config.validate().map_err(fault)?;
        if let Some(gate) = &self.state.char_gate {
            if gate.ordering_config
                == config
                    .ordering_config_hash(&self.state.config)
                    .map_err(fault)?
            {
                return Ok(false);
            }
            return Err(fault("active Char configuration is immutable"));
        }
        let event = Event::CharActivate {
            config,
            base: self.tip,
        };
        let mut next = self.state.clone();
        next.apply(event.clone())
            .map_err(TieredDurableError::from)?;
        self.append(&event)?;
        self.state = next;
        Ok(true)
    }
    pub fn char_status(&self) -> D<Option<GateStatus>> {
        self.ready()?;
        let Some(g) = self.state.char_gate.as_ref() else {
            return Ok(None);
        };
        let ingress = match (&g.ingress, &g.config.ingress_policy) {
            (Some(state), Some(policy)) => Some(state.status(policy).map_err(fault)?),
            (None, None) => None,
            _ => return Err(fault("ingress configuration invariant")),
        };
        Ok(Some(GateStatus {
            mode: g.config.mode,
            next_ballot: g.next_ballot,
            last_time_us: g.last_time_us,
            parent: g.parent,
            logical_tip: g.logical_tip,
            frozen: g.frozen.clone(),
            authorized_effects: g.authorizations.len(),
            pending_effects: g.effects.values().filter(|e| e.receipt.is_none()).count(),
            completed_effects: g.effects.values().filter(|e| e.receipt.is_some()).count(),
            production_ready: false,
            ingress,
            certified_window: g.config.certified_window,
        }))
    }
    /// Full immutable ordering configuration, including committee and ingress.
    /// Use this hash when creating signed administrative Char commands.
    pub fn char_config_hash(&self) -> D<Key> {
        self.ready()?;
        Ok(self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?
            .ordering_config)
    }
    /// Complete certified payloads awaiting their ordered submission attempt.
    pub fn char_pending_ingress(&self) -> D<Vec<PendingIngress>> {
        self.ready()?;
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        Ok(gate
            .ingress
            .as_ref()
            .ok_or_else(|| fault("ingress policy is inactive"))?
            .pending())
    }
    pub fn char_propose(&self, commands: &CommandBatch, window: (u64, u64)) -> D<Proposal> {
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        let anchor = gate
            .last_envelope
            .as_ref()
            .map(|e| e.proposal.context.anchor)
            .unwrap_or(gate.config.electorate.anchor());
        self.char_propose_at(commands, window, anchor)
    }
    pub fn char_propose_at(
        &self,
        commands: &CommandBatch,
        window: (u64, u64),
        anchor: BitcoinAnchor,
    ) -> D<Proposal> {
        self.ready()?;
        self.state
            .proposal_for(commands, window, anchor)
            .map(|x| x.0)
            .map_err(fault)
    }
    pub fn char_electorate_at(&self, anchor: BitcoinAnchor) -> D<Electorate> {
        self.ready()?;
        electorate_at(
            &self
                .state
                .char_gate
                .as_ref()
                .ok_or_else(|| fault("Char inactive"))?
                .config,
            anchor,
        )
        .map_err(fault)
    }
    /// Check the entire accepted Bitcoin history before producing another signature.
    /// Reorg and unavailable ancestry persist a freeze in the protected journal.
    pub fn char_check_native_history<T: RpcTransport>(
        &mut self,
        backend: &mut NativeCharBackend<T>,
    ) -> D<()> {
        self.ready()?;
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        if gate.config.mode != EvidenceMode::Native || gate.frozen.is_some() {
            return Err(fault("native sequencer inactive or frozen"));
        }
        let anchors: Vec<_> = gate
            .anchors
            .iter()
            .map(|(height, hash)| BitcoinAnchor {
                height: *height,
                block_hash: *hash,
            })
            .collect();
        if let Err(error) = backend.check_anchors(&anchors) {
            self.char_freeze(&format!("anchor check: {error}"))?;
            return Err(fault(error));
        }
        Ok(())
    }
    /// Inspect the current native ballot without accepting a skip, a null vote,
    /// or a timeout as authority to change the application cursor.
    pub fn char_check_native_cursor<T: RpcTransport>(
        &mut self,
        backend: &mut NativeCharBackend<T>,
    ) -> D<()> {
        self.ready()?;
        let gate = self.state.char_gate.as_ref().ok_or_else(|| fault("Char inactive"))?;
        if gate.config.mode != EvidenceMode::Native
            || gate.config.electorate.domain() != backend.domain().hash
            || gate.frozen.is_some()
        {
            return Err(fault("native sequencer inactive, mismatched, or frozen"));
        }
        backend.check_regtest().map_err(fault)?;
        let ballot = gate.next_ballot;
        let mut rows = backend.resolutions(ballot, ballot).map_err(fault)?;
        let reason = match rows.pop().ok_or_else(|| fault("missing native resolution"))? {
            NativeResolution::UnsafeSkip { .. } => NativeError::UnsafeSkip,
            NativeResolution::Decision(decision) if decision.payload.is_empty() => {
                NativeError::NullDecision
            }
            _ => return Ok(()),
        };
        self.char_freeze(&format!("ballot {ballot}: {reason}"))?;
        Err(fault(reason))
    }
    fn char_append_envelope(&mut self, envelope: SequencedBatch) -> D<ApplyReceipt> {
        self.ready()?;
        let event = Event::CharApply {
            envelope: Box::new(envelope),
        };
        ensure_json_bound(&event, MAX_FRAME).map_err(fault)?;
        let Event::CharApply { envelope } = &event else {
            unreachable!()
        };
        envelope
            .proposal
            .validate_payload(&envelope.commands)
            .map_err(fault)?;
        let enrolled = self.char_electorate_at(envelope.proposal.context.anchor)?;
        verify_certificate(&envelope.proposal, &envelope.certificate, &enrolled).map_err(fault)?;
        let digest = envelope.proposal.digest().map_err(fault)?;
        if let Some(gate) = &self.state.char_gate {
            if gate.frozen.is_some() {
                return Err(fault("sequencer frozen"));
            }
            if let Some(last) = gate.last.as_ref().filter(|last| {
                last.ballot == envelope.proposal.context.ballot && last.proposal == digest
            }) {
                let mut receipt = last.clone();
                receipt.replayed = true;
                receipt.physical_records = self.tip.records;
                receipt.physical_digest = self.tip.digest;
                return Ok(receipt);
            }
        }
        let (next, _) = self.state.validate_segment(envelope).map_err(fault)?;
        self.append(&event)?;
        self.state = next;
        let mut receipt = self.state.char_gate.as_ref().unwrap().last.clone().unwrap();
        receipt.physical_records = self.tip.records;
        receipt.physical_digest = self.tip.digest;
        Ok(receipt)
    }
    #[cfg(feature = "char-regtest")]
    pub fn char_apply_mock(
        &mut self,
        proposal: Proposal,
        commands: CommandBatch,
        certificate: Certificate,
    ) -> D<ApplyReceipt> {
        if self
            .state
            .char_gate
            .as_ref()
            .is_none_or(|g| g.config.mode != EvidenceMode::MockRegtest)
        {
            return Err(fault("mock mode is disabled"));
        }
        let digest = proposal.digest().map_err(fault)?;
        self.char_append_envelope(SequencedBatch {
            proposal,
            commands,
            certificate,
            evidence: NativeEvidence::MockRegtest { proposal: digest },
        })
    }
    pub fn char_apply_native<T: RpcTransport>(
        &mut self,
        backend: &mut NativeCharBackend<T>,
        proposal: Proposal,
        commands: CommandBatch,
        certificate: Certificate,
    ) -> D<ApplyReceipt> {
        self.ready()?;
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        if gate.config.mode != EvidenceMode::Native {
            return Err(fault("native mode is disabled"));
        }
        if gate.frozen.is_some() {
            return Err(fault("sequencer frozen"));
        }
        let electorate = electorate_at(&gate.config, proposal.context.anchor).map_err(fault)?;
        verify_certificate(&proposal, &certificate, &electorate).map_err(fault)?;
        proposal.validate_payload(&commands).map_err(fault)?;
        let anchors: Vec<_> = gate
            .anchors
            .iter()
            .map(|(height, hash)| BitcoinAnchor {
                height: *height,
                block_hash: *hash,
            })
            .collect();
        let min = gate.config.min_confirmations;
        if let Err(error) = backend.check_anchors(&anchors) {
            self.char_freeze(&format!("anchor check: {error}"))?;
            return Err(fault(error));
        }
        backend.verify_electorate(&electorate).map_err(fault)?;
        let observation = match backend.observe_decision(&proposal, min) {
            Ok(Some(observation)) => observation,
            Ok(None) => return Err(fault("native ballot unresolved")),
            Err(error) => {
                if proposal.context.ballot == gate.next_ballot
                    && matches!(error, NativeError::UnsafeSkip | NativeError::NullDecision)
                {
                    self.char_freeze(&format!("ballot {}: {error}", proposal.context.ballot))?;
                }
                return Err(fault(error));
            }
        };
        self.char_append_envelope(SequencedBatch {
            proposal,
            commands,
            certificate,
            evidence: NativeEvidence::Node {
                observation: Box::new(observation),
            },
        })
    }
    pub fn char_freeze(&mut self, reason: &str) -> D<()> {
        self.ready()?;
        if self.state.char_gate.is_none() {
            return Err(fault("Char inactive"));
        }
        let event = Event::CharFreeze {
            reason: bounded_reason(reason),
        };
        self.append(&event)?;
        self.state.apply(event).map_err(TieredDurableError::from)?;
        Ok(())
    }
    pub fn char_effects(&self) -> D<Vec<EffectRecord>> {
        self.ready()?;
        Ok(self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?
            .effects
            .values()
            .cloned()
            .collect())
    }
    pub fn char_authorized_effects(&self) -> D<Vec<EffectRecord>> {
        self.ready()?;
        Ok(self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?
            .authorizations
            .values()
            .cloned()
            .collect())
    }
    /// The original certified envelope, including independently verified native
    /// evidence when the gate was enrolled in native mode.
    pub fn char_current_envelope(&self) -> D<SequencedBatch> {
        self.ready()?;
        self.state
            .char_gate
            .as_ref()
            .and_then(|gate| gate.last_envelope.clone())
            .ok_or_else(|| fault("no accepted Char proposal"))
    }
    /// Export the live prepared reservation for an effect explicitly authorized
    /// in the current proposal. Never infer authorization from a clearing plan.
    pub fn char_settlement_reservation(&self, effect: &EffectRecord) -> D<SettlementReservation> {
        let envelope = self.char_current_envelope()?;
        parity::accepted_effect_binding(self, &envelope.proposal, &envelope.commands, effect)
            .map_err(fault)?;
        self.state
            .validate_effect_authorization(effect)
            .map_err(fault)?;
        let entry = self
            .state
            .batches
            .get(&effect.batch_sequence)
            .filter(|entry| entry.phase == Phase::Prepared)
            .ok_or_else(|| fault("settlement reservation is no longer prepared"))?;
        let account = entry
            .batch
            .accounts()
            .iter()
            .find(|account| account.channel == effect.channel)
            .ok_or_else(|| fault("settlement account is missing"))?;
        let key = op(&effect.channel);
        let lane = self
            .state
            .lanes
            .get(&key)
            .ok_or_else(|| fault("settlement lane is missing"))?;
        let balance = self
            .state
            .router
            .account_balance(&key)
            .ok_or_else(|| fault("settlement balance is missing"))?;
        let report = self
            .state
            .plan_clearing(&entry.batch, Disposition::Commit)
            .map_err(|e| fault(format!("{e:?}")))?
            .ok_or_else(|| fault("clearing reservation is missing"))?
            .report;
        let row = report
            .row(&effect.channel)
            .ok_or_else(|| fault("settlement clearing row is missing"))?;
        Ok(SettlementReservation {
            effect: effect.clone(),
            owner: account.owner,
            peer: lane.peer,
            monitor: lane.monitor,
            head: lane.head,
            collateral_sats: balance.cap,
            pending_sats: balance.pending,
            batch_margin_sats: account.margin_sats,
            batch_fee_sats: account.fee_sats,
            collected_sats: row.collected,
            paid_sats: row.paid,
        })
    }
    pub fn char_effect_template(&self, sequence: u64, channel: BtcOutPoint) -> D<EffectRecord> {
        self.ready()?;
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        let entry = self
            .state
            .batches
            .get(&sequence)
            .ok_or_else(|| fault("unknown batch"))?;
        let clearing = if entry.phase == Phase::Prepared {
            self.state
                .plan_clearing(&entry.batch, Disposition::Commit)
                .map_err(|e| fault(format!("{e:?}")))?
                .map(|p| p.report)
        } else {
            entry.clearing.clone()
        }
        .ok_or_else(|| fault("clearing unavailable"))?;
        let row = clearing
            .rows
            .iter()
            .find(|r| r.channel == channel)
            .ok_or_else(|| fault("missing clearing row"))?;
        let batch = entry.batch.digest();
        Ok(EffectRecord {
            id: effect_id(
                &gate.config.electorate.venue(),
                &self.state.config,
                &batch,
                &channel,
            ),
            batch_sequence: sequence,
            batch,
            channel,
            authorization: clearing.digest(),
            amount_sats: row.net as i128,
            receipt: None,
        })
    }
    fn char_claim(&mut self, effect: EffectRecord) -> D<bool> {
        self.ready()?;
        if let Some(old) = self
            .state
            .char_gate
            .as_ref()
            .and_then(|g| g.effects.get(&effect.id))
        {
            let mut bare = old.clone();
            bare.receipt = None;
            if serde_json::to_vec(&bare).map_err(fault)?
                != serde_json::to_vec(&effect).map_err(fault)?
            {
                return Err(fault("operation ID reused with different authorization"));
            }
            return Ok(false); // Caller must reconcile; this never authorizes another send.
        }
        self.state.validate_effect(&effect).map_err(fault)?;
        let event = Event::CharEffectClaim { effect };
        self.append(&event)?;
        self.state.apply(event).map_err(TieredDurableError::from)?;
        Ok(true)
    }
    #[cfg(feature = "char-regtest")]
    pub fn char_claim_effect_mock(&mut self, effect: EffectRecord) -> D<bool> {
        if self
            .state
            .char_gate
            .as_ref()
            .is_none_or(|g| g.config.mode != EvidenceMode::MockRegtest)
        {
            return Err(fault("mock mode disabled"));
        }
        self.char_claim(effect)
    }
    pub fn char_claim_effect_native<T: RpcTransport>(
        &mut self,
        backend: &mut NativeCharBackend<T>,
        effect: EffectRecord,
    ) -> D<bool> {
        let gate = self
            .state
            .char_gate
            .as_ref()
            .ok_or_else(|| fault("Char inactive"))?;
        if gate.config.mode != EvidenceMode::Native || gate.frozen.is_some() {
            return Err(fault("native sequencer inactive or frozen"));
        }
        let last = gate
            .last_envelope
            .as_ref()
            .ok_or_else(|| fault("no accepted native proposal"))?
            .proposal
            .clone();
        let anchors: Vec<_> = gate
            .anchors
            .iter()
            .map(|(h, k)| BitcoinAnchor {
                height: *h,
                block_hash: *k,
            })
            .collect();
        let min = gate.config.min_confirmations;
        if let Err(error) = backend.check_anchors(&anchors) {
            self.char_freeze(&format!("settlement anchor: {error}"))?;
            return Err(fault(error));
        }
        backend
            .observe_decision(&last, min)
            .map_err(fault)?
            .ok_or_else(|| fault("native decision disappeared"))?;
        self.char_claim(effect)
    }
    /// Records an external adapter's reconciliation receipt. Claims survive freezes
    /// and restarts, including operations whose external result is still unknown.
    pub fn char_complete_effect(&mut self, id: Key, receipt: Key) -> D<()> {
        self.ready()?;
        let event = Event::CharEffectComplete { id, receipt };
        let mut next = self.state.clone();
        next.apply(event.clone())
            .map_err(TieredDurableError::from)?;
        self.append(&event)?;
        self.state = next;
        Ok(())
    }
}

impl DurableTieredRouter {
    pub fn char_shadow_checkpoint(&self) -> D<crate::routing::char_shadow::ShadowCheckpoint> {
        self.ready()?;
        Ok(crate::routing::char_shadow::ShadowCheckpoint{version:1,source_config:self.state.config,tip:self.tip,
            risk_root:self.state.risk_root(),batches_root:self.state.batches_root(),clearing_root:self.state.clearing_root().map_err(fault)?,
            authority:"observed-local-router-journal; requires independent oracle evidence and Char/application certificates for authoritative use".into()})
    }
}
