//! Hybrid order admission for both markets that share the options desk.
use super::super::pq_orders::OrderAuthorization;
use super::{
    DurableTieredRouter, Event, IntentV7, Key, OptionOutcome, Reply, SpotIntent, State, TierReject,
};
use shz_dlc::Bip340Signature;

impl State {
    fn pq_desk_order_required(&self, owner: &Key) -> bool {
        self.pq_desk_orders && self.pq_orders.contains_key(owner)
    }

    pub(super) fn check_pq_desk_order(&self, event: &Event) -> Result<(), TierReject> {
        match event {
            Event::SubmitOption { intent, .. } | Event::SubmitOptionAgent { intent, .. }
                if self.pq_desk_order_required(&intent.owner) =>
            {
                Err(TierReject::Signature)
            }
            Event::SubmitSpot { intent, .. } | Event::SubmitSpotAgent { intent, .. }
                if self.pq_desk_order_required(&intent.owner) =>
            {
                Err(TierReject::Signature)
            }
            Event::SubmitOptionPq {
                intent,
                authorization,
                ..
            } => self.check_desk_envelope(
                OrderAuthorization::option(intent, self.config),
                &intent.signature,
                authorization,
            ),
            Event::SubmitSpotPq {
                intent,
                authorization,
                ..
            } => self.check_desk_envelope(
                OrderAuthorization::spot(intent, self.config),
                &intent.signature,
                authorization,
            ),
            _ => Ok(()),
        }
    }

    fn check_desk_envelope(
        &self,
        authorization: OrderAuthorization,
        signature: &Bip340Signature,
        encoded: &str,
    ) -> Result<(), TierReject> {
        let intent = authorization.intent();
        if !self.pq_desk_order_required(&intent.principal) {
            return Err(TierReject::Signature);
        }
        shz_dlc::bip340_verify(&intent.principal, &intent.request_id, signature)
            .map_err(|_| TierReject::Signature)?;
        self.pq_orders[&intent.principal]
            .verify_intent(&intent, encoded)
            .map_err(|_| TierReject::Signature)
    }
}

impl DurableTieredRouter {
    pub fn enable_pq_desk_orders(&mut self) -> super::D<bool> {
        self.ready()?;
        if self.state.pq_desk_orders {
            return Ok(false);
        }
        self.record(Event::EnablePqDeskOrders)?;
        Ok(true)
    }

    pub fn pq_desk_orders_required(&self, owner: &Key) -> super::D<bool> {
        self.ready()?;
        Ok(self.state.pq_desk_order_required(owner))
    }

    pub fn submit_option_pq(
        &mut self,
        intent: IntentV7,
        now: u64,
        authorization: String,
    ) -> super::D<OptionOutcome> {
        match self.record(Event::SubmitOptionPq {
            intent,
            now,
            authorization,
        })? {
            Reply::Option(outcome) => Ok(outcome),
            _ => unreachable!(),
        }
    }

    pub fn submit_spot_pq(
        &mut self,
        intent: SpotIntent,
        now: u64,
        authorization: String,
    ) -> super::D<OptionOutcome> {
        match self.record(Event::SubmitSpotPq {
            intent,
            now,
            authorization,
        })? {
            Reply::Option(outcome) => Ok(outcome),
            _ => unreachable!(),
        }
    }
}
