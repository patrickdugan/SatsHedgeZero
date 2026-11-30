//! Independent capability gate for agent-visible Lightning operations.
//! This module is deterministic and has no node/RPC side effects. Host owns
//! capability issuance, revocation and persistence of the accounting state.

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation { ReadStatus, CreateInvoice, PayInvoice, RecoverChannel }

#[derive(Debug, Clone)]
pub struct Capability {
    pub principal: String,
    pub agent: String,
    pub operations: HashSet<Operation>,
    pub payee: Option<String>,
    pub expires_at: u64,
    pub max_total_msat: u64,
    pub revoked: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Expired, Revoked, WrongAgent, ForbiddenOperation, WrongPayee,
    BudgetExceeded, DuplicateConflict, UnknownAttempt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub operation: Operation,
    pub payee: Option<String>,
    pub msat: u64,
}

#[derive(Debug, Default)]
pub struct CapabilityGate {
    pending: HashMap<String, Reservation>,
    settled: HashSet<String>,
    spent_msat: u64,
}

impl CapabilityGate {
    pub fn authorize(&mut self, capability: &Capability, agent: &str, now: u64,
                     attempt_id: &str, request: Reservation) -> Result<(), Refusal> {
        if capability.revoked { return Err(Refusal::Revoked); }
        if now >= capability.expires_at { return Err(Refusal::Expired); }
        if capability.agent != agent { return Err(Refusal::WrongAgent); }
        if !capability.operations.contains(&request.operation) { return Err(Refusal::ForbiddenOperation); }
        if request.operation == Operation::PayInvoice {
            if capability.payee.as_deref() != request.payee.as_deref() {
                return Err(Refusal::WrongPayee);
            }
        } else if request.msat != 0 || request.payee.is_some() {
            return Err(Refusal::ForbiddenOperation);
        }
        if self.settled.contains(attempt_id) { return Err(Refusal::DuplicateConflict); }
        if let Some(previous) = self.pending.get(attempt_id) {
            return if previous == &request { Ok(()) } else { Err(Refusal::DuplicateConflict) };
        }
        let pending_sum = self.pending.values().try_fold(0u64, |sum, r|
            sum.checked_add(r.msat).ok_or(Refusal::BudgetExceeded))?;
        if self.spent_msat.checked_add(pending_sum)
            .and_then(|x| x.checked_add(request.msat))
            .filter(|n| *n <= capability.max_total_msat).is_none() {
            return Err(Refusal::BudgetExceeded);
        }
        self.pending.insert(attempt_id.to_owned(), request);
        Ok(())
    }

    /// Host records observed settlement only after invoice/preimage verification.
    /// In production the host must persist this state before returning a success.
    pub fn record_settlement(&mut self, attempt_id: &str) -> Result<(), Refusal> {
        let r = self.pending.remove(attempt_id).ok_or(Refusal::UnknownAttempt)?;
        self.spent_msat = self.spent_msat.checked_add(r.msat).ok_or(Refusal::BudgetExceeded)?;
        self.settled.insert(attempt_id.to_owned());
        Ok(())
    }

    pub fn cancel(&mut self, attempt_id: &str) { self.pending.remove(attempt_id); }
    pub fn spent_msat(&self) -> u64 { self.spent_msat }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cap() -> Capability {
        Capability {
            principal: "treasury".into(), agent: "bot".into(),
            operations: [Operation::ReadStatus, Operation::CreateInvoice, Operation::PayInvoice].into(),
            payee: Some("trusted-oracle".into()), expires_at: 100,
            max_total_msat: 1000, revoked: false,
        }
    }
    fn pay(msat: u64) -> Reservation {
        Reservation { operation: Operation::PayInvoice, payee: Some("trusted-oracle".into()), msat }
    }
    #[test]
    fn scoped_receiving_and_payment_authority() {
        let mut g = CapabilityGate::default();
        assert_eq!(g.authorize(&cap(), "bot", 1, "repair", Reservation {
            operation: Operation::RecoverChannel, payee: None, msat: 0
        }), Err(Refusal::ForbiddenOperation));
        assert_eq!(g.authorize(&cap(), "other", 1, "p", pay(500)), Err(Refusal::WrongAgent));
        assert_eq!(g.authorize(&cap(), "bot", 1, "p", Reservation {
            payee: Some("poisoned-wallet-history".into()), ..pay(500)
        }), Err(Refusal::WrongPayee));
        assert_eq!(g.authorize(&cap(), "bot", 1, "p", pay(600)), Ok(()));
        assert_eq!(g.authorize(&cap(), "bot", 1, "p", pay(600)), Ok(()));
        assert_eq!(g.authorize(&cap(), "bot", 1, "p", pay(700)), Err(Refusal::DuplicateConflict));
        assert_eq!(g.authorize(&cap(), "bot", 1, "q", pay(500)), Err(Refusal::BudgetExceeded));
        assert_eq!(g.record_settlement("p"), Ok(()));
        assert_eq!(g.spent_msat(), 600);
        assert_eq!(g.authorize(&cap(), "bot", 1, "p", pay(600)), Err(Refusal::DuplicateConflict));
    }
    #[test]
    fn revocation_expiry_and_receive_only() {
        let mut g = CapabilityGate::default();
        let mut c = cap();
        c.operations = [Operation::ReadStatus, Operation::CreateInvoice].into();
        assert_eq!(g.authorize(&c, "bot", 2, "p", pay(100)), Err(Refusal::ForbiddenOperation));
        assert_eq!(g.authorize(&c, "bot", 2, "invoice", Reservation {
            operation: Operation::CreateInvoice, payee: None, msat: 0
        }), Ok(()));
        c.revoked = true;
        assert_eq!(g.authorize(&c, "bot", 2, "invoice", Reservation {
            operation: Operation::CreateInvoice, payee: None, msat: 0
        }), Err(Refusal::Revoked));
        c.revoked = false;
        assert_eq!(g.authorize(&c, "bot", 100, "late", pay(10)), Err(Refusal::Expired));
    }
}
