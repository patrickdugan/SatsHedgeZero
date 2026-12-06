//! Read-only private-regtest reconciliation for the JB-PQVM-04 hybrid.
//!
//! An independently authorized graph manifest and an authenticated chain
//! observer are required. This adapter neither constructs nor authorizes
//! transactions, verifies scripts, nor verifies proof-system soundness.
//! A research profile is a label, not a measured end-to-end security bound.

use super::{Hash, Regtest, Statement, MAX_MONEY};
use bitcoin::OutPoint;
use thiserror::Error;

pub mod raw_evidence;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditError {
    #[error("statement or graph scope mismatch")]
    Scope,
    #[error("invalid or nonconserving recovery allocation")]
    Allocation,
    #[error("invalid graph output pin")]
    Output,
    #[error("incoherent chain observation")]
    Observation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TerminalProfile {
    ReducedCpuFixture,
    Level124Research,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPin {
    pub outpoint: OutPoint,
    /// SHA256 of the exact raw scriptPubKey bytes.
    pub script_sha256: Hash,
    pub sats: u64,
}

#[derive(Clone, Debug)]
pub struct GraphPins {
    /// Independently pinned digest of the reviewed graph manifest.
    pub graph_manifest: Hash,
    /// Recovery output from the urgent, standard-relay dispute path.
    pub safe: OutputPin,
    /// Output of the separately authorized asynchronous sweep.
    pub terminal: OutputPin,
    /// All authorized debits between the reserve and the safe output:
    /// fees, anchors, and any explicitly approved costs.
    pub recovery_debit: u64,
    pub sweep_fee: u64,
    pub terminal_profile: TerminalProfile,
    pub min_confirmations: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub genesis: Hash,
    pub deployment: Hash,
    pub statement: Hash,
    pub epoch: u64,
    pub next_state: Hash,
    pub source_pool: Hash,
    pub destination_pool: Hash,
    pub graph_manifest: Hash,
}

pub struct HybridAudit {
    scope: Scope,
    pins: GraphPins,
}

#[derive(Clone, Debug)]
pub struct ObservedCoin {
    pub output: OutputPin,
    pub confirmations: u32,
    pub block: Hash,
}

#[derive(Clone, Debug)]
pub struct ObservedSweep {
    pub spent_safe: OutPoint,
    pub terminal: ObservedCoin,
    /// Fee independently checked from the resolved input/output values.
    pub fee_sats: u64,
}

/// All facts must originate from the same authenticated active-chain view.
/// The adapter cannot authenticate an RPC endpoint or an observation itself.
#[derive(Clone, Debug)]
pub struct ChainView {
    pub scope: Scope,
    pub tip: Hash,
    pub safe_unspent: Option<ObservedCoin>,
    pub terminal_unspent: Option<ObservedSweep>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyLocation {
    /// Neither expected unspent output was observed. Requires reconciliation.
    Unresolved,
    SafeAwaitingConfirmations,
    SafeHolding,
    TerminalAwaitingConfirmations,
    TerminalReducedFixture,
    TerminalLevel124Research,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuditResult {
    pub location: CustodyLocation,
    pub observed_sats: Option<u64>,
    pub tip: Hash,
    pub production_enabled: bool,
}

fn present(h: &Hash) -> bool {
    h.iter().any(|b| *b != 0)
}

impl HybridAudit {
    /// The reviewed graph must already bind its reserve to this exact
    /// statement's residual allocation; this check only verifies accounting
    /// scope and amounts. It does not convert PQSB-02 authorization into
    /// authorization of a new dispute graph.
    pub fn new(regtest: &Regtest, statement: &Statement, pins: GraphPins) -> Result<Self, AuditError> {
        if statement.genesis != regtest.genesis
            || statement.deployment != regtest.deployment
            || !present(&statement.next_state)
            || !present(&statement.destination_pool)
            || !present(&pins.graph_manifest)
        {
            return Err(AuditError::Scope);
        }
        if pins.safe.sats == 0
            || pins.terminal.sats == 0
            || statement.remaining_sats > MAX_MONEY
            || pins.safe.sats.checked_add(pins.recovery_debit) != Some(statement.remaining_sats)
            || pins.terminal.sats.checked_add(pins.sweep_fee) != Some(pins.safe.sats)
        {
            return Err(AuditError::Allocation);
        }
        if pins.safe.outpoint == pins.terminal.outpoint
            || pins.safe.outpoint.is_null()
            || pins.terminal.outpoint.is_null()
            || pins.safe.script_sha256 == pins.terminal.script_sha256
            || !present(&pins.safe.script_sha256)
            || !present(&pins.terminal.script_sha256)
            || pins.min_confirmations == 0
        {
            return Err(AuditError::Output);
        }
        Ok(Self {
            scope: Scope {
                genesis: statement.genesis,
                deployment: statement.deployment,
                statement: statement.digest(),
                epoch: statement.epoch,
                next_state: statement.next_state,
                source_pool: statement.source_pool,
                destination_pool: statement.destination_pool,
                graph_manifest: pins.graph_manifest,
            },
            pins,
        })
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    fn check_coin(expected: &OutputPin, observed: &ObservedCoin) -> Result<(), AuditError> {
        if &observed.output != expected || observed.confirmations == 0 || !present(&observed.block) {
            return Err(AuditError::Observation);
        }
        Ok(())
    }

    /// Lower-level classifier for already verified observations. Prefer
    /// inspect_raw for evidence received from a separate component.
    /// Recompute the classification on every authenticated chain view.
    /// Reorganizations cannot leave an old confirmed terminal classification
    /// cached here. The separate durable one-time fence remains authoritative
    /// for disclosure and replay; this method never clears or modifies it.
    pub fn inspect(&self, view: &ChainView) -> Result<AuditResult, AuditError> {
        if view.scope != self.scope || !present(&view.tip) {
            return Err(AuditError::Scope);
        }
        let (location, observed_sats) = match (&view.safe_unspent, &view.terminal_unspent) {
            (Some(_), Some(_)) => return Err(AuditError::Observation),
            (None, None) => (CustodyLocation::Unresolved, None),
            (Some(coin), None) => {
                Self::check_coin(&self.pins.safe, coin)?;
                let status = if coin.confirmations < self.pins.min_confirmations {
                    CustodyLocation::SafeAwaitingConfirmations
                } else {
                    CustodyLocation::SafeHolding
                };
                (status, Some(coin.output.sats))
            }
            (None, Some(sweep)) => {
                Self::check_coin(&self.pins.terminal, &sweep.terminal)?;
                if sweep.spent_safe != self.pins.safe.outpoint || sweep.fee_sats != self.pins.sweep_fee {
                    return Err(AuditError::Observation);
                }
                let status = if sweep.terminal.confirmations < self.pins.min_confirmations {
                    CustodyLocation::TerminalAwaitingConfirmations
                } else {
                    match self.pins.terminal_profile {
                        TerminalProfile::ReducedCpuFixture => CustodyLocation::TerminalReducedFixture,
                        TerminalProfile::Level124Research => CustodyLocation::TerminalLevel124Research,
                    }
                };
                (status, Some(sweep.terminal.output.sats))
            }
        };
        Ok(AuditResult { location, observed_sats, tip: view.tip, production_enabled: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{Configuration, Terms};
    use bitcoin::{Network, blockdata::constants::genesis_block};

    fn fixture(profile: TerminalProfile) -> (Regtest, Statement, GraphPins) {
        let g = genesis_block(Network::Regtest).block_hash().to_string();
        let r = Regtest::checked(Configuration { enabled: true }, "regtest", false, &g, [1;32]).unwrap();
        let s = Statement {
            genesis: r.genesis, deployment: [1;32], epoch: 3, prior_state: [2;32],
            snapshot: [3;32], next_state: [4;32], contract: [5;32], oracle_event: [6;32],
            outcome_e8: 10, template: [7;32], source_pool: [8;32], destination_pool: [9;32],
            destination_script: [10;32], payout_sats: 10000, remaining_sats: 87500, fee_sats: 2500,
            terms: Terms { maximum_fee_sats: 3000, minimum_sat_per_vbyte: 1,
                lock_height: 0, admission_deadline: 999, minimum_confirmations: 1 },
        };
        let pins = GraphPins {
            graph_manifest: [11;32],
            safe: OutputPin { outpoint: format!("{}:0", "12".repeat(32)).parse().unwrap(),
                script_sha256: [12;32], sats: 85500 },
            terminal: OutputPin { outpoint: format!("{}:0", "13".repeat(32)).parse().unwrap(),
                script_sha256: [13;32], sats: 82500 },
            recovery_debit: 2000, sweep_fee: 3000, min_confirmations: 2, terminal_profile: profile,
        };
        (r,s,pins)
    }

    fn coin(p: &OutputPin, confirmations: u32) -> ObservedCoin {
        ObservedCoin { output: p.clone(), confirmations, block: [22;32] }
    }

    fn sweep(p: &GraphPins, confirmations: u32) -> ObservedSweep {
        ObservedSweep { spent_safe: p.safe.outpoint, terminal: coin(&p.terminal, confirmations),
            fee_sats: p.sweep_fee }
    }

    fn empty(a: &HybridAudit) -> ChainView {
        ChainView { scope: a.scope(), tip: [23;32], safe_unspent: None, terminal_unspent: None }
    }

    #[test]
    fn hybrid_audit_reorg_moves_custody_location_back() {
        let (r,s,p) = fixture(TerminalProfile::Level124Research);
        let a = HybridAudit::new(&r,&s,p.clone()).unwrap();
        let mut v = empty(&a);
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::Unresolved);
        v.safe_unspent=Some(coin(&p.safe,1));
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::SafeAwaitingConfirmations);
        v.safe_unspent=Some(coin(&p.safe,2));
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::SafeHolding);
        v.safe_unspent=None;
        v.terminal_unspent=Some(sweep(&p,1));
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::TerminalAwaitingConfirmations);
        v.terminal_unspent=Some(sweep(&p,2));
        let result=a.inspect(&v).unwrap();
        assert_eq!(result.location,CustodyLocation::TerminalLevel124Research);
        assert_eq!(result.observed_sats,Some(82500));
        assert!(!result.production_enabled);
        v.tip=[24;32];
        v.terminal_unspent=None;
        v.safe_unspent=Some(coin(&p.safe,3));
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::SafeHolding);
    }

    #[test]
    fn hybrid_audit_reduced_profile_stays_reduced() {
        let (r,s,p)=fixture(TerminalProfile::ReducedCpuFixture);
        let a=HybridAudit::new(&r,&s,p.clone()).unwrap();
        let mut v=empty(&a);
        v.terminal_unspent=Some(sweep(&p,30));
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::TerminalReducedFixture);
    }

    #[test]
    fn hybrid_audit_wrong_scope_and_conflicting_outputs_fail() {
        let (r,s,p)=fixture(TerminalProfile::ReducedCpuFixture);
        let a=HybridAudit::new(&r,&s,p.clone()).unwrap();
        let mut v=empty(&a);
        v.scope.graph_manifest=[99;32];
        assert_eq!(a.inspect(&v),Err(AuditError::Scope));
        v.scope=a.scope();
        v.safe_unspent=Some(coin(&p.safe,2));
        v.terminal_unspent=Some(sweep(&p,2));
        assert_eq!(a.inspect(&v),Err(AuditError::Observation));
    }

    #[test]
    fn hybrid_audit_exact_output_and_lineage() {
        let (r,s,p)=fixture(TerminalProfile::ReducedCpuFixture);
        let a=HybridAudit::new(&r,&s,p.clone()).unwrap();
        let mut v=empty(&a);
        for i in 0..5 {
            let mut x=sweep(&p,2);
            match i {
                0 => x.terminal.output.sats-=1,
                1 => x.terminal.output.script_sha256=[99;32],
                2 => x.spent_safe=p.terminal.outpoint,
                3 => x.fee_sats+=1,
                _ => x.terminal.output.outpoint=p.safe.outpoint,
            }
            v.terminal_unspent=Some(x);
            assert_eq!(a.inspect(&v),Err(AuditError::Observation));
        }
    }

    #[test]
    fn hybrid_audit_rejects_nonconserving_plan() {
        let (r,s,mut p)=fixture(TerminalProfile::ReducedCpuFixture);
        p.terminal.sats+=1;
        assert!(matches!(HybridAudit::new(&r,&s,p),Err(AuditError::Allocation)));
    }

    #[test]
    fn hybrid_audit_unknown_chain_state_never_promotes() {
        let (r,s,p)=fixture(TerminalProfile::Level124Research);
        let a=HybridAudit::new(&r,&s,p.clone()).unwrap();
        let mut v=empty(&a);
        v.terminal_unspent=Some(sweep(&p,0));
        assert_eq!(a.inspect(&v),Err(AuditError::Observation));
        v.terminal_unspent=None;
        assert_eq!(a.inspect(&v).unwrap().location,CustodyLocation::Unresolved);
    }
}
