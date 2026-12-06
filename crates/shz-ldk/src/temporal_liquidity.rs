//! Pure diagnostic sizing of bidirectional Lightning principal balances for
//! a pinned, fixed path schedule. No LDK channel is opened, modified or paid.
//! Gross reservation is conservative; atomic netting requires an external
//! protocol. Cost ticks are an objective, not fees debited from balances.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shz_dlc::tagged_hash;
use thiserror::Error;

pub mod periodic;
pub mod cycle_decomposition;
pub mod split_scheduling;
pub mod linear_scheduling;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LiquidityError {
    #[error("temporal liquidity input or report mismatch")]
    Mismatch,
    #[error("invalid temporal liquidity trace: {0}")]
    Invalid(&'static str),
    #[error("temporal liquidity arithmetic overflow")]
    Overflow,
}

type R<T> = Result<T, LiquidityError>;

fn checked<T>(value: Option<T>) -> R<T> {
    value.ok_or(LiquidityError::Overflow)
}

fn invalid(reason: &'static str) -> LiquidityError {
    LiquidityError::Invalid(reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpochLiquidityPolicy {
    /// All gross outgoing principal must fit the balance at epoch opening.
    GrossReserved,
    /// Counterflows cancel before any balance moves. Requires a separate,
    /// atomic netting mechanism; ordinary concurrent HTLCs do not imply this.
    AtomicNet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidityChannel {
    pub id: String,
    pub domain: String,
    pub left_node: String,
    pub right_node: String,
    pub left_sats: u64,
    pub right_sats: u64,
    /// Arbitrary integer resource cost ticks per sat of gross principal.
    pub forward_unit_cost: u64,
    pub reverse_unit_cost: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveKind {
    Payment,
    Rebalance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedMove {
    pub id: String,
    pub kind: MoveKind,
    pub domain: String,
    pub from: String,
    pub to: String,
    pub sats: u64,
    /// Ordered channel IDs. Payments use simple paths; rebalances use
    /// simple closed cycles (two parallel channels are permitted).
    pub path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidityEpoch {
    pub id: u64,
    pub moves: Vec<RoutedMove>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidityTrace {
    pub policy: EpochLiquidityPolicy,
    /// Repeat the exact ordered block this many times, without a reset.
    pub repetitions: u64,
    pub channels: Vec<LiquidityChannel>,
    pub epochs: Vec<LiquidityEpoch>,
}

impl LiquidityTrace {
    /// Versioned commitment to the canonical Rust/serde struct encoding.
    /// The caller must authenticate the expected hash independently.
    pub fn trace_hash(&self) -> R<[u8; 32]> {
        let bytes = serde_json::to_vec(self).map_err(|_| invalid("trace encoding"))?;
        Ok(tagged_hash(b"SHZ/temporal-liquidity/v1", &bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelLiquidityRequirement {
    pub channel_id: String,
    pub current_capacity_sats: u64,
    pub block_net_forward_sats: i128,
    pub repeated_net_forward_sats: i128,
    pub minimum_left_sats: u128,
    pub minimum_right_sats: u128,
    pub minimum_capacity_sats: u128,
    /// Inclusive feasible interval for left balance at the original capacity.
    pub feasible_left_interval_sats: Option<[u64; 2]>,
    /// Extra funding when the original directional balances cannot be moved.
    pub fixed_split_topups_sats: [u128; 2],
    /// Extra funding with an independently realizable arbitrary initial split.
    pub freely_split_extra_sats: u128,
    /// The original initial split works for the full repeated schedule.
    pub current_split_feasible: bool,
    /// True if the minimum-sized channel fits the legacy u64 capacity domain.
    pub minimum_fits_u64: bool,
    /// End balances using the original split, only if the trace is feasible.
    pub final_current_balances_sats: Option<[u64; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalLiquidityReport {
    pub trace_hash: [u8; 32],
    pub channels: Vec<ChannelLiquidityRequirement>,
    pub minimum_total_capacity_sats: u128,
    pub fixed_split_additional_sats: u128,
    pub freely_split_additional_sats: u128,
    pub current_split_feasible: bool,
    pub payment_cost_units: u128,
    pub rebalance_cost_units: u128,
}

/// Composable summary of an ordered block. Net forward principal is signed.
/// Requirements are nonnegative and include the final balance boundary.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Summary {
    shift: i128,
    left: i128,
    right: i128,
}

impl Summary {
    fn epoch(f: i128, r: i128, policy: EpochLiquidityPolicy) -> R<Self> {
        let shift = checked(f.checked_sub(r))?;
        let (left, right) = match policy {
            EpochLiquidityPolicy::GrossReserved => (f, r),
            EpochLiquidityPolicy::AtomicNet => (shift.max(0), checked(shift.checked_neg())?.max(0)),
        };
        Ok(Self { shift, left, right })
    }

    fn then(self, next: Self) -> R<Self> {
        Ok(Self {
            shift: checked(self.shift.checked_add(next.shift))?,
            left: self.left.max(checked(self.shift.checked_add(next.left))?),
            right: self.right.max(checked(next.right.checked_sub(self.shift))?),
        })
    }

    /// For positive repetitions n, extrema grow only in the drift direction.
    /// This is constant time in n; it never materializes the repeated trace.
    fn repeated(self, n: u64) -> R<Self> {
        if n == 0 {
            return Err(invalid("zero repetitions"));
        }
        let offset = checked(self.shift.checked_mul(i128::from(n - 1)))?;
        let reverse_offset = checked(offset.checked_neg())?;
        Ok(Self {
            shift: checked(self.shift.checked_mul(i128::from(n)))?,
            left: checked(self.left.checked_add(offset.max(0)))?,
            right: checked(self.right.checked_add(reverse_offset.max(0)))?,
        })
    }

    fn requirement(self, block: Self, ch: &LiquidityChannel) -> R<ChannelLiquidityRequirement> {
        let capacity = checked(ch.left_sats.checked_add(ch.right_sats))?;
        let left = u128::try_from(self.left).map_err(|_| LiquidityError::Overflow)?;
        let right = u128::try_from(self.right).map_err(|_| LiquidityError::Overflow)?;
        let min_capacity = checked(left.checked_add(right))?;
        let interval = if min_capacity <= u128::from(capacity) {
            Some([u64::try_from(left).map_err(|_| LiquidityError::Overflow)?,
                capacity.checked_sub(u64::try_from(right).map_err(|_| LiquidityError::Overflow)?)
                    .ok_or(LiquidityError::Overflow)?])
        } else {
            None
        };
        let topups = [left.saturating_sub(u128::from(ch.left_sats)),
            right.saturating_sub(u128::from(ch.right_sats))];
        let feasible = topups == [0, 0];
        let final_balances = if feasible {
            let l = checked(i128::from(ch.left_sats).checked_sub(self.shift))?;
            let r = checked(i128::from(ch.right_sats).checked_add(self.shift))?;
            let l = u64::try_from(l).map_err(|_| LiquidityError::Overflow)?;
            let r = u64::try_from(r).map_err(|_| LiquidityError::Overflow)?;
            if checked(l.checked_add(r))? != capacity {
                return Err(invalid("final balance conservation"));
            }
            Some([l, r])
        } else {
            None
        };
        Ok(ChannelLiquidityRequirement {
            channel_id: ch.id.clone(), current_capacity_sats: capacity,
            block_net_forward_sats: block.shift, repeated_net_forward_sats: self.shift,
            minimum_left_sats: left, minimum_right_sats: right, minimum_capacity_sats: min_capacity,
            feasible_left_interval_sats: interval, fixed_split_topups_sats: topups,
            freely_split_extra_sats: min_capacity.saturating_sub(u128::from(capacity)),
            current_split_feasible: feasible, minimum_fits_u64: u64::try_from(min_capacity).is_ok(),
            final_current_balances_sats: final_balances,
        })
    }
}

fn route_move(m: &RoutedMove, channels: &[LiquidityChannel], index: &BTreeMap<&str, usize>,
    gross: &mut [[i128; 2]]) -> R<u128>
{
    let cycle = m.kind == MoveKind::Rebalance;
    if m.id.is_empty() || m.domain.is_empty() || m.from.is_empty() || m.to.is_empty()
        || m.sats == 0 || m.path.is_empty() || cycle != (m.from == m.to)
        || (cycle && m.path.len() < 2)
    {
        return Err(invalid("invalid payment or rebalance shape"));
    }
    let mut current = m.from.as_str();
    let mut visited_nodes = BTreeSet::from([current]);
    let mut visited_edges = BTreeSet::new();
    let mut cost = 0u128;
    for (hop, id) in m.path.iter().enumerate() {
        let &i = index.get(id.as_str()).ok_or_else(|| invalid("unknown channel"))?;
        let ch = &channels[i];
        if ch.domain != m.domain || !visited_edges.insert(i) {
            return Err(invalid("cross-domain or repeated channel"));
        }
        let (next, direction, unit_cost) = if current == ch.left_node {
            (ch.right_node.as_str(), 0, ch.forward_unit_cost)
        } else if current == ch.right_node {
            (ch.left_node.as_str(), 1, ch.reverse_unit_cost)
        } else {
            return Err(invalid("disconnected path"));
        };
        if next == m.from {
            if !cycle || hop + 1 != m.path.len() {
                return Err(invalid("early cycle closure"));
            }
        } else if !visited_nodes.insert(next) {
            return Err(invalid("repeated path node"));
        }
        gross[i][direction] = checked(gross[i][direction].checked_add(i128::from(m.sats)))?;
        cost = checked(cost.checked_add(u128::from(m.sats) * u128::from(unit_cost)))?;
        current = next;
    }
    if current != m.to {
        return Err(invalid("path endpoint mismatch"));
    }
    Ok(cost)
}

/// Size a pinned fixed schedule, with no optimization or channel execution.
/// Rebalance cycles are explicitly supplied in their execution epochs.
/// All moves in one epoch share the chosen reservation/netting semantics.
pub fn analyze_temporal_liquidity(trace: &LiquidityTrace, expected_hash: &[u8; 32])
    -> R<TemporalLiquidityReport>
{
    let hash = trace.trace_hash()?;
    if &hash != expected_hash {
        return Err(LiquidityError::Mismatch);
    }
    if trace.repetitions == 0 {
        return Err(invalid("zero repetitions"));
    }
    let mut index = BTreeMap::new();
    for (i, ch) in trace.channels.iter().enumerate() {
        if ch.id.is_empty() || ch.domain.is_empty() || ch.left_node.is_empty()
            || ch.right_node.is_empty() || ch.left_node == ch.right_node
            || index.insert(ch.id.as_str(), i).is_some()
        {
            return Err(invalid("invalid or duplicate channel"));
        }
        checked(ch.left_sats.checked_add(ch.right_sats))?;
    }

    let mut summaries = vec![Summary::default(); trace.channels.len()];
    let mut seen_moves = BTreeSet::new();
    let mut last_epoch = None;
    let (mut payment_cost, mut rebalance_cost) = (0u128, 0u128);
    for epoch in &trace.epochs {
        if last_epoch.is_some_and(|id| epoch.id <= id) {
            return Err(invalid("epoch order"));
        }
        last_epoch = Some(epoch.id);
        let mut gross = vec![[0i128; 2]; trace.channels.len()];
        for m in &epoch.moves {
            if !seen_moves.insert(m.id.as_str()) {
                return Err(invalid("duplicate move identity"));
            }
            let cost = route_move(m, &trace.channels, &index, &mut gross)?;
            match m.kind {
                MoveKind::Payment => payment_cost = checked(payment_cost.checked_add(cost))?,
                MoveKind::Rebalance => rebalance_cost = checked(rebalance_cost.checked_add(cost))?,
            }
        }
        for (summary, [f, r]) in summaries.iter_mut().zip(gross) {
            *summary = summary.then(Summary::epoch(f, r, trace.policy)?)?;
        }
    }

    let mut report = TemporalLiquidityReport {
        trace_hash: hash, channels: Vec::with_capacity(trace.channels.len()),
        minimum_total_capacity_sats: 0, fixed_split_additional_sats: 0,
        freely_split_additional_sats: 0, current_split_feasible: true,
        payment_cost_units: checked(payment_cost.checked_mul(u128::from(trace.repetitions)))?,
        rebalance_cost_units: checked(rebalance_cost.checked_mul(u128::from(trace.repetitions)))?,
    };
    for (ch, block) in trace.channels.iter().zip(summaries) {
        let requirement = block.repeated(trace.repetitions)?.requirement(block, ch)?;
        report.minimum_total_capacity_sats = checked(report.minimum_total_capacity_sats
            .checked_add(requirement.minimum_capacity_sats))?;
        let extra = checked(requirement.fixed_split_topups_sats[0]
            .checked_add(requirement.fixed_split_topups_sats[1]))?;
        report.fixed_split_additional_sats = checked(report.fixed_split_additional_sats.checked_add(extra))?;
        report.freely_split_additional_sats = checked(report.freely_split_additional_sats
            .checked_add(requirement.freely_split_extra_sats))?;
        report.current_split_feasible &= requirement.current_split_feasible;
        report.channels.push(requirement);
    }
    Ok(report)
}

/// Recompute every path, epoch aggregate, summary, repeat bound and cost.
/// The expected trace hash is an independent input, not a field trusted
/// from the report. No solver, LDK state, signing or chain action is invoked.
pub fn verify_temporal_liquidity(trace: &LiquidityTrace, expected_hash: &[u8; 32],
    report: &TemporalLiquidityReport) -> R<()>
{
    if analyze_temporal_liquidity(trace, expected_hash)? != *report {
        return Err(LiquidityError::Mismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute(block: &[[i128; 2]], repeat: u64, policy: EpochLiquidityPolicy,
        mut a: i128, mut b: i128) -> Option<[i128; 2]>
    {
        if a < 0 || b < 0 { return None; }
        for _ in 0..repeat {
            for &[f, r] in block {
                let (out, back) = if policy == EpochLiquidityPolicy::GrossReserved {
                    (f, r)
                } else if f >= r {
                    (f - r, 0)
                } else {
                    (0, r - f)
                };
                if a < out || b < back { return None; }
                a = a - out + back;
                b = b - back + out;
            }
        }
        Some([a,b])
    }

    #[test]
    fn temporal_liquidity_exhaustive() {
        let (mut worlds, mut splits, mut feasible, mut min_checks) = (0, 0, 0, 0);
        for code in 0..729u32 {
            let mut x = code;
            let block = std::array::from_fn::<_, 3, _>(|_| {
                let f = i128::from(x % 3); x /= 3;
                let r = i128::from(x % 3); x /= 3;
                [f, r]
            });
            for policy in [EpochLiquidityPolicy::GrossReserved, EpochLiquidityPolicy::AtomicNet] {
                let summary = block.iter().try_fold(Summary::default(), |s, &[f,r]|
                    s.then(Summary::epoch(f,r,policy)?)).unwrap();
                for repeat in 1..=3u64 {
                    let req = summary.repeated(repeat).unwrap();
                    let mut unfolded = Summary::default();
                    for _ in 0..repeat {
                        for &[f,r] in &block {
                            unfolded = unfolded.then(Summary::epoch(f,r,policy).unwrap()).unwrap();
                        }
                    }
                    assert_eq!(req, unfolded);
                    let bound = i128::from(repeat) * 6;
                    let mut minimum = i128::MAX;
                    for a in 0..=bound {
                        for b in 0..=bound {
                            let actual = brute(&block, repeat, policy, a, b);
                            let expected = a >= req.left && b >= req.right;
                            assert_eq!(actual.is_some(), expected, "{block:?}, {repeat}, {policy:?}, {a}, {b}");
                            if let Some(end) = actual {
                                assert_eq!(end, [a - req.shift, b + req.shift]);
                                assert_eq!(end[0]+end[1], a+b);
                                minimum = minimum.min(a+b);
                                feasible += 1;
                            }
                            splits += 1;
                        }
                    }
                    assert_eq!(minimum, req.left + req.right);
                    min_checks += 1;
                    worlds += 1;
                }
            }
        }
        assert_eq!(worlds, 4374);
        assert_eq!(splits, 844182);
        println!("Temporal liquidity oracle: {worlds} repeated blocks, {splits} initial splits, {feasible} feasible, {min_checks} exact minima");
    }

    fn channel(id: &str, a: &str, b: &str, left: u64, right: u64) -> LiquidityChannel {
        LiquidityChannel { id: id.into(), domain: "x".into(), left_node: a.into(), right_node: b.into(),
            left_sats: left, right_sats: right, forward_unit_cost: 1, reverse_unit_cost: 1 }
    }
    fn movement(id: &str, kind: MoveKind, from: &str, to: &str, sats: u64, path: &[&str]) -> RoutedMove {
        RoutedMove { id: id.into(), kind, domain: "x".into(), from: from.into(), to: to.into(),
            sats, path: path.iter().map(|p| (*p).into()).collect() }
    }

    fn evaluate(trace: &LiquidityTrace) -> TemporalLiquidityReport {
        let hash = trace.trace_hash().unwrap();
        let r = analyze_temporal_liquidity(trace, &hash).unwrap();
        verify_temporal_liquidity(trace, &hash, &r).unwrap();
        r
    }

    #[test]
    fn temporal_liquidity_rebalance_moves_bottleneck() {
        let mut trace = LiquidityTrace {
            policy: EpochLiquidityPolicy::GrossReserved, repetitions: 1,
            channels: vec![channel("ab","a","b",2,0), channel("ac","a","c",2,0),
                channel("cb","c","b",2,0)],
            epochs: vec![
                LiquidityEpoch { id:1, moves:vec![movement("p1",MoveKind::Payment,"a","b",2,&["ab"])] },
                LiquidityEpoch { id:2, moves:vec![] },
                LiquidityEpoch { id:3, moves:vec![movement("p2",MoveKind::Payment,"a","b",2,&["ab"])] },
            ],
        };
        let before = evaluate(&trace);
        assert_eq!(before.channels[0].minimum_left_sats, 4);
        assert_eq!(before.fixed_split_additional_sats, 2);
        trace.epochs[1].moves.push(movement("cycle",MoveKind::Rebalance,"b","b",2,&["ab","ac","cb"]));
        let after = evaluate(&trace);
        assert_eq!(after.fixed_split_additional_sats, 0);
        assert!(after.current_split_feasible);
        assert_eq!(after.rebalance_cost_units, 6);
        assert_eq!(after.payment_cost_units, 4);
        assert_eq!(after.channels[0].final_current_balances_sats, Some([0,2]));
        trace.repetitions = 2;
        let repeated = evaluate(&trace);
        assert_eq!(repeated.fixed_split_additional_sats, 6);
        assert_eq!(repeated.rebalance_cost_units, 12);
        assert!(!repeated.current_split_feasible);
    }

    #[test]
    fn temporal_liquidity_gross_vs_atomic_and_repetition() {
        let mut trace = LiquidityTrace {
            policy: EpochLiquidityPolicy::GrossReserved, repetitions: u64::MAX,
            channels: vec![channel("ab","a","b",3,3)],
            epochs: vec![LiquidityEpoch { id:1, moves:vec![
                movement("f",MoveKind::Payment,"a","b",3,&["ab"]),
                movement("r",MoveKind::Payment,"b","a",3,&["ab"]),
            ] }],
        };
        let gross = evaluate(&trace);
        assert_eq!(gross.minimum_total_capacity_sats, 6);
        assert_eq!(gross.channels[0].final_current_balances_sats, Some([3,3]));
        assert_eq!(gross.channels[0].repeated_net_forward_sats, 0);
        trace.policy = EpochLiquidityPolicy::AtomicNet;
        let net = evaluate(&trace);
        assert_eq!(net.minimum_total_capacity_sats, 0);
        assert_eq!(net.payment_cost_units, u128::from(u64::MAX)*6);
        trace.policy = EpochLiquidityPolicy::GrossReserved;
        trace.repetitions = 3;
        trace.epochs[0].moves.pop();
        let drift = evaluate(&trace);
        assert_eq!(drift.channels[0].minimum_capacity_sats, 9);
        assert_eq!(drift.fixed_split_additional_sats, 6);
        assert_eq!(drift.freely_split_additional_sats, 3);
    }

    #[test]
    fn temporal_liquidity_path_and_certificate_mutations() {
        let trace = LiquidityTrace {
            policy: EpochLiquidityPolicy::GrossReserved, repetitions:1,
            channels:vec![channel("ab","a","b",2,0),channel("bc","b","c",2,0)],
            epochs:vec![LiquidityEpoch { id:1,
                moves:vec![movement("p",MoveKind::Payment,"a","c",2,&["ab","bc"])] }],
        };
        let hash = trace.trace_hash().unwrap();
        let report = evaluate(&trace);
        assert_eq!(report.minimum_total_capacity_sats,4);
        let mut bad = report.clone(); bad.channels[0].minimum_capacity_sats -= 1;
        assert_eq!(verify_temporal_liquidity(&trace,&hash,&bad), Err(LiquidityError::Mismatch));
        let mut bad = report.clone(); bad.payment_cost_units += 1;
        assert!(verify_temporal_liquidity(&trace,&hash,&bad).is_err());
        let mut bad = report.clone(); bad.channels.reverse();
        assert!(verify_temporal_liquidity(&trace,&hash,&bad).is_err());
        let mut bad = report.clone(); bad.trace_hash[0] ^= 1;
        assert!(verify_temporal_liquidity(&trace,&hash,&bad).is_err());
        let mut changed = trace.clone();
        changed.epochs[0].moves[0].sats = 1;
        assert_eq!(verify_temporal_liquidity(&changed,&hash,&report),Err(LiquidityError::Mismatch));
        let mut variants = Vec::new();
        let mut bad = trace.clone(); bad.epochs[0].moves[0].path.reverse(); variants.push(bad);
        let mut bad = trace.clone(); bad.channels[1].domain = "y".into(); variants.push(bad);
        let mut bad = trace.clone(); bad.epochs[0].moves[0].to = "b".into(); variants.push(bad);
        let mut bad = trace.clone(); bad.epochs[0].moves[0].path.push("bc".into()); variants.push(bad);
        let mut bad = trace.clone(); let duplicate = bad.epochs[0].moves[0].clone(); bad.epochs[0].moves.push(duplicate); variants.push(bad);
        let mut bad = trace.clone(); bad.epochs.push(bad.epochs[0].clone()); variants.push(bad);
        let mut bad = trace.clone(); bad.channels.push(bad.channels[0].clone()); variants.push(bad);
        let mut bad = trace.clone(); bad.repetitions = 0; variants.push(bad);
        for (i,bad) in variants.iter().enumerate() {
            assert!(analyze_temporal_liquidity(bad,&bad.trace_hash().unwrap()).is_err(),"mutation {i}");
        }
    }

    #[test]
    fn temporal_liquidity_full_width() {
        let mut trace = LiquidityTrace {
            policy: EpochLiquidityPolicy::GrossReserved,repetitions:2,
            channels:vec![channel("ab","a","b",u64::MAX,0)],
            epochs:vec![LiquidityEpoch { id:1, moves:vec![
                movement("p",MoveKind::Payment,"a","b",u64::MAX,&["ab"])
            ] }],
        };
        let r = evaluate(&trace);
        assert_eq!(r.minimum_total_capacity_sats,u128::from(u64::MAX)*2);
        assert!(!r.channels[0].minimum_fits_u64);
        assert_eq!(r.channels[0].feasible_left_interval_sats,None);
        trace.repetitions = u64::MAX;
        assert_eq!(analyze_temporal_liquidity(&trace,&trace.trace_hash().unwrap()),Err(LiquidityError::Overflow));
    }
}
