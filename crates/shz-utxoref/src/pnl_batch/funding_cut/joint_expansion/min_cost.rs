//! Finite directed integral min-cost max-flow with independent witnesses.
//! Solver: shortest augmenting paths (Bellman-Ford, including reverse arcs).
//! Verifier: bounds, flow conservation, a tight cut and residual potentials.
//! No optimality claim depends on the solver's choice of augmenting paths.

use super::err;
use crate::UtxoRefError;
use std::collections::VecDeque;

pub(super) const MAX_AUGMENTATIONS: usize = 65_536;

#[derive(Debug, Clone, Copy)]
pub(super) struct Arc {
    pub from: usize,
    pub to: usize,
    pub cap: u64,
    pub cost: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Witness {
    pub flows: Vec<u64>,
    pub source_side: Vec<bool>,
    pub potentials: Vec<i128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Objective {
    pub value: u64,
    pub cost: u128,
}

pub(super) struct Network {
    pub nodes: usize,
    pub source: usize,
    pub sink: usize,
    pub arcs: Vec<Arc>,
}

#[derive(Clone, Copy)]
struct Residual {
    edge: usize,
    from: usize,
    to: usize,
    cap: u64,
    cost: i128,
    forward: bool,
}

impl Network {
    fn residual(&self, flows: &[u64]) -> Result<Vec<Residual>, UtxoRefError> {
        if flows.len() != self.arcs.len() {
            return Err(err("joint expansion flow shape"));
        }
        let mut rs = Vec::new();
        for (edge, (a, &f)) in self.arcs.iter().zip(flows).enumerate() {
            let forward = a.cap.checked_sub(f).ok_or_else(|| err("joint expansion flow capacity"))?;
            if forward > 0 {
                rs.push(Residual { edge, from: a.from, to: a.to, cap: forward,
                    cost: i128::from(a.cost), forward: true });
            }
            if f > 0 {
                rs.push(Residual { edge, from: a.to, to: a.from, cap: f,
                    cost: -i128::from(a.cost), forward: false });
            }
        }
        Ok(rs)
    }

    fn distances(&self, rs: &[Residual], start: Option<usize>)
        -> Result<Vec<Option<i128>>, UtxoRefError>
    {
        // All-zero distances model an extra super-source to every node for
        // a final residual potential, including unreachable components.
        let mut d = vec![if start.is_none() { Some(0i128) } else { None }; self.nodes];
        if let Some(s) = start {
            d[s] = Some(0);
        }
        for _ in 1..self.nodes {
            let mut changed = false;
            for e in rs {
                if let Some(from) = d[e.from] {
                    let next = from.checked_add(e.cost)
                        .ok_or_else(|| err("joint expansion distance overflow"))?;
                    if d[e.to].is_none_or(|old| next < old) {
                        d[e.to] = Some(next);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for e in rs {
            if let Some(from) = d[e.from] {
                let next = from.checked_add(e.cost)
                    .ok_or_else(|| err("joint expansion distance overflow"))?;
                if d[e.to].is_none_or(|old| next < old) {
                    return Err(err("joint expansion negative residual cycle"));
                }
            }
        }
        Ok(d)
    }

    fn reachable(&self, rs: &[Residual]) -> Vec<bool> {
        let mut adj = vec![Vec::new(); self.nodes];
        for e in rs {
            adj[e.from].push(e.to);
        }
        let mut seen = vec![false; self.nodes];
        let mut queue = VecDeque::from([self.source]);
        seen[self.source] = true;
        while let Some(u) = queue.pop_front() {
            for &v in &adj[u] {
                if !seen[v] {
                    seen[v] = true;
                    queue.push_back(v);
                }
            }
        }
        seen
    }

    fn tight_path(&self, rs: &[Residual], d: &[Option<i128>])
        -> Result<Vec<usize>, UtxoRefError>
    {
        // BFS over tight residual arcs produces a simple shortest path even
        // with zero-cost cycles or several parallel arcs.
        let mut adj = vec![Vec::new(); self.nodes];
        for (i, e) in rs.iter().enumerate() {
            if let (Some(du), Some(dv)) = (d[e.from], d[e.to])
                && du.checked_add(e.cost) == Some(dv)
            {
                adj[e.from].push(i);
            }
        }
        let mut seen = vec![false; self.nodes];
        let mut pred = vec![None; self.nodes];
        let mut queue = VecDeque::from([self.source]);
        seen[self.source] = true;
        while let Some(u) = queue.pop_front() {
            if u == self.sink { break; }
            for &i in &adj[u] {
                let v = rs[i].to;
                if !seen[v] {
                    seen[v] = true;
                    pred[v] = Some(i);
                    queue.push_back(v);
                }
            }
        }
        if !seen[self.sink] {
            return Err(err("joint expansion missing tight path"));
        }
        let mut path = Vec::new();
        let mut v = self.sink;
        while v != self.source {
            let i = pred[v].ok_or_else(|| err("joint expansion missing predecessor"))?;
            path.push(i);
            v = rs[i].from;
        }
        Ok(path)
    }

    pub fn solve(&self) -> Result<Witness, UtxoRefError> {
        let mut flows = vec![0u64; self.arcs.len()];
        let mut augmentations = 0;
        loop {
            let rs = self.residual(&flows)?;
            let d = self.distances(&rs, Some(self.source))?;
            if d[self.sink].is_none() {
                let source_side = self.reachable(&rs);
                let potentials = self.distances(&rs, None)?.into_iter()
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| err("joint expansion missing potential"))?;
                let witness = Witness { flows, source_side, potentials };
                self.verify(&witness)?;
                return Ok(witness);
            }
            if augmentations >= MAX_AUGMENTATIONS {
                return Err(err("joint expansion augmentation budget"));
            }
            let path = self.tight_path(&rs, &d)?;
            let amount = path.iter().map(|&i| rs[i].cap).min()
                .ok_or_else(|| err("joint expansion empty path"))?;
            for i in path {
                let e = rs[i];
                flows[e.edge] = if e.forward {
                    flows[e.edge].checked_add(amount)
                } else {
                    flows[e.edge].checked_sub(amount)
                }.ok_or_else(|| err("joint expansion augmentation overflow"))?;
            }
            augmentations += 1;
        }
    }

    /// No shortest path, residual search or optimization runs here.
    /// Feasible primal, tight cut and residual reduced costs suffice.
    pub fn verify(&self, w: &Witness) -> Result<Objective, UtxoRefError> {
        if w.flows.len() != self.arcs.len()
            || w.source_side.len() != self.nodes || w.potentials.len() != self.nodes
            || !w.source_side[self.source] || w.source_side[self.sink]
        {
            return Err(err("joint expansion certificate shape"));
        }
        let mut net = vec![0i128; self.nodes];
        let mut cut = 0u128;
        let mut cost = 0u128;
        for (a, &flow) in self.arcs.iter().zip(&w.flows) {
            if flow > a.cap {
                return Err(err("joint expansion certificate capacity"));
            }
            let amount = i128::from(flow);
            net[a.from] = net[a.from].checked_add(amount)
                .ok_or_else(|| err("joint expansion balance overflow"))?;
            net[a.to] = net[a.to].checked_sub(amount)
                .ok_or_else(|| err("joint expansion balance overflow"))?;
            let reduced = i128::from(a.cost).checked_add(w.potentials[a.from])
                .and_then(|v| v.checked_sub(w.potentials[a.to]))
                .ok_or_else(|| err("joint expansion reduced cost overflow"))?;
            if (flow < a.cap && reduced < 0) || (flow > 0 && reduced > 0) {
                return Err(err("joint expansion negative residual reduced cost"));
            }
            if w.source_side[a.from] && !w.source_side[a.to] {
                cut = cut.checked_add(u128::from(a.cap))
                    .ok_or_else(|| err("joint expansion cut overflow"))?;
            }
            cost = cost.checked_add(u128::from(flow) * u128::from(a.cost))
                .ok_or_else(|| err("joint expansion objective overflow"))?;
        }
        let value = u64::try_from(net[self.source])
            .map_err(|_| err("joint expansion source value"))?;
        if cut != u128::from(value) {
            return Err(err("joint expansion cut not tight"));
        }
        for (i, &balance) in net.iter().enumerate() {
            let expected = if i == self.source { i128::from(value) }
                else if i == self.sink { -i128::from(value) } else { 0 };
            if balance != expected {
                return Err(err("joint expansion flow conservation"));
            }
        }
        Ok(Objective { value, cost })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joint_expansion_residual_reversal_is_needed() {
        // Greedy first path a->x costs zero. To fill y cheaply, cancel a->x
        // via its reverse arc, send b->x, and route a->y.
        let arc = |from, to, cap, cost| Arc { from, to, cap, cost };
        let n = Network { nodes: 6, source: 0, sink: 5, arcs: vec![
            arc(0, 1, 1, 0), arc(0, 2, 1, 0),
            arc(1, 3, 1, 0), arc(1, 4, 1, 1),
            arc(2, 3, 1, 1), arc(2, 4, 1, 100),
            arc(3, 5, 1, 0), arc(4, 5, 1, 0),
        ] };
        let w = n.solve().unwrap();
        assert_eq!(n.verify(&w).unwrap(), Objective { value: 2, cost: 2 });
        assert_eq!(w.flows, vec![1, 1, 0, 1, 1, 0, 1, 1]);
        let mut bad = w.clone();
        bad.flows = vec![1, 1, 1, 0, 0, 1, 1, 1];
        assert!(n.verify(&bad).is_err());
    }
}
