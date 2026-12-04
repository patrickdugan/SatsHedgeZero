use ff::Field;
use halo2curves::bn256::Fr;
use lightninger_bitvm3_clearing::{
    audit::{self, AuditCS},
    clearing_step::{chain_next, ClearingStep, PoolState},
    trace,
};
use std::{collections::BTreeSet, path::Path};

pub const ACCOUNTS: usize = 6;
pub const ROWS: usize = 4;
pub const ARITY: usize = 31;
pub const CONSTRAINTS: usize = 437_054;

pub struct Batch {
    pub step: ClearingStep,
    pub end: PoolState,
}

/// Build a single continuous trace through the existing venue and clearing engine.
pub fn workload(name: &str, count: usize) -> Result<Vec<Batch>, String> {
    if count == 0 || count > 4096 {
        return Err("batch count must be in 1..=4096".into());
    }
    let trace = match name {
        "drill" => trace::liquidation_drill(1_000_000, ACCOUNTS),
        "cycle" => trace::bounded_cycles(ACCOUNTS, count),
        "walk" => trace::random_walk(6, ACCOUNTS, 200_000, count * 4 + 40, 7),
        journal if journal.starts_with("journal:") => {
            let path = &journal["journal:".len()..];
            let data = std::fs::read(path).map_err(|e| format!("journal {path}: {e}"))?;
            let mut native: serde_json::Value =
                serde_json::from_slice(&data).map_err(|e| format!("journal {path}: {e}"))?;
            if let Some(batches) = native
                .get_mut("batches")
                .and_then(serde_json::Value::as_array_mut)
            {
                batches.truncate(count);
            }
            trace::from_venue(&native, ACCOUNTS)?
        }
        _ => return Err("unknown workload (expected drill, cycle, walk or journal:PATH)".into()),
    };
    if trace.batches.len() < count {
        return Err(format!(
            "venue emitted only {} batches",
            trace.batches.len()
        ));
    }
    let mut chain = [0; 32];
    let mut batches: Vec<Batch> = Vec::with_capacity(count);
    for b in trace.batches.into_iter().take(count) {
        if b.rows.len() > ROWS || b.pre.seq != b.seq || b.seq.checked_add(1) != Some(b.post.seq) {
            return Err(format!("invalid clearing shape or sequence at {}", b.seq));
        }
        let mut pre = b.pre;
        pre.chain = chain;
        if let Some(last) = batches.last() {
            if last.end != pre {
                return Err(format!("discontinuous clearing state at {}", b.seq));
            }
        }
        chain = chain_next(&chain, b.seq, &b.digest);
        let mut end = b.post;
        end.chain = chain;
        batches.push(Batch {
            step: ClearingStep::new(ACCOUNTS, ROWS, pre, b.rows),
            end,
        });
    }
    Ok(batches)
}

pub struct Recorded {
    pub cs: AuditCS,
    pub public_wires: Vec<u32>,
}

impl Recorded {
    /// The circuit reuses the immutable account-key wires in the returned output.
    /// Preserve the logical input/output layout while assigning each unique public wire once.
    pub fn record(batch: &Batch) -> Result<Self, String> {
        let start = batch.step.pre.to_z();
        let end = batch.end.to_z();
        let (cs, public_wires) = audit::record(&batch.step, &start);
        if cs.rows.len() != CONSTRAINTS
            || public_wires.len() != 2 * ARITY
            || cs.values[0] != Fr::ONE
        {
            return Err("unexpected clearing circuit shape".into());
        }
        if let Some(row) = cs.satisfied() {
            return Err(format!("unsatisfied clearing constraint at row {row}"));
        }
        if public_wires
            .iter()
            .map(|&i| cs.values[i as usize])
            .ne(start.into_iter().chain(end))
        {
            return Err("clearing circuit output differs from the native ending state".into());
        }
        Ok(Self { cs, public_wires })
    }

    /// [one, unique input/output wires, private wires], in the export's wire order.
    pub fn wire_order(&self) -> (Vec<u32>, usize) {
        let mut seen = BTreeSet::from([0]);
        let mut order = vec![0];
        order.extend(
            self.public_wires
                .iter()
                .copied()
                .filter(|i| seen.insert(*i)),
        );
        let instance_len = order.len();
        order.extend((1..self.cs.values.len() as u32).filter(|i| !seen.contains(i)));
        (order, instance_len)
    }

    pub fn export(&self, path: &Path) -> std::io::Result<()> {
        self.cs.write_r1cs(path, &self.public_wires)
    }
}
