//! Receiver-owned clearing boundaries and statement bytes for independent PQ-mode verification.
use super::{read_artifact, tree, Artifact, Prepared};
use crate::{
    checkpoint::{Context, Span},
    clearing::{Batch, ACCOUNTS, ROWS},
};
use lightninger_bitvm3_clearing::clearing_step::{
    commitment_hash, program_hash, ClearingStep, PoolState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shz_nova_bitvm::bitvm3::UtxoRefL2SettlementStatementV0;
use std::{io::Read, path::Path, time::Instant};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    statement_hex: String,
    boundaries: Vec<PoolState>,
}

impl Claim {
    pub fn from_batches(
        batches: &[Batch],
        expected: &UtxoRefL2SettlementStatementV0,
    ) -> Result<Self, String> {
        let first = batches.first().ok_or("missing clearing batches")?;
        let boundaries = std::iter::once(first.step.pre.clone())
            .chain(batches.iter().map(|b| b.end.clone()))
            .collect();
        Ok(Self {
            statement_hex: hex::encode(expected.encode()),
            boundaries,
        })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        const MAX: usize = 1 << 20;
        let mut data = Vec::new();
        std::fs::File::open(path)
            .map_err(display)?
            .take((MAX + 1) as u64)
            .read_to_end(&mut data)
            .map_err(display)?;
        if data.len() > MAX {
            return Err("public WARP claim exceeds size limit".into());
        }
        serde_json::from_slice(&data).map_err(display)
    }

    fn prepare(
        &self,
        path: &Path,
        parameters: impl FnOnce(&Prepared) -> [u8; 32],
    ) -> Result<(Vec<Batch>, Prepared, Context), String> {
        let count = self
            .boundaries
            .len()
            .checked_sub(1)
            .ok_or("empty public proof claim")?;
        if !(2..=64).contains(&count)
            || !count.is_power_of_two()
            || self
                .boundaries
                .iter()
                .any(|s| s.keys.len() != ACCOUNTS || s.claims.len() != ACCOUNTS)
        {
            return Err("invalid public clearing boundary layout".into());
        }
        let batches = self
            .boundaries
            .windows(2)
            .map(|pair| Batch {
                step: ClearingStep::new(ACCOUNTS, ROWS, pair[0].clone(), Vec::new()),
                end: pair[1].clone(),
            })
            .collect::<Vec<_>>();
        let prepared = Prepared::new(&batches[..2], false)?;
        let parameters = parameters(&prepared);
        let expected = hex::decode(&self.statement_hex).map_err(display)?;
        let settlement = UtxoRefL2SettlementStatementV0::decode(&expected).map_err(display)?;
        let end = &batches.last().ok_or("missing clearing boundary")?.end;
        let mut actual = Vec::new();
        std::fs::File::open(path.join("statement.bin"))
            .map_err(display)?
            .take(305)
            .read_to_end(&mut actual)
            .map_err(display)?;
        if settlement.verifying_key_hash != parameters
            || settlement.program_hash != program_hash(ACCOUNTS, ROWS)
            || settlement.commitment_hash != commitment_hash(&end.to_z())
            || settlement.epoch_id != end.seq
            || actual != expected
        {
            return Err("settlement statement differs from the receiver's expected value".into());
        }
        let context = Context {
            relation: prepared.relation_id(),
            parameters,
            epoch: Sha256::digest(expected).into(),
        };
        Ok((batches, prepared, context))
    }

    /// The caller must obtain the expected claim independently of the proof archive. This
    /// verifier uses only the pinned relation, public states, statement and artifact openings.
    pub fn verify(&self, path: &Path) -> Result<Value, String> {
        let t = Instant::now();
        let (batches, prepared, context) = self.prepare(path, Prepared::parameters)?;
        let count = batches.len();
        let statement_hash = hex::encode(context.epoch);
        let span = Span::from_batches(context.clone(), &batches)?;
        let mut receipt = if count == 2 {
            let proof = read_artifact(&path.join("proof.bin"))?;
            prepared.verify(&span, Artifact::decode(&proof)?)?;
            json!({"backend":"warp-full-opening", "batches":count, "verified":true, "proof_sha256":hex::encode(Sha256::digest(&proof))})
        } else {
            drop(prepared);
            let mut receipt = tree::run(false, path, context, &batches, 1)?;
            receipt["backend"] = json!("warp-full-opening-tree");
            receipt
        };
        receipt["statement_sha256"] = json!(statement_hash);
        receipt["verify_public_seconds"] = json!(t.elapsed().as_secs_f64());
        Ok(receipt)
    }

    #[cfg(feature = "arc-experiment")]
    pub fn verify_arc(&self, path: &Path) -> Result<Value, String> {
        use super::arc_clearing as arc;
        let t = Instant::now();
        let (batches, prepared, context) = self.prepare(path, arc::parameters)?;
        let span = Span::from_batches(context, &batches)?;
        let (proof, hash) = arc::Proof::read(&path.join("proof.bin"))?;
        arc::verify(&prepared, &span, proof)?;
        Ok(
            json!({"backend":"arc-full-opening", "batches":batches.len(), "verified":true, "proof_sha256":hex::encode(hash),
            "statement_sha256":hex::encode(span.context.epoch), "verify_public_seconds":t.elapsed().as_secs_f64()}),
        )
    }

    pub fn terminal_archive(&self, source: &Path, target: &Path) -> Result<Value, String> {
        let full = self.verify(source)?;
        let count = self.boundaries.len() - 1;
        if count == 2 {
            return Err("two-batch artifact already contains only the terminal opening".into());
        }
        tree::strip_child_openings(source, target, self.boundaries[0].seq, count)?;
        let statement = hex::decode(&self.statement_hex).map_err(display)?;
        crate::checkpoint::publish(&target.join("statement.bin"), &statement).map_err(display)?;
        let mut packed = self.verify(target)?;
        if full["proof_sha256"] != packed["proof_sha256"] {
            return Err("WARP terminal archive altered the root proof".into());
        }
        packed["source_tree_bytes"] = full["total_proof_tree_bytes"].clone();
        packed["source_tree_verify_seconds"] = full["verify_public_seconds"].clone();
        Ok(packed)
    }
}

fn display(error: impl std::fmt::Display) -> String {
    error.to_string()
}
