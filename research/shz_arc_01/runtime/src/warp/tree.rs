//! Balanced WARP accumulation. Verification walks the persisted tree, so this is a native
//! accumulation and full-opening comparison, with linear proof data across the tree.
use super::{read_artifact, Artifact, MergeArtifact, Prepared};
use crate::{
    checkpoint::{publish, shards, Context, Span},
    clearing::Batch,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Instant};

struct Node {
    span: Span,
    accumulator: Artifact,
    bytes: usize,
    sha256: [u8; 32],
    replayed: bool,
}

fn display(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Run a regenerated layout over public clearing states. Archive children to allow an
/// independent process to verify exactly which input accumulators each parent consumed.
pub fn run(
    proving: bool,
    path: &Path,
    context: Context,
    batches: &[Batch],
    workers: usize,
) -> Result<Value, String> {
    let count = batches.len();
    if !(4..=64).contains(&count) || !count.is_power_of_two() {
        return Err("this WARP tree experiment expects 4, 8, 16, 32 or 64 batches".into());
    }
    let root_span = Span::from_batches(context.clone(), batches)?;
    let t = Instant::now();
    let mut nodes = shards(batches, 2, workers, |pair| {
        let span = Span::from_batches(context.clone(), pair)?;
        let name = path.join(format!("node-{}-2.bin", span.first.seq));
        let replayed = proving && name.is_file();
        let prepared = Prepared::new(pair, proving && !replayed)?;
        let (artifact, bytes) = if proving && !replayed {
            let artifact = prepared.prove(&span)?;
            let bytes = artifact.encode()?;
            publish(&name, &bytes).map_err(display)?;
            (artifact, bytes)
        } else {
            let bytes = read_artifact(&name)?;
            let artifact = Artifact::decode(&bytes)?;
            prepared.verify_leaf(
                &span,
                artifact.clone(),
                replayed || !artifact.opening.is_empty(),
            )?;
            (artifact, bytes)
        };
        Ok(Node {
            span,
            accumulator: artifact,
            bytes: bytes.len(),
            sha256: Sha256::digest(&bytes).into(),
            replayed,
        })
    })?;
    let leaf_seconds = t.elapsed().as_secs_f64();
    let mut total_bytes = nodes.iter().map(|n| n.bytes).sum::<usize>();
    let mut tree_hash = Sha256::new();
    tree_hash.update(b"SHZ/ARC01/WARP/TREE/V1\0");
    for node in &nodes {
        tree_hash.update(node.sha256);
    }
    let mut replayed_nodes = nodes.iter().filter(|n| n.replayed).count();
    let mut merge_seconds = 0.0;
    let mut merge_setup_seconds = 0.0;
    let mut depth = 0usize;
    while nodes.len() > 1 {
        let mut next = Vec::with_capacity(nodes.len() / 2);
        for pair in nodes.chunks_exact(2) {
            let [left, right] = pair else { unreachable!() };
            let span = left.span.join(&right.span)?;
            let name = path.join(format!(
                "node-{}-{}.bin",
                span.first.seq,
                span.batch_count()?
            ));
            let offset = usize::try_from(span.first.seq - root_span.first.seq).map_err(display)?;
            let t = Instant::now();
            let replayed = proving && name.is_file();
            let prepared = Prepared::new(&batches[offset..offset + 2], proving && !replayed)?;
            merge_setup_seconds += t.elapsed().as_secs_f64();
            let children = (
                (&left.span, &left.accumulator),
                (&right.span, &right.accumulator),
            );
            let (artifact, bytes) = if proving && !replayed {
                let t = Instant::now();
                let artifact = prepared.prove_merge(children.0, children.1)?;
                merge_seconds += t.elapsed().as_secs_f64();
                let bytes = artifact.encode()?;
                publish(&name, &bytes).map_err(display)?;
                (artifact, bytes)
            } else {
                let bytes = read_artifact(&name)?;
                let artifact = MergeArtifact::decode(&bytes)?;
                let t = Instant::now();
                let is_root = span.batch_count()? == count as u64;
                prepared.verify_link(
                    children.0,
                    children.1,
                    artifact.clone(),
                    replayed || is_root || artifact.has_opening(),
                )?;
                merge_seconds += t.elapsed().as_secs_f64();
                (artifact, bytes)
            };
            total_bytes += bytes.len();
            replayed_nodes += usize::from(replayed);
            let sha256: [u8; 32] = Sha256::digest(&bytes).into();
            tree_hash.update(sha256);
            next.push(Node {
                span,
                accumulator: artifact.into_accumulator(),
                bytes: bytes.len(),
                sha256,
                replayed,
            });
        }
        nodes = next;
        depth += 1;
    }
    let root = nodes.pop().ok_or("missing WARP root")?;
    if root.span != root_span {
        return Err("WARP tree produced the wrong total span".into());
    }
    Ok(
        json!({"batches":count, "tree_depth":depth, "leaf_seconds":leaf_seconds, "merge_compute_seconds":merge_seconds,
        "merge_setup_seconds":merge_setup_seconds, "workers":workers, "total_proof_tree_bytes":total_bytes, "replayed_nodes":replayed_nodes,
        "root_artifact_bytes":root.bytes, "proof_sha256":hex::encode(root.sha256), "tree_sha256":hex::encode(tree_hash.finalize()),
        "retained_raw_witness_bytes_per_accumulator":root.accumulator.retained_witness_bytes(),
        "verified": !proving}),
    )
}

/// Re-encode a verified checkpoint tree without the non-root accumulator openings.
/// The same transcript bindings and the root full-opening decider remain mandatory.
pub(super) fn strip_child_openings(
    source: &Path,
    target: &Path,
    first: u64,
    count: usize,
) -> Result<(), String> {
    let mut size = 2;
    while size <= count {
        for offset in (0..count).step_by(size) {
            let seq = first
                .checked_add(offset as u64)
                .ok_or("WARP archive boundary overflow")?;
            let name = format!("node-{seq}-{size}.bin");
            let bytes = read_artifact(&source.join(&name))?;
            let bytes = if size == count {
                bytes
            } else if size == 2 {
                let mut artifact = Artifact::decode(&bytes)?;
                artifact.opening = Vec::new();
                artifact.encode()?
            } else {
                let mut merge = MergeArtifact::decode(&bytes)?;
                merge.artifact.opening = Vec::new();
                merge.encode()?
            };
            publish(&target.join(name), &bytes).map_err(display)?;
        }
        size *= 2;
    }
    Ok(())
}
