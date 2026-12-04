use crate::clearing::Batch;
use lightninger_bitvm3_clearing::clearing_step::PoolState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Write, path::Path};

/// Context is supplied by the verifier. It authenticates the exact relation, verifier
/// configuration and externally selected epoch/settlement domain in checkpoint identities.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Context {
    pub relation: [u8; 32],
    pub parameters: [u8; 32],
    pub epoch: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Span {
    pub context: Context,
    pub first: PoolState,
    pub end: PoolState,
}

impl Span {
    pub fn from_batches(context: Context, batches: &[Batch]) -> Result<Self, String> {
        let first = batches.first().ok_or("empty shard")?;
        let last = batches.last().ok_or("empty shard")?;
        for b in batches {
            if b.step.pre.seq.checked_add(1) != Some(b.end.seq) {
                return Err("invalid batch span".into());
            }
        }
        for pair in batches.windows(2) {
            if pair[0].end != pair[1].step.pre {
                return Err("non-adjacent clearing batches".into());
            }
        }
        Ok(Self {
            context,
            first: first.step.pre.clone(),
            end: last.end.clone(),
        })
    }

    pub fn batch_count(&self) -> Result<u64, String> {
        self.end
            .seq
            .checked_sub(self.first.seq)
            .filter(|n| *n > 0)
            .ok_or_else(|| "invalid clearing span".into())
    }

    /// Validate public boundary composition. This operation establishes no proof of either child.
    pub fn join(&self, right: &Self) -> Result<Self, String> {
        self.batch_count()?;
        right.batch_count()?;
        if self.context != right.context || self.end != right.first {
            return Err("incompatible context or non-adjacent clearing spans".into());
        }
        Ok(Self {
            context: self.context.clone(),
            first: self.first.clone(),
            end: right.end.clone(),
        })
    }

    pub fn id(&self) -> Result<[u8; 32], serde_json::Error> {
        let mut h = Sha256::new();
        h.update(b"SHZ/ARC01/CHECKPOINT/V1\0");
        h.update(serde_json::to_vec(self)?);
        Ok(h.finalize().into())
    }
}

/// Publish a complete checkpoint through an atomic same-directory rename. Concurrent or
/// retried writes may reuse a byte-identical checkpoint and otherwise report a conflict.
pub fn publish(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(path) {
        Ok(_) => {
            #[cfg(unix)]
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        }
        Err(e)
            if e.error.kind() == std::io::ErrorKind::AlreadyExists
                && std::fs::read(path)? == bytes =>
        {
            Ok(())
        }
        Err(e) => Err(e.error),
    }
}

/// Generate independent adjacent shards in parallel and return results in input order.
pub fn shards<T: Send>(
    batches: &[Batch],
    size: usize,
    workers: usize,
    prove: impl Fn(&[Batch]) -> Result<T, String> + Sync,
) -> Result<Vec<T>, String> {
    if size == 0 || workers == 0 || batches.is_empty() {
        return Err("empty workload or invalid shard configuration".into());
    }
    let chunks: Vec<_> = batches.chunks(size).collect();
    let workers = workers.min(chunks.len());
    std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers)
            .map(|w| {
                let chunks = &chunks;
                let prove = &prove;
                scope.spawn(move || {
                    (w..chunks.len())
                        .step_by(workers)
                        .map(|i| (i, prove(chunks[i])))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut results = Vec::with_capacity(chunks.len());
        for job in jobs {
            results.extend(job.join().map_err(|_| "shard worker panicked")?);
        }
        results.sort_unstable_by_key(|(i, _)| *i);
        results.into_iter().map(|(_, r)| r).collect()
    })
}
