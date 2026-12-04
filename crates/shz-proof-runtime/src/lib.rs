//! PQ-05 orchestration around independently pinned `LNMBAT01` settlements.
//!
//! A receipt chain is an integrity record. It conveys no succinct-proof or
//! post-quantum claim. A resumed native job re-executes completed witnesses.
//! Hash-based cryptographic backends fail closed until a relation-equivalent
//! prover and verifier have been installed and qualified.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_nova_bitvm::{
    Hash, JOURNAL_LEN, Journal, JournalPins, MAX_ROWS, MAX_WITNESS_BYTES, NovaExpectedStatement,
    decode_batch, decode_journal, encode_journal, verify_batch_bytes, verify_expected_journal,
};
use thiserror::Error;

pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_JOBS: usize = 4096;
pub const MAX_MANIFEST_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CHECKPOINT_JSON_BYTES: usize = 32 * 1024 * 1024;
pub const TARGET_GPU_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const TARGET_BATCHES_PER_SECOND: f64 = 10.0;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid runtime input: {0}")]
    Invalid(&'static str),
    #[error("settlement verifier rejected input: {0}")]
    Statement(#[from] shz_nova_bitvm::NovaBitvmError),
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("backend {0:?} is unavailable for the complete SHZ settlement relation")]
    BackendUnavailable(BackendId),
}
pub type Result<T> = std::result::Result<T, RuntimeError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendId {
    NativeReplayV1,
    NovaV2,
    WarpV1,
    ArcV1,
    SpartanWhirV1,
    StwoV1,
    Plonky3V1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendStatus {
    pub id: BackendId,
    pub complete_settlement_adapter: bool,
    pub external_prover_required: bool,
    pub cryptographic_proof_verified_here: bool,
    pub post_quantum_settlement_qualified: bool,
    pub recursive_aggregate_implemented: bool,
    pub status: &'static str,
}

pub fn backend_status(id: BackendId) -> BackendStatus {
    BackendStatus {
        id,
        complete_settlement_adapter: id == BackendId::NativeReplayV1,
        external_prover_required: id != BackendId::NativeReplayV1,
        cryptographic_proof_verified_here: false,
        post_quantum_settlement_qualified: false,
        recursive_aggregate_implemented: false,
        status: match id {
            BackendId::NativeReplayV1 => "native statement replay; no succinct proof",
            BackendId::NovaV2 => "exact journal/transcript export; external pinned Nova runner",
            BackendId::WarpV1 => "research paper pinned; settlement adapter unavailable",
            BackendId::ArcV1 => "research paper pinned; settlement adapter unavailable",
            BackendId::SpartanWhirV1 => {
                "isolated Nova v2 relation proof harness; complete settlement adapter unavailable"
            }
            BackendId::StwoV1 | BackendId::Plonky3V1 => {
                "source pinned; settlement adapter unavailable"
            }
        },
    }
}

fn hash(label: &[u8], bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"SHZ/proof-runtime/v1\0");
    h.update((label.len() as u64).to_le_bytes());
    h.update(label);
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
    h.finalize().into()
}

pub fn raw_sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// Full journal bytes and witness digest must originate from the application's
/// accepted signing plan, retained separately from an untrusted prover output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchPin {
    pub witness_sha256: Hash,
    pub witness_bytes: u32,
    pub expected_journal: Vec<u8>,
}

impl BatchPin {
    pub fn new(
        witness_sha256: Hash,
        witness_bytes: u32,
        expected_journal: Vec<u8>,
    ) -> Result<Self> {
        let pin = Self {
            witness_sha256,
            witness_bytes,
            expected_journal,
        };
        pin.validate()?;
        Ok(pin)
    }

    fn validate(&self) -> Result<Journal> {
        if self.witness_sha256 == [0; 32]
            || self.witness_bytes == 0
            || self.witness_bytes as usize > MAX_WITNESS_BYTES
            || self.expected_journal.len() != JOURNAL_LEN
        {
            return Err(RuntimeError::Invalid(
                "invalid witness bounds or exact journal length",
            ));
        }
        let journal = decode_journal(&self.expected_journal)?;
        let pins = JournalPins {
            epoch: journal.epoch,
            batch_id: journal.batch_id,
            evaluation_height: journal.evaluation_height,
            valid_until_height: journal.valid_until_height,
            row_count: journal.row_count,
            accepted_contracts_root: journal.accepted_contracts_root,
            old_nullifier_root: journal.old_nullifier_root,
            batch_tx_digest: journal.batch_tx_digest,
        };
        // This checks syntax/accounting; provenance comes from the independently
        // retained manifest digest supplied to Runtime::new/resume.
        verify_expected_journal(&self.expected_journal, &pins)?;
        if encode_journal(&journal) != self.expected_journal {
            return Err(RuntimeError::Invalid("noncanonical journal"));
        }
        Ok(journal)
    }

    pub fn verify_witness(&self, witness: &[u8]) -> Result<Vec<u8>> {
        self.validate()?;
        if witness.len() != self.witness_bytes as usize
            || raw_sha256(witness) != self.witness_sha256
        {
            return Err(RuntimeError::Invalid(
                "witness differs from application pin",
            ));
        }
        let journal = verify_batch_bytes(witness)?;
        if journal != self.expected_journal {
            return Err(RuntimeError::Invalid(
                "verified journal differs from application pin",
            ));
        }
        Ok(journal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Maximum jobs simultaneously assigned to a worker wave.
    pub workers: u16,
    /// Operator-supplied upper bound, not a measured memory claim.
    pub estimated_peak_bytes_per_worker: u64,
    pub memory_budget_bytes: u64,
}

impl ResourceLimits {
    fn validate(&self) -> Result<()> {
        if self.workers == 0
            || self.workers > 64
            || self.estimated_peak_bytes_per_worker == 0
            || self.memory_budget_bytes == 0
            || self
                .estimated_peak_bytes_per_worker
                .checked_mul(u64::from(self.workers))
                .is_none_or(|bytes| bytes > self.memory_budget_bytes)
        {
            return Err(RuntimeError::Invalid(
                "worker memory reservation exceeds supplied budget",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u16,
    pub deployment_id: Hash,
    pub backend: BackendId,
    pub initial_nullifier_root: Hash,
    pub limits: ResourceLimits,
    pub jobs: Vec<BatchPin>,
}

impl Manifest {
    pub fn new(
        deployment_id: Hash,
        backend: BackendId,
        initial_nullifier_root: Hash,
        limits: ResourceLimits,
        jobs: Vec<BatchPin>,
    ) -> Result<Self> {
        let manifest = Self {
            schema_version: SCHEMA_VERSION,
            deployment_id,
            backend,
            initial_nullifier_root,
            limits,
            jobs,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION
            || self.deployment_id == [0; 32]
            || self.jobs.is_empty()
            || self.jobs.len() > MAX_JOBS
        {
            return Err(RuntimeError::Invalid(
                "unsupported manifest version or invalid job bounds",
            ));
        }
        self.limits.validate()?;
        let mut root = self.initial_nullifier_root;
        let mut batches = BTreeSet::new();
        let mut epoch = 0;
        let mut height = 0;
        for job in &self.jobs {
            let j = job.validate()?;
            if j.old_nullifier_root != root {
                return Err(RuntimeError::Invalid(
                    "jobs do not form a continuous nullifier state",
                ));
            }
            if !batches.insert(j.batch_id) || j.epoch < epoch || j.evaluation_height < height {
                return Err(RuntimeError::Invalid("duplicate batch or time regression"));
            }
            root = j.new_nullifier_root;
            epoch = j.epoch;
            height = j.evaluation_height;
        }
        Ok(())
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(RuntimeError::Invalid("manifest JSON exceeds bound"));
        }
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn digest(&self) -> Result<Hash> {
        self.validate()?;
        Ok(hash(b"manifest", &serde_json::to_vec(self)?))
    }

    /// Leaves are already signed batches. This schedule never rewrites their
    /// transaction, row order, consent signatures, or 32-row circuit bound.
    pub fn schedule(&self) -> Result<Vec<Vec<usize>>> {
        self.validate()?;
        Ok((0..self.jobs.len())
            .collect::<Vec<_>>()
            .chunks(self.limits.workers as usize)
            .map(|wave| wave.to_vec())
            .collect())
    }

    pub fn total_rows(&self) -> Result<u64> {
        self.jobs
            .iter()
            .try_fold(0u64, |n, p| Ok(n + u64::from(p.validate()?.row_count)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReceipt {
    pub job_index: usize,
    pub witness_sha256: Hash,
    pub journal_sha256: Hash,
    pub row_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema_version: u16,
    pub manifest_digest: Hash,
    pub backend: BackendId,
    pub completed: Vec<NativeReceipt>,
    pub chain_digest: Hash,
}

impl Checkpoint {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CHECKPOINT_JSON_BYTES {
            return Err(RuntimeError::Invalid("checkpoint JSON exceeds bound"));
        }
        let checkpoint: Self = serde_json::from_slice(bytes)?;
        if checkpoint.schema_version != SCHEMA_VERSION || checkpoint.completed.len() > MAX_JOBS {
            return Err(RuntimeError::Invalid("checkpoint version or count"));
        }
        Ok(checkpoint)
    }
}

pub struct NativeRuntime {
    manifest: Manifest,
    checkpoint: Checkpoint,
}

impl NativeRuntime {
    pub fn new(manifest: Manifest, independently_retained_digest: Hash) -> Result<Self> {
        if manifest.digest()? != independently_retained_digest {
            return Err(RuntimeError::Invalid(
                "manifest differs from independently retained pin",
            ));
        }
        if manifest.backend != BackendId::NativeReplayV1 {
            return Err(RuntimeError::BackendUnavailable(manifest.backend));
        }
        let checkpoint = Checkpoint {
            schema_version: SCHEMA_VERSION,
            manifest_digest: independently_retained_digest,
            backend: manifest.backend,
            completed: Vec::new(),
            chain_digest: hash(b"checkpoint-start", &independently_retained_digest),
        };
        Ok(Self {
            manifest,
            checkpoint,
        })
    }

    /// Replays every completed witness. A checkpoint file never grants authority
    /// merely because it contains valid-looking receipt hashes.
    pub fn resume<F>(
        manifest: Manifest,
        independently_retained_digest: Hash,
        checkpoint: Checkpoint,
        mut witness_loader: F,
    ) -> Result<Self>
    where
        F: FnMut(usize) -> Result<Vec<u8>>,
    {
        let mut runtime = Self::new(manifest, independently_retained_digest)?;
        if checkpoint.schema_version != SCHEMA_VERSION
            || checkpoint.manifest_digest != independently_retained_digest
            || checkpoint.backend != BackendId::NativeReplayV1
            || checkpoint.completed.len() > runtime.manifest.jobs.len()
        {
            return Err(RuntimeError::Invalid(
                "checkpoint identity, backend, or count mismatch",
            ));
        }
        for expected in &checkpoint.completed {
            let index = runtime.next_job_index();
            if expected.job_index != index {
                return Err(RuntimeError::Invalid(
                    "checkpoint skips, duplicates, or reorders jobs",
                ));
            }
            let witness = witness_loader(index)?;
            let receipt = runtime.execute_next(&witness)?;
            if &receipt != expected {
                return Err(RuntimeError::Invalid(
                    "checkpoint receipt fails native replay",
                ));
            }
        }
        if runtime.checkpoint != checkpoint {
            return Err(RuntimeError::Invalid("checkpoint chain digest mismatch"));
        }
        Ok(runtime)
    }

    pub fn next_job_index(&self) -> usize {
        self.checkpoint.completed.len()
    }
    pub fn is_complete(&self) -> bool {
        self.next_job_index() == self.manifest.jobs.len()
    }
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Advances only after all checks succeed; an invalid witness leaves state unchanged.
    pub fn execute_next(&mut self, witness: &[u8]) -> Result<NativeReceipt> {
        let index = self.next_job_index();
        let pin = self
            .manifest
            .jobs
            .get(index)
            .ok_or(RuntimeError::Invalid("job already complete"))?;
        let bytes = pin.verify_witness(witness)?;
        let j = decode_journal(&bytes)?;
        let receipt = NativeReceipt {
            job_index: index,
            witness_sha256: pin.witness_sha256,
            journal_sha256: raw_sha256(&bytes),
            row_count: j.row_count,
        };
        let mut chain_input = self.checkpoint.chain_digest.to_vec();
        chain_input.extend_from_slice(&serde_json::to_vec(&receipt)?);
        self.checkpoint.chain_digest = hash(b"checkpoint-step", &chain_input);
        self.checkpoint.completed.push(receipt.clone());
        Ok(receipt)
    }

    /// Verifies a bounded wave concurrently, then commits its receipts in the
    /// original order. Any failed worker discards the entire uncommitted wave.
    pub fn execute_wave(&mut self, witnesses: &[Vec<u8>]) -> Result<Vec<NativeReceipt>> {
        let start = self.next_job_index();
        if witnesses.is_empty()
            || witnesses.len() > self.manifest.limits.workers as usize
            || witnesses.len() > self.manifest.jobs.len() - start
        {
            return Err(RuntimeError::Invalid(
                "wave exceeds worker or remaining-job bound",
            ));
        }
        let jobs = &self.manifest.jobs[start..start + witnesses.len()];
        let receipts: Vec<NativeReceipt> = std::thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .iter()
                .zip(witnesses)
                .enumerate()
                .map(|(offset, (pin, witness))| {
                    scope.spawn(move || -> Result<NativeReceipt> {
                        let journal_bytes = pin.verify_witness(witness)?;
                        let journal = decode_journal(&journal_bytes)?;
                        Ok(NativeReceipt {
                            job_index: start + offset,
                            witness_sha256: pin.witness_sha256,
                            journal_sha256: raw_sha256(&journal_bytes),
                            row_count: journal.row_count,
                        })
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| RuntimeError::Invalid("native worker panicked"))?
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut next = self.checkpoint.clone();
        for receipt in &receipts {
            let mut chain_input = next.chain_digest.to_vec();
            chain_input.extend_from_slice(&serde_json::to_vec(receipt)?);
            next.chain_digest = hash(b"checkpoint-step", &chain_input);
            next.completed.push(receipt.clone());
        }
        self.checkpoint = next;
        Ok(receipts)
    }

    pub fn completed_record(&self) -> Result<CompletedRecord> {
        if !self.is_complete() {
            return Err(RuntimeError::Invalid("runtime has pending jobs"));
        }
        Ok(CompletedRecord {
            manifest_digest: self.checkpoint.manifest_digest,
            receipt_chain_digest: self.checkpoint.chain_digest,
            jobs: self.manifest.jobs.len(),
            rows: self.manifest.total_rows()?,
            native_statement_verified: true,
            succinct_proof_verified: false,
            recursive_proof_verified: false,
            post_quantum_settlement_verified: false,
            bitcoin_or_bitvm_verified: false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompletedRecord {
    pub manifest_digest: Hash,
    pub receipt_chain_digest: Hash,
    pub jobs: usize,
    pub rows: u64,
    pub native_statement_verified: bool,
    pub succinct_proof_verified: bool,
    pub recursive_proof_verified: bool,
    pub post_quantum_settlement_verified: bool,
    pub bitcoin_or_bitvm_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NovaExport {
    pub journal: Vec<u8>,
    pub expected: NovaExpectedStatement,
    pub row_transcripts_hex: Vec<String>,
    pub external_verification_required: bool,
}

/// Produces the existing relation's exact journal and 600-byte row transcripts.
/// This operation never sets Nova's cryptographic-verification flag.
pub fn export_nova(pin: &BatchPin, witness: &[u8]) -> Result<NovaExport> {
    let journal = pin.verify_witness(witness)?;
    let batch = decode_batch(witness)?;
    let (verified, transcripts, expected) = NovaExpectedStatement::from_verified_batch(&batch)?;
    if encode_journal(&verified) != journal || transcripts.len() > MAX_ROWS {
        return Err(RuntimeError::Invalid("Nova export changed statement"));
    }
    Ok(NovaExport {
        journal,
        expected,
        row_transcripts_hex: transcripts.into_iter().map(hex::encode).collect(),
        external_verification_required: true,
    })
}

/// Public deterministic test workloads only. Creates distinct funding outpoints
/// and threads one sparse nullifier tree across independently signed leaf batches.
pub fn synthetic_chain(total_rows: usize, rows_per_leaf: usize) -> Result<Vec<Vec<u8>>> {
    use shz_nova_bitvm::fixture::{demo_batch, fixture_hash, resign_batch};
    use shz_nova_bitvm::{
        SparseNullifierTree, accepted_contracts_root, encode_batch, outpoint_nullifier,
        unsigned_batch_transaction,
    };
    if total_rows == 0
        || total_rows > MAX_JOBS * MAX_ROWS
        || rows_per_leaf == 0
        || rows_per_leaf > MAX_ROWS
    {
        return Err(RuntimeError::Invalid("synthetic workload bounds"));
    }
    let leaves = total_rows.div_ceil(rows_per_leaf);
    if leaves > MAX_JOBS {
        return Err(RuntimeError::Invalid("too many leaves"));
    }
    let mut tree = SparseNullifierTree::new();
    let mut result = Vec::with_capacity(leaves);
    for leaf in 0..leaves {
        let count = (total_rows - leaf * rows_per_leaf).min(rows_per_leaf);
        let mut batch = demo_batch(count)?;
        for (i, row) in batch.rows.iter_mut().enumerate() {
            row.summary.funding_txid = fixture_hash("pq-runtime-funding", leaf * rows_per_leaf + i);
        }
        batch
            .rows
            .sort_by_key(|r| (r.summary.funding_txid, r.summary.funding_vout));
        batch.context.old_nullifier_root = tree.root();
        for row in &mut batch.rows {
            let nullifier = outpoint_nullifier(&row.summary);
            row.nullifier_siblings = tree.proof(&nullifier);
            tree.insert(&nullifier)?;
        }
        batch.context.new_nullifier_root = tree.root();
        batch.context.batch_id = fixture_hash("pq-runtime-batch", leaf);
        batch.context.accepted_contracts_root = accepted_contracts_root(&batch.rows)?;
        batch.context.batch_tx_digest = raw_sha256(&unsigned_batch_transaction(&batch.rows)?);
        resign_batch(&mut batch)?;
        result.push(encode_batch(&batch)?);
    }
    Ok(result)
}
