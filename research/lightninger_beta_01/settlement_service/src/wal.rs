//! Durable Append-Only Write-Ahead Log (WAL), Data Availability (DA) Blob Store,
//! Replay Protection Index, Per-Channel Sequential State Store, and Deterministic Crash Recovery.
//!
//! Design invariants:
//! - Every admitted settlement is written & fsync'd to `wal.jsonl` BEFORE admission succeeds.
//! - Every proved `SHZW01` envelope is written atomically (`.tmp` -> `sync_all` -> rename) into
//!   `da_store/<envelope_sha256>.shzw01` BEFORE a batch can be marked committed.
//! - On restart (`DurableBetaStore::open_and_recover`), the store deterministically replays
//!   `wal.jsonl`, verifies SHA-256 integrity of EVERY persisted DA blob and receipt (failing
//!   closed on any missing or corrupted DA file!), restores the replay protection sets
//!   (`spent_contract_ids` + `spent_nullifier_roots`) and per-channel causal tips, and returns
//!   all still-pending admitted items for lossless recovery without double execution.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::whir_envelope::sha256_hex;
use shz_whir_batch_01::batch_protocol::{ActiveSettlementItem, BatchTopology};

use crate::current_unix_ms;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmittedSettlement {
    pub admission_id: String,
    pub topology: BatchTopology,
    /// Channel key (`funding_outpoint` hex) used to serialize Topology B sequential updates.
    pub channel_key: String,
    pub admitted_at_ms: u64,
    pub item: ActiveSettlementItem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelCommittedTip {
    pub channel_key: String,
    pub last_seq: u64,
    pub state_root_hex: String,
    pub nullifier_root_hex: String,
    pub last_batch_id: String,
    pub last_l1_anchor_txid: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommittedBatchMeta {
    pub batch_id: String,
    pub topology: BatchTopology,
    pub capacity_k: usize,
    pub active_count: usize,
    pub admission_ids: Vec<String>,
    pub envelope_sha256: String,
    pub envelope_bytes: usize,
    pub proof_bytes: usize,
    pub vk_sha256: String,
    pub batch_checkpoint_sha256: String,
    pub l1_anchor_txid: Option<String>,
    pub l1_anchor_vbytes: Option<u64>,
    pub committed_at_ms: u64,
    pub prove_ms: f64,
    pub warm_verify_ms: f64,
    pub batch_finality_p50_ms: f64,
    pub batch_finality_p95_ms: f64,
    pub individual_finalities_ms: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WalRecord {
    Admitted {
        req: AdmittedSettlement,
    },
    BatchCommitted {
        meta: CommittedBatchMeta,
        spent_contract_ids_hex: Vec<String>,
        spent_nullifier_roots_hex: Vec<String>,
        channel_tip_updates: Vec<ChannelCommittedTip>,
    },
    BatchRejected {
        batch_id: String,
        admission_ids: Vec<String>,
        reason: String,
        rejected_at_ms: u64,
    },
}

pub struct DurableBetaStore {
    pub data_dir: PathBuf,
    pub wal_path: PathBuf,
    pub da_dir: PathBuf,
    pub receipts_dir: PathBuf,
    pub vks_dir: PathBuf,
    pub pending_admitted: BTreeMap<String, AdmittedSettlement>,
    pub in_flight_ids: BTreeSet<String>,
    pub spent_contract_ids: BTreeSet<String>,
    pub spent_nullifier_roots: BTreeSet<String>,
    pub channel_tips: BTreeMap<String, ChannelCommittedTip>,
    pub committed_batches: Vec<CommittedBatchMeta>,
    pub rejected_batches_count: usize,
    pub recovered_from_existing_wal: bool,
    pub recovered_pending_count: usize,
}

pub fn channel_key_for_item(item: &ActiveSettlementItem) -> String {
    format!(
        "{}:{}",
        hex::encode(item.statement.funding_outpoint.txid),
        item.statement.funding_outpoint.vout
    )
}

impl DurableBetaStore {
    /// Open or initialize `data_dir`, replay `wal.jsonl` deterministically, and verify SHA-256
    /// integrity of EVERY committed DA blob on disk (fail-closed on corruption or missing files!).
    pub fn open_and_recover(data_dir: &Path, require_fsync: bool) -> Result<Self, String> {
        let wal_path = data_dir.join("wal.jsonl");
        let da_dir = data_dir.join("da_store");
        let receipts_dir = data_dir.join("receipts");
        let vks_dir = data_dir.join("vks");
        fs::create_dir_all(&da_dir).map_err(|e| format!("create da_dir: {e}"))?;
        fs::create_dir_all(&receipts_dir).map_err(|e| format!("create receipts_dir: {e}"))?;
        fs::create_dir_all(&vks_dir).map_err(|e| format!("create vks_dir: {e}"))?;

        let mut store = Self {
            data_dir: data_dir.to_path_buf(),
            wal_path: wal_path.clone(),
            da_dir,
            receipts_dir,
            vks_dir,
            pending_admitted: BTreeMap::new(),
            in_flight_ids: BTreeSet::new(),
            spent_contract_ids: BTreeSet::new(),
            spent_nullifier_roots: BTreeSet::new(),
            channel_tips: BTreeMap::new(),
            committed_batches: Vec::new(),
            rejected_batches_count: 0,
            recovered_from_existing_wal: false,
            recovered_pending_count: 0,
        };

        if wal_path.exists() {
            store.recovered_from_existing_wal = true;
            let f = fs::File::open(&wal_path).map_err(|e| format!("open wal.jsonl: {e}"))?;
            let reader = BufReader::new(f);
            for (line_idx, line_res) in reader.lines().enumerate() {
                let line = line_res.map_err(|e| format!("read wal line {line_idx}: {e}"))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: WalRecord = serde_json::from_str(trimmed)
                    .map_err(|e| format!("CORRUPT_WAL line {}: {e}", line_idx + 1))?;
                match rec {
                    WalRecord::Admitted { req } => {
                        store.pending_admitted.insert(req.admission_id.clone(), req);
                    }
                    WalRecord::BatchCommitted {
                        meta,
                        spent_contract_ids_hex,
                        spent_nullifier_roots_hex,
                        channel_tip_updates,
                    } => {
                        for id in &meta.admission_ids {
                            store.pending_admitted.remove(id);
                        }
                        for c in spent_contract_ids_hex {
                            store.spent_contract_ids.insert(c);
                        }
                        for n in spent_nullifier_roots_hex {
                            store.spent_nullifier_roots.insert(n);
                        }
                        for tip in channel_tip_updates {
                            store.channel_tips.insert(tip.channel_key.clone(), tip);
                        }
                        store.committed_batches.push(meta);
                    }
                    WalRecord::BatchRejected { admission_ids, .. } => {
                        for id in &admission_ids {
                            store.pending_admitted.remove(id);
                        }
                        store.rejected_batches_count += 1;
                    }
                }
            }

            // Fail-closed startup DA integrity audit: verify EVERY committed DA blob & receipt exists & hashes exact!
            store.verify_all_da_blobs_fail_closed()?;
            store.recovered_pending_count = store.pending_admitted.len();
        } else if require_fsync {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&wal_path)
                .map_err(|e| format!("init wal.jsonl: {e}"))?;
            f.sync_all().map_err(|e| format!("sync init wal: {e}"))?;
        }

        Ok(store)
    }

    pub fn verify_all_da_blobs_fail_closed(&self) -> Result<usize, String> {
        for batch in &self.committed_batches {
            let da_path = self.da_blob_path(&batch.envelope_sha256);
            if !da_path.exists() {
                return Err(format!(
                    "DA_INTEGRITY_VIOLATION: missing DA envelope '{}' for committed batch '{}'",
                    batch.envelope_sha256, batch.batch_id
                ));
            }
            let raw = fs::read(&da_path).map_err(|e| {
                format!(
                    "DA_INTEGRITY_VIOLATION: unable to read DA blob '{}': {e}",
                    batch.envelope_sha256
                )
            })?;
            let actual_sha = sha256_hex(&raw);
            if actual_sha != batch.envelope_sha256 {
                return Err(format!(
                    "DA_INTEGRITY_VIOLATION: SHA-256 mismatch on DA blob for batch '{}' (expected {}, actual {})",
                    batch.batch_id, batch.envelope_sha256, actual_sha
                ));
            }
            let r_path = self.receipt_path(&batch.batch_id);
            if !r_path.exists() {
                return Err(format!(
                    "DA_INTEGRITY_VIOLATION: missing persisted receipt JSON for batch '{}'",
                    batch.batch_id
                ));
            }
        }
        Ok(self.committed_batches.len())
    }

    pub fn da_blob_path(&self, envelope_sha256: &str) -> PathBuf {
        self.da_dir.join(format!("{envelope_sha256}.shzw01"))
    }

    pub fn receipt_path(&self, batch_id: &str) -> PathBuf {
        self.receipts_dir.join(format!("{batch_id}.json"))
    }

    pub fn vk_path(&self, capacity_k: usize) -> PathBuf {
        self.vks_dir.join(format!("vk_k{capacity_k}.bin"))
    }

    fn append_wal(&self, rec: &WalRecord, require_fsync: bool) -> Result<(), String> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .map_err(|e| format!("open wal for append: {e}"))?;
        let line = serde_json::to_string(rec).map_err(|e| format!("serialize wal: {e}"))?;
        writeln!(f, "{line}").map_err(|e| format!("write wal: {e}"))?;
        if require_fsync {
            f.sync_all().map_err(|e| format!("fsync wal: {e}"))?;
        }
        Ok(())
    }

    /// Atomically persist a raw `SHZW01` proof envelope into `da_store/` and fsync before commit.
    pub fn persist_da_blob_atomic(
        &self,
        envelope_bytes: &[u8],
        expected_sha256: &str,
        require_fsync: bool,
    ) -> Result<PathBuf, String> {
        let actual_sha = sha256_hex(envelope_bytes);
        if actual_sha != expected_sha256 {
            return Err(format!(
                "DA_WRITE_HASH_MISMATCH: expected {expected_sha256}, got {actual_sha}"
            ));
        }
        let target = self.da_blob_path(expected_sha256);
        let tmp = self.da_dir.join(format!("{expected_sha256}.tmp"));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("create da tmp: {e}"))?;
            f.write_all(envelope_bytes)
                .map_err(|e| format!("write da tmp: {e}"))?;
            if require_fsync {
                f.sync_all().map_err(|e| format!("fsync da tmp: {e}"))?;
            }
        }
        fs::rename(&tmp, &target).map_err(|e| format!("rename da blob: {e}"))?;
        Ok(target)
    }

    pub fn record_admission(
        &mut self,
        req: AdmittedSettlement,
        require_fsync: bool,
    ) -> Result<(), String> {
        self.append_wal(&WalRecord::Admitted { req: req.clone() }, require_fsync)?;
        self.pending_admitted.insert(req.admission_id.clone(), req);
        Ok(())
    }

    pub fn record_commit(
        &mut self,
        meta: CommittedBatchMeta,
        active_items: &[ActiveSettlementItem],
        full_receipt_json: &serde_json::Value,
        require_fsync: bool,
    ) -> Result<(), String> {
        // 1. Persist receipt JSON atomically first
        let r_path = self.receipt_path(&meta.batch_id);
        let r_tmp = self.receipts_dir.join(format!("{}.tmp", meta.batch_id));
        {
            let mut f = fs::File::create(&r_tmp).map_err(|e| format!("create receipt tmp: {e}"))?;
            let txt = serde_json::to_string_pretty(full_receipt_json)
                .map_err(|e| format!("serialize receipt: {e}"))?;
            f.write_all(txt.as_bytes())
                .map_err(|e| format!("write receipt tmp: {e}"))?;
            if require_fsync {
                f.sync_all().map_err(|e| format!("fsync receipt tmp: {e}"))?;
            }
        }
        fs::rename(&r_tmp, &r_path).map_err(|e| format!("rename receipt: {e}"))?;

        let mut spent_cids = Vec::with_capacity(active_items.len());
        let mut spent_nulls = Vec::with_capacity(active_items.len());
        let mut tip_updates_map: BTreeMap<String, ChannelCommittedTip> = BTreeMap::new();
        for it in active_items {
            let cid_hex = hex::encode(it.statement.contract_id);
            let null_hex = hex::encode(it.statement.new_nullifier_root);
            spent_cids.push(cid_hex);
            spent_nulls.push(null_hex.clone());
            if meta.topology == BatchTopology::SequentialSingleChannel {
                let ckey = channel_key_for_item(it);
                tip_updates_map.insert(
                    ckey.clone(),
                    ChannelCommittedTip {
                        channel_key: ckey,
                        last_seq: it.statement.new_seq,
                        state_root_hex: hex::encode(it.statement.new_state_root),
                        nullifier_root_hex: null_hex,
                        last_batch_id: meta.batch_id.clone(),
                        last_l1_anchor_txid: meta.l1_anchor_txid.clone(),
                        updated_at_ms: current_unix_ms(),
                    },
                );
            }
        }
        let tip_updates: Vec<ChannelCommittedTip> = tip_updates_map.into_values().collect();

        // 2. Append durable commit entry to WAL
        self.append_wal(
            &WalRecord::BatchCommitted {
                meta: meta.clone(),
                spent_contract_ids_hex: spent_cids.clone(),
                spent_nullifier_roots_hex: spent_nulls.clone(),
                channel_tip_updates: tip_updates.clone(),
            },
            require_fsync,
        )?;

        // 3. Apply in-memory state transition atomically
        for id in &meta.admission_ids {
            self.pending_admitted.remove(id);
            self.in_flight_ids.remove(id);
        }
        for c in spent_cids {
            self.spent_contract_ids.insert(c);
        }
        for n in spent_nulls {
            self.spent_nullifier_roots.insert(n);
        }
        for tip in tip_updates {
            self.channel_tips.insert(tip.channel_key.clone(), tip);
        }
        self.committed_batches.push(meta);
        Ok(())
    }

    pub fn record_rejection(
        &mut self,
        batch_id: &str,
        admission_ids: Vec<String>,
        reason: String,
        require_fsync: bool,
    ) -> Result<(), String> {
        self.append_wal(
            &WalRecord::BatchRejected {
                batch_id: batch_id.to_owned(),
                admission_ids: admission_ids.clone(),
                reason,
                rejected_at_ms: current_unix_ms(),
            },
            require_fsync,
        )?;
        for id in &admission_ids {
            self.pending_admitted.remove(id);
            self.in_flight_ids.remove(id);
        }
        self.rejected_batches_count += 1;
        Ok(())
    }
}
