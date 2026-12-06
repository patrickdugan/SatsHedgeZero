//! Bounded stateless payload prefetch followed by parent-gated local replay.

use crate::routing::tiered_durable::DurableTieredRouter;
use shz_char::{CommandBatch, Hash, Proposal, protocol::MAX_BATCH_BYTES};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE: AtomicU64 = AtomicU64::new(0);

/// Replicas store only canonical payload bytes, named by their availability
/// root. The caller separately pins trusted proposal and journal identifiers.
pub fn store_payload(dir: &Path, proposal: &Proposal, batch: &CommandBatch) -> Result<(), String> {
    proposal
        .validate_payload(batch)
        .map_err(|e| e.to_string())?;
    let bytes = batch.canonical_bytes().map_err(|e| e.to_string())?;
    let path = dir.join(hex::encode(proposal.availability_root));
    let (tmp, mut file) = loop {
        let number = TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".pending-{}-{number}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    };
    let written = (|| -> Result<(), String> {
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        match fs::hard_link(&tmp, &path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                load_payload(dir, proposal)?;
            }
            Err(e) => return Err(e.to_string()),
        }
        #[cfg(unix)]
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    let cleanup = fs::remove_file(tmp);
    written?;
    cleanup.map_err(|e| e.to_string())
}

pub fn load_payload(dir: &Path, proposal: &Proposal) -> Result<CommandBatch, String> {
    let (batch, _) = read_payload(dir, proposal)?;
    Ok(batch)
}

fn read_payload(dir: &Path, proposal: &Proposal) -> Result<(CommandBatch, usize), String> {
    let path = dir.join(hex::encode(proposal.availability_root));
    if !path.symlink_metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("archive entry must be a regular file".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take((MAX_BATCH_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let batch = CommandBatch::from_canonical_bytes(&bytes).map_err(|e| e.to_string())?;
    proposal
        .validate_payload(&batch)
        .map_err(|e| e.to_string())?;
    Ok((batch, bytes.len()))
}

struct Entry {
    proposal: Proposal,
    batch: CommandBatch,
    bytes: usize,
}

/// A local work queue, never a source of authority for voting or settlement.
pub struct Prefetch {
    max_entries: usize,
    max_bytes: usize,
    bytes: usize,
    entries: BTreeMap<Hash, Entry>,
}

impl Prefetch {
    pub fn new(max_entries: usize, max_bytes: usize) -> Result<Self, String> {
        if max_entries == 0 || max_bytes == 0 {
            return Err("prefetch limits must be positive".into());
        }
        Ok(Self {
            max_entries,
            max_bytes,
            bytes: 0,
            entries: BTreeMap::new(),
        })
    }

    /// The pin is the proposal digest obtained separately from its archive.
    /// Replica order affects fetch availability only. Corrupt bytes never
    /// replace or silently modify a pinned proposal.
    pub fn fetch(
        &mut self,
        pin: Hash,
        proposal: Proposal,
        replicas: &[&Path],
    ) -> Result<(), String> {
        if proposal.digest().map_err(|e| e.to_string())? != pin {
            return Err("archive proposal differs from independent pin".into());
        }
        if self.entries.contains_key(&pin) {
            return Ok(());
        }
        if self.entries.len() == self.max_entries || self.bytes == self.max_bytes {
            return Err("prefetch backpressure".into());
        }
        let (batch, bytes) = replicas
            .iter()
            .find_map(|dir| read_payload(dir, &proposal).ok())
            .ok_or("no archive replica supplied valid pinned bytes")?;
        let size = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= self.max_bytes)
            .ok_or("prefetch backpressure")?;
        self.entries.insert(
            pin,
            Entry {
                proposal,
                batch,
                bytes,
            },
        );
        self.bytes = size;
        Ok(())
    }

    pub fn take_ready(
        &mut self,
        router: &DurableTieredRouter,
        pin: &Hash,
    ) -> Result<(Proposal, CommandBatch), String> {
        let entry = self
            .entries
            .get(pin)
            .ok_or("payload has not been prefetched")?;
        let status = router
            .char_status()
            .map_err(|e| e.to_string())?
            .ok_or("Char inactive")?;
        if status.frozen.is_some()
            || status.next_ballot != entry.proposal.context.ballot
            || status.parent != entry.proposal.context.parent
            || status.logical_tip != entry.proposal.journal_before
        {
            return Err("prefetch parent is not accepted at the local journal tip".into());
        }
        let expected = router
            .char_propose_at(
                &entry.batch,
                (entry.proposal.window_start_us, entry.proposal.window_end_us),
                entry.proposal.context.anchor,
            )
            .map_err(|e| e.to_string())?;
        if expected != entry.proposal {
            return Err("prefetched proposal differs from a full local replay".into());
        }
        let entry = self.entries.remove(pin).unwrap();
        self.bytes -= entry.bytes;
        Ok((entry.proposal, entry.batch))
    }
}
