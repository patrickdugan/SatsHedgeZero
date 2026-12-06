//! Read-only journal mirror for the existing venue's opt-in shadow mode.
use super::durable::{JournalTip, ZERO_TIP, read_frame, write_frame};
use serde::{Deserialize, Serialize};
use shz_dlc::tagged_hash;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowCheckpoint {
    pub version: u16,
    pub source_config: [u8; 32],
    pub tip: JournalTip,
    pub risk_root: [u8; 32],
    pub batches_root: [u8; 32],
    pub clearing_root: [u8; 32],
    pub authority: String,
}
impl ShadowCheckpoint {
    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(tagged_hash(
            b"SHZ/CHAR/SHADOW-CHECKPOINT/V1",
            &serde_json::to_vec(self).map_err(|e| e.to_string())?,
        ))
    }
}

pub struct ShadowMirror {
    source: PathBuf,
    directory: PathBuf,
    archive: File,
    tip: JournalTip,
    source_position: u64,
    poisoned: bool,
}
impl ShadowMirror {
    pub fn open(source: impl AsRef<Path>, directory: impl AsRef<Path>) -> Result<Self, String> {
        let source = source.as_ref().canonicalize().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(directory.as_ref()).map_err(|e| e.to_string())?;
        let directory = directory
            .as_ref()
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let path = directory.join("router-mirror.wal");
        if path.canonicalize().ok().as_ref() == Some(&source) {
            return Err("mirror and source must be different files".into());
        }
        let mut archive = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| e.to_string())?;
        archive.try_lock().map_err(|e| e.to_string())?;
        let mut source_file = File::open(&source).map_err(|e| e.to_string())?;
        let mut magic = [0; 8];
        source_file
            .read_exact(&mut magic)
            .map_err(|e| e.to_string())?;
        if &magic != b"SHZWAL06" {
            return Err("unsupported router WAL".into());
        }
        if archive.metadata().map_err(|e| e.to_string())?.len() == 0 {
            archive
                .write_all(&magic)
                .and_then(|_| archive.sync_all())
                .map_err(|e| e.to_string())?;
            File::open(&directory)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
        } else {
            let mut existing = [0; 8];
            archive
                .read_exact(&mut existing)
                .map_err(|e| e.to_string())?;
            if existing != magic {
                return Err("mirror WAL magic mismatch".into());
            }
        }
        let mut tip = ZERO_TIP;
        while let Some((next, payload)) =
            read_frame(&mut archive, tip).map_err(|e| e.to_string())?
        {
            let (source_next, source_payload) = read_frame(&mut source_file, tip)
                .map_err(|e| e.to_string())?
                .ok_or("source rolled back behind mirror")?;
            if next != source_next || payload != source_payload {
                return Err("source history differs from mirror".into());
            }
            tip = next;
        }
        let source_position = source_file.stream_position().map_err(|e| e.to_string())?;
        Ok(Self {
            source,
            directory,
            archive,
            tip,
            source_position,
            poisoned: false,
        })
    }
    pub fn tip(&self) -> JournalTip {
        self.tip
    }
    pub fn checkpoint(&mut self, checkpoint: &ShadowCheckpoint) -> Result<bool, String> {
        if self.poisoned {
            return Err("mirror persistence failed; reopen and reconcile".into());
        }
        if self.tip == checkpoint.tip {
            let current = std::fs::read(self.directory.join("checkpoint.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<ShadowCheckpoint>(&b).ok());
            if current.as_ref().and_then(|c| c.digest().ok()) == checkpoint.digest().ok() {
                return Ok(false);
            }
        }
        let result = self.write_checkpoint(checkpoint);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn write_checkpoint(&mut self, checkpoint: &ShadowCheckpoint) -> Result<bool, String> {
        if checkpoint.tip.records < self.tip.records {
            return Err("source rolled back behind mirror".into());
        }
        let mut input = File::open(&self.source).map_err(|e| e.to_string())?;
        input
            .seek(SeekFrom::Start(self.source_position))
            .map_err(|e| e.to_string())?;
        while self.tip.records < checkpoint.tip.records {
            let (next, payload) = read_frame(&mut input, self.tip)
                .map_err(|e| e.to_string())?
                .ok_or("source missing committed frame")?;
            let written =
                write_frame(&mut self.archive, self.tip, &payload).map_err(|e| e.to_string())?;
            if next != written {
                return Err("mirror tip mismatch".into());
            }
            self.tip = next;
        }
        if self.tip != checkpoint.tip {
            return Err("source checkpoint mismatch".into());
        }
        self.source_position = input.stream_position().map_err(|e| e.to_string())?;
        let path = self.directory.join("checkpoint.json");
        let tmp = self.directory.join("checkpoint.pending");
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        out.write_all(&serde_json::to_vec_pretty(checkpoint).map_err(|e| e.to_string())?)
            .and_then(|_| out.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(tmp, path).map_err(|e| e.to_string())?;
        File::open(&self.directory)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(true)
    }
}
