use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Seek, Write},
    path::Path,
};

use zeroize::Zeroizing;

use crate::{Error, Hash, Result, secret};

const RECORD_BYTES: usize = 64;

/// Save independently of the journal before publishing a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub used: u32,
    pub tag: Hash,
}

struct Record {
    statement: Hash,
    tag: Hash,
}

pub(crate) struct Journal {
    file: File,
    key: Zeroizing<Hash>,
    genesis: Hash,
    records: Vec<Record>,
    limit: u32,
    failed: bool,
}

impl Journal {
    pub fn create(path: &Path, seed: &Hash, identity: &Hash, limit: u32) -> Result<Self> {
        let mut journal = Self::acquire(path, seed, identity, limit, true)?;
        journal.file.write_all(&journal.genesis)?;
        journal.file.sync_all()?;
        Ok(journal)
    }

    pub fn open(
        path: &Path,
        seed: &Hash,
        identity: &Hash,
        limit: u32,
        floor: Checkpoint,
    ) -> Result<Self> {
        let mut journal = Self::acquire(path, seed, identity, limit, false)?;
        let size = journal.file.metadata()?.len();
        let Some(body_bytes) = size.checked_sub(32) else {
            return Err(Error::Journal);
        };
        if body_bytes % RECORD_BYTES as u64 != 0
            || body_bytes / RECORD_BYTES as u64 > u64::from(limit)
        {
            return Err(Error::Journal);
        }
        journal.file.rewind()?;
        let mut header = [0; 32];
        journal.file.read_exact(&mut header)?;
        if header != journal.genesis {
            return Err(Error::Journal);
        }
        for index in 0..(body_bytes / RECORD_BYTES as u64) as u32 {
            let mut statement = [0; 32];
            let mut tag = [0; 32];
            journal.file.read_exact(&mut statement)?;
            journal.file.read_exact(&mut tag)?;
            if journal.next_tag(index, &statement) != tag {
                return Err(Error::Journal);
            }
            journal.records.push(Record { statement, tag });
        }
        journal.check(floor)?;
        Ok(journal)
    }

    fn acquire(
        path: &Path,
        seed: &Hash,
        identity: &Hash,
        limit: u32,
        create: bool,
    ) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(create)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Locked),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let key = Zeroizing::new(secret(seed, b"journal-key", &[identity]));
        let genesis = secret(&key, b"journal-genesis", &[identity, &limit.to_be_bytes()]);
        Ok(Self {
            file,
            key,
            genesis,
            records: Vec::new(),
            limit,
            failed: false,
        })
    }

    fn next_tag(&self, index: u32, statement: &Hash) -> Hash {
        secret(
            &self.key,
            b"journal-record",
            &[&self.tip().tag, &index.to_be_bytes(), statement],
        )
    }

    pub fn tip(&self) -> Checkpoint {
        Checkpoint {
            used: self.records.len() as u32,
            tag: self.records.last().map_or(self.genesis, |r| r.tag),
        }
    }

    fn check(&self, pin: Checkpoint) -> Result<()> {
        let expected = match pin.used.checked_sub(1) {
            Some(index) => {
                self.records
                    .get(index as usize)
                    .ok_or(Error::Checkpoint)?
                    .tag
            }
            None => self.genesis,
        };
        if self.failed || expected != pin.tag {
            return Err(Error::Checkpoint);
        }
        Ok(())
    }

    pub fn reserve(&mut self, index: u32, statement: Hash) -> Result<Checkpoint> {
        if self.failed {
            return Err(Error::Journal);
        }
        if index >= self.limit {
            return Err(Error::Exhausted);
        }
        if let Some(record) = self.records.get(index as usize) {
            return if record.statement == statement {
                Ok(self.tip())
            } else {
                Err(Error::Conflict)
            };
        }
        if index != self.records.len() as u32 {
            return Err(Error::Sequence);
        }
        let tag = self.next_tag(index, &statement);
        let mut encoded = [0; RECORD_BYTES];
        encoded[..32].copy_from_slice(&statement);
        encoded[32..].copy_from_slice(&tag);
        self.failed = true;
        self.file.write_all(&encoded)?;
        self.file.sync_all()?;
        self.records.push(Record { statement, tag });
        self.failed = false;
        Ok(self.tip())
    }

    pub fn check_reserved(&self, index: u32, statement: &Hash, pinned: Checkpoint) -> Result<()> {
        self.check(pinned)?;
        if index >= pinned.used {
            return Err(Error::Checkpoint);
        }
        if &self.records[index as usize].statement != statement {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn bytes(&self) -> u64 {
        32 + self.records.len() as u64 * RECORD_BYTES as u64
    }
}
