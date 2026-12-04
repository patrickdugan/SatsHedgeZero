//! Durable admission of public marks against independently pinned NEAR escrow state.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufReader, Read, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_oracle::near_bond::{self, BlockRef, Observation, Pin, RosterSeal};
use shz_oracle::pq_quorum::{Mark, Statement};
use thiserror::Error;

use super::{Cursor, PublicMark};

const MAGIC: &[u8; 8] = b"SHZBMK01";
const MAX_RECORD: usize = 512 * 1024;
type DigestBytes = [u8; 32];

#[derive(Debug, Error)]
pub enum Error {
    #[error("bonded mark journal I/O: {0}")]
    Io(#[from] io::Error),
    #[error("bonded mark journal is already locked")]
    Locked,
    #[error("invalid bonded mark journal, pin or checkpoint")]
    Journal,
    #[error("bonded mark journal is behind the independently retained tip")]
    Rollback,
    #[error("finalized NEAR escrow observation regressed or changed identity")]
    Observation,
    #[error("mark timestamp is stale or in the future")]
    Freshness,
    #[error(transparent)]
    Near(#[from] near_bond::Error),
    #[error(transparent)]
    Mark(#[from] super::Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tip {
    pub records: u64,
    pub checksum: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EscrowState {
    block: BlockRef,
    active: Option<RosterSeal>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Record {
    Initialize {
        pin: DigestBytes,
        cursor: Cursor,
        max_mark_age_us: u64,
    },
    Observe(EscrowState),
    Accept {
        cursor: Cursor,
        packet: Box<PublicMark>,
    },
}

pub struct Journal {
    file: File,
    pin: Pin,
    cursor: Cursor,
    max_mark_age_us: u64,
    escrow: Option<EscrowState>,
    last_active: Option<RosterSeal>,
    latest: Option<Box<PublicMark>>,
    records: u64,
    checksum: DigestBytes,
    healthy: bool,
}

impl Journal {
    pub fn initialize(
        path: &Path,
        pin: Pin,
        cursor: Cursor,
        max_mark_age_us: u64,
    ) -> Result<Tip, Error> {
        pin.validate()?;
        if !valid_cursor(&cursor) || max_mark_age_us == 0 {
            return Err(Error::Journal);
        }
        let identity = pin_digest(&pin)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        let mut journal = Self::with_file(file, pin)?;
        journal.file.write_all(MAGIC)?;
        journal.append(Record::Initialize {
            pin: identity,
            cursor,
            max_mark_age_us,
        })?;
        #[cfg(unix)]
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(journal.tip())
    }

    pub fn open(path: &Path, pin: Pin, minimum: Option<&Tip>) -> Result<Self, Error> {
        pin.validate()?;
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut journal = Self::with_file(file, pin)?;
        let mut reader = BufReader::new(journal.file.try_clone()?);
        let mut magic = [0; MAGIC.len()];
        read_exact(&mut reader, &mut magic)?;
        if magic != *MAGIC {
            return Err(Error::Journal);
        }
        let mut seen_minimum = minimum.is_none();
        let mut length = [0; 4];
        while reader.read(&mut length[..1])? != 0 {
            read_exact(&mut reader, &mut length[1..])?;
            let bytes = u32::from_be_bytes(length) as usize;
            if bytes == 0 || bytes > MAX_RECORD {
                return Err(Error::Journal);
            }
            let mut body = vec![0; bytes];
            let mut checksum = [0; 32];
            read_exact(&mut reader, &mut body)?;
            read_exact(&mut reader, &mut checksum)?;
            if digest(&[&journal.checksum, &length, &body]) != checksum {
                return Err(Error::Journal);
            }
            let record = serde_json::from_slice(&body).map_err(|_| Error::Journal)?;
            journal.validate(&record)?;
            journal.apply(record, checksum);
            if minimum.is_some_and(|tip| tip.records == journal.records) {
                seen_minimum = minimum == Some(&journal.tip());
            }
        }
        if !seen_minimum {
            return Err(Error::Rollback);
        }
        if journal.records == 0 {
            return Err(Error::Journal);
        }
        Ok(journal)
    }

    fn with_file(file: File, pin: Pin) -> Result<Self, Error> {
        file.try_lock().map_err(|_| Error::Locked)?;
        Ok(Self {
            file,
            pin,
            cursor: Cursor::default(),
            max_mark_age_us: 0,
            escrow: None,
            last_active: None,
            latest: None,
            records: 0,
            checksum: digest(&[MAGIC]),
            healthy: true,
        })
    }

    pub fn tip(&self) -> Tip {
        Tip {
            records: self.records,
            checksum: hex::encode(self.checksum),
        }
    }

    pub fn cursor(&self) -> Cursor {
        self.cursor
    }

    pub fn finalized_block(&self) -> Option<&BlockRef> {
        self.escrow.as_ref().map(|observed| &observed.block)
    }

    pub fn observed_roster(&self) -> Option<&RosterSeal> {
        self.escrow
            .as_ref()
            .and_then(|observed| observed.active.as_ref())
    }

    /// For replay and auditing. The saved packet can be stale or from a retired epoch.
    pub fn latest(&self) -> Option<&PublicMark> {
        self.latest.as_deref()
    }

    pub fn accept(&mut self, packet: PublicMark) -> Result<(), Error> {
        let observation = self.pin.observe()?;
        self.accept_observed(packet, observation, near_bond::unix_time_us()?)
    }

    fn accept_observed(
        &mut self,
        packet: PublicMark,
        observation: Observation,
        now_us: u64,
    ) -> Result<(), Error> {
        let escrow = EscrowState {
            block: observation.block,
            active: observation
                .active
                .as_ref()
                .map(|active| active.seal().clone()),
        };
        // A verified newer escrow observation must survive even if this mark fails.
        if self.escrow.as_ref() != Some(&escrow) {
            self.append(Record::Observe(escrow))?;
        }
        let active = observation.active.ok_or(near_bond::Error::NoActiveRoster)?;
        for vote in &packet.quorum.votes {
            active.require_bond(vote.member)?;
        }
        let mut cursor = self.cursor;
        cursor.accept(&packet, active.roster())?;
        if now_us
            .checked_sub(cursor.slot_us)
            .is_none_or(|age| age > self.max_mark_age_us)
        {
            return Err(Error::Freshness);
        }
        self.append(Record::Accept {
            cursor,
            packet: Box::new(packet),
        })
    }

    fn validate(&self, record: &Record) -> Result<(), Error> {
        if !self.healthy || self.records == u64::MAX {
            return Err(Error::Journal);
        }
        match record {
            Record::Initialize {
                pin,
                cursor,
                max_mark_age_us,
            } => {
                if self.records != 0
                    || *pin != pin_digest(&self.pin)?
                    || !valid_cursor(cursor)
                    || *max_mark_age_us == 0
                {
                    return Err(Error::Journal);
                }
            }
            Record::Observe(escrow) => self.validate_observation(escrow)?,
            Record::Accept { cursor, packet } => {
                let Statement::Mark { body } = &packet.quorum.statement else {
                    return Err(Error::Journal);
                };
                let mark = Mark::parse(body).map_err(|_| Error::Journal)?;
                let active = self
                    .escrow
                    .as_ref()
                    .and_then(|obs| obs.active.as_ref())
                    .ok_or(Error::Journal)?;
                if self.cursor.seq.checked_add(1) != Some(mark.seq)
                    || self.cursor.slot_us >= mark.slot_us
                    || self.cursor.digest != mark.previous
                    || cursor.seq != mark.seq
                    || cursor.slot_us != mark.slot_us
                    || cursor.digest != mark.digest()
                    || packet.quorum.roster != active.fingerprint
                    || packet.quorum.votes.iter().any(|vote| {
                        !vote
                            .member
                            .checked_sub(1)
                            .and_then(|slot| active.bonded.get(usize::from(slot)))
                            .copied()
                            .unwrap_or(false)
                    })
                {
                    return Err(Error::Journal);
                }
            }
        }
        Ok(())
    }

    fn validate_observation(&self, escrow: &EscrowState) -> Result<(), Error> {
        if self.records == 0
            || escrow.block.height < self.pin.minimum_block.height
            || (escrow.block.height == self.pin.minimum_block.height
                && escrow.block.hash != self.pin.minimum_block.hash)
        {
            return Err(Error::Observation);
        }
        if let Some(current) = &self.escrow
            && (escrow.block.height < current.block.height
                || (escrow.block.height == current.block.height && escrow != current))
        {
            return Err(Error::Observation);
        }
        if let Some(active) = &escrow.active {
            if active.epoch == 0 || active.fingerprint.len() != 96 {
                return Err(Error::Observation);
            }
            if let Some(prior) = &self.last_active
                && (active.epoch < prior.epoch
                    || (active.epoch == prior.epoch
                        && (active.fingerprint != prior.fingerprint
                            || active
                                .bonded
                                .iter()
                                .zip(prior.bonded)
                                .any(|(new, old)| *new && !old)
                            || self
                                .escrow
                                .as_ref()
                                .is_some_and(|current| current.active.is_none()))))
            {
                return Err(Error::Observation);
            }
        }
        Ok(())
    }

    fn apply(&mut self, record: Record, checksum: DigestBytes) {
        match record {
            Record::Initialize {
                cursor,
                max_mark_age_us,
                ..
            } => {
                self.cursor = cursor;
                self.max_mark_age_us = max_mark_age_us;
            }
            Record::Observe(escrow) => {
                if let Some(active) = &escrow.active {
                    self.last_active = Some(active.clone());
                }
                self.escrow = Some(escrow);
            }
            Record::Accept { cursor, packet } => {
                self.cursor = cursor;
                self.latest = Some(packet);
            }
        }
        self.records += 1;
        self.checksum = checksum;
    }

    fn append(&mut self, record: Record) -> Result<(), Error> {
        self.validate(&record)?;
        let body = serde_json::to_vec(&record).map_err(|_| Error::Journal)?;
        if body.len() > MAX_RECORD {
            return Err(Error::Journal);
        }
        let length = (body.len() as u32).to_be_bytes();
        let checksum = digest(&[&self.checksum, &length, &body]);
        self.healthy = false;
        self.file.write_all(&length)?;
        self.file.write_all(&body)?;
        self.file.write_all(&checksum)?;
        self.file.sync_all()?;
        self.apply(record, checksum);
        self.healthy = true;
        Ok(())
    }
}

fn valid_cursor(cursor: &Cursor) -> bool {
    cursor == &Cursor::default()
        || (cursor.seq > 0 && cursor.slot_us > 0 && cursor.digest != [0; 32])
}

fn read_exact(file: &mut impl Read, bytes: &mut [u8]) -> Result<(), Error> {
    file.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::Journal
        } else {
            Error::Io(error)
        }
    })
}

fn pin_digest(pin: &Pin) -> Result<DigestBytes, Error> {
    let bytes = serde_json::to_vec(pin).map_err(|_| Error::Journal)?;
    Ok(digest(&[b"SHZ/NEAR/MARK-PIN/V1", &bytes]))
}

fn digest(input: &[&[u8]]) -> DigestBytes {
    let mut h = Sha256::new();
    for bytes in input {
        h.update(bytes);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    fn block(height: u64) -> BlockRef {
        BlockRef {
            height,
            hash: format!("{}{}", "A".repeat(42), height % 8 + 1),
        }
    }

    fn pin() -> Pin {
        Pin {
            rpc_url: "http://127.0.0.1:3030".into(),
            account: "sandbox".into(),
            code_hash: "B".repeat(43),
            deployment: [1; 32],
            minimum_block: block(1),
            max_final_age_us: 1000,
            minimum_bond_yocto: "100".into(),
        }
    }

    fn roster(epoch: u64, bonded: [bool; 5]) -> RosterSeal {
        RosterSeal {
            epoch,
            fingerprint: hex::encode([epoch as u8; 48]),
            bonded,
        }
    }

    #[test]
    fn finalized_observation_survives_reopen_and_never_restores_a_consumed_bond() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "shz-bonded-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let initial = Journal::initialize(&path, pin(), Cursor::default(), 1000).unwrap();
        let mut journal = Journal::open(&path, pin(), Some(&initial)).unwrap();
        assert!(matches!(
            Journal::open(&path, pin(), Some(&initial)),
            Err(Error::Locked)
        ));
        let all = roster(1, [true; 5]);
        journal
            .append(Record::Observe(EscrowState {
                block: block(2),
                active: Some(all.clone()),
            }))
            .unwrap();
        let slashed = roster(1, [false, true, true, true, true]);
        journal
            .append(Record::Observe(EscrowState {
                block: block(3),
                active: Some(slashed.clone()),
            }))
            .unwrap();
        let checkpoint = journal.tip();
        drop(journal);

        let mut journal = Journal::open(&path, pin(), Some(&checkpoint)).unwrap();
        assert_eq!(journal.observed_roster(), Some(&slashed));
        assert_eq!(journal.finalized_block(), Some(&block(3)));
        assert!(matches!(
            journal.append(Record::Observe(EscrowState {
                block: block(2),
                active: Some(slashed.clone())
            })),
            Err(Error::Observation)
        ));
        let fork = BlockRef {
            height: 3,
            hash: "C".repeat(43),
        };
        assert!(matches!(
            journal.append(Record::Observe(EscrowState {
                block: fork,
                active: Some(slashed.clone())
            })),
            Err(Error::Observation)
        ));
        assert!(matches!(
            journal.append(Record::Observe(EscrowState {
                block: block(4),
                active: Some(all)
            })),
            Err(Error::Observation)
        ));
        assert_eq!(journal.tip(), checkpoint);

        journal
            .append(Record::Observe(EscrowState {
                block: block(4),
                active: None,
            }))
            .unwrap();
        assert!(matches!(
            journal.append(Record::Observe(EscrowState {
                block: block(5),
                active: Some(slashed)
            })),
            Err(Error::Observation)
        ));
        journal
            .append(Record::Observe(EscrowState {
                block: block(5),
                active: Some(roster(2, [true; 5])),
            }))
            .unwrap();
        drop(journal);

        let mut wrong_pin = pin();
        wrong_pin.code_hash = "D".repeat(43);
        assert!(matches!(
            Journal::open(&path, wrong_pin, None),
            Err(Error::Journal)
        ));
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(matches!(
            Journal::open(&path, pin(), None),
            Err(Error::Journal)
        ));
        fs::remove_file(path).unwrap();
    }
}
