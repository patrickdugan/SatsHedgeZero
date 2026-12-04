//! File-backed non-equivocation for the experimental independent oracle signer.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use rand_core::CryptoRngCore;
use sha3::{Digest, Sha3_384};
use shz_oracle::pq_quorum::{Fingerprint, Hash, Prepared, Roster, Statement, Vote};
use shz_pq_signatures::{Action, SigningKey};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"SHZPQL01";
const EPOCH: u8 = 1;
const DECISION: u8 = 2;
const RECORD_BODY: usize = 82;
const RECORD_BYTES: usize = RECORD_BODY + 48;
const HEADER_BYTES: usize = MAGIC.len() + 32 + 1;

#[derive(Debug, Error)]
pub enum Error {
    #[error("oracle voter journal: {0}")]
    Io(#[from] io::Error),
    #[error("oracle voter journal is locked by another signer")]
    Busy,
    #[error("oracle voter journal is torn, invalid or in the wrong deployment")]
    Corrupt,
    #[error("a conflicting statement already occupies this oracle slot or event")]
    Conflict,
    #[error("oracle signer refuses an older epoch or different roster at the same epoch")]
    Stale,
    #[error("private key does not match the active roster")]
    Key,
    #[error("oracle vote: {0}")]
    Quorum(#[from] shz_oracle::pq_quorum::Error),
}

pub struct Journal {
    file: File,
    deployment: Hash,
    member: u8,
    active: (u64, Fingerprint),
    decisions: BTreeMap<(u8, Hash), Fingerprint>,
    checksum: Fingerprint,
    healthy: bool,
}

impl Journal {
    pub fn initialize(path: &Path, roster: &Roster, member: u8) -> Result<(), Error> {
        roster.key(member)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.try_lock().map_err(|_| Error::Busy)?;
        file.write_all(&header(roster.deployment(), member))?;
        let checksum = digest(&header(roster.deployment(), member));
        file.write_all(&epoch_record(roster, &checksum))?;
        file.sync_all()?;
        #[cfg(unix)]
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(())
    }

    pub fn open(path: &Path, deployment: Hash, member: u8) -> Result<Self, Error> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.try_lock().map_err(|_| Error::Busy)?;
        let expected_header = header(deployment, member);
        let mut found_header = [0; HEADER_BYTES];
        read_exact(&mut file, &mut found_header)?;
        if found_header != expected_header {
            return Err(Error::Corrupt);
        }
        let checksum = digest(&found_header);
        let mut journal = Self {
            file,
            deployment,
            member,
            active: (0, [0; 48]),
            decisions: BTreeMap::new(),
            checksum,
            healthy: true,
        };
        let mut record = [0; RECORD_BYTES];
        while journal.file.read(&mut record[..1])? != 0 {
            read_exact(&mut journal.file, &mut record[1..])?;
            journal.replay(&record)?;
        }
        if journal.active.0 == 0 {
            return Err(Error::Corrupt);
        }
        Ok(journal)
    }

    fn replay(&mut self, record: &[u8; RECORD_BYTES]) -> Result<(), Error> {
        if record[RECORD_BODY..] != record_checksum(&self.checksum, &record[..RECORD_BODY]) {
            return Err(Error::Corrupt);
        }
        let action = record[1];
        let id: Hash = record[2..34].try_into().unwrap();
        let value: Fingerprint = record[34..RECORD_BODY].try_into().unwrap();
        match record[0] {
            EPOCH if action == 0 && id[8..] == [0; 24] => {
                let epoch = u64::from_be_bytes(id[..8].try_into().unwrap());
                if epoch <= self.active.0 {
                    return Err(Error::Corrupt);
                }
                self.active = (epoch, value);
            }
            DECISION
                if self.active.0 != 0
                    && matches!(action,
                        x if x == Action::OracleMark as u8 || x == Action::OracleCommitment as u8 || x == Action::OracleAttestation as u8
                    ) =>
            {
                if self.decisions.insert((action, id), value).is_some() {
                    return Err(Error::Corrupt);
                }
            }
            _ => return Err(Error::Corrupt),
        }
        self.checksum.copy_from_slice(&record[RECORD_BODY..]);
        Ok(())
    }

    fn append(&mut self, record: [u8; RECORD_BYTES]) -> Result<(), Error> {
        if !self.healthy {
            return Err(Error::Corrupt);
        }
        self.healthy = false;
        self.file.write_all(&record)?;
        self.file.sync_all()?;
        self.replay(&record)?;
        self.healthy = true;
        Ok(())
    }

    fn reserve(&mut self, roster: &Roster, prepared: &Prepared) -> Result<(), Error> {
        if !self.healthy {
            return Err(Error::Corrupt);
        }
        if roster.epoch() < self.active.0
            || (roster.epoch() == self.active.0 && roster.id() != self.active.1)
        {
            return Err(Error::Stale);
        }
        if roster.epoch() > self.active.0 {
            self.append(epoch_record(roster, &self.checksum))?;
        }
        let (action, id) = prepared.lock_key();
        let decision = prepared.decision();
        if let Some(previous) = self.decisions.get(&(action, id)) {
            return if *previous == decision {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        self.append(record(DECISION, action, &id, &decision, &self.checksum))
    }

    /// Signs an operator-approved artifact after the journal has reserved its
    /// decision. Production source validation and clock policy belong upstream.
    pub fn sign_approved(
        &mut self,
        roster: &Roster,
        statement: &Statement,
        key: &SigningKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vote, Error> {
        if self.deployment != roster.deployment() || roster.key(self.member)? != key.public_key() {
            return Err(Error::Key);
        }
        let prepared = roster.prepare(statement)?;
        self.reserve(roster, &prepared)?;
        Ok(roster.sign(&prepared, self.member, key, rng)?)
    }
}

fn read_exact(file: &mut File, out: &mut [u8]) -> Result<(), Error> {
    file.read_exact(out).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Error::Corrupt
        } else {
            Error::Io(err)
        }
    })
}

fn header(deployment: Hash, member: u8) -> [u8; HEADER_BYTES] {
    let mut header = [0; HEADER_BYTES];
    header[..8].copy_from_slice(MAGIC);
    header[8..40].copy_from_slice(&deployment);
    header[40] = member;
    header
}

fn epoch_record(roster: &Roster, previous: &Fingerprint) -> [u8; RECORD_BYTES] {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&roster.epoch().to_be_bytes());
    record(EPOCH, 0, &key, &roster.id(), previous)
}

fn record(
    kind: u8,
    action: u8,
    key: &Hash,
    value: &Fingerprint,
    previous: &Fingerprint,
) -> [u8; RECORD_BYTES] {
    let mut record = [0; RECORD_BYTES];
    record[0] = kind;
    record[1] = action;
    record[2..34].copy_from_slice(key);
    record[34..RECORD_BODY].copy_from_slice(value);
    let checksum = record_checksum(previous, &record[..RECORD_BODY]);
    record[RECORD_BODY..].copy_from_slice(&checksum);
    record
}

fn record_checksum(previous: &Fingerprint, body: &[u8]) -> Fingerprint {
    let mut h = Sha3_384::new();
    h.update(b"SHZ/ORACLE/MEMBER-JOURNAL/V1");
    h.update(previous);
    h.update(body);
    h.finalize().into()
}

fn digest(bytes: &[u8]) -> Fingerprint {
    Sha3_384::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore};
    use shz_oracle::pq_quorum::{MarkMode, RosterConfig};
    use shz_pq_signatures::{Algorithm, PublicKey};

    #[test]
    fn journal_is_exclusive_and_requires_an_explicit_initialization() {
        let roster = Roster::new(RosterConfig {
            deployment: [1; 32],
            epoch: 1,
            revoked: [false; 5],
            mark_mode: MarkMode::Pq,
            members: std::array::from_fn(|index| {
                let key = PublicKey::new(Algorithm::SlhDsaShake128f, 1, &[(index + 1) as u8; 32])
                    .unwrap();
                hex::encode(key.encode())
            }),
        })
        .unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!("shz-pq-lock-{}", hex::encode(nonce)));
        assert!(matches!(
            Journal::open(&path, roster.deployment(), 1),
            Err(Error::Io(_))
        ));
        Journal::initialize(&path, &roster, 1).unwrap();
        assert!(Journal::initialize(&path, &roster, 1).is_err());
        let journal = Journal::open(&path, roster.deployment(), 1).unwrap();
        assert!(matches!(
            Journal::open(&path, roster.deployment(), 1),
            Err(Error::Busy)
        ));
        drop(journal);
        assert!(matches!(
            Journal::open(&path, roster.deployment(), 2),
            Err(Error::Corrupt)
        ));
        drop(Journal::open(&path, roster.deployment(), 1).unwrap());
        std::fs::remove_file(path).unwrap();
    }
}
