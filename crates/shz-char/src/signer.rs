//! Durable refusal to sign two application proposals in one ballot.
//!
//! The ballot fence survives anchor/snapshot changes. Moving to another signing
//! namespace requires separately authorized configuration and a fresh journal.
//! Callers must store the latest `SignerTip` independently to detect rollback.

use crate::{ApplicationVote, Hash, Proposal, ProtocolError, ZERO};
use serde::{Deserialize, Serialize};
use shz_dlc::{lift_x_even, pubkey_x_from_secret, tagged_hash};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"SHZCSG01";
const MAX_FRAME: usize = 16_384;
const MAX_RECORDS: u64 = 1_000_000;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("signer journal I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("signer journal already locked")]
    Locked,
    #[error("corrupt or torn signer journal")]
    Corrupt,
    #[error("signer identity does not match pinned configuration")]
    Identity,
    #[error("signer journal is missing its independently pinned tip")]
    Rollback,
    #[error("signer poisoned after uncertain persistence")]
    Poisoned,
    #[error("proposal conflicts with an existing ballot fence")]
    Equivocation,
    #[error("ballot precedes the most recent newly signed ballot")]
    StaleBallot,
    #[error("local replay did not approve this proposal digest")]
    ReplayApproval,
    #[error("application protocol: {0}")]
    Protocol(#[from] ProtocolError),
}
type Result<T> = std::result::Result<T, SignerError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerIdentity {
    pub network: Hash,
    pub venue: Hash,
    pub domain: Hash,
    pub namespace: Hash,
    pub operator_anchor: Hash,
    pub operator_key: Hash,
}
impl SignerIdentity {
    fn validate(&self) -> Result<()> {
        if [
            self.network,
            self.venue,
            self.domain,
            self.namespace,
            self.operator_anchor,
        ]
        .contains(&ZERO)
            || lift_x_even(&self.operator_key).is_err()
        {
            return Err(SignerError::Identity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerTip {
    pub records: u64,
    pub digest: Hash,
}
const EMPTY: SignerTip = SignerTip {
    records: 0,
    digest: ZERO,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Record {
    Identity(SignerIdentity),
    Decision { ballot: u64, proposal: Hash },
}

pub struct DurableSigner {
    file: File,
    identity: SignerIdentity,
    decisions: BTreeMap<u64, Hash>,
    tip: SignerTip,
    poisoned: bool,
}

impl DurableSigner {
    pub fn create(path: &Path, identity: SignerIdentity) -> Result<Self> {
        identity.validate()?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.try_lock().map_err(|_| SignerError::Locked)?;
        file.write_all(MAGIC)?;
        let tip = write_frame(&mut file, EMPTY, &Record::Identity(identity.clone()))?;
        #[cfg(unix)]
        {
            File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        Ok(Self {
            file,
            identity,
            decisions: BTreeMap::new(),
            tip,
            poisoned: false,
        })
    }

    /// Without `minimum`, storage integrity is an explicit deployment assumption.
    pub fn open(path: &Path, identity: SignerIdentity, minimum: Option<SignerTip>) -> Result<Self> {
        identity.validate()?;
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        file.try_lock().map_err(|_| SignerError::Locked)?;
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)
            .map_err(|_| SignerError::Corrupt)?;
        if &magic != MAGIC {
            return Err(SignerError::Corrupt);
        }
        let (mut tip, first) = read_frame(&mut file, EMPTY)?.ok_or(SignerError::Corrupt)?;
        match first {
            Record::Identity(stored) if stored == identity => {}
            _ => return Err(SignerError::Identity),
        }
        let mut pinned = minimum.is_none() || minimum == Some(tip);
        let mut decisions = BTreeMap::new();
        while let Some((next, record)) = read_frame(&mut file, tip)? {
            match record {
                Record::Decision { ballot, proposal } => {
                    if proposal == ZERO
                        || decisions
                            .last_key_value()
                            .is_some_and(|(&last, _)| ballot <= last)
                        || decisions.insert(ballot, proposal).is_some()
                    {
                        return Err(SignerError::Corrupt);
                    }
                }
                _ => return Err(SignerError::Corrupt),
            }
            tip = next;
            pinned |= minimum == Some(tip);
        }
        if !pinned {
            return Err(SignerError::Rollback);
        }
        Ok(Self {
            file,
            identity,
            decisions,
            tip,
            poisoned: false,
        })
    }

    pub fn tip(&self) -> Result<SignerTip> {
        if self.poisoned {
            Err(SignerError::Poisoned)
        } else {
            Ok(self.tip)
        }
    }

    /// `replay_approved_digest` is supplied by the local deterministic replay
    /// worker after checking every command and state transition. This interface
    /// does not attempt to prove that caller's computation.
    pub fn sign(
        &mut self,
        proposal: &Proposal,
        replay_approved_digest: Hash,
        secret: &Hash,
    ) -> Result<ApplicationVote> {
        if self.poisoned {
            return Err(SignerError::Poisoned);
        }
        let digest = proposal.digest()?;
        if digest != replay_approved_digest {
            return Err(SignerError::ReplayApproval);
        }
        let context = &proposal.context;
        if (context.network, context.venue, context.domain)
            != (
                self.identity.network,
                self.identity.venue,
                self.identity.domain,
            )
            || pubkey_x_from_secret(secret).map_err(|_| SignerError::Identity)?
                != self.identity.operator_key
        {
            return Err(SignerError::Identity);
        }
        if let Some(previous) = self.decisions.get(&context.ballot) {
            if *previous != digest {
                return Err(SignerError::Equivocation);
            }
        } else {
            if self
                .decisions
                .last_key_value()
                .is_some_and(|(&last, _)| context.ballot <= last)
            {
                return Err(SignerError::StaleBallot);
            }
            let record = Record::Decision {
                ballot: context.ballot,
                proposal: digest,
            };
            match write_frame(&mut self.file, self.tip, &record) {
                Ok(tip) => {
                    self.tip = tip;
                    self.decisions.insert(context.ballot, digest);
                }
                Err(error) => {
                    self.poisoned = true;
                    return Err(error);
                }
            }
        }
        // Disk has the irrevocable ballot fence before a signature is produced.
        Ok(ApplicationVote::sign(
            self.identity.operator_anchor,
            proposal,
            secret,
        )?)
    }
}

fn frame_digest(previous: SignerTip, payload: &[u8]) -> Hash {
    let mut bytes = Vec::with_capacity(44 + payload.len());
    bytes.extend(previous.records.to_le_bytes());
    bytes.extend(previous.digest);
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    tagged_hash(b"SHZ/CHAR/SIGNER-JOURNAL/V1", &bytes)
}
fn write_frame(file: &mut File, previous: SignerTip, record: &Record) -> Result<SignerTip> {
    let payload = serde_json::to_vec(record).map_err(|_| SignerError::Corrupt)?;
    if payload.len() > MAX_FRAME || previous.records >= MAX_RECORDS {
        return Err(SignerError::Corrupt);
    }
    let digest = frame_digest(previous, &payload);
    file.write_all(&(payload.len() as u32).to_le_bytes())?;
    file.write_all(&payload)?;
    file.write_all(&digest)?;
    file.sync_all()?;
    Ok(SignerTip {
        records: previous.records + 1,
        digest,
    })
}
fn read_frame(file: &mut File, previous: SignerTip) -> Result<Option<(SignerTip, Record)>> {
    let mut length = [0u8; 4];
    match file.read(&mut length[..1])? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    file.read_exact(&mut length[1..])
        .map_err(|_| SignerError::Corrupt)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME || previous.records >= MAX_RECORDS {
        return Err(SignerError::Corrupt);
    }
    let mut payload = vec![0u8; length];
    file.read_exact(&mut payload)
        .map_err(|_| SignerError::Corrupt)?;
    let mut digest = ZERO;
    file.read_exact(&mut digest)
        .map_err(|_| SignerError::Corrupt)?;
    if frame_digest(previous, &payload) != digest {
        return Err(SignerError::Corrupt);
    }
    let record = serde_json::from_slice(&payload).map_err(|_| SignerError::Corrupt)?;
    Ok(Some((
        SignerTip {
            records: previous.records + 1,
            digest,
        },
        record,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BitcoinAnchor, Command, CommandBatch, JournalCheckpoint, ProposalContext};

    #[test]
    fn failed_persistence_poisoning_prevents_any_signature() {
        let path = std::env::temp_dir().join(format!(
            "shz-char-signer-io-fault-{}.wal",
            std::process::id()
        ));
        let identity = SignerIdentity {
            network: [1; 32],
            venue: [2; 32],
            domain: [3; 32],
            namespace: [4; 32],
            operator_anchor: [5; 32],
            operator_key: pubkey_x_from_secret(&[6; 32]).unwrap(),
        };
        let mut signer = DurableSigner::create(&path, identity.clone()).unwrap();
        let context = ProposalContext {
            network: [1; 32],
            venue: [2; 32],
            domain: [3; 32],
            ballot: 0,
            snapshot: [7; 32],
            anchor: BitcoinAnchor {
                height: 100,
                block_hash: [8; 32],
            },
            parent: ZERO,
            config: [9; 32],
            execution_policy: [10; 32],
            tariff: [11; 32],
        };
        let batch = CommandBatch::new(vec![Command {
            kind: 1,
            logical_time_us: 110,
            payload: vec![1],
        }])
        .unwrap();
        let proposal = Proposal::new(
            context,
            &batch,
            (100, 200),
            [12; 32],
            [13; 32],
            JournalCheckpoint {
                records: 1,
                digest: [12; 32],
            },
            JournalCheckpoint {
                records: 2,
                digest: [13; 32],
            },
        )
        .unwrap();
        // Inject a write failure with a read-only descriptor, without exposing
        // a production API that bypasses the journal's durability rules.
        signer.file = File::open(&path).unwrap();
        assert!(matches!(
            signer.sign(&proposal, proposal.digest().unwrap(), &[6; 32]),
            Err(SignerError::Io(_))
        ));
        assert!(matches!(signer.tip(), Err(SignerError::Poisoned)));
        assert!(matches!(
            signer.sign(&proposal, proposal.digest().unwrap(), &[6; 32]),
            Err(SignerError::Poisoned)
        ));
        drop(signer);
        let recovered = DurableSigner::open(&path, identity, None).unwrap();
        assert_eq!(recovered.tip().unwrap().records, 1);
        drop(recovered);
        std::fs::remove_file(path).unwrap();
    }
}
