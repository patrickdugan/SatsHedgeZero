//! Canonical wire commitments. Every integer is unsigned little endian.
//!
//! JSON is a transport representation only. Signatures and roots use the explicit
//! encodings below; struct field order and JSON whitespace cannot change them.

use serde::{Deserialize, Serialize};
use shz_dlc::tagged_hash;
use thiserror::Error;

pub type Hash = [u8; 32];
pub const ZERO: Hash = [0; 32];
pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_COMMANDS: usize = 4096;
pub const MAX_COMMAND_BYTES: usize = 1_048_576;
pub const MAX_BATCH_BYTES: usize = 8_388_608;
pub const MAX_MEMBERS: usize = 4096;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported protocol version")]
    Version,
    #[error("invalid or mismatched context: {0}")]
    Context(&'static str),
    #[error("protocol bound exceeded: {0}")]
    Bounds(&'static str),
    #[error("invalid logical clock or window")]
    Clock,
    #[error("command payload or commitment mismatch")]
    Payload,
    #[error("invalid electorate: {0}")]
    Electorate(&'static str),
    #[error("invalid signature")]
    Signature,
    #[error("duplicate voter or receipt")]
    Duplicate,
    #[error("unknown voter or gateway")]
    UnknownSigner,
    #[error("application quorum below strict two thirds")]
    Quorum,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("replayed or backdated receipt")]
    Replay,
    #[error("missing eligible order")]
    Omission,
}
pub type Result<T> = std::result::Result<T, ProtocolError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinAnchor {
    pub height: u64,
    pub block_hash: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCheckpoint {
    pub records: u64,
    pub digest: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalContext {
    pub network: Hash,
    pub venue: Hash,
    pub domain: Hash,
    pub ballot: u64,
    /// Commitment to the independently pinned application electorate.
    pub snapshot: Hash,
    pub anchor: BitcoinAnchor,
    /// Previous application proposal digest. ZERO is reserved for genesis.
    pub parent: Hash,
    pub config: Hash,
    pub execution_policy: Hash,
    pub tariff: Hash,
}

impl ProposalContext {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("network", self.network),
            ("venue", self.venue),
            ("domain", self.domain),
            ("snapshot", self.snapshot),
            ("anchor", self.anchor.block_hash),
            ("config", self.config),
            ("execution policy", self.execution_policy),
            ("tariff", self.tariff),
        ] {
            if value == ZERO {
                return Err(ProtocolError::Context(name));
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(336);
        out.extend(self.network);
        out.extend(self.venue);
        out.extend(self.domain);
        out.extend(self.ballot.to_le_bytes());
        out.extend(self.snapshot);
        out.extend(self.anchor.height.to_le_bytes());
        out.extend(self.anchor.block_hash);
        out.extend(self.parent);
        out.extend(self.config);
        out.extend(self.execution_policy);
        out.extend(self.tariff);
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Consumer-defined codec. Unknown kinds must fail at the consumer boundary.
    pub kind: u16,
    pub logical_time_us: u64,
    pub payload: Vec<u8>,
}

impl Command {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.kind == 0 || self.payload.is_empty() || self.payload.len() > MAX_COMMAND_BYTES {
            return Err(ProtocolError::Bounds("command"));
        }
        let mut out = Vec::with_capacity(14 + self.payload.len());
        out.extend(self.kind.to_le_bytes());
        out.extend(self.logical_time_us.to_le_bytes());
        out.extend((self.payload.len() as u32).to_le_bytes());
        out.extend(&self.payload);
        Ok(out)
    }

    pub fn digest(&self) -> Result<Hash> {
        Ok(tagged_hash(
            b"SHZ/CHAR/COMMAND/V1",
            &self.canonical_bytes()?,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBatch {
    pub commands: Vec<Command>,
}

impl CommandBatch {
    pub fn new(commands: Vec<Command>) -> Result<Self> {
        let batch = Self { commands };
        batch.validate()?;
        Ok(batch)
    }

    pub fn validate(&self) -> Result<()> {
        if self.commands.is_empty() || self.commands.len() > MAX_COMMANDS {
            return Err(ProtocolError::Bounds("command count"));
        }
        let mut previous = None;
        let mut bytes = 6usize;
        for command in &self.commands {
            if previous.is_some_and(|last| command.logical_time_us < last) {
                return Err(ProtocolError::Clock);
            }
            previous = Some(command.logical_time_us);
            let size = command.canonical_bytes()?.len();
            bytes = bytes.checked_add(size).ok_or(ProtocolError::Overflow)?;
            if bytes > MAX_BATCH_BYTES {
                return Err(ProtocolError::Bounds("batch bytes"));
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::new();
        out.extend(PROTOCOL_VERSION.to_le_bytes());
        out.extend((self.commands.len() as u32).to_le_bytes());
        for command in &self.commands {
            out.extend(command.canonical_bytes()?);
        }
        Ok(out)
    }

    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_BATCH_BYTES {
            return Err(ProtocolError::Bounds("batch bytes"));
        }
        let (header, mut rest) = raw.split_at_checked(6).ok_or(ProtocolError::Payload)?;
        if u16::from_le_bytes(header[..2].try_into().unwrap()) != PROTOCOL_VERSION {
            return Err(ProtocolError::Version);
        }
        let count = u32::from_le_bytes(header[2..].try_into().unwrap()) as usize;
        if count == 0 || count > MAX_COMMANDS {
            return Err(ProtocolError::Bounds("command count"));
        }
        let mut commands = Vec::with_capacity(count);
        for _ in 0..count {
            let (header, tail) = rest.split_at_checked(14).ok_or(ProtocolError::Payload)?;
            let kind = u16::from_le_bytes(header[..2].try_into().unwrap());
            let logical_time_us = u64::from_le_bytes(header[2..10].try_into().unwrap());
            let payload_len = u32::from_le_bytes(header[10..].try_into().unwrap()) as usize;
            if payload_len == 0 || payload_len > MAX_COMMAND_BYTES {
                return Err(ProtocolError::Bounds("command bytes"));
            }
            let (payload, tail) = tail.split_at_checked(payload_len).ok_or(ProtocolError::Payload)?;
            commands.push(Command { kind, logical_time_us, payload: payload.to_vec() });
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(ProtocolError::Payload);
        }
        Self::new(commands)
    }

    /// Length-delimited ordered hash list. Position and count are committed.
    pub fn root(&self) -> Result<Hash> {
        self.validate()?;
        let mut out = Vec::with_capacity(4 + self.commands.len() * 32);
        out.extend((self.commands.len() as u32).to_le_bytes());
        for command in &self.commands {
            out.extend(command.digest()?);
        }
        Ok(tagged_hash(b"SHZ/CHAR/ORDERED-COMMANDS/V1", &out))
    }

    /// Hash of the complete available bytes. This is a commitment, not a proof
    /// that an external data availability service has stored them.
    pub fn availability_root(&self) -> Result<Hash> {
        Ok(tagged_hash(
            b"SHZ/CHAR/AVAILABLE-BATCH/V1",
            &self.canonical_bytes()?,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub version: u16,
    pub context: ProposalContext,
    pub window_start_us: u64,
    pub window_end_us: u64,
    pub command_count: u32,
    pub commands_root: Hash,
    pub availability_root: Hash,
    /// Commitment to the complete deterministic execution prefix, or to a
    /// canonical full state encoding supplied by the consumer.
    pub pre_state: Hash,
    pub post_state: Hash,
    /// ZERO means that the consumer does not publish this optional semantic root.
    pub mark_root: Hash,
    pub risk_root: Hash,
    pub batch_root: Hash,
    pub clearing_root: Hash,
    pub journal_before: JournalCheckpoint,
    pub journal_after: JournalCheckpoint,
}

impl Proposal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        context: ProposalContext,
        batch: &CommandBatch,
        window: (u64, u64),
        pre_state: Hash,
        post_state: Hash,
        journal_before: JournalCheckpoint,
        journal_after: JournalCheckpoint,
    ) -> Result<Self> {
        let proposal = Self {
            version: PROTOCOL_VERSION,
            context,
            window_start_us: window.0,
            window_end_us: window.1,
            command_count: batch
                .commands
                .len()
                .try_into()
                .map_err(|_| ProtocolError::Bounds("command count"))?,
            commands_root: batch.root()?,
            availability_root: batch.availability_root()?,
            pre_state,
            post_state,
            mark_root: ZERO,
            risk_root: ZERO,
            batch_root: ZERO,
            clearing_root: ZERO,
            journal_before,
            journal_after,
        };
        proposal.validate_payload(batch)?;
        Ok(proposal)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::Version);
        }
        self.context.validate()?;
        if self.window_start_us >= self.window_end_us {
            return Err(ProtocolError::Clock);
        }
        if self.command_count == 0 || self.command_count as usize > MAX_COMMANDS {
            return Err(ProtocolError::Bounds("command count"));
        }
        if self.commands_root == ZERO
            || self.availability_root == ZERO
            || self.pre_state == ZERO
            || self.post_state == ZERO
            || self.journal_before.digest == ZERO
            || self.journal_after.digest == ZERO
        {
            return Err(ProtocolError::Payload);
        }
        if self.journal_after.records <= self.journal_before.records {
            return Err(ProtocolError::Context("journal progress"));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(800);
        out.extend(self.version.to_le_bytes());
        out.extend(self.context.canonical_bytes()?);
        out.extend(self.window_start_us.to_le_bytes());
        out.extend(self.window_end_us.to_le_bytes());
        out.extend(self.command_count.to_le_bytes());
        for hash in [
            self.commands_root,
            self.availability_root,
            self.pre_state,
            self.post_state,
            self.mark_root,
            self.risk_root,
            self.batch_root,
            self.clearing_root,
        ] {
            out.extend(hash);
        }
        for checkpoint in [self.journal_before, self.journal_after] {
            out.extend(checkpoint.records.to_le_bytes());
            out.extend(checkpoint.digest);
        }
        Ok(out)
    }

    pub fn digest(&self) -> Result<Hash> {
        Ok(tagged_hash(
            b"SHZ/CHAR/APPLICATION-PROPOSAL/V1",
            &self.canonical_bytes()?,
        ))
    }

    pub fn validate_payload(&self, batch: &CommandBatch) -> Result<()> {
        self.validate()?;
        batch.validate()?;
        if self.command_count as usize != batch.commands.len()
            || self.commands_root != batch.root()?
            || self.availability_root != batch.availability_root()?
        {
            return Err(ProtocolError::Payload);
        }
        if batch.commands.iter().any(|command| {
            command.logical_time_us < self.window_start_us
                || command.logical_time_us >= self.window_end_us
        }) {
            return Err(ProtocolError::Clock);
        }
        Ok(())
    }
}
