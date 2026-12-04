//! Wire format and independent verification for delayed public marks.

use serde::{Deserialize, Serialize};
use shz_dlc::{Bip340Signature, bip340_verify};
use shz_oracle::pq_quorum::{Certificate, Hash, Mark, MarkMode, Roster, Statement, Vote};
use thiserror::Error;

pub mod bonded;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid independent quorum: {0}")]
    Quorum(#[from] shz_oracle::pq_quorum::Error),
    #[error("expected a public mark statement")]
    Statement,
    #[error("classical authorization does not satisfy the pinned mark mode")]
    Mode,
    #[error("legacy group signature rejected")]
    Frost,
    #[error("mark does not advance the pinned chain and slot")]
    Sequence,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FrostPacket {
    pub body: serde_json::Value,
    pub digest: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicMark {
    pub quorum: Certificate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frost_signature: Option<String>,
}

impl PublicMark {
    pub fn assemble(
        roster: &Roster,
        statement: Statement,
        votes: [Vote; 3],
        frost: Option<FrostPacket>,
    ) -> Result<Self, Error> {
        let Statement::Mark { body } = &statement else {
            return Err(Error::Statement);
        };
        let mark = Mark::parse(body)?;
        if frost
            .as_ref()
            .is_some_and(|f| f.body != *body || f.digest != hex::encode(mark.digest()))
        {
            return Err(Error::Frost);
        }
        let frost_signature = frost.map(|f| f.signature);
        Self::verify_mode(roster, &mark, frost_signature.as_deref())?;
        Ok(Self {
            quorum: Certificate::assemble(roster, statement, votes)?,
            frost_signature,
        })
    }

    pub fn verify(&self, roster: &Roster) -> Result<Mark, Error> {
        let Statement::Mark { body } = &self.quorum.statement else {
            return Err(Error::Statement);
        };
        let mark = Mark::parse(body)?;
        Self::verify_mode(roster, &mark, self.frost_signature.as_deref())?;
        self.quorum.verify(roster)?;
        Ok(mark)
    }

    fn verify_mode(roster: &Roster, mark: &Mark, frost: Option<&str>) -> Result<(), Error> {
        match (roster.mark_mode(), frost) {
            (MarkMode::Pq, None) => Ok(()),
            (MarkMode::FrostAndPq { group_key }, Some(text)) => {
                let mut bytes = [0; 64];
                hex::decode_to_slice(text, &mut bytes).map_err(|_| Error::Frost)?;
                if hex::encode(bytes) != text {
                    return Err(Error::Frost);
                }
                let (r, s) = bytes.split_at(32);
                let sig = Bip340Signature {
                    r_x: r.try_into().unwrap(),
                    s: s.try_into().unwrap(),
                };
                bip340_verify(&group_key, &mark.digest(), &sig).map_err(|_| Error::Frost)
            }
            _ => Err(Error::Mode),
        }
    }
}

/// Supply a trusted checkpoint when starting from the middle of a mark stream.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub seq: u64,
    pub slot_us: u64,
    pub digest: Hash,
}

impl Cursor {
    /// Advance only after both authentication and continuity checks succeed.
    pub fn accept(&mut self, packet: &PublicMark, roster: &Roster) -> Result<Mark, Error> {
        let mark = packet.verify(roster)?;
        if self.seq.checked_add(1) != Some(mark.seq)
            || mark.slot_us <= self.slot_us
            || mark.previous != self.digest
        {
            return Err(Error::Sequence);
        }
        *self = Self {
            seq: mark.seq,
            slot_us: mark.slot_us,
            digest: mark.digest(),
        };
        Ok(mark)
    }
}
