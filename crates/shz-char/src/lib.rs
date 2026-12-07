//! Lightninger's application validation layer for Char ordering.
//!
//! BIP340 certificates here attest to application replay. They are a separate
//! protocol from Char's PureSign decision rolls and do not prove that Bitcoin
//! bonds are spendable, active or slashable. Native Char evidence must be checked
//! independently before an authoritative consumer accepts an application batch.
#![forbid(unsafe_code)]

pub mod ingress;
pub mod native;
pub mod protocol;
pub mod pqsb_registry;
#[cfg(unix)]
pub mod pqsb_native;
pub mod quorum;
pub mod signer;

pub use protocol::{
    BitcoinAnchor, Command, CommandBatch, Hash, JournalCheckpoint, Proposal,
    ProposalContext, ProtocolError, Result, PROTOCOL_VERSION, ZERO,
};
pub use quorum::{
    ApplicationVote, Certificate, Electorate, StakeMember, VerifiedCertificate,
    verify_certificate,
};

