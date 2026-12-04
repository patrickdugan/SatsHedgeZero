//! Replay admission belongs in the same durable transaction as execution.

use std::{collections::BTreeMap, sync::Mutex};

use serde::{Deserialize, Serialize};

use crate::PqError;

/// Nonces span actions, signing-key changes, and policy revisions for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayScope {
    pub chain_id: [u8; 32],
    pub deployment_id: [u8; 32],
    pub account_id: [u8; 32],
}

/// Trusted storage adapter. Implementations MUST atomically compare and advance
/// the account's monotone nonce, including across processes and after restart.
///
/// No mutation is permitted on an error. If the business action writes durable
/// state, perform this transition and the action in one database transaction.
pub trait ReplayStore {
    fn consume(&self, scope: ReplayScope, nonce: u64) -> Result<(), PqError>;
}

/// Atomic within one process. Persistent services must supply a durable adapter.
#[derive(Default)]
pub struct InMemoryReplayStore {
    next_nonces: Mutex<BTreeMap<ReplayScope, u64>>,
}

impl InMemoryReplayStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed trusted state when testing a restored account or a nonce boundary.
    pub fn with_next_nonces(next_nonces: BTreeMap<ReplayScope, u64>) -> Self {
        Self {
            next_nonces: Mutex::new(next_nonces),
        }
    }

    pub fn next_nonce(&self, scope: ReplayScope) -> Result<u64, PqError> {
        let nonces = self
            .next_nonces
            .lock()
            .map_err(|_| PqError::ReplayStorage)?;
        Ok(nonces.get(&scope).copied().unwrap_or(0))
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn consume(&self, scope: ReplayScope, nonce: u64) -> Result<(), PqError> {
        let mut nonces = self
            .next_nonces
            .lock()
            .map_err(|_| PqError::ReplayStorage)?;
        let expected = nonces.get(&scope).copied().unwrap_or(0);
        if nonce != expected {
            return Err(PqError::NonceMismatch {
                expected,
                actual: nonce,
            });
        }
        let next = nonce.checked_add(1).ok_or(PqError::NonceExhausted)?;
        nonces.insert(scope, next);
        Ok(())
    }
}
