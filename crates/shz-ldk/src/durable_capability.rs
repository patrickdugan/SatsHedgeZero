//! Host-owned outbound-payment journal. No RPC endpoint or signer is exposed.
//! Reserve, claim and observed settlement are distinct durable transitions.
//! The operator owns the file, its immutable scope and the node observations.
//! A claimed payment with unknown outcome is held indefinitely for reconciliation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"SHZCAP01";
const DOMAIN: &[u8] = b"SHZ/OUTBOUND-CAPABILITY-JOURNAL/V1";
const MAX_FRAME: usize = 4096;
const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentScope {
    pub principal: String,
    pub agent: String,
    pub grant_id: String,
    /// Full compressed node identity; host verifies invoice signature/payee.
    pub payee: String,
    pub expires_at: u64,
    /// Amount plus fee allowance in millisatoshis.
    pub max_total_msat: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentIntent {
    pub attempt_id: String,
    pub payment_hash: [u8; 32],
    pub payee: String,
    pub amount_msat: u64,
    pub max_fee_msat: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Status {
    Reserved,
    Claimed,
    Settled { amount_msat: u64, fee_msat: u64 },
    Cancelled,
    ConfirmedFailed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Event {
    Reserve { agent: String, now: u64, intent: PaymentIntent },
    Claim { agent: String, now: u64, id: String },
    Cancel { id: String },
    ConfirmedFailed { id: String, payment_hash: [u8; 32] },
    Settled { id: String, payment_hash: [u8; 32], amount_msat: u64, fee_msat: u64 },
    Revoke,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("journal I/O: {0}")]
    Io(#[from] io::Error),
    #[error("journal corrupt or torn")]
    Corrupt,
    #[error("journal scope mismatch")]
    ScopeMismatch,
    #[error("journal tip does not match the independent checkpoint")]
    CheckpointMismatch,
    #[error("independent checkpoint unavailable: {0}")]
    Checkpoint(#[source] io::Error),
    #[error("invalid scope or intent")]
    Invalid,
    #[error("grant is expired, revoked, or frozen")]
    Inactive,
    #[error("agent/payee mismatch")]
    Identity,
    #[error("budget exceeded")]
    Budget,
    #[error("attempt or payment hash already used")]
    Duplicate,
    #[error("invalid attempt transition")]
    Transition,
    #[error("journal requires operator recovery after failed write")]
    Poisoned,
}

#[derive(Clone, Debug, Default)]
struct State {
    attempts: BTreeMap<String, (PaymentIntent, Status)>,
    hashes: BTreeSet<[u8; 32]>,
    spent: u128,
    revoked: bool,
    frozen: bool,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

fn valid_node(s: &str) -> bool {
    s.len() == 66 && (s.starts_with("02") || s.starts_with("03"))
        && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl PaymentScope {
    fn check(&self) -> Result<(), JournalError> {
        if !valid_id(&self.principal) || !valid_id(&self.agent) || !valid_id(&self.grant_id)
            || !valid_node(&self.payee) || self.expires_at == 0 || self.max_total_msat == 0
        {
            return Err(JournalError::Invalid);
        }
        Ok(())
    }
}

impl PaymentIntent {
    fn reserve_msat(&self) -> u128 {
        u128::from(self.amount_msat) + u128::from(self.max_fee_msat)
    }
}

impl State {
    fn held(&self) -> u128 {
        self.attempts.values().filter(|(_, s)| matches!(s, Status::Reserved | Status::Claimed))
            .map(|(i, _)| i.reserve_msat()).sum()
    }

    fn active(&self, scope: &PaymentScope, agent: &str, now: u64) -> Result<(), JournalError> {
        if agent != scope.agent { return Err(JournalError::Identity); }
        if self.revoked || self.frozen || now >= scope.expires_at {
            return Err(JournalError::Inactive);
        }
        Ok(())
    }

    fn apply(&mut self, scope: &PaymentScope, event: &Event) -> Result<(), JournalError> {
        match event {
            Event::Reserve { agent, now, intent } => {
                self.active(scope, agent, *now)?;
                if !valid_id(&intent.attempt_id) || intent.payment_hash == [0; 32] || intent.amount_msat == 0 {
                    return Err(JournalError::Invalid);
                }
                if intent.payee != scope.payee { return Err(JournalError::Identity); }
                if self.attempts.contains_key(&intent.attempt_id) || self.hashes.contains(&intent.payment_hash) {
                    return Err(JournalError::Duplicate);
                }
                if self.spent + self.held() + intent.reserve_msat() > u128::from(scope.max_total_msat) {
                    return Err(JournalError::Budget);
                }
                self.hashes.insert(intent.payment_hash);
                self.attempts.insert(intent.attempt_id.clone(), (intent.clone(), Status::Reserved));
            }
            Event::Claim { agent, now, id } => {
                self.active(scope, agent, *now)?;
                let (_, status) = self.attempts.get_mut(id).ok_or(JournalError::Transition)?;
                if *status != Status::Reserved { return Err(JournalError::Transition); }
                *status = Status::Claimed;
            }
            Event::Cancel { id } => {
                let (_, status) = self.attempts.get_mut(id).ok_or(JournalError::Transition)?;
                if *status != Status::Reserved { return Err(JournalError::Transition); }
                *status = Status::Cancelled;
            }
            Event::ConfirmedFailed { id, payment_hash } => {
                let (intent, status) = self.attempts.get_mut(id).ok_or(JournalError::Transition)?;
                if *status != Status::Claimed || intent.payment_hash != *payment_hash {
                    return Err(JournalError::Transition);
                }
                *status = Status::ConfirmedFailed;
            }
            Event::Settled { id, payment_hash, amount_msat, fee_msat } => {
                let (intent, status) = self.attempts.get_mut(id).ok_or(JournalError::Transition)?;
                if *status != Status::Claimed || intent.payment_hash != *payment_hash {
                    return Err(JournalError::Transition);
                }
                // Authentic observed overspending is recorded and freezes future claims.
                let breach = *amount_msat != intent.amount_msat || *fee_msat > intent.max_fee_msat;
                self.spent += u128::from(*amount_msat) + u128::from(*fee_msat);
                *status = Status::Settled { amount_msat: *amount_msat, fee_msat: *fee_msat };
                self.frozen |= breach || self.spent + self.held() > u128::from(scope.max_total_msat);
            }
            Event::Revoke => self.revoked = true,
        }
        Ok(())
    }
}

fn digest(previous: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(previous);
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
    h.finalize().into()
}

fn append(file: &mut File, previous: &[u8; 32], bytes: &[u8]) -> Result<[u8; 32], JournalError> {
    if bytes.len() > MAX_FRAME { return Err(JournalError::Invalid); }
    let tip = digest(previous, bytes);
    file.write_all(&(bytes.len() as u32).to_le_bytes())?;
    file.write_all(bytes)?;
    file.write_all(&tip)?;
    file.sync_all()?;
    Ok(tip)
}

fn frame<'a>(input: &mut &'a [u8], previous: &[u8; 32]) -> Result<(&'a [u8], [u8; 32]), JournalError> {
    let data = *input;
    let len = data.get(..4).ok_or(JournalError::Corrupt)?;
    let len = u32::from_le_bytes(len.try_into().map_err(|_| JournalError::Corrupt)?) as usize;
    if len == 0 || len > MAX_FRAME { return Err(JournalError::Corrupt); }
    let bytes = data.get(4..4 + len).ok_or(JournalError::Corrupt)?;
    let recorded: [u8; 32] = data.get(4 + len..4 + len + 32).ok_or(JournalError::Corrupt)?
        .try_into().map_err(|_| JournalError::Corrupt)?;
    if recorded != digest(previous, bytes) { return Err(JournalError::Corrupt); }
    *input = &data[4 + len + 32..];
    Ok((bytes, recorded))
}

// A crash leaves a lock file; recovery requires the operator to establish the
// old writer is dead. Never delete another writer's lock automatically.
struct WriterLock(PathBuf);
impl WriterLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        let mut lock: OsString = path.as_os_str().into();
        lock.push(".writer-lock");
        let path = PathBuf::from(lock);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        let guard = Self(path);
        f.write_all(std::process::id().to_string().as_bytes())?;
        f.sync_all()?;
        Ok(guard)
    }
}
impl Drop for WriterLock {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

pub struct DurablePaymentGate {
    file: File,
    scope: PaymentScope,
    state: State,
    tip: [u8; 32],
    poisoned: bool,
    _writer: WriterLock,
}

impl DurablePaymentGate {
    /// Exclusive creation. A missing or corrupt existing journal is never reset.
    pub fn create(path: &Path, scope: PaymentScope) -> Result<Self, JournalError> {
        scope.check()?;
        let writer = WriterLock::acquire(path)?;
        let mut opts = OpenOptions::new();
        opts.write(true).read(true).create_new(true);
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path)?;
        file.write_all(MAGIC)?;
        let bytes = serde_json::to_vec(&scope).map_err(|_| JournalError::Invalid)?;
        let tip = append(&mut file, &[0; 32], &bytes)?;
        #[cfg(unix)]
        File::open(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(Self { file, scope, state: State::default(), tip, poisoned: false, _writer: writer })
    }

    pub fn open(path: &Path, expected: &PaymentScope) -> Result<Self, JournalError> {
        expected.check()?;
        let writer = WriterLock::acquire(path)?;
        let mut file = OpenOptions::new().read(true).append(true).open(path)?;
        if file.metadata()?.len() > MAX_FILE { return Err(JournalError::Corrupt); }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let mut input = bytes.strip_prefix(MAGIC).ok_or(JournalError::Corrupt)?;
        let (body, mut tip) = frame(&mut input, &[0; 32])?;
        let scope: PaymentScope = serde_json::from_slice(body).map_err(|_| JournalError::Corrupt)?;
        if scope != *expected { return Err(JournalError::ScopeMismatch); }
        let mut state = State::default();
        while !input.is_empty() {
            let (body, next) = frame(&mut input, &tip)?;
            let event: Event = serde_json::from_slice(body).map_err(|_| JournalError::Corrupt)?;
            state.apply(&scope, &event).map_err(|_| JournalError::Corrupt)?;
            tip = next;
        }
        Ok(Self { file, scope, state, tip, poisoned: false, _writer: writer })
    }

    /// Fail closed against a tip obtained from an independently trusted store.
    /// The caller must never take expected_tip from the journal being opened.
    pub fn open_checkpointed(path: &Path, expected: &PaymentScope, expected_tip: [u8; 32]) -> Result<Self, JournalError> {
        let gate = Self::open(path, expected)?;
        if gate.tip != expected_tip { return Err(JournalError::CheckpointMismatch); }
        Ok(gate)
    }

    fn commit(&mut self, event: Event) -> Result<(), JournalError> {
        if self.poisoned { return Err(JournalError::Poisoned); }
        let mut next = self.state.clone();
        next.apply(&self.scope, &event)?;
        let bytes = serde_json::to_vec(&event).map_err(|_| JournalError::Invalid)?;
        if self.file.metadata()?.len() + bytes.len() as u64 + 36 > MAX_FILE {
            return Err(JournalError::Poisoned);
        }
        match append(&mut self.file, &self.tip, &bytes) {
            Ok(tip) => {
                self.state = next;
                self.tip = tip;
                Ok(())
            }
            Err(err) => { self.poisoned = true; Err(err) }
        }
    }

    /// Host reserves the amount plus maximum fee after verifying invoice identity.
    pub fn reserve(&mut self, agent: &str, now: u64, intent: PaymentIntent) -> Result<(), JournalError> {
        self.commit(Event::Reserve { agent: agent.into(), now, intent })
    }

    /// Durable one-shot claim, BEFORE calling the payment transport. Reopening
    /// after a crash never makes a claimed attempt claimable again.
    pub fn claim(&mut self, agent: &str, now: u64, id: &str) -> Result<PaymentIntent, JournalError> {
        self.commit(Event::Claim { agent: agent.into(), now, id: id.into() })?;
        Ok(self.state.attempts.get(id).ok_or(JournalError::Transition)?.0.clone())
    }

    /// Host transport hook. The claim is durable before the callback runs.
    /// A transport error/timeout is an unknown outcome: keep the full hold,
    /// even across process restarts. The callback is invoked at most once.
    pub fn dispatch_once<T, E>(
        &mut self, agent: &str, now: u64, id: &str,
        submit: impl FnOnce(&PaymentIntent) -> Result<T, E>,
    ) -> Result<Result<T, E>, JournalError> {
        let intent = self.claim(agent, now, id)?;
        Ok(submit(&intent))
    }

    /// Cancellation before dispatch only.
    pub fn cancel_reserved(&mut self, id: &str) -> Result<(), JournalError> {
        self.commit(Event::Cancel { id: id.into() })
    }

    /// HOST ONLY: record a definitive node-observed failure bound to this
    /// attempt's payment hash. A timeout, missing record or RPC error is not a
    /// confirmed failure. Hashes/attempt IDs remain consumed after release.
    pub fn record_confirmed_failure(&mut self, id: &str, payment_hash: [u8; 32]) -> Result<(), JournalError> {
        self.commit(Event::ConfirmedFailed { id: id.into(), payment_hash })
    }

    /// HOST ONLY: a terminal settlement observed at the trusted node, with
    /// verified identity and debit. The caller must not treat knowledge of a
    /// keysend preimage alone as proof of execution. Post-revocation settlement
    /// is still recorded because funds may already have moved.
    pub fn record_settlement(&mut self, id: &str, payment_hash: [u8; 32], amount_msat: u64, fee_msat: u64) -> Result<(), JournalError> {
        self.commit(Event::Settled { id: id.into(), payment_hash, amount_msat, fee_msat })
    }

    pub fn revoke(&mut self) -> Result<(), JournalError> { self.commit(Event::Revoke) }
    pub fn status(&self, id: &str) -> Option<Status> { self.state.attempts.get(id).map(|(_, s)| s.clone()) }
    pub fn spent_msat(&self) -> u128 { self.state.spent }
    pub fn held_msat(&self) -> u128 { self.state.held() }
    pub fn frozen(&self) -> bool { self.state.frozen }
    pub fn tip(&self) -> [u8; 32] { self.tip }
}


/** Host-owned independent checkpoint service. CAS must compare the current
 * durable tip and atomically publish next. The backing service MUST have
 * rollback resistance independent of the local journal filesystem.
 * This trait deliberately has no default local-file implementation.
 */
pub trait IndependentTipStore {
    fn read_tip(&mut self) -> io::Result<[u8; 32]>;
    fn compare_and_swap(&mut self, previous: [u8; 32], next: [u8; 32]) -> io::Result<()>;
}

/// All successful authority transitions advance the independently stored
/// checkpoint before they return. A failed advancement leaves the journal
/// ahead of the checkpoint and requires operator reconciliation; no transport
/// may be invoked in that state. Provision the genesis checkpoint separately.
pub struct CheckpointedPaymentGate<C: IndependentTipStore> {
    gate: DurablePaymentGate,
    checkpoint: C,
    blocked: bool,
}

impl<C: IndependentTipStore> CheckpointedPaymentGate<C> {
    pub fn open(path: &Path, expected: &PaymentScope, mut checkpoint: C) -> Result<Self, JournalError> {
        let tip = checkpoint.read_tip().map_err(JournalError::Checkpoint)?;
        let gate = DurablePaymentGate::open_checkpointed(path, expected, tip)?;
        Ok(Self { gate, checkpoint, blocked: false })
    }

    fn transition<T>(&mut self, apply: impl FnOnce(&mut DurablePaymentGate) -> Result<T, JournalError>) -> Result<T, JournalError> {
        if self.blocked { return Err(JournalError::Poisoned); }
        let previous = self.gate.tip();
        match self.checkpoint.read_tip() {
            Ok(tip) if tip == previous => {},
            Ok(_) => { self.blocked = true; return Err(JournalError::CheckpointMismatch); },
            Err(err) => { self.blocked = true; return Err(JournalError::Checkpoint(err)); },
        }
        let result = apply(&mut self.gate)?;
        let next = self.gate.tip();
        if let Err(err) = self.checkpoint.compare_and_swap(previous, next) {
            self.blocked = true;
            return Err(JournalError::Checkpoint(err));
        }
        Ok(result)
    }

    pub fn reserve(&mut self, agent: &str, now: u64, intent: PaymentIntent) -> Result<(), JournalError> {
        self.transition(|g| g.reserve(agent, now, intent))
    }

    /// Anchor the claimed payment before handing the intent to the trusted
    /// transport. A failed anchor or CAS is a hard stop, not a retry signal.
    pub fn dispatch_once<T, E>(
        &mut self, agent: &str, now: u64, id: &str,
        submit: impl FnOnce(&PaymentIntent) -> Result<T, E>,
    ) -> Result<Result<T, E>, JournalError> {
        let intent = self.transition(|g| g.claim(agent, now, id))?;
        Ok(submit(&intent))
    }

    pub fn cancel_reserved(&mut self, id: &str) -> Result<(), JournalError> {
        self.transition(|g| g.cancel_reserved(id))
    }
    /// Caller supplies independently authenticated terminal node evidence.
    pub fn record_confirmed_failure(&mut self, id: &str, hash: [u8; 32]) -> Result<(), JournalError> {
        self.transition(|g| g.record_confirmed_failure(id, hash))
    }
    /// Caller supplies independently authenticated terminal node evidence.
    pub fn record_settlement(&mut self, id: &str, hash: [u8; 32], amount: u64, fee: u64) -> Result<(), JournalError> {
        self.transition(|g| g.record_settlement(id, hash, amount, fee))
    }
    pub fn revoke(&mut self) -> Result<(), JournalError> { self.transition(DurablePaymentGate::revoke) }
    pub fn status(&self, id: &str) -> Option<Status> { self.gate.status(id) }
    pub fn held_msat(&self) -> u128 { self.gate.held_msat() }
    pub fn spent_msat(&self) -> u128 { self.gate.spent_msat() }
    pub fn tip(&self) -> [u8; 32] { self.gate.tip() }
    pub fn blocked(&self) -> bool { self.blocked }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("shz-cap-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn journal(&self) -> PathBuf { self.0.join("cap.journal") }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn scope() -> PaymentScope {
        PaymentScope { principal: "owner".into(), agent: "agent".into(), grant_id: "grant-1".into(),
            payee: format!("02{}", "ab".repeat(32)), expires_at: 100, max_total_msat: 1000 }
    }
    fn intent(id: &str, hash: u8, amount: u64, fee: u64) -> PaymentIntent {
        PaymentIntent { attempt_id: id.into(), payment_hash: [hash; 32], payee: scope().payee,
            amount_msat: amount, max_fee_msat: fee }
    }
    #[test]
    fn restart_preserves_claim_hold_and_blocks_duplicate_dispatch() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        {
            let mut g = DurablePaymentGate::create(&p, s.clone()).unwrap();
            g.reserve("agent", 1, intent("a", 1, 600, 100)).unwrap();
            g.claim("agent", 2, "a").unwrap();
            assert_eq!(g.held_msat(), 700);
            assert!(DurablePaymentGate::open(&p, &s).is_err());
        }
        let mut g = DurablePaymentGate::open(&p, &s).unwrap();
        assert_eq!(g.status("a"), Some(Status::Claimed));
        assert!(matches!(g.claim("agent", 3, "a"), Err(JournalError::Transition)));
        assert!(matches!(g.cancel_reserved("a"), Err(JournalError::Transition)));
        assert!(matches!(g.reserve("agent", 3, intent("b", 2, 301, 0)), Err(JournalError::Budget)));
        assert!(matches!(g.record_settlement("a", [9; 32], 600, 1), Err(JournalError::Transition)));
        g.record_settlement("a", [1; 32], 600, 12).unwrap();
        assert_eq!(g.spent_msat(), 612);
        assert_eq!(g.held_msat(), 0);
        assert!(matches!(g.reserve("agent", 4, intent("b", 1, 10, 0)), Err(JournalError::Duplicate)));
        g.reserve("agent", 4, intent("b", 2, 388, 0)).unwrap();
        assert_eq!(g.held_msat(), 388);
        let tip = g.tip();
        drop(g);
        let g = DurablePaymentGate::open(&p, &s).unwrap();
        assert_eq!(g.tip(), tip);
        assert_eq!(g.spent_msat(), 612);
        assert_eq!(g.held_msat(), 388);
    }
    #[test]
    fn failed_transport_response_never_releases_or_retries_claim() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        let mut g = DurablePaymentGate::create(&p, s.clone()).unwrap();
        g.reserve("agent", 1, intent("timeout", 3, 700, 10)).unwrap();
        let response = g.dispatch_once("agent", 2, "timeout", |_| Err::<(), _>("RPC timeout")).unwrap();
        assert_eq!(response, Err("RPC timeout"));
        assert_eq!(g.held_msat(), 710);
        drop(g);
        let mut g = DurablePaymentGate::open(&p, &s).unwrap();
        assert!(matches!(g.dispatch_once::<(), ()>("agent", 3, "timeout", |_| panic!("duplicate dispatch")), Err(JournalError::Transition)));
        assert_eq!(g.held_msat(), 710);
    }
    #[test]
    fn revocation_and_real_breaches_persist() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        let mut g = DurablePaymentGate::create(&p, s.clone()).unwrap();
        g.reserve("agent", 1, intent("a", 1, 500, 10)).unwrap();
        g.claim("agent", 1, "a").unwrap();
        g.reserve("agent", 1, intent("b", 2, 100, 10)).unwrap();
        g.revoke().unwrap();
        assert!(matches!(g.claim("agent", 2, "b"), Err(JournalError::Inactive)));
        g.record_settlement("a", [1; 32], 500, 20).unwrap();
        assert!(g.frozen());
        drop(g);
        let g = DurablePaymentGate::open(&p, &s).unwrap();
        assert!(g.frozen());
        assert_eq!(g.spent_msat(), 520);
        assert_eq!(g.held_msat(), 110);
    }
    #[test]
    fn definitive_failure_releases_budget_but_not_payment_identity() {
        let f = Fixture::new();
        let mut g = DurablePaymentGate::create(&f.journal(), scope()).unwrap();
        g.reserve("agent", 1, intent("a", 1, 1000, 0)).unwrap();
        g.claim("agent", 1, "a").unwrap();
        assert!(matches!(g.record_confirmed_failure("a", [2; 32]), Err(JournalError::Transition)));
        g.record_confirmed_failure("a", [1; 32]).unwrap();
        assert_eq!(g.held_msat(), 0);
        assert!(matches!(g.reserve("agent", 1, intent("a2", 1, 1000, 0)), Err(JournalError::Duplicate)));
        g.reserve("agent", 1, intent("a2", 2, 1000, 0)).unwrap();
    }
    #[test]
    fn mismatched_scope_and_torn_journal_fail_closed() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        drop(DurablePaymentGate::create(&p, s.clone()).unwrap());
        let mut changed = s.clone();
        changed.max_total_msat += 1;
        assert!(matches!(DurablePaymentGate::open(&p, &changed), Err(JournalError::ScopeMismatch)));
        OpenOptions::new().append(true).open(&p).unwrap().write_all(&[1]).unwrap();
        assert!(matches!(DurablePaymentGate::open(&p, &s), Err(JournalError::Corrupt)));
    }

    #[derive(Clone)]
    struct Anchor {
        tip: std::sync::Arc<std::sync::Mutex<[u8; 32]>>,
        fail_next: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl Anchor {
        fn new(tip: [u8; 32]) -> Self {
            Self { tip: std::sync::Arc::new(std::sync::Mutex::new(tip)),
                   fail_next: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) }
        }
    }
    impl IndependentTipStore for Anchor {
        fn read_tip(&mut self) -> io::Result<[u8; 32]> { Ok(*self.tip.lock().unwrap()) }
        fn compare_and_swap(&mut self, previous: [u8; 32], next: [u8; 32]) -> io::Result<()> {
            if self.fail_next.swap(false, Ordering::SeqCst) { return Err(io::Error::other("anchor unavailable")); }
            let mut tip = self.tip.lock().unwrap();
            if *tip != previous { return Err(io::Error::other("stale checkpoint")); }
            *tip = next;
            Ok(())
        }
    }
    #[test]
    fn checkpoint_rejects_valid_prefix_rollback() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        let g = DurablePaymentGate::create(&p, s.clone()).unwrap();
        let mut anchor = Anchor::new(g.tip());
        let prefix = fs::read(&p).unwrap();
        drop(g);
        let mut g = CheckpointedPaymentGate::open(&p, &s, anchor.clone()).unwrap();
        g.reserve("agent", 1, intent("a", 1, 600, 100)).unwrap();
        let reserved_tip = g.tip();
        g.dispatch_once("agent", 2, "a", |_| {
            assert_ne!(anchor.read_tip().unwrap(), reserved_tip);
            Ok::<_, ()>(())
        }).unwrap().unwrap();
        g.record_settlement("a", [1; 32], 600, 10).unwrap();
        g.revoke().unwrap();
        let last = g.tip();
        assert_eq!(anchor.read_tip().unwrap(), last);
        drop(g);
        let g = CheckpointedPaymentGate::open(&p, &s, anchor.clone()).unwrap();
        assert_eq!(g.spent_msat(), 610);
        drop(g);
        fs::write(&p, prefix).unwrap();
        // Ordinary verification accepts this cryptographically valid prefix.
        assert!(DurablePaymentGate::open(&p, &s).is_ok());
        // The independently anchored latest state rejects it.
        assert!(matches!(CheckpointedPaymentGate::open(&p, &s, anchor), Err(JournalError::CheckpointMismatch)));
    }
    #[test]
    fn checkpoint_failure_never_invokes_transport_or_reopens_ambiguous_claim() {
        let f = Fixture::new();
        let p = f.journal();
        let s = scope();
        let g = DurablePaymentGate::create(&p, s.clone()).unwrap();
        let anchor = Anchor::new(g.tip());
        drop(g);
        let mut g = CheckpointedPaymentGate::open(&p, &s, anchor.clone()).unwrap();
        g.reserve("agent", 1, intent("a", 1, 600, 100)).unwrap();
        anchor.fail_next.store(true, Ordering::SeqCst);
        assert!(matches!(g.dispatch_once::<(), ()>("agent", 2, "a", |_| panic!("unanchored dispatch")), Err(JournalError::Checkpoint(_))));
        assert!(g.blocked());
        assert_eq!(g.status("a"), Some(Status::Claimed));
        assert_eq!(g.held_msat(), 700);
        assert!(matches!(g.cancel_reserved("a"), Err(JournalError::Poisoned)));
        drop(g);
        assert!(matches!(CheckpointedPaymentGate::open(&p, &s, anchor), Err(JournalError::CheckpointMismatch)));
    }
}
