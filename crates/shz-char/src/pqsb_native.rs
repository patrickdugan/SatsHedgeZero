//! PQSB-06J: native Char evidence journal. Unix-only, private-regtest pilot.
//! Metadata only. No witness release API. External pin freshness, local node
//! trust, and global domain exclusivity remain explicit assumptions.
use crate::{
    Certificate, Command as WireCommand, CommandBatch, Electorate, Hash,
    JournalCheckpoint, Proposal, ProposalContext, ZERO, verify_certificate,
    native::{CookieRpcTransport, NativeCharBackend, NativeDecision, NativeObservation,
        REGTEST_GENESIS, parse_hash},
    pqsb_registry::{self as reg, Command, Domain, Head, Registry},
};
use serde::{Deserialize, Serialize};
use shz_dlc::tagged_hash;
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, path::{Path, PathBuf}};

const MAGIC: &[u8; 8] = b"PQSB06J1";
const MAX_RECORDS: usize = 128;
const MAX_ENVELOPE: usize = 8 * 1024 * 1024;
const MAX_JOURNAL: usize = 64 * 1024 * 1024;
// Private to a dedicated native domain; never decoded by the trading router.
const KIND: u16 = 1;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("registry policy mismatch")] Policy,
    #[error("registry history or external pin mismatch")] History,
    #[error("native decision unresolved")] Unresolved,
    #[error("journal frozen or resource bound exceeded")] Frozen,
    #[error(transparent)] Registry(#[from] reg::Error),
    #[error(transparent)] Protocol(#[from] crate::ProtocolError),
    #[error(transparent)] Native(#[from] crate::native::NativeError),
    #[error(transparent)] Io(#[from] std::io::Error),
    #[error(transparent)] Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, Error>;

/// Fixed electorate AND anchor; no automatic rotation or anchor handover.
#[derive(Debug, Clone)]
pub struct Policy {
    electorate: Electorate,
    first_ballot: u64,
    min_confirmations: u64,
    config: Hash,
    execution_policy: Hash,
    tariff: Hash,
}
impl Policy {
    pub fn new(electorate: Electorate, first_ballot: u64, min_confirmations: u64,
               config: Hash, execution_policy: Hash, tariff: Hash) -> Result<Self> {
        electorate.validate()?;
        if electorate.network() != parse_hash(REGTEST_GENESIS)? || min_confirmations == 0
            || [config, execution_policy, tariff].contains(&ZERO) {
            return Err(Error::Policy);
        }
        first_ballot.checked_add(MAX_RECORDS as u64).ok_or(Error::Policy)?;
        Ok(Self { electorate, first_ballot, min_confirmations, config, execution_policy, tariff })
    }
    pub fn domain(&self) -> Domain {
        Domain { network: self.electorate.network(), registry: self.electorate.domain() }
    }
    pub fn id(&self) -> Hash {
        let mut b = Vec::new();
        b.extend(self.electorate.id());
        b.extend(self.first_ballot.to_le_bytes());
        b.extend(self.min_confirmations.to_le_bytes());
        b.extend(self.config); b.extend(self.execution_policy); b.extend(self.tariff);
        tagged_hash(b"SHZ/PQSB/NATIVE-POLICY/V1", &b)
    }
    fn header(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec(); b.extend(self.id()); b
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    proposal: Proposal,
    batch: CommandBatch,
    certificate: Certificate,
    observation: NativeObservation,
}
#[derive(Clone)]
struct Replay {
    registry: Registry,
    parent: Hash,
    // Proposal commits a transcript root independent of its own digest.
    // The separate registry head then binds the final proposal digest.
    transcript: JournalCheckpoint,
    history: Vec<(Proposal, NativeDecision)>,
}
impl Replay {
    fn new(p: &Policy) -> Result<Self> {
        Ok(Self {
            registry: Registry::new(p.domain())?, parent: ZERO,
            transcript: JournalCheckpoint {
                records: 0, digest: tagged_hash(b"SHZ/PQSB/TRANSCRIPT-GENESIS/V1", &p.id())
            },
            history: Vec::new(),
        })
    }
    fn proposal(&self, p: &Policy, commands: &[Command], window: (u64, u64), time: u64)
        -> Result<(Proposal, CommandBatch)> {
        if self.history.len() >= MAX_RECORDS { return Err(Error::Frozen); }
        let batch = CommandBatch::new(vec![WireCommand {
            kind: KIND, logical_time_us: time, payload: reg::encode_batch(commands)?,
        }])?;
        let pre = self.registry.state_root();
        let post = self.registry.preview_root(commands)?;
        let records = self.transcript.records.checked_add(1).ok_or(Error::Frozen)?;
        let mut b = Vec::new(); b.extend(p.id()); b.extend(self.transcript.digest);
        b.extend(records.to_le_bytes()); b.extend(batch.root()?); b.extend(pre); b.extend(post);
        let after = JournalCheckpoint { records, digest: tagged_hash(b"SHZ/PQSB/TRANSCRIPT/V1", &b) };
        let context = ProposalContext {
            network: p.electorate.network(), venue: p.electorate.venue(), domain: p.electorate.domain(),
            ballot: p.first_ballot.checked_add(self.transcript.records).ok_or(Error::Frozen)?,
            snapshot: p.electorate.id(), anchor: p.electorate.anchor(), parent: self.parent,
            config: p.config, execution_policy: p.execution_policy, tariff: p.tariff,
        };
        Ok((Proposal::new(context, &batch, window, pre, post, self.transcript, after)?, batch))
    }
    fn validate(&self, p: &Policy, proposal: &Proposal, batch: &CommandBatch, cert: &Certificate)
        -> Result<Vec<Command>> {
        let [wire] = batch.commands.as_slice() else { return Err(Error::Policy); };
        if wire.kind != KIND { return Err(Error::Policy); }
        let commands = reg::decode_batch(&wire.payload)?;
        let (expected, expected_batch) = self.proposal(p, &commands,
            (proposal.window_start_us, proposal.window_end_us), wire.logical_time_us)?;
        if *proposal != expected || *batch != expected_batch { return Err(Error::History); }
        verify_certificate(proposal, cert, &p.electorate)?;
        Ok(commands)
    }
    fn consume(&mut self, p: &Policy, e: Envelope) -> Result<()> {
        let commands = self.validate(p, &e.proposal, &e.batch, &e.certificate)?;
        e.observation.verify_binding(&e.proposal)?;
        if e.observation.confirmations < p.min_confirmations
            || u128::from(e.observation.total_weight) != p.electorate.total_weight()?
            || e.observation.members.iter().any(|(id,w)|
                p.electorate.member(id).is_none_or(|m| m.weight != *w)) {
            return Err(Error::History);
        }
        let native = e.proposal.digest()?;
        let (raw, _, _) = self.registry.candidate(native, &commands)?;
        self.registry.accept_record(&raw)?;
        self.transcript = e.proposal.journal_after;
        self.parent = native;
        self.history.push((e.proposal, e.observation.decision));
        Ok(())
    }
}
fn decode_history(p: &Policy, raw: &[u8]) -> Result<Replay> {
    if raw.len() > MAX_JOURNAL || !raw.starts_with(&p.header()) { return Err(Error::History); }
    let mut r = Replay::new(p)?;
    let mut rest = &raw[p.header().len()..];
    while !rest.is_empty() {
        if rest.len() < 4 || r.history.len() >= MAX_RECORDS { return Err(Error::History); }
        let n = u32::from_le_bytes(rest[..4].try_into().map_err(|_| Error::History)?) as usize;
        rest = &rest[4..];
        if n == 0 || n > MAX_ENVELOPE || n > rest.len() { return Err(Error::History); }
        r.consume(p, serde_json::from_slice(&rest[..n])?)?;
        rest = &rest[n..];
    }
    Ok(r)
}
fn replay_bytes(p: &Policy, raw: &[u8], expected: Head) -> Result<Replay> {
    let r = decode_history(p, raw)?;
    if r.registry.head() != expected { return Err(Error::History); }
    Ok(r)
}
/// Independent authority entry point. Derive the head from one exact extension
/// of authority-owned bytes, then verify the entire native history against its
/// own pinned node. Never authorize egress or discard an old pin on failure.
pub fn verify_native_extension(
    p: &Policy,
    backend: &mut NativeCharBackend<CookieRpcTransport>,
    old: &[u8],
    candidate: &[u8],
    expected_old: Head,
) -> Result<Head> {
    if candidate.len() > MAX_JOURNAL || candidate.len() <= old.len() || !candidate.starts_with(old) {
        return Err(Error::History);
    }
    replay_bytes(p, old, expected_old)?;
    let next = decode_history(p, candidate)?;
    let head = next.registry.head();
    if expected_old.sequence.checked_add(1) != Some(head.sequence) {
        return Err(Error::History);
    }
    if backend.domain().hash != p.electorate.domain() { return Err(Error::Policy); }
    let anchor = p.electorate.anchor();
    backend.check_anchors(&[anchor])?;
    backend.verify_electorate(&p.electorate)?;
    for (proposal, decision) in &next.history {
        let observed = backend.observe_decision(proposal, p.min_confirmations)?.ok_or(Error::Unresolved)?;
        if observed.decision != *decision { return Err(Error::History); }
    }
    backend.check_anchors(&[anchor])?;
    Ok(head)
}
fn sync_dir(path: &Path) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()?; Ok(())
}
struct Lease { path: PathBuf }
impl Lease {
    fn acquire(journal: &Path) -> Result<Self> {
        let mut s = journal.as_os_str().to_os_string(); s.push(".pqsb06j.lock");
        let path = PathBuf::from(s);
        let f = OpenOptions::new().write(true).create_new(true).open(&path)?;
        // Crash intentionally leaves the lease. No timeout or automatic unlock.
        f.sync_all()?; sync_dir(&path)?;
        Ok(Self { path })
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = sync_dir(&self.path);
    }
}
pub fn provision(path: &Path, p: &Policy) -> Result<()> {
    let _lease = Lease::acquire(path)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(&p.header())?; f.sync_all()?; sync_dir(path)?;
    Ok(())
}

/// Metadata only. An independent authenticated expected head is required.
/// The caller must supply a trusted non-aliased storage path.
pub struct NativeJournal {
    policy: Policy, replay: Replay, file: File, bytes: usize, frozen: bool, _lease: Lease,
}
impl NativeJournal {
    pub fn open(path: &Path, policy: Policy, expected: Head) -> Result<Self> {
        let lease = Lease::acquire(path)?;
        let mut file = OpenOptions::new().read(true).append(true).open(path)?;
        let mut raw = Vec::new();
        (&mut file).take((MAX_JOURNAL + 1) as u64).read_to_end(&mut raw)?;
        let replay = replay_bytes(&policy, &raw, expected)?;
        Ok(Self { policy, replay, file, bytes: raw.len(), frozen: false, _lease: lease })
    }
    pub fn head(&self) -> Head { self.replay.registry.head() }
    pub fn reservation(&self, pool: &Hash) -> Option<(Option<Hash>, bool)> {
        self.replay.registry.reservation(pool)
    }
    pub fn is_frozen(&self) -> bool { self.frozen }
    pub fn candidate(&self, commands: &[Command], window: (u64,u64), time: u64)
        -> Result<(Proposal,CommandBatch)> {
        if self.frozen { return Err(Error::Frozen); }
        self.replay.proposal(&self.policy, commands, window, time)
    }
    /// Public append accepts the actual local cookie RPC transport only.
    /// Recheck all old decisions and the pinned anchor before appending.
    /// Return a metadata head for independent pinning, never a release permit.
    pub fn append_native_metadata(&mut self, backend: &mut NativeCharBackend<CookieRpcTransport>,
        expected: Head, proposal: Proposal, batch: CommandBatch, certificate: Certificate)
        -> Result<Head> {
        if self.frozen { return Err(Error::Frozen); }
        if self.head() != expected { self.frozen = true; return Err(Error::History); }
        self.replay.validate(&self.policy, &proposal, &batch, &certificate)?;
        let checked = (|| -> Result<NativeObservation> {
            let anchor = self.policy.electorate.anchor();
            if backend.domain().hash != self.policy.electorate.domain() { return Err(Error::Policy); }
            backend.check_anchors(&[anchor])?;
            backend.verify_electorate(&self.policy.electorate)?;
            for (old, decision) in &self.replay.history {
                let observed = backend.observe_decision(old, self.policy.min_confirmations)?.ok_or(Error::Unresolved)?;
                if observed.decision != *decision { return Err(Error::History); }
            }
            let observation = backend.observe_decision(&proposal, self.policy.min_confirmations)?.ok_or(Error::Unresolved)?;
            backend.check_anchors(&[anchor])?;
            Ok(observation)
        })();
        let observation = match checked {
            Ok(o) => o,
            Err(e) => { self.frozen = true; return Err(e); }
        };
        let envelope = Envelope { proposal, batch, certificate, observation };
        let mut next = self.replay.clone();
        if let Err(e) = next.consume(&self.policy, envelope.clone()) {
            self.frozen = true; return Err(e);
        }
        let bytes = serde_json::to_vec(&envelope)?;
        if bytes.len() > MAX_ENVELOPE || self.bytes.checked_add(4 + bytes.len()).is_none_or(|n| n > MAX_JOURNAL) {
            self.frozen = true; return Err(Error::Frozen);
        }
        let written = (|| -> Result<()> {
            self.file.write_all(&(bytes.len() as u32).to_le_bytes())?;
            self.file.write_all(&bytes)?;
            self.file.sync_all()?; Ok(())
        })();
        if let Err(e) = written { self.frozen = true; return Err(e); }
        self.bytes += 4 + bytes.len(); self.replay = next;
        Ok(self.head())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApplicationVote, BitcoinAnchor, StakeMember};
    use std::sync::atomic::{AtomicU64, Ordering};
    fn h(n: u8) -> Hash { [n;32] }
    fn policy() -> Policy {
        let e = Electorate::new(parse_hash(REGTEST_GENESIS).unwrap(), h(10), h(11),
            BitcoinAnchor {height:100,block_hash:h(12)},
            (1u8..=4).map(|n| StakeMember {anchor:h(n),operator:shz_dlc::pubkey_x_from_secret(&h(n)).unwrap(),weight:1}).collect()).unwrap();
        Policy::new(e,0,2,h(13),h(14),h(15)).unwrap()
    }
    fn commands() -> Vec<Command> { vec![Command::Register {scope:h(9),commitments:vec![[1;20],[2;20]]}] }
    fn cert(p: &Proposal, ids: &[u8]) -> Certificate {
        Certificate::new(p.digest().unwrap(), ids.iter().map(|n| ApplicationVote::sign(h(*n),p,&h(*n)).unwrap()).collect())
    }
    #[test]
    fn candidate_binds_context_and_certificate() {
        let p=policy(); let r=Replay::new(&p).unwrap();
        let (a,b)=r.proposal(&p,&commands(),(100,200),110).unwrap();
        assert_eq!(r.validate(&p,&a,&b,&cert(&a,&[1,2,3])).unwrap(),commands());
        assert!(r.validate(&p,&a,&b,&cert(&a,&[1,2])).is_err());
        let mut bad=a.clone(); bad.post_state=h(20);
        assert!(r.validate(&p,&bad,&b,&cert(&bad,&[1,2,3])).is_err());
        let mut bad=a.clone(); bad.context.parent=h(21);
        assert!(r.validate(&p,&bad,&b,&cert(&bad,&[1,2,3])).is_err());
        let mut bad=a.clone(); bad.context.ballot+=1;
        assert!(r.validate(&p,&bad,&b,&cert(&bad,&[1,2,3])).is_err());
        assert_eq!(r.registry.head(),Head::GENESIS);
    }
    #[test]
    fn payload_substitution_rejected() {
        let p=policy(); let r=Replay::new(&p).unwrap();
        let (a,b)=r.proposal(&p,&commands(),(100,200),110).unwrap();
        let mut changed=b.clone(); changed.commands[0].kind=2;
        assert!(r.validate(&p,&a,&changed,&cert(&a,&[1,2,3])).is_err());
        let (_,other)=r.proposal(&p,&[Command::Register {scope:h(8),commitments:vec![[1;20]]}],(100,200),110).unwrap();
        assert!(r.validate(&p,&a,&other,&cert(&a,&[1,2,3])).is_err());
    }
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static COUNT: AtomicU64=AtomicU64::new(0);
            let dir=std::env::temp_dir().join(format!("pqsb06j-{}-{}",std::process::id(),COUNT.fetch_add(1,Ordering::Relaxed)));
            fs::create_dir(&dir).unwrap(); Self(dir)
        }
        fn journal(&self) -> PathBuf { self.0.join("history") }
    }
    impl Drop for Temp { fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); } }
    #[test]
    fn exclusive_writer_and_reopen() {
        let t=Temp::new(); let path=t.journal(); let p=policy();
        assert!(NativeJournal::open(&path,p.clone(),Head::GENESIS).is_err());
        provision(&path,&p).unwrap();
        assert!(provision(&path,&p).is_err());
        let j=NativeJournal::open(&path,p.clone(),Head::GENESIS).unwrap();
        assert!(NativeJournal::open(&path,p.clone(),Head::GENESIS).is_err());
        assert!(j.candidate(&commands(),(100,200),110).is_ok());
        assert_eq!(j.head(),Head::GENESIS); drop(j);
        assert!(NativeJournal::open(&path,p,Head::GENESIS).is_ok());
    }
    #[test]
    fn wrong_policy_head_and_truncation() {
        let t=Temp::new(); let path=t.journal(); let p=policy(); provision(&path,&p).unwrap();
        let mut other=p.clone(); other.min_confirmations=3;
        assert!(NativeJournal::open(&path,other,Head::GENESIS).is_err());
        assert!(NativeJournal::open(&path,p.clone(),Head {sequence:1,digest:h(9)}).is_err());
        let mut f=OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&[1,0]).unwrap(); f.sync_all().unwrap(); drop(f);
        assert!(NativeJournal::open(&path,p,Head::GENESIS).is_err());
    }
    #[test]
    fn stale_lease_refused() {
        let t=Temp::new(); let path=t.journal(); let p=policy(); provision(&path,&p).unwrap();
        let lease=Lease::acquire(&path).unwrap(); let lock=lease.path.clone(); std::mem::forget(lease);
        assert!(NativeJournal::open(&path,p.clone(),Head::GENESIS).is_err());
        // Explicit cleanup of a known synthetic fixture only.
        fs::remove_file(lock).unwrap();
        assert!(NativeJournal::open(&path,p,Head::GENESIS).is_ok());
    }
}
