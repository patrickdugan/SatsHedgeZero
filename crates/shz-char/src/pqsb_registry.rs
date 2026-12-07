//! PQSB-06I: deterministic disclosure-registry codec and checkpoint replay.
//! Research only. A replayed reservation is metadata, NOT permission to release
//! a witness. Native finality, authenticated requests and egress are not wired.
use crate::{Hash, ZERO};
use shz_dlc::tagged_hash;
use std::{collections::{BTreeMap, BTreeSet}, io::Read};

pub type Commitment = [u8; 20];
pub const MAX_POOL: usize = 1000;
pub const MAX_COMMANDS: usize = 256;
pub const MAX_FRAME: usize = 1_048_576;
pub const MAX_JOURNAL: usize = 64 * MAX_FRAME;
const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed registry encoding")]
    Encoding,
    #[error("registry resource bound")]
    Bounds,
    #[error("checkpoint continuity or commitment mismatch")]
    Checkpoint,
    #[error("journal I/O")]
    Io,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    pub network: Hash,
    /// Global registry identity; not a venue, anchor, or membership epoch.
    pub registry: Hash,
}
impl Domain {
    fn validate(self) -> Result<()> {
        if self.network == ZERO || self.registry == ZERO { return Err(Error::Encoding); }
        Ok(())
    }
    fn put(self, out: &mut Vec<u8>) {
        out.extend(self.network);
        out.extend(self.registry);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Register { scope: Hash, commitments: Vec<Commitment> },
    Reserve { pool: Hash, witness: Hash },
    Observe { pool: Hash, witness: Hash },
    ChainEvent { pool: Hash, kind: u8 },
}
fn nonzero(h: &Hash) -> Result<()> {
    if *h == ZERO { Err(Error::Encoding) } else { Ok(()) }
}
fn put_len(out: &mut Vec<u8>, n: usize) { out.extend((n as u32).to_le_bytes()); }
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() { return Err(Error::Encoding); }
        let (a,b) = self.0.split_at(n); self.0 = b; Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> { Ok(self.array::<1>()?[0]) }
    fn len(&mut self) -> Result<usize> { Ok(u32::from_le_bytes(self.array()?) as usize) }
    fn finish(self) -> Result<()> { if self.0.is_empty() { Ok(()) } else { Err(Error::Encoding) } }
}
impl Command {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![VERSION];
        match self {
            Self::Register { scope, commitments } => {
                nonzero(scope)?;
                if commitments.is_empty() || commitments.len() > MAX_POOL { return Err(Error::Bounds); }
                if commitments.iter().collect::<BTreeSet<_>>().len() != commitments.len() { return Err(Error::Encoding); }
                out.push(1); out.extend(scope); put_len(&mut out, commitments.len());
                for c in commitments { out.extend(c); }
            }
            Self::Reserve { pool, witness } | Self::Observe { pool, witness } => {
                nonzero(pool)?; nonzero(witness)?;
                out.push(if matches!(self, Self::Reserve { .. }) { 2 } else { 3 });
                out.extend(pool); out.extend(witness);
            }
            Self::ChainEvent { pool, kind } => {
                nonzero(pool)?;
                if !(1..=3).contains(kind) { return Err(Error::Encoding); }
                out.push(4); out.extend(pool); out.push(*kind);
            }
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader(raw);
        if r.byte()? != VERSION { return Err(Error::Encoding); }
        let cmd = match r.byte()? {
            1 => {
                let scope = r.array()?;
                let n = r.len()?;
                if n == 0 || n > MAX_POOL { return Err(Error::Bounds); }
                let mut commitments = Vec::with_capacity(n);
                for _ in 0..n { commitments.push(r.array()?); }
                Self::Register { scope, commitments }
            }
            2 => Self::Reserve { pool: r.array()?, witness: r.array()? },
            3 => Self::Observe { pool: r.array()?, witness: r.array()? },
            4 => Self::ChainEvent { pool: r.array()?, kind: r.byte()? },
            _ => return Err(Error::Encoding),
        };
        r.finish()?;
        if cmd.encode()? != raw { return Err(Error::Encoding); }
        Ok(cmd)
    }
}
pub fn encode_batch(commands: &[Command]) -> Result<Vec<u8>> {
    if commands.is_empty() || commands.len() > MAX_COMMANDS { return Err(Error::Bounds); }
    let mut out = vec![VERSION]; put_len(&mut out, commands.len());
    for cmd in commands {
        let c = cmd.encode()?;
        if out.len() + 4 + c.len() > MAX_FRAME { return Err(Error::Bounds); }
        put_len(&mut out, c.len()); out.extend(c);
    }
    Ok(out)
}
pub fn decode_batch(raw: &[u8]) -> Result<Vec<Command>> {
    if raw.len() > MAX_FRAME { return Err(Error::Bounds); }
    let mut r = Reader(raw);
    if r.byte()? != VERSION { return Err(Error::Encoding); }
    let n = r.len()?;
    if n == 0 || n > MAX_COMMANDS { return Err(Error::Bounds); }
    let mut commands = Vec::with_capacity(n);
    for _ in 0..n { let size = r.len()?; commands.push(Command::decode(r.bytes(size)?)?); }
    r.finish()?; Ok(commands)
}

/// The caller must derive scope and commitment identities from validated scripts.
pub fn pool_id(domain: Domain, scope: Hash, commitments: &[Commitment]) -> Result<Hash> {
    domain.validate()?;
    let mut preimage = Vec::new(); domain.put(&mut preimage);
    preimage.extend(Command::Register { scope, commitments: commitments.to_vec() }.encode()?);
    Ok(tagged_hash(b"SHZ/PQSB/POOL/V1", &preimage))
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Registered=1, RegisteredReplay=2, ScopeConflict=3, CommitmentConflict=4,
    Reserved=5, ReservedReplay=6, DigestConflict=7, UnknownPool=8,
    Quarantined=9, Matched=10, ChainRecorded=11,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pool { scope: Hash, commitments: Vec<Commitment>, witness: Option<Hash>, quarantined: bool }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head { pub sequence: u64, pub digest: Hash }
impl Head {
    pub const GENESIS: Self = Self { sequence: 0, digest: ZERO };
}

#[derive(Debug, Clone)]
pub struct Registry {
    domain: Domain,
    pools: BTreeMap<Hash, Pool>,
    scopes: BTreeMap<Hash, Hash>,
    owners: BTreeMap<Commitment, Hash>,
    head: Head,
}
impl Registry {
    pub fn new(domain: Domain) -> Result<Self> {
        domain.validate()?;
        Ok(Self { domain, pools: BTreeMap::new(), scopes: BTreeMap::new(), owners: BTreeMap::new(), head: Head::GENESIS })
    }
    pub fn head(&self) -> Head { self.head }
    /// Observed registry metadata, not an egress permit.
    pub fn reservation(&self, pool: &Hash) -> Option<(Option<Hash>, bool)> {
        self.pools.get(pool).map(|p| (p.witness,p.quarantined))
    }
    pub fn state_root(&self) -> Hash {
        let mut b = vec![VERSION]; self.domain.put(&mut b); put_len(&mut b,self.pools.len());
        for (id,p) in &self.pools {
            b.extend(id); b.extend(p.scope); put_len(&mut b,p.commitments.len());
            for c in &p.commitments { b.extend(c); }
            b.push(u8::from(p.quarantined));
            b.push(u8::from(p.witness.is_some()));
            if let Some(w) = p.witness { b.extend(w); }
        }
        tagged_hash(b"SHZ/PQSB/STATE/V1", &b)
    }
    fn apply(&mut self, command: &Command) -> Result<Outcome> {
        use Outcome::*;
        Ok(match command {
            Command::Register { scope, commitments } => {
                let id = pool_id(self.domain,*scope,commitments)?;
                if let Some(old) = self.scopes.get(scope) {
                    if *old == id { RegisteredReplay } else { ScopeConflict }
                } else if self.pools.contains_key(&id) || commitments.iter().any(|c| self.owners.contains_key(c)) {
                    CommitmentConflict
                } else {
                    self.scopes.insert(*scope,id);
                    for c in commitments { self.owners.insert(*c,id); }
                    self.pools.insert(id,Pool { scope:*scope,commitments:commitments.clone(),witness:None,quarantined:false });
                    Registered
                }
            }
            Command::Reserve { pool, witness } => {
                match self.pools.get_mut(pool) {
                    None => UnknownPool,
                    Some(p) if p.quarantined => Quarantined,
                    Some(p) if p.witness == Some(*witness) => ReservedReplay,
                    Some(p) if p.witness.is_some() => DigestConflict,
                    Some(p) => { p.witness=Some(*witness); Reserved }
                }
            }
            Command::Observe { pool, witness } => {
                match self.pools.get_mut(pool) {
                    None => UnknownPool,
                    Some(p) if !p.quarantined && p.witness == Some(*witness) => Matched,
                    Some(p) => { p.quarantined=true; Quarantined }
                }
            }
            Command::ChainEvent { pool, .. } => if self.pools.contains_key(pool) { ChainRecorded } else { UnknownPool },
        })
    }
    fn execute(&self, commands: &[Command]) -> Result<(Self,Vec<Outcome>)> {
        // Structural failure invalidates the batch before any state mutation.
        encode_batch(commands)?;
        let mut next=self.clone(); let mut outcomes=Vec::with_capacity(commands.len());
        for c in commands { outcomes.push(next.apply(c)?); }
        Ok((next,outcomes))
    }
    pub(crate) fn preview_root(&self, commands: &[Command]) -> Result<Hash> {
        Ok(self.execute(commands)?.0.state_root())
    }
    /// Build candidate checkpoint bytes for offline tests or later native adapter.
    /// native_reference is opaque; no native certificate has been verified here.
    pub fn candidate(&self, native_reference: Hash, commands: &[Command]) -> Result<(Vec<u8>,Head,Vec<Outcome>)> {
        nonzero(&native_reference)?;
        let (next,outcomes)=self.execute(commands)?;
        let sequence=self.head.sequence.checked_add(1).ok_or(Error::Bounds)?;
        let batch=encode_batch(commands)?;
        let mut b=vec![VERSION]; self.domain.put(&mut b);
        b.extend(sequence.to_le_bytes()); b.extend(self.head.digest); b.extend(native_reference);
        b.extend(self.state_root()); b.extend(next.state_root());
        put_len(&mut b,batch.len()); b.extend(batch);
        put_len(&mut b,outcomes.len()); b.extend(outcomes.iter().map(|o| *o as u8));
        if b.len()>MAX_FRAME { return Err(Error::Bounds); }
        let head=Head { sequence, digest:tagged_hash(b"SHZ/PQSB/CHECKPOINT/V1",&b) };
        Ok((b,head,outcomes))
    }
    pub(crate) fn accept_record(&mut self, raw: &[u8]) -> Result<()> {
        if raw.len()>MAX_FRAME { return Err(Error::Bounds); }
        let mut r=Reader(raw);
        if r.byte()?!=VERSION { return Err(Error::Encoding); }
        let domain=Domain { network:r.array()?,registry:r.array()? };
        let sequence=u64::from_le_bytes(r.array()?); let parent:Hash=r.array()?;
        let native:Hash=r.array()?; let pre:Hash=r.array()?; let post:Hash=r.array()?;
        if domain!=self.domain || self.head.sequence.checked_add(1)!=Some(sequence) || parent!=self.head.digest || pre!=self.state_root() {
            return Err(Error::Checkpoint);
        }
        nonzero(&native)?;
        let size=r.len()?; let commands=decode_batch(r.bytes(size)?)?;
        let n=r.len()?; if n!=commands.len() { return Err(Error::Checkpoint); }
        let receipts=r.bytes(n)?; r.finish()?;
        let (mut next,outcomes)=self.execute(&commands)?;
        if post!=next.state_root() || !receipts.iter().copied().eq(outcomes.iter().map(|o| *o as u8)) { return Err(Error::Checkpoint); }
        next.head=Head { sequence,digest:tagged_hash(b"SHZ/PQSB/CHECKPOINT/V1",raw) };
        *self=next; Ok(())
    }
    /// Replay a bounded length-prefixed journal against an externally trusted,
    /// fresh head. Local bytes cannot establish freshness or native finality.
    /// No partial state is returned on truncation, mismatch, or I/O error.
    pub fn replay(domain: Domain, input: impl Read, expected: Head) -> Result<Self> {
        let mut raw=Vec::new();
        input.take((MAX_JOURNAL+1) as u64).read_to_end(&mut raw).map_err(|_| Error::Io)?;
        if raw.len()>MAX_JOURNAL { return Err(Error::Bounds); }
        let mut reader=Reader(&raw); let mut state=Self::new(domain)?;
        while !reader.0.is_empty() {
            let n=reader.len()?;
            if n==0 || n>MAX_FRAME { return Err(Error::Bounds); }
            state.accept_record(reader.bytes(n)?)?;
        }
        if state.head!=expected { return Err(Error::Checkpoint); }
        Ok(state)
    }
}
/// Journal frame for the existing durable writer to persist. This function
/// does not fsync; the writer and external head pinning remain integration work.
pub fn frame(record: &[u8]) -> Result<Vec<u8>> {
    if record.is_empty() || record.len()>MAX_FRAME { return Err(Error::Bounds); }
    let mut b=Vec::new(); put_len(&mut b,record.len()); b.extend(record); Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(n:u8)->Hash { [n;32] }
    fn domain()->Domain { Domain { network:h(1),registry:h(2) } }
    fn reg(scope:u8,cs:&[u8])->Command { Command::Register { scope:h(scope),commitments:cs.iter().map(|n| [*n;20]).collect() } }
    fn id(scope:u8,cs:&[u8])->Hash { pool_id(domain(),h(scope),&cs.iter().map(|n| [*n;20]).collect::<Vec<_>>()).unwrap() }
    fn reserve(p:Hash,n:u8)->Command { Command::Reserve { pool:p,witness:h(n) } }
    fn step(s:&Registry,log:&mut Vec<u8>,cs:&[Command])->(Registry,Vec<Outcome>) {
        let (r,head,results)=s.candidate(h(99),cs).unwrap();
        log.extend(frame(&r).unwrap());
        (Registry::replay(domain(),log.as_slice(),head).unwrap(),results)
    }
    #[test] fn codecs_reject_noncanonical() {
        let c=reg(3,&[4,5]); let mut raw=c.encode().unwrap(); assert_eq!(Command::decode(&raw).unwrap(),c);
        raw.push(0); assert!(Command::decode(&raw).is_err());
        assert!(reg(3,&[4,4]).encode().is_err());
        let b=encode_batch(&[c.clone(),reserve(h(4),5)]).unwrap();
        assert_eq!(decode_batch(&b).unwrap(),vec![c,reserve(h(4),5)]);
        for n in 0..b.len() { assert!(decode_batch(&b[..n]).is_err()); }
    }
    #[test] fn monotone_and_reorg() {
        let p=id(3,&[4,5]); let mut log=Vec::new();
        let (s,o)=step(&Registry::new(domain()).unwrap(),&mut log,&[reg(3,&[4,5]),reserve(p,7),reserve(p,8)]);
        assert_eq!(o,vec![Outcome::Registered,Outcome::Reserved,Outcome::DigestConflict]);
        let (s,o)=step(&s,&mut log,&[Command::ChainEvent {pool:p,kind:2},reserve(p,7),Command::Observe{pool:p,witness:h(8)},reserve(p,7)]);
        assert_eq!(o,vec![Outcome::ChainRecorded,Outcome::ReservedReplay,Outcome::Quarantined,Outcome::Quarantined]);
        assert_eq!(s.reservation(&p),Some((Some(h(7)),true)));
    }
    #[test] fn overlap_atomic_and_order_sensitive() {
        let mut log=Vec::new(); let (s,o)=step(&Registry::new(domain()).unwrap(),&mut log,&[reg(3,&[4,5]),reg(6,&[5,7]),reg(8,&[7]),reg(3,&[5,4])]);
        assert_eq!(o,vec![Outcome::Registered,Outcome::CommitmentConflict,Outcome::Registered,Outcome::ScopeConflict]);
        assert_eq!(s.reservation(&id(6,&[5,7])),None);
    }
    #[test] fn stale_truncated_mutated_and_wrong_domain_journal() {
        let p=id(3,&[4,5]);let mut log=Vec::new();let (s,_)=step(&Registry::new(domain()).unwrap(),&mut log,&[reg(3,&[4,5])]);
        let stale=log.clone();let (s,_)=step(&s,&mut log,&[reserve(p,7)]);
        let head=s.head();
        assert!(Registry::replay(domain(),stale.as_slice(),head).is_err());
        for n in 0..log.len() { assert!(Registry::replay(domain(),&log[..n],head).is_err()); }
        let mut bad=log.clone();*bad.last_mut().unwrap()^=1;
        assert!(Registry::replay(domain(),bad.as_slice(),head).is_err());
        assert!(Registry::replay(Domain{network:h(3),registry:h(2)},log.as_slice(),head).is_err());
    }
    #[test] fn preview_has_no_effect_and_replay_requires_head() {
        let s=Registry::new(domain()).unwrap();let p=id(3,&[4,5]);
        let (rec,head,_)=s.candidate(h(99),&[reg(3,&[4,5]),reserve(p,7)]).unwrap();
        assert_eq!(s.reservation(&p),None);
        let bytes=frame(&rec).unwrap();
        assert!(Registry::replay(domain(),bytes.as_slice(),Head::GENESIS).is_err());
        assert_eq!(Registry::replay(domain(),bytes.as_slice(),head).unwrap().reservation(&p),Some((Some(h(7)),false)));
    }
    #[test] fn untrusted_head_negative_control() {
        // An independently accepted stale/forked head bypasses local replay safety.
        let s=Registry::new(domain()).unwrap();let p=id(3,&[4,5]);
        let (a,ha,_)=s.candidate(h(99),&[reg(3,&[4,5]),reserve(p,7)]).unwrap();
        let (b,hb,_)=s.candidate(h(98),&[reg(3,&[4,5]),reserve(p,8)]).unwrap();
        assert_ne!(ha,hb);
        assert_eq!(Registry::replay(domain(),frame(&a).unwrap().as_slice(),ha).unwrap().reservation(&p),Some((Some(h(7)),false)));
        assert_eq!(Registry::replay(domain(),frame(&b).unwrap().as_slice(),hb).unwrap().reservation(&p),Some((Some(h(8)),false)));
    }
}
