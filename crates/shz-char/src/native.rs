//! Source-pinned Char RPC transport and decision evidence.
//!
//! The parser checks the published snapshot's exact wire commitments. PureSign,
//! chain ancestry and bond inclusion are checked by the connected local Char node.
//! Application certificates and deterministic router replay remain separate gates.
//! An RPC observation alone grants no permission to apply commands or send money.

use crate::{BitcoinAnchor, Electorate, Hash, Proposal};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use thiserror::Error;

pub const UPSTREAM_REVISION: &str = "36a0fa8a88cf4373d00f4a7973d19b223bed6952";
pub const REGTEST_GENESIS: &str =
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
pub const MAX_RPC_BYTES: usize = 16 * 1024 * 1024;
/// Bound the number of independent lookups and aggregate HTTP response size.
pub const MAX_READ_BATCH: usize = 16;
pub const MAX_NATIVE_PROOFS: usize = 4096;
pub const MAX_NATIVE_PAYLOAD: usize = 1_048_576;
pub const MAX_HEADERS: usize = 4096;
pub const MAX_NATIVE_ANCHORS: usize = 65_536;

#[derive(Debug, Error)]
pub enum NativeError {
    #[error("native Char I/O failed")]
    Io(#[from] std::io::Error),
    #[error("native Char JSON is malformed")]
    Json(#[from] serde_json::Error),
    #[error("native Char response violates schema: {0}")]
    Schema(&'static str),
    #[error("native Char wire or context binding failed: {0}")]
    Binding(&'static str),
    #[error("native Char input exceeds bounds: {0}")]
    Bounds(&'static str),
    #[error("native Char RPC failed with code {0}")]
    Rpc(i64),
    #[error("native Char transport requires a loopback address")]
    Loopback,
    #[error("native integration requires private regtest")]
    Network,
    #[error("native ballot changed before publication")]
    BallotRace,
    #[error("legacy ImpossibleRoll cannot authorize cursor advancement")]
    UnsafeSkip,
    #[error("native null decision cannot authorize cursor advancement")]
    NullDecision,
    #[error("native stake quorum fails application policy")]
    Quorum,
}
pub type NativeResult<T> = std::result::Result<T, NativeError>;

fn validate_read_batch(calls: &[(&str, Value)]) -> NativeResult<()> {
    if calls.is_empty() || calls.len() > MAX_READ_BATCH {
        return Err(NativeError::Bounds("RPC read batch"));
    }
    for (method, params) in calls {
        if !params.is_array() || !matches!(*method,
            "getblockhash" | "getblockheader" | "getcharstakesnapshotinfo" |
            "explaincharbondstake" | "getattestationforbondatballot"
        ) {
            return Err(NativeError::Schema("RPC read batch method"));
        }
    }
    Ok(())
}

pub trait RpcTransport {
    fn call(&mut self, method: &str, params: Value) -> NativeResult<Value>;

    /// Independent, bounded read-only lookups. Results are in request order.
    /// The default is serial for existing transports and scripted mocks.
    /// This does not establish a transactional snapshot; callers recheck ancestry.
    fn read_many(&mut self, calls: &[(&str, Value)]) -> NativeResult<Vec<Value>> {
        validate_read_batch(calls)?;
        calls.iter().map(|(method, params)| self.call(method, params.clone())).collect()
    }
}

fn check_read_count(calls: &[(&str, Value)], rows: &[Value]) -> NativeResult<()> {
    if calls.len() != rows.len() {
        return Err(NativeError::Binding("RPC read batch count"));
    }
    Ok(())
}

/// A local JSON-RPC client. Cookie bytes are read afresh for every request.
/// Neither RPC errors nor Debug output include credentials or response bodies.
pub struct CookieRpcTransport {
    address: SocketAddr,
    cookie: PathBuf,
    timeout: Duration,
    next_id: u64,
    batch_reads: bool,
}

struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}
impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "native RPC deadline"))
    }
}
impl Read for DeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}
impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl CookieRpcTransport {
    pub fn new(
        address: SocketAddr,
        cookie: impl AsRef<Path>,
        timeout: Duration,
    ) -> NativeResult<Self> {
        if !address.ip().is_loopback() {
            return Err(NativeError::Loopback);
        }
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(NativeError::Bounds("timeout"));
        }
        Ok(Self {
            address,
            cookie: cookie.as_ref().into(),
            timeout,
            next_id: 1,
            batch_reads: false,
        })
    }

    /// Transport-only experiment; off by default. No mutation is batched.
    pub fn with_read_batching(mut self, enabled: bool) -> Self {
        self.batch_reads = enabled;
        self
    }

    fn request(&mut self, method: &str, params: Value) -> NativeResult<(u64, Value)> {
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !params.is_array()
        {
            return Err(NativeError::Schema("RPC request"));
        }
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(NativeError::Bounds("RPC id"))?;
        Ok((id, json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})))
    }

    fn exchange(&self, request: &Value) -> NativeResult<(u16, Value)> {
        let cookie_file = fs::File::open(&self.cookie)?;
        let mut cookie = String::new();
        cookie_file.take(2049).read_to_string(&mut cookie)?;
        let cookie = cookie.trim();
        if cookie.len() > 2048
            || !cookie.contains(':')
            || cookie.bytes().any(|b| b < 32 || b == 127)
        {
            return Err(NativeError::Schema("cookie"));
        }
        let body = serde_json::to_vec(request)?;
        if body.len() > MAX_RPC_BYTES {
            return Err(NativeError::Bounds("RPC body"));
        }
        let deadline = Instant::now() + self.timeout;
        let stream = TcpStream::connect_timeout(&self.address, self.timeout)?;
        let mut stream = DeadlineStream { stream, deadline };
        let request = format!("POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", self.address, base64(cookie.as_bytes()), body.len());
        stream.write_all(request.as_bytes())?;
        stream.write_all(&body)?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.by_ref().take(16_385).read_line(&mut line)?;
        let status = line
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(NativeError::Schema("HTTP status"))?;
        if !line.starts_with("HTTP/1.") {
            return Err(NativeError::Schema("HTTP protocol"));
        }
        let mut header_bytes = line.len();
        let mut content_len = None;
        loop {
            line.clear();
            let read = reader.by_ref().take(16_385).read_line(&mut line)?;
            header_bytes = header_bytes
                .checked_add(read)
                .ok_or(NativeError::Bounds("headers"))?;
            if read == 0 || header_bytes > 16_384 {
                return Err(NativeError::Bounds("headers"));
            }
            if line == "\r\n" {
                break;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or(NativeError::Schema("HTTP header"))?;
            if key.eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Err(NativeError::Schema("duplicate Content-Length"));
                }
                content_len = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| NativeError::Schema("Content-Length"))?,
                );
            }
            if key.eq_ignore_ascii_case("transfer-encoding") {
                return Err(NativeError::Schema("Transfer-Encoding unsupported"));
            }
        }
        let count = content_len.ok_or(NativeError::Schema("Content-Length missing"))?;
        if count > MAX_RPC_BYTES {
            return Err(NativeError::Bounds("response"));
        }
        let mut body = vec![0; count];
        reader.read_exact(&mut body)?;
        Ok((status, serde_json::from_slice(&body)?))
    }

    fn result_for(status: u16, response: &Value, id: u64) -> NativeResult<Value> {
        if response.get("id").and_then(Value::as_u64) != Some(id) {
            return Err(NativeError::Binding("RPC id"));
        }
        if let Some(error) = response.get("error").filter(|v| !v.is_null()) {
            return Err(NativeError::Rpc(
                error
                    .get("code")
                    .and_then(Value::as_i64)
                    .ok_or(NativeError::Schema("error code"))?,
            ));
        }
        if status != 200 {
            return Err(NativeError::Schema("HTTP status"));
        }
        response
            .get("result")
            .cloned()
            .ok_or(NativeError::Schema("result"))
    }
}

impl RpcTransport for CookieRpcTransport {
    fn call(&mut self, method: &str, params: Value) -> NativeResult<Value> {
        let (id, request) = self.request(method, params)?;
        let (status, response) = self.exchange(&request)?;
        Self::result_for(status, &response, id)
    }

    fn read_many(&mut self, calls: &[(&str, Value)]) -> NativeResult<Vec<Value>> {
        validate_read_batch(calls)?;
        if !self.batch_reads || calls.len() == 1 {
            return calls.iter().map(|(method, params)| self.call(method, params.clone())).collect();
        }
        let requests: Vec<_> = calls.iter()
            .map(|(method, params)| self.request(method, params.clone()))
            .collect::<NativeResult<_>>()?;
        let wire = Value::Array(requests.iter().map(|(_, row)| row.clone()).collect());
        let (status, response) = self.exchange(&wire)?;
        let rows = response.as_array().ok_or(NativeError::Schema("RPC read batch response"))?;
        check_read_count(calls, rows)?;
        let expected: BTreeSet<_> = requests.iter().map(|(id, _)| *id).collect();
        let mut results = BTreeMap::new();
        for row in rows {
            let id = row.get("id").and_then(Value::as_u64)
                .ok_or(NativeError::Binding("RPC read batch id"))?;
            if !expected.contains(&id) || results.insert(id, row).is_some() {
                return Err(NativeError::Binding("RPC read batch id"));
            }
        }
        requests.iter().map(|(id, _)| {
            let row = results.get(id).ok_or(NativeError::Binding("RPC read batch id"))?;
            Self::result_for(status, row, *id)
        }).collect()
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        for index in 0..4 {
            out.push(if index > chunk.len() {
                '='
            } else {
                ALPHABET[((n >> (18 - index * 6)) & 63) as usize] as char
            });
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDomain {
    pub preimage: Vec<u8>,
    pub hash: Hash,
}
impl NativeDomain {
    pub fn new(preimage: Vec<u8>) -> NativeResult<Self> {
        if preimage.is_empty() || preimage.len() > 256 {
            return Err(NativeError::Bounds("domain"));
        }
        let mut bytes = compact_size(preimage.len() as u64);
        bytes.extend(&preimage);
        Ok(Self {
            preimage,
            hash: display_hash(sha256(&bytes)),
        })
    }
    pub fn preimage_hex(&self) -> String {
        hex::encode(&self.preimage)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProof {
    pub chain_id: Hash,
    pub anchor_id: Hash,
    pub attestation_hash: Hash,
    pub ballot: u64,
    pub block_hash: Hash,
    pub domain: Hash,
    pub data_hash: Hash,
    pub serialized: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDecision {
    pub ballot: u64,
    pub domain: Hash,
    pub block_hash: Hash,
    pub roll_hash: Hash,
    pub data_hash: Hash,
    pub threshold_weight: u64,
    pub added_weight: u64,
    pub payload: Vec<u8>,
    pub proofs: Vec<NativeProof>,
    pub serialized: Vec<u8>,
}

impl NativeDecision {
    /// Reparse all persisted bytes before checking an application proposal.
    pub fn validate_structure(&self) -> NativeResult<()> {
        let parsed = parse_decision(
            &self.serialized,
            self.ballot,
            self.domain,
            self.payload.clone(),
        )?;
        if parsed != *self {
            return Err(NativeError::Binding("persisted decision"));
        }
        Ok(())
    }
    pub fn verify_binding(&self, proposal: &Proposal) -> NativeResult<()> {
        self.validate_structure()?;
        if self.ballot != proposal.context.ballot
            || self.domain != proposal.context.domain
            || self.block_hash != proposal.context.anchor.block_hash
        {
            return Err(NativeError::Binding("proposal context"));
        }
        if self.payload
            != proposal
                .digest()
                .map_err(|_| NativeError::Binding("proposal digest"))?
        {
            return Err(NativeError::Binding("proposal payload"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeResolution {
    Unresolved { ballot: u64 },
    Decision(Box<NativeDecision>),
    UnsafeSkip { ballot: u64 },
}

/// Explicit trust receipt: native signatures and Bitcoin view come from one local
/// node, while the caller independently requires the application certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeObservation {
    pub upstream_revision: String,
    pub genesis: Hash,
    pub block_height: u64,
    pub confirmations: u64,
    pub snapshot_block_hash: Hash,
    pub snapshot_height: u64,
    pub total_weight: u64,
    pub endorsed_weight: u64,
    pub members: Vec<(Hash, u64)>,
    pub decision: NativeDecision,
    pub verification: String,
}
impl NativeObservation {
    pub fn verify_binding(&self, proposal: &Proposal) -> NativeResult<()> {
        self.decision.verify_binding(proposal)?;
        if self.upstream_revision != UPSTREAM_REVISION
            || self.genesis != parse_hash(REGTEST_GENESIS)?
            || self.genesis != proposal.context.network
            || self.block_height != proposal.context.anchor.height
            || self.confirmations == 0
            || self.snapshot_height > self.block_height
            || self.snapshot_block_hash == [0; 32]
        {
            return Err(NativeError::Binding("observation context"));
        }
        if self.verification != "local-char-node-plus-wire-and-stake-checks"
            || self.total_weight == 0
            || self.total_weight != self.decision.threshold_weight
            || self.endorsed_weight > self.total_weight
            || (self.endorsed_weight as u128) * 3 <= (self.total_weight as u128) * 2
        {
            return Err(NativeError::Quorum);
        }
        let expected: BTreeSet<_> = self.decision.proofs.iter().map(|p| p.anchor_id).collect();
        let mut actual = BTreeSet::new();
        let mut weight = 0u128;
        for (anchor, w) in &self.members {
            if *w == 0 || !actual.insert(*anchor) {
                return Err(NativeError::Quorum);
            }
            weight += *w as u128;
        }
        if actual != expected
            || weight != self.endorsed_weight as u128
            || self.decision.added_weight != self.endorsed_weight
        {
            return Err(NativeError::Quorum);
        }
        Ok(())
    }
}

pub struct NativeCharBackend<T: RpcTransport> {
    transport: T,
    domain: NativeDomain,
}
impl<T: RpcTransport> NativeCharBackend<T> {
    pub fn new(transport: T, domain_preimage: Vec<u8>) -> NativeResult<Self> {
        Ok(Self {
            transport,
            domain: NativeDomain::new(domain_preimage)?,
        })
    }
    pub fn domain(&self) -> &NativeDomain {
        &self.domain
    }
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
    pub fn into_transport(self) -> T {
        self.transport
    }
    pub fn get_domain_info(&mut self) -> NativeResult<Value> {
        self.transport
            .call("getdomaininfo", json!([self.domain.preimage_hex()]))
    }
    pub fn check_regtest(&mut self) -> NativeResult<Hash> {
        let chain = self.transport.call("getblockchaininfo", json!([]))?;
        if chain.get("chain").and_then(Value::as_str) != Some("regtest") {
            return Err(NativeError::Network);
        }
        let hash = self.transport.call("getblockhash", json!([0]))?;
        let hash = parse_hash(hash.as_str().ok_or(NativeError::Schema("genesis"))?)?;
        if hash != parse_hash(REGTEST_GENESIS)? {
            return Err(NativeError::Network);
        }
        Ok(hash)
    }
    /// Return the current canonical tip, detecting a reorg during the lookup.
    pub fn current_anchor(&mut self) -> NativeResult<BitcoinAnchor> {
        self.check_regtest()?;
        let chain = self.transport.call("getblockchaininfo", json!([]))?;
        let anchor = BitcoinAnchor {
            height: number(&chain, "blocks")?,
            block_hash: hash_field(&chain, "bestblockhash")?,
        };
        self.check_canonical_anchor(anchor)?;
        Ok(anchor)
    }
    fn check_canonical_anchor(&mut self, anchor: BitcoinAnchor) -> NativeResult<()> {
        if anchor.height > i64::MAX as u64 || anchor.block_hash == [0; 32] {
            return Err(NativeError::Bounds("anchor"));
        }
        let actual = self
            .transport
            .call("getblockhash", json!([anchor.height]))?;
        if parse_hash(
            actual
                .as_str()
                .ok_or(NativeError::Schema("canonical block"))?,
        )? != anchor.block_hash
        {
            return Err(NativeError::Binding("historical anchor reorg"));
        }
        Ok(())
    }
    /// Validate every accepted historical context before another apply or effect.
    /// Repeated heights are read once; contradictory hashes fail before RPC calls.
    pub fn check_anchors(&mut self, anchors: &[BitcoinAnchor]) -> NativeResult<()> {
        if anchors.len() > MAX_NATIVE_ANCHORS {
            return Err(NativeError::Bounds("historical anchors"));
        }
        let mut distinct = BTreeMap::new();
        for anchor in anchors {
            if distinct
                .insert(anchor.height, anchor.block_hash)
                .is_some_and(|hash| hash != anchor.block_hash)
            {
                return Err(NativeError::Binding("conflicting historical anchors"));
            }
        }
        self.check_regtest()?;
        let distinct: Vec<_> = distinct.into_iter().collect();
        for chunk in distinct.chunks(MAX_READ_BATCH) {
            if chunk.iter().any(|(height, hash)| *height > i64::MAX as u64 || *hash == [0; 32]) {
                return Err(NativeError::Bounds("anchor"));
            }
            let calls: Vec<_> = chunk.iter().map(|(height, _)| ("getblockhash", json!([height]))).collect();
            let rows = self.transport.read_many(&calls)?;
            check_read_count(&calls, &rows)?;
            for ((_, hash), actual) in chunk.iter().zip(rows) {
                if parse_hash(actual.as_str().ok_or(NativeError::Schema("canonical block"))?)? != *hash {
                    return Err(NativeError::Binding("historical anchor reorg"));
                }
            }
        }
        Ok(())
    }
    /// Check enrolled anchors and weights against the native electorate at this
    /// Bitcoin block. Application signing keys remain an operator-pinned mapping.
    pub fn verify_electorate(&mut self, electorate: &Electorate) -> NativeResult<()> {
        electorate
            .validate()
            .map_err(|_| NativeError::Binding("application electorate"))?;
        let genesis = self.check_regtest()?;
        if electorate.network() != genesis || electorate.domain() != self.domain.hash {
            return Err(NativeError::Binding("electorate network/domain"));
        }
        let anchor = electorate.anchor();
        self.check_canonical_anchor(anchor)?;
        let block = hex::encode(anchor.block_hash);
        let snapshot = self
            .transport
            .call("getcharstakesnapshotinfo", json!([block]))?;
        if !boolean(&snapshot, "active")?
            || !boolean(&snapshot, "quorum_reachable")?
            || hash_field(&snapshot, "context_blockhash")? != anchor.block_hash
            || anchor.height < number(&snapshot, "active_from_height")?
            || anchor.height >= number(&snapshot, "active_until_height")?
        {
            return Err(NativeError::Binding("electorate snapshot"));
        }
        let snapshot_hash = hash_field(&snapshot, "snapshot_blockhash")?;
        if snapshot_hash == [0; 32] || number(&snapshot, "snapshot_height")? > anchor.height {
            return Err(NativeError::Binding("snapshot context"));
        }
        let total = amount_sats(
            snapshot
                .get("total_weight")
                .ok_or(NativeError::Schema("total weight"))?,
        )?;
        if total as u128 != electorate.total_weight().map_err(|_| NativeError::Quorum)? {
            return Err(NativeError::Quorum);
        }
        for chunk in electorate.members().chunks(MAX_READ_BATCH) {
            let calls: Vec<_> = chunk.iter().map(|member| (
                "explaincharbondstake", json!([hex::encode(member.anchor), block])
            )).collect();
            let rows = self.transport.read_many(&calls)?;
            check_read_count(&calls, &rows)?;
            for (member, stake) in chunk.iter().zip(rows) {
            if hash_field(&stake, "bond_txid")? != member.anchor
                || hash_field(&stake, "context_blockhash")? != anchor.block_hash
                || hash_field(&stake, "snapshot_blockhash")? != snapshot_hash
                || !boolean(&stake, "included")?
                || boolean(&stake, "locally_ignored")?
                || amount_sats(
                    stake
                        .get("weight")
                        .ok_or(NativeError::Schema("stake weight"))?,
                )? != member.weight
            {
                return Err(NativeError::Binding("enrolled stake"));
            }
            }
        }
        self.check_canonical_anchor(anchor)
    }
    /// Explicit operator action. Published snapshot uses domain_registry.
    pub fn schedule_domain(&mut self, info: &str) -> NativeResult<bool> {
        self.check_regtest()?;
        if info.len() > 1024 {
            return Err(NativeError::Bounds("domain info"));
        }
        let result = self.transport.call(
            "domain_registry",
            json!(["schedule", self.domain.preimage_hex(), info]),
        )?;
        boolean(&result, "success")
    }
    /// Publication is provisional: upstream chooses its pending ballot internally.
    /// A later resolution with a different ballot cannot pass verify_binding.
    pub fn publish_expected(&mut self, ballot: u64, payload: Hash) -> NativeResult<bool> {
        self.check_regtest()?;
        let info = self.get_domain_info()?;
        if number(&info, "next_ballot")? != ballot {
            return Err(NativeError::BallotRace);
        }
        if !boolean(&info, "is_next_leader_mine")? {
            return Err(NativeError::Binding("leader"));
        }
        let domain = self.domain.preimage_hex();
        let result = self.transport.call(
            "addreferendumvote",
            json!([[{domain.clone():hex::encode(payload)}], "is_leader"]),
        )?;
        boolean(&result, &domain)
    }
    /// Wake one asynchronous native signing pass after a proposal has been staged.
    /// Operators use this with a long configured periodic interval. A wake can
    /// process other tracked domains too; it never authorizes application state.
    pub fn request_attestation(&mut self) -> NativeResult<()> {
        self.check_regtest()?;
        let response = self.transport.call("attestbonds", json!([true]))?;
        if response.as_array().is_none_or(|rows| !rows.is_empty()) {
            return Err(NativeError::Schema("asynchronous attestation response"));
        }
        Ok(())
    }
    pub fn resolutions(&mut self, start: u64, end: u64) -> NativeResult<Vec<NativeResolution>> {
        if end < start || end - start >= 100 || end > i64::MAX as u64 {
            return Err(NativeError::Bounds("ballot range"));
        }
        let result = self.transport.call(
            "getreferendumresolution",
            json!([self.domain.preimage_hex(), start, end, 2]),
        )?;
        parse_resolutions(&result, &self.domain, start, end)
    }
    /// Refresh native evidence immediately before applying a separately certified
    /// proposal. An absent roll yields None; unsafe legacy skip rolls halt.
    pub fn observe_decision(
        &mut self,
        proposal: &Proposal,
        min_confirmations: u64,
    ) -> NativeResult<Option<NativeObservation>> {
        if min_confirmations == 0 {
            return Err(NativeError::Bounds("confirmations"));
        }
        let genesis = self.check_regtest()?;
        if proposal.context.network != genesis || proposal.context.domain != self.domain.hash {
            return Err(NativeError::Binding("network/domain"));
        }
        let ballot = proposal.context.ballot;
        let resolution = self
            .resolutions(ballot, ballot)?
            .pop()
            .ok_or(NativeError::Schema("resolution"))?;
        let decision = match resolution {
            NativeResolution::Unresolved { .. } => return Ok(None),
            NativeResolution::UnsafeSkip { .. } => return Err(NativeError::UnsafeSkip),
            NativeResolution::Decision(d) => *d,
        };
        if decision.payload.is_empty() {
            return Err(NativeError::NullDecision);
        }
        decision.verify_binding(proposal)?;
        let block_hex = hex::encode(decision.block_hash);
        let header = self
            .transport
            .call("getblockheader", json!([block_hex, true]))?;
        let confirmations = header
            .get("confirmations")
            .and_then(Value::as_i64)
            .filter(|c| *c >= 0)
            .ok_or(NativeError::Binding("orphan anchor"))? as u64;
        let height = number(&header, "height")?;
        if confirmations < min_confirmations
            || height != proposal.context.anchor.height
            || hash_field(&header, "hash")? != decision.block_hash
        {
            return Err(NativeError::Binding("anchor maturity"));
        }
        let snapshot = self
            .transport
            .call("getcharstakesnapshotinfo", json!([block_hex]))?;
        if !boolean(&snapshot, "active")?
            || !boolean(&snapshot, "quorum_reachable")?
            || hash_field(&snapshot, "context_blockhash")? != decision.block_hash
        {
            return Err(NativeError::Binding("snapshot"));
        }
        let snapshot_hash = hash_field(&snapshot, "snapshot_blockhash")?;
        let total = amount_sats(
            snapshot
                .get("total_weight")
                .ok_or(NativeError::Schema("total weight"))?,
        )?;
        if total == 0
            || total != decision.threshold_weight
            || height < number(&snapshot, "active_from_height")?
            || height >= number(&snapshot, "active_until_height")?
        {
            return Err(NativeError::Binding("electorate denominator"));
        }
        let mut members = Vec::new();
        let mut sum = 0u128;
        for chunk in decision.proofs.chunks(MAX_READ_BATCH / 2) {
            let calls: Vec<_> = chunk.iter().flat_map(|proof| [
                ("explaincharbondstake", json!([hex::encode(proof.anchor_id), block_hex])),
                ("getattestationforbondatballot", json!([hex::encode(proof.chain_id), proof.ballot])),
            ]).collect();
            let rows = self.transport.read_many(&calls)?;
            check_read_count(&calls, &rows)?;
            let mut rows = rows.into_iter();
            for proof in chunk {
            let stake = rows.next().ok_or(NativeError::Binding("stake lookup"))?;
            if hash_field(&stake, "bond_txid")? != proof.anchor_id
                || hash_field(&stake, "context_blockhash")? != decision.block_hash
                || hash_field(&stake, "snapshot_blockhash")? != snapshot_hash
                || !boolean(&stake, "included")?
                || boolean(&stake, "locally_ignored")?
            {
                return Err(NativeError::Binding("stake membership"));
            }
            let weight = amount_sats(stake.get("weight").ok_or(NativeError::Schema("weight"))?)?;
            if weight == 0 {
                return Err(NativeError::Quorum);
            }
            let attestation = rows.next().ok_or(NativeError::Binding("attestation lookup"))?;
            if hash_field(&attestation, "char_hash")? != proof.attestation_hash
                || hash_field(&attestation, "chain_id")? != proof.chain_id
                || number(&attestation, "ballot_number")? != proof.ballot
                || hash_field(&attestation, "block_hash")? != proof.block_hash
            {
                return Err(NativeError::Binding("attestation lookup"));
            }
            let entries = attestation
                .get("entries")
                .and_then(Value::as_array)
                .ok_or(NativeError::Schema("attestation entries"))?;
            if entries.len() != 1
                || hash_field(&entries[0], "key")? != decision.domain
                || decode_hex(text_field(&entries[0], "value")?, MAX_NATIVE_PAYLOAD)?
                    != decision.payload
            {
                return Err(NativeError::Binding("attestation payload"));
            }
            sum += weight as u128;
            members.push((proof.anchor_id, weight));
            }
        }
        if sum > total as u128
            || sum * 3 <= total as u128 * 2
            || sum != decision.added_weight as u128
        {
            return Err(NativeError::Quorum);
        }
        // Re-check canonical ancestry after all membership lookups so a concurrent
        // reorg fails this observation instead of publishing a stale receipt.
        let canonical = self.transport.call("getblockhash", json!([height]))?;
        if parse_hash(
            canonical
                .as_str()
                .ok_or(NativeError::Schema("canonical block"))?,
        )? != decision.block_hash
        {
            return Err(NativeError::Binding("reorg during observation"));
        }
        let final_header = self
            .transport
            .call("getblockheader", json!([block_hex, true]))?;
        let final_confirmations = final_header
            .get("confirmations")
            .and_then(Value::as_i64)
            .filter(|value| *value >= 0)
            .ok_or(NativeError::Binding("orphan anchor"))? as u64;
        if final_confirmations < min_confirmations
            || number(&final_header, "height")? != height
            || hash_field(&final_header, "hash")? != decision.block_hash
        {
            return Err(NativeError::Binding("anchor changed during observation"));
        }
        let observed = NativeObservation {
            upstream_revision: UPSTREAM_REVISION.into(),
            genesis,
            block_height: height,
            confirmations: final_confirmations,
            snapshot_block_hash: snapshot_hash,
            snapshot_height: number(&snapshot, "snapshot_height")?,
            total_weight: total,
            endorsed_weight: sum as u64,
            members,
            decision,
            verification: "local-char-node-plus-wire-and-stake-checks".into(),
        };
        observed.verify_binding(proposal)?;
        Ok(Some(observed))
    }
}

/// Scripted RPC fixture transport. It authenticates no native node; callers of
/// generic backend APIs must treat injected transports as a trust boundary.
#[derive(Default)]
pub struct MockCharBackend {
    pub calls: Vec<(String, Value)>,
    responses: VecDeque<(String, Value, Value)>,
}
impl MockCharBackend {
    pub fn push(&mut self, method: &str, params: Value, result: Value) {
        self.responses.push_back((method.into(), params, result));
    }
    pub fn is_drained(&self) -> bool {
        self.responses.is_empty()
    }
}
impl RpcTransport for MockCharBackend {
    fn call(&mut self, method: &str, params: Value) -> NativeResult<Value> {
        self.calls.push((method.into(), params.clone()));
        let (expected_method, expected_params, result) = self
            .responses
            .pop_front()
            .ok_or(NativeError::Schema("fixture exhausted"))?;
        if expected_method != method || expected_params != params {
            return Err(NativeError::Binding("fixture call"));
        }
        Ok(result)
    }
}

pub fn parse_resolutions(
    value: &Value,
    domain: &NativeDomain,
    start: u64,
    end: u64,
) -> NativeResult<Vec<NativeResolution>> {
    if end < start || end - start >= 100 {
        return Err(NativeError::Bounds("range"));
    }
    if NativeDomain::new(domain.preimage.clone())? != *domain {
        return Err(NativeError::Binding("domain hash"));
    }
    let rows = value
        .as_array()
        .ok_or(NativeError::Schema("resolution array"))?;
    if rows.len() != (end - start + 1) as usize {
        return Err(NativeError::Binding("range length"));
    }
    let mut result = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let ballot = start + index as u64;
        if number(row, "ballot_number")? != ballot || hash_field(row, "domain_hash")? != domain.hash
        {
            return Err(NativeError::Binding("ballot/domain"));
        }
        let found = boolean(row, "found")?;
        match (found, text_field(row, "resolution_type")?) {
            (false, "unresolved")
                if row.get("decision_roll").is_none() && row.get("impossible_roll").is_none() =>
            {
                result.push(NativeResolution::Unresolved { ballot })
            }
            (true, "impossible") => result.push(NativeResolution::UnsafeSkip { ballot }),
            (true, "decision") => {
                if row.get("impossible_roll").is_some() {
                    return Err(NativeError::Schema("ambiguous roll"));
                }
                let data = row
                    .get("decision_roll")
                    .ok_or(NativeError::Schema("decision roll"))?;
                let serialized = decode_hex(text_field(data, "serialized")?, MAX_RPC_BYTES / 2)?;
                let payload = decode_hex(text_field(data, "data")?, MAX_NATIVE_PAYLOAD)?;
                let parsed = parse_decision(&serialized, ballot, domain.hash, payload)?;
                if parsed.roll_hash != hash_field(data, "roll_hash")?
                    || parsed.data_hash != hash_field(data, "data_hash")?
                {
                    return Err(NativeError::Binding("roll hash"));
                }
                let proofs = data
                    .get("proofs")
                    .and_then(Value::as_array)
                    .ok_or(NativeError::Schema("proofs at verbosity 2"))?;
                if proofs.len() != parsed.proofs.len() {
                    return Err(NativeError::Binding("proof count"));
                }
                for (raw, proof) in proofs.iter().zip(&parsed.proofs) {
                    if decode_hex(
                        raw.as_str().ok_or(NativeError::Schema("proof"))?,
                        MAX_RPC_BYTES / 2,
                    )? != proof.serialized
                    {
                        return Err(NativeError::Binding("proof bytes"));
                    }
                }
                if hash_field(data, "attestation_hash")?
                    != parsed
                        .proofs
                        .last()
                        .ok_or(NativeError::Quorum)?
                        .attestation_hash
                {
                    return Err(NativeError::Binding("attestation hash"));
                }
                result.push(NativeResolution::Decision(Box::new(parsed)));
            }
            _ => return Err(NativeError::Schema("resolution type")),
        }
    }
    Ok(result)
}

fn parse_decision(
    bytes: &[u8],
    expected_ballot: u64,
    domain: Hash,
    payload: Vec<u8>,
) -> NativeResult<NativeDecision> {
    if bytes.len() > MAX_RPC_BYTES / 2 || payload.len() > MAX_NATIVE_PAYLOAD {
        return Err(NativeError::Bounds("roll"));
    }
    let mut reader = WireReader::new(bytes);
    let data_hash = display_hash(reader.hash()?);
    let block_hash = display_hash(reader.hash()?);
    if data_hash != payload_hash(&payload) {
        return Err(NativeError::Binding("payload leaf hash"));
    }
    let count = reader.compact()?;
    if count == 0 || count > MAX_NATIVE_PROOFS as u64 {
        return Err(NativeError::Bounds("proof count"));
    }
    let mut proofs = Vec::with_capacity(count as usize);
    let mut anchors = BTreeSet::new();
    let mut previous = [0u8; 32];
    for _ in 0..count {
        let proof = parse_proof(&mut reader)?;
        let hash_order = display_hash(proof.attestation_hash);
        if hash_order <= previous || !anchors.insert(proof.anchor_id) {
            return Err(NativeError::Binding("unique sorted anchors"));
        }
        previous = hash_order;
        if proof.domain != domain
            || proof.data_hash != data_hash
            || proof.ballot != expected_ballot
            || proof.block_hash != block_hash
        {
            return Err(NativeError::Binding("proof context"));
        }
        proofs.push(proof);
    }
    let threshold_weight = reader.compact()?;
    let added_weight = reader.compact()?;
    let ballot = reader.compact()?;
    if reader.remaining() != 0 || ballot != expected_ballot {
        return Err(NativeError::Binding("roll suffix/ballot"));
    }
    if threshold_weight == 0
        || added_weight > threshold_weight
        || (added_weight as u128) * 3 <= (threshold_weight as u128) * 2
    {
        return Err(NativeError::Quorum);
    }
    Ok(NativeDecision {
        ballot,
        domain,
        block_hash,
        roll_hash: display_hash(sha256(bytes)),
        data_hash,
        threshold_weight,
        added_weight,
        payload,
        proofs,
        serialized: bytes.to_vec(),
    })
}

fn parse_proof(reader: &mut WireReader<'_>) -> NativeResult<NativeProof> {
    let start = reader.at;
    let chain_raw = reader.hash()?;
    let prev_raw = reader.hash()?;
    let ballot = reader.compact()?;
    let headers_start = reader.at;
    let count = reader.compact()?;
    if count == 0 || count > MAX_HEADERS as u64 {
        return Err(NativeError::Bounds("headers"));
    }
    let header_raw = reader.take(
        (count as usize)
            .checked_mul(80)
            .ok_or(NativeError::Bounds("headers"))?,
    )?;
    for pair in header_raw.as_chunks::<80>().0.windows(2) {
        if pair[0][4..36] != sha256(&sha256(&pair[1])) {
            return Err(NativeError::Binding("header linkage"));
        }
    }
    let block_raw = sha256(&sha256(&header_raw[..80]));
    let headers_encoded = &reader.bytes[headers_start..reader.at];
    let domain_raw = reader.hash()?;
    let data_raw = reader.hash()?;
    let genesis_start = reader.at;
    let anchor_raw = reader.hash()?;
    let genesis_domain = reader.hash()?;
    let genesis_ballot = reader.compact()?;
    if genesis_domain != domain_raw || genesis_ballot > ballot || anchor_raw == [0; 32] {
        return Err(NativeError::Binding("genesis binding"));
    }
    if chain_raw != chain_id_raw(anchor_raw, domain_raw) {
        return Err(NativeError::Binding("chain namespace"));
    }
    let genesis_hash = sha256(&reader.bytes[genesis_start..reader.at]);
    let signature_start = reader.at;
    reader.take(32)?;
    let nonce_bytes = reader.compact()?;
    if nonce_bytes == 0 || nonce_bytes > MAX_NATIVE_PAYLOAD as u64 {
        return Err(NativeError::Bounds("PureSign proof"));
    }
    reader.take(nonce_bytes as usize)?;
    reader.take(32)?;
    let mut body = Vec::new();
    body.extend(chain_raw);
    body.extend(prev_raw);
    body.extend(compact_size(ballot));
    body.extend(block_raw);
    body.extend(headers_encoded);
    body.extend(data_raw);
    body.extend(genesis_hash);
    let mut canonical = sha256(&body).to_vec();
    canonical.extend(&reader.bytes[signature_start..reader.at]);
    Ok(NativeProof {
        chain_id: display_hash(chain_raw),
        anchor_id: display_hash(anchor_raw),
        attestation_hash: display_hash(sha256(&canonical)),
        ballot,
        block_hash: display_hash(block_raw),
        domain: display_hash(domain_raw),
        data_hash: display_hash(data_raw),
        serialized: reader.bytes[start..reader.at].to_vec(),
    })
}

struct WireReader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }
    fn take(&mut self, n: usize) -> NativeResult<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(NativeError::Bounds("wire length"))?;
        let bytes = self
            .bytes
            .get(self.at..end)
            .ok_or(NativeError::Schema("truncated wire"))?;
        self.at = end;
        Ok(bytes)
    }
    fn hash(&mut self) -> NativeResult<Hash> {
        Ok(self.take(32)?.try_into().expect("fixed length"))
    }
    fn compact(&mut self) -> NativeResult<u64> {
        let prefix = self.take(1)?[0];
        let n = match prefix {
            0..=252 => prefix as u64,
            253 => u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
            254 => u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64,
            _ => u64::from_le_bytes(self.take(8)?.try_into().unwrap()),
        };
        if (prefix == 253 && n < 253)
            || (prefix == 254 && n <= u16::MAX as u64)
            || (prefix == 255 && n <= u32::MAX as u64)
        {
            return Err(NativeError::Schema("noncanonical CompactSize"));
        }
        Ok(n)
    }
}
fn compact_size(n: u64) -> Vec<u8> {
    let mut b = Vec::new();
    match n {
        0..=252 => b.push(n as u8),
        253..=65535 => {
            b.push(253);
            b.extend((n as u16).to_le_bytes());
        }
        65536..=4294967295 => {
            b.push(254);
            b.extend((n as u32).to_le_bytes());
        }
        _ => {
            b.push(255);
            b.extend(n.to_le_bytes());
        }
    }
    b
}
fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn display_hash(mut raw: Hash) -> Hash {
    raw.reverse();
    raw
}
fn chain_id_raw(anchor: Hash, domain: Hash) -> Hash {
    // Published snapshot's Char::TaggedHash(const char*) invokes Serialize(bool)
    // through HashWriter, encoding the non-null pointer as 0x01. This is an exact
    // compatibility rule for UPSTREAM_REVISION; see upstream/tag_probe.cpp.
    let mut body = sha256(&[1]).to_vec();
    body.extend(anchor);
    body.extend(domain);
    sha256(&body)
}
pub fn payload_hash(payload: &[u8]) -> Hash {
    let mut leaf = vec![0];
    leaf.extend(compact_size(payload.len() as u64));
    leaf.extend(payload);
    let mut encoded = compact_size(leaf.len() as u64);
    encoded.extend(leaf);
    let tag = sha256(b"CHAR/raw-data");
    let mut bytes = tag.to_vec();
    bytes.extend(tag);
    bytes.extend(encoded);
    display_hash(sha256(&bytes))
}
fn text_field<'a>(v: &'a Value, k: &str) -> NativeResult<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or(NativeError::Schema("string field"))
}
fn number(v: &Value, k: &str) -> NativeResult<u64> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or(NativeError::Schema("integer field"))
}
fn boolean(v: &Value, k: &str) -> NativeResult<bool> {
    v.get(k)
        .and_then(Value::as_bool)
        .ok_or(NativeError::Schema("boolean field"))
}
fn hash_field(v: &Value, k: &str) -> NativeResult<Hash> {
    parse_hash(text_field(v, k)?)
}
pub fn parse_hash(s: &str) -> NativeResult<Hash> {
    decode_hex(s, 32)?
        .try_into()
        .map_err(|_| NativeError::Schema("hash length"))
}
fn decode_hex(s: &str, max: usize) -> NativeResult<Vec<u8>> {
    if s.len() > max * 2 || !s.len().is_multiple_of(2) {
        return Err(NativeError::Bounds("hex"));
    }
    hex::decode(s).map_err(|_| NativeError::Schema("hex"))
}

/// Bitcoin amounts arrive as decimal JSON numbers. Parse decimal digits exactly;
/// scientific notation and sub-satoshi precision are rejected.
pub fn amount_sats(value: &Value) -> NativeResult<u64> {
    let raw = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return Err(NativeError::Schema("amount")),
    };
    let (whole, fraction) = raw.split_once('.').unwrap_or((&raw, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 8
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(NativeError::Schema("decimal amount"));
    }
    let w = whole
        .parse::<u64>()
        .map_err(|_| NativeError::Bounds("amount"))?;
    let f = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse::<u64>()
            .map_err(|_| NativeError::Bounds("amount"))?
    };
    w.checked_mul(100_000_000)
        .and_then(|n| n.checked_add(f * 10u64.pow(8 - fraction.len() as u32)))
        .ok_or(NativeError::Bounds("amount"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_credentials_encoding() {
        for (bytes, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("__cookie__:x", "X19jb29raWVfXzp4"),
        ] {
            assert_eq!(base64(bytes.as_bytes()), expected);
        }
        assert!(matches!(
            CookieRpcTransport::new(
                "8.8.8.8:8332".parse().unwrap(),
                "cookie",
                Duration::from_secs(1)
            ),
            Err(NativeError::Loopback)
        ));
    }
    #[test]
    fn strict_decimal_amounts() {
        assert_eq!(amount_sats(&json!("0.00000001")).unwrap(), 1);
        assert_eq!(
            amount_sats(&serde_json::from_str::<Value>("0.00000001").unwrap()).unwrap(),
            1
        );
        assert_eq!(
            amount_sats(&serde_json::from_str::<Value>("20999999.99999999").unwrap()).unwrap(),
            2_099_999_999_999_999
        );
        assert_eq!(amount_sats(&json!("12.12345678")).unwrap(), 1_212_345_678);
        for raw in ["1e-8", "0.000000001", "-1", ".2", "18446744073709551615"] {
            assert!(amount_sats(&json!(raw)).is_err());
        }
    }
    #[test]
    fn compact_canonical_and_bounded() {
        for n in [0, 252, 253, 65535, 65536, u32::MAX as u64, u64::MAX] {
            assert_eq!(WireReader::new(&compact_size(n)).compact().unwrap(), n);
        }
        for bad in [
            &[253, 1, 0][..],
            &[254, 255, 0, 0, 0],
            &[255, 255, 255, 255, 0, 0, 0, 0, 0],
            &[254, 1],
        ] {
            assert!(WireReader::new(bad).compact().is_err());
        }
    }
    #[test]
    fn range_gap_and_legacy_skip() {
        let d = NativeDomain::new(b"shz-test".to_vec()).unwrap();
        let row = json!({"domain_hash":hex::encode(d.hash),"ballot_number":0,"found":false,"resolution_type":"unresolved"});
        assert_eq!(
            parse_resolutions(&json!([row.clone()]), &d, 0, 0).unwrap(),
            vec![NativeResolution::Unresolved { ballot: 0 }]
        );
        assert!(parse_resolutions(&json!([row.clone()]), &d, 0, 1).is_err());
        assert!(parse_resolutions(&json!([row]), &d, 1, 1).is_err());
        assert_eq!(parse_resolutions(&json!([{"domain_hash":hex::encode(d.hash),"ballot_number":0,"found":true,"resolution_type":"impossible"}]),&d,0,0).unwrap(),vec![NativeResolution::UnsafeSkip{ballot:0}]);
    }
    #[test]
    fn rpc_params_use_preimage_and_exact_version() {
        let mut fixture = MockCharBackend::default();
        fixture.push("getreferendumresolution",json!(["01",0,0,2]),json!([{"domain_hash":hex::encode(NativeDomain::new(vec![1]).unwrap().hash),"ballot_number":0,"found":false,"resolution_type":"unresolved"}]));
        let mut backend = NativeCharBackend::new(fixture, vec![1]).unwrap();
        backend.resolutions(0, 0).unwrap();
        assert!(backend.into_transport().is_drained());
    }

    #[test]
    fn explicit_attestation_wakeup_is_async_and_regtest_bound() {
        let mut fixture = MockCharBackend::default();
        fixture.push("getblockchaininfo", json!([]), json!({"chain":"regtest"}));
        fixture.push("getblockhash", json!([0]), json!(REGTEST_GENESIS));
        fixture.push("attestbonds", json!([true]), json!([]));
        let mut backend = NativeCharBackend::new(fixture, vec![1]).unwrap();
        backend.request_attestation().unwrap();
        assert!(backend.into_transport().is_drained());
        let mut fixture = MockCharBackend::default();
        fixture.push("getblockchaininfo", json!([]), json!({"chain":"main"}));
        let mut backend = NativeCharBackend::new(fixture, vec![1]).unwrap();
        assert!(matches!(
            backend.request_attestation(),
            Err(NativeError::Network)
        ));
        assert_eq!(backend.transport_mut().calls.len(), 1);
    }

    // These bytes exercise the parser only. The one-byte nonce proof and scalar
    // placeholders are deliberately unsigned; actual PureSign comes from the
    // source-pinned native qualification fixture.
    fn synthetic(total: u64, added: u64, anchors: &[u8]) -> (NativeDomain, Proposal, Value) {
        use crate::{Command, CommandBatch, JournalCheckpoint, ProposalContext, ZERO};
        let domain = NativeDomain::new(b"native-wire-test".to_vec()).unwrap();
        let header = [0u8; 80];
        let block = display_hash(sha256(&sha256(&header)));
        let batch = CommandBatch::new(vec![Command {
            kind: 1,
            logical_time_us: 5,
            payload: vec![1],
        }])
        .unwrap();
        let proposal = Proposal::new(
            ProposalContext {
                network: parse_hash(REGTEST_GENESIS).unwrap(),
                venue: [3; 32],
                domain: domain.hash,
                ballot: 7,
                snapshot: [4; 32],
                anchor: BitcoinAnchor {
                    height: 100,
                    block_hash: block,
                },
                parent: ZERO,
                config: [5; 32],
                execution_policy: [6; 32],
                tariff: [7; 32],
            },
            &batch,
            (1, 10),
            [8; 32],
            [9; 32],
            JournalCheckpoint {
                records: 1,
                digest: [8; 32],
            },
            JournalCheckpoint {
                records: 2,
                digest: [9; 32],
            },
        )
        .unwrap();
        let payload = proposal.digest().unwrap();
        let data_hash = payload_hash(&payload);
        let mut proofs = Vec::new();
        for (index, anchor) in anchors.iter().enumerate() {
            let anchor = [*anchor; 32];
            let domain_raw = display_hash(domain.hash);
            let mut raw = chain_id_raw(anchor, domain_raw).to_vec();
            raw.extend([9; 32]);
            raw.push(7);
            raw.push(1);
            raw.extend(header);
            raw.extend(domain_raw);
            raw.extend(display_hash(data_hash));
            raw.extend(anchor);
            raw.extend(domain_raw);
            raw.push(0);
            raw.extend([40 + index as u8; 32]);
            raw.push(1);
            raw.push(7);
            raw.extend([90 + index as u8; 32]);
            let proof = parse_proof(&mut WireReader::new(&raw)).unwrap();
            proofs.push(proof);
        }
        proofs.sort_by_key(|proof| display_hash(proof.attestation_hash));
        let mut wire = display_hash(data_hash).to_vec();
        wire.extend(display_hash(block));
        wire.extend(compact_size(proofs.len() as u64));
        for proof in &proofs {
            wire.extend(&proof.serialized);
        }
        wire.extend(compact_size(total));
        wire.extend(compact_size(added));
        wire.push(7);
        let row = json!([{"domain_hash":hex::encode(domain.hash),"ballot_number":7,"found":true,"resolution_type":"decision","decision_roll":{
            "roll_hash":hex::encode(display_hash(sha256(&wire))),"data_hash":hex::encode(data_hash),"serialized":hex::encode(wire),"data":hex::encode(payload),"attestation_hash":hex::encode(proofs.last().unwrap().attestation_hash),"proofs":proofs.iter().map(|p|hex::encode(&p.serialized)).collect::<Vec<_>>()}}]);
        (domain, proposal, row)
    }
    fn scripted_observation(
        domain: &NativeDomain,
        proposal: &Proposal,
        row: Value,
    ) -> MockCharBackend {
        let decision = match parse_resolutions(&row, domain, 7, 7)
            .unwrap()
            .pop()
            .unwrap()
        {
            NativeResolution::Decision(value) => value,
            _ => unreachable!(),
        };
        let mut rpc = MockCharBackend::default();
        let block = hex::encode(decision.block_hash);
        let snapshot = hex::encode([21; 32]);
        rpc.push("getblockchaininfo", json!([]), json!({"chain":"regtest"}));
        rpc.push("getblockhash", json!([0]), json!(REGTEST_GENESIS));
        rpc.push(
            "getreferendumresolution",
            json!([domain.preimage_hex(), 7, 7, 2]),
            row,
        );
        rpc.push(
            "getblockheader",
            json!([block, true]),
            json!({"hash":block,"height":proposal.context.anchor.height,"confirmations":7}),
        );
        rpc.push("getcharstakesnapshotinfo",json!([block]),json!({"context_blockhash":block,"active":true,"quorum_reachable":true,"snapshot_blockhash":snapshot,"snapshot_height":90,"active_from_height":90,"active_until_height":108,"total_weight":"0.00000050"}));
        for proof in decision.proofs {
            rpc.push("explaincharbondstake",json!([hex::encode(proof.anchor_id),block]),json!({"bond_txid":hex::encode(proof.anchor_id),"context_blockhash":block,"snapshot_blockhash":snapshot,"included":true,"locally_ignored":false,"weight":"0.00000010"}));
            rpc.push("getattestationforbondatballot",json!([hex::encode(proof.chain_id),7]),json!({"char_hash":hex::encode(proof.attestation_hash),"chain_id":hex::encode(proof.chain_id),"ballot_number":7,"block_hash":block,"entries":[{"key":hex::encode(domain.hash),"value":hex::encode(proposal.digest().unwrap())}]}));
        }
        rpc.push("getblockhash", json!([100]), json!(block));
        rpc.push(
            "getblockheader",
            json!([block, true]),
            json!({"hash":block,"height":100,"confirmations":7}),
        );
        rpc
    }
    #[test]
    fn synthetic_wire_context_and_metadata_tampering() {
        let (domain, proposal, row) = synthetic(50, 40, &[1, 2, 3, 4]);
        let decision = match parse_resolutions(&row, &domain, 7, 7)
            .unwrap()
            .pop()
            .unwrap()
        {
            NativeResolution::Decision(d) => d,
            _ => unreachable!(),
        };
        decision.verify_binding(&proposal).unwrap();
        let mut altered = proposal;
        altered.context.ballot = 8;
        assert!(decision.verify_binding(&altered).is_err());
        for field in [
            "roll_hash",
            "data_hash",
            "attestation_hash",
            "data",
            "serialized",
        ] {
            let mut corrupt = row.clone();
            corrupt[0]["decision_roll"][field] = json!(hex::encode([255; 32]));
            assert!(
                parse_resolutions(&corrupt, &domain, 7, 7).is_err(),
                "field {field}"
            );
        }
        let mut corrupt = row;
        corrupt[0]["decision_roll"]["proofs"][0] = json!("00");
        assert!(parse_resolutions(&corrupt, &domain, 7, 7).is_err());
        let mut corrupt = decision;
        corrupt.proofs[0].anchor_id = [44; 32];
        assert!(corrupt.validate_structure().is_err());
    }
    #[test]
    fn synthetic_duplicate_anchor_and_equal_two_thirds_rejected() {
        let (domain, _, row) = synthetic(50, 40, &[1, 2, 3, 1]);
        assert!(parse_resolutions(&row, &domain, 7, 7).is_err());
        let (domain, _, row) = synthetic(6, 4, &[1, 2, 3, 4]);
        assert!(matches!(
            parse_resolutions(&row, &domain, 7, 7),
            Err(NativeError::Quorum)
        ));
        let (domain, _, row) = synthetic(u64::MAX, u64::MAX, &[1, 2, 3, 4]);
        assert!(parse_resolutions(&row, &domain, 7, 7).is_ok());
    }
    #[test]
    fn scripted_native_observation_checks_stake_attestation_and_reorg() {
        let (domain, proposal, row) = synthetic(50, 40, &[1, 2, 3, 4]);
        let rpc = scripted_observation(&domain, &proposal, row.clone());
        let mut backend = NativeCharBackend::new(rpc, domain.preimage.clone()).unwrap();
        let observed = backend.observe_decision(&proposal, 2).unwrap().unwrap();
        observed.verify_binding(&proposal).unwrap();
        assert!(backend.into_transport().is_drained());
        let mut persisted = observed;
        persisted.genesis = [99; 32];
        assert!(persisted.verify_binding(&proposal).is_err());
        for mutation in 0..4 {
            let mut rpc = scripted_observation(&domain, &proposal, row.clone());
            match mutation {
                0 => {
                    rpc.responses
                        .iter_mut()
                        .find(|(m, _, _)| m == "explaincharbondstake")
                        .unwrap()
                        .2["included"] = json!(false)
                }
                1 => {
                    rpc.responses
                        .iter_mut()
                        .find(|(m, _, _)| m == "getattestationforbondatballot")
                        .unwrap()
                        .2["char_hash"] = json!(hex::encode([99; 32]))
                }
                2 => {
                    rpc.responses
                        .iter_mut()
                        .find(|(m, p, _)| m == "getblockhash" && p == &json!([100]))
                        .unwrap()
                        .2 = json!(hex::encode([99; 32]))
                }
                _ => {
                    rpc.responses
                        .iter_mut()
                        .find(|(m, _, _)| m == "getcharstakesnapshotinfo")
                        .unwrap()
                        .2["total_weight"] = json!("0.00000051")
                }
            }
            assert!(NativeCharBackend::new(rpc, domain.preimage.clone())
                .unwrap()
                .observe_decision(&proposal, 2)
                .is_err());
        }
    }
    #[test]
    fn anchor_conflict_halts_before_rpc_and_duplicates_are_coalesced() {
        let mut backend = NativeCharBackend::new(MockCharBackend::default(), vec![1]).unwrap();
        let anchor = BitcoinAnchor {
            height: 100,
            block_hash: [4; 32],
        };
        assert!(backend
            .check_anchors(&[
                anchor,
                BitcoinAnchor {
                    height: 100,
                    block_hash: [5; 32]
                }
            ])
            .is_err());
        assert!(backend.transport_mut().calls.is_empty());
        backend
            .transport_mut()
            .push("getblockchaininfo", json!([]), json!({"chain":"regtest"}));
        backend
            .transport_mut()
            .push("getblockhash", json!([0]), json!(REGTEST_GENESIS));
        backend
            .transport_mut()
            .push("getblockhash", json!([100]), json!(hex::encode([4; 32])));
        backend.check_anchors(&[anchor, anchor]).unwrap();
        assert!(backend.into_transport().is_drained());
    }
    #[test]
    fn loopback_http_ids_and_redacted_errors() {
        use std::{
            net::TcpListener,
            sync::atomic::{AtomicU64, Ordering},
            thread,
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for (response, expected) in [
            (json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}), "ok"),
            (json!({"jsonrpc":"2.0","id":2,"result":true}), "RPC id"),
            (
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"sensitive-server-string"}}),
                "code -32601",
            ),
        ] {
            let cookie = std::env::temp_dir().join(format!(
                "shz-char-cookie-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::write(&cookie, "__cookie__:private-test-value").unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let worker = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut content_length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["method"], "getblockchaininfo");
                let body = serde_json::to_vec(&response).unwrap();
                let mut stream = reader.into_inner();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            });
            let result = CookieRpcTransport::new(address, &cookie, Duration::from_secs(3))
                .unwrap()
                .call("getblockchaininfo", json!([]));
            if expected == "ok" {
                assert_eq!(result.unwrap(), json!({"ok":true}));
            } else {
                let message = result.unwrap_err().to_string();
                assert!(message.contains(expected));
                assert!(!message.contains("sensitive-server-string"));
                assert!(!message.contains("private-test-value"));
            }
            worker.join().unwrap();
            fs::remove_file(cookie).unwrap();
        }
    }

    #[test]
    fn rpc_read_batch_is_bounded_and_rejects_mutations_before_io() {
        let mut rpc = MockCharBackend::default();
        assert!(rpc.read_many(&[]).is_err());
        let calls = vec![("getblockhash", json!([0])); MAX_READ_BATCH + 1];
        assert!(rpc.read_many(&calls).is_err());
        assert!(rpc.read_many(&[
            ("getblockhash", json!([0])),
            ("attestbonds", json!([true])),
        ]).is_err());
        assert!(rpc.read_many(&[("getblockhash", json!({}))]).is_err());
        assert!(rpc.calls.is_empty());
    }

    #[test]
    fn read_batch_http_preserves_request_order_and_fails_closed() {
        use std::{net::TcpListener, thread};
        for (case, response) in [
            (0, json!([{"id":2,"result":"second"},{"id":1,"result":"first"}])),
            (1, json!([{"id":1,"result":"first"},{"id":1,"result":"second"}])),
            (2, json!([{"id":1,"result":"first"}])),
            (3, json!([{"id":1,"result":"first"},{"id":3,"result":"second"}])),
            (4, json!([{"id":1,"result":"first"},{"id":2,"error":{"code":-8,"message":"redacted-secret"}}])),
            (5, json!({"id":1,"result":"first"})),
            (6, json!([{"id":1,"result":"first"},{"id":2}])),
        ] {
            let cookie = std::env::temp_dir().join(format!(
                "shz-char-batch-cookie-{}-{case}", std::process::id()
            ));
            fs::write(&cookie, "__cookie__:private-test-value").unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let worker = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut length = None;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" { break; }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.unwrap()];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request, json!([
                    {"jsonrpc":"2.0","id":1,"method":"getblockhash","params":[0]},
                    {"jsonrpc":"2.0","id":2,"method":"getblockhash","params":[100]}
                ]));
                let body = serde_json::to_vec(&response).unwrap();
                let mut stream = reader.into_inner();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
                stream.write_all(&body).unwrap();
            });
            let mut rpc = CookieRpcTransport::new(address, &cookie, Duration::from_secs(3))
                .unwrap().with_read_batching(true);
            let result = rpc.read_many(&[("getblockhash", json!([0])), ("getblockhash", json!([100]))]);
            if case == 0 {
                assert_eq!(result.unwrap(), vec![json!("first"), json!("second")]);
            } else {
                let err = result.unwrap_err().to_string();
                assert!(!err.contains("redacted-secret"));
                assert!(!err.contains("private-test-value"));
            }
            worker.join().unwrap();
            fs::remove_file(cookie).unwrap();
        }
    }
}
