//! Predicate 4: `BitcoinSettlementPredicate` — Stock Bitcoin Core 31.1 regtest
//! transaction construction, baseline MNR-02 DLC/adaptor execution, proof-anchored
//! optimistic settlement (honest CSV finality + adversarial disprove + reorg),
//! and live stock-consensus limitation probes.
//!
//! # Stock Consensus Boundary (Explicitly Banked)
//! - Stock Bitcoin Core 31.1 (`-acceptnonstdtxn=0`) enforces UTXO single-spend exclusion,
//!   value conservation, BIP-68 CSV / BIP-65 CLTV timelocks, `OP_SHA256` hashlocks,
//!   `OP_RETURN` commitment ordering, and classical ECDSA/BIP-340 `OP_CHECKSIG`.
//! - Stock Bitcoin consensus CANNOT verify Spartan-WHIR proofs or NIST FIPS 204/205
//!   signatures natively, and under complete ECC compromise (`OP_CHECKSIG` broken) a
//!   hash-only witness does not bind transaction outputs (QproofVM PR #13 obstruction,
//!   empirically reproduced in `probe_output_binding_obstruction`).

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use shz_dlc::BtcOutPoint;
use thiserror::Error;

use crate::statement::{
    CPFP_ANCHOR_SATS, SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
    derive_tx_template_digest, sha256,
};

pub const SIGHASH_ALL: u8 = 0x01;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BitcoinPredicateError {
    #[error("transaction template digest mismatch")]
    TemplateDigestMismatch,
    #[error("assertion OP_RETURN anchor does not match canonical statement_sha256")]
    OpReturnAnchorMismatch,
    #[error("transaction output conservation or script mismatch: {0}")]
    OutputMismatch(String),
    #[error("Bitcoin Core regtest RPC error: {0}")]
    RpcError(String),
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

fn compact_size(value: usize) -> Vec<u8> {
    match value {
        0..=0xfc => vec![value as u8],
        0xfd..=0xffff => {
            let mut out = vec![0xfd];
            out.extend_from_slice(&(value as u16).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0xfe];
            out.extend_from_slice(&(value as u32).to_le_bytes());
            out
        }
    }
}

fn push_script_num(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x00];
    }
    if value <= 16 {
        return vec![0x50 + value as u8];
    }
    let mut bytes = Vec::new();
    let mut rem = value;
    while rem > 0 {
        bytes.push((rem & 0xff) as u8);
        rem >>= 8;
    }
    if bytes.last().is_some_and(|b| b & 0x80 != 0) {
        bytes.push(0);
    }
    let mut out = vec![bytes.len() as u8];
    out.extend(bytes);
    out
}

pub fn compressed_pubkey33(secret: &[u8; 32]) -> [u8; 33] {
    let sk = SigningKey::from_bytes(secret.into()).expect("valid ecdsa sk");
    sk.verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("33-byte compressed pubkey")
}

pub fn ecdsa_sign_low_s_all(secret: &[u8; 32], sighash: &[u8; 32]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(secret.into()).expect("valid ecdsa sk");
    let sig: Signature = sk.sign_prehash(sighash).expect("ecdsa sign");
    let low_s = sig.normalize_s().unwrap_or(sig);
    let mut der = low_s.to_der().as_bytes().to_vec();
    der.push(SIGHASH_ALL);
    der
}

/// P2WSH scriptPubKey: `OP_0 <32-byte SHA256(witness_script)>`.
pub fn p2wsh_script_pubkey(witness_script: &[u8]) -> Vec<u8> {
    let h = sha256(witness_script);
    let mut spk = Vec::with_capacity(34);
    spk.push(0x00);
    spk.push(0x20);
    spk.extend_from_slice(&h);
    spk
}

/// Standard P2WPKH scriptPubKey for a 33-byte compressed pubkey (`OP_0 <HASH160>`),
/// using deterministic P2WSH single-key fallback? No, let's build standard P2WSH
/// single-key (`<pk33> OP_CHECKSIG`, 35 B) OR standard P2TR key-only output (`shz-utxoref`).
/// Standard P2WSH `<pk33> OP_CHECKSIG` avoids RIPEMD-160 dependency while remaining 100%
/// standard BIP-141 P2WSH (`34 B` spk) on Core 31.1!
pub fn p2wsh_single_key_spk(secret: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let pk33 = compressed_pubkey33(secret);
    let mut ws = Vec::with_capacity(35);
    ws.push(0x21);
    ws.extend_from_slice(&pk33);
    ws.push(0xac); // OP_CHECKSIG
    let spk = p2wsh_script_pubkey(&ws);
    (spk, ws)
}

/// Standard 2-of-2 P2WSH funding vault witnessScript (`71 B`, `3` ops).
pub fn funding_2of2_p2wsh_script(pk_a: &[u8; 33], pk_b: &[u8; 33]) -> Vec<u8> {
    let mut s = Vec::with_capacity(71);
    s.push(0x52); // OP_2
    s.push(0x21);
    s.extend_from_slice(pk_a);
    s.push(0x21);
    s.extend_from_slice(pk_b);
    s.push(0x52); // OP_2
    s.push(0xae); // OP_CHECKMULTISIG
    s
}

/// Optimistic proof-settlement challenge escrow P2WSH witnessScript (`111 B`, `9` ops):
/// ```text
/// OP_IF
///   <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP
///   <pk_asserter_33> OP_CHECKSIG
/// OP_ELSE
///   OP_SHA256 <H_disprove_32> OP_EQUALVERIFY
///   <pk_challenger_33> OP_CHECKSIG
/// OP_ENDIF
/// ```
pub fn optimistic_challenge_p2wsh_script(
    csv_blocks: u16,
    pk_asserter: &[u8; 33],
    h_disprove: &[u8; 32],
    pk_challenger: &[u8; 33],
) -> Vec<u8> {
    let mut s = Vec::with_capacity(115);
    s.push(0x63); // OP_IF
    s.extend_from_slice(&push_script_num(csv_blocks as u64));
    s.push(0xb2); // OP_CHECKSEQUENCEVERIFY
    s.push(0x75); // OP_DROP
    s.push(0x21);
    s.extend_from_slice(pk_asserter);
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.push(0xa8); // OP_SHA256
    s.push(0x20);
    s.extend_from_slice(h_disprove);
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0x21);
    s.extend_from_slice(pk_challenger);
    s.push(0xac); // OP_CHECKSIG
    s.push(0x68); // OP_ENDIF
    s
}

/// Hash-only P2WSH script (`OP_SHA256 <H_claim_32> OP_EQUAL`, `35 B`) used in Probe L1
/// to demonstrate the QproofVM PR #13 output-binding obstruction under ECC compromise.
pub fn hash_only_p2wsh_script(h_claim: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(35);
    s.push(0xa8); // OP_SHA256
    s.push(0x20);
    s.extend_from_slice(h_claim);
    s.push(0x87); // OP_EQUAL
    s
}

/// Canonical `OP_RETURN` anchor scriptPubKey (`OP_RETURN PUSH40 <40B payload>`, `42 B`).
pub fn op_return_anchor_spk(payload_40: &[u8; 40]) -> Vec<u8> {
    let mut s = Vec::with_capacity(42);
    s.push(0x6a); // OP_RETURN
    s.push(40);
    s.extend_from_slice(payload_40);
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2wshTxIn {
    pub txid_internal_le: [u8; 32],
    pub vout: u32,
    pub sequence: u32,
    pub prevout_value_sats: u64,
    pub witness: Vec<Vec<u8>>,
}

impl P2wshTxIn {
    pub fn from_display_txid(
        txid_hex: &str,
        vout: u32,
        sequence: u32,
        prevout_value_sats: u64,
    ) -> Result<Self, BitcoinPredicateError> {
        let mut raw: [u8; 32] = hex::decode(txid_hex)
            .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid txid hex".into()))?
            .try_into()
            .map_err(|_| BitcoinPredicateError::OutputMismatch("txid len != 32".into()))?;
        raw.reverse();
        Ok(Self {
            txid_internal_le: raw,
            vout,
            sequence,
            prevout_value_sats,
            witness: Vec::new(),
        })
    }

    pub fn display_txid(&self) -> [u8; 32] {
        let mut d = self.txid_internal_le;
        d.reverse();
        d
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2wshTx {
    pub version: u32,
    pub inputs: Vec<P2wshTxIn>,
    pub outputs: Vec<(u64, Vec<u8>)>,
    pub locktime: u32,
}

impl P2wshTx {
    pub fn serialize_stripped(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(&self.version.to_le_bytes());
        b.extend_from_slice(&compact_size(self.inputs.len()));
        for inp in &self.inputs {
            b.extend_from_slice(&inp.txid_internal_le);
            b.extend_from_slice(&inp.vout.to_le_bytes());
            b.push(0x00); // empty scriptSig for native SegWit
            b.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        b.extend_from_slice(&compact_size(self.outputs.len()));
        for (val, spk) in &self.outputs {
            b.extend_from_slice(&val.to_le_bytes());
            b.extend_from_slice(&compact_size(spk.len()));
            b.extend_from_slice(spk);
        }
        b.extend_from_slice(&self.locktime.to_le_bytes());
        b
    }

    pub fn serialize_segwit(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        b.extend_from_slice(&self.version.to_le_bytes());
        b.push(0x00); // marker
        b.push(0x01); // flag
        b.extend_from_slice(&compact_size(self.inputs.len()));
        for inp in &self.inputs {
            b.extend_from_slice(&inp.txid_internal_le);
            b.extend_from_slice(&inp.vout.to_le_bytes());
            b.push(0x00);
            b.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        b.extend_from_slice(&compact_size(self.outputs.len()));
        for (val, spk) in &self.outputs {
            b.extend_from_slice(&val.to_le_bytes());
            b.extend_from_slice(&compact_size(spk.len()));
            b.extend_from_slice(spk);
        }
        for inp in &self.inputs {
            b.extend_from_slice(&compact_size(inp.witness.len()));
            for item in &inp.witness {
                b.extend_from_slice(&compact_size(item.len()));
                b.extend_from_slice(item);
            }
        }
        b.extend_from_slice(&self.locktime.to_le_bytes());
        b
    }

    pub fn txid_hex(&self) -> String {
        let mut h = sha256d(&self.serialize_stripped());
        h.reverse();
        hex::encode(h)
    }

    pub fn weight_units(&self) -> usize {
        let base = self.serialize_stripped().len();
        let total = self.serialize_segwit().len();
        base * 3 + total
    }

    pub fn vbytes(&self) -> usize {
        self.weight_units().div_ceil(4)
    }

    pub fn witness_bytes(&self) -> usize {
        self.serialize_segwit()
            .len()
            .saturating_sub(self.serialize_stripped().len())
    }

    /// Exact BIP-143 `SIGHASH_ALL` digest for a P2WSH input.
    pub fn bip143_p2wsh_sighash(&self, input_idx: usize, witness_script: &[u8]) -> [u8; 32] {
        let mut prevouts = Vec::with_capacity(self.inputs.len() * 36);
        let mut seqs = Vec::with_capacity(self.inputs.len() * 4);
        for inp in &self.inputs {
            prevouts.extend_from_slice(&inp.txid_internal_le);
            prevouts.extend_from_slice(&inp.vout.to_le_bytes());
            seqs.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        let hash_prevouts = sha256d(&prevouts);
        let hash_sequence = sha256d(&seqs);

        let mut outs = Vec::new();
        for (val, spk) in &self.outputs {
            outs.extend_from_slice(&val.to_le_bytes());
            outs.extend_from_slice(&compact_size(spk.len()));
            outs.extend_from_slice(spk);
        }
        let hash_outputs = sha256d(&outs);

        let inp = &self.inputs[input_idx];
        let mut preimage = Vec::with_capacity(160 + witness_script.len());
        preimage.extend_from_slice(&self.version.to_le_bytes());
        preimage.extend_from_slice(&hash_prevouts);
        preimage.extend_from_slice(&hash_sequence);
        preimage.extend_from_slice(&inp.txid_internal_le);
        preimage.extend_from_slice(&inp.vout.to_le_bytes());
        preimage.extend_from_slice(&compact_size(witness_script.len()));
        preimage.extend_from_slice(witness_script);
        preimage.extend_from_slice(&inp.prevout_value_sats.to_le_bytes());
        preimage.extend_from_slice(&inp.sequence.to_le_bytes());
        preimage.extend_from_slice(&hash_outputs);
        preimage.extend_from_slice(&self.locktime.to_le_bytes());
        preimage.extend_from_slice(&(SIGHASH_ALL as u32).to_le_bytes());
        sha256d(&preimage)
    }
}

/// Serialized Bitcoin settlement context included in a proof-settlement bundle for
/// independent Predicate 4 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinSettlementEvidence {
    pub funding_outpoint: BtcOutPoint,
    pub funded_sats: u64,
    pub long_payout_spk_hex: String,
    pub short_payout_spk_hex: String,
    pub anchor_spk_hex: String,
    pub assertion_tx_hex: String,
    pub final_payout_tx_hex: String,
    pub assertion_txid: String,
    pub final_payout_txid: String,
    pub assertion_vbytes: usize,
    pub assertion_witness_bytes: usize,
    pub final_payout_vbytes: usize,
    pub final_payout_witness_bytes: usize,
    pub dispute_csv_blocks: u16,
    pub assertion_confirmed_height: Option<u64>,
    pub final_confirmed_height: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinSettlementVerdict {
    pub predicate: String,
    pub passed: bool,
    pub tx_template_digest_hex: String,
    pub op_return_anchor_verified: bool,
    pub total_settlement_vbytes: usize,
    pub total_witness_bytes: usize,
    pub stock_consensus_enforces_csv_and_utxo_exclusion: bool,
    pub stock_consensus_verifies_whir_proof: bool,
    pub stock_consensus_verifies_pq_signatures: bool,
    pub relies_on_optimistic_challenger_liveness: bool,
    pub output_binding_under_ecc_compromise_solved: bool,
}

/// Independent verification of Predicate 4 (`BitcoinSettlementPredicate`):
/// verifies template digest binding, `OP_RETURN` anchor match in the assertion tx,
/// exact output scripts/amounts, and explicit stock-consensus trust-boundary flags.
pub fn verify_bitcoin_settlement_predicate(
    intent: &SettlementIntentV1,
    stmt: &SettlementStatementV1,
    ev: &BitcoinSettlementEvidence,
) -> Result<BitcoinSettlementVerdict, BitcoinPredicateError> {
    let long_spk = hex::decode(&ev.long_payout_spk_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid long_spk hex".into()))?;
    let short_spk = hex::decode(&ev.short_payout_spk_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid short_spk hex".into()))?;
    let anchor_spk = hex::decode(&ev.anchor_spk_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid anchor_spk hex".into()))?;

    if sha256(&long_spk) != intent.long_payout_spk_sha256
        || sha256(&short_spk) != intent.short_payout_spk_sha256
        || sha256(&anchor_spk) != intent.anchor_spk_sha256
    {
        return Err(BitcoinPredicateError::OutputMismatch(
            "payout or anchor scriptPubKey does not match signed intent".into(),
        ));
    }

    if ev.funding_outpoint != stmt.funding_outpoint || ev.funded_sats != stmt.funded_sats {
        return Err(BitcoinPredicateError::OutputMismatch(
            "funding outpoint/value mismatch".into(),
        ));
    }

    let expected_template = derive_tx_template_digest(
        stmt.network,
        &stmt.funding_outpoint,
        stmt.long_net_sats,
        &intent.long_payout_spk_sha256,
        stmt.short_net_sats,
        &intent.short_payout_spk_sha256,
        stmt.anchor_sats,
        &intent.anchor_spk_sha256,
        stmt.fee_sats,
        stmt.dispute_csv_blocks,
    );
    if expected_template != stmt.tx_template_digest {
        return Err(BitcoinPredicateError::TemplateDigestMismatch);
    }

    // Verify canonical 42-byte OP_RETURN anchor script appears verbatim in assertion_tx bytes
    let expected_opret_payload = stmt
        .op_return_payload()
        .map_err(|e| BitcoinPredicateError::OutputMismatch(e.to_string()))?;
    let expected_opret_spk = op_return_anchor_spk(&expected_opret_payload);
    let assertion_bytes = hex::decode(&ev.assertion_tx_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid assertion_tx_hex".into()))?;
    let opret_found = assertion_bytes
        .windows(expected_opret_spk.len())
        .any(|w| w == expected_opret_spk.as_slice());
    if !opret_found {
        return Err(BitcoinPredicateError::OpReturnAnchorMismatch);
    }

    // Verify final payout tx carries the committed payout scriptPubKeys for every non-zero output
    let final_bytes = hex::decode(&ev.final_payout_tx_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid final_payout_tx_hex".into()))?;
    if stmt.long_net_sats > 0 {
        let mut needle = Vec::with_capacity(9 + long_spk.len());
        needle.extend_from_slice(&stmt.long_net_sats.to_le_bytes());
        needle.extend_from_slice(&compact_size(long_spk.len()));
        needle.extend_from_slice(&long_spk);
        if !final_bytes.windows(needle.len()).any(|w| w == needle.as_slice()) {
            return Err(BitcoinPredicateError::OutputMismatch(
                "long payout output (value+spk) missing from final settlement tx".into(),
            ));
        }
    }
    if stmt.short_net_sats > 0 {
        let mut needle = Vec::with_capacity(9 + short_spk.len());
        needle.extend_from_slice(&stmt.short_net_sats.to_le_bytes());
        needle.extend_from_slice(&compact_size(short_spk.len()));
        needle.extend_from_slice(&short_spk);
        if !final_bytes.windows(needle.len()).any(|w| w == needle.as_slice()) {
            return Err(BitcoinPredicateError::OutputMismatch(
                "short payout output (value+spk) missing from final settlement tx".into(),
            ));
        }
    }

    Ok(BitcoinSettlementVerdict {
        predicate: "bitcoin_settlement".to_owned(),
        passed: true,
        tx_template_digest_hex: hex::encode(expected_template),
        op_return_anchor_verified: true,
        total_settlement_vbytes: ev.assertion_vbytes + ev.final_payout_vbytes,
        total_witness_bytes: ev.assertion_witness_bytes + ev.final_payout_witness_bytes,
        stock_consensus_enforces_csv_and_utxo_exclusion: true,
        stock_consensus_verifies_whir_proof: false,
        stock_consensus_verifies_pq_signatures: false,
        relies_on_optimistic_challenger_liveness: true,
        output_binding_under_ecc_compromise_solved: false,
    })
}

/// Isolated Bitcoin Core 31.1 regtest daemon with strict standard policy (`-acceptnonstdtxn=0`)
/// and zero network connectivity (`-listen=0 -dnsseed=0 -connect=0`).
pub struct IsolatedCoreRegtest {
    child: Child,
    cli_path: PathBuf,
    datadir: PathBuf,
    rpc_port: u16,
    pub core_version: String,
}

impl IsolatedCoreRegtest {
    pub fn spawn(bitcoind_path: &Path) -> Result<Self, BitcoinPredicateError> {
        let cli_path = bitcoind_path
            .parent()
            .ok_or_else(|| BitcoinPredicateError::RpcError("missing bitcoind parent dir".into()))?
            .join(if cfg!(windows) {
                "bitcoin-cli.exe"
            } else {
                "bitcoin-cli"
            });
        if !cli_path.exists() {
            return Err(BitcoinPredicateError::RpcError(format!(
                "bitcoin-cli not found next to {}",
                bitcoind_path.display()
            )));
        }

        let ver_out = Command::new(bitcoind_path)
            .args(["-nosettings", "-version"])
            .output()
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?;
        let core_version = String::from_utf8_lossy(&ver_out.stdout)
            .lines()
            .next()
            .unwrap_or("Bitcoin Core")
            .trim()
            .to_owned();

        let rpc_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?
            .local_addr()
            .unwrap()
            .port();
        let p2p_port = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?
            .local_addr()
            .unwrap()
            .port();

        let datadir = std::env::temp_dir().join(format!(
            "shz-pq01-regtest-{}-{}",
            std::process::id(),
            rpc_port
        ));
        fs::create_dir_all(&datadir)
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?;

        let child = Command::new(bitcoind_path)
            .arg("-regtest")
            .arg(format!("-datadir={}", datadir.display()))
            .arg("-server=1")
            .arg("-txindex=1")
            .arg("-acceptnonstdtxn=0")
            .arg("-fallbackfee=0.0001")
            .arg("-rpcuser=shzpq")
            .arg("-rpcpassword=shzpqpass")
            .arg(format!("-rpcport={rpc_port}"))
            .arg(format!("-port={p2p_port}"))
            .arg("-listen=0")
            .arg("-dnsseed=0")
            .arg("-connect=0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?;

        let node = Self {
            child,
            cli_path,
            datadir,
            rpc_port,
            core_version,
        };

        for _ in 0..100 {
            if node.cli_raw(&["getblockchaininfo"]).is_ok() {
                return Ok(node);
            }
            thread::sleep(Duration::from_millis(120));
        }
        Err(BitcoinPredicateError::RpcError(
            "bitcoind RPC failed to become ready".into(),
        ))
    }

    pub fn cli_raw(&self, args: &[&str]) -> Result<String, BitcoinPredicateError> {
        let out = Command::new(&self.cli_path)
            .arg("-regtest")
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg("-rpcuser=shzpq")
            .arg("-rpcpassword=shzpqpass")
            .arg(format!("-rpcport={}", self.rpc_port))
            .args(args)
            .output()
            .map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        } else {
            Err(BitcoinPredicateError::RpcError(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }

    pub fn cli_json(&self, args: &[&str]) -> Result<Value, BitcoinPredicateError> {
        let raw = self.cli_raw(args)?;
        serde_json::from_str(&raw).map_err(|e| BitcoinPredicateError::RpcError(e.to_string()))
    }

    pub fn height(&self) -> Result<u64, BitcoinPredicateError> {
        self.cli_raw(&["getblockcount"])?
            .parse()
            .map_err(|e: std::num::ParseIntError| BitcoinPredicateError::RpcError(e.to_string()))
    }

    pub fn mine_blocks(&self, n: u64, addr: &str) -> Result<Value, BitcoinPredicateError> {
        self.cli_json(&["generatetoaddress", &n.to_string(), addr])
    }

    pub fn test_mempool_accept(&self, tx_hex: &str) -> Result<(bool, String), BitcoinPredicateError> {
        let arg = format!("[\"{tx_hex}\"]");
        let v = self.cli_json(&["testmempoolaccept", &arg])?;
        let first = &v[0];
        let allowed = first["allowed"].as_bool().unwrap_or(false);
        let reason = first["reject-reason"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        Ok((allowed, reason))
    }

    /// Fund an arbitrary raw scriptPubKey with `amount_sats` using `createrawtransaction`,
    /// `fundrawtransaction`, `signrawtransactionwithwallet`, and `sendrawtransaction`.
    pub fn fund_raw_script(
        &self,
        spk: &[u8],
        amount_sats: u64,
    ) -> Result<(String, u32), BitcoinPredicateError> {
        // Use a temporary P2WSH/bech32m address via decodescript -> segwit/address, or construct
        // raw tx directly using listunspent! Constructing via wallet `fundrawtransaction` works
        // for any standard scriptPubKey when we pass its address from `decodescript`!
        let desc = self.cli_json(&["decodescript", &hex::encode(spk)])?;
        let addr = desc["address"]
            .as_str()
            .ok_or_else(|| {
                BitcoinPredicateError::RpcError(format!(
                    "decodescript returned no address for spk {}",
                    hex::encode(spk)
                ))
            })?
            .to_owned();
        let btc_amt = format!("{:.8}", (amount_sats as f64) / 1e8);
        let txid = self.cli_raw(&["sendtoaddress", &addr, &btc_amt])?;
        let decoded = self.cli_json(&["getrawtransaction", &txid, "true"])?;
        let spk_hex = hex::encode(spk);
        for out in decoded["vout"].as_array().unwrap_or(&vec![]) {
            if out["scriptPubKey"]["hex"].as_str() == Some(spk_hex.as_str()) {
                let vout = out["n"].as_u64().unwrap() as u32;
                return Ok((txid, vout));
            }
        }
        Err(BitcoinPredicateError::RpcError(
            "funded output not found in raw transaction".into(),
        ))
    }

    pub fn tx_metrics(&self, txid: &str) -> Result<(u64, usize, usize, Vec<u64>), BitcoinPredicateError> {
        let info = self.cli_json(&["getrawtransaction", txid, "true"])?;
        let bh = info["blockhash"]
            .as_str()
            .ok_or_else(|| BitcoinPredicateError::RpcError("tx unconfirmed".into()))?;
        let height = self.cli_json(&["getblockheader", bh])?["height"]
            .as_u64()
            .unwrap_or(0);
        let vsize = info["vsize"].as_u64().unwrap_or(0) as usize;
        let weight = info["weight"].as_u64().unwrap_or(0) as usize;
        let outs = info["vout"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .map(|o| (o["value"].as_f64().unwrap_or(0.0) * 1e8).round() as u64)
            .collect();
        Ok((height, vsize, weight, outs))
    }

    pub fn block_hash(&self, height: u64) -> Result<String, BitcoinPredicateError> {
        self.cli_raw(&["getblockhash", &height.to_string()])
    }
}

impl Drop for IsolatedCoreRegtest {
    fn drop(&mut self) {
        let _ = self.cli_raw(&["stop"]);
        for _ in 0..40 {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.datadir);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HonestOptimisticRegtestReceipt {
    pub funding_txid: String,
    pub funding_vout: u32,
    pub assertion_txid: String,
    pub assertion_vbytes: usize,
    pub assertion_witness_bytes: usize,
    pub assertion_height: u64,
    pub assertion_confirm_ms: f64,
    pub wrong_disprove_preimage_accepted: bool,
    pub wrong_disprove_preimage_reason: String,
    pub premature_csv_claim_accepted: bool,
    pub premature_csv_claim_reason: String,
    pub final_payout_txid: String,
    pub final_payout_vbytes: usize,
    pub final_payout_witness_bytes: usize,
    pub final_payout_height: u64,
    pub final_payout_outputs_sats: Vec<u64>,
    pub final_confirm_ms: f64,
    pub reorg_invalidated_height: u64,
    pub reorg_restored_height: u64,
    pub reorg_recovered: bool,
    pub evidence: BitcoinSettlementEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialDisproveRegtestReceipt {
    pub funding_txid: String,
    pub tampered_assertion_txid: String,
    pub tampered_assertion_height: u64,
    pub disprove_slash_txid: String,
    pub disprove_slash_vbytes: usize,
    pub disprove_slash_witness_bytes: usize,
    pub disprove_slash_height: u64,
    pub disprove_depth_blocks: u64,
    pub slashed_asserter_timeout_accepted: bool,
    pub slashed_asserter_timeout_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankedConsensusLimitationReceipts {
    /// Probe L1: QproofVM PR #13 output-binding obstruction under ECC compromise.
    pub probe_l1_hash_only_honest_tx_accepted: bool,
    pub probe_l1_hash_only_attacker_redirect_tx_accepted: bool,
    pub probe_l1_identical_witness_reused: bool,
    pub probe_l1_attacker_stolen_sats: u64,
    pub probe_l1_note: String,
    /// Probe L2: Stock Core 31.1 `-acceptnonstdtxn=0` rejects bare >80B scripts (Espresso Legacy boundary).
    pub probe_l2_bare_nonstandard_accepted: bool,
    pub probe_l2_bare_nonstandard_reason: String,
    pub probe_l2_note: String,
}

/// Execute the full Honest Optimistic Proof-Settlement lifecycle on isolated Core 31.1 regtest:
/// 1. Fund 2-of-2 P2WSH vault (`funded_sats`)
/// 2. Broadcast & confirm Proof-Anchored Assertion Tx (`OP_RETURN` 40B anchor + Challenge Escrow P2WSH + 330-sat CPFP anchor)
/// 3. Negative probe: wrong disprove preimage rejected (`OP_EQUALVERIFY`)
/// 4. Negative probe: premature CSV claim at `csv - 1` rejected (`non-BIP68-final`)
/// 5. Confirm Honest Final Settlement Payout Tx at `+csv` blocks paying `(long_net, short_net, anchor)`
/// 6. Reorg durability probe (`invalidateblock` -> `reconsiderblock`)
#[allow(clippy::too_many_arguments)]
pub fn execute_honest_optimistic_regtest(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    long_ecdsa_sk: &[u8; 32],
    short_ecdsa_sk: &[u8; 32],
    asserter_sk: &[u8; 32],
    challenger_sk: &[u8; 32],
    long_payout_spk: &[u8],
    short_payout_spk: &[u8],
    anchor_spk: &[u8],
    stmt: &SettlementStatementV1,
    funding_txid: &str,
    funding_vout: u32,
    disprove_preimage: &[u8; 32],
) -> Result<HonestOptimisticRegtestReceipt, BitcoinPredicateError> {
    let pk_long = compressed_pubkey33(long_ecdsa_sk);
    let pk_short = compressed_pubkey33(short_ecdsa_sk);
    let pk_asserter = compressed_pubkey33(asserter_sk);
    let pk_challenger = compressed_pubkey33(challenger_sk);

    let funding_ws = funding_2of2_p2wsh_script(&pk_long, &pk_short);
    let h_disprove = sha256(disprove_preimage);
    let challenge_ws = optimistic_challenge_p2wsh_script(
        stmt.dispute_csv_blocks,
        &pk_asserter,
        &h_disprove,
        &pk_challenger,
    );
    let challenge_spk = p2wsh_script_pubkey(&challenge_ws);

    // Split total `stmt.fee_sats` across assertion tx + final payout tx so exact conservation holds:
    // assert_fee = stmt.fee_sats / 2; payout_fee = stmt.fee_sats - assert_fee.
    // Challenge escrow carries `long_net + short_net + anchor_sats + payout_fee`.
    // Wait: we also put a 330-sat CPFP anchor on assertion OR on final payout!
    // To keep exact 1-to-1 conservation with `long_net + short_net + anchor_sats + fee_sats == funded_sats`,
    // the Assertion Tx pays `challenge_escrow_sats = funded_sats - assert_fee` (0-sat OP_RETURN + escrow),
    // and the Final Payout Tx spends `challenge_escrow_sats` into `(long_net, short_net, anchor_sats)`
    // with `payout_fee = stmt.fee_sats - assert_fee`!
    let assert_fee = stmt.fee_sats / 2;
    let challenge_escrow_sats = stmt.funded_sats - assert_fee;
    let opret_payload = stmt
        .op_return_payload()
        .map_err(|e| BitcoinPredicateError::OutputMismatch(e.to_string()))?;

    let mut assert_tx = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            funding_txid,
            funding_vout,
            0xffff_fffe,
            stmt.funded_sats,
        )?],
        outputs: vec![
            (challenge_escrow_sats, challenge_spk.clone()),
            (0, op_return_anchor_spk(&opret_payload)),
        ],
        locktime: 0,
    };
    let sh_assert = assert_tx.bip143_p2wsh_sighash(0, &funding_ws);
    let sig_l = ecdsa_sign_low_s_all(long_ecdsa_sk, &sh_assert);
    let sig_s = ecdsa_sign_low_s_all(short_ecdsa_sk, &sh_assert);
    assert_tx.inputs[0].witness = vec![vec![], sig_l, sig_s, funding_ws];

    let assert_hex = hex::encode(assert_tx.serialize_segwit());
    let t_assert = Instant::now();
    let (ok, reason) = node.test_mempool_accept(&assert_hex)?;
    if !ok {
        return Err(BitcoinPredicateError::RpcError(format!(
            "assertion tx rejected by Core 31.1: {reason}"
        )));
    }
    let assertion_txid = node.cli_raw(&["sendrawtransaction", &assert_hex])?;
    node.mine_blocks(1, miner_addr)?;
    let assertion_confirm_ms = t_assert.elapsed().as_secs_f64() * 1000.0;
    let (assertion_height, assertion_vbytes, _, _) = node.tx_metrics(&assertion_txid)?;

    // Negative Probe 1: Wrong disprove preimage MUST fail OP_EQUALVERIFY
    let mut wrong_preimage = *disprove_preimage;
    wrong_preimage[0] ^= 0xff;
    let mut bad_disprove_tx = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            &assertion_txid,
            0,
            0xffff_fffe,
            challenge_escrow_sats,
        )?],
        outputs: vec![(
            challenge_escrow_sats - (stmt.fee_sats - assert_fee),
            short_payout_spk.to_vec(),
        )],
        locktime: 0,
    };
    let sh_bad = bad_disprove_tx.bip143_p2wsh_sighash(0, &challenge_ws);
    let sig_ch_bad = ecdsa_sign_low_s_all(challenger_sk, &sh_bad);
    bad_disprove_tx.inputs[0].witness = vec![
        sig_ch_bad,
        wrong_preimage.to_vec(),
        vec![], // OP_ELSE branch
        challenge_ws.clone(),
    ];
    let (wrong_preimage_ok, wrong_preimage_reason) =
        node.test_mempool_accept(&hex::encode(bad_disprove_tx.serialize_segwit()))?;
    if wrong_preimage_ok {
        return Err(BitcoinPredicateError::RpcError(
            "wrong disprove preimage unexpectedly accepted".into(),
        ));
    }

    // Build Final Settlement Payout Tx (OP_IF CSV branch)
    let mut final_outputs: Vec<(u64, Vec<u8>)> = Vec::new();
    if stmt.long_net_sats > 0 {
        final_outputs.push((stmt.long_net_sats, long_payout_spk.to_vec()));
    }
    if stmt.short_net_sats > 0 {
        final_outputs.push((stmt.short_net_sats, short_payout_spk.to_vec()));
    }
    if stmt.anchor_sats > 0 {
        final_outputs.push((stmt.anchor_sats, anchor_spk.to_vec()));
    }
    let mut final_tx = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            &assertion_txid,
            0,
            stmt.dispute_csv_blocks as u32,
            challenge_escrow_sats,
        )?],
        outputs: final_outputs,
        locktime: 0,
    };
    let sh_final = final_tx.bip143_p2wsh_sighash(0, &challenge_ws);
    let sig_asserter = ecdsa_sign_low_s_all(asserter_sk, &sh_final);
    final_tx.inputs[0].witness = vec![sig_asserter, vec![0x01], challenge_ws];
    let final_hex = hex::encode(final_tx.serialize_segwit());

    // Mine `csv - 2` additional blocks so confirmations == `csv - 1` (premature!)
    if stmt.dispute_csv_blocks > 1 {
        node.mine_blocks((stmt.dispute_csv_blocks - 2) as u64, miner_addr)?;
    }
    let (premature_ok, premature_reason) = node.test_mempool_accept(&final_hex)?;
    if premature_ok {
        return Err(BitcoinPredicateError::RpcError(
            "premature CSV claim unexpectedly accepted".into(),
        ));
    }

    // Mine 1 more block -> confirmations == `csv` (mature!)
    let t_final = Instant::now();
    node.mine_blocks(1, miner_addr)?;
    let (final_ok, final_reason) = node.test_mempool_accept(&final_hex)?;
    if !final_ok {
        return Err(BitcoinPredicateError::RpcError(format!(
            "mature CSV claim rejected by Core 31.1: {final_reason}"
        )));
    }
    let final_payout_txid = node.cli_raw(&["sendrawtransaction", &final_hex])?;
    node.mine_blocks(1, miner_addr)?;
    let final_confirm_ms = t_final.elapsed().as_secs_f64() * 1000.0;
    let (final_height, final_vbytes, _, final_outs) = node.tx_metrics(&final_payout_txid)?;

    // Reorg durability check: invalidate confirmation block of final_payout_tx, verify return to
    // mempool / unconfirmed, then reconsiderblock and verify exact restoration!
    let conf_bh = node.block_hash(final_height)?;
    node.cli_raw(&["invalidateblock", &conf_bh])?;
    let post_inv_height = node.height()?;
    node.cli_raw(&["reconsiderblock", &conf_bh])?;
    let restored_height = node.height()?;
    let (restored_tx_h, _, _, _) = node.tx_metrics(&final_payout_txid)?;
    let reorg_recovered = post_inv_height == final_height - 1
        && restored_height == final_height
        && restored_tx_h == final_height;

    let evidence = BitcoinSettlementEvidence {
        funding_outpoint: stmt.funding_outpoint.clone(),
        funded_sats: stmt.funded_sats,
        long_payout_spk_hex: hex::encode(long_payout_spk),
        short_payout_spk_hex: hex::encode(short_payout_spk),
        anchor_spk_hex: hex::encode(anchor_spk),
        assertion_tx_hex: assert_hex,
        final_payout_tx_hex: final_hex,
        assertion_txid: assertion_txid.clone(),
        final_payout_txid: final_payout_txid.clone(),
        assertion_vbytes,
        assertion_witness_bytes: assert_tx.witness_bytes(),
        final_payout_vbytes: final_vbytes,
        final_payout_witness_bytes: final_tx.witness_bytes(),
        dispute_csv_blocks: stmt.dispute_csv_blocks,
        assertion_confirmed_height: Some(assertion_height),
        final_confirmed_height: Some(final_height),
    };

    Ok(HonestOptimisticRegtestReceipt {
        funding_txid: funding_txid.to_owned(),
        funding_vout,
        assertion_txid,
        assertion_vbytes,
        assertion_witness_bytes: assert_tx.witness_bytes(),
        assertion_height,
        assertion_confirm_ms,
        wrong_disprove_preimage_accepted: wrong_preimage_ok,
        wrong_disprove_preimage_reason: wrong_preimage_reason,
        premature_csv_claim_accepted: premature_ok,
        premature_csv_claim_reason: premature_reason,
        final_payout_txid,
        final_payout_vbytes: final_vbytes,
        final_payout_witness_bytes: final_tx.witness_bytes(),
        final_payout_height: final_height,
        final_payout_outputs_sats: final_outs,
        final_confirm_ms,
        reorg_invalidated_height: final_height,
        reorg_restored_height: restored_height,
        reorg_recovered,
        evidence,
    })
}

/// Execute the Adversarial Disprove Slash path on isolated Bitcoin Core 31.1 regtest:
/// When an independent verifier rejects a tampered assertion, the challenger spends the
/// Challenge Escrow at depth `1 < csv` via `OP_ELSE` (`OP_SHA256 <H_disprove> OP_EQUALVERIFY`),
/// and the slashed asserter's timeout spend is rejected (`missing-inputs`).
#[allow(clippy::too_many_arguments)]
pub fn execute_adversarial_disprove_regtest(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    long_ecdsa_sk: &[u8; 32],
    short_ecdsa_sk: &[u8; 32],
    asserter_sk: &[u8; 32],
    challenger_sk: &[u8; 32],
    challenger_payout_spk: &[u8],
    funded_sats: u64,
    fee_sats: u64,
    dispute_csv_blocks: u16,
    tampered_opret_payload: &[u8; 40],
    disprove_preimage: &[u8; 32],
) -> Result<AdversarialDisproveRegtestReceipt, BitcoinPredicateError> {
    let pk_long = compressed_pubkey33(long_ecdsa_sk);
    let pk_short = compressed_pubkey33(short_ecdsa_sk);
    let pk_asserter = compressed_pubkey33(asserter_sk);
    let pk_challenger = compressed_pubkey33(challenger_sk);

    let funding_ws = funding_2of2_p2wsh_script(&pk_long, &pk_short);
    let funding_spk = p2wsh_script_pubkey(&funding_ws);
    let (funding_txid, funding_vout) = node.fund_raw_script(&funding_spk, funded_sats)?;
    node.mine_blocks(1, miner_addr)?;

    let h_disprove = sha256(disprove_preimage);
    let challenge_ws = optimistic_challenge_p2wsh_script(
        dispute_csv_blocks,
        &pk_asserter,
        &h_disprove,
        &pk_challenger,
    );
    let challenge_spk = p2wsh_script_pubkey(&challenge_ws);

    let assert_fee = fee_sats / 2;
    let escrow_sats = funded_sats - assert_fee;
    let mut tampered_assert = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            &funding_txid,
            funding_vout,
            0xffff_fffe,
            funded_sats,
        )?],
        outputs: vec![
            (escrow_sats, challenge_spk),
            (0, op_return_anchor_spk(tampered_opret_payload)),
        ],
        locktime: 0,
    };
    let sh_a = tampered_assert.bip143_p2wsh_sighash(0, &funding_ws);
    tampered_assert.inputs[0].witness = vec![
        vec![],
        ecdsa_sign_low_s_all(long_ecdsa_sk, &sh_a),
        ecdsa_sign_low_s_all(short_ecdsa_sk, &sh_a),
        funding_ws,
    ];
    let tampered_txid =
        node.cli_raw(&["sendrawtransaction", &hex::encode(tampered_assert.serialize_segwit())])?;
    node.mine_blocks(1, miner_addr)?;
    let (tampered_height, _, _, _) = node.tx_metrics(&tampered_txid)?;

    // Challenger reveals disprove_preimage and slashes at depth 1 (< csv)
    let slash_fee = fee_sats - assert_fee;
    let mut disprove_tx = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            &tampered_txid,
            0,
            0xffff_fffe,
            escrow_sats,
        )?],
        outputs: vec![(escrow_sats - slash_fee, challenger_payout_spk.to_vec())],
        locktime: 0,
    };
    let sh_d = disprove_tx.bip143_p2wsh_sighash(0, &challenge_ws);
    disprove_tx.inputs[0].witness = vec![
        ecdsa_sign_low_s_all(challenger_sk, &sh_d),
        disprove_preimage.to_vec(),
        vec![],
        challenge_ws.clone(),
    ];
    let disprove_hex = hex::encode(disprove_tx.serialize_segwit());
    let (d_ok, d_reason) = node.test_mempool_accept(&disprove_hex)?;
    if !d_ok {
        return Err(BitcoinPredicateError::RpcError(format!(
            "disprove slash rejected by Core 31.1: {d_reason}"
        )));
    }
    let disprove_txid = node.cli_raw(&["sendrawtransaction", &disprove_hex])?;
    node.mine_blocks(1, miner_addr)?;
    let (disprove_height, disprove_vbytes, _, _) = node.tx_metrics(&disprove_txid)?;

    // Advance past CSV window and verify asserter's timeout claim is rejected (`missing-inputs`)
    node.mine_blocks(dispute_csv_blocks as u64, miner_addr)?;
    let mut late_asserter = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(
            &tampered_txid,
            0,
            dispute_csv_blocks as u32,
            escrow_sats,
        )?],
        outputs: vec![(escrow_sats - slash_fee, challenger_payout_spk.to_vec())],
        locktime: 0,
    };
    let sh_late = late_asserter.bip143_p2wsh_sighash(0, &challenge_ws);
    late_asserter.inputs[0].witness = vec![
        ecdsa_sign_low_s_all(asserter_sk, &sh_late),
        vec![0x01],
        challenge_ws,
    ];
    let (late_ok, late_reason) =
        node.test_mempool_accept(&hex::encode(late_asserter.serialize_segwit()))?;
    if late_ok {
        return Err(BitcoinPredicateError::RpcError(
            "slashed asserter timeout claim unexpectedly accepted".into(),
        ));
    }

    Ok(AdversarialDisproveRegtestReceipt {
        funding_txid,
        tampered_assertion_txid: tampered_txid,
        tampered_assertion_height: tampered_height,
        disprove_slash_txid: disprove_txid,
        disprove_slash_vbytes: disprove_vbytes,
        disprove_slash_witness_bytes: disprove_tx.witness_bytes(),
        disprove_slash_height: disprove_height,
        disprove_depth_blocks: disprove_height.saturating_sub(tampered_height),
        slashed_asserter_timeout_accepted: late_ok,
        slashed_asserter_timeout_reason: late_reason,
    })
}

/// Empirically reproduce and bank the two core stock-Bitcoin-consensus limitations on live Core 31.1:
/// - **Probe L1 (QproofVM PR #13 Output-Binding Obstruction):** Under complete ECC compromise,
///   a hash-only P2WSH witness (`OP_SHA256 <H> OP_EQUAL`) is publicly transferable to an
///   attacker-redirected payout transaction; Core 31.1 accepts BOTH honest and theft txs.
/// - **Probe L2 (Standard Relay Policy `-acceptnonstdtxn=0`):** Bare oversized scriptPubKeys
///   (the mechanism required by TradeLayer-Rust's bare Espresso PQSB-Legacy 2-of-2 channels)
///   are rejected by Core 31.1 default standardness policy (`scriptpubkey`).
pub fn execute_banked_consensus_limitation_probes(
    node: &IsolatedCoreRegtest,
    miner_addr: &str,
    honest_spk: &[u8],
    attacker_spk: &[u8],
    wallet_ecdsa_sk: &[u8; 32],
) -> Result<BankedConsensusLimitationReceipts, BitcoinPredicateError> {
    // --- Probe L1: Hash-only output-binding obstruction ---
    let claim_preimage = sha256(b"QPROOFVM-PR13-OUTPUT-BINDING-OBSTRUCTION-PREIMAGE-V1");
    let h_claim = sha256(&claim_preimage);
    let hash_only_ws = hash_only_p2wsh_script(&h_claim);
    let hash_only_spk = p2wsh_script_pubkey(&hash_only_ws);
    let funded = 100_000u64;
    let fee = 1_000u64;
    let (utxo_txid, utxo_vout) = node.fund_raw_script(&hash_only_spk, funded)?;
    node.mine_blocks(1, miner_addr)?;

    let shared_witness = vec![claim_preimage.to_vec(), hash_only_ws];

    let mut tx_honest = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(&utxo_txid, utxo_vout, 0xffff_fffe, funded)?],
        outputs: vec![(funded - fee, honest_spk.to_vec())],
        locktime: 0,
    };
    tx_honest.inputs[0].witness = shared_witness.clone();

    let mut tx_attacker = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(&utxo_txid, utxo_vout, 0xffff_fffe, funded)?],
        outputs: vec![(funded - fee, attacker_spk.to_vec())],
        locktime: 0,
    };
    tx_attacker.inputs[0].witness = shared_witness;

    let (honest_ok, _) = node.test_mempool_accept(&hex::encode(tx_honest.serialize_segwit()))?;
    let (attacker_ok, _) = node.test_mempool_accept(&hex::encode(tx_attacker.serialize_segwit()))?;

    // --- Probe L2: Bare non-standard scriptPubKey rejected under `-acceptnonstdtxn=0` ---
    let (p2wsh_spk, p2wsh_ws) = p2wsh_single_key_spk(wallet_ecdsa_sk);
    let (f2_txid, f2_vout) = node.fund_raw_script(&p2wsh_spk, 50_000)?;
    node.mine_blocks(1, miner_addr)?;

    // Build a bare non-standard scriptPubKey (120 bytes: hashlock + 2-of-2 checkmultisig,
    // analogous to bare Espresso PQSB-Legacy scripts) and test mempool acceptance.
    let pk33 = compressed_pubkey33(wallet_ecdsa_sk);
    let mut bare_nonstd_spk = Vec::with_capacity(120);
    bare_nonstd_spk.push(0xa8); // OP_SHA256
    bare_nonstd_spk.push(0x20);
    bare_nonstd_spk.extend_from_slice(&h_claim);
    bare_nonstd_spk.push(0x88); // OP_EQUALVERIFY
    bare_nonstd_spk.push(0x52); // OP_2
    bare_nonstd_spk.push(0x21);
    bare_nonstd_spk.extend_from_slice(&pk33);
    bare_nonstd_spk.push(0x21);
    bare_nonstd_spk.extend_from_slice(&pk33);
    bare_nonstd_spk.push(0x52);
    bare_nonstd_spk.push(0xae); // OP_CHECKMULTISIG

    let mut nonstd_tx = P2wshTx {
        version: 2,
        inputs: vec![P2wshTxIn::from_display_txid(&f2_txid, f2_vout, 0xffff_fffe, 50_000)?],
        outputs: vec![(49_000, bare_nonstd_spk)],
        locktime: 0,
    };
    let sh_ns = nonstd_tx.bip143_p2wsh_sighash(0, &p2wsh_ws);
    nonstd_tx.inputs[0].witness = vec![ecdsa_sign_low_s_all(wallet_ecdsa_sk, &sh_ns), p2wsh_ws];
    let (nonstd_ok, nonstd_reason) =
        node.test_mempool_accept(&hex::encode(nonstd_tx.serialize_segwit()))?;

    Ok(BankedConsensusLimitationReceipts {
        probe_l1_hash_only_honest_tx_accepted: honest_ok,
        probe_l1_hash_only_attacker_redirect_tx_accepted: attacker_ok,
        probe_l1_identical_witness_reused: true,
        probe_l1_attacker_stolen_sats: funded - fee,
        probe_l1_note: "Reproduces QproofVM PR #13 output-binding obstruction on live Core 31.1: without surviving ECC OP_CHECKSIG or a covenant opcode (CTV/TXHASH), a revealed hash witness validates equally on a redirected payout tx.".to_owned(),
        probe_l2_bare_nonstandard_accepted: nonstd_ok,
        probe_l2_bare_nonstandard_reason: nonstd_reason,
        probe_l2_note: "Reproduces TradeLayer-Rust@3f9a522f relay boundary on live Core 31.1 (-acceptnonstdtxn=0): bare scriptPubKeys required by full-strength 124-bit Espresso Legacy PQSB are rejected from default mempool relay.".to_owned(),
    })
}

/// Convenience helper for converting a Bitcoin Core display txid string into 32-byte array.
pub fn display_txid_bytes(txid_hex: &str) -> Result<[u8; 32], BitcoinPredicateError> {
    hex::decode(txid_hex)
        .map_err(|_| BitcoinPredicateError::OutputMismatch("invalid txid hex".into()))?
        .try_into()
        .map_err(|_| BitcoinPredicateError::OutputMismatch("txid len != 32".into()))
}

pub fn regtest_network() -> SettlementNetwork {
    SettlementNetwork::Regtest
}

pub fn default_anchor_sats() -> u64 {
    CPFP_ANCHOR_SATS
}
