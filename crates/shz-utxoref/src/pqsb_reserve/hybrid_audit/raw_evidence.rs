//! Byte-level evidence checks for the read-only hybrid custody adapter.
//!
//! The active-chain snapshot must come from a receiver-trusted, consistent
//! view of a fully validating private-regtest node. Block commitments are
//! independently checked here; chain selection, UTXO status, proof semantics,
//! and authorization of the graph pins remain external trust boundaries.

use super::{
    AuditError, AuditResult, ChainView, HybridAudit, ObservedCoin, ObservedSweep,
    OutputPin, Scope,
};
use crate::pqsb_reserve::{Hash, sha256};
use bitcoin::{Block, BlockHash, Transaction, consensus, hashes::Hash as BitcoinHash};

const MAX_BLOCK_BYTES: usize = 4_000_000;
const MAX_BLOCK_WEIGHT: u64 = 4_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveBlock {
    pub hash: BlockHash,
    pub height: u32,
}

/// An independently observed confirmed UTXO, including the exact creation
/// block. script_sha256 means SHA256 of the raw scriptPubKey bytes.
#[derive(Clone, Debug)]
pub struct ActiveCoin {
    pub output: OutputPin,
    pub creation: ActiveBlock,
}

/// All fields must be resolved against one authenticated active tip. In
/// particular a terminal observation includes the active safe-parent block,
/// even though the safe output is now spent. Missing coins mean unresolved.
#[derive(Clone, Debug)]
pub struct TrustedSnapshot {
    pub scope: Scope,
    pub tip: ActiveBlock,
    pub safe_unspent: Option<ActiveCoin>,
    pub terminal_unspent: Option<ActiveCoin>,
    pub spent_safe_creation: Option<ActiveBlock>,
}

/// Raw consensus-serialized blocks, separate from the receiver's trust pins.
/// A single block may contain both the safe and terminal transactions.
#[derive(Clone, Copy, Default)]
pub struct RawEvidence<'a> {
    pub safe_block: Option<&'a [u8]>,
    pub terminal_block: Option<&'a [u8]>,
}

fn block_id(hash: BlockHash) -> Hash {
    hash.to_byte_array()
}

fn confirmations(tip: ActiveBlock, creation: ActiveBlock) -> Result<u32, AuditError> {
    if tip.hash == BlockHash::all_zeros()
        || creation.hash == BlockHash::all_zeros()
        || (tip.height == creation.height) != (tip.hash == creation.hash)
    {
        return Err(AuditError::Observation);
    }
    tip.height.checked_sub(creation.height)
        .and_then(|n| n.checked_add(1))
        .ok_or(AuditError::Observation)
}

fn decode_block(raw: Option<&[u8]>, anchor: ActiveBlock) -> Result<Block, AuditError> {
    let raw = raw.ok_or(AuditError::Observation)?;
    if raw.is_empty() || raw.len() > MAX_BLOCK_BYTES {
        return Err(AuditError::Observation);
    }
    let block: Block = consensus::deserialize(raw).map_err(|_| AuditError::Observation)?;
    if consensus::serialize(&block) != raw
        || block.block_hash() != anchor.hash
        || block.weight().to_wu() > MAX_BLOCK_WEIGHT
        || !block.check_merkle_root()
        || !block.check_witness_commitment()
        || block.txdata.first().is_none_or(|t| !t.is_coinbase())
        || block.txdata.iter().skip(1).any(Transaction::is_coinbase)
    {
        return Err(AuditError::Observation);
    }
    Ok(block)
}

fn find_output<'a>(
    block: &'a Block, pin: &OutputPin,
) -> Result<(usize, &'a Transaction), AuditError> {
    let mut matches = block.txdata.iter().enumerate()
        .filter(|(_, t)| t.compute_txid() == pin.outpoint.txid);
    let (pos, tx) = matches.next().ok_or(AuditError::Observation)?;
    if pos == 0 || matches.next().is_some() {
        return Err(AuditError::Observation);
    }
    let output = tx.output.get(pin.outpoint.vout as usize)
        .ok_or(AuditError::Observation)?;
    if output.value.to_sat() != pin.sats
        || sha256(output.script_pubkey.as_bytes()) != pin.script_sha256
    {
        return Err(AuditError::Observation);
    }
    Ok((pos, tx))
}

fn safe_program<'a>(tx: &'a Transaction, pin: &OutputPin) -> Result<&'a [u8], AuditError> {
    let spk = tx.output[pin.outpoint.vout as usize].script_pubkey.as_bytes();
    if spk.len() != 34 || spk[..2] != [0, 32] {
        return Err(AuditError::Observation);
    }
    Ok(&spk[2..])
}

impl HybridAudit {
    /// Verify raw evidence before invoking the older observation classifier.
    ///
    /// The restricted research sweep has exactly one input and one output.
    /// Its fee is derived from the independently pinned and block-verified
    /// safe amount. Sponsorship or change needs an explicit future schema.
    pub fn inspect_raw(
        &self, snapshot: &TrustedSnapshot, evidence: RawEvidence<'_>,
    ) -> Result<AuditResult, AuditError> {
        if snapshot.scope != self.scope || snapshot.tip.hash == BlockHash::all_zeros() {
            return Err(AuditError::Scope);
        }
        let mut view = ChainView {
            scope: snapshot.scope,
            tip: block_id(snapshot.tip.hash),
            safe_unspent: None,
            terminal_unspent: None,
        };
        match (&snapshot.safe_unspent, &snapshot.terminal_unspent) {
            (Some(_), Some(_)) => return Err(AuditError::Observation),
            (None, None) => {
                if snapshot.spent_safe_creation.is_some()
                    || evidence.safe_block.is_some() || evidence.terminal_block.is_some()
                {
                    return Err(AuditError::Observation);
                }
            }
            (Some(coin), None) => {
                if coin.output != self.pins.safe
                    || snapshot.spent_safe_creation.is_some() || evidence.terminal_block.is_some()
                {
                    return Err(AuditError::Observation);
                }
                let conf = confirmations(snapshot.tip, coin.creation)?;
                let block = decode_block(evidence.safe_block, coin.creation)?;
                let (_, tx) = find_output(&block, &self.pins.safe)?;
                safe_program(tx, &self.pins.safe)?;
                view.safe_unspent = Some(ObservedCoin {
                    output: coin.output.clone(), confirmations: conf,
                    block: block_id(coin.creation.hash),
                });
            }
            (None, Some(coin)) => {
                if coin.output != self.pins.terminal {
                    return Err(AuditError::Observation);
                }
                let safe_anchor = snapshot.spent_safe_creation.ok_or(AuditError::Observation)?;
                confirmations(snapshot.tip, safe_anchor)?;
                let conf = confirmations(snapshot.tip, coin.creation)?;
                if safe_anchor.height > coin.creation.height
                    || (safe_anchor.height == coin.creation.height)
                        != (safe_anchor.hash == coin.creation.hash)
                {
                    return Err(AuditError::Observation);
                }
                let safe_block = decode_block(evidence.safe_block, safe_anchor)?;
                let terminal_block = decode_block(evidence.terminal_block, coin.creation)?;
                let (safe_pos, safe_tx) = find_output(&safe_block, &self.pins.safe)?;
                let (terminal_pos, sweep) = find_output(&terminal_block, &self.pins.terminal)?;
                if safe_anchor.hash == coin.creation.hash && safe_pos >= terminal_pos {
                    return Err(AuditError::Observation);
                }
                if safe_anchor.height.checked_add(1) == Some(coin.creation.height)
                    && terminal_block.header.prev_blockhash != safe_anchor.hash
                {
                    return Err(AuditError::Observation);
                }
                let program = safe_program(safe_tx, &self.pins.safe)?;
                if sweep.input.len() != 1 || sweep.output.len() != 1
                    || self.pins.terminal.outpoint.vout != 0
                {
                    return Err(AuditError::Observation);
                }
                let input = &sweep.input[0];
                let witness_script = input.witness.last().ok_or(AuditError::Observation)?;
                if input.previous_output != self.pins.safe.outpoint
                    || !input.script_sig.is_empty()
                    || sha256(witness_script).as_slice() != program
                {
                    return Err(AuditError::Observation);
                }
                let fee = self.pins.safe.sats.checked_sub(sweep.output[0].value.to_sat())
                    .ok_or(AuditError::Allocation)?;
                if fee != self.pins.sweep_fee {
                    return Err(AuditError::Allocation);
                }
                view.terminal_unspent = Some(ObservedSweep {
                    spent_safe: input.previous_output,
                    terminal: ObservedCoin {
                        output: coin.output.clone(), confirmations: conf,
                        block: block_id(coin.creation.hash),
                    },
                    fee_sats: fee,
                });
            }
        }
        self.inspect(&view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{AuditError, CustodyLocation, TerminalProfile};
    use crate::pqsb_reserve::{Configuration, Regtest, Statement, Terms};
    use bitcoin::{
        Amount, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness,
        absolute, transaction, blockdata::constants::genesis_block, hashes::sha256d,
    };

    // These are synthetic block-commitment fixtures. Header hashes are
    // trusted by the tests, not proved by proof of work or a consensus node.
    fn fixture_tx(prev: OutPoint, script: Vec<u8>, sats: u64, witness: Witness) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev, script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX, witness,
            }],
            output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: ScriptBuf::from_bytes(script) }],
        }
    }

    fn fixture_block(tx: Transaction, prev: BlockHash) -> Block {
        let mut b = genesis_block(Network::Regtest);
        b.header.prev_blockhash = prev;
        // There are exactly two transactions: coinbase's witness leaf is
        // zero, and the other is the transaction's actual wtxid.
        let mut leaves = [0u8;64];
        leaves[32..].copy_from_slice(&tx.compute_wtxid().to_byte_array());
        let root = sha256d::Hash::hash(&leaves).to_byte_array();
        let mut commitment_input = [0u8;64];
        commitment_input[..32].copy_from_slice(&root);
        let commitment = sha256d::Hash::hash(&commitment_input).to_byte_array();
        let mut spk = hex::decode("6a24aa21a9ed").unwrap();
        spk.extend(commitment);
        b.txdata[0].input[0].witness = Witness::from_slice(&[[0u8;32]]);
        b.txdata[0].output.push(TxOut {
            value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(spk),
        });
        b.txdata.push(tx);
        b.header.merkle_root = b.compute_merkle_root().unwrap();
        b
    }

    fn pin(tx: &Transaction, index: u32) -> OutputPin {
        let out = &tx.output[index as usize];
        OutputPin {
            outpoint: OutPoint { txid: tx.compute_txid(), vout: index },
            script_sha256: sha256(out.script_pubkey.as_bytes()),
            sats: out.value.to_sat(),
        }
    }

    struct Case {
        audit: HybridAudit,
        safe: Block,
        terminal: Block,
        safe_coin: ActiveCoin,
        terminal_coin: ActiveCoin,
    }

    impl Case {
        fn new() -> Self {
            let genesis = genesis_block(Network::Regtest).block_hash().to_string();
            let regtest = Regtest::checked(
                Configuration { enabled:true }, "regtest", false, &genesis, [1;32],
            ).unwrap();
            let statement = Statement {
                genesis: regtest.genesis, deployment: [1;32], epoch: 7,
                prior_state: [2;32], snapshot: [3;32], next_state: [4;32],
                contract: [5;32], oracle_event: [6;32], outcome_e8: 10,
                template: [7;32], source_pool: [8;32], destination_pool: [9;32],
                destination_script: [10;32], payout_sats: 10_000,
                remaining_sats: 87_500, fee_sats: 2500,
                terms: Terms { maximum_fee_sats: 3000, minimum_sat_per_vbyte: 1,
                    lock_height: 0, admission_deadline: 999, minimum_confirmations: 1 },
            };
            // Harmless synthetic scripts; no assertion of PQSB security.
            let ws = [0x51u8];
            let mut spk = vec![0,32];
            spk.extend(sha256(&ws));
            let prev: OutPoint = format!("{}:0","ab".repeat(32)).parse().unwrap();
            let safe_tx = fixture_tx(prev,spk,85_500,Witness::new());
            let safe_pin = pin(&safe_tx,0);
            let sweep_tx = fixture_tx(safe_pin.outpoint,vec![0x51],82_500,Witness::from_slice(&[ws]));
            let terminal_pin = pin(&sweep_tx,0);
            let safe = fixture_block(safe_tx, genesis_block(Network::Regtest).block_hash());
            let terminal = fixture_block(sweep_tx,safe.block_hash());
            assert!(safe.check_merkle_root() && safe.check_witness_commitment());
            assert!(terminal.check_merkle_root() && terminal.check_witness_commitment());
            let safe_coin = ActiveCoin { output:safe_pin.clone(),
                creation:ActiveBlock{hash:safe.block_hash(),height:101} };
            let terminal_coin = ActiveCoin { output:terminal_pin.clone(),
                creation:ActiveBlock{hash:terminal.block_hash(),height:102} };
            let pins = super::super::GraphPins {
                graph_manifest:[11;32], safe:safe_pin, terminal:terminal_pin,
                recovery_debit:2000, sweep_fee:3000, min_confirmations:1,
                terminal_profile:TerminalProfile::ReducedCpuFixture,
            };
            let audit = HybridAudit::new(&regtest,&statement,pins).unwrap();
            Self { audit,safe,terminal,safe_coin,terminal_coin }
        }

        fn snapshot(&self) -> TrustedSnapshot {
            TrustedSnapshot { scope:self.audit.scope(),tip:self.terminal_coin.creation,
                safe_unspent:None,terminal_unspent:Some(self.terminal_coin.clone()),
                spent_safe_creation:Some(self.safe_coin.creation) }
        }
        fn inspect(&self, snapshot: &TrustedSnapshot) -> Result<AuditResult,AuditError> {
            self.audit.inspect_raw(snapshot,RawEvidence{
                safe_block:Some(&consensus::serialize(&self.safe)),
                terminal_block:Some(&consensus::serialize(&self.terminal)),
            })
        }
    }

    #[test]
    fn hybrid_audit_raw_reconciles_actual_bytes() {
        let c=Case::new();
        let r=c.inspect(&c.snapshot()).unwrap();
        assert_eq!(r.location,CustodyLocation::TerminalReducedFixture);
        assert_eq!(r.observed_sats,Some(82_500));
        assert!(!r.production_enabled);
        let mut v=c.snapshot();
        v.tip=c.safe_coin.creation;
        v.safe_unspent=Some(c.safe_coin.clone());
        v.terminal_unspent=None;
        v.spent_safe_creation=None;
        let r=c.audit.inspect_raw(&v,RawEvidence{
            safe_block:Some(&consensus::serialize(&c.safe)),terminal_block:None
        }).unwrap();
        assert_eq!(r.location,CustodyLocation::SafeHolding);
        assert_eq!(r.observed_sats,Some(85_500));
    }

    #[test]
    fn hybrid_audit_raw_rejects_invalid_snapshot() {
        let c=Case::new();
        let mut s=c.snapshot();
        s.safe_unspent=Some(c.safe_coin.clone());
        assert_eq!(c.inspect(&s),Err(AuditError::Observation));
        s=c.snapshot();
        s.terminal_unspent.as_mut().unwrap().creation.height=103;
        assert_eq!(c.inspect(&s),Err(AuditError::Observation));
        s=c.snapshot();
        s.spent_safe_creation=None;
        assert_eq!(c.inspect(&s),Err(AuditError::Observation));
        s=c.snapshot();
        s.terminal_unspent.as_mut().unwrap().output.sats+=1;
        assert_eq!(c.inspect(&s),Err(AuditError::Observation));
        s=c.snapshot();
        s.scope.statement=[99;32];
        assert_eq!(c.inspect(&s),Err(AuditError::Scope));
    }

    #[test]
    fn hybrid_audit_raw_rejects_corrupt_or_unanchored_block() {
        let mut c=Case::new();
        let snapshot=c.snapshot();
        c.terminal.header.nonce^=1;
        assert_eq!(c.inspect(&snapshot),Err(AuditError::Observation));
        let mut c=Case::new();
        let snapshot=c.snapshot();
        c.terminal.txdata[1].output[0].value=Amount::from_sat(82_499);
        assert_eq!(c.inspect(&snapshot),Err(AuditError::Observation));
    }

    #[test]
    fn hybrid_audit_raw_checks_witness_commitment_separately() {
        let mut c=Case::new();
        let snapshot=c.snapshot();
        let txid=c.terminal.txdata[1].compute_txid();
        c.terminal.txdata[1].input[0].witness=Witness::from_slice(&[[0x52u8]]);
        assert_eq!(c.terminal.txdata[1].compute_txid(),txid);
        assert!(c.terminal.check_merkle_root());
        assert!(!c.terminal.check_witness_commitment());
        assert_eq!(c.inspect(&snapshot),Err(AuditError::Observation));
    }

    #[test]
    fn hybrid_audit_raw_rejects_missing_or_trailing_bytes() {
        let c=Case::new();
        let s=c.snapshot();
        assert_eq!(c.audit.inspect_raw(&s,RawEvidence::default()),Err(AuditError::Observation));
        let mut terminal=consensus::serialize(&c.terminal);
        terminal.push(0);
        assert_eq!(c.audit.inspect_raw(&s,RawEvidence{
            safe_block:Some(&consensus::serialize(&c.safe)),terminal_block:Some(&terminal)
        }),Err(AuditError::Observation));
    }

    #[test]
    fn hybrid_audit_raw_wrong_lineage_even_with_consistent_block_commitments() {
        let mut c=Case::new();
        // A separate fixture with internally consistent bytes and graph pins
        // but no connection to the authorized safe predecessor.
        let tx=&mut c.terminal.txdata[1];
        tx.input[0].previous_output=OutPoint::null();
        // Use a non-null unrelated synthetic outpoint (not a coinbase).
        tx.input[0].previous_output=format!("{}:1","cd".repeat(32)).parse().unwrap();
        c.audit.pins.terminal=pin(tx,0);
        c.terminal_coin.output=c.audit.pins.terminal.clone();
        c.terminal=fixture_block(tx.clone(),c.safe.block_hash());
        c.terminal_coin.creation.hash=c.terminal.block_hash();
        assert_eq!(c.inspect(&c.snapshot()),Err(AuditError::Observation));
    }

    #[test]
    fn hybrid_audit_raw_no_evidence_is_unresolved() {
        let c=Case::new();
        let mut s=c.snapshot();
        s.terminal_unspent=None;
        s.spent_safe_creation=None;
        assert_eq!(c.audit.inspect_raw(&s,RawEvidence::default()).unwrap().location,
                   CustodyLocation::Unresolved);
    }
}

#[cfg(test)]
mod native_capture_tests;
