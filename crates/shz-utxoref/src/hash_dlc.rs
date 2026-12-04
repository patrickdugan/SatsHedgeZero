//! Bitcoin transaction templates for the regtest-only Hash Discreet Contract.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::Script;
use borsh::BorshSerialize;
use fips205::{
    slh_dsa_sha2_128s::{PrivateKey, SIG_LEN},
    traits::{SerDes, Signer},
};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use shz_dlc::{
    hash_contract::{
        self, Entry, Hash, MEMBERS, Manifest, Partition, Prefix, QUORUM, TIME_LOCK_THRESHOLD,
    },
    tagged_hash,
};
use thiserror::Error;

use crate::{
    UtxoRefError,
    mnr02::{SIGHASH_DEFAULT, SegwitTx, SegwitTxIn},
    settlement::{
        self, MAX_VALUE_SATS, RBF_SEQUENCE,
        experimental::{RegtestDeployment, sign_digest, verify_digest},
    },
    signing_target::{
        LEAF_VERSION_TAPSCRIPT, compact_size, push_script_num, tap_branch_hash, tap_leaf_hash,
    },
};

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid contract, payout destination or fee reserve")]
    Terms,
    #[error("funding amount or script differs from the contract")]
    Funding,
    #[error("invalid spending path, signer, transaction or presignature package")]
    Package,
    #[error("refund has not matured")]
    EarlyRefund,
    #[error(transparent)]
    Oracle(#[from] hash_contract::Error),
    #[error(transparent)]
    Signature(#[from] settlement::Error),
    #[error(transparent)]
    Transaction(#[from] UtxoRefError),
}

#[derive(Debug, Clone, BorshSerialize, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub nonce: Hash,
    /// The two keys are in long/short order.
    pub party_keys: [Hash; 2],
    pub payout_scripts: [Vec<u8>; 2],
    pub fee_reserve_sats: u64,
    pub refund_height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spend {
    Cet(usize),
    Refund,
}

struct Leaf {
    script: Vec<u8>,
    node: Hash,
}

impl Leaf {
    fn new(script: Vec<u8>) -> Self {
        let node = tap_leaf_hash(&script);
        Self { script, node }
    }
}

pub struct Compiled {
    terms: Terms,
    partition: Partition,
    entries: Vec<Entry>,
    leaves: Vec<Leaf>,
    levels: Vec<Vec<Hash>>,
    funding_script: Vec<u8>,
    funded_sats: u64,
    id: Hash,
}

impl Compiled {
    pub fn build(
        partition: Partition,
        manifest: &Manifest,
        pinned_manifest: Hash,
        terms: Terms,
    ) -> Result<Self, Error> {
        let event = partition.event();
        if manifest.event() != event || manifest.root() != pinned_manifest {
            return Err(hash_contract::Error::Manifest.into());
        }
        let funded_sats = partition
            .contract()
            .total_collateral_sats()
            .checked_add(terms.fee_reserve_sats)
            .filter(|&value| value <= MAX_VALUE_SATS)
            .ok_or(Error::Terms)?;
        if terms.nonce == [0; 32]
            || terms.party_keys.contains(&[0; 32])
            || terms.party_keys[0] == terms.party_keys[1]
            || terms.fee_reserve_sats == 0
            || !(event.maturity_height + 1..TIME_LOCK_THRESHOLD).contains(&terms.refund_height)
            || !terms
                .payout_scripts
                .iter()
                .all(|script| standard_payout_script(script))
        {
            return Err(Error::Terms);
        }
        let mut manifest_terms = event.encode().to_vec();
        manifest_terms.extend(pinned_manifest);
        manifest_terms.extend(borsh::to_vec(partition.contract()).map_err(|_| Error::Terms)?);
        manifest_terms.extend(borsh::to_vec(&terms).map_err(|_| Error::Terms)?);
        manifest_terms.extend(partition.max_error_sats().to_be_bytes());
        manifest_terms.extend((partition.ranges().len() as u32).to_be_bytes());
        let mut entries = Vec::with_capacity(partition.ranges().len());
        for range in partition.ranges() {
            payout_outputs(
                &terms.payout_scripts,
                [range.payout.long_sats, range.payout.short_sats],
            )?;
            let prefix = Prefix::for_range(range, event.price_bits)?;
            entries.push(manifest.entry(prefix)?.clone());
            manifest_terms.extend(prefix.start.to_be_bytes());
            manifest_terms.push(prefix.depth);
            manifest_terms.extend(range.payout.long_sats.to_be_bytes());
        }
        payout_outputs(
            &terms.payout_scripts,
            [
                partition.contract().long_margin_sats,
                partition.contract().short_margin_sats,
            ],
        )?;
        let id = tagged_hash(b"SHZ/HashDLC/terms/v1", &manifest_terms);
        let mut leaves: Vec<_> = entries
            .iter()
            .map(|entry| {
                Leaf::new(spending_script(
                    &id,
                    &terms.party_keys,
                    Some(event.maturity_height),
                    Some(entry),
                ))
            })
            .collect();
        leaves.push(Leaf::new(spending_script(
            &id,
            &terms.party_keys,
            Some(terms.refund_height),
            None,
        )));
        leaves.push(Leaf::new(spending_script(
            &id,
            &terms.party_keys,
            None,
            None,
        )));
        let levels = merkle_levels(leaves.iter().map(|leaf| leaf.node).collect());
        let mut funding_script = vec![0x52, 32];
        funding_script.extend(levels.last().unwrap()[0]);
        Ok(Self {
            terms,
            partition,
            entries,
            leaves,
            levels,
            funding_script,
            funded_sats,
            id,
        })
    }

    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn funded_sats(&self) -> u64 {
        self.funded_sats
    }
    pub fn cet_count(&self) -> usize {
        self.entries.len()
    }
    pub fn funding_script(&self, _deployment: &RegtestDeployment) -> &[u8] {
        &self.funding_script
    }
    pub fn cet_for_price(&self, price: u64) -> Result<(usize, Prefix), Error> {
        let index = self.partition.index(price)?;
        Ok((index, self.entries[index].prefix))
    }

    pub fn bind(
        &self,
        _deployment: &RegtestDeployment,
        txid: &str,
        vout: u32,
        value: u64,
        script: &[u8],
    ) -> Result<Bound<'_>, Error> {
        if value != self.funded_sats || script != self.funding_script {
            return Err(Error::Funding);
        }
        let input =
            SegwitTxIn::from_display_txid(txid, vout, RBF_SEQUENCE, value, script.to_vec())?;
        if input.outpoint[..32] == [0; 32] {
            return Err(Error::Funding);
        }
        Ok(Bound {
            compiled: self,
            input,
        })
    }

    fn index(&self, spend: Spend) -> Result<usize, Error> {
        match spend {
            Spend::Cet(index) if index < self.cet_count() => Ok(index),
            Spend::Cet(_) => Err(Error::Package),
            Spend::Refund => Ok(self.cet_count()),
        }
    }

    fn control(&self, mut index: usize) -> Vec<u8> {
        let mut control = Vec::with_capacity(1 + 32 * (self.levels.len() - 1));
        control.push(LEAF_VERSION_TAPSCRIPT | 1);
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = level.get(index ^ 1) {
                control.extend(sibling);
            }
            index /= 2;
        }
        control
    }

    pub fn witness_size(&self, spend: Spend) -> Result<usize, Error> {
        let index = self.index(spend)?;
        let item_sizes = (0..MEMBERS)
            .take(if matches!(spend, Spend::Cet(_)) {
                MEMBERS
            } else {
                0
            })
            .map(|member| if member < QUORUM { 32 } else { 0 });
        let sizes = [
            SIG_LEN,
            SIG_LEN,
            self.leaves[index].script.len(),
            self.control(index).len(),
        ]
        .into_iter()
        .chain(item_sizes);
        Ok(compact_size(sizes.clone().count()).len()
            + sizes
                .map(|size| compact_size(size).len() + size)
                .sum::<usize>())
    }
}

pub struct Bound<'a> {
    compiled: &'a Compiled,
    input: SegwitTxIn,
}

impl Bound<'_> {
    /// Fetch the canonical unsigned CET or the peer-independent refund.
    pub fn unsigned(&self, spend: Spend) -> Result<SegwitTx, Error> {
        self.compiled.index(spend)?;
        let (height, amounts) = match spend {
            Spend::Cet(index) => {
                let range = &self.compiled.partition.ranges()[index];
                (
                    self.compiled.partition.event().maturity_height,
                    [range.payout.long_sats, range.payout.short_sats],
                )
            }
            Spend::Refund => {
                let contract = self.compiled.partition.contract();
                (
                    self.compiled.terms.refund_height,
                    [contract.long_margin_sats, contract.short_margin_sats],
                )
            }
        };
        Ok(SegwitTx {
            version: 2,
            inputs: vec![self.input.clone()],
            outputs: payout_outputs(&self.compiled.terms.payout_scripts, amounts)?,
            locktime: height,
        })
    }

    pub fn sign(
        &self,
        spend: Spend,
        key: &PrivateKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        self.check_signer(key)?;
        let tx = self.unsigned(spend)?;
        let leaf = &self.compiled.leaves[self.compiled.index(spend)?];
        Ok(sign_digest(key, &digest(&tx, 0, leaf)?, rng)?)
    }

    /// Signatures are indexed by the long and short keys. The refund is last.
    pub fn verify_package(
        &self,
        signatures: Vec<[Vec<u8>; 2]>,
    ) -> Result<VerifiedPackage<'_>, Error> {
        let count = self.compiled.cet_count();
        if signatures.len() != count + 1 {
            return Err(Error::Package);
        }
        for (index, pair) in signatures.iter().enumerate() {
            let spend = if index == count {
                Spend::Refund
            } else {
                Spend::Cet(index)
            };
            let tx = self.unsigned(spend)?;
            self.verify_pair(&tx, 0, &self.compiled.leaves[index], pair)?;
        }
        Ok(VerifiedPackage {
            bound: self,
            signatures,
        })
    }

    /// Move the entire post-fee balance into the two parties' next funding policy.
    pub fn rollover(&self, successor: &Compiled) -> Result<SegwitTx, Error> {
        if successor.id == self.compiled.id
            || successor.funded_sats + self.compiled.terms.fee_reserve_sats
                != self.input.prevout_value_sats
        {
            return Err(Error::Terms);
        }
        Ok(SegwitTx {
            version: 2,
            inputs: vec![self.input.clone()],
            outputs: vec![(successor.funded_sats, successor.funding_script.clone())],
            locktime: 0,
        })
    }

    /// A peer supplies the complete agreed batch or rollover transaction.
    pub fn sign_cooperative(
        &self,
        tx: &SegwitTx,
        index: usize,
        key: &PrivateKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<u8>, Error> {
        self.check_signer(key)?;
        let leaf = self.cooperative_leaf(tx, index)?;
        Ok(sign_digest(key, &digest(tx, index, leaf)?, rng)?)
    }

    pub fn attach_cooperative(
        &self,
        tx: &mut SegwitTx,
        index: usize,
        pair: &[Vec<u8>; 2],
    ) -> Result<(), Error> {
        let leaf = self.cooperative_leaf(tx, index)?;
        self.verify_pair(tx, index, leaf, pair)?;
        let control = self.compiled.control(self.compiled.leaves.len() - 1);
        tx.inputs[index].witness = vec![
            pair[1].clone(),
            pair[0].clone(),
            leaf.script.clone(),
            control,
        ];
        Ok(())
    }

    fn cooperative_leaf(&self, tx: &SegwitTx, index: usize) -> Result<&Leaf, Error> {
        let actual = tx.inputs.get(index).ok_or(Error::Funding)?;
        if tx.version != 2
            || tx.locktime != 0
            || actual.outpoint != self.input.outpoint
            || actual.prevout_value_sats != self.input.prevout_value_sats
            || actual.prevout_script_pubkey != self.input.prevout_script_pubkey
            || actual.sequence != self.input.sequence
        {
            return Err(Error::Funding);
        }
        Ok(self
            .compiled
            .leaves
            .last()
            .expect("compiled cooperative leaf"))
    }

    fn check_signer(&self, key: &PrivateKey) -> Result<(), Error> {
        if self
            .compiled
            .terms
            .party_keys
            .contains(&key.get_public_key().into_bytes())
        {
            Ok(())
        } else {
            Err(Error::Package)
        }
    }

    fn verify_pair(
        &self,
        tx: &SegwitTx,
        index: usize,
        leaf: &Leaf,
        pair: &[Vec<u8>; 2],
    ) -> Result<(), Error> {
        let digest = digest(tx, index, leaf)?;
        for (key, signature) in self.compiled.terms.party_keys.into_iter().zip(pair) {
            verify_digest(key, &digest, signature)?;
        }
        Ok(())
    }
}

pub struct VerifiedPackage<'a> {
    bound: &'a Bound<'a>,
    signatures: Vec<[Vec<u8>; 2]>,
}

impl VerifiedPackage<'_> {
    pub fn settle(
        &self,
        price: u64,
        next_height: u32,
        openings: &[Option<Hash>; MEMBERS],
    ) -> Result<SegwitTx, Error> {
        let compiled = self.bound.compiled;
        if next_height <= compiled.partition.event().maturity_height {
            return Err(hash_contract::Error::Early.into());
        }
        let index = compiled.partition.index(price)?;
        hash_contract::check_openings(
            &compiled.partition.event(),
            &compiled.entries[index],
            price,
            next_height,
            openings,
        )?;
        let mut selected = 0;
        let tokens = openings.each_ref().map(|opening| {
            if let Some(token) = opening {
                if selected < QUORUM {
                    selected += 1;
                    return token.to_vec();
                }
            }
            Vec::new()
        });
        self.materialize(Spend::Cet(index), tokens.into_iter().rev())
    }

    pub fn refund(&self, next_height: u32) -> Result<SegwitTx, Error> {
        if next_height <= self.bound.compiled.terms.refund_height {
            return Err(Error::EarlyRefund);
        }
        self.materialize(Spend::Refund, std::iter::empty())
    }

    fn materialize(
        &self,
        spend: Spend,
        tokens: impl Iterator<Item = Vec<u8>>,
    ) -> Result<SegwitTx, Error> {
        let index = self.bound.compiled.index(spend)?;
        let mut tx = self.bound.unsigned(spend)?;
        let pair = &self.signatures[index];
        let mut witness = vec![pair[1].clone(), pair[0].clone()];
        witness.extend(tokens);
        witness.push(self.bound.compiled.leaves[index].script.clone());
        witness.push(self.bound.compiled.control(index));
        tx.inputs[0].witness = witness;
        Ok(tx)
    }
}

/// Build an all-input cooperative settlement at the chosen prices. Parties
/// authorize every output of the agreed batch with fresh signatures.
pub fn cooperative_net(contracts: &[(&Bound<'_>, u64)]) -> Result<SegwitTx, Error> {
    if contracts.is_empty() {
        return Err(Error::Terms);
    }
    let mut outputs = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::with_capacity(contracts.len());
    let mut total_in = 0u64;
    for &(bound, price) in contracts {
        if !seen.insert(bound.input.outpoint) {
            return Err(Error::Funding);
        }
        bound.compiled.partition.index(price)?;
        total_in = total_in
            .checked_add(bound.input.prevout_value_sats)
            .filter(|&n| n <= MAX_VALUE_SATS)
            .ok_or(Error::Terms)?;
        inputs.push(bound.input.clone());
        let payout = bound.compiled.partition.contract().payout_at_price(price);
        for (script, sats) in bound
            .compiled
            .terms
            .payout_scripts
            .iter()
            .zip([payout.long_sats, payout.short_sats])
        {
            if sats > 0 {
                *outputs.entry(script.clone()).or_insert(0u64) += sats;
            }
        }
    }
    let outputs: Vec<_> = outputs
        .into_iter()
        .map(|(script, sats)| (sats, script))
        .collect();
    if outputs
        .iter()
        .any(|(sats, script)| *sats < Script::from_bytes(script).minimal_non_dust().to_sat())
    {
        return Err(Error::Terms);
    }
    Ok(SegwitTx {
        version: 2,
        inputs,
        outputs,
        locktime: 0,
    })
}

fn standard_payout_script(script: &[u8]) -> bool {
    let script = Script::from_bytes(script);
    script.is_p2wpkh() || script.is_p2wsh() || script.is_p2tr()
}

fn payout_outputs(scripts: &[Vec<u8>; 2], sats: [u64; 2]) -> Result<Vec<(u64, Vec<u8>)>, Error> {
    let mut outputs = Vec::with_capacity(2);
    for (script, sats) in scripts.iter().zip(sats) {
        if sats == 0 {
            continue;
        }
        if sats < Script::from_bytes(script).minimal_non_dust().to_sat() {
            return Err(Error::Terms);
        }
        outputs.push((sats, script.clone()));
    }
    Ok(outputs)
}

fn merkle_levels(nodes: Vec<Hash>) -> Vec<Vec<Hash>> {
    let mut levels = vec![nodes];
    while levels.last().unwrap().len() > 1 {
        let parents = levels
            .last()
            .unwrap()
            .chunks(2)
            .map(|pair| {
                if let [left, right] = pair {
                    tap_branch_hash(left, right)
                } else {
                    pair[0]
                }
            })
            .collect();
        levels.push(parents);
    }
    levels
}

fn spending_script(
    id: &Hash,
    keys: &[Hash; 2],
    height: Option<u32>,
    entry: Option<&Entry>,
) -> Vec<u8> {
    let mut script = vec![32];
    script.extend(id);
    script.push(0x75); // DROP
    if let Some(height) = height {
        script.extend(push_script_num(u64::from(height)));
        script.extend([0xb1, 0x75]); // CLTV DROP
    }
    if let Some(entry) = entry {
        for lock in &entry.locks {
            script.extend([0x82, 0x92, 0x63, 0x82, 0x01, 32, 0x88, 0xa8, 32]);
            // SIZE 0NOTEQUAL IF SIZE <32> EQUALVERIFY SHA256 <lock>
            script.extend(lock);
            script.extend([0x88, 0x51, 0x67, 0x75, 0x00, 0x68, 0x6b]);
            // EQUALVERIFY 1 ELSE DROP 0 ENDIF TOALTSTACK
        }
        script.push(0x6c); // FROMALTSTACK
        for _ in 1..MEMBERS {
            script.extend([0x6c, 0x93]);
        } // FROMALTSTACK ADD
        script.extend([0x50 + QUORUM as u8, 0xa2, 0x69]); // threshold GREATERTHANOREQUAL VERIFY
    }
    script.push(32);
    script.extend(keys[0]);
    script.extend([0xd4, 32]); // OP_CHECKSLHSIGVERIFY <short-key>
    script.extend(keys[1]);
    script.push(0xd3); // OP_CHECKSLHSIG
    script
}

fn digest(tx: &SegwitTx, index: usize, leaf: &Leaf) -> Result<Hash, Error> {
    Ok(tx.tapscript_sighash(index, SIGHASH_DEFAULT, Some(&leaf.node), 2)?)
}
