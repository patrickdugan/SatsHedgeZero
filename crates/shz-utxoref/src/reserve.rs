//! UTXO classification and unsigned single-input reserve migration plans.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    mnr02::{SegwitTx, SegwitTxIn},
    settlement::{self, Descriptor, MAX_VALUE_SATS, Path},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownExposure {
    /// Inventory could not establish whether material appeared elsewhere.
    Unknown,
    /// Inventory matched a key or witness script in external evidence.
    Seen,
    /// The supplied inventory found no previous exposure.
    Unseen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    PublicKeyInOutput,
    PreviouslyExposed,
    HashCommitted,
    ExposureUnknown,
    ExperimentalWitnessV2,
    UnknownScript,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub confirmations: u32,
    pub coinbase: bool,
    /// Includes pledged and channel-bound outpoints with presigned transactions.
    pub encumbered: bool,
    pub known_exposure: KnownExposure,
    pub descriptor: Option<Descriptor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InventoryRow {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub exposure: Exposure,
    pub descriptor_matched: bool,
    pub encumbered: bool,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid or duplicate inventory outpoint")]
    Outpoint,
    #[error("inventory or destination descriptor does not match the output")]
    Descriptor,
    #[error("collateral is encumbered")]
    Encumbered,
    #[error("the UTXO is unconfirmed or the selected path has not matured")]
    Immature,
    #[error("migration destination must have fresh keys and a different output script")]
    Destination,
    #[error("migration would exceed the fee budget or create dust")]
    Fee,
    #[error(transparent)]
    Settlement(#[from] settlement::Error),
    #[error(transparent)]
    Transaction(#[from] crate::UtxoRefError),
}

pub fn inventory(utxos: &[Utxo]) -> Result<Vec<InventoryRow>, Error> {
    let mut seen = BTreeSet::new();
    let mut rows = Vec::with_capacity(utxos.len());
    for utxo in utxos {
        let input = utxo.input(0)?;
        if !seen.insert(input.outpoint) {
            return Err(Error::Outpoint);
        }
        let matched = utxo
            .descriptor
            .as_ref()
            .map(Descriptor::compile)
            .transpose()?
            .is_some_and(|compiled| compiled.matches(&utxo.script_pubkey));
        rows.push(InventoryRow {
            txid: hex::encode(hex::decode(&utxo.txid).map_err(|_| Error::Outpoint)?),
            vout: utxo.vout,
            value_sats: utxo.value_sats,
            exposure: classify(&utxo.script_pubkey, utxo.known_exposure),
            descriptor_matched: matched,
            encumbered: utxo.encumbered,
        });
    }
    Ok(rows)
}

pub fn classify(bytes: &[u8], evidence: KnownExposure) -> Exposure {
    let script = bitcoin::Script::from_bytes(bytes);
    if bytes.len() == 34 && bytes[..2] == [0x52, 32] {
        return Exposure::ExperimentalWitnessV2;
    }
    if script.is_p2tr() || script.is_p2pk() || script.is_multisig() {
        return Exposure::PublicKeyInOutput;
    }
    if script.is_p2wsh() || script.is_p2wpkh() || script.is_p2pkh() || script.is_p2sh() {
        return match evidence {
            KnownExposure::Seen => Exposure::PreviouslyExposed,
            KnownExposure::Unseen => Exposure::HashCommitted,
            KnownExposure::Unknown => Exposure::ExposureUnknown,
        };
    }
    Exposure::UnknownScript
}

#[derive(Debug, Clone, Serialize)]
pub struct Migration {
    pub txid: String,
    pub prevout_vout: u32,
    pub exposure: Exposure,
    pub path: Path,
    pub source_value_sats: u64,
    pub estimated_weight: u64,
    pub estimated_vsize: u64,
    pub fee_sats: u64,
    pub destination_sats: u64,
    pub unsigned_tx_hex: String,
}

impl Utxo {
    fn input(&self, sequence: u32) -> Result<SegwitTxIn, Error> {
        if !(1..=MAX_VALUE_SATS).contains(&self.value_sats) {
            return Err(Error::Settlement(settlement::Error::Amount));
        }
        let input = SegwitTxIn::from_display_txid(
            &self.txid,
            self.vout,
            sequence,
            self.value_sats,
            self.script_pubkey.clone(),
        )
        .map_err(|_| Error::Outpoint)?;
        if input.outpoint[..32] == [0; 32] {
            return Err(Error::Outpoint);
        }
        Ok(input)
    }
}

/// Plans a full-value sweep less the bounded network fee. A selected wallet
/// can sign this transaction only after checking the live prevout and its own
/// custody constraints; this API operates on caller-supplied inventory.
pub fn plan_migration(
    source: &Utxo,
    path: Path,
    destination: &Descriptor,
    sat_per_kvb: u64,
    max_fee_sats: u64,
) -> Result<(Migration, SegwitTx), Error> {
    let source_policy = source
        .descriptor
        .as_ref()
        .ok_or(Error::Descriptor)?
        .compile()?;
    let destination_policy = destination.compile()?;
    let script = destination_policy.funding_script()?;
    source_policy.funding_script()?;
    if !source_policy.matches(&source.script_pubkey) {
        return Err(Error::Descriptor);
    }
    if source.encumbered {
        return Err(Error::Encumbered);
    }
    if source_policy.matches(script) || source_policy.shares_key(&destination_policy) {
        return Err(Error::Destination);
    }
    let selected = source_policy.path(path);
    let minimum = 1u32
        .max(u32::from(selected.csv_blocks))
        .max(if source.coinbase { 100 } else { 0 });
    if source.confirmations < minimum {
        return Err(Error::Immature);
    }
    let input = source.input(selected.sequence())?;
    let mut tx = SegwitTx {
        version: 2,
        inputs: vec![input],
        outputs: vec![(0, script.to_vec())],
        locktime: 0,
    };
    let weight =
        (tx.serialize_unsigned().len() as u64) * 4 + 2 + selected.max_witness_bytes() as u64;
    let vsize = weight.div_ceil(4);
    let fee = vsize
        .checked_mul(sat_per_kvb)
        .map(|m| m.div_ceil(1000))
        .ok_or(Error::Fee)?;
    let dust = bitcoin::Script::from_bytes(script)
        .minimal_non_dust()
        .to_sat();
    let remaining = source
        .value_sats
        .checked_sub(fee)
        .filter(|&amount| amount >= dust)
        .ok_or(Error::Fee)?;
    if fee > max_fee_sats || sat_per_kvb == 0 {
        return Err(Error::Fee);
    }
    tx.outputs[0].0 = remaining;
    let migration = Migration {
        txid: source.txid.to_ascii_lowercase(),
        prevout_vout: source.vout,
        exposure: classify(&source.script_pubkey, source.known_exposure),
        path,
        source_value_sats: source.value_sats,
        estimated_weight: weight,
        estimated_vsize: vsize,
        fee_sats: fee,
        destination_sats: remaining,
        unsigned_tx_hex: hex::encode(tx.serialize_unsigned()),
    };
    Ok((migration, tx))
}
