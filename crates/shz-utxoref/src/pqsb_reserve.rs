//! Private-regtest PQSB settlement for a single UTXORef reserve input.
//! The PQSB-01 custody service owns the one-use key and signs the frozen template.

use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute, blockdata::constants::genesis_block, consensus, transaction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dlc::tagged_hash;
use std::{collections::BTreeSet, str::FromStr};
use thiserror::Error;

use crate::{
    UtxoRefError,
    authorization::{self, Challenge, Evidence, Scheme, Verifier},
    pnl_batch::{FundedVaultUtxo, PnlBatchSnapshotV1, solve_and_verify_pnl_batch},
};

pub mod policy;
pub mod hybrid_audit;
pub mod hybrid_settlement;

pub type Hash = [u8; 32];
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const MAX_TEMPLATE_BYTES: usize = 4_096;
pub const MAX_SIGNED_VBYTES: u64 = 1_250;

#[derive(Debug, Error)]
pub enum Error {
    #[error("experimental PQSB reserve authorization is disabled")]
    Disabled,
    #[error("private Bitcoin regtest with networking disabled is required")]
    Network,
    #[error("invalid reserve, funding binding or independent rollover")]
    Reserve,
    #[error("settlement snapshot does not match the enrolled reserve or policy")]
    Settlement,
    #[error("invalid destination, fee or timelock policy")]
    Terms,
    #[error("artifact rewrites the frozen Bitcoin template")]
    Artifact,
    #[error("settlement authorization did not satisfy receiver policy")]
    Authorization,
    #[error(transparent)]
    Accounting(#[from] UtxoRefError),
}

pub struct Regtest {
    genesis: Hash,
    deployment: Hash,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Configuration {
    pub enabled: bool,
}

impl Regtest {
    pub fn checked(
        configuration: Configuration,
        chain: &str,
        networking_active: bool,
        genesis: &str,
        deployment: Hash,
    ) -> Result<Self, Error> {
        if !configuration.enabled {
            return Err(Error::Disabled);
        }
        if chain != "regtest"
            || networking_active
            || !nonzero(&deployment)
            || genesis != genesis_block(Network::Regtest).block_hash().to_string()
        {
            return Err(Error::Network);
        }
        Ok(Self {
            genesis: hex::decode(genesis)
                .map_err(|_| Error::Network)?
                .try_into()
                .map_err(|_| Error::Network)?,
            deployment,
        })
    }
}

/// Every field is an enrollment pin. The pool ID comes from the full PQSB-01 commitment set.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub funding: FundedVaultUtxo,
    pub scheme: Scheme,
    pub pool: Hash,
    pub parameters: Parameters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameters {
    pub level: u8,
    pub commitments: u16,
    pub positions: u8,
    pub pins: u8,
    pub arrangement_cutoff: u16,
}

impl Parameters {
    pub const REGTEST_64: Self = Self {
        level: 64,
        commitments: 79,
        positions: 9,
        pins: 4,
        arrangement_cutoff: 120,
    };
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollover {
    pub pool: Hash,
    pub script: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub maximum_fee_sats: u64,
    pub minimum_sat_per_vbyte: u64,
    pub lock_height: u32,
    pub admission_deadline: u32,
    pub minimum_confirmations: u32,
}

#[derive(Clone, Copy)]
pub struct ChainObservation {
    pub tip_height: u32,
    pub funding_confirmations: u32,
}

#[derive(Clone, Copy)]
pub struct Event {
    pub contract: Hash,
    pub event: Hash,
    pub outcome_e8: u64,
}

pub struct Statement {
    pub genesis: Hash,
    pub deployment: Hash,
    pub epoch: u64,
    pub prior_state: Hash,
    pub snapshot: Hash,
    pub next_state: Hash,
    pub contract: Hash,
    pub oracle_event: Hash,
    pub outcome_e8: u64,
    pub template: Hash,
    pub source_pool: Hash,
    pub destination_pool: Hash,
    pub destination_script: Hash,
    pub payout_sats: u64,
    pub remaining_sats: u64,
    pub fee_sats: u64,
    pub terms: Terms,
}

impl Statement {
    /// Integer fields are fixed-width big-endian. Script and template hashes are SHA-256.
    pub fn digest(&self) -> Hash {
        let mut bytes = Vec::new();
        for field in [
            &self.genesis,
            &self.deployment,
            &self.prior_state,
            &self.snapshot,
            &self.next_state,
            &self.contract,
            &self.oracle_event,
            &self.template,
            &self.source_pool,
            &self.destination_pool,
            &self.destination_script,
        ] {
            bytes.extend(field);
        }
        for amount in [
            self.epoch,
            self.outcome_e8,
            self.payout_sats,
            self.remaining_sats,
            self.fee_sats,
            self.terms.maximum_fee_sats,
            self.terms.minimum_sat_per_vbyte,
        ] {
            bytes.extend(amount.to_be_bytes());
        }
        for height in [
            self.terms.lock_height,
            self.terms.admission_deadline,
            self.terms.minimum_confirmations,
        ] {
            bytes.extend(height.to_be_bytes());
        }
        tagged_hash(b"SHZ/PQSB02/settlement/v1", &bytes)
    }
}

pub struct Frozen {
    enrollment: Enrollment,
    unsigned: Transaction,
    statement: Statement,
}

impl Frozen {
    /// This guard connects authenticated accounting to the exact transaction. The caller pins
    /// the snapshot independently and verifies the oracle and settlement right before this call.
    pub fn prepare(
        chain: &Regtest,
        enrollment: Enrollment,
        rollover: &Rollover,
        snapshot: &PnlBatchSnapshotV1,
        expected_snapshot: &Hash,
        event: Event,
        terms: Terms,
        observed: ChainObservation,
    ) -> Result<Self, Error> {
        let coin = &enrollment.funding;
        if enrollment.scheme != Scheme::PqsbSegwit
            || enrollment.parameters != Parameters::REGTEST_64
            || !nonzero(&enrollment.pool)
            || !nonzero(&rollover.pool)
            || enrollment.pool == rollover.pool
            || coin.script_pubkey == rollover.script
            || !p2wsh(&coin.script_pubkey)
            || !p2wsh(&rollover.script)
            || !nonzero(&coin.outpoint.txid)
            || !(1..=MAX_MONEY).contains(&coin.sats)
        {
            return Err(Error::Reserve);
        }
        if terms.minimum_confirmations == 0
            || terms.minimum_sat_per_vbyte == 0
            || observed.funding_confirmations < terms.minimum_confirmations
            || observed.tip_height > terms.admission_deadline
            || terms.lock_height > terms.admission_deadline
            || terms.admission_deadline >= 500_000_000
        {
            return Err(Error::Terms);
        }
        let [vault] = snapshot.vaults.as_slice() else {
            return Err(Error::Settlement);
        };
        if snapshot.network != "regtest"
            || snapshot.epoch_id == 0
            || !nonzero(&snapshot.previous_state_root)
            || !nonzero(&event.event)
            || !nonzero(&event.contract)
            || event.outcome_e8 == 0
            || vault.utxos.as_slice() != std::slice::from_ref(coin)
            || vault.change_script_pubkey != rollover.script
            || snapshot.accounts.len() > 32
            || snapshot.obligations.len() > 128
            || snapshot.routes.len() > 128
            || snapshot.accounts.iter().any(|a| a.equity_sats > coin.sats)
            || snapshot.obligations.iter().any(|o| o.sats > coin.sats)
        {
            return Err(Error::Settlement);
        }
        let fee = vault.fee_sats;
        if fee > terms.maximum_fee_sats
            || terms
                .minimum_sat_per_vbyte
                .checked_mul(MAX_SIGNED_VBYTES)
                .is_none_or(|floor| fee < floor)
        {
            return Err(Error::Terms);
        }
        let verified = solve_and_verify_pnl_batch(snapshot, expected_snapshot)?;
        let mut outputs = Vec::new();
        let mut payout_sats = 0u64;
        let mut destinations = BTreeSet::new();
        for account in &snapshot.accounts {
            let value = verified.direct_payouts_sats[&account.id];
            if value == 0 {
                continue;
            }
            let script = account.payout_script_pubkey.as_ref().ok_or(Error::Terms)?;
            if script.len() != 22 || script[..2] != [0, 20] || !destinations.insert(script) {
                return Err(Error::Terms);
            }
            outputs.push(payment(value, script)?);
            payout_sats = payout_sats.checked_add(value).ok_or(Error::Terms)?;
        }
        let remaining_sats = verified.vault_residuals_sats[&vault.id];
        if outputs.len() > 1
            || payout_sats
                .checked_add(remaining_sats)
                .and_then(|v| v.checked_add(fee))
                != Some(coin.sats)
        {
            return Err(Error::Settlement);
        }
        outputs.push(payment(remaining_sats, &rollover.script)?);
        let outpoint = OutPoint {
            txid: Txid::from_str(&hex::encode(coin.outpoint.txid)).map_err(|_| Error::Reserve)?,
            vout: coin.outpoint.vout,
        };
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(terms.lock_height),
            input: vec![TxIn {
                previous_output: outpoint,
                sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                script_sig: ScriptBuf::new(),
                witness: Witness::new(),
            }],
            output: outputs,
        };
        let statement = Statement {
            genesis: chain.genesis,
            deployment: chain.deployment,
            epoch: snapshot.epoch_id,
            prior_state: snapshot.previous_state_root,
            snapshot: verified.snapshot_hash,
            next_state: verified.next_accounting_state_root,
            contract: event.contract,
            oracle_event: event.event,
            outcome_e8: event.outcome_e8,
            template: sha256(&consensus::serialize(&unsigned)),
            source_pool: enrollment.pool,
            destination_pool: rollover.pool,
            destination_script: sha256(&rollover.script),
            payout_sats,
            remaining_sats,
            fee_sats: fee,
            terms,
        };
        Ok(Self {
            enrollment,
            unsigned,
            statement,
        })
    }

    pub fn unsigned(&self) -> Vec<u8> {
        consensus::serialize(&self.unsigned)
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    pub fn authorize(
        &self,
        proof: &dyn policy::ProofVerifier,
        proof_bytes: &[u8],
        roster: &policy::Roster,
        approvals: &[policy::Approval],
    ) -> Result<Authorization<'_>, Error> {
        let digest = self.statement.digest();
        proof.verify(&digest, proof_bytes)?;
        roster.verify(
            self.statement.deployment,
            self.statement.epoch,
            &digest,
            approvals,
        )?;
        Ok(Authorization {
            frozen: self,
            digest,
        })
    }

    fn inspect(&self, raw: &[u8]) -> Result<Transaction, Error> {
        if raw.len() > MAX_TEMPLATE_BYTES * 2 {
            return Err(Error::Artifact);
        }
        let mut tx: Transaction = consensus::deserialize(raw).map_err(|_| Error::Artifact)?;
        if consensus::serialize(&tx) != raw
            || tx.input.len() != 1
            || tx.input[0].witness.is_empty()
            || tx.vsize() as u64 > MAX_SIGNED_VBYTES
        {
            return Err(Error::Artifact);
        }
        let script = tx.input[0].witness.last().ok_or(Error::Artifact)?;
        if sha256(script) != self.enrollment.funding.script_pubkey[2..] {
            return Err(Error::Artifact);
        }
        let nonce = tx.output.pop().ok_or(Error::Artifact)?;
        let bytes = nonce.script_pubkey.as_bytes();
        if nonce.value != Amount::ZERO || bytes.len() != 34 || bytes[..2] != [0x6a, 32] {
            return Err(Error::Artifact);
        }
        let witness = std::mem::take(&mut tx.input[0].witness);
        if tx != self.unsigned {
            return Err(Error::Artifact);
        }
        tx.input[0].witness = witness;
        tx.output.push(nonce);
        Ok(tx)
    }
}

pub struct Authorization<'a> {
    frozen: &'a Frozen,
    digest: Hash,
}

impl Authorization<'_> {
    pub fn template(&self) -> Vec<u8> {
        self.frozen.unsigned()
    }

    pub fn verify_artifact(
        &self,
        raw: &[u8],
        script: &dyn ScriptVerifier,
    ) -> Result<Artifact, Error> {
        let tx = self.frozen.inspect(raw)?;
        verify_script(script, &self.frozen.enrollment.funding, raw)?;
        Ok(Artifact {
            statement: self.digest,
            sha256: sha256(raw),
            txid: tx.compute_txid().to_string(),
            wtxid: tx.compute_wtxid().to_string(),
            weight: tx.weight().to_wu(),
            vbytes: tx.vsize(),
        })
    }

    pub fn verifier<'a>(&'a self, script: &'a dyn ScriptVerifier) -> PqsbVerifier<'a> {
        PqsbVerifier {
            authorization: self,
            script,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Artifact {
    statement: Hash,
    sha256: Hash,
    txid: String,
    wtxid: String,
    weight: u64,
    vbytes: usize,
}

impl Artifact {
    pub fn statement(&self) -> &Hash {
        &self.statement
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }
}

/// Receiver-pinned Bitcoin consensus interpreter. The PQSB-01 validator also checks relay
/// constraints and the exposed arrangement count before sealing.
pub trait ScriptVerifier {
    fn verify_input(&self, coin: &FundedVaultUtxo, raw: &[u8]) -> bool;
}

fn verify_script(
    script: &dyn ScriptVerifier,
    coin: &FundedVaultUtxo,
    raw: &[u8],
) -> Result<(), Error> {
    if !script.verify_input(coin, raw) {
        return Err(Error::Artifact);
    }
    Ok(())
}

pub struct PqsbVerifier<'a> {
    authorization: &'a Authorization<'a>,
    script: &'a dyn ScriptVerifier,
}

impl Verifier for PqsbVerifier<'_> {
    fn scheme(&self) -> Scheme {
        Scheme::PqsbSegwit
    }

    fn capabilities(&self) -> authorization::Capabilities {
        authorization::Capabilities {
            input_weight_upper_bound: Some(MAX_SIGNED_VBYTES * 4),
            ..self.scheme().capabilities()
        }
    }

    fn verify(
        &self,
        challenge: Challenge<'_>,
        evidence: Evidence<'_>,
    ) -> Result<(), authorization::Error> {
        if challenge.digest != &self.authorization.digest || !matches!(evidence, Evidence::Bitcoin)
        {
            return Err(authorization::Error::Policy);
        }
        let bytes = challenge.artifact.ok_or(authorization::Error::Policy)?;
        self.authorization
            .verify_artifact(bytes, self.script)
            .map(|_| ())
            .map_err(|_| authorization::Error::Rejected)
    }
}

/// Verifies a frozen legacy artifact on a private node. Admission remains nonstandard and
/// the reserve manager has no legacy funding or signing path.
pub struct LegacyVerifier<'a> {
    coin: &'a FundedVaultUtxo,
    template: Transaction,
    digest: Hash,
    script: &'a dyn ScriptVerifier,
}

impl<'a> LegacyVerifier<'a> {
    pub fn new(
        _chain: &Regtest,
        coin: &'a FundedVaultUtxo,
        exact_template: &[u8],
        script: &'a dyn ScriptVerifier,
    ) -> Result<Self, Error> {
        if exact_template.len() > MAX_TEMPLATE_BYTES
            || !(1..=MAX_MONEY).contains(&coin.sats)
            || coin.script_pubkey.is_empty()
            || ScriptBuf::from_bytes(coin.script_pubkey.clone()).is_witness_program()
        {
            return Err(Error::Reserve);
        }
        let template: Transaction =
            consensus::deserialize(exact_template).map_err(|_| Error::Artifact)?;
        let [input] = template.input.as_slice() else {
            return Err(Error::Artifact);
        };
        if consensus::serialize(&template) != exact_template
            || !input.witness.is_empty()
            || !input.script_sig.is_empty()
            || input.previous_output.txid.to_string() != hex::encode(coin.outpoint.txid)
            || input.previous_output.vout != coin.outpoint.vout
        {
            return Err(Error::Artifact);
        }
        let mut binding = coin.sats.to_be_bytes().to_vec();
        binding.extend(sha256(&coin.script_pubkey));
        binding.extend(sha256(exact_template));
        let digest = tagged_hash(b"SHZ/PQSB02/legacy-verify/v1", &binding);
        Ok(Self {
            coin,
            template,
            digest,
            script,
        })
    }

    pub fn digest(&self) -> &Hash {
        &self.digest
    }
}

impl Verifier for LegacyVerifier<'_> {
    fn scheme(&self) -> Scheme {
        Scheme::PqsbLegacy
    }

    fn verify(
        &self,
        challenge: Challenge<'_>,
        evidence: Evidence<'_>,
    ) -> Result<(), authorization::Error> {
        use authorization::Error as AuthError;
        if challenge.digest != &self.digest || !matches!(evidence, Evidence::Bitcoin) {
            return Err(AuthError::Policy);
        }
        let raw = challenge.artifact.ok_or(AuthError::Policy)?;
        if raw.len() > 32_768 {
            return Err(AuthError::Rejected);
        }
        let mut tx: Transaction = consensus::deserialize(raw).map_err(|_| AuthError::Rejected)?;
        if tx.input.len() != 1
            || consensus::serialize(&tx) != raw
            || tx.input[0].script_sig.is_empty()
        {
            return Err(AuthError::Rejected);
        }
        tx.input[0].script_sig = ScriptBuf::new();
        if tx != self.template {
            return Err(AuthError::Rejected);
        }
        verify_script(self.script, self.coin, raw).map_err(|_| AuthError::Rejected)
    }
}

fn nonzero(hash: &Hash) -> bool {
    *hash != [0; 32]
}

fn p2wsh(script: &[u8]) -> bool {
    script.len() == 34 && script[..2] == [0, 32] && script[2..].iter().any(|b| *b != 0)
}

fn payment(sats: u64, script: &[u8]) -> Result<TxOut, Error> {
    let script_pubkey = ScriptBuf::from_bytes(script.to_vec());
    if sats < script_pubkey.minimal_non_dust().to_sat() || sats > MAX_MONEY {
        return Err(Error::Terms);
    }
    Ok(TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    })
}

pub fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
