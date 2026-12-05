//! Companion binding for a future proof-mediated settlement verifier.
//! The existing v0 statement and Groth16 relation remain byte-for-byte unchanged.

use shz_utxoref::pqsb_reserve::{Artifact, Statement};

use crate::{
    bitvm3::{BitcoinNetworkCode, UtxoRefL2SettlementStatementV0, split_statement_digest_be_u128},
    error::{NovaBitvmError, Result},
    statement::{Hash, tagged_hash},
};

pub struct PqsbProofBinding {
    pub v0_statement_digest: Hash,
    pub settlement_digest: Hash,
    pub final_txid: Hash,
}

impl PqsbProofBinding {
    /// Construct only after custody has validated the final nonce-bearing Bitcoin artifact.
    /// A proof of the existing v0 digest does not prove this companion relation.
    pub fn try_bind(
        existing: &UtxoRefL2SettlementStatementV0,
        settlement: &Statement,
        artifact: &Artifact,
    ) -> Result<Self> {
        existing.validate_nonzero()?;
        if existing.network_code != BitcoinNetworkCode::Regtest
            || existing.chain_genesis_hash != settlement.genesis
            || existing.contract_id != settlement.contract
            || existing.epoch_id != settlement.epoch
            || hex::encode(existing.settlement_txid) != artifact.txid()
            || artifact.statement() != &settlement.digest()
        {
            return Err(NovaBitvmError::BitVm3(
                "PQSB companion scope or final transaction differs".into(),
            ));
        }
        Ok(Self {
            v0_statement_digest: existing.statement_digest(),
            settlement_digest: settlement.digest(),
            final_txid: existing.settlement_txid,
        })
    }

    pub fn digest(&self) -> Hash {
        let bytes = [
            self.v0_statement_digest,
            self.settlement_digest,
            self.final_txid,
        ]
        .concat();
        tagged_hash("SHZ/PQSB02/bitvm3-companion/v1", &bytes)
    }

    pub fn proposed_public_inputs(&self) -> [u128; 2] {
        split_statement_digest_be_u128(&self.digest())
    }
}
