//! Exact export of the separate MNR-05 vault-nullifier and settlement transaction relation.
use halo2curves::bn256::Fr;
use lightninger_bitvm3_clearing::audit::{record, AuditCS};
use shz_mnr05_bitvm3_ln_dlc::unified_batch_circuit::{
    bn_from_u128, build_unified_batch_steps_and_claim, le_u128_halves, Mnr05UnifiedBatchStep,
};
use shz_nova_bitvm::bitvm3::{UtxoRefL2SettlementStatementV0, BITVM3_STATEMENT_LEN};

pub struct Fixture {
    pub steps: Vec<Mnr05UnifiedBatchStep>,
    pub statement: [u8; BITVM3_STATEMENT_LEN],
    states: Vec<Vec<Fr>>,
}

impl Fixture {
    pub fn new() -> Result<Self, String> {
        let seed = Mnr05UnifiedBatchStep::blank();
        let pins = UtxoRefL2SettlementStatementV0::decode(&seed.statement_304b)
            .map_err(|e| e.to_string())?;
        let (steps, claim, stmt) = build_unified_batch_steps_and_claim(
            pins.network_code,
            pins.chain_genesis_hash,
            pins.contract_id,
            pins.assertion_txid,
            pins.assertion_vout,
            pins.program_hash,
            pins.verifying_key_hash,
            pins.epoch_id,
            seed.stripped_tx_348b,
            seed.input_amounts_sats,
            seed.miner_fee_sats,
            [0, 1, 2],
            seed.oracle,
        )?;
        let states = steps
            .iter()
            .enumerate()
            .map(|(i, step)| {
                let mut state = claim.state(i as u64);
                let (lo, hi) = le_u128_halves(&step.cur_nullifier_root);
                state[1] = bn_from_u128(lo);
                state[2] = bn_from_u128(hi);
                state
            })
            .chain(std::iter::once(claim.state(steps.len() as u64)))
            .collect();
        Ok(Self {
            steps,
            statement: stmt.encode(),
            states,
        })
    }

    pub fn record(&self, index: usize) -> Result<(AuditCS, Vec<u32>), String> {
        let step = self
            .steps
            .get(index)
            .ok_or("nullifier step must be in 0..3")?;
        let tx = &step.stripped_tx_348b;
        let outpoints = [&tx[5..41], &tx[46..82], &tx[87..123]];
        if outpoints[0] == outpoints[1]
            || outpoints[0] == outpoints[2]
            || outpoints[1] == outpoints[2]
        {
            return Err("duplicate settlement vault outpoint".into());
        }
        let (cs, wires) = record(step, &self.states[index]);
        if let Some(row) = cs.satisfied() {
            return Err(format!("nullifier transition is unsatisfied at row {row}"));
        }
        let arity = self.states[index].len();
        if wires.len() != 2 * arity
            || wires[arity..]
                .iter()
                .map(|&i| cs.values[i as usize])
                .ne(self.states[index + 1].iter().copied())
        {
            return Err(
                "nullifier transition output differs from the expected root or public state".into(),
            );
        }
        Ok((cs, wires))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_step_binds_the_persisted_root_and_rejects_slot_replay() {
        let mut fixture = Fixture::new().unwrap();
        fixture.record(2).unwrap();
        fixture.steps[2].vault_slot = fixture.steps[0].vault_slot;
        assert!(fixture.record(2).is_err());
        fixture.steps[2].vault_slot = 2;
        fixture.steps[2].statement_304b[100] ^= 1;
        assert!(fixture.record(2).is_err());
        fixture.steps[2].stripped_tx_348b.copy_within(5..41, 46);
        assert!(fixture
            .record(2)
            .err()
            .unwrap()
            .contains("duplicate settlement vault outpoint"));
    }
}
