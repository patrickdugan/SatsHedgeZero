//! Exact bounded BTC spend relation. The caller pins the public instance from
//! the live native Char journal and observed prevouts before invoking the verifier.
use halo2curves::bn256::Fr as F;
use lightninger_bitvm3_clearing::gadgets::{
    alloc_bytes, bind_halves, const_bits, enforce_eq, fu, lc_bytes_le, le_halves, range,
    sha256_fixed, sha256_native, W,
};
use nova_snark::{
    frontend::{gadgets::boolean::Boolean, num::AllocatedNum, ConstraintSystem, SynthesisError},
    traits::circuit::StepCircuit,
};
use serde::{Deserialize, Serialize};
use shz_mnr05_bitvm3_ln_dlc::bitvm3_taproot::encode_boundary_preimage;

pub const RELATION: &str = "shz-char-02/bitvm-exact-btc-settlement/v1";
pub const CSV: u32 = 6;
pub const FEE: u64 = 2_000;
pub const TX_LEN: usize = 262;
const INPUTS: usize = 32;
const CONTEXT_DOMAIN: &[u8] = b"SHZ/CHAR/BITVM/BOUND/V1\0";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lane {
    pub cap: u64,
    pub paid: u64,
    pub collected: u64,
    pub pending: u64,
    pub margin: u64,
}

impl Lane {
    fn fields(self) -> [u64; 5] {
        [
            self.cap,
            self.paid,
            self.collected,
            self.pending,
            self.margin,
        ]
    }
}

pub fn context_hash(metadata: &[u8; 32], outpoints: &[[u8; 36]; 2], lanes: &[Lane; 2]) -> [u8; 32] {
    let mut preimage = CONTEXT_DOMAIN.to_vec();
    preimage.extend(metadata);
    for outpoint in outpoints {
        preimage.extend(outpoint);
    }
    for lane in lanes {
        for n in lane.fields() {
            preimage.extend(n.to_le_bytes());
        }
    }
    sha256_native(&preimage)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendStep {
    pub context: [u8; 32],
    pub metadata: [u8; 32],
    pub stripped_tx: Vec<u8>,
    pub lanes: [Lane; 2],
    pub bond: u64,
}

impl SpendStep {
    pub fn boundary(&self) -> [u8; 72] {
        encode_boundary_preimage(&self.context, &sha256_native(&self.stripped_tx[129..258]))
    }

    pub fn txid(&self) -> [u8; 32] {
        let mut digest = sha256_native(&sha256_native(&self.stripped_tx));
        digest.reverse();
        digest
    }

    pub fn public(&self) -> Vec<F> {
        assert_eq!(self.stripped_tx.len(), TX_LEN);
        let mut z = Vec::with_capacity(INPUTS);
        fn digest(z: &mut Vec<F>, bytes: &[u8]) {
            let (lo, hi) = le_halves(bytes.try_into().expect("32-byte field"));
            z.extend([fu(lo), fu(hi)]);
        }
        digest(&mut z, &self.context);
        digest(&mut z, &sha256_native(&self.boundary()));
        digest(&mut z, &self.txid());
        for i in 0..3 {
            let start = 5 + 41 * i;
            digest(&mut z, &self.stripped_tx[start..start + 32]);
            let vout =
                u32::from_le_bytes(self.stripped_tx[start + 32..start + 36].try_into().unwrap());
            z.push(F::from(u64::from(vout)));
        }
        for lane in self.lanes {
            z.extend(lane.fields().map(F::from));
        }
        z.push(F::from(self.bond));
        for i in 0..3 {
            let start = 140 + 43 * i;
            digest(&mut z, &self.stripped_tx[start..start + 32]);
        }
        assert_eq!(z.len(), INPUTS);
        z
    }
}

impl StepCircuit<F> for SpendStep {
    fn arity(&self) -> usize {
        INPUTS
    }

    fn synthesize<CS: ConstraintSystem<F>>(
        &self,
        cs: &mut CS,
        z: &[AllocatedNum<F>],
    ) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
        if self.stripped_tx.len() != TX_LEN {
            return Err(SynthesisError::Unsatisfiable(
                "wrong stripped transaction length".into(),
            ));
        }
        let mut context_preimage = const_bits(CONTEXT_DOMAIN);
        context_preimage.extend(alloc_bytes(
            cs.namespace(|| "accepted Char metadata"),
            &self.metadata,
        )?);

        let mut tx = const_bits(&[2, 0, 0, 0, 3]);
        for i in 0..3 {
            let start = 5 + i * 41;
            let pos = 6 + i * 3;
            let prevout = alloc_bytes(
                cs.namespace(|| format!("prevout {i}")),
                &self.stripped_tx[start..start + 36],
            )?;
            bind_halves(
                cs,
                &format!("outpoint hash {i}"),
                &prevout[..256],
                &z[pos],
                &z[pos + 1],
            );
            cs.enforce(
                || format!("vout {i}"),
                |_| lc_bytes_le::<CS>(&prevout[256..]) - z[pos + 2].get_variable(),
                |lc| lc + CS::one(),
                |lc| lc,
            );
            if i < 2 {
                context_preimage.extend(prevout.iter().cloned());
            }
            tx.extend(prevout);
            tx.extend(const_bits(&[0]));
            tx.extend(const_bits(
                &(if i == 2 { CSV } else { 0xffff_fffe }).to_le_bytes(),
            ));
        }
        tx.extend(const_bits(&[3]));

        let mut delta = W::zero();
        let mut output_bits = Vec::new();
        for i in 0..3 {
            let start = 129 + 43 * i;
            let amount: [u8; 8] = self.stripped_tx[start..start + 8].try_into().unwrap();
            let amount_bits = alloc_bytes(cs.namespace(|| format!("output value {i}")), &amount)?;
            let amount = W {
                lc: lc_bytes_le::<CS>(&amount_bits),
                v: u64::from_le_bytes(amount) as i128,
            };
            let expected = if i == 2 {
                let bond = W::num(&z[25], self.bond as i128);
                range(cs.namespace(|| "bond"), &bond, 64)?;
                bond.sub(&W::konst::<CS>(FEE as i128))
            } else {
                let l = self.lanes[i];
                let index = 15 + i * 5;
                let vals = l.fields();
                let mut values = Vec::new();
                for (j, n) in vals.into_iter().enumerate() {
                    let value = W::num(&z[index + j], n as i128);
                    let bits = range(cs.namespace(|| format!("reservation {i} {j}")), &value, 64)?;
                    context_preimage.extend(
                        bits.as_chunks::<8>()
                            .0
                            .iter()
                            .flat_map(|byte| byte.iter().rev().cloned()),
                    );
                    values.push(value);
                }
                range(
                    cs.namespace(|| format!("reservation covers margin {i}")),
                    &values[3].sub(&values[4]),
                    64,
                )?;
                let net = values[1].sub(&values[2]);
                delta = delta.add(&net);
                values[0].add(&net)
            };
            enforce_eq(
                cs,
                &format!("exact settlement value {i}"),
                &amount,
                &expected,
            );
            output_bits.extend(amount_bits);
            output_bits.extend(const_bits(&[34, 0x51, 0x20]));
            let script = alloc_bytes(
                cs.namespace(|| format!("output key {i}")),
                &self.stripped_tx[start + 11..start + 43],
            )?;
            bind_halves(
                cs,
                &format!("output script {i}"),
                &script,
                &z[26 + 2 * i],
                &z[27 + 2 * i],
            );
            output_bits.extend(script);
        }
        enforce_eq(cs, "balanced clearing", &delta, &W::zero());
        let context = sha256_fixed(
            cs.namespace(|| "Char metadata and exact reservation"),
            &context_preimage,
        )?;
        bind_halves(cs, "context", &context, &z[0], &z[1]);
        let out_digest = sha256_fixed(cs.namespace(|| "output vector"), &output_bits)?;
        let mut boundary = const_bits(b"SHZBND01");
        boundary.extend(context);
        boundary.extend(out_digest);
        let boundary = sha256_fixed(cs.namespace(|| "BitVM boundary"), &boundary)?;
        bind_halves(cs, "boundary", &boundary, &z[2], &z[3]);
        tx.extend(output_bits);
        tx.extend(const_bits(&[0; 4]));
        let hash = sha256_fixed(cs.namespace(|| "transaction serialization"), &tx)?;
        let hash = sha256_fixed(cs.namespace(|| "transaction id"), &hash)?;
        let display: Vec<Boolean> = hash
            .as_chunks::<8>()
            .0
            .iter()
            .rev()
            .flatten()
            .cloned()
            .collect();
        bind_halves(cs, "display transaction id", &display, &z[4], &z[5]);
        Ok(z.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightninger_bitvm3_clearing::gadgets::alloc_num;
    use nova_snark::frontend::test_cs::TestConstraintSystem;
    use shz_utxoref::mnr02::{SegwitTx, SegwitTxIn};

    #[test]
    fn exact_spend_and_reserve_arithmetic_are_constrained() {
        let script = |byte| [vec![0x51, 0x20], vec![byte; 32]].concat();
        let input = |byte, sequence, value| {
            SegwitTxIn::from_display_txid(
                &hex::encode([byte; 32]),
                0,
                sequence,
                value,
                script(byte),
            )
            .unwrap()
        };
        let tx = SegwitTx {
            version: 2,
            inputs: vec![
                input(1, 0xffff_fffe, 1_000_000),
                input(2, 0xffff_fffe, 1_000_000),
                input(3, CSV, 100_000),
            ],
            outputs: vec![
                (1_000_321, script(1)),
                (999_679, script(2)),
                (100_000 - FEE, script(4)),
            ],
            locktime: 0,
        };
        let mut step = SpendStep {
            context: [0; 32],
            metadata: [11; 32],
            stripped_tx: tx.serialize_unsigned(),
            bond: 100_000,
            lanes: [
                Lane {
                    cap: 1_000_000,
                    paid: 321,
                    collected: 0,
                    pending: 100_000,
                    margin: 100_000,
                },
                Lane {
                    cap: 1_000_000,
                    paid: 0,
                    collected: 321,
                    pending: 100_000,
                    margin: 100_000,
                },
            ],
        };
        let outpoints = [tx.inputs[0].outpoint, tx.inputs[1].outpoint];
        step.context = context_hash(&step.metadata, &outpoints, &step.lanes);
        let check = |step: &SpendStep, public: Vec<F>| {
            let mut cs = TestConstraintSystem::<F>::new();
            let z: Vec<_> = public
                .into_iter()
                .enumerate()
                .map(|(i, val)| alloc_num(cs.namespace(|| format!("input {i}")), val).unwrap())
                .collect();
            step.synthesize(&mut cs, &z).is_ok() && cs.is_satisfied()
        };
        let exact = step.public();
        assert!(check(&step, exact.clone()));
        step.metadata[0] ^= 1;
        assert!(
            !check(&step, exact.clone()),
            "unrelated accepted proposal verified"
        );
        step.metadata[0] ^= 1;
        let mut changed = tx;
        changed.outputs[0].0 += 1;
        changed.outputs[1].0 -= 1;
        step.stripped_tx = changed.serialize_unsigned();
        assert!(
            !check(&step, step.public()),
            "self-consistent wrong payout verified"
        );
        changed.outputs[0].0 -= 1;
        changed.outputs[1].0 += 1;
        changed.inputs[2].outpoint[0] ^= 1;
        step.stripped_tx = changed.serialize_unsigned();
        assert!(
            !check(&step, exact),
            "different assertion outpoint verified"
        );
    }
}
