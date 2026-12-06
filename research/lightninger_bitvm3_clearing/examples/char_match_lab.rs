//! Bounded Nova arithmetic for a full-fill, zero-fee perpetual match.
//! The public input labels a Char proposal. This circuit does not decode its
//! signed commands or authorize an on-chain settlement.

use bincode::Options;
use halo2curves::bn256::Fr as F;
use lightninger_bitvm3_clearing::{
    fold::{prove, E1, E2, S1, S2},
    gadgets::{alloc_num, enforce_eq, fi, le, range, select, select_honest, sha256_native, W},
};
use nova_snark::{
    frontend::{num::AllocatedNum, ConstraintSystem, SynthesisError},
    nova::{CompressedSNARK, PublicParams},
    traits::{circuit::StepCircuit, snark::RelaxedR1CSSNARKTrait},
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const RELATION: &str = "shz-char-02/match-two-asks-full-fill/v1";
const INPUTS: usize = 19;
const SATS_PER_BTC: i128 = 100_000_000;

// Public input: domain and proposal limbs; mark; maker price, activation and
// reserved sats for each ask; taker limit, quantity, free sats, already accepted
// nonce and incoming nonce; claimed fill price and margin; existing escrow.
// Public output: the same statement with the matching asks' collateral,
// taker free balance, escrow, and accepted nonce updated by the computed match.
#[derive(Clone)]
struct MatchStep([i128; INPUTS]);

impl MatchStep {
    fn fixture() -> Self {
        Self([
            0x1122, 0x3344, 0x5566, 0x7788, 100_000, 100_000, 21, 2_000_000, 100_000, 23,
            2_000_000, 100_010, 1000, 3_000_000, 3, 4, 100_000, 1_000_000, 0,
        ])
    }

    fn public(&self) -> Vec<F> {
        self.0.into_iter().map(fi).collect()
    }
}

impl StepCircuit<F> for MatchStep {
    fn arity(&self) -> usize {
        INPUTS
    }

    fn synthesize<CS: ConstraintSystem<F>>(
        &self,
        cs: &mut CS,
        z: &[AllocatedNum<F>],
    ) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
        let x: Vec<_> = z.iter().zip(&self.0).map(|(n, &v)| W::num(n, v)).collect();
        let one = W::konst::<CS>(1);
        for (i, value) in x.iter().enumerate().skip(4) {
            range(cs.namespace(|| format!("range {i}")), value, 40)?;
        }
        for i in [4, 5, 8, 11, 12, 17] {
            range(
                cs.namespace(|| format!("positive {i}")),
                &x[i].sub(&one),
                40,
            )?;
        }
        // Lowest price, then lowest activation. Lexicographic keys are exact
        // integers since each activation is at most 40 bits.
        let earlier = le(
            cs.namespace(|| "price then activation"),
            &x[5].scale(1i128 << 40).add(&x[6]),
            &x[8].scale(1i128 << 40).add(&x[9]),
            81,
        )?;
        let selected_price = select(
            cs.namespace(|| "maker print price"),
            &earlier,
            &x[5],
            &x[8],
            select_honest(&earlier, &x[5], &x[8]),
        )?;
        enforce_eq(cs, "reported execution price", &selected_price, &x[16]);
        range(
            cs.namespace(|| "limit crosses ask"),
            &x[11].sub(&selected_price),
            41,
        )?;
        range(
            cs.namespace(|| "signed sequence increases"),
            &x[15].sub(&x[14]).sub(&one),
            40,
        )?;
        // The toy uses the one-times leverage case and a 1% price collar.
        for (label, inside) in [
            (
                "upper collar",
                x[4].scale(101).sub(&selected_price.scale(100)),
            ),
            (
                "lower collar",
                selected_price.scale(100).sub(&x[4].scale(99)),
            ),
        ] {
            range(cs.namespace(|| label), &inside, 48)?;
        }
        // For positive p, p(m - 1) < q * 10^8 <= pm determines ceil(q * 10^8 / p).
        let product = lightninger_bitvm3_clearing::gadgets::mul(
            cs.namespace(|| "margin times price"),
            &selected_price,
            &x[17],
        )?;
        let residual = product.sub(&x[12].scale(SATS_PER_BTC));
        range(cs.namespace(|| "ceil lower bound"), &residual, 81)?;
        range(
            cs.namespace(|| "ceil upper bound"),
            &selected_price.sub(&one).sub(&residual),
            41,
        )?;
        let liquidity = select_honest(&earlier, &x[17], &W::zero());
        let first_locked = select(
            cs.namespace(|| "first maker posted margin"),
            &earlier,
            &x[17],
            &W::zero(),
            liquidity,
        )?;
        let second_locked = x[17].sub(&first_locked);
        let outputs = [
            (7, x[7].sub(&first_locked)),
            (10, x[10].sub(&second_locked)),
            (13, x[13].sub(&x[17])),
            (14, x[15].clone()),
            (18, x[18].add(&x[17].scale(2))),
        ];
        let mut result = z.to_vec();
        for (index, value) in outputs {
            let mut ns = cs.namespace(|| format!("updated slot {index}"));
            range(ns.namespace(|| "nonnegative"), &value, 40)?;
            let output = alloc_num(ns.namespace(|| "output"), fi(value.v))?;
            enforce_eq(&mut ns, "same amount", &W::num(&output, value.v), &value);
            result[index] = output;
        }
        Ok(result)
    }
}

fn verify(destination: &Path, step: &MatchStep, expected: &MatchStep) -> Result<(), String> {
    type Proof = CompressedSNARK<E1, E2, MatchStep, S1, S2>;
    let params = PublicParams::<E1, E2, MatchStep>::setup(step, &*S1::ck_floor(), &*S2::ck_floor())
        .map_err(|e| format!("params: {e:?}"))?;
    let (_, key) = Proof::setup(&params).map_err(|e| format!("key: {e:?}"))?;
    let options = || {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
    };
    let bytes = fs::read(destination.join("match.proof.bin")).map_err(|e| e.to_string())?;
    let manifest: Value = serde_json::from_slice(
        &fs::read(destination.join("match.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let proof_sha256 = hex::encode(sha256_native(&bytes));
    let key_bytes = options().serialize(&key).map_err(|e| e.to_string())?;
    let vk_sha256 = hex::encode(sha256_native(&key_bytes));
    if manifest["proof"]["relation"] != RELATION
        || manifest["proof"]["proof_sha256"] != proof_sha256
        || manifest["proof"]["vk_sha256"] != vk_sha256
        || manifest["input"] != json!(step.0)
        || manifest["expected_output"] != json!(expected.0)
    {
        return Err("artifact differs from the pinned matching relation or fixture".into());
    }
    let proof: Proof = options()
        .with_limit(128 * 1024)
        .deserialize(&bytes)
        .map_err(|e| e.to_string())?;
    let output = proof
        .verify(&key, 1, &step.public())
        .map_err(|e| format!("verify: {e:?}"))?;
    if output != expected.public() {
        return Err("verified public output differs from the fixture".into());
    }
    let mut wrong_domain = step.clone();
    wrong_domain.0[0] += 1;
    if proof.verify(&key, 1, &wrong_domain.public()).is_ok() {
        return Err("wrong domain verified".into());
    }
    println!(
        "{}",
        json!({
            "relation": RELATION, "proof_sha256": proof_sha256, "vk_sha256": vk_sha256,
            "key_reconstructed": true, "proof_verified": true, "wrong_domain_rejected": true,
        })
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let step = MatchStep::fixture();
    let mut expected = step.clone();
    expected.0[7] = 1_000_000;
    expected.0[13] = 2_000_000;
    expected.0[14] = 4;
    expected.0[18] = 2_000_000;
    let destination = match args.as_slice() {
        [mode, directory] if mode == "--verify" => {
            return verify(Path::new(directory), &step, &expected)
        }
        [directory] => Path::new(directory),
        _ => return Err("usage: char_match_lab [--verify] OUTPUT_DIRECTORY".into()),
    };
    fs::create_dir_all(destination).map_err(|e| e.to_string())?;
    let (receipt, bytes) = prove(
        RELATION,
        &step,
        std::slice::from_ref(&step),
        &step.public(),
        &expected.public(),
        &mut |line| eprintln!("{line}"),
    )?;
    fs::write(destination.join("match.proof.bin"), &bytes).map_err(|e| e.to_string())?;
    let receipt = json!({
        "proof": receipt, "input": step.0, "expected_output": expected.0,
        "scope": "public synthetic two-ask, full-fill match arithmetic; no Char command decoding, custody authority or Bitcoin spend enforcement",
    });
    fs::write(
        destination.join("match.json"),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nova_snark::frontend::test_cs::TestConstraintSystem;

    fn satisfied(step: &MatchStep) -> bool {
        let mut cs = TestConstraintSystem::<F>::new();
        let z: Vec<_> = step
            .public()
            .into_iter()
            .enumerate()
            .map(|(i, v)| alloc_num(cs.namespace(|| format!("input {i}")), v).unwrap())
            .collect();
        step.synthesize(&mut cs, &z).unwrap();
        cs.is_satisfied()
    }

    #[test]
    fn price_sequence_and_collateral_constraints_are_active() {
        let step = MatchStep::fixture();
        assert!(satisfied(&step));
        for (index, value) in [
            (16, 100_001),
            (17, 999_999),
            (7, 999_999),
            (15, 3),
            (11, 99_999),
        ] {
            let mut changed = step.clone();
            changed.0[index] = value;
            assert!(!satisfied(&changed), "mutation at slot {index} survived");
        }
        let mut lower_price_later_ask = step;
        lower_price_later_ask.0[8] = 99_999;
        assert!(!satisfied(&lower_price_later_ask));
        lower_price_later_ask.0[16] = 99_999;
        lower_price_later_ask.0[17] = 1_000_011;
        assert!(satisfied(&lower_price_later_ask));
    }
}
