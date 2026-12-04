//! Two fresh R1CS statements cast into Arc (Construction 7.2), then reduced together using
//! Construction 7.5 with one OOD point per message. The terminal verifier opens both oracles.
use super::{display, Mt, Prepared, Root};
use crate::{
    arc::{combine, two_child_relation_quotient},
    checkpoint::Span,
};
use ark_bn254::Fr;
use ark_crypto_primitives::merkle_tree::{MerkleTree, Path};
use ark_ff::{AdditiveGroup, Field};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Digest, Sha256};
use spongefish::{ProverState, VerifierState};
use std::{io::Read, path::Path as FilePath};
use warp::relations::BundledPESAT;

const LOG: usize = 20;
const QUERIES: usize = 119;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const TAG: &[u8] =
    b"SHZ/ARC01/ARC/CASTANDMERGE/V1\0bn254/rs-radix2-20/blake3/shake128/ood1/unique-query119";

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct Opening {
    left_path: Path<Mt>,
    right_path: Path<Mt>,
    left: Fr,
    right: Fr,
}

#[derive(CanonicalSerialize, CanonicalDeserialize)]
pub struct Proof {
    transcript: Vec<u8>,
    queries: Vec<Opening>,
    folded_f: Vec<Fr>,
    folded_g: Vec<Fr>,
}

impl Proof {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        self.serialize_compressed(&mut bytes).map_err(display)?;
        Ok(bytes)
    }

    pub fn read(path: &FilePath) -> Result<(Self, [u8; 32]), String> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(display)?
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(display)?;
        if bytes.len() > MAX_BYTES {
            return Err("oversized Arc artifact".into());
        }
        let mut slice = bytes.as_slice();
        let proof = Self::deserialize_compressed(&mut slice).map_err(display)?;
        if !slice.is_empty() {
            return Err("trailing Arc artifact bytes".into());
        }
        Ok((proof, Sha256::digest(&bytes).into()))
    }

    pub fn opening_bytes(&self) -> usize {
        32 * (self.folded_f.len() + self.folded_g.len())
    }
}

pub fn parameters(prepared: &Prepared) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(TAG);
    hash.update(prepared.relation_id());
    hash.finalize().into()
}

fn domain() -> Radix2EvaluationDomain<Fr> {
    Radix2EvaluationDomain::new(1 << LOG).unwrap()
}

fn binding(prepared: &Prepared, span: &Span) -> Result<[u8; 32], String> {
    if span.context.parameters != parameters(prepared)
        || span.context.relation != prepared.relation_id()
        || span.first != prepared.first
        || span.end != prepared.end
        || span.batch_count()? != 2
    {
        return Err("Arc span does not match the expected relation or clearing boundaries".into());
    }
    span.id().map_err(display)
}

fn poly(coefficients: &[Fr], x: Fr) -> Fr {
    coefficients
        .iter()
        .rev()
        .fold(Fr::ZERO, |acc, &c| acc * x + c)
}

/// Synthetic division, dropping the remainder. Dividing by both linear factors of
/// the quadratic vanishing polynomial drops the linear interpolation remainder.
fn divide_linear(coefficients: &[Fr], point: Fr) -> Vec<Fr> {
    let mut next = Fr::ZERO;
    let mut result = vec![Fr::ZERO; coefficients.len() - 1];
    for (out, coefficient) in result
        .iter_mut()
        .rev()
        .zip(coefficients.iter().skip(1).rev())
    {
        next = *coefficient + point * next;
        *out = next;
    }
    result
}

fn shift_add(out: &mut [Fr], coefficients: &[Fr], r: Fr, weight: Fr, length: usize) {
    let end = coefficients.len() + length - 1;
    let power = r.pow([length as u64]);
    let mut current = Fr::ZERO;
    for (i, dst) in out.iter_mut().take(end).enumerate() {
        current = r * current + coefficients.get(i).copied().unwrap_or(Fr::ZERO);
        if i >= length {
            current -= power * coefficients[i - length];
        }
        *dst += weight * current;
    }
}

fn folded_polynomials(a: &[Fr], b: &[Fr], alpha: Fr, r: Fr, ood: [Fr; 2]) -> (Vec<Fr>, Vec<Fr>) {
    let f = a
        .iter()
        .zip(b)
        .map(|(&l, &rr)| l * (Fr::ONE - alpha) + rr * alpha)
        .collect();
    let mut g = vec![Fr::ZERO; a.len() + QUERIES + 2];
    let mut weight = r;
    for coefficients in [a, b] {
        // For the two fresh casts, c_f is identity with d_f = k-1 and c_g assigns the
        // zero oracle. Include the positions of those zero terms in the powers of r.
        shift_add(&mut g, coefficients, r, weight, QUERIES + 3);
        let q = divide_linear(&divide_linear(coefficients, ood[0]), ood[1]);
        shift_add(&mut g, &q, r, weight * r, 3);
        weight *= r.pow([3]);
    }
    (f, g)
}

fn ood_points<const N: usize>(
    mut draw: impl FnMut() -> Fr,
    previous: &[Fr],
) -> Result<[Fr; N], String> {
    let mut result = [Fr::ZERO; N];
    for i in 0..N {
        result[i] = (0..64)
            .map(|_| draw())
            .find(|x| {
                x.pow([1u64 << LOG]) != Fr::ONE && !previous.contains(x) && !result[..i].contains(x)
            })
            .ok_or("Arc could not sample distinct out-of-domain points")?;
    }
    Ok(result)
}

fn tree(polynomial: &[Fr]) -> Result<(Vec<Fr>, MerkleTree<Mt>), String> {
    let evaluations = domain().fft(polynomial);
    let commitment = MerkleTree::new(&(), &(), evaluations.chunks(1)).map_err(display)?;
    Ok((evaluations, commitment))
}

fn point_weights(tau: &[Fr]) -> Vec<Fr> {
    let mut values = vec![Fr::ONE];
    for &v in tau {
        let offset = values.len();
        values.resize(2 * offset, Fr::ZERO);
        for i in 0..offset {
            values[i + offset] = values[i] * v;
            values[i] *= Fr::ONE - v;
        }
    }
    values
}

fn constraint(
    prepared: &Prepared,
    tau: &[Fr],
    public: &[Fr],
    witness: &[Fr],
) -> Result<Fr, String> {
    let state: Vec<_> = public.iter().chain(witness).copied().collect();
    prepared
        .relation
        .evaluate_bundled(&point_weights(tau), &state)
        .map_err(display)
}

#[derive(Clone)]
struct Samples {
    points: Vec<Fr>,
    answers: Vec<Fr>,
}

impl Samples {
    fn insert(&mut self, point: Fr, answer: Fr) -> Result<usize, String> {
        if let Some(i) = self.points.iter().position(|&x| x == point) {
            if self.answers[i] != answer {
                return Err("Arc sample has conflicting answers".into());
            }
            return Ok(i);
        }
        self.points.push(point);
        self.answers.push(answer);
        Ok(self.points.len() - 1)
    }

    fn fills(&self, polynomial: &[Fr], indices: &[usize], queried: &[usize]) -> Vec<Fr> {
        let coefficients = polynomial
            .iter()
            .enumerate()
            .skip(1)
            .map(|(i, &c)| c * Fr::from(i as u64))
            .collect::<Vec<_>>();
        let derivative = domain().fft(&coefficients);
        let weights: Vec<Fr> = self
            .points
            .iter()
            .map(|&x| {
                self.points
                    .iter()
                    .copied()
                    .filter(|&y| y != x)
                    .map(|y| x - y)
                    .product::<Fr>()
                    .inverse()
                    .unwrap()
            })
            .collect();
        indices
            .iter()
            .zip(queried)
            .map(|(&i, &j_eval)| {
                let x = self.points[i];
                let y = self.answers[i];
                let mut remainder_derivative = Fr::ZERO;
                for (j, &other) in self.points.iter().enumerate().filter(|(j, _)| *j != i) {
                    remainder_derivative +=
                        weights[j] * (self.answers[j] - y) * (x - other).inverse().unwrap();
                }
                weights[i] * derivative[j_eval] - remainder_derivative
            })
            .collect()
    }

    fn check(
        &self,
        polynomial: &[Fr],
        evaluations: &[Fr],
        indices: &[usize],
        queried: &[usize],
        ood_count: usize,
    ) -> Result<(), String> {
        if self.points[..ood_count]
            .iter()
            .zip(&self.answers)
            .any(|(&x, &y)| poly(polynomial, x) != y)
            || indices
                .iter()
                .zip(queried)
                .any(|(&i, &j)| self.answers[i] != evaluations[j])
        {
            return Err(
                "Arc committed polynomial differs from a rational-constraint sample".into(),
            );
        }
        Ok(())
    }
}

fn query_answer(
    r: Fr,
    x: Fr,
    witness_len: usize,
    ood: [Fr; 2],
    answers: [[Fr; 2]; 2],
    fresh: [Fr; 2],
) -> Result<Fr, String> {
    let d = witness_len + QUERIES + 1;
    let vanish_inverse = ((x - ood[0]) * (x - ood[1]))
        .inverse()
        .ok_or("Arc in-domain query collides with OOD point")?;
    let scale = (x - ood[0])
        * (ood[1] - ood[0])
            .inverse()
            .ok_or("Arc duplicate OOD challenges")?;
    let corrected = |i: usize| {
        let remainder = answers[0][i] * (Fr::ONE - scale) + answers[1][i] * scale;
        (fresh[i] - remainder) * vanish_inverse
    };
    combine(
        d,
        r,
        x,
        &[
            (witness_len - 1, fresh[0]),
            (d - 2, corrected(0)),
            (d - QUERIES - 1, Fr::ZERO),
            (witness_len - 1, fresh[1]),
            (d - 2, corrected(1)),
            (d - QUERIES - 1, Fr::ZERO),
        ],
    )
    .map_err(display)
}

fn queries(mut draw: impl FnMut() -> [u8; 4]) -> Result<Vec<usize>, String> {
    let mut result = Vec::with_capacity(QUERIES);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..QUERIES {
        let i = (0..64)
            .map(|_| u32::from_le_bytes(draw()) as usize & ((1 << LOG) - 1))
            .find(|&i| seen.insert(i))
            .ok_or("Arc could not sample distinct in-domain queries")?;
        result.push(i);
    }
    Ok(result)
}

fn read_field(verifier: &mut VerifierState<'_>) -> Result<Fr, String> {
    verifier.prover_message::<Fr>().map_err(display)
}

fn read_root(verifier: &mut VerifierState<'_>) -> Result<Root, String> {
    verifier
        .prover_message::<[u8; 32]>()
        .map(Root::from)
        .map_err(display)
}

fn write_root(prover: &mut ProverState, root: Root) {
    let encoded: [u8; 32] = root.as_ref().try_into().unwrap();
    prover.prover_message(&encoded);
}

fn fold_values(left: &[Fr], right: &[Fr], alpha: Fr) -> Vec<Fr> {
    left.iter()
        .zip(right)
        .map(|(&l, &r)| (Fr::ONE - alpha) * l + alpha * r)
        .collect()
}

type QuerySamples = (Samples, Samples, Vec<usize>, Vec<usize>);

struct ReductionAnswers {
    alpha: Fr,
    mix: Fr,
    leaf_points: [Fr; 2],
    leaf_answers: [[Fr; 2]; 2],
    folded_points: [Fr; 2],
    folded_answers: [Fr; 2],
}

fn sample_sets(
    witness_len: usize,
    answers: ReductionAnswers,
    fresh: impl Iterator<Item = (usize, [Fr; 2])>,
) -> Result<QuerySamples, String> {
    let ReductionAnswers {
        alpha,
        mix,
        leaf_points: first,
        leaf_answers: intermediate,
        folded_points: last,
        folded_answers: end,
    } = answers;
    let mut f = Samples {
        points: vec![first[1], last[0]],
        answers: vec![
            (Fr::ONE - alpha) * intermediate[1][0] + alpha * intermediate[1][1],
            end[0],
        ],
    };
    let mut g = Samples {
        points: vec![last[1]],
        answers: vec![end[1]],
    };
    let mut fi = vec![];
    let mut gi = vec![];
    for (index, values) in fresh {
        let point = domain().element(index);
        fi.push(f.insert(point, (Fr::ONE - alpha) * values[0] + alpha * values[1])?);
        gi.push(g.insert(
            point,
            query_answer(mix, point, witness_len, first, intermediate, values)?,
        )?);
    }
    Ok((f, g, fi, gi))
}

pub fn prove(prepared: &Prepared, span: &Span) -> Result<Proof, String> {
    let binding = binding(prepared, span)?;
    let mut transcript = spongefish::domain_separator!("SHZ/ARC01/ARC/CASTANDMERGE/V1")
        .without_session()
        .instance(&binding)
        .std_prover();
    let [left, right] = prepared.witnesses.as_slice() else {
        return Err("Arc proving assignments missing".into());
    };
    for row in &prepared.instances {
        for v in row {
            transcript.public_message(v);
        }
    }
    let (l, lt) = tree(left)?;
    let (r, rt) = tree(right)?;
    write_root(&mut transcript, lt.root());
    write_root(&mut transcript, rt.root());
    let log_m = prepared.relation.r1cs.log_m;
    let t0 = transcript.verifier_messages_vec::<Fr>(log_m);
    let t1 = transcript.verifier_messages_vec::<Fr>(log_m);
    let x = &prepared.instances;
    let q = two_child_relation_quotient(log_m + 2, [Fr::ZERO; 2], |u| {
        constraint(
            prepared,
            &fold_values(&t0, &t1, u),
            &fold_values(&x[0], &x[1], u),
            &fold_values(left, right, u),
        )
        .expect("exact indexed assignments")
    })
    .map_err(display)?;
    transcript.prover_messages(&q);
    let [x1] = ood_points(|| transcript.verifier_message::<Fr>(), &[])?;
    let y1 = [poly(left, x1), poly(right, x1)];
    transcript.prover_messages(&y1);
    let alpha = transcript.verifier_message::<Fr>();
    let [x2] = ood_points(|| transcript.verifier_message::<Fr>(), &[x1])?;
    let y2 = [poly(left, x2), poly(right, x2)];
    transcript.prover_messages(&y2);
    let mix = transcript.verifier_message::<Fr>();
    let (f, g) = folded_polynomials(left, right, alpha, mix, [x1, x2]);
    write_root(&mut transcript, tree(&f)?.1.root());
    write_root(&mut transcript, tree(&g)?.1.root());
    let last: [Fr; 2] = ood_points(|| transcript.verifier_message::<Fr>(), &[x1, x2])?;
    let y3 = [poly(&f, last[0]), poly(&g, last[1])];
    transcript.prover_messages(&y3);
    let indices = queries(|| transcript.verifier_message::<[u8; 4]>())?;
    let (sf, sg, fi, gi) = sample_sets(
        left.len(),
        ReductionAnswers {
            alpha,
            mix,
            leaf_points: [x1, x2],
            leaf_answers: [y1, y2],
            folded_points: last,
            folded_answers: y3,
        },
        indices.iter().map(|&i| (i, [l[i], r[i]])),
    )?;
    transcript.prover_messages(&sf.fills(&f, &fi, &indices));
    transcript.prover_messages(&sg.fills(&g, &gi, &indices));
    let queries = indices
        .into_iter()
        .map(|i| {
            Ok(Opening {
                left_path: lt.generate_proof(i).map_err(display)?,
                right_path: rt.generate_proof(i).map_err(display)?,
                left: l[i],
                right: r[i],
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(Proof {
        transcript: transcript.narg_string().to_vec(),
        queries,
        folded_f: f,
        folded_g: g,
    })
}

pub fn verify(prepared: &Prepared, span: &Span, proof: Proof) -> Result<(), String> {
    let binding = binding(prepared, span)?;
    let k = prepared.relation.r1cs.k;
    if proof.queries.len() != QUERIES
        || proof.folded_f.len() != k
        || proof.folded_g.len() != k + QUERIES + 2
    {
        return Err("invalid Arc proof dimensions".into());
    }
    let mut transcript = spongefish::domain_separator!("SHZ/ARC01/ARC/CASTANDMERGE/V1")
        .without_session()
        .instance(&binding)
        .std_verifier(&proof.transcript);
    for row in &prepared.instances {
        for v in row {
            transcript.public_message(v);
        }
    }
    let left_root = read_root(&mut transcript)?;
    let right_root = read_root(&mut transcript)?;
    let log_m = prepared.relation.r1cs.log_m;
    let t0: Vec<Fr> = (0..log_m).map(|_| transcript.verifier_message()).collect();
    let t1: Vec<Fr> = (0..log_m).map(|_| transcript.verifier_message()).collect();
    let q = transcript
        .prover_messages_vec::<Fr>(log_m + 1)
        .map_err(display)?;
    let [x1] = ood_points(|| transcript.verifier_message::<Fr>(), &[])?;
    let y1 = [read_field(&mut transcript)?, read_field(&mut transcript)?];
    let alpha = transcript.verifier_message::<Fr>();
    let [x2] = ood_points(|| transcript.verifier_message::<Fr>(), &[x1])?;
    let y2 = [read_field(&mut transcript)?, read_field(&mut transcript)?];
    let mix = transcript.verifier_message::<Fr>();
    let f_root = read_root(&mut transcript)?;
    let g_root = read_root(&mut transcript)?;
    let last: [Fr; 2] = ood_points(|| transcript.verifier_message::<Fr>(), &[x1, x2])?;
    let y3 = [read_field(&mut transcript)?, read_field(&mut transcript)?];
    let indices = queries(|| transcript.verifier_message::<[u8; 4]>())?;
    let fills_f = transcript
        .prover_messages_vec::<Fr>(QUERIES)
        .map_err(display)?;
    let fills_g = transcript
        .prover_messages_vec::<Fr>(QUERIES)
        .map_err(display)?;
    transcript.check_eof().map_err(display)?;
    for (&i, opening) in indices.iter().zip(&proof.queries) {
        for (path, root, value) in [
            (&opening.left_path, &left_root, opening.left),
            (&opening.right_path, &right_root, opening.right),
        ] {
            if path.leaf_index != i
                || path.auth_path.len() != LOG - 1
                || !path.verify(&(), &(), root, [value]).map_err(display)?
            {
                return Err("invalid Arc authentication path".into());
            }
        }
    }
    let (eval_f, actual_f) = tree(&proof.folded_f)?;
    if actual_f.root() != f_root {
        return Err("Arc terminal opening differs from its commitment".into());
    }
    drop(actual_f);
    let (eval_g, actual_g) = tree(&proof.folded_g)?;
    if actual_g.root() != g_root {
        return Err("Arc terminal opening differs from its commitment".into());
    }
    drop(actual_g);
    let (sf, sg, fi, gi) = sample_sets(
        k,
        ReductionAnswers {
            alpha,
            mix,
            leaf_points: [x1, x2],
            leaf_answers: [y1, y2],
            folded_points: last,
            folded_answers: y3,
        },
        indices
            .iter()
            .copied()
            .zip(proof.queries.into_iter().map(|o| [o.left, o.right])),
    )?;
    sf.check(&proof.folded_f, &eval_f, &fi, &indices, 2)?;
    sg.check(&proof.folded_g, &eval_g, &gi, &indices, 1)?;
    if sf.fills(&proof.folded_f, &fi, &indices) != fills_f
        || sg.fills(&proof.folded_g, &gi, &indices) != fills_g
    {
        return Err("Arc terminal quotient fill differs at an authenticated sample".into());
    }
    let x = &prepared.instances;
    let computed = constraint(
        prepared,
        &fold_values(&t0, &t1, alpha),
        &fold_values(&x[0], &x[1], alpha),
        &proof.folded_f,
    )?;
    if computed != alpha * (alpha - Fr::ONE) * poly(&q, alpha) {
        return Err("Arc terminal bundled relation evaluation differs".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checkpoint::Context, clearing::workload};

    #[test]
    fn polynomial_combination_agrees_with_the_virtual_arc_oracle() {
        let left = [Fr::from(3), Fr::from(5), Fr::from(7)];
        let right = [Fr::from(11), Fr::from(13), Fr::from(17)];
        let ood = [Fr::from(19), Fr::from(23)];
        let answers = ood.map(|x| [poly(&left, x), poly(&right, x)]);
        let alpha = Fr::from(29);
        let mix = Fr::from(31);
        let (f, g) = folded_polynomials(&left, &right, alpha, mix, ood);
        for x in [Fr::from(37), Fr::from(41), Fr::from(43)] {
            let fresh = [poly(&left, x), poly(&right, x)];
            assert_eq!(poly(&f, x), (Fr::ONE - alpha) * fresh[0] + alpha * fresh[1]);
            assert_eq!(
                poly(&g, x),
                query_answer(mix, x, left.len(), ood, answers, fresh).unwrap()
            );
        }
    }

    #[test]
    #[ignore = "requires an independently generated Arc drill proof"]
    fn arc_rejects_amended_paths_and_terminal_polynomial() {
        let path = std::path::PathBuf::from(std::env::var_os("SHZ_ARC_TEST_ARTIFACT").unwrap());
        let statement = std::fs::read(path.join("statement.bin")).unwrap();
        let batches = workload("drill", 2).unwrap();
        let prepared = Prepared::new(&batches, false).unwrap();
        let span = Span::from_batches(
            Context {
                relation: prepared.relation_id(),
                parameters: parameters(&prepared),
                epoch: Sha256::digest(statement).into(),
            },
            &batches,
        )
        .unwrap();
        let read = || Proof::read(&path.join("proof.bin")).unwrap().0;
        let mut bad = read();
        bad.queries[0].left_path.leaf_index ^= 1;
        assert!(verify(&prepared, &span, bad)
            .unwrap_err()
            .contains("authentication path"));
        let mut bad = read();
        bad.folded_g[0] += Fr::ONE;
        assert!(verify(&prepared, &span, bad)
            .unwrap_err()
            .contains("terminal opening"));
        let mut wrong_epoch = span;
        wrong_epoch.context.epoch[0] ^= 1;
        assert!(verify(&prepared, &wrong_epoch, read()).is_err());
    }
}
