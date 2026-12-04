//! Research-only WARP with a full-opening terminal decider. Artifacts reveal the accumulator
//! witness. The protocol verifier is the pinned PR #27 implementation with additional checks here.
pub mod public;
pub mod tree;

#[cfg(feature = "arc-experiment")]
pub mod arc_clearing;

use crate::{
    checkpoint::Span,
    clearing::{Batch, Recorded, CONSTRAINTS},
};
use ark_bn254::Fr;
use ark_codes::{
    reed_solomon::{ReedSolomon, ReedSolomonConfig},
    traits::LinearCode,
};
use ark_crypto_primitives::{
    crh::ByteDigest,
    merkle_tree::{MerkleTree, Path},
};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ff::PrimeField as _;
use lightninger_bitvm3_clearing::clearing_step::{ClearingStep, PoolState};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path as FilePath,
    sync::{Arc, OnceLock},
};
use warp::{
    config::WARPConfig,
    crypto::merkle::blake3::Blake3MerkleTreeParams,
    error::WARPError,
    protocol::domainsep::{
        absorb_index_digest_verifier, derive_between_sumchecks, derive_pre_twin_constraint,
        index_digest, parse_statement,
    },
    relations::{
        r1cs::{R1CSConstraints, R1CS},
        BundledPESAT,
    },
    serialize::{AccInstanceTuple, AccWitnessTuple},
    traits::AccumulationScheme,
    WARP,
};

const FRESH: usize = 2;
const OOD: usize = 8;
const QUERIES: usize = 119;
const CODE_LOG: usize = 20;
const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const PARAMETER_TAG: &[u8] = b"SHZ/ARC01/WARP/V1\0c18741a5b5273fdd6559685e5b9ceb65a76bd611\0bn254-fr/rs-default-fft-2^20/blake3-ark-0.6.0/spongefish-0.7.4-keccak/fresh2/ood8/query119";

type Mt = Blake3MerkleTreeParams<Fr>;
type Code = ReedSolomon<Fr>;
type Scheme = WARP<Fr, Relation, Code, Mt>;
type Root = ByteDigest<32>;

#[derive(Clone)]
struct Relation {
    r1cs: Arc<R1CS<Fr>>,
    id: [u8; 32],
}

impl BundledPESAT<Fr> for Relation {
    type Config = (usize, usize, usize);
    type Constraints = R1CSConstraints<Fr>;

    fn evaluate_bundled(&self, weights: &[Fr], z: &[Fr]) -> Result<Fr, WARPError> {
        self.r1cs.evaluate_bundled(weights, z)
    }
    fn config(&self) -> Self::Config {
        self.r1cs.config()
    }
    fn description(&self) -> Vec<u8> {
        self.id.to_vec()
    }
    fn constraints(&self) -> &Self::Constraints {
        self.r1cs.constraints()
    }
}

fn scalar(value: halo2curves::bn256::Fr) -> Fr {
    // Both libraries represent the same BN254 scalar field, with canonical little-endian I/O.
    Fr::from_le_bytes_mod_order(value.to_repr().as_ref())
}

fn indexed(record: &Recorded) -> (Relation, Vec<Fr>, Vec<Fr>) {
    let (order, public) = record.wire_order();
    let n = order.len();
    let m = CONSTRAINTS.next_power_of_two();
    let mut columns = vec![0; n];
    for (wire, &original) in order.iter().enumerate() {
        columns[original as usize] = wire;
    }
    let mut hash = Sha256::new();
    hash.update(b"SHZ/ARC01/WARP/BN254-R1CS/V1\0");
    for size in [CONSTRAINTS, m, n, public, record.public_wires.len()] {
        hash.update((size as u64).to_le_bytes());
    }
    for &wire in &record.public_wires {
        hash.update((columns[wire as usize] as u64).to_le_bytes());
    }
    let mut p = Vec::with_capacity(m);
    for constraint in &record.cs.rows {
        let [a, b, c] = constraint.each_ref().map(|lc| {
            hash.update((lc.len() as u64).to_le_bytes());
            lc.iter()
                .map(|&(wire, coefficient)| {
                    let index = columns[wire as usize];
                    hash.update((index as u64).to_le_bytes());
                    hash.update(coefficient.to_repr().as_ref());
                    (scalar(coefficient), index)
                })
                .collect()
        });
        p.push((a, b, c));
    }
    p.resize_with(m, Default::default);
    let k = n - public;
    let r1cs = R1CS {
        p,
        m,
        n,
        k,
        log_m: m.ilog2() as usize,
        log_n: n.ilog2() as usize,
    };
    let mut assigned = order
        .into_iter()
        .map(|i| scalar(record.cs.values[i as usize]))
        .collect::<Vec<_>>();
    let witness = assigned.split_off(public);
    (
        Relation {
            r1cs: Arc::new(r1cs),
            id: hash.finalize().into(),
        },
        assigned,
        witness,
    )
}

pub struct Prepared {
    relation: Relation,
    scheme: Scheme,
    code: Code,
    index_hash: [u8; 32],
    instances: Vec<Vec<Fr>>,
    witnesses: Vec<Vec<Fr>>,
    first: PoolState,
    end: PoolState,
}

fn clearing_index() -> &'static (Relation, Vec<usize>) {
    static INDEX: OnceLock<(Relation, Vec<usize>)> = OnceLock::new();
    INDEX.get_or_init(|| {
        let blank = ClearingStep::blank(crate::clearing::ACCOUNTS, crate::clearing::ROWS);
        let (shape, public) = lightninger_bitvm3_clearing::audit::record(&blank, &blank.pre.to_z());
        let mut seen = std::collections::BTreeSet::from([0]);
        let positions = public
            .iter()
            .enumerate()
            .filter_map(|(i, &w)| seen.insert(w).then_some(i))
            .collect();
        (
            indexed(&Recorded {
                cs: shape,
                public_wires: public,
            })
            .0,
            positions,
        )
    })
}

impl Prepared {
    pub fn new(batches: &[Batch], proving: bool) -> Result<Self, String> {
        if batches.len() != FRESH {
            return Err("this WARP experiment accepts exactly two fresh batches".into());
        }
        if batches[0].end != batches[1].step.pre
            || batches
                .iter()
                .any(|b| b.step.pre.seq.checked_add(1) != Some(b.end.seq))
        {
            return Err("WARP requires two adjacent clearing batches".into());
        }
        let (relation, positions) = clearing_index();
        let mut instances = Vec::new();
        let mut witnesses = Vec::new();
        for batch in batches {
            let boundary = batch
                .step
                .pre
                .to_z()
                .into_iter()
                .chain(batch.end.to_z())
                .collect::<Vec<_>>();
            let instance = std::iter::once(Fr::from(1))
                .chain(positions.iter().map(|&i| scalar(boundary[i])))
                .collect::<Vec<_>>();
            if proving {
                let (other, assigned, witness) = indexed(&Recorded::record(batch)?);
                if relation.id != other.id || assigned != instance {
                    return Err("clearing batch differs from the pinned blank relation or public boundaries".into());
                }
                witnesses.push(witness);
            }
            instances.push(instance);
        }
        let code = Code::new(ReedSolomonConfig::default(relation.r1cs.k, 1 << CODE_LOG));
        let config = WARPConfig::new(
            FRESH,
            FRESH,
            OOD,
            QUERIES,
            relation.config(),
            code.code_len(),
        );
        let index_hash = index_digest(&config, &code, relation);
        let scheme = Scheme::new(config, code.clone(), relation.clone(), (), ());
        Ok(Self {
            relation: relation.clone(),
            scheme,
            code,
            index_hash,
            instances,
            witnesses,
            first: batches[0].step.pre.clone(),
            end: batches[1].end.clone(),
        })
    }

    pub fn relation_id(&self) -> [u8; 32] {
        self.relation.id
    }

    pub fn parameters(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(PARAMETER_TAG);
        digest.update(self.index_hash);
        digest.finalize().into()
    }

    pub fn prove(&self, span: &Span) -> Result<Artifact, String> {
        let binding = self.binding(span)?;
        Ok(self.prove_node(&self.scheme, &binding, &[])?.artifact)
    }

    fn prove_node(
        &self,
        scheme: &Scheme,
        binding: &[u8; 32],
        children: &[&Artifact],
    ) -> Result<MergeArtifact, String> {
        if self.witnesses.len() != FRESH {
            return Err("WARP proving assignments are missing".into());
        }
        let mut prover = spongefish::domain_separator!("SHZ/ARC01/WARP/V1")
            .without_session()
            .instance(binding)
            .std_prover();
        let (m, n, k) = self.relation.config();
        let mut witnesses: AccWitnessTuple<Fr, Mt> = (vec![], vec![], vec![]);
        for child in children {
            if child.opening.len() != k {
                return Err("invalid child opening length".into());
            }
            let codeword = self.code.encode(&child.opening);
            witnesses
                .0
                .push(MerkleTree::<Mt>::new(&(), &(), codeword.chunks(1)).map_err(display)?);
            witnesses.1.push(codeword);
            witnesses.2.push(child.opening.clone());
        }
        let ((acc, (_tree, _codeword, mut opening)), proof) = scheme
            .prove(
                (self.relation.clone(), m, n, k),
                &mut prover,
                self.witnesses.clone(),
                self.instances.clone(),
                instances(children),
                witnesses,
            )
            .map_err(|e| format!("WARP prove: {e}"))?;
        Ok(MergeArtifact {
            child_paths: proof.5,
            artifact: Artifact {
                transcript: prover.narg_string().to_vec(),
                root: acc.0[0].clone(),
                alpha: acc.1[0].clone(),
                mu: acc.2[0],
                tau: acc.3 .0[0].clone(),
                x: acc.3 .1[0].clone(),
                eta: acc.4[0],
                fresh_paths: proof.4,
                answers: proof.6,
                opening: opening.remove(0),
            },
        })
    }

    pub fn verify(&self, span: &Span, artifact: Artifact) -> Result<(), String> {
        self.verify_leaf(span, artifact, true)
    }

    fn verify_leaf(&self, span: &Span, artifact: Artifact, decide: bool) -> Result<(), String> {
        let binding = self.binding(span)?;
        self.verify_node(
            (&self.scheme, &self.index_hash),
            &binding,
            &[],
            MergeArtifact {
                artifact,
                child_paths: vec![],
            },
            decide,
        )
    }

    fn verify_node(
        &self,
        (scheme, index): (&Scheme, &[u8; 32]),
        binding: &[u8; 32],
        children: &[&Artifact],
        merge: MergeArtifact,
        decide: bool,
    ) -> Result<(), String> {
        let MergeArtifact {
            artifact,
            child_paths,
        } = merge;
        let (m, n, k) = self.relation.config();
        let log_m = m.ilog2() as usize;
        let l2 = children.len();
        let log_l = (FRESH + l2).ilog2() as usize;
        let valid_path =
            |p: &Path<Mt>| p.auth_path.len() == CODE_LOG - 1 && p.leaf_index < self.code.code_len();
        if artifact.alpha.len() != CODE_LOG
            || artifact.tau.len() != log_m
            || artifact.x.len() != n - k
            || (artifact.opening.len() != k && (decide || !artifact.opening.is_empty()))
            || artifact.fresh_paths.len() != QUERIES
            || artifact.answers.len() != QUERIES
            || artifact.answers.iter().any(|r| r.len() != FRESH + l2)
            || !artifact.fresh_paths.iter().all(valid_path)
            || child_paths.len() != l2
            || child_paths
                .iter()
                .any(|paths| paths.len() != QUERIES || !paths.iter().all(valid_path))
        {
            return Err("malformed WARP artifact dimensions".into());
        }
        let domain = || {
            spongefish::domain_separator!("SHZ/ARC01/WARP/V1")
                .without_session()
                .instance(binding)
        };
        let mut check = domain().std_verifier(&artifact.transcript);
        absorb_index_digest_verifier(&mut check, index);
        let (fresh, claimed_children) =
            parse_statement::<Fr, Mt>(&mut check, FRESH, l2, n - k, CODE_LOG, log_m)
                .map_err(display)?;
        if fresh != self.instances || claimed_children != instances(children) {
            return Err(
                "WARP transcript fresh statement differs from the expected clearing batches".into(),
            );
        }
        let (fresh_root, mus, _, _, _) =
            derive_pre_twin_constraint::<Fr, Mt>(&mut check, FRESH, log_l, log_m)
                .map_err(display)?;
        // effsc EvalsInfty sends degree field elements per round, followed by a challenge.
        let degree = 1 + (CODE_LOG + 1).max(log_m + 2);
        for _ in 0..log_l {
            for _ in 0..degree {
                check.prover_message::<Fr>().map_err(display)?;
            }
            check.verifier_message::<Fr>();
        }
        let (root, eta, nus, _, _, _) = derive_between_sumchecks::<Fr, Mt>(
            &mut check,
            CODE_LOG,
            OOD,
            QUERIES,
            (1 + OOD + QUERIES).ilog2() as usize,
        )
        .map_err(display)?;
        if root != artifact.root || eta != artifact.eta {
            return Err(
                "WARP output root or relation evaluation differs from the transcript".into(),
            );
        }
        let acc = instances(&[&artifact]);
        let mut verifier = domain().std_verifier(&artifact.transcript);
        scheme
            .verify(
                (m, n, k),
                &mut verifier,
                acc.clone(),
                (
                    fresh_root,
                    mus,
                    nus[0],
                    nus[1..].to_vec(),
                    artifact.fresh_paths,
                    child_paths,
                    artifact.answers,
                ),
            )
            .map_err(display)?;
        verifier.check_eof().map_err(display)?;
        if !decide {
            return Ok(());
        }
        let encoded = self.code.encode(&artifact.opening);
        let tree = MerkleTree::<Mt>::new(&(), &(), encoded.chunks(1)).map_err(display)?;
        scheme
            .decide((vec![tree], vec![encoded], vec![artifact.opening]), acc)
            .map_err(display)
    }

    fn merge_setup(
        &self,
        left: &Span,
        right: &Span,
    ) -> Result<(Scheme, [u8; 32], [u8; 32]), String> {
        let enclosing = left.join(right)?;
        let left_count = left.batch_count()?;
        if left.context.relation != self.relation_id()
            || left.context.parameters != self.parameters()
            || left.first != self.first
            || left_count != right.batch_count()?
            || left_count < FRESH as u64
            || !left_count.is_power_of_two()
            || (left_count == FRESH as u64 && left.end != self.end)
        {
            return Err(
                "WARP merge expects two equally sized adjacent child spans in the same context"
                    .into(),
            );
        }
        let config = WARPConfig::new(
            FRESH + 2,
            FRESH,
            OOD,
            QUERIES,
            self.relation.config(),
            self.code.code_len(),
        );
        let index = index_digest(&config, &self.code, &self.relation);
        let scheme = Scheme::new(config, self.code.clone(), self.relation.clone(), (), ());
        Ok((scheme, index, enclosing.id().map_err(display)?))
    }

    /// Combine two previously established child accumulators. The upstream API requires two
    /// fresh witnesses; this pilot repeats the left pair as pinned padding inputs.
    pub fn prove_merge(
        &self,
        left: (&Span, &Artifact),
        right: (&Span, &Artifact),
    ) -> Result<MergeArtifact, String> {
        let (scheme, _, binding) = self.merge_setup(left.0, right.0)?;
        self.prove_node(&scheme, &binding, &[left.1, right.1])
    }

    /// Verify a merge link and its full-opening decider. Callers also verify both child links.
    pub fn verify_merge(
        &self,
        left: (&Span, &Artifact),
        right: (&Span, &Artifact),
        merge: MergeArtifact,
    ) -> Result<(), String> {
        self.verify_link(left, right, merge, true)
    }

    fn verify_link(
        &self,
        left: (&Span, &Artifact),
        right: (&Span, &Artifact),
        merge: MergeArtifact,
        decide: bool,
    ) -> Result<(), String> {
        let (scheme, index, binding) = self.merge_setup(left.0, right.0)?;
        self.verify_node(
            (&scheme, &index),
            &binding,
            &[left.1, right.1],
            merge,
            decide,
        )
    }

    fn binding(&self, span: &Span) -> Result<[u8; 32], String> {
        if span.context.relation != self.relation_id()
            || span.context.parameters != self.parameters()
            || span.batch_count()? != FRESH as u64
            || span.first != self.first
            || span.end != self.end
        {
            return Err("WARP span does not match the verifier context".into());
        }
        span.id().map_err(display)
    }
}

fn instances(children: &[&Artifact]) -> AccInstanceTuple<Fr, Mt> {
    let mut result: AccInstanceTuple<Fr, Mt> = (vec![], vec![], vec![], (vec![], vec![]), vec![]);
    for child in children {
        result.0.push(child.root.clone());
        result.1.push(child.alpha.clone());
        result.2.push(child.mu);
        result.3 .0.push(child.tau.clone());
        result.3 .1.push(child.x.clone());
        result.4.push(child.eta);
    }
    result
}

fn display(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct Artifact {
    transcript: Vec<u8>,
    root: Root,
    alpha: Vec<Fr>,
    mu: Fr,
    tau: Vec<Fr>,
    x: Vec<Fr>,
    eta: Fr,
    fresh_paths: Vec<Path<Mt>>,
    answers: Vec<Vec<Fr>>,
    opening: Vec<Fr>,
}

#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct MergeArtifact {
    artifact: Artifact,
    child_paths: Vec<Vec<Path<Mt>>>,
}

impl MergeArtifact {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        encode(self)
    }
    pub fn decode(data: &[u8]) -> Result<Self, String> {
        decode(data)
    }
    pub fn into_accumulator(self) -> Artifact {
        self.artifact
    }

    fn has_opening(&self) -> bool {
        !self.artifact.opening.is_empty()
    }
}

impl Artifact {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        encode(self)
    }

    pub fn decode(data: &[u8]) -> Result<Self, String> {
        decode(data)
    }

    pub fn opening_bytes(&self) -> usize {
        self.opening.len() * 32
    }

    pub fn retained_witness_bytes(&self) -> usize {
        // Field vector + codeword + binary tree digests, excluding Vec/allocator overhead.
        self.opening_bytes() + (3 * (1 << CODE_LOG) - 1) * 32
    }

    pub fn authentication_nodes(&self) -> (usize, usize, usize) {
        use std::collections::BTreeSet;
        let mut frontier = self
            .fresh_paths
            .iter()
            .map(|p| p.leaf_index)
            .collect::<BTreeSet<_>>();
        let unique_leaves = frontier.len();
        let mut multiproof_siblings = 0;
        for _ in 0..CODE_LOG {
            multiproof_siblings += frontier
                .iter()
                .filter(|&i| !frontier.contains(&(i ^ 1)))
                .count();
            frontier = frontier.iter().map(|i| i / 2).collect();
        }
        (
            unique_leaves,
            self.fresh_paths.len() * CODE_LOG,
            multiproof_siblings,
        )
    }
}

fn encode<T: CanonicalSerialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes).map_err(display)?;
    Ok(bytes)
}

fn decode<T: CanonicalDeserialize>(mut data: &[u8]) -> Result<T, String> {
    if data.len() > MAX_ARTIFACT_BYTES {
        return Err("oversized WARP artifact".into());
    }
    let proof = T::deserialize_compressed(&mut data).map_err(display)?;
    if !data.is_empty() {
        return Err("trailing WARP artifact bytes".into());
    }
    Ok(proof)
}

pub fn read_artifact(path: &FilePath) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(display)?
        .take((MAX_ARTIFACT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(display)?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err("oversized WARP artifact".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checkpoint::Context, clearing::workload};

    #[test]
    fn rs_mle_is_a_linear_form_over_the_committed_evaluations() {
        let w = [Fr::from(1), Fr::from(3), Fr::from(7), Fr::from(11)];
        let other = [Fr::from(13), Fr::from(17), Fr::from(19), Fr::from(23)];
        let code = Code::new(ReedSolomonConfig::default(w.len(), 16));
        let mut weights = vec![Fr::from(1)];
        for coordinate in [31, 37, 41, 43].map(Fr::from) {
            let next = weights.iter().map(|v| *v * coordinate).collect::<Vec<_>>();
            weights
                .iter_mut()
                .for_each(|v| *v *= Fr::from(1) - coordinate);
            weights.extend(next);
        }
        let form = |values: Vec<Fr>| {
            values
                .into_iter()
                .zip(&weights)
                .map(|(v, q)| v * q)
                .sum::<Fr>()
        };
        let mixed = w
            .into_iter()
            .zip(other)
            .map(|(v, u)| v + u * Fr::from(53))
            .collect::<Vec<_>>();
        assert_eq!(
            form(code.encode(&mixed)),
            form(code.encode(&w)) + Fr::from(53) * form(code.encode(&other))
        );
        let mut permuted = code.encode(&w);
        permuted.swap(0, 1);
        assert_ne!(form(code.encode(&w)), form(permuted));
    }

    #[test]
    #[ignore = "requires the independently generated WARP drill artifact"]
    fn rejects_malformed_and_substituted_artifacts() {
        let path = std::path::PathBuf::from(std::env::var_os("SHZ_WARP_TEST_ARTIFACT").unwrap());
        let data = std::fs::read(path.join("proof.bin")).unwrap();
        let statement = std::fs::read(path.join("statement.bin")).unwrap();
        let batches = workload("drill", 2).unwrap();
        let prepared = Prepared::new(&batches, false).unwrap();
        let span = Span::from_batches(
            Context {
                relation: prepared.relation_id(),
                parameters: prepared.parameters(),
                epoch: Sha256::digest(statement).into(),
            },
            &batches,
        )
        .unwrap();
        let decode = || Artifact::decode(&data).unwrap();

        let mut a = decode();
        a.root = [0; 32].into();
        assert!(prepared
            .verify(&span, a)
            .unwrap_err()
            .contains("root or relation"));
        let mut a = decode();
        a.eta += Fr::from(1);
        assert!(prepared
            .verify(&span, a)
            .unwrap_err()
            .contains("root or relation"));
        let mut a = decode();
        a.fresh_paths.pop();
        assert!(prepared
            .verify(&span, a)
            .unwrap_err()
            .contains("dimensions"));
        let mut a = decode();
        a.fresh_paths[0].leaf_sibling_hash = [0; 32].into();
        assert!(prepared.verify(&span, a).is_err());
        let mut a = decode();
        a.transcript[0] ^= 1;
        assert!(prepared.verify(&span, a).is_err());
        let mut a = decode();
        a.transcript.push(0);
        assert!(prepared.verify(&span, a).is_err());
        let mut a = decode();
        a.opening[0] += Fr::from(1);
        assert!(prepared.verify(&span, a).is_err());
        let mut wrong = span.clone();
        wrong.context.epoch[0] ^= 1;
        assert!(prepared.verify(&wrong, decode()).is_err());
        wrong = span.clone();
        wrong.context.parameters[0] ^= 1;
        assert!(prepared
            .verify(&wrong, decode())
            .unwrap_err()
            .contains("context"));
        wrong = span;
        wrong.context.relation[0] ^= 1;
        assert!(prepared
            .verify(&wrong, decode())
            .unwrap_err()
            .contains("context"));
    }
}
