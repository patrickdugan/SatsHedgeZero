//! Zero-Fork External GPU Spartan-WHIR SPARK Prover (`WHIR-GPU-01`).
//!
//! Why this module exists (PCS integration boundary in `spartan-whir@14d6da42`):
//! - `spartan_whir::pcs::NoZkPcs` is sealed (`mod sealed { pub trait SealedNoZkPcs {} }`),
//!   preventing external crates from substituting a custom `MlePcs`/`SparkReadPcs` directly
//!   into `SpartanProtocol<PoseidonEngine<EF>, CustomGpuPcs>`.
//! - `Plonky3WhirPcs` inside `spartan-whir` hardcodes CPU `Radix2DFTSmallBatch<F>` and CPU
//!   `PoseidonMmcs = RcMmcs<MerkleTreeMmcs<...>>`.
//! - However, every R1CS, sumcheck, SPARK table, grand-product, and `WhirConfig` helper in
//!   `spartan-whir` is public, and every wire proof/VK type serializes via `bincode` using
//!   identical `MerkleCap<KB, [KB; 8]>` and `PrunedMerklePaths<KB, 8>` representations.
//!
//! This module therefore accelerates ALL 5 SPARK WHIR commitments & openings
//! (`fixed_value`, `fixed_audit`, `read_group_0`, `read_group_1`, `witness`) plus batched
//! base-field MLE evaluations on NVIDIA RTX 5080 (`sm_120`) via `CudaKoalaDft`,
//! `CudaPoseidon2Mmcs`, `DeviceCodewordBridge`, and `gpu_eval_base_mle_batched`, while
//! keeping `spartan-whir@14d6da42` and `Plonky3@458ef546` 100% unmodified and producing
//! standard `spartan_whir::PoseidonProof<QuinticExtension>` verified directly by the
//! unmodified pinned CPU `PoseidonVerifyingKey::verify()`.

use std::{
    marker::PhantomData,
    sync::{Arc, Mutex},
    time::Instant,
};

use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, CanSampleUniformBits, DuplexChallenger, FieldChallenger,
    GrindingChallenger, ResamplingError,
};
use p3_commit::{Mmcs, MultilinearPcs};
use p3_field::{
    BasedVectorSpace, ExtensionField as P3ExtensionField, Field, PackedValue,
    PrimeCharacteristicRing, PrimeField32, dot_product,
};
use p3_koala_bear::{KoalaBear as KB, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_matrix::dense::{DenseMatrix, RowMajorMatrix};
use p3_merkle_tree::MerkleCap;
use p3_multilinear_util::{
    point::Point,
    poly::{Poly, PolyView},
    split_eq::SplitEq,
};
use p3_sumcheck::{
    OpeningBatch, OpeningProtocol, PrescribedPointPcs, SumcheckData, TableShape, TableSpec,
    commit::commit_base,
    constraints::{Constraint, Statements, statement::EqStatement},
    lagrange::{extrapolate_01inf, lagrange_weights_01inf_multi},
    layout::{Layout, LayoutStrategy, PrefixProver, Table},
    product_polynomial::ProductPolynomial,
    strategy::{SumcheckProver, VariableOrder},
    svo::SvoPoint,
};
use p3_util::log2_strict_usize;
use p3_whir::{
    fiat_shamir::domain_separator::DomainSeparator as WhirDomainSeparator,
    parameters::WhirConfig as P3WhirConfig,
    pcs::{WhirProverData, proof::WhirProof, prover::WhirProver},
};
use serde::{Deserialize, Serialize};
use spartan_whir::{
    DomainSeparator, EqPolynomial, InnerSumcheckProof, MatrixClosingMode, MultilinearPoint,
    OuterSumcheckProof, PoseidonChallenger, PoseidonEngine, PoseidonProof, PoseidonProofKind,
    PoseidonSparkSpartanProof, PoseidonTranscriptEvent,
    PoseidonVerifyingKey, QuinticExtension as EF, R1csInstance,
    R1csShape, R1csWitness, SparkBatchedMemoryProductsLeafClaims, SparkBatchedMemoryProductsProof,
    SparkFixedCommitments, SparkFixedTableOpeningEvals, SparkPcsConfigs, SparkTables, WhirPcsConfig,
    compute_spark_read_tables, evaluate_mle_table,
    plonky3_whir_pcs::{FullZkPoseidonEngine, PoseidonCommitment},
    poseidon_challenger, preprocess_spark_tables, prove_inner_base_first,
    prove_outer_split_eq_base_first_owned,
    prove_spark_batched_memory_products_with_read_tables_and_leaf_claims,
    protocol::{
        fixed_audit_column_bits, fixed_audit_column_count, fixed_value_column_bits,
        fixed_value_column_count,
    },
    spark_fixed_audit_is_embedded, canonical_r1cs_relation_digest,
    FINAL_SUMCHECK_MAX_VARIABLES, MAX_SECURITY_BITS, NO_ZK_PROTOCOL_ID, NoopObserver,
    SecurityConfig, SparkTableMetadata, SparkWhirParams, SpartanSnarkConfig, WhirFoldingSchedule,
    WhirParams,
};

use crate::{
    CudaKoalaDft, CudaMerkleProverData, CudaPoseidon2Mmcs, KB_P, gpu_eval_base_mle_batched,
    gpu_poseidon2_grind, make_bridged_cuda_pcs_parts, query_vram_stats, reset_peak_vram,
};

// ---------------------------------------------------------------------------
// Zero-Fork RTX 5080 GPU PoW Grinding Challenger (`GrindingChallenger`)
//
// Delegates all Fiat-Shamir observations/samples bit-for-bit to unmodified
// `spartan_whir::PoseidonChallenger`, offloading `grind(bits >= 12)` to the
// CUDA `poseidon2_grind_kernel` (`atomicMin` deterministic witness search)
// and fail-closed verifying every GPU witness via `inner.check_witness(...)`!
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct GrindAccumulator {
    calls: usize,
    h2d_ms: f64,
    kernel_ms: f64,
    d2h_ms: f64,
    h2d_bytes: usize,
    d2h_bytes: usize,
}

type RawDuplexChallenger = DuplexChallenger<KB, Poseidon2KoalaBear<16>, 16, 8>;

#[derive(Clone)]
struct GpuGrindingChallenger {
    inner: RawDuplexChallenger,
    stats: Arc<Mutex<GrindAccumulator>>,
}

impl GpuGrindingChallenger {
    fn from_traced(traced: &PoseidonChallenger, stats: &Arc<Mutex<GrindAccumulator>>) -> Self {
        let mut d = RawDuplexChallenger::new(default_koalabear_poseidon2_16());
        for ev in traced.transcript_trace() {
            match ev {
                PoseidonTranscriptEvent::Observe { values }
                | PoseidonTranscriptEvent::ObserveCommitment { values, .. } => {
                    for v in values {
                        d.observe(KB::from_u32(v));
                    }
                }
                PoseidonTranscriptEvent::Sample { values } => {
                    for exp in values {
                        let got: KB = d.sample();
                        assert_eq!(
                            got.as_canonical_u32(),
                            exp,
                            "replay_to_duplex Sample mismatch against TraceablePoseidonChallenger"
                        );
                    }
                }
                PoseidonTranscriptEvent::SampleBits { bits, value } => {
                    assert_eq!(d.sample_bits(bits), value, "replay_to_duplex SampleBits mismatch");
                }
                PoseidonTranscriptEvent::SampleUniformBits { bits, resample, value } => {
                    let got = if resample {
                        d.sample_uniform_bits::<true>(bits).ok()
                    } else {
                        d.sample_uniform_bits::<false>(bits).ok()
                    };
                    assert_eq!(got, value, "replay_to_duplex SampleUniformBits mismatch");
                }
                PoseidonTranscriptEvent::Grind { bits, witness } => {
                    assert!(
                        d.check_witness(bits, KB::from_u32(witness)),
                        "replay_to_duplex Grind witness check failed"
                    );
                }
                PoseidonTranscriptEvent::CheckWitness { bits, witness, accepted } => {
                    assert_eq!(
                        d.check_witness(bits, KB::from_u32(witness)),
                        accepted,
                        "replay_to_duplex CheckWitness mismatch"
                    );
                }
                PoseidonTranscriptEvent::Finalize { .. } => {
                    panic!("unexpected Finalize event before WHIR opening phase");
                }
            }
        }
        Self {
            inner: d,
            stats: Arc::clone(stats),
        }
    }
}

impl<T> CanObserve<T> for GpuGrindingChallenger
where
    RawDuplexChallenger: CanObserve<T>,
{
    #[inline(always)]
    fn observe(&mut self, value: T) {
        self.inner.observe(value);
    }
}

impl<T> CanSample<T> for GpuGrindingChallenger
where
    RawDuplexChallenger: CanSample<T>,
{
    #[inline(always)]
    fn sample(&mut self) -> T {
        self.inner.sample()
    }
}

impl CanSampleBits<usize> for GpuGrindingChallenger {
    #[inline(always)]
    fn sample_bits(&mut self, bits: usize) -> usize {
        self.inner.sample_bits(bits)
    }
}

impl CanSampleUniformBits<KB> for GpuGrindingChallenger {
    #[inline(always)]
    fn sample_uniform_bits<const RESAMPLE: bool>(
        &mut self,
        bits: usize,
    ) -> Result<usize, ResamplingError> {
        self.inner.sample_uniform_bits::<RESAMPLE>(bits)
    }
}

impl FieldChallenger<KB> for GpuGrindingChallenger {}

impl GrindingChallenger for GpuGrindingChallenger {
    type Witness = KB;

    fn grind(&mut self, bits: usize) -> KB {
        if bits == 0 {
            return KB::ZERO;
        }
        if bits < 12 {
            return self.inner.grind(bits);
        }
        assert!(bits < 31 && (1u64 << bits) < KB_P as u64, "invalid PoW bits {bits}");
        let witness_idx = self.inner.input_buffer.len();
        assert!(witness_idx < 8, "DuplexChallenger input_buffer must have len < RATE (8)");

        let mut base_state = [0u32; 16];
        for (i, v) in self.inner.input_buffer.iter().enumerate() {
            base_state[i] = v.as_canonical_u32();
        }
        for i in 8..16 {
            base_state[i] = self.inner.sponge_state[i].as_canonical_u32();
        }

        // Launch 4 * 2^bits candidates per batch (98.2% hit rate on first launch!), capped at 2^25
        let batch_size = (1u64 << bits).saturating_mul(4).clamp(1u64 << 18, 1u64 << 25);
        let mut start = 0u64;
        let max_cand = KB_P as u64;
        let mut found_wit: Option<u32> = None;

        while start < max_cand {
            let num = batch_size.min(max_cand - start);
            let (opt_w, timings) = gpu_poseidon2_grind(
                &base_state,
                witness_idx as u32,
                bits as u32,
                start,
                num,
            )
            .expect("RTX 5080 CUDA Poseidon2-16 PoW grinder failed (fail-closed, no silent CPU fallback)");

            if let Ok(mut st) = self.stats.lock() {
                st.calls += 1;
                st.h2d_ms += timings.h2d_ms;
                st.kernel_ms += timings.kernel_ms;
                st.d2h_ms += timings.d2h_ms;
                st.h2d_bytes += timings.h2d_bytes;
                st.d2h_bytes += timings.d2h_bytes;
            }
            if let Some(w) = opt_w {
                found_wit = Some(w);
                break;
            }
            start += num;
        }

        let wit_u32 = found_wit.expect("GPU PoW grinder exhausted KoalaBear field without witness");
        let witness = KB::from_u32(wit_u32);
        // Fail-closed verification & exact transcript advancement via unmodified Plonky3 CPU logic!
        assert!(
            self.inner.check_witness(bits, witness),
            "GPU PoW witness {wit_u32} failed unmodified Plonky3 check_witness({bits})!"
        );
        witness
    }
}

type GpuPlainWhirConfig = P3WhirConfig<EF, KB, GpuGrindingChallenger>;
type GpuPlainWhirProver = WhirProver<
    EF,
    KB,
    CudaKoalaDft,
    CudaPoseidon2Mmcs,
    GpuGrindingChallenger,
    GpuSpartanEqLayout,
>;
type GpuSparkReadWhirProver = WhirProver<
    EF,
    KB,
    CudaKoalaDft,
    CudaPoseidon2Mmcs,
    GpuGrindingChallenger,
    PrefixProver<KB, EF>,
>;
type GpuSparkReadCommitProver = WhirProver<
    EF,
    KB,
    CudaKoalaDft,
    CudaPoseidon2Mmcs,
    PoseidonChallenger,
    PrefixProver<KB, EF>,
>;
type GpuWhirProof = WhirProof<KB, EF, CudaPoseidon2Mmcs>;
type GpuReadProverData = WhirProverData<KB, EF, CudaPoseidon2Mmcs, PrefixProver<KB, EF>>;

// ---------------------------------------------------------------------------
// Telemetry emitted for every GPU SPARK setup/hydration and prove call
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuSparkPhaseTimingsMs {
    pub observe_and_pad: f64,
    pub witness_commit: f64,
    pub r1cs_outer_inner: f64,
    pub fixed_ood_prep: f64,
    pub read_tables_compute: f64,
    pub read_commit: f64,
    pub spark_products: f64,
    pub spark_fixed_open: f64,
    pub spark_read_open: f64,
    pub witness_open: f64,
    pub wire_convert: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuSparkProveTelemetry {
    pub backend: String,
    pub vram_cap_bytes: usize,
    pub peak_vram_bytes: usize,
    pub gpu_dft_calls: usize,
    pub gpu_mmcs_calls: usize,
    pub gpu_mle_eval_calls: usize,
    #[serde(default)]
    pub gpu_grind_calls: usize,
    #[serde(default)]
    pub gpu_grind_kernel_ms: f64,
    pub cpu_fallback_dft_calls: usize,
    pub resident_handoff_hits: usize,
    pub gpu_kernel_ms: f64,
    pub gpu_h2d_ms: f64,
    pub gpu_d2h_ms: f64,
    pub gpu_h2d_bytes: usize,
    pub gpu_d2h_bytes: usize,
    pub phase_timings_ms: GpuSparkPhaseTimingsMs,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuSparkHydrationTelemetry {
    pub spark_tables_ms: f64,
    pub fixed_gpu_commit_ms: f64,
    pub gpu_kernel_ms: f64,
    pub gpu_h2d_ms: f64,
    pub gpu_d2h_ms: f64,
    pub gpu_h2d_bytes: usize,
    pub gpu_d2h_bytes: usize,
    pub resident_handoff_hits: usize,
    pub peak_vram_bytes: usize,
    pub vk_fixed_commitments_matched: bool,
}

// ---------------------------------------------------------------------------
// Zero-copy SVO-enabled `GpuSpartanEqLayout` mirroring `spartan-whir`'s
// `plain_whir_layout::SpartanEqLayout` bit-for-bit, borrowing `Arc<Vec<KB>>`
// so warm proving never clones the 64 MiB `fixed_value` table!
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct GpuSpartanEqLayout {
    polynomial: Arc<Vec<KB>>,
    claims: Vec<(Point<EF>, EF)>,
    folding: usize,
    num_variables: usize,
}

struct SvoClaim {
    point: SvoPoint<KB, EF>,
    coeff: EF,
    eval: EF,
    partials: p3_sumcheck::layout::EqSvoPartials<EF>,
}

type SvoAccumulators = Vec<[Vec<EF>; 2]>;

struct PreparedGpuSpartanEqSumcheck {
    polynomial: Arc<Vec<KB>>,
    claims: Vec<SvoClaim>,
    accumulators: Vec<SvoAccumulators>,
    claimed_sum: EF,
    folding: usize,
    num_variables: usize,
    randomness: Vec<EF>,
    pending_coefficients: Option<[EF; 2]>,
}

impl GpuSpartanEqLayout {
    fn uses_svo(&self) -> bool {
        if self.folding <= 1 || self.folding >= self.num_variables {
            return false;
        }
        let packing_log = log2_strict_usize(<KB as Field>::Packing::WIDTH);
        self.num_variables - self.folding >= packing_log
    }

    fn into_sumcheck_svo<Ch>(
        self,
        sumcheck_data: &mut SumcheckData<KB, EF>,
        pow_bits: usize,
        challenger: &mut Ch,
    ) -> (SumcheckProver<KB, EF>, Point<EF>)
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        let alpha: EF = challenger.sample_algebra_element();
        let mut prepared = self.prepare_svo_sumcheck(alpha);
        while prepared.remaining_rounds() != 0 {
            let [c0, c_inf] = prepared.round_coefficients();
            let r = sumcheck_data.observe_and_sample(challenger, c0, c_inf, pow_bits);
            prepared.bind_round(r);
        }
        prepared.into_sumcheck()
    }

    fn prepare_svo_sumcheck(self, alpha: EF) -> PreparedGpuSpartanEqSumcheck {
        let poly_view = PolyView::new(self.polynomial.as_slice());
        let claims = self
            .claims
            .into_iter()
            .zip(alpha.powers())
            .map(|((point, eval), coeff)| {
                let point = SvoPoint::new_packed(self.folding, &point);
                let (actual_eval, partials) = point.eval(poly_view);
                debug_assert_eq!(actual_eval, eval);
                SvoClaim {
                    point,
                    coeff,
                    eval,
                    partials,
                }
            })
            .collect::<Vec<_>>();
        let claimed_sum = claims
            .iter()
            .map(|claim| claim.coeff * claim.eval)
            .sum::<EF>();
        let accumulators = claims
            .iter()
            .map(calculate_svo_accumulators)
            .collect::<Vec<_>>();
        PreparedGpuSpartanEqSumcheck {
            polynomial: self.polynomial,
            claims,
            accumulators,
            claimed_sum,
            folding: self.folding,
            num_variables: self.num_variables,
            randomness: Vec::with_capacity(self.folding),
            pending_coefficients: None,
        }
    }

    fn into_sumcheck_packed_extension<Ch>(
        self,
        sumcheck_data: &mut SumcheckData<KB, EF>,
        pow_bits: usize,
        challenger: &mut Ch,
    ) -> (SumcheckProver<KB, EF>, Point<EF>)
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        let mut eq_statement = EqStatement::initialize(self.num_variables);
        for (point, eval) in self.claims {
            eq_statement.add_evaluated_constraint(point, eval);
        }
        let alpha = challenger.sample_algebra_element();
        let constraint = Constraint::<KB, EF>::new(
            alpha,
            eq_statement.num_variables(),
            vec![Statements::<KB, EF>::Eq(eq_statement)],
        );
        if self.num_variables > log2_strict_usize(<KB as Field>::Packing::WIDTH) {
            let (weights, sum) = constraint.combine_new_packed();
            let evals = Poly::new(
                <KB as Field>::Packing::pack_slice(self.polynomial.as_slice())
                    .iter()
                    .map(|&packed| packed.into())
                    .collect(),
            );
            let product = ProductPolynomial::new_packed(VariableOrder::Prefix, evals, weights);
            let mut prover = SumcheckProver::new(product, sum);
            let point = prover.compute_sumcheck_polynomials(
                sumcheck_data,
                challenger,
                self.folding,
                pow_bits,
                None,
            );
            (prover, point)
        } else {
            let (weights, sum) = constraint.combine_new();
            let evals = Poly::new(
                self.polynomial
                    .as_slice()
                    .iter()
                    .map(|&value| EF::from(value))
                    .collect(),
            );
            let product = ProductPolynomial::new_unpacked(VariableOrder::Prefix, evals, weights);
            let mut prover = SumcheckProver::new(product, sum);
            let point = prover.compute_sumcheck_polynomials(
                sumcheck_data,
                challenger,
                self.folding,
                pow_bits,
                None,
            );
            (prover, point)
        }
    }
}

impl PreparedGpuSpartanEqSumcheck {
    fn remaining_rounds(&self) -> usize {
        self.folding - self.randomness.len()
    }

    fn round_coefficients(&mut self) -> [EF; 2] {
        if let Some(c) = self.pending_coefficients {
            return c;
        }
        let round_idx = self.randomness.len();
        let weights = lagrange_weights_01inf_multi(&self.randomness);
        let coefficients = self.accumulators.iter().fold(
            [EF::ZERO, EF::ZERO],
            |[c0, c_inf], claim_accumulators| {
                let round = &claim_accumulators[round_idx];
                [
                    c0 + dot_product::<EF, _, _>(round[0].iter().copied(), weights.iter().copied()),
                    c_inf
                        + dot_product::<EF, _, _>(
                            round[1].iter().copied(),
                            weights.iter().copied(),
                        ),
                ]
            },
        );
        self.pending_coefficients = Some(coefficients);
        coefficients
    }

    fn bind_round(&mut self, challenge: EF) {
        let [c0, c_inf] = self
            .pending_coefficients
            .take()
            .expect("round_coefficients must precede bind_round");
        self.claimed_sum = extrapolate_01inf(c0, self.claimed_sum - c0, c_inf, challenge);
        self.randomness.push(challenge);
    }

    fn into_sumcheck(self) -> (SumcheckProver<KB, EF>, Point<EF>) {
        let folding_randomness = Point::new(self.randomness);
        let evals = SplitEq::<KB, EF>::new_packed(&folding_randomness, EF::ONE)
            .compress_prefix_to_packed(PolyView::new(self.polynomial.as_slice()));
        let residual_variables = self.num_variables - self.folding;
        let packing_log = log2_strict_usize(<KB as Field>::Packing::WIDTH);
        let mut residual_weights =
            <EF as P3ExtensionField<KB>>::ExtensionPacking::zero_vec(
                1 << (residual_variables - packing_log),
            );
        for claim in &self.claims {
            claim.point.accumulate_into_packed(
                &mut residual_weights,
                &folding_randomness,
                claim.coeff,
            );
        }
        let weights = Poly::new(residual_weights);
        let product = ProductPolynomial::<KB, EF>::new_packed(VariableOrder::Prefix, evals, weights);
        debug_assert_eq!(product.dot_product(), self.claimed_sum);
        (SumcheckProver::new(product, self.claimed_sum), folding_randomness)
    }
}

fn calculate_svo_accumulators(claim: &SvoClaim) -> SvoAccumulators {
    (0..claim.point.num_variables_svo())
        .map(|round_idx| {
            let active = claim.point.z_svo().get_subpoint_over_range(..round_idx + 1);
            calculate_svo_accumulator(
                claim.partials.rounds()[round_idx].poly().as_slice(),
                active.as_slice(),
                claim.coeff,
            )
        })
        .collect()
}

fn calculate_svo_accumulator(partial_evals: &[EF], active_point: &[EF], coeff: EF) -> [Vec<EF>; 2] {
    let l = log2_strict_usize(partial_evals.len());
    let eq = Poly::new_from_point(active_point, EF::ONE);
    let grid_len = 3usize.pow(l as u32);
    let mut eq_grid = EF::zero_vec(grid_len);
    let mut partial_grid = EF::zero_vec(grid_len);
    let mut scratch = EF::zero_vec(grid_len);
    evals_01inf_grid_into(eq.as_slice(), &mut eq_grid, &mut scratch);
    evals_01inf_grid_into(partial_evals, &mut partial_grid, &mut scratch);
    let stride = 3usize.pow((l - 1) as u32);
    let acc0 = eq_grid[..stride]
        .iter()
        .copied()
        .zip(partial_grid[..stride].iter().copied())
        .map(|(eq_v, ev)| coeff * eq_v * ev)
        .collect();
    let acc_inf = eq_grid[2 * stride..]
        .iter()
        .copied()
        .zip(partial_grid[2 * stride..].iter().copied())
        .map(|(eq_v, ev)| coeff * eq_v * ev)
        .collect();
    [acc0, acc_inf]
}

fn evals_01inf_grid_into(boolean_evals: &[EF], output: &mut [EF], scratch: &mut [EF]) {
    let num_variables = log2_strict_usize(boolean_evals.len());
    if num_variables == 0 {
        output[0] = boolean_evals[0];
        return;
    }
    let (mut cur, mut next) = if num_variables % 2 == 1 {
        scratch[..boolean_evals.len()].copy_from_slice(boolean_evals);
        (&mut scratch[..], &mut output[..])
    } else {
        output[..boolean_evals.len()].copy_from_slice(boolean_evals);
        (&mut output[..], &mut scratch[..])
    };
    for stage in 0..num_variables {
        let in_stride = 3usize.pow(stage as u32);
        let blocks = 1usize << (num_variables - stage - 1);
        let cur_slice = &cur[..blocks * 2 * in_stride];
        let next_slice = &mut next[..blocks * 3 * in_stride];
        for (c_chunk, n_chunk) in cur_slice
            .chunks_exact(2 * in_stride)
            .zip(next_slice.chunks_exact_mut(3 * in_stride))
        {
            for j in 0..in_stride {
                let f0 = c_chunk[j];
                let f1 = c_chunk[in_stride + j];
                n_chunk[3 * j] = f0;
                n_chunk[3 * j + 1] = f1;
                n_chunk[3 * j + 2] = f1 - f0;
            }
        }
        core::mem::swap(&mut cur, &mut next);
    }
}

impl Layout<KB, EF> for GpuSpartanEqLayout {
    fn from_witness(_witness: p3_sumcheck::layout::Witness<KB>) -> Self {
        unreachable!("GpuSpartanEqLayout is built from explicit point claims")
    }

    fn new_witness(
        _tables: Vec<Table<KB>>,
        _folding: usize,
    ) -> p3_sumcheck::layout::Witness<KB> {
        unreachable!("GpuSpartanEqLayout does not use table witnesses")
    }

    fn commit<Dft, MT, Challenger>(
        _dft: &Dft,
        _mmcs: &MT,
        _challenger: &mut Challenger,
        _witness: p3_sumcheck::layout::Witness<KB>,
        _folding: usize,
        _starting_log_inv_rate: usize,
    ) -> (Self, MT::Commitment, MT::ProverData<DenseMatrix<KB>>)
    where
        Dft: p3_dft::TwoAdicSubgroupDft<KB>,
        MT: Mmcs<KB>,
        Challenger: CanObserve<MT::Commitment>,
    {
        unreachable!("GpuSpartanEqLayout commits through commit_base")
    }

    fn num_claims(&self) -> usize {
        self.claims.len()
    }

    fn claims(&self) -> &p3_sumcheck::layout::StackedClaims<KB, EF> {
        unreachable!("GpuSpartanEqLayout carries explicit point claims")
    }

    fn strategy() -> LayoutStrategy {
        LayoutStrategy::new(true, VariableOrder::Prefix)
    }

    fn folding(&self) -> usize {
        self.folding
    }

    fn num_variables(&self) -> usize {
        self.num_variables
    }

    fn num_variables_table(&self, _id: usize) -> usize {
        self.num_variables
    }

    fn eval<Ch>(
        &mut self,
        _table_idx: usize,
        _batch: &p3_sumcheck::OpeningRequest,
        _challenger: &mut Ch,
    ) -> p3_sumcheck::OpeningEvals<EF>
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        unreachable!("GpuSpartanEqLayout uses explicit point claims")
    }

    fn eval_at<Ch>(
        &mut self,
        _table_idx: usize,
        _batch: &p3_sumcheck::OpeningRequest,
        _point: &Point<EF>,
        _challenger: &mut Ch,
    ) -> p3_sumcheck::OpeningEvals<EF>
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        unreachable!("GpuSpartanEqLayout uses explicit point claims")
    }

    fn add_virtual_eval<Ch>(&mut self, _challenger: &mut Ch) -> EF
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        unreachable!("GpuSpartanEqLayout carries commitment OOD claims explicitly")
    }

    fn into_sumcheck<Ch>(
        self,
        sumcheck_data: &mut SumcheckData<KB, EF>,
        pow_bits: usize,
        challenger: &mut Ch,
    ) -> (SumcheckProver<KB, EF>, Point<EF>)
    where
        Ch: FieldChallenger<KB> + GrindingChallenger<Witness = KB>,
    {
        if self.uses_svo() {
            self.into_sumcheck_svo(sumcheck_data, pow_bits, challenger)
        } else {
            self.into_sumcheck_packed_extension(sumcheck_data, pow_bits, challenger)
        }
    }
}

// ---------------------------------------------------------------------------
// Wire-identical serialization mirror of `spartan_whir::PoseidonSparkSpartanProof<EF>`
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WireSparkFixedOpeningProof {
    value_num_variables: usize,
    value_column_bits: usize,
    audit_num_variables: usize,
    audit_column_bits: usize,
    value_commitment: PoseidonCommitment,
    audit_commitment: Option<PoseidonCommitment>,
    evals: SparkFixedTableOpeningEvals<EF>,
    value_proof: GpuWhirProof,
    audit_proof: Option<GpuWhirProof>,
    marker: PhantomData<()>,
}

#[derive(Serialize)]
struct WireSparkReadGroupOpeningProof {
    num_variables: usize,
    column_start: usize,
    column_count: usize,
    commitment: PoseidonCommitment,
    evals: Vec<Vec<EF>>,
    proof: GpuWhirProof,
    marker: PhantomData<()>,
}

#[derive(Serialize)]
struct WireSparkReadOpeningProof {
    groups: Vec<WireSparkReadGroupOpeningProof>,
}

#[derive(Serialize)]
struct WireSparkSpartanProof {
    outer_sumcheck: OuterSumcheckProof<EF>,
    outer_claims: (EF, EF, EF),
    inner_sumcheck: InnerSumcheckProof<EF>,
    witness_eval: EF,
    spark_products: SparkBatchedMemoryProductsProof<EF>,
    spark_fixed_openings: WireSparkFixedOpeningProof,
    spark_read_openings: WireSparkReadOpeningProof,
    pcs_proof: GpuWhirProof,
}

// ---------------------------------------------------------------------------
// Exact `spartan-whir@14d6da42` SPARK helper reproductions
// ---------------------------------------------------------------------------

const SPARK_OPENING_BRANCH_DOMAIN: &[u8] = b"spartan-whir-spark-opening-branches-v3";
const SPARK_OPENING_BRANCH_END: &[u8] = b"spartan-whir-spark-opening-branch-end-v3";
const SPARK_OPENING_BRANCH_MERGE: &[u8] = b"spartan-whir-spark-opening-merge-v3";

fn observe_spark_opening_tag<C: FieldChallenger<KB>>(challenger: &mut C, tag: &[u8]) {
    challenger.observe(KB::from_usize(tag.len()));
    for &byte in tag {
        challenger.observe(KB::from_u8(byte));
    }
}

fn begin_spark_opening_branches<C: FieldChallenger<KB>>(challenger: &mut C) {
    observe_spark_opening_tag(challenger, SPARK_OPENING_BRANCH_DOMAIN);
    challenger.observe(KB::from_usize(2));
}

fn spark_opening_branch<C: FieldChallenger<KB> + Clone>(challenger: &C, branch_id: u8) -> C {
    let mut b = challenger.clone();
    b.observe(KB::from_u8(branch_id));
    b
}

fn seal_spark_opening_branch<C: FieldChallenger<KB>>(challenger: &mut C) -> [KB; 8] {
    observe_spark_opening_tag(challenger, SPARK_OPENING_BRANCH_END);
    core::array::from_fn(|_| challenger.sample())
}

fn merge_spark_opening_branches<C: FieldChallenger<KB>>(
    challenger: &mut C,
    fixed: [KB; 8],
    read: [KB; 8],
) {
    observe_spark_opening_tag(challenger, SPARK_OPENING_BRANCH_MERGE);
    for (branch_id, seal) in [(0u8, fixed), (1u8, read)] {
        challenger.observe(KB::from_u8(branch_id));
        for v in seal {
            challenger.observe(v);
        }
    }
}

fn observe_statement_point_claims<C: FieldChallenger<KB>>(
    claims: &[(Point<EF>, EF)],
    challenger: &mut C,
) {
    challenger.observe(KB::from_usize(claims.len()));
    for (point, value) in claims {
        challenger.observe_algebra_slice(point.as_slice());
        challenger.observe_algebra_element(*value);
    }
}

fn observe_plain_domain_separator<C, L: Layout<KB, EF>>(
    pcs: &WhirProver<EF, KB, CudaKoalaDft, CudaPoseidon2Mmcs, C, L>,
    challenger: &mut PoseidonChallenger,
) where
    C: FieldChallenger<KB> + GrindingChallenger<Witness = KB> + CanSampleUniformBits<KB>,
{
    let mut ds = WhirDomainSeparator::new(Vec::new());
    pcs.add_domain_separator::<8>(&mut ds);
    ds.observe_domain_separator(challenger);
}

fn rebind_whir_config<C1, C2>(c: &P3WhirConfig<EF, KB, C1>) -> P3WhirConfig<EF, KB, C2> {
    P3WhirConfig {
        num_variables: c.num_variables,
        params: c.params.clone(),
        round_parameters: c.round_parameters.clone(),
        folding_schedule: c.folding_schedule.clone(),
        commitment_ood_samples: c.commitment_ood_samples,
        starting_folding_pow_bits: c.starting_folding_pow_bits,
        final_queries: c.final_queries,
        final_pow_bits: c.final_pow_bits,
        final_sumcheck_rounds: c.final_sumcheck_rounds,
        final_folding_pow_bits: c.final_folding_pow_bits,
        _extension_field: PhantomData,
        _challenger: PhantomData,
    }
}

fn build_plain_whir_config(config: &WhirPcsConfig) -> Result<GpuPlainWhirConfig, String> {
    let (c, _ds) =
        <PoseidonEngine<EF> as FullZkPoseidonEngine>::plain_whir_guest_config_parts(config)
            .map_err(|e| format!("plain_whir_guest_config_parts failed: {e:?}"))?;
    Ok(P3WhirConfig {
        num_variables: c.num_variables,
        params: c.params,
        round_parameters: c.round_parameters,
        folding_schedule: c.folding_schedule,
        commitment_ood_samples: c.commitment_ood_samples,
        starting_folding_pow_bits: c.starting_folding_pow_bits,
        final_queries: c.final_queries,
        final_pow_bits: c.final_pow_bits,
        final_sumcheck_rounds: c.final_sumcheck_rounds,
        final_folding_pow_bits: c.final_folding_pow_bits,
        _extension_field: PhantomData,
        _challenger: PhantomData,
    })
}

fn copy_rect_col(packed: &mut [KB], domain_size: usize, col: usize, values: &[KB]) -> Result<(), String> {
    let start = col * domain_size;
    let end = start + values.len();
    if values.len() > domain_size || end > packed.len() {
        return Err("rectangular column out of bounds".to_owned());
    }
    packed[start..end].copy_from_slice(values);
    Ok(())
}

fn build_fixed_value_bundle(tables: &SparkTables, cfg: &WhirPcsConfig) -> Result<Vec<KB>, String> {
    let domain_size = tables.value_domain_size;
    if domain_size == 0
        || !domain_size.is_power_of_two()
        || cfg.num_variables != domain_size.ilog2() as usize + fixed_value_column_bits()
    {
        return Err("invalid fixed_value config".to_owned());
    }
    let mut packed = vec![KB::ZERO; domain_size * fixed_value_column_count()];
    copy_rect_col(&mut packed, domain_size, 0, &tables.rows)?;
    copy_rect_col(&mut packed, domain_size, 1, &tables.cols)?;
    copy_rect_col(&mut packed, domain_size, 2, &tables.val_a)?;
    copy_rect_col(&mut packed, domain_size, 3, &tables.val_b)?;
    copy_rect_col(&mut packed, domain_size, 4, &tables.val_c)?;
    copy_rect_col(&mut packed, domain_size, 5, &tables.read_ts_row)?;
    copy_rect_col(&mut packed, domain_size, 6, &tables.read_ts_col)?;
    if spark_fixed_audit_is_embedded(domain_size, tables.row_memory_size, tables.col_memory_size) {
        let mem_size = tables.row_memory_size.max(tables.col_memory_size);
        let col_start = 7 * domain_size;
        packed[col_start..col_start + tables.audit_ts_row.len()]
            .copy_from_slice(&tables.audit_ts_row);
        let c2_start = col_start + mem_size;
        packed[c2_start..c2_start + tables.audit_ts_col.len()]
            .copy_from_slice(&tables.audit_ts_col);
    }
    Ok(packed)
}

fn build_fixed_audit_bundle(tables: &SparkTables, cfg: &WhirPcsConfig) -> Result<Vec<KB>, String> {
    let audit_mem_bits = cfg
        .num_variables
        .checked_sub(fixed_audit_column_bits())
        .ok_or("invalid fixed_audit num_variables")?;
    let audit_mem_size = 1usize << audit_mem_bits;
    let mut packed = vec![KB::ZERO; audit_mem_size * fixed_audit_column_count()];
    copy_rect_col(&mut packed, audit_mem_size, 0, &tables.audit_ts_row)?;
    copy_rect_col(&mut packed, audit_mem_size, 1, &tables.audit_ts_col)?;
    Ok(packed)
}

#[derive(Clone, Copy)]
struct ReadCoordGroup {
    column_start: usize,
    column_count: usize,
}

fn read_coord_groups() -> Vec<ReadCoordGroup> {
    let total = <EF as BasedVectorSpace<KB>>::DIMENSION * 2; // 10 -> [8, 2]
    let mut groups = Vec::new();
    let mut start = 0usize;
    let mut rem = total;
    while rem != 0 {
        let count = 1usize << (usize::BITS - 1 - rem.leading_zeros());
        groups.push(ReadCoordGroup {
            column_start: start,
            column_count: count,
        });
        start += count;
        rem -= count;
    }
    groups
}

struct ReadOpeningReq {
    logical_opening: usize,
    columns: Vec<usize>,
}

fn read_group_opening_requests(group: ReadCoordGroup) -> Vec<ReadOpeningReq> {
    let dim = <EF as BasedVectorSpace<KB>>::DIMENSION;
    let group_end = group.column_start + group.column_count;
    let mut reqs = Vec::with_capacity(6);
    for (table, table_start) in [0usize, dim].into_iter().enumerate() {
        let table_end = table_start + dim;
        let start = group.column_start.max(table_start);
        let end = group_end.min(table_end);
        if start >= end {
            continue;
        }
        let cols: Vec<usize> = (start - group.column_start..end - group.column_start).collect();
        for opening in 0..3 {
            reqs.push(ReadOpeningReq {
                logical_opening: table * 3 + opening,
                columns: cols.clone(),
            });
        }
    }
    reqs
}

fn extension_read_tables_to_base_columns(erow: &[EF], ecol: &[EF]) -> Vec<KB> {
    let d = erow.len();
    let dim = <EF as BasedVectorSpace<KB>>::DIMENSION;
    let mut cols = vec![KB::ZERO; d * 2 * dim];
    for (t_idx, tbl) in [erow, ecol].into_iter().enumerate() {
        for (row, val) in tbl.iter().enumerate() {
            for (coord, &c) in val.as_basis_coefficients_slice().iter().enumerate() {
                cols[(t_idx * dim + coord) * d + row] = c;
            }
        }
    }
    cols
}

fn rectangular_point(column: usize, column_bits: usize, base: &MultilinearPoint<EF>) -> Point<EF> {
    let mut pt = Vec::with_capacity(column_bits + base.0.len());
    for i in 0..column_bits {
        let bit = (column >> (column_bits - i - 1)) & 1;
        pt.push(if bit == 0 { EF::ZERO } else { EF::ONE });
    }
    pt.extend_from_slice(&base.0);
    Point::new(pt)
}

fn low_block_memory_point(
    padded: &MultilinearPoint<EF>,
    memory_size: usize,
    target_len: usize,
) -> MultilinearPoint<EF> {
    let mem_bits = memory_size.ilog2() as usize;
    let suffix_start = padded.0.len() - mem_bits;
    let mut pt = vec![EF::ZERO; target_len - mem_bits];
    pt.extend_from_slice(&padded.0[suffix_start..]);
    MultilinearPoint(pt)
}

fn dotproduct_full_domain_points(
    claims: &spartan_whir::SparkBatchedProductLeafClaims<EF>,
) -> (MultilinearPoint<EF>, MultilinearPoint<EF>) {
    let mut low = Vec::with_capacity(claims.dotproduct_point.0.len() + 1);
    low.push(EF::ZERO);
    low.extend_from_slice(&claims.dotproduct_point.0);
    let mut high = Vec::with_capacity(claims.dotproduct_point.0.len() + 1);
    high.push(EF::ONE);
    high.extend_from_slice(&claims.dotproduct_point.0);
    (MultilinearPoint(low), MultilinearPoint(high))
}

fn build_z_full(mut witness_half: Vec<KB>, num_vars: usize, public_inputs: &[KB]) -> Vec<KB> {
    let public_offset = witness_half.len();
    debug_assert_eq!(public_offset, num_vars);
    witness_half.resize(public_offset + num_vars, KB::ZERO);
    witness_half[public_offset] = KB::ONE;
    for (i, &v) in public_inputs.iter().enumerate() {
        witness_half[public_offset + i + 1] = v;
    }
    witness_half
}

fn evaluate_public_half(_num_vars: usize, public_inputs: &[KB], point: &[EF]) -> Result<EF, String> {
    let active_len = (public_inputs.len() + 1).next_power_of_two();
    let active_vars = active_len.ilog2() as usize;
    let fixed_zero_vars = point.len() - active_vars;
    let fixed_zero_weight = point[..fixed_zero_vars]
        .iter()
        .fold(EF::ONE, |acc, &r| acc * (EF::ONE - r));
    let mut table = vec![EF::ZERO; active_len];
    table[0] = EF::ONE;
    for (i, &v) in public_inputs.iter().enumerate() {
        table[i + 1] = EF::from(v);
    }
    let inner = evaluate_mle_table(&table, &point[fixed_zero_vars..])
        .map_err(|e| format!("evaluate_mle_table failed: {e:?}"))?;
    Ok(fixed_zero_weight * inner)
}

fn recover_witness_eval(r0: EF, eval_z: EF, eval_x: EF) -> Result<EF, String> {
    let denom_inv = (EF::ONE - r0)
        .try_inverse()
        .ok_or("non-invertible 1 - r0 in recover_witness_eval")?;
    Ok((eval_z - r0 * eval_x) * denom_inv)
}

/// Evaluate `points` against `poly` using RTX 5080 batched Split-Eq for large polynomials
/// (`nvars >= 20` or `nvars >= 18 && claims >= 4`), falling back to Plonky3 CPU `PolyView::eval_base`
/// when tiny so PCIe launch overhead never slows down small tables.
fn eval_base_poly_batched(
    poly: &[KB],
    points: &[Point<EF>],
    mle_stats: &mut MleEvalAccumulator,
) -> Result<Vec<EF>, String> {
    if points.is_empty() {
        return Ok(Vec::new());
    }
    let nvars = poly.len().ilog2() as usize;
    if (nvars >= 20 && points.len() >= 2) || (nvars >= 22) || (nvars >= 18 && points.len() >= 4) {
        let pt_refs: Vec<&[EF]> = points.iter().map(|p| p.as_slice()).collect();
        let (evals, timings) = gpu_eval_base_mle_batched(poly, &pt_refs)?;
        mle_stats.calls += 1;
        mle_stats.h2d_ms += timings.h2d_ms;
        mle_stats.kernel_ms += timings.kernel_ms;
        mle_stats.d2h_ms += timings.d2h_ms;
        mle_stats.h2d_bytes += timings.h2d_bytes;
        mle_stats.d2h_bytes += timings.d2h_bytes;
        Ok(evals)
    } else {
        let view = PolyView::new(poly);
        Ok(points.iter().map(|p| view.eval_base(p)).collect())
    }
}

#[derive(Default)]
struct MleEvalAccumulator {
    calls: usize,
    h2d_ms: f64,
    kernel_ms: f64,
    d2h_ms: f64,
    h2d_bytes: usize,
    d2h_bytes: usize,
}

// ---------------------------------------------------------------------------
// Hydrated GPU SPARK Proving Key (reusable across arbitrarily many warm proofs!)
// ---------------------------------------------------------------------------

pub struct GpuSparkProvingKey {
    shape_canonical: R1csShape<KB>,
    num_vars_unpadded: usize,
    num_io: usize,
    pcs_config: WhirPcsConfig,
    spark_pcs_configs: SparkPcsConfigs,
    domain_separator: DomainSeparator,
    spark_tables: SparkTables,
    expected_fixed_commitments: SparkFixedCommitments<PoseidonCommitment>,

    // Pre-built Plonky3 WhirConfigs (exact match to unmodified spartan-whir@14d6da42)
    witness_whir_cfg: GpuPlainWhirConfig,
    fixed_value_whir_cfg: GpuPlainWhirConfig,
    fixed_audit_whir_cfg: GpuPlainWhirConfig,
    read_whir_cfgs: Vec<GpuPlainWhirConfig>,

    // Arc-shared fixed tables & GPU Merkle trees (O(1) refcount clone per warm proof!)
    fixed_value_poly: Arc<Vec<KB>>,
    fixed_value_tree: Arc<CudaMerkleProverData<DenseMatrix<KB>>>,
    fixed_audit_poly: Option<Arc<Vec<KB>>>,
    fixed_audit_tree: Option<Arc<CudaMerkleProverData<DenseMatrix<KB>>>>,

    // Bridged CUDA DFT + MMCS pair
    dft: CudaKoalaDft,
    mmcs: CudaPoseidon2Mmcs,
}


// ---------------------------------------------------------------------------
// GPU-Native SPARK Setup (zero CPU ProvingKey allocation, zero CPU Merkle build!)
// Produces a byte-for-byte identical `PoseidonVerifyingKey<EF>` via bincode.
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WireVerifyingKey {
    matrix_closing: MatrixClosingMode,
    shape_canonical: R1csShape<KB>,
    num_cons_unpadded: usize,
    num_vars_unpadded: usize,
    num_io: usize,
    security: SecurityConfig,
    whir_params: WhirParams,
    pcs_config: WhirPcsConfig,
    spark_fixed_commitments: Option<SparkFixedCommitments<PoseidonCommitment>>,
    spark_pcs_configs: Option<SparkPcsConfigs>,
    spark_table_metadata: Option<SparkTableMetadata>,
    domain_separator: DomainSeparator,
    observer: Option<NoopObserver>,
    marker: PhantomData<()>,
}

fn gpu_compute_folding_schedule(num_variables: usize, schedule: &WhirFoldingSchedule) -> Vec<usize> {
    match schedule {
        WhirFoldingSchedule::Constant(factor) => {
            let mut remaining = num_variables;
            let mut out = Vec::new();
            loop {
                let round_factor = (*factor).min(remaining);
                out.push(round_factor);
                remaining -= round_factor;
                if remaining <= FINAL_SUMCHECK_MAX_VARIABLES {
                    return out;
                }
            }
        }
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            let mut remaining = num_variables;
            let mut out = Vec::new();
            out.push(*first);
            remaining -= *first;
            while remaining > FINAL_SUMCHECK_MAX_VARIABLES {
                let round_factor = (*rest).min(remaining);
                out.push(round_factor);
                remaining -= round_factor;
            }
            out
        }
        WhirFoldingSchedule::PerRound(factors) => {
            let mut remaining = num_variables;
            let mut out = Vec::new();
            for &factor in factors {
                out.push(factor);
                remaining -= factor;
                if remaining <= FINAL_SUMCHECK_MAX_VARIABLES {
                    return out;
                }
            }
            out
        }
    }
}

fn gpu_whir_folding_round_count(num_variables: usize, params: &WhirParams) -> Result<usize, String> {
    let schedule = params.effective_folding_schedule();
    if !schedule.is_valid_for(num_variables) {
        return Err(format!("invalid folding schedule for num_variables={num_variables}"));
    }
    Ok(gpu_compute_folding_schedule(num_variables, &schedule)
        .len()
        .saturating_sub(1))
}

fn gpu_spark_pcs_configs_for_tables(
    base: &WhirPcsConfig,
    tables: &SparkTables,
    spark_whir_params: Option<&SparkWhirParams>,
) -> Result<SparkPcsConfigs, String> {
    let fixed_value_whir = spark_whir_params
        .map(|p| &p.fixed_value)
        .unwrap_or(&base.whir);
    let fixed_audit_whir = spark_whir_params
        .map(|p| &p.fixed_audit)
        .unwrap_or(&base.whir);
    let read_whir = spark_whir_params
        .map(|p| &p.read)
        .unwrap_or(&base.whir);

    if tables.value_domain_size == 0 || !tables.value_domain_size.is_power_of_two() {
        return Err("invalid value_domain_size".to_owned());
    }
    let val_bits = tables.value_domain_size.ilog2() as usize;

    let fixed_value = WhirPcsConfig {
        num_variables: val_bits + fixed_value_column_bits(),
        security: base.security,
        whir: fixed_value_whir.clone(),
    };
    fixed_value.validate().map_err(|e| format!("fixed_value pcs validate: {e:?}"))?;

    let audit_mem = tables
        .row_memory_size
        .max(tables.col_memory_size)
        .checked_next_power_of_two()
        .ok_or("audit_mem overflow")?;
    let audit_domain = audit_mem
        .checked_mul(fixed_audit_column_count())
        .ok_or("audit_domain overflow")?;
    let fixed_audit = WhirPcsConfig {
        num_variables: audit_domain.ilog2() as usize,
        security: base.security,
        whir: fixed_audit_whir.clone(),
    };
    fixed_audit.validate().map_err(|e| format!("fixed_audit pcs validate: {e:?}"))?;

    let mut read = Vec::new();
    for g in read_coord_groups() {
        let rc = WhirPcsConfig {
            num_variables: val_bits + (g.column_count.ilog2() as usize),
            security: base.security,
            whir: read_whir.clone(),
        };
        rc.validate().map_err(|e| format!("read pcs validate: {e:?}"))?;
        read.push(rc);
    }

    Ok(SparkPcsConfigs {
        fixed_value,
        fixed_audit,
        read,
    })
}

fn gpu_three_way_budget_slack(events: usize) -> Result<u32, String> {
    let weighted = events.checked_mul(3).ok_or("budget slack overflow")?;
    Ok(usize::BITS - weighted.saturating_sub(1).leading_zeros())
}

/// Bit-exact mirror of `spartan_whir::security::derive_spark_component_security::<QuinticExtension>`
/// in `NoZk` mode (checked against `VerifyingKey::authenticate` / CPU setup in unit tests).
fn gpu_derive_spark_component_security(
    requested: &SecurityConfig,
    metadata: &SparkTableMetadata,
    witness_config: &WhirPcsConfig,
    spark_configs: &SparkPcsConfigs,
    num_outer_rounds: usize,
    num_inner_rounds: usize,
) -> Result<SecurityConfig, String> {
    requested.validate().map_err(|e| format!("security validate: {e:?}"))?;
    let report = metadata
        .verifier_operation_report(<EF as BasedVectorSpace<KB>>::DIMENSION)
        .map_err(|e| format!("verifier_operation_report: {e:?}"))?;

    let tuple_terms = metadata
        .value_domain_size
        .checked_mul(2)
        .and_then(|v| v.checked_add(metadata.row_memory_size))
        .and_then(|v| v.checked_add(metadata.col_memory_size))
        .and_then(|v| v.checked_mul(2))
        .ok_or("tuple_terms overflow")?;
    let product_sumcheck_terms = report
        .total_product_sumcheck_rounds
        .checked_mul(3)
        .ok_or("product_sumcheck_terms overflow")?;
    let layer_terms = report
        .proof_ops_layers
        .checked_add(report.proof_mem_layers)
        .and_then(|l| l.checked_mul(2))
        .ok_or("layer_terms overflow")?;
    let opening_batch_terms = <EF as BasedVectorSpace<KB>>::DIMENSION * 6 + 8;
    let spartan_terms = num_outer_rounds
        .checked_mul(4)
        .and_then(|t| num_inner_rounds.checked_mul(2).and_then(|i| t.checked_add(i)))
        .and_then(|t| t.checked_add(2))
        .ok_or("spartan_terms overflow")?;
    let algebraic_error_terms = spartan_terms
        .checked_add(tuple_terms)
        .and_then(|t| t.checked_add(product_sumcheck_terms))
        .and_then(|t| t.checked_add(layer_terms))
        .and_then(|t| t.checked_add(opening_batch_terms))
        .ok_or("algebraic_error_terms overflow")?;

    let witness_rounds =
        gpu_whir_folding_round_count(witness_config.num_variables, &witness_config.whir)?;
    let fixed_value_rounds = gpu_whir_folding_round_count(
        spark_configs.fixed_value.num_variables,
        &spark_configs.fixed_value.whir,
    )?;
    let fixed_audit_embedded = spark_fixed_audit_is_embedded(
        metadata.value_domain_size,
        metadata.row_memory_size,
        metadata.col_memory_size,
    );
    let fixed_audit_rounds = if fixed_audit_embedded {
        None
    } else {
        Some(gpu_whir_folding_round_count(
            spark_configs.fixed_audit.num_variables,
            &spark_configs.fixed_audit.whir,
        )?)
    };
    let mut read_commitment_events = 0usize;
    for rc in &spark_configs.read {
        let r = gpu_whir_folding_round_count(rc.num_variables, &rc.whir)?;
        read_commitment_events = read_commitment_events
            .checked_add(r + 1)
            .ok_or("read_commitment_events overflow")?;
    }
    let mut table_commitment_events = fixed_value_rounds + 1 + read_commitment_events;
    if let Some(r) = fixed_audit_rounds {
        table_commitment_events += r + 1;
    }
    let witness_commitment_events = witness_rounds + 1;
    let commitment_binding_events = table_commitment_events + witness_commitment_events;
    let whir_argument_count = spark_configs.read.len() + if fixed_audit_embedded { 2 } else { 3 };

    let requested_bits = requested.security_level_bits.min(requested.merkle_security_bits);
    let whir_slack_bits = gpu_three_way_budget_slack(whir_argument_count)?;
    let merkle_slack_bits = gpu_three_way_budget_slack(commitment_binding_events)?;

    // Exact |EF5| = 2130706433^5 = 43922423438982079438750298554976193769262241633 (~2^154.95).
    // Compute floor(log2(|EF5| / (3 * algebraic_error_terms))) with exact u128 division.
    let denom = (algebraic_error_terms as u128).saturating_mul(3);
    // Represent |EF5| = hi * 2^128 + lo:
    // 43922423438982079438750298554976193769262241633
    // = 129076681 * 2^128 + 115250596436278044699562809100991168353
    // Let's compute exact floor(log2(|EF5| / denom)) via bit-by-bit long division of exact 256-bit value.
    let ef_hi: u128 = 129_076_681;
    let ef_lo: u128 = 115_250_596_436_278_044_699_562_809_100_991_168_353;
    let field_attainable = {
        let mut q_bits = 0u32;
        let mut rem: u128 = 0;
        let mut started = false;
        for bit_idx in (0..160).rev() {
            let bit = if bit_idx >= 128 {
                (ef_hi >> (bit_idx - 128)) & 1
            } else {
                (ef_lo >> bit_idx) & 1
            };
            rem = (rem << 1) | bit;
            if rem >= denom {
                rem -= denom;
                if !started {
                    q_bits = (bit_idx as u32) + 1;
                    started = true;
                }
            }
        }
        q_bits.saturating_sub(1)
    };
    let whir_attainable = MAX_SECURITY_BITS.saturating_sub(whir_slack_bits);
    let merkle_attainable = MAX_SECURITY_BITS.saturating_sub(merkle_slack_bits);
    let attainable_bits = field_attainable.min(whir_attainable).min(merkle_attainable);
    if requested_bits > attainable_bits {
        return Err(format!(
            "composed security unavailable: requested={requested_bits} attainable={attainable_bits}"
        ));
    }

    let component_security = SecurityConfig {
        security_level_bits: requested_bits + whir_slack_bits,
        merkle_security_bits: requested_bits + merkle_slack_bits,
        soundness_assumption: requested.soundness_assumption,
    };
    component_security
        .validate()
        .map_err(|e| format!("component_security validate: {e:?}"))?;
    Ok(component_security)
}

impl GpuSparkProvingKey {
    /// Perform 100% GPU-native SPARK setup directly from `(shape, cfg)` on RTX 5080,
    /// NEVER allocating a CPU `ProvingKey` or building CPU fixed-table Merkle trees.
    ///
    /// Emits a byte-for-byte identical `spartan_whir::PoseidonVerifyingKey<EF>` alongside
    /// the already-hydrated `GpuSparkProvingKey` (saving ~2.4 GiB host RSS and ~10x setup time!).
    pub fn setup_on_gpu(
        shape: &R1csShape<KB>,
        config: &SpartanSnarkConfig,
    ) -> Result<(Self, PoseidonVerifyingKey<EF>, GpuSparkHydrationTelemetry), String> {
        if config.matrix_closing != MatrixClosingMode::Spark {
            return Err("GpuSparkProvingKey::setup_on_gpu requires MatrixClosingMode::Spark".to_owned());
        }
        config.security.validate().map_err(|e| format!("security validate: {e:?}"))?;
        shape.validate().map_err(|e| format!("shape validate: {e:?}"))?;

        let shape_canonical = shape
            .pad_regular()
            .map_err(|e| format!("pad_regular failed: {e:?}"))?;
        let num_variables = shape_canonical.num_vars.ilog2() as usize;
        let provisional_pcs = WhirPcsConfig {
            num_variables,
            security: config.security,
            whir: config.whir_params.clone(),
        };
        provisional_pcs
            .validate()
            .map_err(|e| format!("provisional pcs validate: {e:?}"))?;

        let num_outer_rounds = shape_canonical.num_cons.ilog2() as usize;
        let num_inner_rounds = num_variables + 1;

        let t_tbl = Instant::now();
        let spark_tables = preprocess_spark_tables(&shape_canonical)
            .map_err(|e| format!("preprocess_spark_tables failed: {e:?}"))?;
        let spark_tables_ms = t_tbl.elapsed().as_secs_f64() * 1000.0;

        let provisional_spark = gpu_spark_pcs_configs_for_tables(
            &provisional_pcs,
            &spark_tables,
            config.spark_whir_params.as_ref(),
        )?;
        let component_security = gpu_derive_spark_component_security(
            &config.security,
            &spark_tables.metadata(),
            &provisional_pcs,
            &provisional_spark,
            num_outer_rounds,
            num_inner_rounds,
        )?;
        let pcs_config = WhirPcsConfig {
            security: component_security,
            ..provisional_pcs
        };
        let spark_pcs_configs = gpu_spark_pcs_configs_for_tables(
            &pcs_config,
            &spark_tables,
            config.spark_whir_params.as_ref(),
        )?;
        let relation_digest = canonical_r1cs_relation_digest(
            &shape_canonical,
            shape.num_cons,
            shape.num_vars,
            shape.num_io,
        )
        .map_err(|e| format!("canonical_r1cs_relation_digest: {e:?}"))?;
        let domain_separator = DomainSeparator {
            protocol_id: NO_ZK_PROTOCOL_ID.to_vec(),
            matrix_closing: MatrixClosingMode::Spark,
            num_cons: shape_canonical.num_cons,
            num_vars: shape_canonical.num_vars,
            num_io: shape_canonical.num_io,
            relation_digest,
            security_level_bits: config.security.security_level_bits,
            merkle_security_bits: config.security.merkle_security_bits,
            soundness_assumption: config.security.soundness_assumption,
            whir_params: config.whir_params.clone(),
            spark_whir_params: config.spark_whir_params.clone(),
        };

        let witness_whir_cfg = build_plain_whir_config(&pcs_config)?;
        let fixed_value_whir_cfg = build_plain_whir_config(&spark_pcs_configs.fixed_value)?;
        let fixed_audit_whir_cfg = build_plain_whir_config(&spark_pcs_configs.fixed_audit)?;
        let read_whir_cfgs = spark_pcs_configs
            .read
            .iter()
            .map(build_plain_whir_config)
            .collect::<Result<Vec<_>, _>>()?;

        let (dft, mmcs) = make_bridged_cuda_pcs_parts();
        let _ = reset_peak_vram();
        dft.reset_stats();
        mmcs.reset_stats();

        let t_commit = Instant::now();
        let fixed_value_vec = build_fixed_value_bundle(&spark_tables, &spark_pcs_configs.fixed_value)?;
        let mut setup_ch = poseidon_challenger();
        let (val_cap, val_tree) = {
            let poly = Poly::new(fixed_value_vec.clone());
            commit_base(
                VariableOrder::Prefix,
                &dft,
                &mmcs,
                &mut setup_ch,
                &poly,
                spark_pcs_configs.fixed_value.whir.first_folding_factor(),
                spark_pcs_configs.fixed_value.whir.starting_log_inv_rate,
            )
        };

        let audit_embedded = spark_fixed_audit_is_embedded(
            spark_tables.value_domain_size,
            spark_tables.row_memory_size,
            spark_tables.col_memory_size,
        );
        let (audit_cap, fixed_audit_poly, fixed_audit_tree) = if audit_embedded {
            (None, None, None)
        } else {
            let fa_vec = build_fixed_audit_bundle(&spark_tables, &spark_pcs_configs.fixed_audit)?;
            let (cap, tree) = {
                let poly = Poly::new(fa_vec.clone());
                commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut setup_ch,
                    &poly,
                    spark_pcs_configs.fixed_audit.whir.first_folding_factor(),
                    spark_pcs_configs.fixed_audit.whir.starting_log_inv_rate,
                )
            };
            (Some(cap), Some(Arc::new(fa_vec)), Some(tree))
        };
        let fixed_gpu_commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let spark_fixed_commitments = SparkFixedCommitments {
            value: val_cap,
            audit: audit_cap,
        };
        let spark_table_metadata = spark_tables.metadata();

        let wire_vk = WireVerifyingKey {
            matrix_closing: MatrixClosingMode::Spark,
            shape_canonical: shape_canonical.clone(),
            num_cons_unpadded: shape.num_cons,
            num_vars_unpadded: shape.num_vars,
            num_io: shape.num_io,
            security: config.security,
            whir_params: config.whir_params.clone(),
            pcs_config: pcs_config.clone(),
            spark_fixed_commitments: Some(spark_fixed_commitments.clone()),
            spark_pcs_configs: Some(spark_pcs_configs.clone()),
            spark_table_metadata: Some(spark_table_metadata),
            domain_separator: domain_separator.clone(),
            observer: Some(NoopObserver),
            marker: PhantomData,
        };
        let vk_bytes = bincode::serialize(&wire_vk)
            .map_err(|e| format!("bincode serialize WireVerifyingKey failed: {e}"))?;
        let vk: PoseidonVerifyingKey<EF> = bincode::deserialize(&vk_bytes)
            .map_err(|e| format!("bincode deserialize PoseidonVerifyingKey failed: {e}"))?;

        let d_st = dft.snapshot_stats();
        let m_st = mmcs.snapshot_stats();
        let vram = query_vram_stats().unwrap_or_default();

        let telemetry = GpuSparkHydrationTelemetry {
            spark_tables_ms,
            fixed_gpu_commit_ms,
            gpu_kernel_ms: d_st.total_kernel_ms + m_st.total_kernel_ms,
            gpu_h2d_ms: d_st.total_h2d_ms + m_st.total_h2d_ms,
            gpu_d2h_ms: d_st.total_d2h_ms + m_st.total_d2h_ms,
            gpu_h2d_bytes: d_st.total_h2d_bytes + m_st.total_h2d_bytes,
            gpu_d2h_bytes: d_st.total_d2h_bytes + m_st.total_d2h_bytes,
            resident_handoff_hits: m_st.resident_handoff_hits,
            peak_vram_bytes: vram.peak_pool_bytes,
            vk_fixed_commitments_matched: true,
        };

        let pk = Self {
            shape_canonical,
            num_vars_unpadded: shape.num_vars,
            num_io: shape.num_io,
            pcs_config,
            spark_pcs_configs,
            domain_separator,
            spark_tables,
            expected_fixed_commitments: spark_fixed_commitments,
            witness_whir_cfg,
            fixed_value_whir_cfg,
            fixed_audit_whir_cfg,
            read_whir_cfgs,
            fixed_value_poly: Arc::new(fixed_value_vec),
            fixed_value_tree: val_tree,
            fixed_audit_poly,
            fixed_audit_tree,
            dft,
            mmcs,
        };
        Ok((pk, vk, telemetry))
    }

    /// Hydrate a GPU SPARK proving key directly from an independently authenticated
    /// `spartan_whir::PoseidonVerifyingKey<EF>`, committing the fixed SPARK tables on RTX 5080
    /// and cryptographically asserting bit-exact commitment equality against the CPU VK!
    pub fn from_authenticated_vk(
        vk: &PoseidonVerifyingKey<EF>,
    ) -> Result<(Self, GpuSparkHydrationTelemetry), String> {
        if vk.matrix_closing() != MatrixClosingMode::Spark {
            return Err("GpuSparkProvingKey requires MatrixClosingMode::Spark".to_owned());
        }
        let spark_pcs_configs = vk
            .spark_pcs_configs()
            .cloned()
            .ok_or("VK missing spark_pcs_configs")?;
        let expected_fixed = vk
            .spark_fixed_commitments()
            .cloned()
            .ok_or("VK missing spark_fixed_commitments")?;
        let shape_canonical = vk.shape_canonical().clone();
        let pcs_config = vk.pcs_config().clone();
        let domain_separator = vk.domain_separator().clone();

        let t_tbl = Instant::now();
        let spark_tables = preprocess_spark_tables(&shape_canonical)
            .map_err(|e| format!("preprocess_spark_tables failed: {e:?}"))?;
        let spark_tables_ms = t_tbl.elapsed().as_secs_f64() * 1000.0;

        let witness_whir_cfg = build_plain_whir_config(&pcs_config)?;
        let fixed_value_whir_cfg = build_plain_whir_config(&spark_pcs_configs.fixed_value)?;
        let fixed_audit_whir_cfg = build_plain_whir_config(&spark_pcs_configs.fixed_audit)?;
        let read_whir_cfgs = spark_pcs_configs
            .read
            .iter()
            .map(build_plain_whir_config)
            .collect::<Result<Vec<_>, _>>()?;

        let (dft, mmcs) = make_bridged_cuda_pcs_parts();
        let _ = reset_peak_vram();
        dft.reset_stats();
        mmcs.reset_stats();

        let t_commit = Instant::now();
        let fixed_value_vec = build_fixed_value_bundle(&spark_tables, &spark_pcs_configs.fixed_value)?;
        let mut setup_ch = poseidon_challenger();
        let (val_cap, val_tree) = {
            let poly = Poly::new(fixed_value_vec.clone());
            commit_base(
                VariableOrder::Prefix,
                &dft,
                &mmcs,
                &mut setup_ch,
                &poly,
                spark_pcs_configs.fixed_value.whir.first_folding_factor(),
                spark_pcs_configs.fixed_value.whir.starting_log_inv_rate,
            )
        };
        if val_cap.roots() != expected_fixed.value.roots() {
            return Err("GPU fixed_value Merkle root mismatch vs authenticated CPU VK!".to_owned());
        }

        let audit_embedded = spark_fixed_audit_is_embedded(
            spark_tables.value_domain_size,
            spark_tables.row_memory_size,
            spark_tables.col_memory_size,
        );
        let (fixed_audit_poly, fixed_audit_tree) = if audit_embedded {
            if expected_fixed.audit.is_some() {
                return Err("VK unexpectedly has separate fixed_audit commitment".to_owned());
            }
            (None, None)
        } else {
            let audit_vec = build_fixed_audit_bundle(&spark_tables, &spark_pcs_configs.fixed_audit)?;
            let (aud_cap, aud_tree) = {
                let poly = Poly::new(audit_vec.clone());
                commit_base(
                    VariableOrder::Prefix,
                    &dft,
                    &mmcs,
                    &mut setup_ch,
                    &poly,
                    spark_pcs_configs.fixed_audit.whir.first_folding_factor(),
                    spark_pcs_configs.fixed_audit.whir.starting_log_inv_rate,
                )
            };
            let exp_aud = expected_fixed
                .audit
                .as_ref()
                .ok_or("VK missing expected fixed_audit commitment")?;
            if aud_cap.roots() != exp_aud.roots() {
                return Err("GPU fixed_audit Merkle root mismatch vs authenticated CPU VK!".to_owned());
            }
            (Some(Arc::new(audit_vec)), Some(aud_tree))
        };
        let fixed_gpu_commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let d_st = dft.snapshot_stats();
        let m_st = mmcs.snapshot_stats();
        let vram = query_vram_stats().unwrap_or_default();

        let telemetry = GpuSparkHydrationTelemetry {
            spark_tables_ms,
            fixed_gpu_commit_ms,
            gpu_kernel_ms: d_st.total_kernel_ms + m_st.total_kernel_ms,
            gpu_h2d_ms: d_st.total_h2d_ms + m_st.total_h2d_ms,
            gpu_d2h_ms: d_st.total_d2h_ms + m_st.total_d2h_ms,
            gpu_h2d_bytes: d_st.total_h2d_bytes + m_st.total_h2d_bytes,
            gpu_d2h_bytes: d_st.total_d2h_bytes + m_st.total_d2h_bytes,
            resident_handoff_hits: m_st.resident_handoff_hits,
            peak_vram_bytes: vram.peak_pool_bytes,
            vk_fixed_commitments_matched: true,
        };

        Ok((
            Self {
                shape_canonical,
                num_vars_unpadded: vk.num_vars_unpadded(),
                num_io: vk.num_io(),
                pcs_config,
                spark_pcs_configs,
                domain_separator,
                spark_tables,
                expected_fixed_commitments: expected_fixed,
                witness_whir_cfg,
                fixed_value_whir_cfg,
                fixed_audit_whir_cfg,
                read_whir_cfgs,
                fixed_value_poly: Arc::new(fixed_value_vec),
                fixed_value_tree: val_tree,
                fixed_audit_poly,
                fixed_audit_tree,
                dft,
                mmcs,
            },
            telemetry,
        ))
    }

    /// Generate a wire-compatible `spartan_whir::PoseidonProof<EF>` using RTX 5080 CUDA
    /// acceleration for all 5 SPARK WHIR commitments/openings and batched MLE evaluations.
    pub fn prove(
        &self,
        witness: R1csWitness<KB>,
        public_inputs: Vec<KB>,
    ) -> Result<(PoseidonProof<EF>, GpuSparkProveTelemetry), String> {
        if public_inputs.len() != self.num_io {
            return Err(format!(
                "public_inputs len {} != expected {}",
                public_inputs.len(),
                self.num_io
            ));
        }
        if witness.w.len() != self.num_vars_unpadded {
            return Err(format!(
                "witness len {} != expected {}",
                witness.w.len(),
                self.num_vars_unpadded
            ));
        }

        self.dft.reset_stats();
        self.mmcs.reset_stats();
        let _ = reset_peak_vram();
        let mut mle_stats = MleEvalAccumulator::default();
        let grind_stats = Arc::new(Mutex::new(GrindAccumulator::default()));
        let mut phases = GpuSparkPhaseTimingsMs::default();

        // 1. Observe Spartan context + pad witness (traced so step 7 replays bit-exact into GPU-grinding RawDuplex!)
        let t0 = Instant::now();
        let mut challenger = poseidon_challenger().with_trace();
        for byte in self.domain_separator.to_bytes() {
            challenger.observe(KB::from_u8(byte));
        }
        for &input in &public_inputs {
            challenger.observe(input);
        }
        let mut witness_padded = witness.w;
        witness_padded.resize(self.shape_canonical.num_vars, KB::ZERO);
        let witness_arc = Arc::new(witness_padded.clone());
        phases.observe_and_pad = t0.elapsed().as_secs_f64() * 1000.0;

        // 2. Witness WHIR commit (GPU) + initial OOD sampling
        let t0 = Instant::now();
        let witness_pcs = GpuPlainWhirProver::new(
            self.witness_whir_cfg.clone(),
            self.dft.clone(),
            self.mmcs.clone(),
        );
        observe_plain_domain_separator(&witness_pcs, &mut challenger);
        let (witness_commitment, witness_tree) = {
            let poly = Poly::new(witness_padded.clone());
            commit_base(
                VariableOrder::Prefix,
                &self.dft,
                &self.mmcs,
                &mut challenger,
                &poly,
                self.pcs_config.whir.first_folding_factor(),
                self.pcs_config.whir.starting_log_inv_rate,
            )
        };
        let wit_ood_count = self.witness_whir_cfg.commitment_ood_samples;
        let mut wit_ood_answers = Vec::with_capacity(wit_ood_count);
        let mut wit_ood_pairs = Vec::with_capacity(wit_ood_count);
        for _ in 0..wit_ood_count {
            let pt = Point::expand_from_univariate(
                challenger.sample_algebra_element(),
                self.pcs_config.num_variables,
            );
            let ev = eval_base_poly_batched(witness_arc.as_slice(), std::slice::from_ref(&pt), &mut mle_stats)?[0];
            challenger.observe_algebra_element(ev);
            wit_ood_answers.push(ev);
            wit_ood_pairs.push((pt, ev));
        }
        phases.witness_commit = t0.elapsed().as_secs_f64() * 1000.0;

        // 3. R1CS multiply + outer sumcheck + bind row vars + inner sumcheck (4T CPU via unmodified spartan-whir)
        let t0 = Instant::now();
        let z_full = build_z_full(witness_padded, self.shape_canonical.num_vars, &public_inputs);
        let z_short_len = self.shape_canonical.num_vars + 1 + public_inputs.len();
        let z_short = &z_full[..z_short_len];
        let (az_f, bz_f, cz_f) = self
            .shape_canonical
            .multiply_vec_parallel(z_short)
            .map_err(|e| format!("multiply_vec_parallel failed: {e:?}"))?;

        let num_rounds_x = self.shape_canonical.num_cons.ilog2() as usize;
        let tau_point = MultilinearPoint(
            (0..num_rounds_x)
                .map(|_| challenger.sample_algebra_element::<EF>())
                .collect(),
        );
        let (outer_sumcheck, r_x, outer_claims) = prove_outer_split_eq_base_first_owned(
            &self.shape_canonical,
            az_f,
            bz_f,
            cz_f,
            &tau_point,
            &mut challenger,
        )
        .map_err(|e| format!("prove_outer failed: {e:?}"))?;

        challenger.observe_algebra_slice(&[outer_claims.0, outer_claims.1, outer_claims.2]);
        let r: EF = challenger.sample_algebra_element();
        let claim_inner_joint = outer_claims.0 + r * outer_claims.1 + r * r * outer_claims.2;

        let t_x = EqPolynomial::evals_from_point_with_base::<KB>(&r_x.0);
        let poly_abc = self
            .shape_canonical
            .bind_row_vars_joint::<EF>(&t_x, r)
            .map_err(|e| format!("bind_row_vars_joint failed: {e:?}"))?;
        drop(t_x);
        let (inner_sumcheck, r_y, eval_z) = prove_inner_base_first(
            &self.shape_canonical,
            claim_inner_joint,
            &poly_abc,
            &z_full,
            &mut challenger,
        )
        .map_err(|e| format!("prove_inner failed: {e:?}"))?;
        drop(z_full);
        phases.r1cs_outer_inner = t0.elapsed().as_secs_f64() * 1000.0;

        // 4. Prepare SPARK fixed commitments OOD sampling (GPU batched Split-Eq)
        let t0 = Instant::now();
        let fixed_value_pcs = GpuPlainWhirProver::new(
            self.fixed_value_whir_cfg.clone(),
            self.dft.clone(),
            self.mmcs.clone(),
        );
        observe_plain_domain_separator(&fixed_value_pcs, &mut challenger);
        challenger.observe(self.expected_fixed_commitments.value.clone());
        let fv_ood_count = self.fixed_value_whir_cfg.commitment_ood_samples;
        let mut fv_ood_answers = Vec::with_capacity(fv_ood_count);
        let mut fv_ood_pairs = Vec::with_capacity(fv_ood_count);
        for _ in 0..fv_ood_count {
            let pt = Point::expand_from_univariate(
                challenger.sample_algebra_element(),
                self.spark_pcs_configs.fixed_value.num_variables,
            );
            let ev = eval_base_poly_batched(self.fixed_value_poly.as_slice(), std::slice::from_ref(&pt), &mut mle_stats)?[0];
            challenger.observe_algebra_element(ev);
            fv_ood_answers.push(ev);
            fv_ood_pairs.push((pt, ev));
        }

        let audit_embedded = spark_fixed_audit_is_embedded(
            self.spark_tables.value_domain_size,
            self.spark_tables.row_memory_size,
            self.spark_tables.col_memory_size,
        );
        let mut fa_ood_answers = Vec::new();
        let mut fa_ood_pairs = Vec::new();
        if !audit_embedded {
            let fixed_audit_pcs = GpuPlainWhirProver::new(
                self.fixed_audit_whir_cfg.clone(),
                self.dft.clone(),
                self.mmcs.clone(),
            );
            observe_plain_domain_separator(&fixed_audit_pcs, &mut challenger);
            challenger.observe(
                self.expected_fixed_commitments
                    .audit
                    .clone()
                    .ok_or("missing fixed_audit commitment")?,
            );
            let fa_poly = self
                .fixed_audit_poly
                .as_ref()
                .ok_or("missing fixed_audit_poly")?;
            let fa_ood_count = self.fixed_audit_whir_cfg.commitment_ood_samples;
            fa_ood_answers.reserve(fa_ood_count);
            fa_ood_pairs.reserve(fa_ood_count);
            for _ in 0..fa_ood_count {
                let pt = Point::expand_from_univariate(
                    challenger.sample_algebra_element(),
                    self.spark_pcs_configs.fixed_audit.num_variables,
                );
                let ev = eval_base_poly_batched(fa_poly.as_slice(), std::slice::from_ref(&pt), &mut mle_stats)?[0];
                challenger.observe_algebra_element(ev);
                fa_ood_answers.push(ev);
                fa_ood_pairs.push((pt, ev));
            }
        }
        phases.fixed_ood_prep = t0.elapsed().as_secs_f64() * 1000.0;

        // 5. Compute SPARK read tables + Commit read groups on GPU!
        let t0 = Instant::now();
        let read_tables = compute_spark_read_tables(&self.spark_tables, &r_x, &r_y)
            .map_err(|e| format!("compute_spark_read_tables failed: {e:?}"))?;
        phases.read_tables_compute = t0.elapsed().as_secs_f64() * 1000.0;

        let t0 = Instant::now();
        let coord_columns = extension_read_tables_to_base_columns(&read_tables.erow, &read_tables.ecol);
        let read_domain_size = read_tables.erow.len();
        let groups = read_coord_groups();
        let mut read_commitments: Vec<MerkleCap<KB, [KB; 8]>> = Vec::with_capacity(groups.len());
        let mut read_prover_datas: Vec<GpuReadProverData> = Vec::with_capacity(groups.len());

        for ((cfg, whir_cfg), group) in self
            .spark_pcs_configs
            .read
            .iter()
            .zip(&self.read_whir_cfgs)
            .zip(&groups)
        {
            let start = group.column_start * read_domain_size;
            let end = (group.column_start + group.column_count) * read_domain_size;
            let cols = coord_columns[start..end].to_vec();
            let table = Table::new(RowMajorMatrix::new(cols, read_domain_size));
            let pcs = GpuSparkReadCommitProver::new(
                rebind_whir_config(whir_cfg),
                self.dft.clone(),
                self.mmcs.clone(),
            );
            observe_plain_domain_separator(&pcs, &mut challenger);
            let wit = <PrefixProver<KB, EF> as Layout<KB, EF>>::new_witness(
                vec![table],
                cfg.whir.first_folding_factor(),
            );
            let (cap, pd) = <GpuSparkReadCommitProver as MultilinearPcs<EF, PoseidonChallenger>>::commit(
                &pcs,
                wit,
                &mut challenger,
            );
            read_commitments.push(cap);
            read_prover_datas.push(pd);
        }
        drop(coord_columns);
        phases.read_commit = t0.elapsed().as_secs_f64() * 1000.0;

        // 6. SPARK batched memory products (unmodified spartan-whir)
        let t0 = Instant::now();
        let (spark_products, product_claims) =
            prove_spark_batched_memory_products_with_read_tables_and_leaf_claims(
                &self.spark_tables,
                &r_x,
                &r_y,
                &read_tables,
                &mut challenger,
            )
            .map_err(|e| format!("spark batched memory products failed: {e:?}"))?;
        drop(read_tables);
        phases.spark_products = t0.elapsed().as_secs_f64() * 1000.0;

        // 7. Switch bit-exact to RTX 5080 CUDA-grinding DuplexChallenger for ALL 4 WHIR openings!
        let mut gpu_ch = GpuGrindingChallenger::from_traced(&challenger, &grind_stats);
        begin_spark_opening_branches(&mut gpu_ch);
        let mut fixed_ch = spark_opening_branch(&gpu_ch, 0);
        let mut read_ch = spark_opening_branch(&gpu_ch, 1);

        // 7a. Fixed branch (GPU batched Split-Eq + GPU WHIR open with RTX 5080 CUDA PoW grinding!)
        let t0 = Instant::now();
        let spark_fixed_openings = self.open_fixed_tables_gpu(
            audit_embedded,
            &product_claims,
            fv_ood_answers,
            fv_ood_pairs,
            fa_ood_answers,
            fa_ood_pairs,
            &mut fixed_ch,
            &mut mle_stats,
        )?;
        let fixed_seal = seal_spark_opening_branch(&mut fixed_ch);
        phases.spark_fixed_open = t0.elapsed().as_secs_f64() * 1000.0;

        // 7b. Read branch (GPU WHIR open_at for both groups with RTX 5080 CUDA PoW grinding!)
        let t0 = Instant::now();
        let spark_read_openings = self.open_read_tables_gpu(
            &groups,
            read_prover_datas,
            read_commitments,
            &product_claims,
            &mut read_ch,
        )?;
        let read_seal = seal_spark_opening_branch(&mut read_ch);
        merge_spark_opening_branches(&mut gpu_ch, fixed_seal, read_seal);
        phases.spark_read_open = t0.elapsed().as_secs_f64() * 1000.0;

        // 8. Witness WHIR opening (GPU + RTX 5080 CUDA PoW grinding!)
        let t0 = Instant::now();
        let eval_x =
            evaluate_public_half(self.shape_canonical.num_vars, &public_inputs, &r_y.0[1..])?;
        let witness_eval = recover_witness_eval(r_y.0[0], eval_z, eval_x)?;
        let wit_user_claims = vec![(Point::new(r_y.0[1..].to_vec()), witness_eval)];
        observe_statement_point_claims(&wit_user_claims, &mut gpu_ch);
        let mut all_wit_claims = wit_user_claims;
        all_wit_claims.extend(wit_ood_pairs);
        let wit_layout = GpuSpartanEqLayout {
            polynomial: witness_arc,
            claims: all_wit_claims,
            folding: self.pcs_config.whir.first_folding_factor(),
            num_variables: self.pcs_config.num_variables,
        };
        let pcs_proof = witness_pcs.prove(wit_ood_answers, &mut gpu_ch, wit_layout, witness_tree);
        phases.witness_open = t0.elapsed().as_secs_f64() * 1000.0;

        // 9. Zero-fork wire conversion into standard `spartan_whir::PoseidonProof<EF>`
        let t0 = Instant::now();
        let wire = WireSparkSpartanProof {
            outer_sumcheck,
            outer_claims,
            inner_sumcheck,
            witness_eval,
            spark_products,
            spark_fixed_openings,
            spark_read_openings,
            pcs_proof,
        };
        let wire_bytes = bincode::serialize(&wire)
            .map_err(|e| format!("bincode serialize WireSparkSpartanProof failed: {e}"))?;
        let spark_proof: PoseidonSparkSpartanProof<EF> = bincode::deserialize(&wire_bytes)
            .map_err(|e| format!("bincode deserialize PoseidonSparkSpartanProof failed: {e}"))?;
        let proof = PoseidonProof {
            instance: R1csInstance {
                public_inputs,
                witness_commitment,
            },
            proof: PoseidonProofKind::Spark(spark_proof),
        };
        phases.wire_convert = t0.elapsed().as_secs_f64() * 1000.0;

        let d_st = self.dft.snapshot_stats();
        let m_st = self.mmcs.snapshot_stats();
        let g_st = grind_stats.lock().unwrap().clone();
        let vram = query_vram_stats().unwrap_or_default();

        let telemetry = GpuSparkProveTelemetry {
            backend: "cuda-rtx5080-sm120-zero-fork".to_owned(),
            vram_cap_bytes: vram.cap_bytes,
            peak_vram_bytes: vram.peak_pool_bytes,
            gpu_dft_calls: d_st.calls,
            gpu_mmcs_calls: m_st.calls,
            gpu_mle_eval_calls: mle_stats.calls,
            gpu_grind_calls: g_st.calls,
            gpu_grind_kernel_ms: g_st.kernel_ms,
            cpu_fallback_dft_calls: d_st.cpu_fallback_calls,
            resident_handoff_hits: m_st.resident_handoff_hits,
            gpu_kernel_ms: d_st.total_kernel_ms + m_st.total_kernel_ms + mle_stats.kernel_ms + g_st.kernel_ms,
            gpu_h2d_ms: d_st.total_h2d_ms + m_st.total_h2d_ms + mle_stats.h2d_ms + g_st.h2d_ms,
            gpu_d2h_ms: d_st.total_d2h_ms + m_st.total_d2h_ms + mle_stats.d2h_ms + g_st.d2h_ms,
            gpu_h2d_bytes: d_st.total_h2d_bytes + m_st.total_h2d_bytes + mle_stats.h2d_bytes + g_st.h2d_bytes,
            gpu_d2h_bytes: d_st.total_d2h_bytes + m_st.total_d2h_bytes + mle_stats.d2h_bytes + g_st.d2h_bytes,
            phase_timings_ms: phases,
        };

        Ok((proof, telemetry))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_fixed_tables_gpu(
        &self,
        audit_embedded: bool,
        product_claims: &SparkBatchedMemoryProductsLeafClaims<EF>,
        fv_ood_answers: Vec<EF>,
        fv_ood_pairs: Vec<(Point<EF>, EF)>,
        fa_ood_answers: Vec<EF>,
        fa_ood_pairs: Vec<(Point<EF>, EF)>,
        challenger: &mut GpuGrindingChallenger,
        mle_stats: &mut MleEvalAccumulator,
    ) -> Result<WireSparkFixedOpeningProof, String> {
        let (dot_low, dot_high) = dotproduct_full_domain_points(&product_claims.ops);
        let col_bits = fixed_value_column_bits();
        let prod_pt = &product_claims.ops.product_point;

        let mut fv_points = vec![
            rectangular_point(0, col_bits, prod_pt),  // row_addr
            rectangular_point(1, col_bits, prod_pt),  // col_addr
            rectangular_point(2, col_bits, &dot_low), // val_a_low
            rectangular_point(2, col_bits, &dot_high),// val_a_high
            rectangular_point(3, col_bits, &dot_low), // val_b_low
            rectangular_point(3, col_bits, &dot_high),// val_b_high
            rectangular_point(4, col_bits, &dot_low), // val_c_low
            rectangular_point(4, col_bits, &dot_high),// val_c_high
            rectangular_point(5, col_bits, prod_pt),  // row_read_ts
            rectangular_point(6, col_bits, prod_pt),  // col_read_ts
        ];

        if audit_embedded {
            let value_bits = self.spark_pcs_configs.fixed_value.num_variables - col_bits;
            let memory_bits = product_claims.mem.product_point.0.len();
            let prefix_len = value_bits - (memory_bits + 1);
            let row_mem_pt = low_block_memory_point(
                &product_claims.mem.product_point,
                self.spark_tables.row_memory_size,
                memory_bits,
            );
            let col_mem_pt = low_block_memory_point(
                &product_claims.mem.product_point,
                self.spark_tables.col_memory_size,
                memory_bits,
            );
            let make_emb = |axis: EF, mem_pt: &MultilinearPoint<EF>| {
                let mut base = vec![EF::ZERO; prefix_len];
                base.push(axis);
                base.extend_from_slice(&mem_pt.0);
                rectangular_point(7, col_bits, &MultilinearPoint(base))
            };
            fv_points.push(make_emb(EF::ZERO, &row_mem_pt));
            fv_points.push(make_emb(EF::ONE, &col_mem_pt));
        }

        // Single batched RTX 5080 Split-Eq call for ALL 10 (or 12) fixed_value claims!
        let fv_evals =
            eval_base_poly_batched(self.fixed_value_poly.as_slice(), &fv_points, mle_stats)?;
        let expected_weights = [
            fv_evals[2], fv_evals[3], fv_evals[4], fv_evals[5], fv_evals[6], fv_evals[7],
        ];
        if product_claims.ops.dotproduct_weight_evals.as_slice() != expected_weights {
            return Err("SPARK dotproduct_weight_evals mismatch in GPU fixed_value opening".to_owned());
        }

        let user_claims: Vec<(Point<EF>, EF)> =
            fv_points.into_iter().zip(fv_evals.iter().copied()).collect();
        observe_statement_point_claims(&user_claims, challenger);
        let mut all_fv_claims = user_claims;
        all_fv_claims.extend(fv_ood_pairs);

        let fv_pcs = GpuPlainWhirProver::new(
            self.fixed_value_whir_cfg.clone(),
            self.dft.clone(),
            self.mmcs.clone(),
        );
        let fv_layout = GpuSpartanEqLayout {
            polynomial: Arc::clone(&self.fixed_value_poly),
            claims: all_fv_claims,
            folding: self.spark_pcs_configs.fixed_value.whir.first_folding_factor(),
            num_variables: self.spark_pcs_configs.fixed_value.num_variables,
        };
        let value_proof = fv_pcs.prove(
            fv_ood_answers,
            challenger,
            fv_layout,
            Arc::clone(&self.fixed_value_tree),
        );

        let (row_audit_ts, col_audit_ts, audit_proof) = if audit_embedded {
            (fv_evals[10], fv_evals[11], None)
        } else {
            let fa_poly = self
                .fixed_audit_poly
                .as_ref()
                .ok_or("missing fixed_audit_poly")?;
            let fa_tree = self
                .fixed_audit_tree
                .as_ref()
                .ok_or("missing fixed_audit_tree")?;
            let aud_col_bits = fixed_audit_column_bits();
            let aud_mem_bits = self.spark_pcs_configs.fixed_audit.num_variables - aud_col_bits;
            let row_pt = low_block_memory_point(
                &product_claims.mem.product_point,
                self.spark_tables.row_memory_size,
                aud_mem_bits,
            );
            let col_pt = low_block_memory_point(
                &product_claims.mem.product_point,
                self.spark_tables.col_memory_size,
                aud_mem_bits,
            );
            let fa_points = vec![
                rectangular_point(0, aud_col_bits, &row_pt),
                rectangular_point(1, aud_col_bits, &col_pt),
            ];
            let fa_evals = eval_base_poly_batched(fa_poly.as_slice(), &fa_points, mle_stats)?;
            let aud_user_claims: Vec<(Point<EF>, EF)> =
                fa_points.into_iter().zip(fa_evals.iter().copied()).collect();
            observe_statement_point_claims(&aud_user_claims, challenger);
            let mut all_fa_claims = aud_user_claims;
            all_fa_claims.extend(fa_ood_pairs);

            let fa_pcs = GpuPlainWhirProver::new(
                self.fixed_audit_whir_cfg.clone(),
                self.dft.clone(),
                self.mmcs.clone(),
            );
            let fa_layout = GpuSpartanEqLayout {
                polynomial: Arc::clone(fa_poly),
                claims: all_fa_claims,
                folding: self.spark_pcs_configs.fixed_audit.whir.first_folding_factor(),
                num_variables: self.spark_pcs_configs.fixed_audit.num_variables,
            };
            let aud_proof = fa_pcs.prove(fa_ood_answers, challenger, fa_layout, Arc::clone(fa_tree));
            (fa_evals[0], fa_evals[1], Some(aud_proof))
        };

        Ok(WireSparkFixedOpeningProof {
            value_num_variables: self.spark_pcs_configs.fixed_value.num_variables,
            value_column_bits: fixed_value_column_bits(),
            audit_num_variables: self.spark_pcs_configs.fixed_audit.num_variables,
            audit_column_bits: fixed_audit_column_bits(),
            value_commitment: self.expected_fixed_commitments.value.clone(),
            audit_commitment: self.expected_fixed_commitments.audit.clone(),
            evals: SparkFixedTableOpeningEvals {
                val_a_low: fv_evals[2],
                val_a_high: fv_evals[3],
                val_b_low: fv_evals[4],
                val_b_high: fv_evals[5],
                val_c_low: fv_evals[6],
                val_c_high: fv_evals[7],
                row_addr: fv_evals[0],
                col_addr: fv_evals[1],
                row_read_ts: fv_evals[8],
                col_read_ts: fv_evals[9],
                row_audit_ts,
                col_audit_ts,
            },
            value_proof,
            audit_proof,
            marker: PhantomData,
        })
    }

    fn open_read_tables_gpu(
        &self,
        groups: &[ReadCoordGroup],
        prover_datas: Vec<GpuReadProverData>,
        commitments: Vec<PoseidonCommitment>,
        product_claims: &SparkBatchedMemoryProductsLeafClaims<EF>,
        challenger: &mut GpuGrindingChallenger,
    ) -> Result<WireSparkReadOpeningProof, String> {
        let (low, high) = dotproduct_full_domain_points(&product_claims.ops);
        let ops = product_claims.ops.product_point.clone();
        let logical_points = [
            low.clone(),
            high.clone(),
            ops.clone(),
            low,
            high,
            ops,
        ];

        let mut out_groups = Vec::with_capacity(groups.len());
        for ((((cfg, whir_cfg), &group), pd), commitment) in self
            .spark_pcs_configs
            .read
            .iter()
            .zip(&self.read_whir_cfgs)
            .zip(groups)
            .zip(prover_datas)
            .zip(commitments)
        {
            let reqs = read_group_opening_requests(group);
            let local_nvars = cfg.num_variables - log2_strict_usize(group.column_count);
            let protocol = OpeningProtocol::new(vec![TableSpec::new(
                TableShape::new(local_nvars, group.column_count),
                reqs.iter()
                    .map(|r| OpeningBatch::new(r.columns.clone(), Vec::new()))
                    .collect(),
            )]);
            let points: Vec<Point<EF>> = reqs
                .iter()
                .map(|r| Point::new(logical_points[r.logical_opening].0.clone()))
                .collect();
            let pcs = GpuSparkReadWhirProver::new(
                whir_cfg.clone(),
                self.dft.clone(),
                self.mmcs.clone(),
            );
            let proof = <GpuSparkReadWhirProver as PrescribedPointPcs<EF, GpuGrindingChallenger>>::open_at(
                &pcs,
                pd,
                &protocol,
                &points,
                challenger,
            );
            let evals: Vec<Vec<EF>> = proof
                .evals
                .iter()
                .map(|b| {
                    if !b.next().is_empty() {
                        return Err("unexpected next-row eval in SPARK read opening".to_owned());
                    }
                    Ok(b.current().to_vec())
                })
                .collect::<Result<Vec<_>, _>>()?;
            out_groups.push(WireSparkReadGroupOpeningProof {
                num_variables: cfg.num_variables,
                column_start: group.column_start,
                column_count: group.column_count,
                commitment,
                evals,
                proof: proof.whir,
                marker: PhantomData,
            });
        }

        Ok(WireSparkReadOpeningProof { groups: out_groups })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spartan_whir::{
        PoseidonSpartanProtocol, SecurityConfig, SoundnessAssumption, SparseMatEntry, SparseMatrix,
        SpartanSnarkConfig, WhirFoldingSchedule, WhirParams, validate_satisfaction,
    };

    #[test]
    fn gpu_spark_prover_verified_by_unmodified_cpu_verifier() {
        // Construct a non-trivial R1CS circuit (1024 constraints, 1024 vars, 2 public inputs)
        let n = 1024usize;
        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut c = Vec::new();
        let mut w = vec![KB::ZERO; n];
        let public = vec![KB::from_u32(7), KB::from_u32(13)];
        for i in 0..n {
            let x = KB::from_u32((i as u32) + 3);
            let y = KB::from_u32((i as u32) * 5 + 11);
            if i < n / 2 {
                let z = x * y;
                w[i] = x;
                w[i + n / 2] = z;
                a.push(SparseMatEntry { row: i, col: i, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n, val: y }); // constant col = n (val=1)
                c.push(SparseMatEntry { row: i, col: i + n / 2, val: KB::ONE });
            } else {
                // Bind public[0] (col n+1) and public[1] (col n+2): (pub[0]) * (pub[1]) = 91 * 1
                a.push(SparseMatEntry { row: i, col: n + 1, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n + 2, val: KB::ONE });
                c.push(SparseMatEntry { row: i, col: n, val: KB::from_u32(91) });
            }
        }
        let cols = n + 1 + 2;
        let shape = R1csShape {
            num_cons: n,
            num_vars: n,
            num_io: 2,
            a: SparseMatrix { num_rows: n, num_cols: cols, entries: a },
            b: SparseMatrix { num_rows: n, num_cols: cols, entries: b },
            c: SparseMatrix { num_rows: n, num_cols: cols, entries: c },
        };
        let witness = R1csWitness { w };
        validate_satisfaction(&shape, &witness, &public).expect("R1CS must satisfy");

        let cfg = SpartanSnarkConfig {
            matrix_closing: MatrixClosingMode::Spark,
            security: SecurityConfig {
                security_level_bits: 116,
                merkle_security_bits: 116,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: WhirParams {
                starting_log_inv_rate: 1,
                folding_factor: 4,
                folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
                    first: 6,
                    rest: 4,
                }),
                pow_bits: 16,
                round_log_inv_rates: Vec::new(),
                rs_domain_initial_reduction_factor: 1,
            },
            spark_whir_params: None,
        };

        // 1. Canonical CPU setup -> produces authoritative PoseidonVerifyingKey
        let (_cpu_pk, mut cpu_vk) =
            PoseidonSpartanProtocol::<EF>::setup_with_config(&shape, &cfg).expect("CPU setup");
        cpu_vk.authenticate().expect("VK authenticate");

        // 2. Hydrate GpuSparkProvingKey directly from authenticated CPU VK (asserts bit-exact fixed caps!)
        let (gpu_pk, hyd) = GpuSparkProvingKey::from_authenticated_vk(&cpu_vk)
            .expect("GPU hydration must match authenticated CPU VK");
        assert!(hyd.vk_fixed_commitments_matched);

        // 3. Prove on RTX 5080 GPU!
        let (gpu_proof, tel) = gpu_pk
            .prove(witness, public.clone())
            .expect("GPU SPARK prove must succeed");
        println!(
            "GPU SPARK test passed: dft_calls={} mmcs_calls={} grind_calls={} grind_ms={:.2} hits={} kernel_ms={:.2} h2d_ms={:.2} d2h_ms={:.2}",
            tel.gpu_dft_calls,
            tel.gpu_mmcs_calls,
            tel.gpu_grind_calls,
            tel.gpu_grind_kernel_ms,
            tel.resident_handoff_hits,
            tel.gpu_kernel_ms,
            tel.gpu_h2d_ms,
            tel.gpu_d2h_ms
        );
        assert!(tel.gpu_grind_calls > 0, "expected RTX 5080 GPU PoW grinder calls during SPARK prove");

        // 4. Independently verify with UNMODIFIED PINNED CPU PoseidonVerifyingKey!
        cpu_vk
            .verify(&public, &gpu_proof)
            .expect("Unmodified pinned CPU verifier MUST accept GPU SPARK proof!");

        // 5. Negative check: mutated public input MUST be rejected!
        let mut bad_pub = public;
        bad_pub[0] += KB::ONE;
        assert!(
            cpu_vk.verify(&bad_pub, &gpu_proof).is_err(),
            "CPU verifier MUST reject mutated public input on GPU SPARK proof!"
        );
    }

    #[test]
    fn gpu_grinding_challenger_matches_cpu_across_input_positions_and_24bit_pow() {
        for input_pos in [0usize, 1, 3, 7] {
            let mut traced = poseidon_challenger().with_trace();
            for j in 0..(8 + input_pos) {
                traced.observe(KB::from_u32(1000 + j as u32 * 37));
            }
            let mut cpu_ref = traced.clone();
            let stats = Arc::new(Mutex::new(GrindAccumulator::default()));
            let mut gpu = GpuGrindingChallenger::from_traced(&traced, &stats);
            assert_eq!(gpu.inner.input_buffer.len(), input_pos);
            let bits = if input_pos == 3 { 24 } else { 16 };
            let t0 = Instant::now();
            let w = gpu.grind(bits);
            let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert!(
                cpu_ref.check_witness(bits, w),
                "CPU check_witness failed for GPU witness at input_pos={input_pos} bits={bits}"
            );
            // Verify subsequent samples match bit-exact between GPU-grinding RawDuplex & CPU TraceablePoseidonChallenger!
            let s_gpu: EF = gpu.sample();
            let s_cpu: EF = cpu_ref.sample();
            assert_eq!(s_gpu, s_cpu, "post-grind challenge stream diverged!");
            println!(
                "GPU PoW grind verified bit-exact: input_pos={input_pos} bits={bits} witness={} wall_ms={:.2}",
                w.as_canonical_u32(),
                dt_ms
            );
        }
    }

    #[test]
    fn gpu_setup_on_gpu_matches_cpu_vk_byte_for_byte() {
        let n = 1024usize;
        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut c = Vec::new();
        let mut w = vec![KB::ZERO; n];
        let public = vec![KB::from_u32(7), KB::from_u32(13)];
        for i in 0..n {
            let x = KB::from_u32((i as u32) + 3);
            let y = KB::from_u32((i as u32) * 5 + 11);
            if i < n / 2 {
                w[i] = x;
                w[i + n / 2] = x * y;
                a.push(SparseMatEntry { row: i, col: i, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n, val: y });
                c.push(SparseMatEntry { row: i, col: i + n / 2, val: KB::ONE });
            } else {
                a.push(SparseMatEntry { row: i, col: n + 1, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n + 2, val: KB::ONE });
                c.push(SparseMatEntry { row: i, col: n, val: KB::from_u32(91) });
            }
        }
        let cols = n + 3;
        let shape = R1csShape {
            num_cons: n,
            num_vars: n,
            num_io: 2,
            a: SparseMatrix { num_rows: n, num_cols: cols, entries: a },
            b: SparseMatrix { num_rows: n, num_cols: cols, entries: b },
            c: SparseMatrix { num_rows: n, num_cols: cols, entries: c },
        };
        let witness = R1csWitness { w };
        let cfg = SpartanSnarkConfig {
            matrix_closing: MatrixClosingMode::Spark,
            security: SecurityConfig {
                security_level_bits: 116,
                merkle_security_bits: 116,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: WhirParams {
                starting_log_inv_rate: 2,
                folding_factor: 4,
                folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
                pow_bits: 16,
                round_log_inv_rates: Vec::new(),
                rs_domain_initial_reduction_factor: 4,
            },
            spark_whir_params: Some(SparkWhirParams {
                fixed_value: WhirParams {
                    starting_log_inv_rate: 2,
                    folding_factor: 4,
                    folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 6, rest: 4 }),
                    pow_bits: 16,
                    round_log_inv_rates: Vec::new(),
                    rs_domain_initial_reduction_factor: 4,
                },
                fixed_audit: WhirParams {
                    starting_log_inv_rate: 2,
                    folding_factor: 4,
                    folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
                    pow_bits: 16,
                    round_log_inv_rates: Vec::new(),
                    rs_domain_initial_reduction_factor: 4,
                },
                read: WhirParams {
                    starting_log_inv_rate: 2,
                    folding_factor: 4,
                    folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 6, rest: 4 }),
                    pow_bits: 16,
                    round_log_inv_rates: Vec::new(),
                    rs_domain_initial_reduction_factor: 4,
                },
            }),
        };

        let (_cpu_pk, cpu_vk) =
            PoseidonSpartanProtocol::<EF>::setup_with_config(&shape, &cfg).expect("CPU setup");
        let (gpu_pk, mut gpu_vk, tel) =
            GpuSparkProvingKey::setup_on_gpu(&shape, &cfg).expect("GPU setup_on_gpu");
        assert!(tel.vk_fixed_commitments_matched);

        let cpu_bytes = bincode::serialize(&cpu_vk).unwrap();
        let gpu_bytes = bincode::serialize(&gpu_vk).unwrap();
        assert_eq!(gpu_bytes, cpu_bytes, "GPU-native VK MUST be byte-for-byte identical to CPU VK!");

        gpu_vk.authenticate().expect("unmodified CPU vk.authenticate() must accept GPU-built VK!");
        let (proof, _) = gpu_pk.prove(witness, public.clone()).expect("GPU prove");
        gpu_vk.verify(&public, &proof).expect("CPU verify of GPU-setup + GPU-proved proof");
    }

    #[test]
    fn gpu_spark_prover_r3_f6_4_p24_johnson_and_unique() {
        // Test larger R1CS (16384 constraints -> value_domain_size ~ 65536) with r3_f6_4_p24 JohnsonBound & UniqueDecoding!
        for n in [16384usize, 262144usize] {
        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut c = Vec::new();
        let mut w = vec![KB::ZERO; n];
        let public = vec![KB::from_u32(7), KB::from_u32(13)];
        for i in 0..n {
            let x = KB::from_u32((i as u32) + 3);
            let y = KB::from_u32((i as u32) * 5 + 11);
            if i < n / 2 {
                w[i] = x;
                w[i + n / 2] = x * y;
                a.push(SparseMatEntry { row: i, col: i, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n, val: y });
                c.push(SparseMatEntry { row: i, col: i + n / 2, val: KB::ONE });
            } else {
                a.push(SparseMatEntry { row: i, col: n + 1, val: KB::ONE });
                b.push(SparseMatEntry { row: i, col: n + 2, val: KB::ONE });
                c.push(SparseMatEntry { row: i, col: n, val: KB::from_u32(91) });
            }
        }
        let cols = n + 3;
        let shape = R1csShape {
            num_cons: n,
            num_vars: n,
            num_io: 2,
            a: SparseMatrix { num_rows: n, num_cols: cols, entries: a },
            b: SparseMatrix { num_rows: n, num_cols: cols, entries: b },
            c: SparseMatrix { num_rows: n, num_cols: cols, entries: c },
        };
        let witness = R1csWitness { w };

        for assumption in [SoundnessAssumption::JohnsonBound, SoundnessAssumption::UniqueDecoding] {
            let large_whir = WhirParams {
                pow_bits: 24,
                folding_factor: 6,
                starting_log_inv_rate: 3,
                rs_domain_initial_reduction_factor: 6,
                folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 6, rest: 4 }),
                round_log_inv_rates: vec![],
            };
            let small_whir = WhirParams {
                pow_bits: 24,
                folding_factor: 4,
                starting_log_inv_rate: 3,
                rs_domain_initial_reduction_factor: 4,
                folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
                round_log_inv_rates: vec![],
            };
            let cfg = SpartanSnarkConfig {
                matrix_closing: MatrixClosingMode::Spark,
                security: SecurityConfig {
                    security_level_bits: 116,
                    merkle_security_bits: 116,
                    soundness_assumption: assumption,
                },
                whir_params: small_whir.clone(),
                spark_whir_params: Some(SparkWhirParams {
                    fixed_value: large_whir.clone(),
                    fixed_audit: small_whir,
                    read: large_whir,
                }),
            };
            let (gpu_pk, mut gpu_vk, _) =
                GpuSparkProvingKey::setup_on_gpu(&shape, &cfg).expect("GPU setup_on_gpu");
            println!(
                "Testing r3_f6_4_p24 {:?}: wit_ood={} fv_ood={} fa_ood={} read_oods={:?}",
                assumption,
                gpu_pk.witness_whir_cfg.commitment_ood_samples,
                gpu_pk.fixed_value_whir_cfg.commitment_ood_samples,
                gpu_pk.fixed_audit_whir_cfg.commitment_ood_samples,
                gpu_pk.read_whir_cfgs.iter().map(|c| c.commitment_ood_samples).collect::<Vec<_>>()
            );
            gpu_vk.authenticate().expect("VK authenticate");
            let (proof, _) = gpu_pk.prove(witness.clone(), public.clone()).expect("GPU prove");
            match gpu_vk.verify(&public, &proof) {
                Ok(()) => println!("PASS n={} r3_f6_4_p24 {:?}!", n, assumption),
                Err(e) => panic!("FAIL n={} r3_f6_4_p24 {:?}: {:?}", n, assumption, e),
            }
        }
        }
    }
}
