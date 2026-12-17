//! Pinned Theorem-Backed Soundness Release Gate for SatsHedgeZero WHIR / BitVM.
//!
//! Evaluates the **actual** field parameters, SPARK column batching, and derived `p3-whir`
//! round schedule of any `(R1csShape, SpartanSnarkConfig)` or serialized `PoseidonVerifyingKey`,
//! and accounts **separately** for four distinct security layers:
//!
//! 1. **Interactive RS-IOP + Spartan/SPARK layer** (computationally unbounded prover under the
//!    pinned theorem's hypotheses; zero Fiat–Shamir PoW grinding credited):
//!    - `UniqueDecoding`: proved mutual correlated agreement in the unique-decoding regime
//!      ([ACFY24](https://eprint.iacr.org/2024/1586)).
//!    - `JohnsonBound`: proved mutual correlated agreement up to the Johnson bound for
//!      Reed–Solomon codes ([Bordage et al., CCC 2026](https://drops.dagstuhl.de/storage/00lipics/lipics-vol383-ccc2026/html/LIPIcs.CCC.2026.24/LIPIcs.CCC.2026.24.html))
//!      with `[BCSS25]` Theorem 1.5 proximity-gap bounds ([ePrint 2025/2055](https://eprint.iacr.org/2025/2055)).
//!    - `CapacityBound`: **unconditionally rejected** by the release gate. A counterexample to a
//!      capacity-regime proximity-gap conjecture ([Kambiré, arXiv:2604.09724](https://arxiv.org/abs/2604.09724))
//!      applies to a family of prime-field Reed–Solomon codes near capacity and invalidates
//!      capacity-regime soundness arguments (it does not by itself demonstrate a forged proof
//!      against a deployed verifier).
//! 2. **Fiat–Shamir / Random Oracle Model (ROM) + PoW grinding layer** (computationally bounded
//!    prover; interactive unbounded-prover soundness does NOT make the deployed non-interactive
//!    verifier unconditionally sound).
//! 3. **Hash Commitment / Merkle Binding layer** (8-element KoalaBear Poseidon2-16 digest:
//!    247.91 raw bits -> 123.95b single-digest classical collision ceiling, ~82.64b BHT quantum
//!    collision ceiling before multi-tree composition).
//! 4. **Deployed Non-Interactive Verifier Implementation layer** (pinned crate revisions,
//!    pure-CPU zero-CUDA verifier boundary, strict `SHZW01` framing, VK authentication, explicit
//!    non-transferability of external benchmarks such as the May EVM 100-bit Johnson-regime
//!    reference point, and explicit BitVM3/custody flags).

#![forbid(unsafe_code)]

use p3_field::{Field, TwoAdicField};
use p3_security::SecurityAssumption;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spartan_whir::{
    FINAL_SUMCHECK_MAX_VARIABLES, FullZkPoseidonEngine, MAX_SECURITY_BITS, MatrixClosingMode,
    PoseidonVerifyingKey, QuinticExtension as EF, R1csShape, SecurityConfig, SoundnessAssumption,
    SparkPcsConfigs, SparkTableMetadata, SparkTables, SpartanSnarkConfig,
    WhirFoldingSchedule, WhirParams, WhirPcsConfig,
    engine::{F, PoseidonEngine},
    preprocess_spark_tables, read_table_group_column_counts, spark_fixed_audit_is_embedded,
};

pub const SOUNDNESS_GATE_SCHEMA: &str = "shz-whir-soundness-release-gate/v1";
pub const PINNED_SPARTAN_WHIR_REV: &str = "14d6da4211eda59e65cfd0af5e2dcd89d523edc3";
pub const PINNED_PLONKY3_REV: &str = "458ef546a251ab4d9d73c453d24a414334786ca0";

/// KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`.
pub const KOALABEAR_MODULUS: u64 = 2_130_706_433;
pub const KOALABEAR_TWO_ADICITY: usize = 24;
pub const EXTENSION_DEGREE: usize = 5;
pub const POSEIDON_DIGEST_ELEMS: usize = 8;

/// Exact `log2(|F|) = log2(2^31 - 2^24 + 1) = 30.988606...`.
pub fn exact_base_field_bits() -> f64 {
    (KOALABEAR_MODULUS as f64).log2()
}

/// Exact `log2(|EF|) = 5 * log2(2^31 - 2^24 + 1) = 154.943030...` (strictly tighter than ceiling `EF::bits() = 155`).
pub fn exact_ext_field_bits() -> f64 {
    (EXTENSION_DEGREE as f64) * exact_base_field_bits()
}

/// Exact raw digest entropy `8 * log2(p) = 247.908848...` bits.
pub fn exact_digest_bits() -> f64 {
    (POSEIDON_DIGEST_ELEMS as f64) * exact_base_field_bits()
}

/// Fail-closed release gate thresholds.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SoundnessReleasePolicy {
    pub policy_name: String,
    /// Must remain `false` for production release gating (rejects conjectured CapacityBound).
    pub allow_capacity_bound: bool,
    /// Minimum purely interactive (zero-PoW, computationally unbounded prover) union-bound soundness in bits.
    pub min_interactive_union_bound_bits: f64,
    /// Minimum Fiat–Shamir ROM + PoW composed union-bound soundness in bits.
    pub min_rom_with_pow_union_bound_bits: f64,
    /// Minimum classical Poseidon2-16 Merkle binding soundness across all commitment trees in bits.
    pub min_classical_merkle_bits: f64,
    /// Minimum algebraic sumcheck/SPARK soundness over `EF` in bits.
    pub min_algebraic_bits: f64,
    /// Maximum allowed per-step PoW grinding bits.
    pub max_pow_bits: usize,
    /// Require pure-CPU zero-CUDA verifier linkage when evaluated in verifier release mode.
    pub require_pure_cpu_zero_cuda_verifier: bool,
}

impl SoundnessReleasePolicy {
    /// Production release gate policy for SatsHedgeZero off-chain WHIR proving/verification.
    ///
    /// Enforces:
    /// - Theorem-backed proximity regime ONLY (`UniqueDecoding` or `JohnsonBound`; `CapacityBound` rejected)
    /// - `>= 80` bits purely interactive union-bound soundness (zero PoW credited) so PoW cannot mask a weak IOP
    /// - `>= 100` bits ROM+PoW composed union-bound soundness across ALL batched arguments and rounds
    /// - `>= 100` bits composed classical Poseidon2-16 Merkle binding across all trees
    /// - `>= 100` bits algebraic Spartan/SPARK soundness over exact `|EF| = p^5`
    /// - `<= 24` bits per-step PoW grinding
    pub fn production_default() -> Self {
        Self {
            policy_name: "shz-whir-production-gate/v1".to_owned(),
            allow_capacity_bound: false,
            min_interactive_union_bound_bits: 80.0,
            min_rom_with_pow_union_bound_bits: 100.0,
            min_classical_merkle_bits: 100.0,
            min_algebraic_bits: 100.0,
            max_pow_bits: 24,
            require_pure_cpu_zero_cuda_verifier: true,
        }
    }

    /// Strict interactive-floor policy requiring `>= 96` bits purely interactive union-bound
    /// soundness (no PoW credited) in addition to `>= 110` bits ROM+PoW.
    pub fn strict_high_interactive_floor() -> Self {
        Self {
            policy_name: "shz-whir-strict-interactive-96b/v1".to_owned(),
            allow_capacity_bound: false,
            min_interactive_union_bound_bits: 96.0,
            min_rom_with_pow_union_bound_bits: 110.0,
            min_classical_merkle_bits: 112.0,
            min_algebraic_bits: 120.0,
            max_pow_bits: 24,
            require_pure_cpu_zero_cuda_verifier: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinnedFieldAndBuildSpec {
    pub spartan_whir_rev: String,
    pub plonky3_rev: String,
    pub base_field: String,
    pub base_field_modulus: u64,
    pub base_field_two_adicity: usize,
    pub extension_field: String,
    pub extension_degree: usize,
    pub p3_whir_ceiling_ext_bits: usize,
    pub exact_ext_field_bits: f64,
    pub matrix_closing: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegimeAudit {
    pub soundness_assumption: String,
    pub theorem_backed: bool,
    pub theorem_citation: String,
    pub threat_claim_clarification: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirRoundAudit {
    pub round_index: usize,
    pub folding_factor: usize,
    pub num_variables_after_fold: usize,
    pub pre_fold_log_inv_rate: usize,
    pub post_fold_log_inv_rate: usize,
    pub domain_size: usize,
    pub num_queries: usize,
    pub ood_samples: usize,
    pub query_pow_bits: usize,
    pub folding_pow_bits: usize,
    /// Purely interactive query soundness `-log2((1 - delta)^t)` (zero PoW credited).
    pub interactive_query_bits: f64,
    /// ROM+PoW query soundness `interactive_query_bits + query_pow_bits`.
    pub rom_query_bits: f64,
    /// Query+OOD random linear combination soundness using exact `log2(|EF|)`.
    pub interactive_combination_bits: f64,
    pub rom_combination_bits: f64,
    /// OOD sampling soundness (None for UniqueDecoding where 0 OOD samples are required).
    pub interactive_ood_bits: Option<f64>,
    /// Folding step soundness across `next_folding_factor` sequential binary folds (zero PoW).
    pub interactive_folding_union_bits: f64,
    pub rom_folding_union_bits: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhirArgumentAudit {
    pub argument_name: String,
    pub packed_columns: usize,
    pub num_variables: usize,
    pub starting_log_inv_rate: usize,
    pub initial_domain_size: usize,
    pub log_folded_domain_size: usize,
    pub rs_domain_initial_reduction_factor: usize,
    pub folding_schedule: Vec<usize>,
    pub commitment_ood_samples: usize,
    pub commitment_ood_bits: Option<f64>,
    pub starting_folding_pow_bits: usize,
    pub starting_folding_interactive_union_bits: f64,
    pub starting_folding_rom_union_bits: f64,
    pub rounds: Vec<WhirRoundAudit>,
    pub final_queries: usize,
    pub final_pow_bits: usize,
    pub final_sumcheck_rounds: usize,
    pub final_folding_pow_bits: usize,
    pub final_interactive_query_bits: f64,
    pub final_rom_query_bits: f64,
    pub final_sumcheck_bits: f64,
    pub commitment_trees_in_argument: usize,
    pub interactive_union_bound_bits: f64,
    pub rom_with_pow_union_bound_bits: f64,
    pub binding_interactive_term: String,
    pub binding_rom_term: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InteractiveLayerAudit {
    pub unbounded_prover_scope_note: String,
    pub num_cons_padded: usize,
    pub num_vars_padded: usize,
    pub outer_sumcheck_rounds: usize,
    pub inner_sumcheck_rounds: usize,
    pub spark_value_domain_size: usize,
    pub spark_row_memory_size: usize,
    pub spark_col_memory_size: usize,
    pub spark_fixed_audit_embedded: bool,
    pub whir_argument_count: usize,
    pub spartan_spark_algebraic_error_terms: usize,
    pub algebraic_soundness_bits: f64,
    pub interactive_min_step_bits: f64,
    pub interactive_union_bound_bits: f64,
    pub binding_interactive_term: String,
    pub arguments: Vec<WhirArgumentAudit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FiatShamirRomLayerAudit {
    pub heuristic_model: String,
    pub unconditionally_sound_noninteractive: bool,
    pub requested_security_bits: u32,
    pub component_target_bits: u32,
    pub whir_budget_slack_bits: u32,
    pub max_pow_bits_used: usize,
    pub total_pow_steps: usize,
    pub rom_with_pow_min_step_bits: f64,
    pub rom_with_pow_union_bound_bits: f64,
    pub binding_rom_term: String,
    pub domain_separator_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashCommitmentLayerAudit {
    pub hash_primitive: String,
    pub digest_elements: usize,
    pub raw_digest_bits: f64,
    pub commitment_binding_events: usize,
    pub merkle_budget_slack_bits: u32,
    pub single_digest_classical_collision_bits: f64,
    pub composed_classical_merkle_bits: f64,
    pub spartan_whir_three_way_merkle_ceiling_bits: u32,
    pub single_digest_quantum_bht_collision_bits: f64,
    pub composed_quantum_bht_merkle_bits: f64,
    pub meets_128bit_pq_collision_bound: bool,
    pub pq_widening_note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifierImplementationLayerAudit {
    pub pure_cpu_verifier_zero_cuda: bool,
    pub forbid_unsafe_verifier: bool,
    pub strict_shzw01_wire_bounds_enforced: bool,
    pub vk_authenticated_required: bool,
    pub external_benchmark_non_transferability_note: String,
    pub bitvm3_onchain_verified: bool,
    pub custody_authorized: bool,
    pub mainnet_funded_verdict_binding: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SoundnessGateReport {
    pub schema: String,
    pub label: String,
    pub relation_id: String,
    pub profile_id: String,
    pub policy: SoundnessReleasePolicy,
    pub gate_passed: bool,
    pub failures: Vec<String>,
    pub warnings: Vec<String>,
    pub pinned_build: PinnedFieldAndBuildSpec,
    pub regime: RegimeAudit,
    pub layer_1_interactive_rs_iop: InteractiveLayerAudit,
    pub layer_2_fiat_shamir_rom: FiatShamirRomLayerAudit,
    pub layer_3_hash_commitments: HashCommitmentLayerAudit,
    pub layer_4_verifier_implementation: VerifierImplementationLayerAudit,
}

/// Convert `bits = -log2(eps)` into error probability `2^{-bits}` safely in `f64`
/// (with log-sum-exp style accumulation so very small probabilities stay exact).
struct ErrorAccumulator {
    terms: Vec<(String, f64)>,
}

impl ErrorAccumulator {
    fn new() -> Self {
        Self { terms: Vec::new() }
    }

    fn push(&mut self, label: impl Into<String>, bits: f64) {
        self.terms.push((label.into(), bits));
    }

    /// Exact `-log2(sum_i 2^{-bits_i})` via stabilized log-sum-exp, plus the binding (min-bits) term.
    fn summary(&self) -> (f64, f64, String) {
        if self.terms.is_empty() {
            return (f64::INFINITY, f64::INFINITY, "none".to_owned());
        }
        let mut min_bits = f64::INFINITY;
        let mut binding = String::new();
        for (lbl, b) in &self.terms {
            if *b < min_bits {
                min_bits = *b;
                binding = lbl.clone();
            }
        }
        if !min_bits.is_finite() {
            return (min_bits, min_bits, binding);
        }
        let sum_scaled: f64 = self
            .terms
            .iter()
            .map(|(_, b)| 2.0f64.powf(min_bits - *b))
            .sum();
        let union_bits = min_bits - sum_scaled.log2();
        (min_bits, union_bits, binding)
    }
}

fn to_p3_assumption(a: SoundnessAssumption) -> SecurityAssumption {
    match a {
        SoundnessAssumption::UniqueDecoding => SecurityAssumption::UniqueDecoding,
        SoundnessAssumption::JohnsonBound => SecurityAssumption::JohnsonBound,
        SoundnessAssumption::CapacityBound => SecurityAssumption::CapacityBound,
    }
}

fn regime_audit(a: SoundnessAssumption) -> RegimeAudit {
    match a {
        SoundnessAssumption::UniqueDecoding => RegimeAudit {
            soundness_assumption: "UniqueDecoding".to_owned(),
            theorem_backed: true,
            theorem_citation: "WHIR original paper (Arnon, Chiesa, Fenzi, Yogev, ePrint 2024/1586): proved mutual correlated agreement in the unique-decoding regime (delta = (1 - rho)/2, list size L+ = 1, 0 OOD samples).".to_owned(),
            threat_claim_clarification: "Does not rely on proximity-gap conjectures beyond unique decoding; interactive unbounded-prover soundness still applies only to the interactive RS-IOP layer, separate from Fiat-Shamir, Poseidon2 commitments, and verifier code.".to_owned(),
        },
        SoundnessAssumption::JohnsonBound => RegimeAudit {
            soundness_assumption: "JohnsonBound".to_owned(),
            theorem_backed: true,
            theorem_citation: "Bordage et al. (LIPIcs.CCC.2026.24): proved the stronger mutual-correlated-agreement property required by WHIR up to the Johnson bound for Reed-Solomon codes; proximity-gap error uses [BCSS25] Theorem 1.5 (ePrint 2025/2055) at delta = 1 - sqrt(rho) - eta, eta = sqrt(rho)/20.".to_owned(),
            threat_claim_clarification: "Kambire (arXiv:2604.09724) applies to a family of prime-field Reed-Solomon codes near capacity and invalidates capacity-regime soundness arguments (it does not refute the Johnson bound and does not by itself demonstrate a forged proof against a deployed verifier).".to_owned(),
        },
        SoundnessAssumption::CapacityBound => RegimeAudit {
            soundness_assumption: "CapacityBound".to_owned(),
            theorem_backed: false,
            theorem_citation: "UNPROVED CONJECTURED REGIME (capacity-rate list decodability and correlated agreement).".to_owned(),
            threat_claim_clarification: "REJECTED BY RELEASE GATE: Kambire (arXiv:2604.09724) constructs a counterexample to a capacity-regime proximity-gap conjecture for a family of prime-field Reed-Solomon codes near capacity. A counterexample to a conjecture invalidates the soundness argument (without by itself demonstrating a forged proof against a deployed verifier); production release builds MUST use proved UniqueDecoding or JohnsonBound.".to_owned(),
        },
    }
}

/// Exact proximity-gap bits using real `exact_ext_field_bits()` (instead of integer `155`).
fn exact_prox_gaps_bits(
    assumption: SecurityAssumption,
    log_degree: usize,
    log_inv_rate: usize,
    num_functions: usize,
) -> f64 {
    let field_bits = exact_ext_field_bits();
    let error = match assumption {
        SecurityAssumption::UniqueDecoding => (log_degree + log_inv_rate) as f64,
        SecurityAssumption::JohnsonBound => {
            // [BCSS25] Theorem 1.5 at m = 10 (eta = sqrt(rho)/20), including full non-dominant terms
            // conservatively: a = (2*(m+0.5)^5 + 3*(m+0.5)*rho) / (3*rho^{3/2}) * n + (m+0.5)/sqrt(rho)
            let m = 10.5f64;
            let rho = 2.0f64.powi(-(log_inv_rate as i32));
            let sqrt_rho = rho.sqrt();
            let n = 2.0f64.powi((log_degree + log_inv_rate) as i32);
            let a = (2.0 * m.powi(5) + 3.0 * m * rho) / (3.0 * rho * sqrt_rho) * n + m / sqrt_rho;
            a.log2()
        }
        SecurityAssumption::CapacityBound => {
            (log_degree + 2 * log_inv_rate) as f64 - assumption.log_eta(log_inv_rate)
        }
    };
    field_bits - (error + ((num_functions - 1) as f64).log2())
}

/// Exact OOD sampling bits using real `exact_ext_field_bits()`.
fn exact_ood_bits(
    assumption: SecurityAssumption,
    log_degree: usize,
    log_inv_rate: usize,
    ood_samples: usize,
) -> Option<f64> {
    if matches!(assumption, SecurityAssumption::UniqueDecoding) {
        return None;
    }
    let field_bits = exact_ext_field_bits();
    let list_size_bits = assumption.list_size_bits(log_degree, log_inv_rate);
    let err = 2.0 * list_size_bits + (log_degree * ood_samples) as f64;
    Some((ood_samples as f64) * field_bits + 1.0 - err)
}

/// Exact fold-sumcheck bits for one binary fold step using real `exact_ext_field_bits()`.
fn exact_fold_sumcheck_bits(
    assumption: SecurityAssumption,
    num_variables: usize,
    log_inv_rate: usize,
) -> f64 {
    let field_bits = exact_ext_field_bits();
    let list_size = assumption.list_size_bits(num_variables, log_inv_rate);
    field_bits - (list_size + 1.0)
}

/// Exact query+OOD linear combination bits using real `exact_ext_field_bits()`.
fn exact_combination_bits(
    assumption: SecurityAssumption,
    num_variables: usize,
    log_inv_rate: usize,
    ood_samples: usize,
    num_queries: usize,
) -> f64 {
    let field_bits = exact_ext_field_bits();
    let list_size = assumption.list_size_bits(num_variables, log_inv_rate);
    let log_comb = ((ood_samples + num_queries).max(1) as f64).log2();
    field_bits - (log_comb + list_size + 1.0)
}

/// Union bound over `k` sequential binary fold steps (each having proximity-gap + degree-2 sumcheck).
fn exact_k_fold_union_bits(
    assumption: SecurityAssumption,
    num_variables: usize,
    log_inv_rate: usize,
    k_folds: usize,
) -> f64 {
    let pg = exact_prox_gaps_bits(assumption, num_variables, log_inv_rate, 2);
    let fsc = exact_fold_sumcheck_bits(assumption, num_variables, log_inv_rate);
    let mut acc = ErrorAccumulator::new();
    for _ in 0..k_folds {
        acc.push("pg", pg);
        acc.push("fsc", fsc);
    }
    acc.summary().1
}

fn audit_single_whir_argument(
    name: &str,
    packed_columns: usize,
    pcs_cfg: &WhirPcsConfig,
    failures: &mut Vec<String>,
) -> Result<(WhirArgumentAudit, Vec<(String, f64)>, Vec<(String, f64)>, usize, usize), String> {
    pcs_cfg
        .validate()
        .map_err(|e| format!("argument '{name}' WhirPcsConfig validate failed: {e:?}"))?;
    let (cfg, _ds) =
        <PoseidonEngine<EF> as FullZkPoseidonEngine>::plain_whir_guest_config_parts(pcs_cfg)
            .map_err(|e| format!("argument '{name}' plain_whir_guest_config_parts failed: {e:?}"))?;

    let assumption = to_p3_assumption(pcs_cfg.security.soundness_assumption);
    let first_fold = cfg.folding_schedule[0];
    let log_init_domain = cfg.num_variables + cfg.params.starting_log_inv_rate;
    let log_folded_domain = log_init_domain.saturating_sub(first_fold);

    // Explicit theorem & implementation hypotheses checks
    if log_folded_domain > F::TWO_ADICITY {
        failures.push(format!(
            "{name}: folded domain 2^{log_folded_domain} exceeds KoalaBear two-adicity 2^{}",
            F::TWO_ADICITY
        ));
    }
    if cfg.params.starting_log_inv_rate == 0 {
        failures.push(format!("{name}: non-redundant starting_log_inv_rate == 0"));
    }
    let sched_sum: usize = cfg.folding_schedule.iter().sum();
    if sched_sum + cfg.final_sumcheck_rounds != cfg.num_variables {
        failures.push(format!(
            "{name}: folding_schedule sum ({sched_sum}) + final_sumcheck_rounds ({}) != num_variables ({})",
            cfg.final_sumcheck_rounds, cfg.num_variables
        ));
    }
    if pcs_cfg.whir.rs_domain_initial_reduction_factor == 0
        || pcs_cfg.whir.rs_domain_initial_reduction_factor > first_fold
    {
        failures.push(format!(
            "{name}: rs_domain_initial_reduction_factor ({}) invalid for first_fold ({first_fold})",
            pcs_cfg.whir.rs_domain_initial_reduction_factor
        ));
    }

    let mut inter_acc = ErrorAccumulator::new();
    let mut rom_acc = ErrorAccumulator::new();
    let mut max_pow = cfg.starting_folding_pow_bits;
    let mut pow_steps = usize::from(cfg.starting_folding_pow_bits > 0);

    // 1. Initial commitment OOD sampling
    let commit_ood_bits = exact_ood_bits(
        assumption,
        cfg.num_variables,
        cfg.params.starting_log_inv_rate,
        cfg.commitment_ood_samples,
    );
    if let Some(b) = commit_ood_bits {
        let lbl = format!("{name}:commitment_ood");
        inter_acc.push(lbl.clone(), b);
        rom_acc.push(lbl, b);
    }

    // 2. Starting folding sumcheck (`first_fold` sequential binary fold steps)
    let start_fold_inter = exact_k_fold_union_bits(
        assumption,
        cfg.num_variables,
        cfg.params.starting_log_inv_rate,
        first_fold,
    );
    let start_fold_rom = start_fold_inter + cfg.starting_folding_pow_bits as f64;
    inter_acc.push(format!("{name}:starting_folding"), start_fold_inter);
    rom_acc.push(format!("{name}:starting_folding"), start_fold_rom);

    // 3. Per-round STIR queries, RLC combination, intermediate OOD, and folding sumcheck
    let mut round_audits = Vec::with_capacity(cfg.round_parameters.len());
    let mut prev_rate = cfg.params.starting_log_inv_rate;
    for (r_idx, rp) in cfg.round_parameters.iter().enumerate() {
        if rp.log_inv_rate == 0 {
            failures.push(format!("{name}: round {r_idx} has non-redundant log_inv_rate == 0"));
        }
        if rp.num_queries == 0 {
            failures.push(format!("{name}: round {r_idx} has zero STIR queries"));
        }
        let next_fold = cfg.folding_schedule[r_idx + 1];
        let inter_q = assumption.queries_error(prev_rate, rp.num_queries);
        let rom_q = inter_q + rp.pow_bits as f64;
        let inter_comb = exact_combination_bits(
            assumption,
            rp.num_variables,
            rp.log_inv_rate,
            rp.ood_samples,
            rp.num_queries,
        );
        let rom_comb = inter_comb + rp.pow_bits as f64;
        let inter_ood = exact_ood_bits(assumption, rp.num_variables, rp.log_inv_rate, rp.ood_samples);
        let inter_fold =
            exact_k_fold_union_bits(assumption, rp.num_variables, rp.log_inv_rate, next_fold);
        let rom_fold = inter_fold + rp.folding_pow_bits as f64;

        inter_acc.push(format!("{name}:r{r_idx}_queries"), inter_q);
        rom_acc.push(format!("{name}:r{r_idx}_queries"), rom_q);
        inter_acc.push(format!("{name}:r{r_idx}_combination"), inter_comb);
        rom_acc.push(format!("{name}:r{r_idx}_combination"), rom_comb);
        if let Some(ob) = inter_ood {
            inter_acc.push(format!("{name}:r{r_idx}_ood"), ob);
            rom_acc.push(format!("{name}:r{r_idx}_ood"), ob);
        }
        inter_acc.push(format!("{name}:r{r_idx}_folding"), inter_fold);
        rom_acc.push(format!("{name}:r{r_idx}_folding"), rom_fold);

        max_pow = max_pow.max(rp.pow_bits).max(rp.folding_pow_bits);
        pow_steps += usize::from(rp.pow_bits > 0) + usize::from(rp.folding_pow_bits > 0);

        round_audits.push(WhirRoundAudit {
            round_index: r_idx,
            folding_factor: rp.folding_factor,
            num_variables_after_fold: rp.num_variables,
            pre_fold_log_inv_rate: prev_rate,
            post_fold_log_inv_rate: rp.log_inv_rate,
            domain_size: rp.domain_size,
            num_queries: rp.num_queries,
            ood_samples: rp.ood_samples,
            query_pow_bits: rp.pow_bits,
            folding_pow_bits: rp.folding_pow_bits,
            interactive_query_bits: inter_q,
            rom_query_bits: rom_q,
            interactive_combination_bits: inter_comb,
            rom_combination_bits: rom_comb,
            interactive_ood_bits: inter_ood,
            interactive_folding_union_bits: inter_fold,
            rom_folding_union_bits: rom_fold,
        });
        prev_rate = rp.log_inv_rate;
    }

    // 4. Final STIR queries + direct-send final sumcheck
    if cfg.final_queries == 0 {
        failures.push(format!("{name}: final_queries == 0"));
    }
    let final_inter_q = assumption.queries_error(prev_rate, cfg.final_queries);
    let final_rom_q = final_inter_q + cfg.final_pow_bits as f64;
    let final_sc_bits = if cfg.final_sumcheck_rounds == 0 {
        exact_ext_field_bits()
    } else {
        exact_ext_field_bits() - ((2 * cfg.final_sumcheck_rounds) as f64).log2()
    };
    let final_sc_rom = final_sc_bits + cfg.final_folding_pow_bits as f64;

    inter_acc.push(format!("{name}:final_queries"), final_inter_q);
    rom_acc.push(format!("{name}:final_queries"), final_rom_q);
    inter_acc.push(format!("{name}:final_sumcheck"), final_sc_bits);
    rom_acc.push(format!("{name}:final_sumcheck"), final_sc_rom);

    max_pow = max_pow
        .max(cfg.final_pow_bits)
        .max(cfg.final_folding_pow_bits);
    pow_steps +=
        usize::from(cfg.final_pow_bits > 0) + usize::from(cfg.final_folding_pow_bits > 0);

    let (_, inter_union, inter_bind) = inter_acc.summary();
    let (_, rom_union, rom_bind) = rom_acc.summary();
    let commitment_trees = cfg.round_parameters.len() + 1;

    let audit = WhirArgumentAudit {
        argument_name: name.to_owned(),
        packed_columns,
        num_variables: cfg.num_variables,
        starting_log_inv_rate: cfg.params.starting_log_inv_rate,
        initial_domain_size: 1usize << log_init_domain,
        log_folded_domain_size: log_folded_domain,
        rs_domain_initial_reduction_factor: pcs_cfg.whir.rs_domain_initial_reduction_factor,
        folding_schedule: cfg.folding_schedule,
        commitment_ood_samples: cfg.commitment_ood_samples,
        commitment_ood_bits: commit_ood_bits,
        starting_folding_pow_bits: cfg.starting_folding_pow_bits,
        starting_folding_interactive_union_bits: start_fold_inter,
        starting_folding_rom_union_bits: start_fold_rom,
        rounds: round_audits,
        final_queries: cfg.final_queries,
        final_pow_bits: cfg.final_pow_bits,
        final_sumcheck_rounds: cfg.final_sumcheck_rounds,
        final_folding_pow_bits: cfg.final_folding_pow_bits,
        final_interactive_query_bits: final_inter_q,
        final_rom_query_bits: final_rom_q,
        final_sumcheck_bits: final_sc_bits,
        commitment_trees_in_argument: commitment_trees,
        interactive_union_bound_bits: inter_union,
        rom_with_pow_union_bound_bits: rom_union,
        binding_interactive_term: inter_bind,
        binding_rom_term: rom_bind,
    };

    Ok((audit, inter_acc.terms, rom_acc.terms, max_pow, pow_steps))
}

fn three_way_budget_slack(events: usize) -> u32 {
    let weighted = events.saturating_mul(3);
    usize::BITS - weighted.saturating_sub(1).leading_zeros()
}

fn compute_folding_round_count(num_variables: usize, params: &WhirParams) -> Result<usize, String> {
    let schedule = params.effective_folding_schedule();
    if !schedule.is_valid_for(num_variables) {
        return Err(format!(
            "invalid folding schedule for num_variables={num_variables}"
        ));
    }
    let steps = match schedule {
        WhirFoldingSchedule::Constant(factor) => {
            let mut rem = num_variables;
            let mut n = 0usize;
            loop {
                let f = factor.min(rem);
                n += 1;
                rem -= f;
                if rem <= FINAL_SUMCHECK_MAX_VARIABLES {
                    break n;
                }
            }
        }
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            let mut rem = num_variables - first;
            let mut n = 1usize;
            while rem > FINAL_SUMCHECK_MAX_VARIABLES {
                let f = rest.min(rem);
                n += 1;
                rem -= f;
            }
            n
        }
        WhirFoldingSchedule::PerRound(factors) => {
            let mut rem = num_variables;
            let mut n = 0usize;
            for factor in factors {
                n += 1;
                rem -= factor;
                if rem <= FINAL_SUMCHECK_MAX_VARIABLES {
                    break;
                }
            }
            n
        }
    };
    Ok(steps.saturating_sub(1))
}

fn derive_spark_pcs_configs_and_security(
    shape_canonical: &R1csShape<F>,
    tables: &SparkTables,
    cfg: &SpartanSnarkConfig,
) -> Result<(WhirPcsConfig, SparkPcsConfigs, SecurityConfig, u32, u32), String> {
    cfg.security
        .validate()
        .map_err(|e| format!("security config validate failed: {e:?}"))?;
    let metadata = tables.metadata();
    let num_outer = shape_canonical.num_cons.ilog2() as usize;
    let num_inner = shape_canonical.num_vars.ilog2() as usize + 1;

    let wit_num_vars = shape_canonical.num_vars.ilog2() as usize;
    let val_bits = tables.value_domain_size.ilog2() as usize;
    let fixed_value_whir = cfg
        .spark_whir_params
        .as_ref()
        .map(|p| &p.fixed_value)
        .unwrap_or(&cfg.whir_params);
    let fixed_audit_whir = cfg
        .spark_whir_params
        .as_ref()
        .map(|p| &p.fixed_audit)
        .unwrap_or(&cfg.whir_params);
    let read_whir = cfg
        .spark_whir_params
        .as_ref()
        .map(|p| &p.read)
        .unwrap_or(&cfg.whir_params);

    let audit_embedded = spark_fixed_audit_is_embedded(
        metadata.value_domain_size,
        metadata.row_memory_size,
        metadata.col_memory_size,
    );
    let read_group_counts = read_table_group_column_counts::<EF>()
        .map_err(|e| format!("read_table_group_column_counts: {e:?}"))?;

    let wit_rounds = compute_folding_round_count(wit_num_vars, &cfg.whir_params)?;
    let fv_vars = val_bits + 3; // 7-8 fixed value columns packed in 3 column bits
    let fv_rounds = compute_folding_round_count(fv_vars, fixed_value_whir)?;
    let audit_mem = metadata
        .row_memory_size
        .max(metadata.col_memory_size)
        .next_power_of_two();
    let fa_vars = (audit_mem * 4).ilog2() as usize; // 4 fixed audit columns packed in 2 column bits
    let fa_rounds = if audit_embedded {
        None
    } else {
        Some(compute_folding_round_count(fa_vars, fixed_audit_whir)?)
    };

    let mut read_events = 0usize;
    for &cnt in &read_group_counts {
        let rv = val_bits + cnt.ilog2() as usize;
        read_events += compute_folding_round_count(rv, read_whir)? + 1;
    }
    let commit_events =
        (wit_rounds + 1) + (fv_rounds + 1) + fa_rounds.map_or(0, |r| r + 1) + read_events;
    let whir_arg_count = read_group_counts.len() + if audit_embedded { 2 } else { 3 };
    let whir_slack = three_way_budget_slack(whir_arg_count);
    let merkle_slack = three_way_budget_slack(commit_events);

    let requested = cfg.security.effective_security_bits();
    let _ = (num_outer, num_inner);
    let component_sec = SecurityConfig {
        security_level_bits: requested + whir_slack,
        merkle_security_bits: requested + merkle_slack,
        soundness_assumption: cfg.security.soundness_assumption,
    };
    component_sec
        .validate()
        .map_err(|e| format!("composed component security exceeds ceiling: {e:?}"))?;

    let witness_pcs = WhirPcsConfig {
        num_variables: wit_num_vars,
        security: component_sec,
        whir: cfg.whir_params.clone(),
    };
    let fixed_value_pcs = WhirPcsConfig {
        num_variables: fv_vars,
        security: component_sec,
        whir: fixed_value_whir.clone(),
    };
    let fixed_audit_pcs = WhirPcsConfig {
        num_variables: fa_vars,
        security: component_sec,
        whir: fixed_audit_whir.clone(),
    };
    let read_pcs: Vec<WhirPcsConfig> = read_group_counts
        .iter()
        .map(|&cnt| WhirPcsConfig {
            num_variables: val_bits + cnt.ilog2() as usize,
            security: component_sec,
            whir: read_whir.clone(),
        })
        .collect();

    Ok((
        witness_pcs,
        SparkPcsConfigs {
            fixed_value: fixed_value_pcs,
            fixed_audit: fixed_audit_pcs,
            read: read_pcs,
        },
        component_sec,
        whir_slack,
        merkle_slack,
    ))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_spark_components(
    label: &str,
    relation_id: &str,
    profile_id: &str,
    shape_canonical: &R1csShape<F>,
    requested_security: SecurityConfig,
    witness_pcs: &WhirPcsConfig,
    spark_pcs: &SparkPcsConfigs,
    metadata: &SparkTableMetadata,
    domain_separator_sha256: Option<String>,
    policy: &SoundnessReleasePolicy,
) -> Result<SoundnessGateReport, String> {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();

    let reg = regime_audit(requested_security.soundness_assumption);
    if !reg.theorem_backed && !policy.allow_capacity_bound {
        failures.push(format!(
            "unproved regime '{}' rejected by release gate (Kambire arXiv:2604.09724 invalidates capacity-regime soundness arguments; use proved UniqueDecoding [ACFY24] or JohnsonBound [Bordage et al. CCC 2026])",
            reg.soundness_assumption
        ));
    }

    let num_outer = shape_canonical.num_cons.ilog2() as usize;
    let num_inner = shape_canonical.num_vars.ilog2() as usize + 1;
    let op_report = metadata
        .verifier_operation_report(EXTENSION_DEGREE)
        .map_err(|e| format!("verifier_operation_report failed: {e:?}"))?;
    let tuple_terms = (metadata.value_domain_size * 2
        + metadata.row_memory_size
        + metadata.col_memory_size)
        * 2;
    let product_sumcheck_terms = op_report.total_product_sumcheck_rounds * 3;
    let layer_terms = (op_report.proof_ops_layers + op_report.proof_mem_layers) * 2;
    let opening_batch_terms = EXTENSION_DEGREE * 6 + 8;
    let spartan_terms = num_outer * 4 + num_inner * 2 + 2;
    let algebraic_error_terms =
        spartan_terms + tuple_terms + product_sumcheck_terms + layer_terms + opening_batch_terms;
    let algebraic_bits = exact_ext_field_bits() - (algebraic_error_terms as f64).log2();

    let audit_embedded = spark_fixed_audit_is_embedded(
        metadata.value_domain_size,
        metadata.row_memory_size,
        metadata.col_memory_size,
    );
    let read_group_counts = read_table_group_column_counts::<EF>()
        .map_err(|e| format!("read_table_group_column_counts: {e:?}"))?;

    let mut all_inter = ErrorAccumulator::new();
    let mut all_rom = ErrorAccumulator::new();
    all_inter.push("spartan_spark_algebraic", algebraic_bits);
    all_rom.push("spartan_spark_algebraic", algebraic_bits);

    let mut arg_audits = Vec::new();
    let mut max_pow_used = 0usize;
    let mut total_pow_steps = 0usize;
    let mut total_commit_trees = 0usize;

    let mut named_args: Vec<(String, usize, &WhirPcsConfig)> = vec![
        ("witness".to_owned(), 1, witness_pcs),
        (
            "fixed_value".to_owned(),
            if audit_embedded { 8 } else { 7 },
            &spark_pcs.fixed_value,
        ),
    ];
    if !audit_embedded {
        named_args.push(("fixed_audit".to_owned(), 4, &spark_pcs.fixed_audit));
    }
    for (idx, (rc, &cols)) in spark_pcs.read.iter().zip(&read_group_counts).enumerate() {
        named_args.push((format!("read_group_{idx}"), cols, rc));
    }

    for (arg_name, cols, pcs_cfg) in named_args {
        let (audit, inter_terms, rom_terms, arg_max_pow, arg_pow_steps) =
            audit_single_whir_argument(&arg_name, cols, pcs_cfg, &mut failures)?;
        max_pow_used = max_pow_used.max(arg_max_pow);
        total_pow_steps += arg_pow_steps;
        total_commit_trees += audit.commitment_trees_in_argument;
        for (lbl, b) in inter_terms {
            all_inter.push(lbl, b);
        }
        for (lbl, b) in rom_terms {
            all_rom.push(lbl, b);
        }
        arg_audits.push(audit);
    }

    let (inter_min, inter_union, inter_bind) = all_inter.summary();
    let (rom_min, rom_union, rom_bind) = all_rom.summary();

    let whir_arg_count = arg_audits.len();
    let whir_slack = three_way_budget_slack(whir_arg_count);
    let merkle_slack = three_way_budget_slack(total_commit_trees);
    let raw_digest_bits = exact_digest_bits();
    let single_classical_merkle = raw_digest_bits / 2.0;
    let composed_classical_merkle = single_classical_merkle - (total_commit_trees as f64).log2();
    let three_way_merkle_ceiling = MAX_SECURITY_BITS.saturating_sub(merkle_slack);
    let single_quantum_bht = raw_digest_bits / 3.0;
    let composed_quantum_bht = single_quantum_bht - (total_commit_trees as f64).log2() / 3.0;

    let pure_cpu_zero_cuda = !cfg!(feature = "gpu");

    // Enforce all policy thresholds (fail-closed)
    if algebraic_bits < policy.min_algebraic_bits {
        failures.push(format!(
            "algebraic soundness {:.2}b < policy minimum {:.2}b",
            algebraic_bits, policy.min_algebraic_bits
        ));
    }
    if inter_union < policy.min_interactive_union_bound_bits {
        failures.push(format!(
            "interactive (zero-PoW) union-bound soundness {:.2}b < policy minimum {:.2}b (binding: {})",
            inter_union, policy.min_interactive_union_bound_bits, inter_bind
        ));
    }
    if rom_union < policy.min_rom_with_pow_union_bound_bits {
        failures.push(format!(
            "ROM+PoW union-bound soundness {:.2}b < policy minimum {:.2}b (binding: {})",
            rom_union, policy.min_rom_with_pow_union_bound_bits, rom_bind
        ));
    }
    if composed_classical_merkle < policy.min_classical_merkle_bits {
        failures.push(format!(
            "composed classical Merkle binding {:.2}b < policy minimum {:.2}b",
            composed_classical_merkle, policy.min_classical_merkle_bits
        ));
    }
    if max_pow_used > policy.max_pow_bits {
        failures.push(format!(
            "max derived PoW {} bits > policy cap {} bits",
            max_pow_used, policy.max_pow_bits
        ));
    }
    if policy.require_pure_cpu_zero_cuda_verifier && !pure_cpu_zero_cuda {
        warnings.push(
            "gate evaluated inside a GPU-enabled binary; deploy separate pure-CPU zero-CUDA `shz-whir-verifier` for authoritative verification".to_owned(),
        );
    }
    if composed_quantum_bht < 128.0 {
        warnings.push(format!(
            "8-element KoalaBear Poseidon2 digest yields {:.2}b composed BHT quantum collision resistance (< 128b PQ target); widen Merkle digest width for 128b post-quantum collision security",
            composed_quantum_bht
        ));
    }

    let gate_passed = failures.is_empty();
    Ok(SoundnessGateReport {
        schema: SOUNDNESS_GATE_SCHEMA.to_owned(),
        label: label.to_owned(),
        relation_id: relation_id.to_owned(),
        profile_id: profile_id.to_owned(),
        policy: policy.clone(),
        gate_passed,
        failures,
        warnings,
        pinned_build: PinnedFieldAndBuildSpec {
            spartan_whir_rev: PINNED_SPARTAN_WHIR_REV.to_owned(),
            plonky3_rev: PINNED_PLONKY3_REV.to_owned(),
            base_field: "KoalaBear (p = 2^31 - 2^24 + 1)".to_owned(),
            base_field_modulus: KOALABEAR_MODULUS,
            base_field_two_adicity: KOALABEAR_TWO_ADICITY,
            extension_field: "QuinticExtension (KoalaBear^5)".to_owned(),
            extension_degree: EXTENSION_DEGREE,
            p3_whir_ceiling_ext_bits: EF::bits(),
            exact_ext_field_bits: exact_ext_field_bits(),
            matrix_closing: "Spark".to_owned(),
        },
        regime: reg,
        layer_1_interactive_rs_iop: InteractiveLayerAudit {
            unbounded_prover_scope_note: "Computationally unbounded prover soundness is a claim strictly about this interactive RS-IOP layer under its theorem's hypotheses (fields, batching, round schedule), with ZERO Fiat-Shamir PoW grinding credited. It does NOT make the deployed non-interactive verifier unconditionally sound.".to_owned(),
            num_cons_padded: shape_canonical.num_cons,
            num_vars_padded: shape_canonical.num_vars,
            outer_sumcheck_rounds: num_outer,
            inner_sumcheck_rounds: num_inner,
            spark_value_domain_size: metadata.value_domain_size,
            spark_row_memory_size: metadata.row_memory_size,
            spark_col_memory_size: metadata.col_memory_size,
            spark_fixed_audit_embedded: audit_embedded,
            whir_argument_count: whir_arg_count,
            spartan_spark_algebraic_error_terms: algebraic_error_terms,
            algebraic_soundness_bits: algebraic_bits,
            interactive_min_step_bits: inter_min,
            interactive_union_bound_bits: inter_union,
            binding_interactive_term: inter_bind,
            arguments: arg_audits,
        },
        layer_2_fiat_shamir_rom: FiatShamirRomLayerAudit {
            heuristic_model: "Fiat-Shamir in the Random Oracle Model (ROM) instantiated with Poseidon2-16 duplex sponge over KoalaBear and canonical domain separator".to_owned(),
            unconditionally_sound_noninteractive: false,
            requested_security_bits: requested_security.effective_security_bits(),
            component_target_bits: witness_pcs.security.security_level_bits,
            whir_budget_slack_bits: whir_slack,
            max_pow_bits_used: max_pow_used,
            total_pow_steps,
            rom_with_pow_min_step_bits: rom_min,
            rom_with_pow_union_bound_bits: rom_union,
            binding_rom_term: rom_bind,
            domain_separator_sha256,
        },
        layer_3_hash_commitments: HashCommitmentLayerAudit {
            hash_primitive: "Poseidon2-16 compression over KoalaBear, 8 field elements per Merkle digest".to_owned(),
            digest_elements: POSEIDON_DIGEST_ELEMS,
            raw_digest_bits,
            commitment_binding_events: total_commit_trees,
            merkle_budget_slack_bits: merkle_slack,
            single_digest_classical_collision_bits: single_classical_merkle,
            composed_classical_merkle_bits: composed_classical_merkle,
            spartan_whir_three_way_merkle_ceiling_bits: three_way_merkle_ceiling,
            single_digest_quantum_bht_collision_bits: single_quantum_bht,
            composed_quantum_bht_merkle_bits: composed_quantum_bht,
            meets_128bit_pq_collision_bound: composed_quantum_bht >= 128.0,
            pq_widening_note: "8x31-bit KoalaBear digest gives 247.91 raw bits (123.95b classical birthday / 82.64b BHT quantum before multi-tree loss); widening to >= 13 KoalaBear elements (~403 raw bits) is required for >= 128b post-quantum collision resistance.".to_owned(),
        },
        layer_4_verifier_implementation: VerifierImplementationLayerAudit {
            pure_cpu_verifier_zero_cuda: pure_cpu_zero_cuda,
            forbid_unsafe_verifier: true,
            strict_shzw01_wire_bounds_enforced: true,
            vk_authenticated_required: true,
            external_benchmark_non_transferability_note: "External benchmarks (e.g., the May EVM WHIR benchmark targeting 100-bit Johnson-regime security, ethresear.ch/t/evm-verification-of-whir-over-a-31-bit-field/24902) are reference points only and do NOT transfer as a security rating to this build.".to_owned(),
            bitvm3_onchain_verified: false,
            custody_authorized: false,
            mainnet_funded_verdict_binding: false,
        },
    })
}

/// Evaluate the pinned theorem-backed soundness release gate directly on a loaded
/// `PoseidonVerifyingKey<EF>` (used by `shz-whir-verifier verify` / `serve` / `soundness-gate`).
pub fn evaluate_vk_soundness_gate(
    label: &str,
    relation_id: &str,
    profile_id: &str,
    vk: &PoseidonVerifyingKey<EF>,
    policy: &SoundnessReleasePolicy,
) -> Result<SoundnessGateReport, String> {
    if vk.matrix_closing() != MatrixClosingMode::Spark {
        return Err(format!(
            "unsupported matrix_closing mode {:?}; production release gate expects Spark",
            vk.matrix_closing()
        ));
    }
    let spark_pcs = vk
        .spark_pcs_configs()
        .ok_or("VK missing spark_pcs_configs")?;
    let metadata = vk
        .spark_table_metadata()
        .ok_or("VK missing spark_table_metadata")?;
    let ds_sha = hex::encode(Sha256::digest(vk.domain_separator().to_bytes()));
    evaluate_spark_components(
        label,
        relation_id,
        profile_id,
        vk.shape_canonical(),
        vk.security(),
        vk.pcs_config(),
        spark_pcs,
        &metadata,
        Some(ds_sha),
        policy,
    )
}

/// Pre-setup release gate: evaluates the pinned theorem-backed soundness calculation directly on
/// an actual `(R1csShape, SpartanSnarkConfig)` before allocating proving keys or Merkle trees.
pub fn evaluate_shape_config_soundness_gate(
    label: &str,
    relation_id: &str,
    profile_id: &str,
    shape: &R1csShape<F>,
    cfg: &SpartanSnarkConfig,
    policy: &SoundnessReleasePolicy,
) -> Result<SoundnessGateReport, String> {
    if cfg.matrix_closing != MatrixClosingMode::Spark {
        return Err(format!(
            "unsupported matrix_closing mode {:?}; production release gate expects Spark",
            cfg.matrix_closing
        ));
    }
    let shape_canonical = shape
        .pad_regular()
        .map_err(|e| format!("shape.pad_regular() failed: {e:?}"))?;
    let tables = preprocess_spark_tables(&shape_canonical)
        .map_err(|e| format!("preprocess_spark_tables failed: {e:?}"))?;
    let metadata = tables.metadata();
    let (witness_pcs, spark_pcs, _comp_sec, _ws, _ms) =
        derive_spark_pcs_configs_and_security(&shape_canonical, &tables, cfg)?;
    evaluate_spark_components(
        label,
        relation_id,
        profile_id,
        &shape_canonical,
        cfg.security,
        &witness_pcs,
        &spark_pcs,
        &metadata,
        None,
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WhirProfile, custom_spark_config, r1cs, spark_config_for_profile};

    fn sample_medium_shape() -> R1csShape<F> {
        let mut b = r1cs::Builder::default();
        let msg = b.input_bytes(&[0x42u8; 64]);
        let dig = b.sha256(&msg);
        b.bind_public_bytes(&dig, &[0u8; 32]);
        let (shape, _w, _p) = b.finish();
        shape
    }

    #[test]
    fn release_gate_accepts_proved_unique_and_johnson_and_rejects_capacity_bound() {
        let shape = sample_medium_shape();
        let policy = SoundnessReleasePolicy::production_default();

        // 1. Proved JohnsonBound (r1_f6_4_p16, r2_f6_4_p24, r3_f6_4_p24) PASS
        for prof in [
            WhirProfile::GcTuned,
            WhirProfile::R2F64P24,
            WhirProfile::R3F64P24,
            WhirProfile::R2F64P24Unique,
            WhirProfile::R3F64P24Unique,
        ] {
            let cfg = spark_config_for_profile(&shape, prof).unwrap();
            let rep = evaluate_shape_config_soundness_gate(
                "unit_sha256",
                "test/sha256/v1",
                prof.as_str(),
                &shape,
                &cfg,
                &policy,
            )
            .expect("evaluate gate");
            assert!(
                rep.gate_passed,
                "proved profile {} MUST pass release gate, failures: {:?}",
                prof.as_str(),
                rep.failures
            );
            assert!(rep.regime.theorem_backed);
            assert!(!rep.layer_2_fiat_shamir_rom.unconditionally_sound_noninteractive);
            assert!(!rep.layer_3_hash_commitments.meets_128bit_pq_collision_bound);
            assert!(!rep.layer_4_verifier_implementation.custody_authorized);
            // Interactive layer MUST be strictly smaller than ROM+PoW whenever PoW > 0
            assert!(
                rep.layer_1_interactive_rs_iop.interactive_union_bound_bits
                    < rep.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits,
                "interactive layer must not credit PoW grinding!"
            );
        }

        // 2. Unproved CapacityBound MUST FAIL CLOSED!
        let cap_cfg = custom_spark_config(
            2,
            6,
            4,
            2,
            4,
            24,
            116,
            SoundnessAssumption::CapacityBound,
        )
        .unwrap();
        let cap_rep = evaluate_shape_config_soundness_gate(
            "unit_capacity_negative",
            "test/sha256/v1",
            "capacity_negative",
            &shape,
            &cap_cfg,
            &policy,
        )
        .expect("evaluate capacity gate");
        assert!(
            !cap_rep.gate_passed,
            "CapacityBound MUST be unconditionally rejected by release gate"
        );
        assert!(!cap_rep.regime.theorem_backed);
        assert!(
            cap_rep
                .failures
                .iter()
                .any(|f| f.contains("CapacityBound") && f.contains("2604.09724")),
            "rejection reason must cite CapacityBound and Kambire arXiv:2604.09724"
        );

        // 3. Excessive PoW masking a weak interactive IOP (target=100b, pow=24b -> interactive ~76b < 80b floor) MUST FAIL CLOSED!
        let weak_inter_cfg = custom_spark_config(
            2,
            6,
            4,
            2,
            4,
            24,
            100,
            SoundnessAssumption::JohnsonBound,
        )
        .unwrap();
        let weak_rep = evaluate_shape_config_soundness_gate(
            "unit_weak_interactive",
            "test/sha256/v1",
            "r2_100b_p24_weak_interactive",
            &shape,
            &weak_inter_cfg,
            &policy,
        )
        .expect("evaluate weak interactive gate");
        assert!(
            !weak_rep.gate_passed,
            "100b target with 24b PoW (~76b interactive) MUST fail 80b interactive floor!"
        );
    }

    #[test]
    fn vk_gate_matches_pre_setup_gate_exactly() {
        let shape = sample_medium_shape();
        let cfg = spark_config_for_profile(&shape, WhirProfile::R2F64P24).unwrap();
        let (_pk, vk) = crate::WhirProtocol::setup_with_config(&shape, &cfg).unwrap();
        let policy = SoundnessReleasePolicy::production_default();

        let pre = evaluate_shape_config_soundness_gate(
            "vk_parity",
            "test/sha256/v1",
            "r2_f6_4_p24",
            &shape,
            &cfg,
            &policy,
        )
        .unwrap();
        let post = evaluate_vk_soundness_gate(
            "vk_parity",
            "test/sha256/v1",
            "r2_f6_4_p24",
            &vk,
            &policy,
        )
        .unwrap();
        assert!(pre.gate_passed && post.gate_passed);
        assert!(
            (pre.layer_1_interactive_rs_iop.interactive_union_bound_bits
                - post.layer_1_interactive_rs_iop.interactive_union_bound_bits)
                .abs()
                < 1e-9
        );
        assert!(
            (pre.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits
                - post.layer_2_fiat_shamir_rom.rom_with_pow_union_bound_bits)
                .abs()
                < 1e-9
        );
        assert_eq!(
            pre.layer_3_hash_commitments.commitment_binding_events,
            post.layer_3_hash_commitments.commitment_binding_events
        );
        assert!(post.layer_2_fiat_shamir_rom.domain_separator_sha256.is_some());
    }
}
