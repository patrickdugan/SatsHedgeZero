//! Transparent Spartan-WHIR SPARK prover & native verifier for SatsHedgeZero's
//! multi-trade DLC collation and atomic batch settlement test cases.
//!
//! # Soundness & Process Boundary
//! - Pure MIT crate: proves the `lnmarkets/sha256-transcript-accounting/v2` R1CS
//!   relation over KoalaBear (exact `276B` `LNMJNL01` journal + `N x 600B`
//!   validated-signed-row transcripts + SHA-256 transcript chain + 51/56-bit
//!   collateral/payout/fee conservation) using pinned `ethereum/spartan-whir`
//!   (SPARK matrix closing, 116-bit classical JohnsonBound, zero elliptic curves,
//!   zero pairings, zero Groth16 wrappers).
//! - Exports compact SPARK VK, proof bytes, public inputs, and metadata for
//!   out-of-process BitVM3 Boolean/garbled circuit verification in
//!   `patrickdugan/zk-rusto-no-bitcoino` (`integrations/bitvm3-nova/whir-bitvm`).
//! - External checks outside the R1CS relation (18 BIP-340/FROST signatures,
//!   sparse nullifier non-membership, L1 UTXO custody) remain explicitly verified
//!   by `shz-nova-bitvm` and recorded in every receipt.

#![recursion_limit = "256"]

pub mod auction_relations;
pub mod bip340_r1cs;
pub mod clearing_ledger_v2;
pub mod equivalence_audit;
pub mod espresso_release;
pub mod experimental_micro;
pub mod field_gadgets;
pub mod r1cs;
pub mod shard;
pub mod soundness_gate;
pub mod synthetic;
pub mod tl_qproof_channel;
pub mod tl_qproof_channel_batch;

use std::{fs, path::Path, time::Instant};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shz_nova_bitvm::{
    NOVA_TRANSCRIPT_LEN, NovaExpectedStatement, ThreePartyClearingArtifacts,
    ThreePartyClearingConfig, build_three_party_clearing_ceremony, decode_batch, encode_journal,
};
use spartan_whir::{
    MatrixClosingMode, PoseidonSpartanProtocol, QuinticExtension, SecurityConfig,
    SoundnessAssumption, SparkWhirParams, SpartanSnarkConfig, WhirFoldingSchedule, WhirParams,
    engine::F, preprocess_spark_tables, recommended_quintic_spark_fixed_whir_params,
    recommended_quintic_spark_read_whir_params, recommended_quintic_spark_whir_params,
    validate_satisfaction,
};

pub type WhirProtocol = PoseidonSpartanProtocol<QuinticExtension>;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn unhex_exact<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(s).map_err(|e| format!("hex decode failed: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

/// Build pinned upstream 116-bit classical JohnsonBound SPARK configuration for a given R1CS shape.
pub fn recommended_spark_config(
    shape: &spartan_whir::R1csShape<F>,
) -> Result<SpartanSnarkConfig, String> {
    let tables = preprocess_spark_tables(shape).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let witness_vars = shape
        .num_vars
        .max(shape.num_io + 1)
        .next_power_of_two()
        .ilog2() as usize;
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let mem_vars = meta.row_memory_size.max(meta.col_memory_size).ilog2() as usize;
    let fixed_audit_vars = mem_vars + 1;
    let read_max_vars = val_vars + 3;

    let witness_whir = recommended_quintic_spark_whir_params(witness_vars);
    let fixed_val_whir = recommended_quintic_spark_fixed_whir_params(fixed_val_vars);
    let fixed_audit_whir = recommended_quintic_spark_fixed_whir_params(fixed_audit_vars);
    let read_whir = recommended_quintic_spark_read_whir_params(read_max_vars);

    Ok(SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: fixed_val_whir,
            fixed_audit: fixed_audit_whir,
            read: read_whir,
        }),
    })
}

/// Garbled-circuit-tuned 116-bit classical JohnsonBound SPARK configuration.
///
/// Preserves the exact same `SecurityConfig` (`116`-bit classical `JohnsonBound`,
/// `116`-bit Merkle security), using smaller subsequent folding factors (`rest = 4`,
/// `pow_bits = 16`) that halve BitVM3 non-free gate counts and shrink proof size ~40%.
pub fn gc_tuned_spark_config(
    shape: &spartan_whir::R1csShape<F>,
) -> Result<SpartanSnarkConfig, String> {
    let tables = preprocess_spark_tables(shape).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let large_whir = WhirParams {
        pow_bits: 16,
        folding_factor: first_large,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: first_large,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound {
            first: first_large,
            rest: 4,
        }),
        round_log_inv_rates: vec![],
    };
    let fixed_audit_whir = WhirParams {
        pow_bits: 16,
        folding_factor: 4,
        starting_log_inv_rate: 1,
        rs_domain_initial_reduction_factor: 4,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
        round_log_inv_rates: vec![],
    };
    let witness_whir = WhirParams {
        pow_bits: 16,
        folding_factor: 4,
        starting_log_inv_rate: 2,
        rs_domain_initial_reduction_factor: 4,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first: 4, rest: 4 }),
        round_log_inv_rates: vec![],
    };

    Ok(SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: witness_whir,
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: large_whir.clone(),
            fixed_audit: fixed_audit_whir,
            read: large_whir,
        }),
    })
}

/// Named SPARK WHIR parameter profiles for matched prover/verifier & security sensitivity comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhirProfile {
    /// Low-RAM baseline (`r1_f6_4_p16`, `gc-tuned`, 116-bit classical `JohnsonBound`, `pow_bits = 16`).
    GcTuned,
    /// Moderate `2x` domain blowup (`r2_f6_4_p24`, 116-bit classical `JohnsonBound`, `pow_bits = 24`).
    R2F64P24,
    /// Monolithic-verifier minimum (`r6_f7_4_p24`, 116-bit classical `JohnsonBound`, `32x` domain blowup).
    R6F74P24,
    /// Stronger proximity soundness (`r1_f6_4_p16_unique`, 116-bit `UniqueDecoding`, `pow_bits = 16`).
    R1F64P16Unique,
    /// Stronger proximity + PoW + rate (`r2_f6_4_p24_unique`, 116-bit `UniqueDecoding`, `pow_bits = 24`, `rate = 2`).
    R2F64P24Unique,
    /// Rate-3 (`1/8`) JohnsonBound + 24-bit CUDA PoW (`r3_f6_4_p24`, 116-bit classical).
    R3F64P24,
    /// Rate-4 (`1/16`) JohnsonBound + 24-bit CUDA PoW (`r4_f6_4_p24`, 116-bit classical).
    R4F64P24,
    /// Rate-4 (`1/16`) JohnsonBound + 26-bit CUDA PoW (`r4_f6_4_p26`, 116-bit classical).
    R4F64P26,
    /// Rate-3 (`1/8`) proved UniqueDecoding (ACFY24, ePrint 2024/1586) + 24-bit CUDA PoW (`r3_f6_4_p24_unique`, 116-bit).
    R3F64P24Unique,
    /// Upstream `spartan-whir` recommended defaults.
    Recommended,
}

impl WhirProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "gc-tuned" | "r1_f6_4_p16" | "r1-f6-4-p16" => Ok(Self::GcTuned),
            "r2_f6_4_p24" | "r2-f6-4-p24" => Ok(Self::R2F64P24),
            "r6_f7_4_p24" | "r6-f7-4-p24" => Ok(Self::R6F74P24),
            "r1_f6_4_p16_unique" | "r1-f6-4-p16-unique" => Ok(Self::R1F64P16Unique),
            "r2_f6_4_p24_unique" | "r2-f6-4-p24-unique" => Ok(Self::R2F64P24Unique),
            "r3_f6_4_p24" | "r3-f6-4-p24" => Ok(Self::R3F64P24),
            "r4_f6_4_p24" | "r4-f6-4-p24" => Ok(Self::R4F64P24),
            "r4_f6_4_p26" | "r4-f6-4-p26" => Ok(Self::R4F64P26),
            "r3_f6_4_p24_unique" | "r3-f6-4-p24-unique" => Ok(Self::R3F64P24Unique),
            "recommended" => Ok(Self::Recommended),
            other => Err(format!(
                "unknown --whir-profile '{other}' (expected gc-tuned | r2_f6_4_p24 | r6_f7_4_p24 | r1_f6_4_p16_unique | r2_f6_4_p24_unique | recommended)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GcTuned => "r1_f6_4_p16",
            Self::R2F64P24 => "r2_f6_4_p24",
            Self::R6F74P24 => "r6_f7_4_p24",
            Self::R1F64P16Unique => "r1_f6_4_p16_unique",
            Self::R2F64P24Unique => "r2_f6_4_p24_unique",
            Self::R3F64P24 => "r3_f6_4_p24",
            Self::R4F64P24 => "r4_f6_4_p24",
            Self::R4F64P26 => "r4_f6_4_p26",
            Self::R3F64P24Unique => "r3_f6_4_p24_unique",
            Self::Recommended => "recommended",
        }
    }

    pub fn cache_tag_suffix(self) -> &'static str {
        match self {
            Self::GcTuned => "gc1",
            Self::R2F64P24 => "r2_f6_4_p24",
            Self::R6F74P24 => "r6_f7_4_p24",
            Self::R1F64P16Unique => "r1_f6_4_p16_unique",
            Self::R2F64P24Unique => "r2_f6_4_p24_unique",
            Self::R3F64P24 => "r3_f6_4_p24",
            Self::R4F64P24 => "r4_f6_4_p24",
            Self::R4F64P26 => "r4_f6_4_p26",
            Self::R3F64P24Unique => "r3_f6_4_p24_unique",
            Self::Recommended => "gc0",
        }
    }

    pub fn soundness_assumption_name(self) -> &'static str {
        match self {
            Self::R1F64P16Unique | Self::R2F64P24Unique | Self::R3F64P24Unique => "UniqueDecoding",
            _ => "JohnsonBound",
        }
    }
}

/// Build the exact [`SpartanSnarkConfig`] for a [`WhirProfile`].
pub fn spark_config_for_profile(
    shape: &spartan_whir::R1csShape<F>,
    profile: WhirProfile,
) -> Result<SpartanSnarkConfig, String> {
    match profile {
        WhirProfile::GcTuned => gc_tuned_spark_config(shape),
        WhirProfile::Recommended => recommended_spark_config(shape),
        WhirProfile::R2F64P24 => {
            custom_spark_config(2, 6, 4, 2, 4, 24, 116, SoundnessAssumption::JohnsonBound)
        }
        WhirProfile::R6F74P24 => {
            custom_spark_config(6, 7, 4, 4, 4, 24, 116, SoundnessAssumption::JohnsonBound)
        }
        WhirProfile::R1F64P16Unique => {
            let mut cfg = gc_tuned_spark_config(shape)?;
            cfg.security.soundness_assumption = SoundnessAssumption::UniqueDecoding;
            Ok(cfg)
        }
        WhirProfile::R2F64P24Unique => {
            custom_spark_config(2, 6, 4, 2, 4, 24, 116, SoundnessAssumption::UniqueDecoding)
        }
        WhirProfile::R3F64P24 => {
            custom_spark_config(3, 6, 4, 3, 4, 24, 116, SoundnessAssumption::JohnsonBound)
        }
        WhirProfile::R4F64P24 => {
            custom_spark_config(4, 6, 4, 4, 4, 24, 116, SoundnessAssumption::JohnsonBound)
        }
        WhirProfile::R4F64P26 => {
            custom_spark_config(4, 6, 4, 4, 4, 26, 116, SoundnessAssumption::JohnsonBound)
        }
        WhirProfile::R3F64P24Unique => {
            custom_spark_config(3, 6, 4, 3, 4, 24, 116, SoundnessAssumption::UniqueDecoding)
        }
    }
}

pub fn custom_spark_config(
    large_rate: usize,
    large_first: usize,
    large_rest: usize,
    witness_rate: usize,
    witness_fold: usize,
    pow_bits: u32,
    security_bits: u32,
    assumption: SoundnessAssumption,
) -> Result<SpartanSnarkConfig, String> {
    let make = |rate: usize, first: usize, rest: usize| WhirParams {
        pow_bits,
        folding_factor: first,
        starting_log_inv_rate: rate,
        rs_domain_initial_reduction_factor: first,
        folding_schedule: Some(WhirFoldingSchedule::ConstantFromSecondRound { first, rest }),
        round_log_inv_rates: vec![],
    };
    Ok(SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::Spark,
        security: SecurityConfig {
            security_level_bits: security_bits,
            merkle_security_bits: security_bits,
            soundness_assumption: assumption,
        },
        whir_params: make(witness_rate, witness_fold, witness_fold),
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: make(large_rate, large_first, large_rest),
            fixed_audit: make(large_rate, witness_fold, witness_fold),
            read: make(large_rate, large_first, large_rest),
        }),
    })
}

/// Probe `spartan-whir`'s composed security budget enforcement across candidate security bit targets
/// (verifying fail-closed rejection beyond the 8-element KoalaBear Poseidon2 birthday bound ceiling!).
pub fn probe_security_ceiling(shape: &spartan_whir::R1csShape<F>) -> Value {
    let mut rows = Vec::new();
    for (bits, assumption, label) in [
        (116u32, SoundnessAssumption::JohnsonBound, "116b_johnson"),
        (116, SoundnessAssumption::UniqueDecoding, "116b_unique"),
        (117, SoundnessAssumption::JohnsonBound, "117b_johnson_probe"),
        (120, SoundnessAssumption::JohnsonBound, "120b_johnson_probe"),
        (
            123,
            SoundnessAssumption::JohnsonBound,
            "123b_max_raw_digest_probe",
        ),
        (
            128,
            SoundnessAssumption::JohnsonBound,
            "128b_classical_probe",
        ),
        (
            128,
            SoundnessAssumption::UniqueDecoding,
            "128b_unique_probe",
        ),
    ] {
        let cfg = custom_spark_config(1, 6, 4, 2, 4, 16, bits, assumption).unwrap();
        let val_res = cfg.security.validate();
        let setup_res = if bits > 116 {
            // Only invoke setup_with_config on probes above 116 to verify fail-closed rejection!
            WhirProtocol::setup_with_config(shape, &cfg)
                .map(|_| "admitted".to_owned())
                .map_err(|e| format!("{e:?}"))
        } else {
            Ok("admitted_and_benchmarked_separately".to_owned())
        };
        rows.push(json!({
            "label": label,
            "requested_bits": bits,
            "soundness_assumption": format!("{assumption:?}"),
            "config_validate_ok": val_res.is_ok(),
            "config_validate_error": val_res.err().map(|e| format!("{e:?}")),
            "setup_admitted": setup_res.is_ok(),
            "setup_result": match setup_res { Ok(s) => s, Err(e) => e },
        }));
    }
    json!({
        "max_security_bits_constant_in_spartan_whir": spartan_whir::MAX_SECURITY_BITS,
        "poseidon2_koalabear_digest_elements": 8,
        "koalabear_prime_bits": 30.9943,
        "raw_digest_bits": 247.954,
        "classical_birthday_bound_bits": 123.977,
        "quantum_bht_collision_bound_bits": 82.651,
        "quantum_cns_collision_bound_bits": 99.182,
        "probes": rows,
    })
}

/// Concrete inputs extracted from a verified `shz-nova-bitvm` batch ready for R1CS synthesis.
pub struct BatchProofInputs {
    pub label: String,
    pub journal: [u8; 276],
    pub transcripts: Vec<[u8; NOVA_TRANSCRIPT_LEN]>,
    pub expected: NovaExpectedStatement,
    pub clearing_summary: Value,
}

/// Build the exact 3-party, 3-trade multilateral DLC batch settlement test case
/// (`Alice`, `Bob`, `Carol`, `$33,000` inverse notional at `$50k -> $55k -> $60k`,
/// `+11,000,000` sats routed PnL, `90,000,000` sats = `93.75%` of Bob's collateral freed,
/// atomic 3-input 4-output BIP-341 Taproot clearing tx).
pub fn build_three_party_clearing_inputs()
-> Result<(ThreePartyClearingArtifacts, BatchProofInputs), String> {
    let cfg = ThreePartyClearingConfig::default();
    let art = build_three_party_clearing_ceremony(&cfg)
        .map_err(|e| format!("clearing ceremony failed: {e}"))?;
    let journal: [u8; 276] = encode_journal(&art.journal)
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 276-byte journal, got {}", v.len()))?;
    let transcripts: Vec<[u8; NOVA_TRANSCRIPT_LEN]> = art
        .report
        .row_transcripts_600b_hex
        .iter()
        .map(|h| unhex_exact::<NOVA_TRANSCRIPT_LEN>(h))
        .collect::<Result<Vec<_>, _>>()?;
    let expected = art.report.nova_expected_statement.clone();
    let clearing_summary = json!({
        "scenario": "SatsHedgeZero 3-Party 3-Trade Multilateral DLC Clearing",
        "network": art.report.network,
        "trades": art.report.trades,
        "utxoref_pnl_clearing": art.report.utxoref_pnl_clearing,
        "atomic_clearing_txid_hex": art.report.atomic_clearing_txid_hex,
        "atomic_clearing_outputs_sats": art.report.atomic_clearing_outputs_sats,
        "secq_claims_verified_count": art.report.secq_claims_verified_count,
        "bitvm3_testnet4_statement": art.report.bitvm3_testnet4_statement,
        "journal": art.report.journal,
    });
    let inputs = BatchProofInputs {
        label: "shz-3party-3trade-clearing".to_owned(),
        journal,
        transcripts,
        expected,
        clearing_summary,
    };
    Ok((art, inputs))
}

/// Build a verified `shz-nova-bitvm` demo batch of `rows` trades (`1..=32`).
pub fn build_demo_batch_inputs(rows: usize) -> Result<BatchProofInputs, String> {
    let batch = shz_nova_bitvm::fixture::demo_batch(rows)
        .map_err(|e| format!("demo_batch({rows}) failed: {e}"))?;
    let encoded = shz_nova_bitvm::encode_batch(&batch).map_err(|e| format!("encode_batch: {e}"))?;
    let decoded = decode_batch(&encoded).map_err(|e| format!("decode_batch: {e}"))?;
    let (journal_struct, transcripts, expected) =
        NovaExpectedStatement::from_verified_batch(&decoded)
            .map_err(|e| format!("NovaExpectedStatement: {e}"))?;
    let journal: [u8; 276] = encode_journal(&journal_struct)
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 276-byte journal, got {}", v.len()))?;
    let clearing_summary = json!({
        "scenario": format!("SatsHedgeZero demo_batch({rows})"),
        "row_count": journal_struct.row_count,
        "epoch": journal_struct.epoch,
        "batch_txid_hex": hex::encode(journal_struct.batch_txid),
        "total_collateral_sats": journal_struct.total_collateral_sats,
        "total_payout_sats": journal_struct.total_payout_sats,
        "total_fee_sats": journal_struct.total_fee_sats,
    });
    Ok(BatchProofInputs {
        label: format!("shz-demo-batch-{rows}rows"),
        journal,
        transcripts,
        expected,
        clearing_summary,
    })
}

/// Synthesize R1CS, validate satisfaction, and verify witness & public-input mutation rejection.
pub fn synthesize_and_validate(
    inputs: &BatchProofInputs,
) -> Result<
    (
        spartan_whir::R1csShape<F>,
        spartan_whir::R1csWitness<F>,
        Vec<F>,
        Vec<usize>,
    ),
    String,
> {
    let journal_sha = unhex_exact::<32>(&inputs.expected.journal_sha256_hex)?;
    let initial_chain =
        unhex_exact::<32>(&inputs.expected.initial_state.transcript_chain_digest_hex)?;
    let final_chain = unhex_exact::<32>(&inputs.expected.final_state.transcript_chain_digest_hex)?;
    let transcript_shas = inputs
        .expected
        .row_transcript_digests_hex
        .iter()
        .map(|h| unhex_exact::<32>(h))
        .collect::<Result<Vec<_>, _>>()?;

    let (shape, witness, public, chain_wires) = r1cs::nova_initial_batch(
        &inputs.journal,
        &inputs.transcripts,
        &journal_sha,
        &initial_chain,
        &final_chain,
        &transcript_shas,
    );
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    Ok((shape, witness, public, chain_wires))
}

/// Prove a verified SatsHedgeZero batch in Spartan-WHIR SPARK (116-bit JohnsonBound),
/// run native verification + mutation checks, and export all artifacts to `out_dir`.
pub fn prove_and_export_spark(inputs: &BatchProofInputs, out_dir: &Path) -> Result<Value, String> {
    prove_and_export_spark_with_mode(inputs, out_dir, false)
}

/// Same as [`prove_and_export_spark`], selecting either upstream defaults (`gc_tuned = false`)
/// or BitVM3 garbled-circuit-tuned folding (`gc_tuned = true`, identical 116-bit JohnsonBound).
pub fn prove_and_export_spark_with_mode(
    inputs: &BatchProofInputs,
    out_dir: &Path,
    gc_tuned: bool,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (shape, witness, public, chain_wires) = synthesize_and_validate(inputs)?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    // Negative R1CS witness check (flip final chain wire)
    let mut bad_w = witness.clone();
    let flip_idx = *chain_wires.last().ok_or("no chain wires")?;
    bad_w.w[flip_idx] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err("mutated chain witness unexpectedly satisfied R1CS".to_owned());
    }
    drop(bad_w);

    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();

    let cfg = if gc_tuned {
        gc_tuned_spark_config(&shape)?
    } else {
        recommended_spark_config(&shape)?
    };
    let t_setup = Instant::now();
    let (pk, vk) = WhirProtocol::setup_with_config(&shape, &cfg)
        .map_err(|e| format!("SPARK setup failed: {e:?}"))?;
    let setup_s = t_setup.elapsed().as_secs_f64();
    drop(shape);

    let t_prove = Instant::now();
    let proof = pk
        .prove(witness, public.clone())
        .map_err(|e| format!("SPARK prove failed: {e:?}"))?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("SPARK native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    // Negative native verification checks (mutated journal byte 0 + mutated final chain byte)
    let mut bad_pub_journal = public.clone();
    bad_pub_journal[0] += F::ONE;
    if vk.verify(&bad_pub_journal, &proof).is_ok() {
        return Err("mutated journal public byte unexpectedly passed native verify".to_owned());
    }
    let mut bad_pub_chain = public.clone();
    bad_pub_chain[340] += F::ONE; // inside final_chain[32]
    if vk.verify(&bad_pub_chain, &proof).is_ok() {
        return Err("mutated final_chain public byte unexpectedly passed native verify".to_owned());
    }

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("serialize proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("serialize vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    drop(vk_bytes);
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("serialize public: {e}"))?;

    let fixed_commits = vk
        .spark_fixed_commitments()
        .ok_or("missing spark fixed commitments")?;
    let fixed_val_root: Vec<u32> = fixed_commits.value.clone().into_roots()[0]
        .iter()
        .map(|x| x.as_canonical_u32())
        .collect();
    let fixed_audit_root: Option<Vec<u32>> = fixed_commits.audit.as_ref().map(|r| {
        r.clone().into_roots()[0]
            .iter()
            .map(|x| x.as_canonical_u32())
            .collect()
    });

    let compact_vk = json!({
        "schema": "whir-bitvm-01/spark-compact-vk/v1",
        "full_vk_sha256": vk_sha,
        "full_vk_bytes": vk_len,
        "domain_separator_bytes": vk.domain_separator().to_bytes(),
        "num_cons": vk.shape_canonical().num_cons,
        "num_vars": vk.shape_canonical().num_vars,
        "num_io": vk.num_io(),
        "pcs_config": vk.pcs_config(),
        "spark_pcs_configs": vk.spark_pcs_configs(),
        "spark_table_metadata": vk.spark_table_metadata(),
        "fixed_value_root": fixed_val_root,
        "fixed_audit_root": fixed_audit_root,
    });

    let export_payload = json!({
        "schema": "shz-whir-clearing-export/v1",
        "label": inputs.label,
        "clearing_summary": inputs.clearing_summary,
        "journal": inputs.journal.to_vec(),
        "row_transcripts_hex": inputs.transcripts.iter().map(hex::encode).collect::<Vec<_>>(),
        "expected": inputs.expected,
    });
    let export_bytes =
        serde_json::to_vec_pretty(&export_payload).map_err(|e| format!("serialize export: {e}"))?;
    let export_sha = sha256_hex(&export_bytes);

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join("clearing_export.json"), &export_bytes)
        .map_err(|e| format!("write export: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes)
        .map_err(|e| format!("write proof: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write vk: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes)
        .map_err(|e| format!("write public: {e}"))?;

    let meta = json!({
        "schema": "whir-bitvm-01/pq05-spark-fixture/v1",
        "label": inputs.label,
        "native_relation": "lnmarkets/sha256-transcript-accounting/v2",
        "rows": inputs.transcripts.len(),
        "export_sha256": export_sha,
        "constraints": num_cons,
        "witness_variables": num_vars,
        "nonzero_matrix_entries": nnz,
        "public_field_elements": public.len(),
        "clearing_summary": inputs.clearing_summary,
        "capabilities": {
            "native_verification": true,
            "circuit_verification": false,
            "garbled_verification": false,
            "bitcoin_enforcement": false,
            "note": "Native Spartan-WHIR SPARK proof generated and verified; circuit_verification and bitcoin_enforcement are recorded separately by zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm."
        },
        "security": {
            "configured_classical_bits": 116,
            "soundness_assumption": "JohnsonBound",
            "zero_knowledge_mode": false,
            "matrix_closing": "Spark",
            "witness_whir_params": format!("{:?}", cfg.whir_params),
            "spark_whir_params": format!("{:?}", cfg.spark_whir_params),
        },
        "spark_metadata": vk.spark_table_metadata(),
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "full_vk_bytes": vk_len,
        "full_vk_sha256": vk_sha,
        "public_inputs_bytes": pub_bytes.len(),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "native_mutations_rejected": [
            "r1cs_flipped_final_chain_witness_bit",
            "native_verify_mutated_journal_byte_0",
            "native_verify_mutated_final_chain_byte"
        ],
        "external_verification_required": true,
        "external_checks_not_in_circuit": [
            "18 BIP-340 / FROST 3-of-5 trade, batch-consent, and oracle signatures (checked natively in shz-nova-bitvm)",
            "Sparse nullifier tree non-membership and double-spend exclusion",
            "L1 Bitcoin Taproot funding UTXO custody and settlement broadcast"
        ]
    });
    fs::write(
        out_dir.join("meta.json"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .map_err(|e| format!("write meta: {e}"))?;
    Ok(meta)
}
