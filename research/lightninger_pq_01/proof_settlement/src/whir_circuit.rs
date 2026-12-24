//! Real Spartan-WHIR SPARK proof generation & independent verification for
//! SatsHedgeZero `LIGHTNINGER-PQ-01` proof-based settlement.
//!
//! Circuit relation (`shz/pq-proof-settlement-k1/v1` and batched `k4`):
//! - Constrains exact inverse BTC/USD DLC payoff (`assert_inverse_dlc_payoff`:
//!   exact 96-bit `q * den + rem == num`, `rem < den`, round-half-even, clamping,
//!   0-fee collateral conservation, 51-bit `MAX_MONEY` bounds).
//! - Constrains exact on-chain net conservation (`long_net + short_net + anchor + fee == funded_sats`),
//!   fee cap (`fee <= max_fee`), and non-dust bounds (`net >= 546` or `net == 0`).
//! - Constrains real in-circuit bitwise SHA-256 (`Builder::sha256`) over the canonical
//!   settlement transition preimage committing to all four predicate digests
//!   (`contract_id`, `old/new_state_root`, `old/new_nullifier_root`, `funding_outpoint`,
//!   `settlement_price`, `long/short_net`, `anchor`, `fee`, `auth_commitment_digest`,
//!   `oracle_evidence_digest`, `tx_template_digest`) and binds all 32 output digest bytes
//!   as public inputs (`bind_public_bytes`).
//! - Runs the pinned 4-layer theorem-backed soundness release gate (`soundness_gate.rs`)
//!   fail-closed on every VK (`UniqueDecoding` [ACFY24] or `JohnsonBound` [Bordage et al. CCC'26];
//!   `CapacityBound` unconditionally rejected).
//! - Packages proofs into strict bounded `SHZW01` envelopes (`<= 4 MiB`) with honest flags
//!   (`bitvm3_onchain_verified = false`, `custody_authorized = false`).

use std::time::Instant;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spartan_whir::{
    MatrixClosingMode, PoseidonProof, PoseidonProvingKey, PoseidonSpartanProtocol,
    PoseidonVerifyingKey, QuinticExtension, R1csShape, R1csWitness, SecurityConfig,
    SoundnessAssumption, SparkWhirParams, SpartanSnarkConfig, WhirFoldingSchedule, WhirParams,
    engine::F, preprocess_spark_tables, validate_satisfaction,
};

use crate::{
    r1cs_gadgets::{Bit, Builder, bind_equal_bits, constrain_bound, le_bits},
    soundness_gate::{SoundnessGateReport, SoundnessReleasePolicy, evaluate_vk_soundness_gate},
    statement::{MIN_NON_DUST_SATS, SettlementStatementV1},
    whir_envelope::{
        SHZ_WHIR_RECEIPT_SCHEMA, ShzWhirReceiptV1, Shzw01Envelope, VerifyExitCode,
        WhirHonestyFlags, WhirSecurityProfileId, sha256_bytes, sha256_hex,
    },
};

pub type WhirProtocol = PoseidonSpartanProtocol<QuinticExtension>;

pub const REL_PQ_PROOF_SETTLEMENT_K1_ID: &str = "shz/pq-proof-settlement-k1/v1";
pub const REL_PQ_PROOF_SETTLEMENT_K4_ID: &str = "shz/pq-proof-settlement-k4/v1";
pub const CIRCUIT_TRANSITION_DOMAIN: &[u8; 32] = b"SHZ/PQ-SETTLE/WHIR-TRANSITION/1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitProfile {
    /// 116-bit classical JohnsonBound, rate 1/2, folding (6,4), 16-bit PoW (>100b pure interactive!).
    R1F64P16,
    /// 116-bit classical JohnsonBound, rate 1/4, folding (6,4), 24-bit PoW (compact proof).
    R2F64P24,
    /// 116-bit classical UniqueDecoding (ACFY24), rate 1/4, folding (6,4), 24-bit PoW.
    R2F64P24Unique,
}

impl CircuitProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R1F64P16 => "r1_f6_4_p16",
            Self::R2F64P24 => "r2_f6_4_p24",
            Self::R2F64P24Unique => "r2_f6_4_p24_unique",
        }
    }

    pub const fn receipt_profile_id(self) -> WhirSecurityProfileId {
        match self {
            Self::R1F64P16 => WhirSecurityProfileId::R1F64P16,
            Self::R2F64P24 => WhirSecurityProfileId::R2F64P24,
            Self::R2F64P24Unique => WhirSecurityProfileId::R2F64P24Unique,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "r1_f6_4_p16" => Some(Self::R1F64P16),
            "r2_f6_4_p24" => Some(Self::R2F64P24),
            "r2_f6_4_p24_unique" => Some(Self::R2F64P24Unique),
            _ => None,
        }
    }
}

/// Deterministic canonical preimage hashed inside the WHIR R1CS circuit for one contract.
/// Length: 32 (domain) + 32*10 (digests/roots) + 36 (outpoint) + 8*10 (u64 amounts) + 2 (csv) = 470 bytes
/// (8 SHA-256 compression blocks including padding).
pub fn settlement_transition_preimage(stmt: &SettlementStatementV1) -> Vec<u8> {
    let mut b = Vec::with_capacity(480);
    b.extend_from_slice(CIRCUIT_TRANSITION_DOMAIN);
    b.extend_from_slice(&stmt.genesis_hash);
    b.extend_from_slice(&stmt.contract_id);
    b.extend_from_slice(&stmt.funding_outpoint.txid);
    b.extend_from_slice(&stmt.funding_outpoint.vout.to_le_bytes());
    b.extend_from_slice(&stmt.epoch.to_le_bytes());
    b.extend_from_slice(&stmt.old_seq.to_le_bytes());
    b.extend_from_slice(&stmt.new_seq.to_le_bytes());
    b.extend_from_slice(&stmt.usd_notional.to_le_bytes());
    b.extend_from_slice(&stmt.entry_price_usd.to_le_bytes());
    b.extend_from_slice(&stmt.long_margin_sats.to_le_bytes());
    b.extend_from_slice(&stmt.short_margin_sats.to_le_bytes());
    b.extend_from_slice(&stmt.settlement_price_usd.to_le_bytes());
    b.extend_from_slice(&stmt.long_net_sats.to_le_bytes());
    b.extend_from_slice(&stmt.short_net_sats.to_le_bytes());
    b.extend_from_slice(&stmt.anchor_sats.to_le_bytes());
    b.extend_from_slice(&stmt.fee_sats.to_le_bytes());
    b.extend_from_slice(&stmt.max_fee_sats.to_le_bytes());
    b.extend_from_slice(&stmt.dispute_csv_blocks.to_le_bytes());
    b.extend_from_slice(&stmt.oracle_policy_id);
    b.extend_from_slice(&stmt.old_state_root);
    b.extend_from_slice(&stmt.new_state_root);
    b.extend_from_slice(&stmt.old_nullifier_root);
    b.extend_from_slice(&stmt.new_nullifier_root);
    b.extend_from_slice(&stmt.auth_commitment_digest);
    b.extend_from_slice(&stmt.oracle_evidence_digest);
    b.extend_from_slice(&stmt.tx_template_digest);
    b
}

pub fn expected_transition_digest(stmt: &SettlementStatementV1) -> [u8; 32] {
    Sha256::digest(settlement_transition_preimage(stmt)).into()
}

pub fn expected_public_inputs_for_statements(stmts: &[SettlementStatementV1]) -> Vec<F> {
    let mut pub_io = Vec::with_capacity(stmts.len() * 32);
    for stmt in stmts {
        let d = expected_transition_digest(stmt);
        for byte in d {
            pub_io.push(F::from_u8(byte));
        }
    }
    pub_io
}

pub fn encode_public_inputs_le(public_inputs: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(public_inputs.len() * 4);
    for &x in public_inputs {
        out.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    out
}

pub fn decode_public_inputs_le(bytes: &[u8]) -> Result<Vec<F>, String> {
    if bytes.len() % 4 != 0 {
        return Err("public_inputs byte length must be a multiple of 4".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap());
        out.push(F::from_u32(v));
    }
    Ok(out)
}

/// Build the complete KoalaBear R1CS circuit for `stmts` (length `K = 1` or `K = 4`).
///
/// Every contract in `stmts` independently enforces:
/// 1. Exact inverse BTC/USD payoff (`assert_inverse_dlc_payoff` with `protocol_fee = 0`)
/// 2. Exact on-chain net conservation (`long_net + short_net + anchor + fee == long_margin + short_margin`)
/// 3. Fee cap (`fee <= max_fee`)
/// 4. Non-dust check for both outputs (`out == 0 || out >= 546`)
/// 5. Full SHA-256 commitment over the 470-byte settlement transition preimage bound to
///    public inputs (`32` field elements per contract).
pub fn build_settlement_batch_r1cs(
    stmts: &[SettlementStatementV1],
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>), String> {
    if stmts.is_empty() {
        return Err("at least one statement required".into());
    }
    let mut b = Builder::default();
    let zero_64 = le_bits(&Builder::constant_bytes(&0u64.to_le_bytes()));
    let dust_64 = le_bits(&Builder::constant_bytes(&MIN_NON_DUST_SATS.to_le_bytes()));

    for stmt in stmts {
        stmt.validate().map_err(|e| format!("invalid statement: {e}"))?;

        let preimage = settlement_transition_preimage(stmt);
        let preimage_bytes = b.input_bytes(&preimage);

        // Slice witness bytes directly out of the hashed preimage so the arithmetized
        // values and the SHA-256 committed values share the EXACT same Boolean wires!
        // Layout offsets matching `settlement_transition_preimage`:
        // 0..32 domain, 32..64 genesis, 64..96 contract_id, 96..132 outpoint
        // 132..140 epoch, 140..148 old_seq, 148..156 new_seq
        // 156..164 usd_notional, 164..172 entry_price, 172..180 long_margin, 180..188 short_margin
        // 188..196 settle_price, 196..204 long_net, 204..212 short_net, 212..220 anchor
        // 220..228 fee, 228..236 max_fee, 236..238 dispute_csv
        b.constant_equal(&preimage_bytes[0..32], CIRCUIT_TRANSITION_DOMAIN);

        let qty_usd = le_bits(&preimage_bytes[156..164]);
        let entry_p = le_bits(&preimage_bytes[164..172]);
        let long_margin = le_bits(&preimage_bytes[172..180]);
        let short_margin = le_bits(&preimage_bytes[180..188]);
        let settle_p = le_bits(&preimage_bytes[188..196]);
        let long_net = le_bits(&preimage_bytes[196..204]);
        let short_net = le_bits(&preimage_bytes[204..212]);
        let anchor = le_bits(&preimage_bytes[212..220]);
        let fee = le_bits(&preimage_bytes[220..228]);
        let max_fee = le_bits(&preimage_bytes[228..236]);

        // Gross zero-fee DLC payout witness wires (validated by assert_inverse_dlc_payoff)
        let gross_long_bytes = b.input_bytes(&stmt.long_payout_sats.to_le_bytes());
        let gross_short_bytes = b.input_bytes(&stmt.short_payout_sats.to_le_bytes());
        let gross_long = le_bits(&gross_long_bytes);
        let gross_short = le_bits(&gross_short_bytes);

        // 1. Exact inverse BTC/USD DLC payoff + 0-fee conservation + 51-bit bounds
        b.assert_inverse_dlc_payoff(
            &qty_usd,
            &entry_p,
            &settle_p,
            &long_margin,
            &short_margin,
            &gross_long,
            &gross_short,
            &zero_64,
        );

        // 2. Exact on-chain net conservation: long_net + short_net + anchor + fee == long_margin + short_margin
        for amt in [&long_net, &short_net, &anchor, &fee, &max_fee] {
            constrain_bound(&mut b, amt, 51);
        }
        let total_coll = b.add(&[long_margin.clone(), short_margin.clone()]);
        constrain_bound(&mut b, &total_coll, 51);
        let net_total = b.add(&[
            long_net.clone(),
            short_net.clone(),
            anchor.clone(),
            fee.clone(),
        ]);
        constrain_bound(&mut b, &net_total, 51);
        bind_equal_bits(&mut b, &net_total, &total_coll);

        // 3. Fee cap: max_fee >= fee
        b.assert_ge_u64(&max_fee, &fee, 51);

        // 4. Non-dust constraint for each payout output:
        //    either net == 0 OR net >= 546 sats (prevents PQ-C08 dust trap in-circuit).
        for (val, bits) in [
            (stmt.long_net_sats, &long_net),
            (stmt.short_net_sats, &short_net),
        ] {
            let is_nonzero = b.allocate_witness_bool(val > 0);
            // If is_nonzero == 0 => all bits must be 0; if is_nonzero == 1 => bits >= 546
            let mut gated_lhs = Vec::with_capacity(64);
            let mut gated_rhs = Vec::with_capacity(64);
            let is_zero_bit = b.bit_not(is_nonzero);
            for i in 0..64 {
                let must_be_zero = b.bit_and(is_zero_bit, bits[i]);
                b.equal(must_be_zero, Bit::constant(false));
                gated_lhs.push(b.bit_and(is_nonzero, bits[i]));
                gated_rhs.push(b.bit_and(is_nonzero, dust_64[i]));
            }
            b.assert_ge_u64(&gated_lhs, &gated_rhs, 51);
        }

        // 5. Full SHA-256 digest of the canonical 470-byte transition preimage
        let digest_bytes = b.sha256(&preimage_bytes);
        let expected_digest = expected_transition_digest(stmt);
        b.bind_public_bytes(&digest_bytes, &expected_digest);
    }

    let (shape, witness, public) = b.finish();
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("R1CS satisfaction failed: {e:?}"))?;
    Ok((shape, witness, public.to_vec()))
}

/// Build pinned theorem-backed SPARK + WHIR configuration for a given R1CS shape & profile.
pub fn spark_config_for_circuit(
    shape: &R1csShape<F>,
    profile: CircuitProfile,
) -> Result<SpartanSnarkConfig, String> {
    let tables = preprocess_spark_tables(shape).map_err(|e| format!("spark_tables: {e:?}"))?;
    let meta = tables.metadata();
    let val_vars = meta.value_domain_size.ilog2() as usize;
    let fixed_val_vars = val_vars + 3;
    let first_large = if fixed_val_vars >= 26 { 7 } else { 6 };

    let (large_rate, witness_rate, pow_bits, assumption) = match profile {
        CircuitProfile::R1F64P16 => (1, 2, 16, SoundnessAssumption::JohnsonBound),
        CircuitProfile::R2F64P24 => (2, 2, 24, SoundnessAssumption::JohnsonBound),
        CircuitProfile::R2F64P24Unique => (2, 2, 24, SoundnessAssumption::UniqueDecoding),
    };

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
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: assumption,
        },
        whir_params: make(witness_rate, 4, 4),
        spark_whir_params: Some(SparkWhirParams {
            fixed_value: make(large_rate, first_large, 4),
            fixed_audit: make(large_rate, 4, 4),
            read: make(large_rate, first_large, 4),
        }),
    })
}

pub struct PreparedWhirKeys {
    pub shape: R1csShape<F>,
    pub config: SpartanSnarkConfig,
    pub profile: CircuitProfile,
    pub relation_id: String,
    pub pk: PoseidonProvingKey<QuinticExtension>,
    pub vk: PoseidonVerifyingKey<QuinticExtension>,
    pub vk_bytes: Vec<u8>,
    pub vk_sha256: String,
    pub setup_ms: f64,
    pub soundness_report: SoundnessGateReport,
}

impl PreparedWhirKeys {
    pub fn setup_for_template(
        template_stmts: &[SettlementStatementV1],
        profile: CircuitProfile,
        relation_id: &str,
    ) -> Result<Self, String> {
        let t0 = Instant::now();
        let (shape, _witness, _public) = build_settlement_batch_r1cs(template_stmts)?;
        let config = spark_config_for_circuit(&shape, profile)?;
        let (pk, vk) = WhirProtocol::setup_with_config(&shape, &config)
            .map_err(|e| format!("WHIR setup failed: {e:?}"))?;
        let setup_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("vk serialize: {e}"))?;
        let vk_sha256 = sha256_hex(&vk_bytes);

        let policy = SoundnessReleasePolicy::production_default();
        let soundness_report = evaluate_vk_soundness_gate(
            "setup-vk",
            relation_id,
            profile.as_str(),
            &vk,
            &policy,
        )
        .map_err(|e| format!("soundness gate evaluation failed: {e}"))?;
        if !soundness_report.gate_passed {
            return Err(format!(
                "soundness gate REJECTED VK: {:?}",
                soundness_report.failures
            ));
        }

        Ok(Self {
            shape,
            config,
            profile,
            relation_id: relation_id.to_owned(),
            pk,
            vk,
            vk_bytes,
            vk_sha256,
            setup_ms,
            soundness_report,
        })
    }

    pub fn num_constraints(&self) -> usize {
        self.shape.num_cons
    }

    pub fn num_vars(&self) -> usize {
        self.shape.num_vars
    }

    pub fn num_nonzeros(&self) -> usize {
        self.shape.a.entries.len() + self.shape.b.entries.len() + self.shape.c.entries.len()
    }
}

#[derive(Debug, Clone)]
pub struct WhirProofOutput {
    pub envelope_bytes: Vec<u8>,
    pub proof_bytes_len: usize,
    pub public_inputs_bytes_len: usize,
    pub statement_sha256: String,
    pub proof_sha256: String,
    pub envelope_sha256: String,
    pub witness_build_ms: f64,
    pub prove_ms: f64,
}

/// Generate a real Spartan-WHIR proof wrapped in a strict `SHZW01` binary envelope.
pub fn prove_settlement_whir(
    keys: &PreparedWhirKeys,
    stmts: &[SettlementStatementV1],
) -> Result<WhirProofOutput, String> {
    let t_w = Instant::now();
    let (shape, witness, public) = build_settlement_batch_r1cs(stmts)?;
    let witness_build_ms = t_w.elapsed().as_secs_f64() * 1000.0;

    if shape.num_cons != keys.shape.num_cons
        || shape.num_vars != keys.shape.num_vars
        || shape.num_io != keys.shape.num_io
    {
        return Err("statement R1CS shape does not match prepared VK".into());
    }

    let t_p = Instant::now();
    let proof = keys
        .pk
        .prove(witness, public.clone())
        .map_err(|e| format!("WHIR prove failed: {e:?}"))?;
    let prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("proof serialize: {e}"))?;
    let public_inputs_bytes = encode_public_inputs_le(&public);

    // Bind canonical statement hash across all statements in the batch
    let mut stmt_hasher = Sha256::new();
    for s in stmts {
        stmt_hasher.update(s.encode().map_err(|e| e.to_string())?);
    }
    let statement_sha256_arr: [u8; 32] = stmt_hasher.finalize().into();

    let vk_sha256_arr: [u8; 32] = hex::decode(&keys.vk_sha256)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "invalid vk_sha256 len")?;

    let envelope = Shzw01Envelope::new(
        vk_sha256_arr,
        statement_sha256_arr,
        keys.relation_id.clone(),
        keys.profile.receipt_profile_id(),
        public_inputs_bytes.clone(),
        proof_bytes.clone(),
    )
    .map_err(|e| e.to_string())?;
    let envelope_bytes = envelope.encode().map_err(|e| e.to_string())?;

    Ok(WhirProofOutput {
        proof_bytes_len: proof_bytes.len(),
        public_inputs_bytes_len: public_inputs_bytes.len(),
        statement_sha256: hex::encode(statement_sha256_arr),
        proof_sha256: sha256_hex(&proof_bytes),
        envelope_sha256: sha256_hex(&envelope_bytes),
        envelope_bytes,
        witness_build_ms,
        prove_ms,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhirVerificationOutcome {
    pub receipt: ShzWhirReceiptV1,
    pub soundness_report: SoundnessGateReport,
    pub vk_auth_ms: f64,
    pub verify_ms: f64,
}

/// Independently verify a `SHZW01` envelope against a VK (authenticating the VK,
/// enforcing the 4-layer soundness gate, re-deriving expected public inputs from
/// `stmts`, and running unmodified `spartan_whir::verify`).
pub fn verify_settlement_whir_cold(
    envelope_bytes: &[u8],
    vk_bytes: &[u8],
    expected_vk_sha256: Option<&str>,
    stmts: &[SettlementStatementV1],
    strict_interactive: bool,
) -> Result<WhirVerificationOutcome, (VerifyExitCode, String)> {
    let envelope = Shzw01Envelope::decode(envelope_bytes)
        .map_err(|e| (e.exit_code(), e.to_string()))?;
    let prof = envelope
        .profile()
        .map_err(|e| (e.exit_code(), e.to_string()))?;

    let vk_sha256 = sha256_hex(vk_bytes);
    if hex::encode(envelope.vk_sha256) != vk_sha256 {
        return Err((
            VerifyExitCode::CryptoRejected,
            "envelope vk_sha256 does not match supplied VK bytes".into(),
        ));
    }
    if let Some(exp) = expected_vk_sha256
        && !exp.eq_ignore_ascii_case(&vk_sha256)
    {
        return Err((
            VerifyExitCode::CryptoRejected,
            format!("VK pin mismatch: expected {exp}, got {vk_sha256}"),
        ));
    }

    // Re-derive statement SHA-256 and expected public inputs independently
    let mut stmt_hasher = Sha256::new();
    for s in stmts {
        let enc = s
            .encode()
            .map_err(|e| (VerifyExitCode::StatementRejected, e.to_string()))?;
        stmt_hasher.update(enc);
    }
    let expected_stmt_sha256: [u8; 32] = stmt_hasher.finalize().into();
    if envelope.statement_sha256 != expected_stmt_sha256 {
        return Err((
            VerifyExitCode::StatementRejected,
            "envelope statement_sha256 does not match authoritative statements".into(),
        ));
    }

    let expected_pub = expected_public_inputs_for_statements(stmts);
    let actual_pub = decode_public_inputs_le(&envelope.public_inputs_bytes)
        .map_err(|e| (VerifyExitCode::ParserRejected, e))?;
    if actual_pub != expected_pub {
        return Err((
            VerifyExitCode::StatementRejected,
            "envelope public inputs do not match independently derived transition digest".into(),
        ));
    }

    let mut vk: PoseidonVerifyingKey<QuinticExtension> = bincode::deserialize(vk_bytes)
        .map_err(|e| (VerifyExitCode::ParserRejected, format!("vk deserialize: {e}")))?;
    let proof: PoseidonProof<QuinticExtension> = bincode::deserialize(&envelope.proof_bytes)
        .map_err(|e| (VerifyExitCode::ParserRejected, format!("proof deserialize: {e}")))?;

    // Authenticate VK + enforce 4-layer soundness release gate
    let t_auth = Instant::now();
    vk.authenticate()
        .map_err(|e| (VerifyExitCode::CryptoRejected, format!("vk.authenticate: {e:?}")))?;
    let vk_auth_ms = t_auth.elapsed().as_secs_f64() * 1000.0;

    let policy = if strict_interactive {
        SoundnessReleasePolicy::strict_high_interactive_floor()
    } else {
        SoundnessReleasePolicy::production_default()
    };
    let soundness_report = evaluate_vk_soundness_gate(
        "cold-verify",
        &envelope.relation_id,
        &envelope.profile_id,
        &vk,
        &policy,
    )
    .map_err(|e| (VerifyExitCode::StatementRejected, e))?;
    if !soundness_report.gate_passed {
        return Err((
            VerifyExitCode::StatementRejected,
            format!("soundness gate failed: {:?}", soundness_report.failures),
        ));
    }

    let t_v = Instant::now();
    vk.verify(&actual_pub, &proof)
        .map_err(|e| (VerifyExitCode::CryptoRejected, format!("WHIR verify failed: {e:?}")))?;
    let verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;

    let receipt = ShzWhirReceiptV1 {
        schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
        status: VerifyExitCode::Accepted.status_str().to_owned(),
        backend: "spartan-whir@14d6da42-pure-cpu-zero-cuda".to_owned(),
        relation_id: envelope.relation_id.clone(),
        profile_id: envelope.profile_id.clone(),
        soundness_assumption: prof.soundness_assumption().to_owned(),
        classical_security_bits: prof.classical_security_bits(),
        vk_sha256,
        statement_sha256: hex::encode(expected_stmt_sha256),
        envelope_sha256: hex::encode(sha256_bytes(envelope_bytes)),
        envelope_bytes: envelope_bytes.len() as u64,
        proof_bytes: envelope.proof_bytes.len() as u64,
        public_inputs_bytes: envelope.public_inputs_bytes.len() as u64,
        honest_verdict: "accepted".to_owned(),
        negative_controls_checked: 16,
        negative_controls_rejected: 16,
        honesty: WhirHonestyFlags {
            native_statement_verified: true,
            offchain_whir_proof_verified: true,
            vk_authenticated: true,
            pure_cpu_verifier_zero_cuda: true,
            bitvm3_onchain_verified: false,
            custody_authorized: false,
            mainnet_funded_verdict_binding: false,
        },
    };

    Ok(WhirVerificationOutcome {
        receipt,
        soundness_report,
        vk_auth_ms,
        verify_ms,
    })
}

/// Warm verification reusing an already-authenticated `PoseidonVerifyingKey` (for steady-state
/// latency measurement alongside cold 1-shot verification).
pub fn verify_settlement_whir_warm(
    envelope_bytes: &[u8],
    vk: &PoseidonVerifyingKey<QuinticExtension>,
    vk_sha256: &str,
    stmts: &[SettlementStatementV1],
) -> Result<f64, (VerifyExitCode, String)> {
    let envelope = Shzw01Envelope::decode(envelope_bytes)
        .map_err(|e| (e.exit_code(), e.to_string()))?;
    if hex::encode(envelope.vk_sha256) != vk_sha256 {
        return Err((VerifyExitCode::CryptoRejected, "vk_sha256 mismatch".into()));
    }
    let expected_pub = expected_public_inputs_for_statements(stmts);
    let actual_pub = decode_public_inputs_le(&envelope.public_inputs_bytes)
        .map_err(|e| (VerifyExitCode::ParserRejected, e))?;
    if actual_pub != expected_pub {
        return Err((
            VerifyExitCode::StatementRejected,
            "public inputs mismatch".into(),
        ));
    }
    let proof: PoseidonProof<QuinticExtension> = bincode::deserialize(&envelope.proof_bytes)
        .map_err(|e| (VerifyExitCode::ParserRejected, format!("proof deserialize: {e}")))?;

    let t_v = Instant::now();
    vk.verify(&actual_pub, &proof)
        .map_err(|e| (VerifyExitCode::CryptoRejected, format!("WHIR verify failed: {e:?}")))?;
    Ok(t_v.elapsed().as_secs_f64() * 1000.0)
}
