//! Experimental smaller meaningful Spartan-WHIR SPARK proof relation (`WHIR-GPU-ZOO-01`).
//!
//! Strictly separate from SatsHedgeZero's `lnmarkets/sha256-transcript-accounting/v2`
//! (`443,699`-constraint `k=1` shard) relation: separate relation ID, profile ID, cache tag,
//! statement semantics, and VK identity, while retaining the same `116`-bit classical
//! `JohnsonBound` + `116`-bit Merkle security configuration.
//!
//! Relation (`experimental/sha256-conservation-micro/v1`, `~58.5k` constraints <= `2^16`):
//! - Private witness: `prev_root[32]` and 51-bit bounded amounts `(trader, maker, anchor, fee)`.
//! - Conservation: `payout = trader + maker + anchor < 2^51`, `collateral = payout + fee < 2^51`.
//! - Domain-separated SHA-256 chain transition (2 compression blocks, 97-byte preimage):
//!   `next_root = SHA256("WHIR-GPU-ZOO-01/exp-micro-step/v1" || prev_root || trader || maker || anchor || fee)`.
//! - Public inputs (`88` byte-valued KoalaBear field elements):
//!   `[prev_root(32), next_root(32), collateral_le(8), payout_le(8), fee_le(8)]`.

use std::{
    fs::{self, File},
    io::BufWriter,
    path::Path,
    time::Instant,
};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{
    PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, R1csShape, R1csWitness,
    engine::F, validate_satisfaction,
};

use crate::{
    WhirProfile,
    r1cs::{Builder, bind_equal_bits, constrain_bound, le_bits},
    shard::{
        KEY_CACHE_SCHEMA_VERSION, ProverBackend, export_compact_vk_json,
        load_or_setup_active_keys_pub, peak_rss_bytes,
    },
    spark_config_for_profile,
};

pub const EXP_MICRO_RELATION_ID: &str = "experimental/sha256-conservation-micro/v1";
pub const EXP_MICRO_PROFILE_ID: &str = "exp_micro_r1_f6_4_p16-116b-johnson/v1";
pub const EXP_MICRO_CACHE_TAG: &str = "exp_micro_conservation_v1_gc1";
pub const EXP_MICRO_DOMAIN_PREFIX: &[u8; 33] = b"WHIR-GPU-ZOO-01/exp-micro-step/v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MicroStepInput {
    pub seed: u64,
    pub prev_root: [u8; 32],
    pub next_root: [u8; 32],
    pub trader_sats: u64,
    pub maker_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub payout_sats: u64,
    pub collateral_sats: u64,
}

pub fn compute_micro_next_root(
    prev_root: &[u8; 32],
    trader_sats: u64,
    maker_sats: u64,
    anchor_sats: u64,
    fee_sats: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(EXP_MICRO_DOMAIN_PREFIX);
    h.update(prev_root);
    h.update(trader_sats.to_le_bytes());
    h.update(maker_sats.to_le_bytes());
    h.update(anchor_sats.to_le_bytes());
    h.update(fee_sats.to_le_bytes());
    h.finalize().into()
}

pub fn generate_micro_step_input(seed: u64) -> MicroStepInput {
    let mut h = Sha256::new();
    h.update(b"WHIR-GPU-ZOO-01/exp-micro-seed/v1\0");
    h.update(seed.to_le_bytes());
    let prev_root: [u8; 32] = h.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(b"WHIR-GPU-ZOO-01/exp-micro-amounts/v1\0");
    h2.update(seed.to_le_bytes());
    let amt_bytes: [u8; 32] = h2.finalize().into();

    let trader_sats = 330 + (u64::from_le_bytes(amt_bytes[0..8].try_into().unwrap()) % 50_000_000);
    let maker_sats = 330 + (u64::from_le_bytes(amt_bytes[8..16].try_into().unwrap()) % 50_000_000);
    let anchor_sats = 330 + (u64::from_le_bytes(amt_bytes[16..24].try_into().unwrap()) % 2_000);
    let fee_sats = 100 + (u64::from_le_bytes(amt_bytes[24..32].try_into().unwrap()) % 50_000);
    let payout_sats = trader_sats + maker_sats + anchor_sats;
    let collateral_sats = payout_sats + fee_sats;
    let next_root = compute_micro_next_root(&prev_root, trader_sats, maker_sats, anchor_sats, fee_sats);

    MicroStepInput {
        seed,
        prev_root,
        next_root,
        trader_sats,
        maker_sats,
        anchor_sats,
        fee_sats,
        payout_sats,
        collateral_sats,
    }
}

pub fn synthesize_micro_r1cs(
    input: &MicroStepInput,
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, usize) {
    let mut b = Builder::default();
    let prev_bytes = b.input_bytes(&input.prev_root);
    b.bind_public_bytes(&prev_bytes, &input.prev_root);

    let trader_bytes = b.input_bytes(&input.trader_sats.to_le_bytes());
    let maker_bytes = b.input_bytes(&input.maker_sats.to_le_bytes());
    let anchor_bytes = b.input_bytes(&input.anchor_sats.to_le_bytes());
    let fee_bytes = b.input_bytes(&input.fee_sats.to_le_bytes());

    let trader_bits = le_bits(&trader_bytes);
    let maker_bits = le_bits(&maker_bytes);
    let anchor_bits = le_bits(&anchor_bytes);
    let fee_bits = le_bits(&fee_bytes);
    for bits in [&trader_bits, &maker_bits, &anchor_bits, &fee_bits] {
        constrain_bound(&mut b, bits, 51);
    }

    let payout_bits = b.add(&[trader_bits, maker_bits, anchor_bits]);
    constrain_bound(&mut b, &payout_bits, 51);
    let collateral_bits = b.add(&[payout_bits.clone(), fee_bits.clone()]);
    constrain_bound(&mut b, &collateral_bits, 51);

    let mut preimage = Builder::constant_bytes(EXP_MICRO_DOMAIN_PREFIX);
    preimage.extend_from_slice(&prev_bytes);
    preimage.extend_from_slice(&trader_bytes);
    preimage.extend_from_slice(&maker_bytes);
    preimage.extend_from_slice(&anchor_bytes);
    preimage.extend_from_slice(&fee_bytes);
    let next_digest = b.sha256(&preimage);
    let chain_wire = next_digest[0][0].wire.expect("SHA-256 wire");
    b.bind_public_bytes(&next_digest, &input.next_root);

    let coll_pub = b.input_bytes(&input.collateral_sats.to_le_bytes());
    b.bind_public_bytes(&coll_pub, &input.collateral_sats.to_le_bytes());
    let coll_pub_bits = le_bits(&coll_pub);
    constrain_bound(&mut b, &coll_pub_bits, 51);
    bind_equal_bits(&mut b, &collateral_bits, &coll_pub_bits);

    let pay_pub = b.input_bytes(&input.payout_sats.to_le_bytes());
    b.bind_public_bytes(&pay_pub, &input.payout_sats.to_le_bytes());
    let pay_pub_bits = le_bits(&pay_pub);
    constrain_bound(&mut b, &pay_pub_bits, 51);
    bind_equal_bits(&mut b, &payout_bits, &pay_pub_bits);

    let fee_pub = b.input_bytes(&input.fee_sats.to_le_bytes());
    b.bind_public_bytes(&fee_pub, &input.fee_sats.to_le_bytes());
    let fee_pub_bits = le_bits(&fee_pub);
    constrain_bound(&mut b, &fee_pub_bits, 51);
    bind_equal_bits(&mut b, &fee_bits, &fee_pub_bits);

    let (shape, witness, public) = b.finish();
    (shape, witness, public, chain_wire)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn prove_micro_step_with_backend(
    seed: u64,
    out_dir: &Path,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    prove_micro_step_with_profile(seed, out_dir, WhirProfile::GcTuned, key_cache_dir, backend)
}

pub fn prove_micro_step_with_profile(
    seed: u64,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let input = generate_micro_step_input(seed);
    let t_synth = Instant::now();
    let (shape, witness, public, chain_wire) = synthesize_micro_r1cs(&input);
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("micro R1CS satisfaction failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    // Negative witness check
    let mut bad_w = witness.clone();
    bad_w.w[chain_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err("mutated micro chain witness unexpectedly satisfied R1CS".to_owned());
    }
    drop(bad_w);

    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = if profile == WhirProfile::GcTuned {
        EXP_MICRO_CACHE_TAG.to_owned()
    } else {
        format!("exp_micro_conservation_v1_{}", profile.cache_tag_suffix())
    };
    let profile_id = if profile == WhirProfile::GcTuned {
        EXP_MICRO_PROFILE_ID.to_owned()
    } else {
        format!("exp_micro_{}-116b-{}/v1", profile.as_str(), profile.soundness_assumption_name().to_lowercase())
    };

    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("micro native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    // Negative public-input check (flip next_root byte 0)
    let mut bad_pub = public.clone();
    bad_pub[32] += F::ONE;
    if vk.verify(&bad_pub, &proof).is_ok() {
        return Err("mutated micro public input unexpectedly passed native verify".to_owned());
    }

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut w, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };
    drop(vk_bytes);

    let receipt = json!({
        "schema": "whir-gpu-zoo-01/experimental-micro-receipt/v1",
        "ok": true,
        "kind": "experimental_micro",
        "relation_id": EXP_MICRO_RELATION_ID,
        "profile_id": profile_id,
        "whir_profile": profile.as_str(),
        "soundness_assumption": profile.soundness_assumption_name(),
        "shz_settlement_relation": false,
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
        "seed": seed,
        "prev_root_hex": hex::encode(input.prev_root),
        "next_root_hex": hex::encode(input.next_root),
        "totals": [input.collateral_sats, input.payout_sats, input.fee_sats],
        "constraints": num_cons,
        "witness_variables": num_vars,
        "nonzero_matrix_entries": nnz,
        "public_field_elements": public.len(),
        "security": {
            "configured_classical_bits": 116,
            "merkle_security_bits": 116,
            "soundness_assumption": profile.soundness_assumption_name(),
            "zero_knowledge_mode": false,
            "matrix_closing": "Spark",
        },
        "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
        "key_cache_tag": cache_tag,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "native_verification": true,
            "circuit_verification": false,
            "garbled_verification": false,
            "bitcoin_enforcement": false,
            "experimental_profile": true,
            "production_ready": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

pub fn cold_verify_micro_artifact(artifact_dir: &Path, vk_bin: &Path) -> Result<Value, String> {
    let t0 = Instant::now();
    let proof_bytes =
        fs::read(artifact_dir.join("spark_proof.bin")).map_err(|e| format!("read proof: {e}"))?;
    let pub_bytes =
        fs::read(artifact_dir.join("public_inputs.bin")).map_err(|e| format!("read pub: {e}"))?;
    let vk_bytes = fs::read(vk_bin).map_err(|e| format!("read vk: {e}"))?;

    let proof: PoseidonProof<EF> =
        bincode::deserialize(&proof_bytes).map_err(|e| format!("deser proof: {e}"))?;
    let public: Vec<F> =
        bincode::deserialize(&pub_bytes).map_err(|e| format!("deser pub: {e}"))?;
    let mut vk: PoseidonVerifyingKey<EF> =
        bincode::deserialize(&vk_bytes).map_err(|e| format!("deser vk: {e}"))?;
    vk.authenticate()
        .map_err(|e| format!("cold authenticate micro vk FAILED: {e:?}"))?;

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("cold SPARK micro verify FAILED: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let pub_u8: Vec<u8> = public
        .iter()
        .map(|x| {
            let v = x.as_canonical_u32();
            if v > 255 {
                Err(format!("non-byte public input {v}"))
            } else {
                Ok(v as u8)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    if pub_u8.len() != 88 {
        return Err(format!(
            "expected 88 experimental_micro public bytes, got {}",
            pub_u8.len()
        ));
    }
    let coll = u64::from_le_bytes(pub_u8[64..72].try_into().unwrap());
    let pay = u64::from_le_bytes(pub_u8[72..80].try_into().unwrap());
    let fee = u64::from_le_bytes(pub_u8[80..88].try_into().unwrap());
    if coll != pay.saturating_add(fee) {
        return Err("micro decoded public totals violate collateral == payout + fee".to_owned());
    }

    Ok(json!({
        "schema": "shz-whir-cold-verify/v1",
        "verified": true,
        "kind": "experimental_micro",
        "relation_id": EXP_MICRO_RELATION_ID,
        "profile_id": EXP_MICRO_PROFILE_ID,
        "vk_sha256": sha256_hex(&vk_bytes),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "proof_bytes": proof_bytes.len(),
        "verify_seconds": verify_s,
        "total_seconds": t0.elapsed().as_secs_f64(),
        "peak_rss_bytes": peak_rss_bytes(),
        "decoded_public_state": {
            "prev_root_hex": hex::encode(&pub_u8[0..32]),
            "next_root_hex": hex::encode(&pub_u8[32..64]),
            "totals": [coll, pay, fee],
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn experimental_micro_r1cs_satisfies_and_rejects_mutations() {
        let inp = generate_micro_step_input(42);
        let (shape, witness, public, chain_wire) = synthesize_micro_r1cs(&inp);
        assert!(shape.num_cons < 65_536, "micro relation must fit <= 2^16, got {}", shape.num_cons);
        assert_eq!(public.len(), 88);
        validate_satisfaction(&shape, &witness, &public).expect("micro R1CS must satisfy");

        let mut bad_w = witness.clone();
        bad_w.w[chain_wire] += F::ONE;
        assert!(validate_satisfaction(&shape, &bad_w, &public).is_err());

        let mut bad_pub = public.clone();
        bad_pub[64] += F::ONE; // tamper collateral
        assert!(validate_satisfaction(&shape, &witness, &bad_pub).is_err());
    }
}
