//! Real Spartan-WHIR proofs for synthetic R1CS arithmetic. This circuit does not
//! implement the SHZ settlement relation, journal hashing, or recursive aggregation.
use p3_field::PrimeCharacteristicRing;
use serde_json::json;
use sha2::{Digest, Sha256};
use spartan_whir::{
    MatrixClosingMode, PoseidonProof, PoseidonSpartanProtocol, PoseidonVerifyingKey,
    QuinticExtension, SecurityConfig, SoundnessAssumption, SpartanSnarkConfig, SyntheticR1csConfig,
    generate_satisfiable_fixture, recommended_quintic_whir_params,
};
use std::{fs, path::PathBuf, time::Instant};

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    type Protocol = PoseidonSpartanProtocol<QuinticExtension>;
    let mut args = std::env::args().skip(1);
    let destination = PathBuf::from(
        args.next()
            .ok_or("usage: smoke OUTPUT_DIR [64,256,1024,4096]")?,
    );
    let cases = args.next().unwrap_or_else(|| "64,256,1024,4096".to_owned());
    if args.next().is_some() {
        return Err("unexpected command argument".into());
    }
    fs::create_dir_all(&destination)?;
    let mut records = Vec::new();
    for value in cases.split(',') {
        let constraints: usize = value.parse()?;
        if constraints < 2 || constraints > 4096 || !constraints.is_power_of_two() {
            return Err("constraints must be powers of two in 2..4096".into());
        }
        let fixture = generate_satisfiable_fixture(&SyntheticR1csConfig {
            target_log2_witness_poly: constraints.ilog2() as usize,
            num_constraints: constraints,
            num_io: 1,
            a_terms_per_constraint: 2,
            b_terms_per_constraint: 2,
            seed: 0x5051_0501,
        })
        .map_err(|e| format!("fixture: {e:?}"))?;
        let configuration = SpartanSnarkConfig {
            matrix_closing: MatrixClosingMode::DirectSparse,
            security: SecurityConfig {
                security_level_bits: 116,
                merkle_security_bits: 116,
                soundness_assumption: SoundnessAssumption::JohnsonBound,
            },
            whir_params: recommended_quintic_whir_params(fixture.target_log2),
            spark_whir_params: None,
        };
        let setup_start = Instant::now();
        let (pk, vk) = Protocol::setup_with_config(&fixture.shape, &configuration)
            .map_err(|e| format!("setup: {e:?}"))?;
        let setup_seconds = setup_start.elapsed().as_secs_f64();
        let prove_start = Instant::now();
        let proof = pk
            .prove(fixture.witness.clone(), fixture.public_inputs.clone())
            .map_err(|e| format!("prove: {e:?}"))?;
        let prove_seconds = prove_start.elapsed().as_secs_f64();
        let encoded = bincode::serialize(&proof)?;
        let key = bincode::serialize(&vk)?;
        let verify_start = Instant::now();
        vk.verify(&fixture.public_inputs, &proof)
            .map_err(|e| format!("verify: {e:?}"))?;
        let verify_seconds = verify_start.elapsed().as_secs_f64();
        let mut wrong_input = fixture.public_inputs.clone();
        wrong_input[0] += spartan_whir::engine::F::ONE;
        let wrong_public_input_rejected = vk.verify(&wrong_input, &proof).is_err();
        if !wrong_public_input_rejected {
            return Err("wrong public input accepted".into());
        }
        let mut restored_key: PoseidonVerifyingKey<QuinticExtension> = bincode::deserialize(&key)?;
        restored_key
            .authenticate()
            .map_err(|e| format!("restored key: {e:?}"))?;
        let mut restored_proof: PoseidonProof<QuinticExtension> = bincode::deserialize(&encoded)?;
        restored_key
            .verify(&fixture.public_inputs, &restored_proof)
            .map_err(|e| format!("persisted proof: {e:?}"))?;
        let mut roots = restored_proof
            .instance
            .witness_commitment
            .clone()
            .into_roots();
        roots[0][0] += spartan_whir::engine::F::ONE;
        restored_proof.instance.witness_commitment = roots.into();
        let changed_commitment_rejected = restored_key
            .verify(&fixture.public_inputs, &restored_proof)
            .is_err();
        if !changed_commitment_rejected {
            return Err("changed witness commitment accepted".into());
        }
        let dir = destination.join(format!("constraints-{constraints}"));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("proof.bin"), &encoded)?;
        fs::write(dir.join("verifying-key.bin"), &key)?;
        fs::write(
            dir.join("public-inputs.bin"),
            bincode::serialize(&fixture.public_inputs)?,
        )?;
        records.push(json!({
            "constraints": constraints, "witness_field_elements": fixture.target_poly_size,
            "setup_seconds": setup_seconds, "prove_seconds": prove_seconds,
            "verify_seconds": verify_seconds, "proof_bytes": encoded.len(),
            "verifier_key_bytes": key.len(), "proof_sha256": hex_digest(&encoded),
            "verifier_key_sha256": hex_digest(&key),
            "proof_verified": true, "persisted_proof_verified": true,
            "wrong_public_input_rejected": wrong_public_input_rejected,
            "changed_commitment_rejected": changed_commitment_rejected,
            "measured_peak_gpu_bytes": null, "measured_peak_rss_bytes": null
        }));
    }
    let report = json!({
        "schema": "shz-pq-prove-01/spartan-whir-arithmetic/v1",
        "upstream_commit": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
        "plonky3_commit": "458ef546a251ab4d9d73c453d24a414334786ca0",
        "statement_scope": "synthetic satisfiable R1CS arithmetic only",
        "proves_shz_settlement": false, "proves_journal_hash": false,
        "recursive_accumulation": false, "zero_knowledge_mode": false,
        "gpu_used": false, "hardware_5080_measured": false,
        "samples_per_case": 1, "timings_are_diagnostic": true,
        "security": {"configured_classical_bits": 116,
            "soundness_assumption": "JohnsonBound", "field": "KoalaBear with quintic extension",
            "hash": "Poseidon2", "quantum_security_bits_established": null},
        "bitvm_dispute_cost_measured": false, "records": records
    });
    fs::write(
        destination.join("report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
