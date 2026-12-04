//! Initial batch of the actual Nova v2 transcript/accounting relation, 1..32 rows.
#![recursion_limit = "256"]
use bincode::Options;
use p3_field::PrimeCharacteristicRing;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shz_spartan_whir_smoke::nova_initial_batch;
use spartan_whir::{
    MatrixClosingMode, PoseidonProof, PoseidonSpartanProtocol, PoseidonVerifyingKey,
    QuinticExtension, SecurityConfig, SoundnessAssumption, SpartanSnarkConfig, engine::F,
    recommended_quintic_whir_params, validate_satisfaction,
};
use std::{fs, path::PathBuf, time::Instant};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn unhex<const N: usize>(value: &Value) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let text = value.as_str().ok_or("expected hex string")?;
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("wrong hex encoding".into());
    }
    let mut bytes = [0; N];
    for i in 0..N {
        bytes[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(bytes)
}
fn peak_rss() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|kb| kb * 1024)
}
fn save(path: &std::path::Path, value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn configuration(shape: &spartan_whir::R1csShape<F>) -> SpartanSnarkConfig {
    SpartanSnarkConfig {
        matrix_closing: MatrixClosingMode::DirectSparse,
        security: SecurityConfig {
            security_level_bits: 116,
            merkle_security_bits: 116,
            soundness_assumption: SoundnessAssumption::JohnsonBound,
        },
        whir_params: recommended_quintic_whir_params(
            shape
                .num_vars
                .max(shape.num_io + 1)
                .next_power_of_two()
                .ilog2() as usize,
        ),
        spark_whir_params: None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    type Protocol = PoseidonSpartanProtocol<QuinticExtension>;
    let mut args = std::env::args().skip(1);
    let input =
        PathBuf::from(args.next().ok_or(
            "usage: nova_row EXPORT_JSON EXPECTED_EXPORT_SHA256 OUTPUT_DIR synthesize|key|prove|verify [EXPECTED_PROOF_SHA256 EXPECTED_VK_SHA256]",
        )?);
    let input_pin = args
        .next()
        .ok_or("expected independent export SHA-256 pin")?;
    let destination = PathBuf::from(args.next().ok_or("expected output directory")?);
    let mode = args.next().ok_or("expected synthesize, key, prove or verify")?;
    let verification_pins = if mode == "verify" {
        Some((
            args.next().ok_or("missing expected proof pin")?,
            args.next().ok_or("missing expected key pin")?,
        ))
    } else {
        None
    };
    if args.next().is_some() || !["synthesize", "key", "prove", "verify"].contains(&mode.as_str()) {
        return Err("invalid command line".into());
    }
    if mode != "verify"
        && [
            "report.json",
            "proof.bin",
            "verifying-key.bin",
            "public-inputs.bin",
            "public-inputs.json",
            "verification.json",
        ]
        .iter()
        .any(|name| destination.join(name).exists())
    {
        return Err(
            "output directory already contains a proof attempt; use a fresh directory".into(),
        );
    }
    let bytes = fs::read(input)?;
    if bytes.len() > 1_048_576 || digest(&bytes) != input_pin {
        return Err("export digest/length mismatch".into());
    }
    let export: Value = serde_json::from_slice(&bytes)?;
    let expected = &export["expected"];
    let rows = expected["step_count"]
        .as_u64()
        .filter(|n| (1..=32).contains(n))
        .ok_or("expected 1..32 rows")? as usize;
    if expected["relation_version"] != "lnmarkets/sha256-transcript-accounting/v2"
        || expected["journal_len"] != 276
        || export["row_transcripts_hex"].as_array().map(Vec::len) != Some(rows)
        || expected["row_transcript_digests_hex"]
            .as_array()
            .map(Vec::len)
            != Some(rows)
        || export["external_verification_required"] != true
    {
        return Err("expected bounded Nova v2 native export".into());
    }
    let journal: [u8; 276] = export["journal"]
        .as_array()
        .ok_or("missing journal")?
        .iter()
        .map(|v| {
            v.as_u64()
                .filter(|x| *x < 256)
                .map(|x| x as u8)
                .ok_or("non-byte journal")
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| "journal must be exactly 276 bytes")?;
    let transcripts = (0..rows)
        .map(|i| unhex::<600>(&export["row_transcripts_hex"][i]))
        .collect::<Result<Vec<_>, _>>()?;
    let journal_sha = unhex::<32>(&expected["journal_sha256_hex"])?;
    let initial = &expected["initial_state"];
    let final_state = &expected["final_state"];
    let initial_chain = unhex::<32>(&initial["transcript_chain_digest_hex"])?;
    let final_chain = unhex::<32>(&final_state["transcript_chain_digest_hex"])?;
    let transcript_shas = (0..rows)
        .map(|i| unhex::<32>(&expected["row_transcript_digests_hex"][i]))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = u64::from_le_bytes(journal[40..48].try_into()?);
    let low = u128::from_le_bytes(journal_sha[..16].try_into()?).to_string();
    let high = u128::from_le_bytes(journal_sha[16..].try_into()?).to_string();
    for state in [initial, final_state] {
        if state["epoch"] != epoch
            || state["journal_sha_low128_le"] != low
            || state["journal_sha_high128_le"] != high
        {
            return Err("native state digest/epoch mismatch".into());
        }
    }
    if initial["count"] != 0 || final_state["count"] != rows as u64 {
        return Err("initial batch count mismatch".into());
    }
    for (name, offset) in [
        ("total_collateral", 252),
        ("total_payout", 260),
        ("total_fee", 268),
    ] {
        if initial[name] != 0
            || final_state[name] != u64::from_le_bytes(journal[offset..offset + 8].try_into()?)
        {
            return Err("native cumulative amount mismatch".into());
        }
    }
    fs::create_dir_all(&destination)?;
    let total_start = Instant::now();
    let started = Instant::now();
    let (shape, witness, public, chain_wires) = nova_initial_batch(
        &journal,
        &transcripts,
        &journal_sha,
        &initial_chain,
        &final_chain,
        &transcript_shas,
    );
    let synthesis_seconds = started.elapsed().as_secs_f64();
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("native relation mismatch: {e:?}"))?;
    let mut rejection_checks = Vec::new();
    for (name, index) in [
        ("journal_public_byte", 0),
        ("journal_digest", 276),
        ("initial_chain", 308),
        ("final_chain", 340),
        ("transcript_digest", 372),
        ("final_payout", 260),
    ] {
        let mut wrong = public.clone();
        wrong[index] += F::ONE;
        let rejected = validate_satisfaction(&shape, &witness, &wrong).is_err();
        if !rejected {
            return Err(format!("accepted changed {name}").into());
        }
        rejection_checks.push(json!({"mutation":name,"r1cs_rejected":rejected}));
    }
    for row in 0..rows {
        for (name, byte) in [
            ("signed_transcript_signature", 110),
            ("transcript_trader_amount", 532),
            ("funding_outpoint", 564),
            ("amount_bit_51", 538),
        ] {
            let mut wrong = witness.clone();
            let bit = if name == "amount_bit_51" { 3 } else { 0 };
            let wire = 276 * 8 + row * 600 * 8 + byte * 8 + bit;
            wrong.w[wire] = F::ONE - wrong.w[wire];
            let rejected = validate_satisfaction(&shape, &wrong, &public).is_err();
            if !rejected {
                return Err(format!("accepted changed {name}").into());
            }
            rejection_checks.push(json!({"mutation":name,"row":row,"r1cs_rejected":rejected}));
        }
    }
    for (row, wire) in chain_wires.iter().take(rows - 1).enumerate() {
        let mut wrong = witness.clone();
        wrong.w[*wire] = F::ONE - wrong.w[*wire];
        if validate_satisfaction(&shape, &wrong, &public).is_ok() {
            return Err("changed predecessor chain accepted".into());
        }
        rejection_checks.push(
            json!({"mutation":"next_row_predecessor_chain","row":row+1,"r1cs_rejected":true}),
        );
    }
    let configuration = configuration(&shape);
    if let Some((proof_pin, key_pin)) = verification_pins {
        let proof_path = destination.join("proof.bin");
        if fs::metadata(&proof_path)?.len() > 16 * 1024 * 1024 {
            return Err("proof exceeds bounded reader".into());
        }
        let encoded = fs::read(proof_path)?;
        if digest(&encoded) != proof_pin {
            return Err("proof differs from independent pin".into());
        }
        // Reconstruct the key from the reviewed circuit. This lets retained
        // proofs be replayed without checking a 70+ MB matrix key into git.
        let (pk, vk) = Protocol::setup_with_config(&shape, &configuration)
            .map_err(|e| format!("verification key setup: {e:?}"))?;
        drop(pk);
        let key = bincode::serialize(&vk)?;
        if digest(&key) != key_pin {
            return Err("reconstructed key differs from independent pin".into());
        }
        let proof: PoseidonProof<QuinticExtension> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(16 * 1024 * 1024)
            .reject_trailing_bytes()
            .deserialize(&encoded)?;
        vk.verify(&public, &proof)
            .map_err(|e| format!("retained proof: {e:?}"))?;
        let receipt = json!({"schema":"shz-pq-prove-01/nova-v2-retained-proof/v1","rows":rows,"proof_verified":true,"verifier_key_regenerated_from_circuit":true,"export_sha256":input_pin,"proof_sha256":proof_pin,"verifier_key_sha256":key_pin,"external_native_validation_required":true,"recursive_accumulation":false,"quantum_security_bits_established":null,"wall_seconds":total_start.elapsed().as_secs_f64(),"measured_peak_rss_bytes":peak_rss()});
        save(&destination.join("verification.json"), &receipt)?;
        println!("{}", serde_json::to_string_pretty(&receipt)?);
        return Ok(());
    }
    let encoded_public = bincode::serialize(&public)?;
    let mut report = json!({
        "schema":"shz-pq-prove-01/nova-v2-initial-batch/v1",
        "relation":"shz/nova-v2-initial-batch/koalabear/v1",
        "native_relation":"lnmarkets/sha256-transcript-accounting/v2",
        "upstream_commit":"14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
        "export_sha256":input_pin,"journal_bytes":276,"journal_sha256":hex(&journal_sha),
        "transcript_bytes_per_row":600,"rows":rows,"constraints":shape.num_cons,"witness_variables":shape.num_vars,
        "public_field_elements":public.len(),"nonzero_matrix_entries":shape.a.entries.len()+shape.b.entries.len()+shape.c.entries.len(),
        "public_inputs_sha256":digest(&encoded_public),"public_inputs_bytes":encoded_public.len(),
        "padded_witness_variables":shape.num_vars.max(shape.num_io+1).next_power_of_two(),"padded_constraints":shape.num_cons.next_power_of_two(),
        "whir_parameters":{"pow_bits":configuration.whir_params.pow_bits,"folding_factor":configuration.whir_params.folding_factor,"starting_log_inv_rate":configuration.whir_params.starting_log_inv_rate,"rs_domain_initial_reduction_factor":configuration.whir_params.rs_domain_initial_reduction_factor,"folding_schedule":format!("{:?}",configuration.whir_params.folding_schedule)},
        "synthesis_seconds":synthesis_seconds,"measured_peak_rss_bytes":peak_rss(),
        "r1cs_satisfied":true,"adversarial_checks":rejection_checks,
        "proof_verified":false,"persisted_proof_verified":false,"proves_journal_hash":false,"circuit_includes_journal_hash":true,
        "full_signature_or_nullifier_relation_in_circuit":false,"external_native_validation_required":true,
        "initial_state_unrolled":true,"recursive_accumulation":false,"zero_knowledge_mode":false,
        "gpu_used":false,"hardware_5080_measured":false,"measured_peak_gpu_bytes":null,
        "bitvm_dispute_cost_measured":false,"samples_per_case":1,"timings_are_diagnostic":true,
        "security":{"configured_classical_bits":116,"soundness_assumption":"JohnsonBound","field":"KoalaBear with quintic extension","hash":"Poseidon2","quantum_security_bits_established":null},
        "status":"synthesized"
    });
    save(&destination.join("report.json"), &report)?;
    eprintln!(
        "Synthesis: {} constraints, {} variables, {} matrix terms; {:.3}s; peak RSS {:?}",
        shape.num_cons,
        shape.num_vars,
        report["nonzero_matrix_entries"],
        synthesis_seconds,
        peak_rss()
    );
    fs::write(destination.join("public-inputs.bin"), &encoded_public)?;
    save(
        &destination.join("public-inputs.json"),
        &json!({"layout":"journal[276],journal_sha256[32],initial_chain[32],final_chain[32],transcript_sha256[32] per row","journal_hex":hex(&journal),"journal_sha256":hex(&journal_sha),"initial_chain":hex(&initial_chain),"final_chain":hex(&final_chain),"transcript_sha256":transcript_shas.iter().map(|d| hex(d)).collect::<Vec<_>>()}),
    )?;
    if mode == "synthesize" {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    report["status"] = json!("setup_started");
    save(&destination.join("report.json"), &report)?;
    if mode == "key" {
        // Independently derive the circuit key using a different native fixture.
        // The resulting digest is a research pin, not a deployment attestation.
        drop(witness);
        drop(public);
        let started = Instant::now();
        let (pk, vk) = Protocol::setup_with_config(&shape, &configuration)
            .map_err(|e| format!("independent key setup: {e:?}"))?;
        drop(pk);
        drop(shape);
        let key = bincode::serialize(&vk)?;
        report["setup_seconds"] = json!(started.elapsed().as_secs_f64());
        report["verifier_key_bytes"] = json!(key.len());
        report["verifier_key_sha256"] = json!(digest(&key));
        report["measured_peak_rss_bytes"] = json!(peak_rss());
        report["total_seconds"] = json!(total_start.elapsed().as_secs_f64());
        report["status"] = json!("key_derived");
        save(&destination.join("report.json"), &report)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let started = Instant::now();
    let (pk, vk) =
        Protocol::setup_with_config(&shape, &configuration).map_err(|e| format!("setup: {e:?}"))?;
    report["setup_seconds"] = json!(started.elapsed().as_secs_f64());
    drop(shape);
    report["status"] = json!("proving_started");
    report["measured_peak_rss_bytes"] = json!(peak_rss());
    save(&destination.join("report.json"), &report)?;
    eprintln!("Setup complete; proving with peak RSS {:?}", peak_rss());
    let started = Instant::now();
    let proof = pk
        .prove(witness, public.clone())
        .map_err(|e| format!("prove: {e:?}"))?;
    report["prove_seconds"] = json!(started.elapsed().as_secs_f64());
    drop(pk);
    let started = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("verify: {e:?}"))?;
    report["verify_seconds"] = json!(started.elapsed().as_secs_f64());
    report["proof_verified"] = json!(true);
    report["proves_journal_hash"] = json!(true);
    for (name, index) in [
        ("journal_public_byte", 0),
        ("journal_digest", 276),
        ("initial_chain", 308),
        ("final_chain", 340),
        ("transcript_digest", 372),
        ("final_payout", 260),
    ] {
        let mut wrong = public.clone();
        wrong[index] += F::ONE;
        if vk.verify(&wrong, &proof).is_ok() {
            return Err(format!("proof accepted changed {name}").into());
        }
        report["adversarial_checks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"mutation":name,"proof_rejected":true}));
    }
    let encoded = bincode::serialize(&proof)?;
    let key = bincode::serialize(&vk)?;
    fs::write(destination.join("proof.bin"), &encoded)?;
    fs::write(destination.join("verifying-key.bin"), &key)?;
    drop(vk);
    let mut restored: PoseidonVerifyingKey<QuinticExtension> = bincode::deserialize(&key)?;
    restored
        .authenticate()
        .map_err(|e| format!("key authentication: {e:?}"))?;
    let mut proof: PoseidonProof<QuinticExtension> = bincode::deserialize(&encoded)?;
    restored
        .verify(&public, &proof)
        .map_err(|e| format!("persisted proof: {e:?}"))?;
    let mut roots = proof.instance.witness_commitment.clone().into_roots();
    roots[0][0] += F::ONE;
    proof.instance.witness_commitment = roots.into();
    if restored.verify(&public, &proof).is_ok() {
        return Err("changed commitment accepted".into());
    }
    report["adversarial_checks"]
        .as_array_mut()
        .unwrap()
        .push(json!({"mutation":"witness_commitment","proof_rejected":true}));
    report["persisted_proof_verified"] = json!(true);
    report["proof_bytes"] = json!(encoded.len());
    report["proof_sha256"] = json!(digest(&encoded));
    report["verifier_key_bytes"] = json!(key.len());
    report["verifier_key_sha256"] = json!(digest(&key));
    report["measured_peak_rss_bytes"] = json!(peak_rss());
    report["total_seconds"] = json!(total_start.elapsed().as_secs_f64());
    report["status"] = json!("proof_verified");
    save(&destination.join("report.json"), &report)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
