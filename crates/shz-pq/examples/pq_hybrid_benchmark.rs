//! `cargo run -p shz-pq --release --example pq_hybrid_benchmark -- 32`
use shz_pq::{
    HybridSigningKey, Intent, IntentAction, IntentPolicy, SignedIntent,
    oracle::{OracleCertificate, OracleMember, OraclePolicy, OracleStatement, OracleVote},
};
use std::{hint::black_box, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iterations: u32 = std::env::args()
        .nth(1)
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(32);
    if iterations == 0 {
        return Err("iterations must be positive".into());
    }
    let start = Instant::now();
    let keys: Vec<_> = (0..5).map(|_| HybridSigningKey::generate()).collect();
    let keygen_us = start.elapsed().as_micros() as f64 / 5.0;
    let public = keys[0].public_key();
    let policy = IntentPolicy {
        chain_id: [1; 32],
        deployment_id: [2; 32],
        account_id: [3; 32],
        action: IntentAction::PlaceOrder,
        policy_hash: [4; 32],
        max_validity_seconds: 60,
    };
    let intent = Intent::new(&policy, &public, vec![42; 256], 0, 100, 160)?;
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(SignedIntent::sign(intent.clone(), &keys[0])?);
    }
    let sign_us = start.elapsed().as_micros() as f64 / iterations as f64;
    let signed = SignedIntent::sign(intent, &keys[0])?;
    let start = Instant::now();
    for _ in 0..iterations {
        signed.verify(&public, &policy, 110)?;
    }
    let verify_us = start.elapsed().as_micros() as f64 / iterations as f64;
    let members = keys
        .iter()
        .enumerate()
        .map(|(i, key)| OracleMember {
            signer_id: [i as u8 + 1; 32],
            public_key: key.public_key(),
        })
        .collect();
    let oracle_policy = OraclePolicy::new([1; 32], [2; 32], 7, members)?;
    let statement = OracleStatement::new(&oracle_policy, [8; 32], [9; 32], 100, 160)?;
    let votes: Result<Vec<_>, _> = keys
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, key)| OracleVote::sign(statement.clone(), [i as u8 + 1; 32], key))
        .collect();
    let certificate = OracleCertificate::new(statement, votes?);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(certificate.verify(&oracle_policy, 110)?);
    }
    let certificate_us = start.elapsed().as_micros() as f64 / iterations as f64;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema":"shz-pq-benchmark-v1", "iterations":iterations,
        "architecture":std::env::consts::ARCH, "os":std::env::consts::OS,
        "debug_assertions":cfg!(debug_assertions),
            "algorithm":"BIP340 + ML-DSA-65; both required", "backend":"PQClean portable C via pqcrypto-mldsa 0.1.2",
            "hybrid_keygen_us_mean":keygen_us, "hybrid_intent_sign_us_mean":sign_us,
            "hybrid_intent_verify_us_mean":verify_us, "three_member_certificate_verify_us_mean":certificate_us,
            "hybrid_public_key_bytes":32 + public.ml_dsa65.len(),
            "hybrid_signature_bytes":signed.signature.bip340.len()+signed.signature.ml_dsa65.len(),
            "intent_payload_bytes":signed.intent.payload.len(), "signed_intent_wire_bytes":signed.to_wire()?.len(),
            "three_member_certificate_wire_bytes":certificate.canonical_wire()?.len(),
            "measurement_scope":"single local process wall clock; throughput capacity and production SLAs unmeasured"
        }))?
    );
    Ok(())
}
