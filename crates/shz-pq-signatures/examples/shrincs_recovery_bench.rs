use rand_core::OsRng;
use serde_json::{Value, json};
use shz_pq_signatures::{
    Action, Envelope, Intent, ManagedShrincs, Policy, ShrincsStructure, Signature, SigningKey,
};
use std::{path::PathBuf, time::Instant};

fn update(sample: usize, revision: u64) -> Intent<'static> {
    let mut request_id = [0; 32];
    request_id[..8].copy_from_slice(&(sample as u64).to_be_bytes());
    request_id[8..16].copy_from_slice(&revision.to_be_bytes());
    Intent {
        deployment: [1; 32],
        principal: [2; 32],
        request_id,
        action: Action::ChannelAcknowledgement,
        payload: b"synthetic paired channel commitment",
    }
}

fn measure(
    policy: &Policy,
    intent: &Intent<'_>,
    sign: impl FnOnce() -> Result<(Signature, Option<u64>), Box<dyn std::error::Error>>,
    expected_slot: Option<u64>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let (signature, slot) = sign()?;
    let bytes = signature.len();
    let encoded = Envelope::assemble(1, vec![signature])?.encode();
    let sign_ns = start.elapsed().as_nanos();
    assert_eq!(slot, expected_slot);
    let start = Instant::now();
    policy.verify(intent, &Envelope::decode(&encoded)?)?;
    let verify_ns = start.elapsed().as_nanos();
    Ok(json!({
        "slot": slot, "signature_bytes": bytes, "envelope_bytes": encoded.len(),
        "sign_and_encode_ns": sign_ns, "decode_and_verify_ns": verify_ns,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let primary = PathBuf::from(args.next().ok_or("expected primary state directory")?);
    let secondary = PathBuf::from(args.next().ok_or("expected secondary state directory")?);
    let count: usize = args
        .next()
        .ok_or("expected sample count")?
        .to_string_lossy()
        .parse()?;
    if count == 0 || args.next().is_some() {
        return Err("expected two state directories and a positive sample count".into());
    }
    let structure = ShrincsStructure::unbalanced(5);
    let mut samples = Vec::new();
    for sample in 0..count {
        let file = format!("synthetic-{sample}.counter");
        let a = primary.join(&file);
        let b = secondary.join(&file);
        let start = Instant::now();
        let (key, seed) = ManagedShrincs::create(1, structure, &a, &b, &mut OsRng)?;
        let keygen_and_initialize_ns = start.elapsed().as_nanos();
        let policy = Policy::all(1, vec![key.public_key().clone()])?;
        let mut signer = ManagedShrincs::open(&key, &a, &b)?;
        let budget = signer.budget();
        let mut stateful = Vec::new();
        for slot in 0..budget {
            let intent = update(sample, slot);
            stateful.push(measure(
                &policy,
                &intent,
                || Ok(signer.sign(&policy, &intent, &mut OsRng)?),
                Some(slot),
            )?);
        }
        let intent = update(sample, budget);
        let exhausted = measure(
            &policy,
            &intent,
            || Ok(signer.sign(&policy, &intent, &mut OsRng)?),
            None,
        )?;
        assert_eq!(signer.used_slots(), budget);
        drop(signer);
        let start = Instant::now();
        let restored = SigningKey::restore_shrincs(1, &seed, structure)?;
        let backup_restore_keygen_ns = start.elapsed().as_nanos();
        assert_eq!(restored.public_key(), key.public_key());
        let intent = update(sample, budget + 1);
        let backup = measure(
            &policy,
            &intent,
            || Ok((restored.sign(&policy, &intent, &mut OsRng)?, None)),
            None,
        )?;
        samples.push(json!({
            "keygen_and_initialize_ns": keygen_and_initialize_ns,
            "backup_restore_keygen_ns": backup_restore_keygen_ns,
            "stateful": stateful, "exhausted_stateless": exhausted, "seed_backup_stateless": backup,
            "journal_bytes": std::fs::metadata(&a)?.len() + std::fs::metadata(&b)?.len(),
        }));
    }
    println!(
        "{}",
        json!({
            "profile": "SHRINCS SHA-256 native reference",
            "depth": structure.depth(), "shape": "unbalanced", "stateful_budget": structure.budget(),
            "public_key_bytes": 48, "samples": samples,
            "timing_scope": "stateful signing includes two synchronous journal writes before cryptographic signing",
        })
    );
    Ok(())
}
