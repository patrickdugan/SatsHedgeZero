use shz_nova_bitvm::{decode_batch, decode_journal, encode_batch, verify_batch_bytes};
use shz_proof_runtime::*;

fn inputs() -> (Vec<Vec<u8>>, Manifest) {
    let witnesses = synthetic_chain(5, 2).unwrap();
    let jobs: Vec<_> = witnesses
        .iter()
        .map(|w| {
            BatchPin::new(
                raw_sha256(w),
                w.len() as u32,
                verify_batch_bytes(w).unwrap(),
            )
            .unwrap()
        })
        .collect();
    let initial = decode_journal(&jobs[0].expected_journal)
        .unwrap()
        .old_nullifier_root;
    let manifest = Manifest::new(
        [7; 32],
        BackendId::NativeReplayV1,
        initial,
        ResourceLimits {
            workers: 2,
            estimated_peak_bytes_per_worker: 64 * 1024 * 1024,
            memory_budget_bytes: 128 * 1024 * 1024,
        },
        jobs,
    )
    .unwrap();
    (witnesses, manifest)
}

#[test]
fn exact_journals_and_nova_exports_agree() {
    let (witnesses, manifest) = inputs();
    for (pin, witness) in manifest.jobs.iter().zip(witnesses) {
        let export = export_nova(pin, &witness).unwrap();
        assert_eq!(export.journal.len(), 276);
        assert_eq!(export.journal, pin.expected_journal);
        assert_eq!(
            export.expected.step_count as usize,
            export.row_transcripts_hex.len()
        );
        assert!(export.row_transcripts_hex.iter().all(|s| s.len() == 1200));
        assert!(export.external_verification_required);
        assert!(!export.expected.honesty.nova_snark_verified);
    }
}

#[test]
fn deterministic_schedule_and_resume_equal_uninterrupted_run() {
    let (witnesses, manifest) = inputs();
    assert_eq!(manifest.schedule().unwrap(), vec![vec![0, 1], vec![2]]);
    assert_eq!(manifest.total_rows().unwrap(), 5);
    let pin = manifest.digest().unwrap();
    let mut full = NativeRuntime::new(manifest.clone(), pin).unwrap();
    for witness in &witnesses {
        full.execute_next(witness).unwrap();
    }
    let mut interrupted = NativeRuntime::new(manifest.clone(), pin).unwrap();
    interrupted.execute_next(&witnesses[0]).unwrap();
    let bytes = serde_json::to_vec(interrupted.checkpoint()).unwrap();
    let checkpoint = Checkpoint::from_json(&bytes).unwrap();
    let mut replayed = 0;
    let mut resumed = NativeRuntime::resume(manifest, pin, checkpoint, |i| {
        replayed += 1;
        Ok(witnesses[i].clone())
    })
    .unwrap();
    assert_eq!(replayed, 1);
    for w in &witnesses[1..] {
        resumed.execute_next(w).unwrap();
    }
    assert_eq!(
        resumed.completed_record().unwrap(),
        full.completed_record().unwrap()
    );
    let record = resumed.completed_record().unwrap();
    assert!(record.native_statement_verified);
    assert!(!record.succinct_proof_verified);
    assert!(!record.recursive_proof_verified);
    assert!(!record.post_quantum_settlement_verified);
}

#[test]
fn witness_mutation_does_not_advance_runtime() {
    let (mut witnesses, manifest) = inputs();
    let mut runtime = NativeRuntime::new(manifest.clone(), manifest.digest().unwrap()).unwrap();
    let before = runtime.checkpoint().clone();
    witnesses[0][200] ^= 1;
    assert!(runtime.execute_next(&witnesses[0]).is_err());
    assert_eq!(runtime.checkpoint(), &before);
    assert!(runtime.completed_record().is_err());
}

#[test]
fn updated_digest_cannot_hide_an_invalid_signature() {
    let (mut witnesses, mut manifest) = inputs();
    let mut batch = decode_batch(&witnesses[0]).unwrap();
    batch.rows[0].batch_signatures[0][0] ^= 1;
    witnesses[0] = encode_batch(&batch).unwrap();
    manifest.jobs[0].witness_sha256 = raw_sha256(&witnesses[0]);
    let mut runtime = NativeRuntime::new(manifest.clone(), manifest.digest().unwrap()).unwrap();
    assert!(runtime.execute_next(&witnesses[0]).is_err());
}

#[test]
fn sequence_discontinuity_and_duplicate_jobs_reject() {
    let (_, manifest) = inputs();
    let mut reordered = manifest.clone();
    reordered.jobs.swap(0, 1);
    assert!(reordered.validate().is_err());
    let mut duplicate = manifest.clone();
    duplicate.jobs.push(duplicate.jobs[0].clone());
    assert!(duplicate.validate().is_err());
    let mut changed_root = manifest;
    changed_root.initial_nullifier_root[0] ^= 1;
    assert!(changed_root.validate().is_err());
}

#[test]
fn manifest_and_checkpoint_substitution_reject() {
    let (witnesses, manifest) = inputs();
    let pin = manifest.digest().unwrap();
    let mut changed = manifest.clone();
    changed.deployment_id[0] ^= 1;
    assert!(NativeRuntime::new(changed, pin).is_err());
    let mut runtime = NativeRuntime::new(manifest.clone(), pin).unwrap();
    runtime.execute_next(&witnesses[0]).unwrap();
    for mutation in 0..5 {
        let mut checkpoint = runtime.checkpoint().clone();
        match mutation {
            0 => checkpoint.chain_digest[0] ^= 1,
            1 => checkpoint.completed[0].row_count += 1,
            2 => checkpoint.completed[0].job_index += 1,
            3 => checkpoint.backend = BackendId::WarpV1,
            _ => checkpoint.manifest_digest[0] ^= 1,
        }
        assert!(
            NativeRuntime::resume(manifest.clone(), pin, checkpoint, |i| Ok(
                witnesses[i].clone()
            ))
            .is_err()
        );
    }
}

#[test]
fn checkpoint_resume_revalidates_witnesses() {
    let (witnesses, manifest) = inputs();
    let pin = manifest.digest().unwrap();
    let mut runtime = NativeRuntime::new(manifest.clone(), pin).unwrap();
    runtime.execute_next(&witnesses[0]).unwrap();
    assert!(
        NativeRuntime::resume(manifest, pin, runtime.checkpoint().clone(), |i| {
            let mut bytes = witnesses[i].clone();
            bytes[300] ^= 1;
            Ok(bytes)
        })
        .is_err()
    );
}

#[test]
fn concurrent_wave_matches_ordered_replay_and_commits_atomically() {
    let (witnesses, manifest) = inputs();
    let pin = manifest.digest().unwrap();
    let mut serial = NativeRuntime::new(manifest.clone(), pin).unwrap();
    for witness in &witnesses {
        serial.execute_next(witness).unwrap();
    }
    let mut parallel = NativeRuntime::new(manifest.clone(), pin).unwrap();
    let mut bad_wave = witnesses[..2].to_vec();
    bad_wave[1][200] ^= 1;
    let before = parallel.checkpoint().clone();
    assert!(parallel.execute_wave(&bad_wave).is_err());
    assert_eq!(parallel.checkpoint(), &before);
    assert!(parallel.execute_wave(&witnesses).is_err());
    parallel.execute_wave(&witnesses[..2]).unwrap();
    parallel.execute_wave(&witnesses[2..]).unwrap();
    assert_eq!(serial.checkpoint(), parallel.checkpoint());
    assert!(parallel.execute_wave(&witnesses[..1]).is_err());
}

#[test]
fn unavailable_backends_never_fall_back_to_native() {
    let (_, mut manifest) = inputs();
    for backend in [
        BackendId::NovaV2,
        BackendId::WarpV1,
        BackendId::ArcV1,
        BackendId::SpartanWhirV1,
        BackendId::StwoV1,
        BackendId::Plonky3V1,
    ] {
        manifest.backend = backend;
        assert!(matches!(
            NativeRuntime::new(manifest.clone(), manifest.digest().unwrap()),
            Err(RuntimeError::BackendUnavailable(_))
        ));
        assert!(!backend_status(backend).post_quantum_settlement_qualified);
    }
}

#[test]
fn resource_and_codec_bounds_are_checked() {
    let (_, mut manifest) = inputs();
    manifest.limits.workers = 3;
    assert!(manifest.validate().is_err());
    manifest.limits.workers = 0;
    assert!(manifest.validate().is_err());
    assert!(synthetic_chain(0, 1).is_err());
    assert!(synthetic_chain(1, 33).is_err());
    let (_, manifest) = inputs();
    let encoded = serde_json::to_vec(&manifest).unwrap();
    assert_eq!(Manifest::from_json(&encoded).unwrap(), manifest);
    let mut unknown: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    unknown["secret_override"] = serde_json::json!(true);
    assert!(Manifest::from_json(&serde_json::to_vec(&unknown).unwrap()).is_err());
    assert!(Manifest::from_json(&[encoded, b"null".to_vec()].concat()).is_err());
    let mut bad = manifest.jobs[0].clone();
    bad.expected_journal.push(0);
    assert!(BatchPin::new(bad.witness_sha256, bad.witness_bytes, bad.expected_journal).is_err());
}
