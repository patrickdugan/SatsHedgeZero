//! Native orchestration measurements. Invoke with an output directory and
//! comma-separated total row counts. Every reported proof flag remains false.
use serde_json::json;
use shz_nova_bitvm::{decode_journal, verify_batch_bytes};
use shz_proof_runtime::*;
use std::{fs, path::PathBuf, time::Instant};

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let out = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "pq-runtime-results".to_owned()),
    );
    let sizes = args.next().unwrap_or_else(|| "64,256,1024,4096".to_owned());
    if args.next().is_some() {
        return Err("usage: benchmark [output_dir] [64,256,1024,4096]".into());
    }
    fs::create_dir_all(&out)?;
    let mut measurements = Vec::new();
    for size in sizes.split(',') {
        let rows: usize = size.parse()?;
        let fixture_start = Instant::now();
        let witnesses = synthetic_chain(rows, 32)?;
        let mut pins = Vec::new();
        for witness in &witnesses {
            pins.push(BatchPin::new(
                raw_sha256(witness),
                witness.len() as u32,
                verify_batch_bytes(witness)?,
            )?);
        }
        let fixture_seconds = fixture_start.elapsed().as_secs_f64();
        let initial = decode_journal(&pins[0].expected_journal)?.old_nullifier_root;
        let manifest = Manifest::new(
            [0x50; 32],
            BackendId::NativeReplayV1,
            initial,
            ResourceLimits {
                workers: 1,
                estimated_peak_bytes_per_worker: 512 * 1024 * 1024,
                memory_budget_bytes: TARGET_GPU_BYTES,
            },
            pins,
        )?;
        let manifest_pin = manifest.digest()?;
        let case_dir = out.join(format!("rows-{rows}"));
        fs::create_dir_all(&case_dir)?;
        fs::write(
            case_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        fs::write(
            case_dir.join("manifest.sha256"),
            format!("{}\n", hex::encode(manifest_pin)),
        )?;
        let started = Instant::now();
        let mut runtime = NativeRuntime::new(manifest.clone(), manifest_pin)?;
        for (index, witness) in witnesses.iter().enumerate() {
            runtime.execute_next(witness)?;
            // Durable driver writes each completed prefix before starting the next leaf.
            let temp = case_dir.join("checkpoint.tmp");
            fs::write(&temp, serde_json::to_vec_pretty(runtime.checkpoint())?)?;
            fs::File::open(&temp)?.sync_all()?;
            fs::rename(temp, case_dir.join("checkpoint.json"))?;
            #[cfg(unix)]
            fs::File::open(&case_dir)?.sync_all()?;
            if index == 0 {
                fs::write(case_dir.join("leaf-0.lnmbat01"), witness)?;
                fs::write(
                    case_dir.join("leaf-0.journal"),
                    &manifest.jobs[0].expected_journal,
                )?;
                fs::write(
                    case_dir.join("leaf-0.nova-export.json"),
                    serde_json::to_vec_pretty(&export_nova(&manifest.jobs[0], witness)?)?,
                )?;
            }
        }
        let native_seconds = started.elapsed().as_secs_f64();
        let resume_started = Instant::now();
        let resumed = NativeRuntime::resume(
            manifest.clone(),
            manifest_pin,
            runtime.checkpoint().clone(),
            |i| Ok(witnesses[i].clone()),
        )?;
        let resume_seconds = resume_started.elapsed().as_secs_f64();
        assert_eq!(resumed.completed_record()?, runtime.completed_record()?);
        let mut bad = witnesses[0].clone();
        bad[200] ^= 1;
        let invalid_transition_rejected = manifest.jobs[0].verify_witness(&bad).is_err();
        if !invalid_transition_rejected {
            return Err("invalid witness accepted".into());
        }
        measurements.push(json!({
            "total_rows": rows, "leaf_batches": witnesses.len(), "max_rows_per_leaf": 32,
            "fixture_and_pin_seconds_excluded": fixture_seconds,
            "native_replay_and_checkpoint_seconds": native_seconds,
            "native_leaf_batches_per_second": witnesses.len() as f64 / native_seconds,
            "resume_replay_seconds": resume_seconds,
            "witness_bytes": witnesses.iter().map(Vec::len).sum::<usize>(),
            "journal_bytes_per_leaf": 276, "cryptographic_proof_bytes": null,
            "measured_gpu_peak_bytes": null, "measured_rss_bytes": null,
            "invalid_transition_rejected": invalid_transition_rejected,
            "record": runtime.completed_record()?
        }));
    }
    let report = json!({
        "schema": "shz-pq-prove-01/native-runtime/v1", "host_arch": std::env::consts::ARCH,
        "host_os": std::env::consts::OS, "fixture_keys_public": true,
        "backend": "native-replay-v1", "relation": "complete native LNMBAT01 verifier",
        "gpu_used": false, "snark_or_stark_produced": false,
        "recursive_proof_produced": false, "bitvm_dispute_cost_measured": false,
        "qualification_targets": {"hardware": "RTX 5080", "memory_bytes": TARGET_GPU_BYTES,
            "batches_per_second": TARGET_BATCHES_PER_SECOND, "status": "unmeasured for cryptographic backend"},
        "measurements": measurements
    });
    fs::write(out.join("report.json"), serde_json::to_vec_pretty(&report)?)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
