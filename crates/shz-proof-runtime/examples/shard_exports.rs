//! Produce a trusted synthetic plan for independently signed native leaves.
//! Do not run on real funds. Each leaf keeps its own journal and signatures.
use serde_json::json;
use shz_nova_bitvm::{decode_journal, verify_batch_bytes};
use shz_proof_runtime::*;
use std::{fs, path::PathBuf};

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let out = PathBuf::from(args.next().ok_or("usage: shard_exports OUT TOTAL_ROWS ROWS_PER_LEAF")?);
    let rows: usize = args.next().ok_or("missing total rows")?.parse()?;
    let leaf_size: usize = args.next().ok_or("missing leaf size")?.parse()?;
    if args.next().is_some() || rows == 0 || rows > 128 || leaf_size == 0 || leaf_size > 32 {
        return Err("invalid bounded synthetic workload".into());
    }
    fs::create_dir(&out)?;
    let witnesses = synthetic_chain(rows, leaf_size)?;
    let pins = witnesses.iter().map(|w| {
        BatchPin::new(raw_sha256(w), w.len() as u32, verify_batch_bytes(w)?)
    }).collect::<shz_proof_runtime::Result<Vec<_>>>()?;
    let manifest = Manifest::new(
        [0x50; 32], BackendId::NativeReplayV1,
        decode_journal(&pins[0].expected_journal)?.old_nullifier_root,
        ResourceLimits {
            workers: 1,
            estimated_peak_bytes_per_worker: 512 * 1024 * 1024,
            memory_budget_bytes: TARGET_GPU_BYTES,
        }, pins,
    )?;
    let manifest_pin = manifest.digest()?;
    let mut runtime = NativeRuntime::new(manifest.clone(), manifest_pin)?;
    let mut leaves = Vec::new();
    for (index, witness) in witnesses.iter().enumerate() {
        let receipt = runtime.execute_next(witness)?;
        let dir = out.join(format!("leaf-{index:04}"));
        fs::create_dir(&dir)?;
        let export = serde_json::to_vec_pretty(&export_nova(&manifest.jobs[index], witness)?)?;
        fs::write(dir.join("export.json"), &export)?;
        fs::write(dir.join("witness.bin"), witness)?;
        fs::write(dir.join("journal.bin"), &manifest.jobs[index].expected_journal)?;
        leaves.push(json!({
            "index": index, "rows": receipt.row_count,
            "export_sha256": hex::encode(raw_sha256(&export)),
            "witness_sha256": hex::encode(receipt.witness_sha256),
            "journal_sha256": hex::encode(receipt.journal_sha256)
        }));
    }
    let resumed = NativeRuntime::resume(
        manifest.clone(), manifest_pin, runtime.checkpoint().clone(),
        |i| Ok(witnesses[i].clone()),
    )?;
    assert_eq!(resumed.completed_record()?, runtime.completed_record()?);
    fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&manifest)?)?;
    fs::write(out.join("checkpoint.json"), serde_json::to_vec_pretty(runtime.checkpoint())?)?;
    let plan = serde_json::to_vec_pretty(&json!({
        "schema": "shz-pq-shards/native-synthetic-plan/v1",
        "fixture_keys_public": true,
        "native_manifest_digest": hex::encode(manifest_pin),
        "total_rows": rows,
        "rows_per_leaf": leaf_size,
        "leaves": leaves,
    }))?;
    fs::write(out.join("plan.json"), &plan)?;
    println!("{}", hex::encode(raw_sha256(&plan)));
    Ok(())
}
