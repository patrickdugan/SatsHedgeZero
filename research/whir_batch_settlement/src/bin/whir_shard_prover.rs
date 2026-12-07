//! Bounded single-shard CLI worker for the WHIR sharded proving coordinator.
//!
//! Subcommands:
//!   prepare-batch --scenario <three-party|demo-N> --out <batch.json>
//!   prove-anchor  --batch <batch.json> --out-dir <dir> [--gc-tuned] [--key-cache <dir>]
//!   prove-shard   --batch <batch.json> --start <i0> --end <i1> --out-dir <dir> [--gc-tuned] [--key-cache <dir>]
//!   cold-verify   --kind <journal_anchor|row_shard> --artifact-dir <dir> --vk-bin <vk.bin>
use std::{fs, path::PathBuf, process::ExitCode};

use shz_whir_batch_settlement::{
    build_demo_batch_inputs, build_three_party_clearing_inputs,
    shard::{
        PreparedBatchFile, cold_verify_artifact, prepare_batch_file, prove_journal_anchor,
        prove_row_shard,
    },
};

fn flag_val(args: &[String], name: &str) -> Result<String, String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .ok_or_else(|| format!("missing required flag {name}"))
}

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn run() -> Result<serde_json::Value, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args
        .first()
        .ok_or("expected subcommand: prepare-batch | prove-anchor | prove-shard | cold-verify")?;
    match sub.as_str() {
        "prepare-batch" => {
            let scenario = flag_val(&args, "--scenario")?;
            let out = PathBuf::from(flag_val(&args, "--out")?);
            let inputs = if scenario == "three-party" || scenario == "3party" {
                build_three_party_clearing_inputs()?.1
            } else if let Some(n_str) = scenario.strip_prefix("demo-") {
                let n: usize = n_str
                    .parse()
                    .map_err(|_| format!("invalid demo row count '{n_str}'"))?;
                build_demo_batch_inputs(n)?
            } else {
                return Err(format!("unknown scenario '{scenario}'"));
            };
            let prepared = prepare_batch_file(&inputs)?;
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
            }
            let bytes = serde_json::to_vec_pretty(&prepared).map_err(|e| format!("ser: {e}"))?;
            fs::write(&out, &bytes).map_err(|e| format!("write: {e}"))?;
            Ok(serde_json::json!({
                "ok": true,
                "label": prepared.label,
                "rows": prepared.rows,
                "journal_sha256_hex": prepared.journal_sha256_hex,
                "initial_chain_hex": prepared.initial_chain_hex,
                "final_chain_hex": prepared.final_chain_hex,
                "final_totals": prepared.final_totals,
                "out_path": out.to_string_lossy(),
            }))
        }
        "prove-anchor" => {
            let batch_path = PathBuf::from(flag_val(&args, "--batch")?);
            let out_dir = PathBuf::from(flag_val(&args, "--out-dir")?);
            let gc_tuned = has_flag(&args, "--gc-tuned");
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let batch: PreparedBatchFile = serde_json::from_slice(
                &fs::read(&batch_path).map_err(|e| format!("read batch: {e}"))?,
            )
            .map_err(|e| format!("parse batch: {e}"))?;
            prove_journal_anchor(&batch, &out_dir, gc_tuned, key_cache.as_deref())
        }
        "prove-shard" => {
            let batch_path = PathBuf::from(flag_val(&args, "--batch")?);
            let start: usize = flag_val(&args, "--start")?
                .parse()
                .map_err(|_| "invalid --start")?;
            let end: usize = flag_val(&args, "--end")?
                .parse()
                .map_err(|_| "invalid --end")?;
            let out_dir = PathBuf::from(flag_val(&args, "--out-dir")?);
            let gc_tuned = has_flag(&args, "--gc-tuned");
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let batch: PreparedBatchFile = serde_json::from_slice(
                &fs::read(&batch_path).map_err(|e| format!("read batch: {e}"))?,
            )
            .map_err(|e| format!("parse batch: {e}"))?;
            prove_row_shard(&batch, start, end, &out_dir, gc_tuned, key_cache.as_deref())
        }
        "cold-verify" => {
            let kind = flag_val(&args, "--kind")?;
            let artifact_dir = PathBuf::from(flag_val(&args, "--artifact-dir")?);
            let vk_bin = PathBuf::from(flag_val(&args, "--vk-bin")?);
            cold_verify_artifact(&artifact_dir, &vk_bin, &kind)
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(val) => {
            println!("{}", serde_json::to_string(&val).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("whir_shard_prover error: {e}");
            ExitCode::FAILURE
        }
    }
}
