//! Bounded single-shard and persistent warm-worker CLI for the WHIR sharded proving coordinator.
//!
//! Subcommands:
//!   prepare-batch --scenario <three-party|demo-N> --out <batch.json>
//!   prove-anchor  --batch <batch.json> --out-dir <dir> [--gc-tuned] [--key-cache <dir>]
//!   prove-shard   --batch <batch.json> --start <i0> --end <i1> --out-dir <dir> [--gc-tuned] [--key-cache <dir>]
//!   cold-verify   --kind <journal_anchor|row_shard> --artifact-dir <dir> --vk-bin <vk.bin>
//!   warm-worker   --role <prover|verifier>  (NDJSON RPC on stdin/stdout; retains hydrated PK/VK)
use std::{
    fs,
    io::{self, BufRead, Write},
    path::PathBuf,
    process::ExitCode,
};

use serde::Deserialize;
use serde_json::json;
use shz_whir_batch_settlement::{
    WhirProfile,
    auction_relations::{
        AuctionProofWorkloadJson, AuctionRelationKind, cold_verify_auction_relation,
        prove_auction_relation,
    },
    build_three_party_clearing_inputs,
    experimental_micro::{
        cold_verify_micro_artifact, generate_micro_step_input, prove_micro_step_with_profile,
        synthesize_micro_r1cs,
    },
    probe_security_ceiling,
    shard::{
        DEFAULT_VRAM_CAP_MIB, PreparedBatchFile, ProverBackend, WarmProverState, WarmVerifierState,
        cold_verify_artifact, current_rss_bytes, peak_rss_bytes, prepare_batch_file,
        prepare_demo_batch_file, prove_journal_anchor_with_profile, prove_row_shard_with_backend,
    },
    synthetic::{SyntheticBatchSpec, SyntheticFamily, prepare_synthetic_batch_file},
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

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WorkerRequest {
    ProveAnchor {
        batch: PathBuf,
        out_dir: PathBuf,
        #[serde(default = "default_true")]
        gc_tuned: bool,
        #[serde(default)]
        whir_profile: Option<String>,
        key_cache: Option<PathBuf>,
    },
    ProveShard {
        batch: PathBuf,
        start: usize,
        end: usize,
        out_dir: PathBuf,
        #[serde(default = "default_true")]
        gc_tuned: bool,
        #[serde(default)]
        whir_profile: Option<String>,
        key_cache: Option<PathBuf>,
    },
    ProveAuctionRel {
        relation: String,
        workload: PathBuf,
        #[serde(default)]
        start: usize,
        #[serde(default)]
        end: usize,
        #[serde(default)]
        leaf_index: u32,
        #[serde(default)]
        leaf_size: usize,
        out_dir: PathBuf,
        #[serde(default)]
        whir_profile: Option<String>,
        key_cache: Option<PathBuf>,
    },
    ColdVerify {
        kind: String,
        artifact_dir: PathBuf,
        vk_bin: PathBuf,
    },
    Status,
    Shutdown,
}

fn default_true() -> bool {
    true
}

fn parse_backend_flags(args: &[String]) -> Result<ProverBackend, String> {
    let backend_name = flag_opt(args, "--backend").unwrap_or_else(|| "cpu".to_owned());
    let vram_cap_mib: u64 = match flag_opt(args, "--vram-cap-mib") {
        Some(v) => v.parse().map_err(|_| format!("invalid --vram-cap-mib '{v}'"))?,
        None => DEFAULT_VRAM_CAP_MIB,
    };
    ProverBackend::parse(&backend_name, vram_cap_mib)
}

fn run_warm_worker(role: &str, backend: ProverBackend) -> Result<(), String> {
    if role != "prover" && role != "verifier" {
        return Err(format!("invalid --role '{role}', expected 'prover' or 'verifier'"));
    }
    if role == "verifier" && backend != ProverBackend::Cpu {
        return Err("verifier worker is strictly CPU-only; GPU verification is forbidden".to_owned());
    }
    let mut prover = WarmProverState::with_backend(backend)?;
    let mut verifier = WarmVerifierState::new();
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("stdin read: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: WorkerRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = json!({"ok": false, "error": format!("invalid request JSON: {e}")});
                writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap())
                    .map_err(|we| format!("stdout write: {we}"))?;
                stdout.flush().map_err(|we| format!("stdout flush: {we}"))?;
                continue;
            }
        };

        let (resp, should_exit) = match req {
            WorkerRequest::Shutdown => (
                Ok(json!({
                    "ok": true,
                    "shutdown": true,
                    "role": role,
                    "tasks_served": if role == "prover" { prover.tasks_served } else { verifier.tasks_served },
                    "current_rss_bytes": current_rss_bytes(),
                    "peak_rss_bytes": peak_rss_bytes(),
                })),
                true,
            ),
            WorkerRequest::Status => (
                Ok(json!({
                    "ok": true,
                    "role": role,
                    "backend": backend.as_str(),
                    "vram_cap_mib": backend.vram_cap_mib(),
                    "active_key_tag": prover.active_key_tag(),
                    "cached_vk_count": verifier.cached_vk_count(),
                    "tasks_served": if role == "prover" { prover.tasks_served } else { verifier.tasks_served },
                    "current_rss_bytes": current_rss_bytes(),
                    "peak_rss_bytes": peak_rss_bytes(),
                })),
                false,
            ),
            WorkerRequest::ProveAnchor {
                batch,
                out_dir,
                gc_tuned,
                whir_profile,
                key_cache,
            } => {
                if role != "prover" {
                    (Err("verifier worker refuses prove_anchor".to_owned()), false)
                } else {
                    let prof = match whir_profile {
                        Some(ref s) => WhirProfile::parse(s),
                        None => Ok(if gc_tuned {
                            WhirProfile::GcTuned
                        } else {
                            WhirProfile::Recommended
                        }),
                    };
                    (
                        prof.and_then(|p| {
                            prover.prove_anchor_from_path_with_profile(
                                &batch,
                                &out_dir,
                                p,
                                key_cache.as_deref(),
                            )
                        }),
                        false,
                    )
                }
            }
            WorkerRequest::ProveShard {
                batch,
                start,
                end,
                out_dir,
                gc_tuned,
                whir_profile,
                key_cache,
            } => {
                if role != "prover" {
                    (Err("verifier worker refuses prove_shard".to_owned()), false)
                } else {
                    let prof = match whir_profile {
                        Some(ref s) => WhirProfile::parse(s),
                        None => Ok(if gc_tuned {
                            WhirProfile::GcTuned
                        } else {
                            WhirProfile::Recommended
                        }),
                    };
                    (
                        prof.and_then(|p| {
                            prover.prove_shard_from_path_with_profile(
                                &batch,
                                start,
                                end,
                                &out_dir,
                                p,
                                key_cache.as_deref(),
                            )
                        }),
                        false,
                    )
                }
            }
            WorkerRequest::ProveAuctionRel {
                relation,
                workload,
                start,
                end,
                leaf_index,
                leaf_size,
                out_dir,
                whir_profile,
                key_cache,
            } => {
                if role != "prover" {
                    (Err("verifier worker refuses prove_auction_rel".to_owned()), false)
                } else {
                    let res = AuctionRelationKind::parse(&relation).and_then(|kind| {
                        let p = match whir_profile {
                            Some(ref s) => WhirProfile::parse(s)?,
                            None => WhirProfile::GcTuned,
                        };
                        prover.prove_auction_relation_from_path(
                            kind,
                            &workload,
                            start,
                            end,
                            leaf_index,
                            leaf_size,
                            &out_dir,
                            p,
                            key_cache.as_deref(),
                        )
                    });
                    (res, false)
                }
            }
            WorkerRequest::ColdVerify {
                kind,
                artifact_dir,
                vk_bin,
            } => {
                if role != "verifier" {
                    (Err("prover worker refuses isolated cold_verify".to_owned()), false)
                } else {
                    (verifier.verify_artifact(&artifact_dir, &vk_bin, &kind), false)
                }
            }
        };

        let out_val = match resp {
            Ok(v) => v,
            Err(e) => json!({
                "ok": false,
                "verified": false,
                "error": e,
                "current_rss_bytes": current_rss_bytes(),
                "peak_rss_bytes": peak_rss_bytes(),
            }),
        };
        writeln!(stdout, "{}", serde_json::to_string(&out_val).unwrap())
            .map_err(|e| format!("stdout write: {e}"))?;
        stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        if should_exit {
            break;
        }
    }
    Ok(())
}

fn run() -> Result<Option<serde_json::Value>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args.first().ok_or(
        "expected subcommand: prepare-batch | prepare-synthetic | prove-anchor | prove-shard | prove-micro | cold-verify | warm-worker",
    )?;
    match sub.as_str() {
        "warm-worker" => {
            let role = flag_opt(&args, "--role").unwrap_or_else(|| "prover".to_owned());
            let backend = parse_backend_flags(&args)?;
            run_warm_worker(&role, backend)?;
            Ok(None)
        }
        "prepare-synthetic" => {
            let fixture_id = flag_val(&args, "--fixture-id")?;
            let family = SyntheticFamily::parse(&flag_val(&args, "--family")?)?;
            let split = flag_opt(&args, "--split").unwrap_or_else(|| family.default_split().to_owned());
            let seed: u64 = flag_val(&args, "--seed")?
                .parse()
                .map_err(|_| "invalid --seed")?;
            let rows: usize = flag_val(&args, "--rows")?
                .parse()
                .map_err(|_| "invalid --rows")?;
            let out = PathBuf::from(flag_val(&args, "--out")?);
            let spec = SyntheticBatchSpec {
                fixture_id,
                family,
                split,
                seed,
                rows,
            };
            let prepared = prepare_synthetic_batch_file(&spec)?;
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
            }
            let bytes = serde_json::to_vec_pretty(&prepared).map_err(|e| format!("ser: {e}"))?;
            fs::write(&out, &bytes).map_err(|e| format!("write: {e}"))?;
            Ok(Some(json!({
                "ok": true,
                "label": prepared.label,
                "rows": prepared.rows,
                "family": family.as_str(),
                "split": spec.split,
                "seed": seed,
                "journal_sha256_hex": prepared.journal_sha256_hex,
                "initial_chain_hex": prepared.initial_chain_hex,
                "final_chain_hex": prepared.final_chain_hex,
                "final_totals": prepared.final_totals,
                "out_path": out.to_string_lossy(),
            })))
        }
        "prove-micro" => {
            let seed: u64 = flag_val(&args, "--seed")?
                .parse()
                .map_err(|_| "invalid --seed")?;
            let out_dir = PathBuf::from(flag_val(&args, "--out-dir")?);
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let backend = parse_backend_flags(&args)?;
            let profile = match flag_opt(&args, "--whir-profile") {
                Some(p) => WhirProfile::parse(&p)?,
                None => WhirProfile::GcTuned,
            };
            Ok(Some(prove_micro_step_with_profile(
                seed,
                &out_dir,
                profile,
                key_cache.as_deref(),
                backend,
            )?))
        }
        "security-audit" => {
            let micro_input = generate_micro_step_input(900_001);
            let (micro_shape, _, _, _) = synthesize_micro_r1cs(&micro_input);
            let micro_audit = probe_security_ceiling(&micro_shape);
            let demo_batch = prepare_demo_batch_file(1)?;
            let rb = &demo_batch.row_boundaries[0];
            let tr_raw: [u8; 600] = hex::decode(&rb.transcript_hex)
                .map_err(|e| format!("hex: {e}"))?
                .try_into()
                .map_err(|_| "transcript len".to_owned())?;
            let ts_raw: [u8; 32] = hex::decode(&rb.transcript_sha256_hex)
                .map_err(|e| format!("hex: {e}"))?
                .try_into()
                .map_err(|_| "sha len".to_owned())?;
            let c0: [u8; 32] = hex::decode(&rb.chain_before_hex)
                .map_err(|e| format!("hex: {e}"))?
                .try_into()
                .map_err(|_| "chain0 len".to_owned())?;
            let c1: [u8; 32] = hex::decode(&rb.chain_after_hex)
                .map_err(|e| format!("hex: {e}"))?
                .try_into()
                .map_err(|_| "chain1 len".to_owned())?;
            let (shz_shape, _, _, _) = shz_whir_batch_settlement::r1cs::nova_shard_rows(
                &[tr_raw],
                &c0,
                &c1,
                rb.totals_before,
                rb.totals_after,
                &[ts_raw],
            );
            let shz_audit = probe_security_ceiling(&shz_shape);
            Ok(Some(json!({
                "schema": "whir-gpu-zoo-02/security-ceiling-audit/v1",
                "shz_k1_constraints": shz_shape.num_cons,
                "shz_k1_audit": shz_audit,
                "experimental_micro_constraints": micro_shape.num_cons,
                "experimental_micro_audit": micro_audit,
            })))
        }
        "prepare-batch" => {
            let scenario = flag_val(&args, "--scenario")?;
            let out = PathBuf::from(flag_val(&args, "--out")?);
            let prepared = if scenario == "three-party" || scenario == "3party" {
                let inputs = build_three_party_clearing_inputs()?.1;
                prepare_batch_file(&inputs)?
            } else if let Some(n_str) = scenario.strip_prefix("demo-") {
                let n: usize = n_str
                    .parse()
                    .map_err(|_| format!("invalid demo row count '{n_str}'"))?;
                prepare_demo_batch_file(n)?
            } else {
                return Err(format!("unknown scenario '{scenario}'"));
            };
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
            }
            let bytes = serde_json::to_vec_pretty(&prepared).map_err(|e| format!("ser: {e}"))?;
            fs::write(&out, &bytes).map_err(|e| format!("write: {e}"))?;
            Ok(Some(json!({
                "ok": true,
                "label": prepared.label,
                "rows": prepared.rows,
                "journal_sha256_hex": prepared.journal_sha256_hex,
                "initial_chain_hex": prepared.initial_chain_hex,
                "final_chain_hex": prepared.final_chain_hex,
                "final_totals": prepared.final_totals,
                "out_path": out.to_string_lossy(),
            })))
        }
        "prove-anchor" => {
            let batch_path = PathBuf::from(flag_val(&args, "--batch")?);
            let out_dir = PathBuf::from(flag_val(&args, "--out-dir")?);
            let gc_tuned = has_flag(&args, "--gc-tuned");
            let profile = match flag_opt(&args, "--whir-profile") {
                Some(p) => WhirProfile::parse(&p)?,
                None => {
                    if gc_tuned {
                        WhirProfile::GcTuned
                    } else {
                        WhirProfile::Recommended
                    }
                }
            };
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let backend = parse_backend_flags(&args)?;
            let batch: PreparedBatchFile = serde_json::from_slice(
                &fs::read(&batch_path).map_err(|e| format!("read batch: {e}"))?,
            )
            .map_err(|e| format!("parse batch: {e}"))?;
            Ok(Some(prove_journal_anchor_with_profile(
                &batch,
                &out_dir,
                profile,
                key_cache.as_deref(),
                backend,
            )?))
        }
        "prove-auction-rel" => {
            let kind = AuctionRelationKind::parse(&flag_val(&args, "--relation")?)?;
            let wl_path = PathBuf::from(flag_val(&args, "--workload")?);
            let start: usize = flag_opt(&args, "--start")
                .map(|s| s.parse().map_err(|_| "invalid --start".to_owned()))
                .transpose()?
                .unwrap_or(0);
            let end: usize = flag_opt(&args, "--end")
                .map(|s| s.parse().map_err(|_| "invalid --end".to_owned()))
                .transpose()?
                .unwrap_or(0);
            let leaf_index: u32 = flag_opt(&args, "--leaf-index")
                .map(|s| s.parse().map_err(|_| "invalid --leaf-index".to_owned()))
                .transpose()?
                .unwrap_or(0);
            let leaf_size: usize = flag_opt(&args, "--leaf-size")
                .map(|s| s.parse().map_err(|_| "invalid --leaf-size".to_owned()))
                .transpose()?
                .unwrap_or(8);
            let out_dir = PathBuf::from(flag_val(&args, "--out-dir")?);
            let profile = match flag_opt(&args, "--whir-profile") {
                Some(p) => WhirProfile::parse(&p)?,
                None => WhirProfile::GcTuned,
            };
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let backend = parse_backend_flags(&args)?;
            let wl: AuctionProofWorkloadJson = serde_json::from_slice(
                &fs::read(&wl_path).map_err(|e| format!("read workload: {e}"))?,
            )
            .map_err(|e| format!("parse workload: {e}"))?;
            Ok(Some(prove_auction_relation(
                kind,
                &wl,
                start,
                end,
                leaf_index,
                leaf_size,
                &out_dir,
                profile,
                key_cache.as_deref(),
                backend,
            )?))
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
            let backend = parse_backend_flags(&args)?;
            let profile = match flag_opt(&args, "--whir-profile") {
                Some(p) => WhirProfile::parse(&p)?,
                None => {
                    if gc_tuned {
                        WhirProfile::GcTuned
                    } else {
                        WhirProfile::Recommended
                    }
                }
            };
            let key_cache = flag_opt(&args, "--key-cache").map(PathBuf::from);
            let batch: PreparedBatchFile = serde_json::from_slice(
                &fs::read(&batch_path).map_err(|e| format!("read batch: {e}"))?,
            )
            .map_err(|e| format!("parse batch: {e}"))?;
            Ok(Some(prove_row_shard_with_backend(
                &batch,
                start,
                end,
                &out_dir,
                profile,
                key_cache.as_deref(),
                backend,
            )?))
        }
        "cold-verify" => {
            let kind = flag_val(&args, "--kind")?;
            let artifact_dir = PathBuf::from(flag_val(&args, "--artifact-dir")?);
            let vk_bin = PathBuf::from(flag_val(&args, "--vk-bin")?);
            if kind == "experimental_micro" {
                Ok(Some(cold_verify_micro_artifact(&artifact_dir, &vk_bin)?))
            } else if let Ok(ak) = AuctionRelationKind::parse(&kind) {
                Ok(Some(cold_verify_auction_relation(&artifact_dir, &vk_bin, ak)?))
            } else {
                Ok(Some(cold_verify_artifact(&artifact_dir, &vk_bin, &kind)?))
            }
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(Some(val)) => {
            println!("{}", serde_json::to_string(&val).unwrap());
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("whir_shard_prover error: {e}");
            ExitCode::FAILURE
        }
    }
}
