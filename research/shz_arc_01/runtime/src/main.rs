use lightninger_bitvm3_clearing::{
    clearing_step::{commitment_hash, program_hash, ClearingStep, RELATION_CLEARING_V1},
    fold,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shz_nova_bitvm::bitvm3::{BitcoinNetworkCode, UtxoRefL2SettlementStatementV0};
use shz_proof_runtime::{
    checkpoint::publish,
    clearing::{workload, Batch, Recorded, ACCOUNTS, ARITY, CONSTRAINTS, ROWS},
};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

const NOVA_KEY: &str = "e314976c5d20bca0735782d216d2431e43cc8dec40ea48dedcb38dbd5467b1e5";

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn statement(last: &Batch, parameters: [u8; 32]) -> UtxoRefL2SettlementStatementV0 {
    UtxoRefL2SettlementStatementV0 {
        network_code: BitcoinNetworkCode::Regtest,
        chain_genesis_hash: [0; 32],
        contract_id: digest(b"lightninger/venue/regtest-drill"),
        commitment_hash: commitment_hash(&last.end.to_z()),
        assertion_txid: [0; 32],
        settlement_txid: [0; 32],
        program_hash: program_hash(ACCOUNTS, ROWS),
        verifying_key_hash: parameters,
        policy_hash: [0; 32],
        epoch_id: last.end.seq,
        assertion_vout: 0,
    }
}

fn io_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn stage(
    output: &Path,
    prove: impl FnOnce(&Path) -> Result<Value, String>,
) -> Result<Value, String> {
    if output.exists() {
        return Err(format!(
            "output directory already exists: {}",
            output.display()
        ));
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged = tempfile::tempdir_in(parent).map_err(io_error)?;
    let receipt = prove(staged.path())?;
    publish(
        &staged.path().join("receipt.json"),
        &serde_json::to_vec_pretty(&receipt).map_err(io_error)?,
    )
    .map_err(io_error)?;
    std::fs::rename(staged.path(), output).map_err(io_error)?;
    #[cfg(unix)]
    std::fs::File::open(parent)
        .and_then(|p| p.sync_all())
        .map_err(io_error)?;
    Ok(receipt)
}

fn write(path: &Path, file: &str, bytes: &[u8]) -> Result<(), String> {
    publish(&path.join(file), bytes).map_err(io_error)
}

fn read(path: &Path, file: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path.join(file)).map_err(io_error)
}

fn nova(mode: &str, name: &str, batches: &[Batch], path: &Path) -> Result<Value, String> {
    let key: [u8; 32] = hex::decode(NOVA_KEY).unwrap().try_into().unwrap();
    let zk = batches.last().unwrap().end.to_z();
    let z0 = batches[0].step.pre.to_z();
    let settlement = statement(batches.last().unwrap(), key).encode();
    match mode {
        "prove" => stage(path, |staged| {
            let steps = batches.iter().map(|b| b.step.clone()).collect::<Vec<_>>();
            let (receipt, proof, verifier) = fold::prove_with_key(
                RELATION_CLEARING_V1,
                &ClearingStep::blank(ACCOUNTS, ROWS),
                &steps,
                &z0,
                &zk,
                &mut |update| eprintln!("{update}"),
            )?;
            if receipt.vk_sha256 != NOVA_KEY || receipt.proof_bytes != 13_112 {
                return Err(format!(
                    "Nova baseline drift: key {}, proof size {}",
                    receipt.vk_sha256, receipt.proof_bytes
                ));
            }
            write(staged, "proof.bin", &proof)?;
            write(staged, "verifier.bin", &verifier)?;
            write(staged, "statement.bin", &settlement)?;
            Ok(
                json!({"backend":"nova", "workload":name, "statement_bytes":settlement.len(),
                "statement_sha256":hex::encode(digest(&settlement)), "fold":receipt,
                "fold_batches_per_second":batches.len() as f64 / receipt.fold_seconds,
                "end_to_end_batches_per_second":batches.len() as f64 / (receipt.setup_seconds + receipt.fold_seconds + receipt.compress_seconds + receipt.verify_seconds)}),
            )
        }),
        "verify" => {
            let t = Instant::now();
            let proof = read(path, "proof.bin")?;
            if proof.len() != 13_112 || read(path, "statement.bin")? != settlement {
                return Err(
                    "Nova proof length or independently derived settlement statement differs"
                        .into(),
                );
            }
            fold::verify_persisted::<ClearingStep>(
                &proof,
                &read(path, "verifier.bin")?,
                &key,
                batches.len(),
                &z0,
                &zk,
            )?;
            Ok(
                json!({"backend":"nova", "workload":name, "batches":batches.len(), "verified":true,
                "verify_with_io_seconds":t.elapsed().as_secs_f64(), "proof_sha256":hex::encode(digest(&proof)), "statement_sha256":hex::encode(digest(&settlement))}),
            )
        }
        _ => Err("unknown Nova operation".into()),
    }
}

#[cfg(feature = "warp-experiment")]
fn require_pq() -> Result<(), String> {
    if std::env::var("SHZ_PQ_EXPERIMENT").as_deref() != Ok("1") {
        return Err("WARP requires SHZ_PQ_EXPERIMENT=1 in the research runtime".into());
    }
    Ok(())
}

#[cfg(feature = "warp-experiment")]
fn warp(mode: &str, name: &str, batches: &[Batch], path: &Path) -> Result<Value, String> {
    use shz_proof_runtime::{
        checkpoint::{Context, Span},
        warp::{read_artifact, Artifact, Prepared},
    };
    require_pq()?;
    if batches.len() > 2 {
        return warp_tree(mode, name, batches, path);
    }
    let t = Instant::now();
    let prepared = Prepared::new(batches, mode == "prove")?;
    let setup_seconds = t.elapsed().as_secs_f64();
    let parameters = prepared.parameters();
    let settlement = statement(batches.last().unwrap(), parameters).encode();
    let context = Context {
        relation: prepared.relation_id(),
        parameters,
        epoch: digest(&settlement),
    };
    let span = Span::from_batches(context, batches)?;
    match mode {
        "prove" => stage(path, |staged| {
            let t = Instant::now();
            let artifact = prepared.prove(&span)?;
            let prove_seconds = t.elapsed().as_secs_f64();
            let (unique_leaves, path_nodes, shared_nodes) = artifact.authentication_nodes();
            let bytes = artifact.encode()?;
            write(staged, "proof.bin", &bytes)?;
            write(staged, "statement.bin", &settlement)?;
            Ok(
                json!({"backend":"warp-full-opening", "workload":name, "batches":batches.len(),
                "terminal_status":"pending separate verification", "setup_seconds":setup_seconds, "prove_seconds":prove_seconds,
                "proof_bytes":bytes.len(), "proof_sha256":hex::encode(digest(&bytes)),
                "opening_bytes":artifact.opening_bytes(), "retained_raw_witness_bytes":artifact.retained_witness_bytes(),
                "unique_merkle_opening_leaves":unique_leaves, "independent_merkle_siblings":path_nodes,
                "minimal_shared_merkle_siblings_for_same_queries":shared_nodes,
                "statement_bytes":settlement.len(), "statement_sha256":hex::encode(digest(&settlement)),
                "relation_sha256":hex::encode(span.context.relation), "parameters_sha256":hex::encode(parameters),
                "prove_batches_per_second":batches.len() as f64 / prove_seconds}),
            )
        }),
        "verify" => {
            let t = Instant::now();
            let proof = read_artifact(&path.join("proof.bin"))?;
            if read(path, "statement.bin")? != settlement {
                return Err(
                    "WARP settlement statement differs from the independent expected value".into(),
                );
            }
            prepared.verify(&span, Artifact::decode(&proof)?)?;
            Ok(
                json!({"backend":"warp-full-opening", "workload":name, "batches":batches.len(), "verified":true,
                "verify_setup_seconds":setup_seconds, "verify_with_io_seconds":t.elapsed().as_secs_f64(),
                "proof_sha256":hex::encode(digest(&proof)), "statement_sha256":hex::encode(digest(&settlement))}),
            )
        }
        _ => Err("unknown WARP operation".into()),
    }
}

#[cfg(feature = "warp-experiment")]
fn warp_tree(mode: &str, name: &str, batches: &[Batch], path: &Path) -> Result<Value, String> {
    use shz_proof_runtime::{
        checkpoint::Context,
        warp::{tree, Prepared},
    };
    if !(4..=64).contains(&batches.len()) || !batches.len().is_power_of_two() {
        return Err("this WARP tree experiment expects 4, 8, 16, 32 or 64 batches".into());
    }
    let workers = match std::env::var("SHZ_PQ_SHARD_WORKERS") {
        Ok(s) => s.parse::<usize>().map_err(io_error)?,
        Err(_) => 1,
    };
    if !(1..=2).contains(&workers) {
        return Err("WARP supports one or two shard workers in this experiment".into());
    }
    let (parameters, relation) = {
        let prepared = Prepared::new(&batches[..2], false)?;
        (prepared.parameters(), prepared.relation_id())
    };
    let settlement = statement(batches.last().unwrap(), parameters).encode();
    let context = Context {
        relation,
        parameters,
        epoch: digest(&settlement),
    };
    if mode == "prove" {
        if path.exists() {
            return Err(format!(
                "output directory already exists: {}",
                path.display()
            ));
        }
        let mut partial_name = path.as_os_str().to_os_string();
        partial_name.push(".partial");
        let partial = PathBuf::from(partial_name);
        std::fs::create_dir_all(&partial).map_err(io_error)?;
        write(&partial, "statement.bin", &settlement)?;
        let mut receipt = tree::run(true, &partial, context, batches, workers)?;
        receipt["status"] = json!("pending separate full-tree verification");
        receipt["backend"] = json!("warp-full-opening-tree");
        receipt["workload"] = json!(name);
        receipt["statement_sha256"] = json!(hex::encode(digest(&settlement)));
        let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(io_error)?;
        std::fs::write(partial.join("receipt.json"), receipt_bytes).map_err(io_error)?;
        std::fs::rename(partial, path).map_err(io_error)?;
        Ok(receipt)
    } else {
        if read(path, "statement.bin")? != settlement {
            return Err(
                "WARP tree settlement statement differs from the independent expected value".into(),
            );
        }
        let mut receipt = tree::run(false, path, context, batches, workers)?;
        receipt["backend"] = json!("warp-full-opening-tree");
        receipt["workload"] = json!(name);
        receipt["statement_sha256"] = json!(hex::encode(digest(&settlement)));
        Ok(receipt)
    }
}

#[cfg(all(feature = "warp-experiment", feature = "arc-experiment"))]
fn arc_clearing(mode: &str, name: &str, batches: &[Batch], path: &Path) -> Result<Value, String> {
    use shz_proof_runtime::{
        checkpoint::{Context, Span},
        warp::{arc_clearing as arc, Prepared},
    };
    require_pq()?;
    let t = Instant::now();
    let prepared = Prepared::new(batches, mode == "prove")?;
    let parameters = arc::parameters(&prepared);
    let settlement = statement(batches.last().unwrap(), parameters).encode();
    let context = Context {
        relation: prepared.relation_id(),
        parameters,
        epoch: digest(&settlement),
    };
    let span = Span::from_batches(context, batches)?;
    let setup_seconds = t.elapsed().as_secs_f64();
    if mode == "prove" {
        stage(path, |staged| {
            let t = Instant::now();
            let proof = arc::prove(&prepared, &span)?;
            let prove_seconds = t.elapsed().as_secs_f64();
            let bytes = proof.encode()?;
            write(staged, "proof.bin", &bytes)?;
            write(staged, "statement.bin", &settlement)?;
            Ok(
                json!({"backend":"arc-full-opening", "workload":name, "batches":batches.len(), "status":"pending separate verification",
                "setup_seconds":setup_seconds, "prove_seconds":prove_seconds, "opening_bytes":proof.opening_bytes(),
                "proof_bytes":bytes.len(), "proof_sha256":hex::encode(digest(&bytes)), "statement_sha256":hex::encode(digest(&settlement)),
                "parameters_sha256":hex::encode(parameters)}),
            )
        })
    } else {
        let t = Instant::now();
        if read(path, "statement.bin")? != settlement {
            return Err("Arc proof does not match the expected settlement statement".into());
        }
        let (proof, proof_sha256) = arc::Proof::read(&path.join("proof.bin"))?;
        arc::verify(&prepared, &span, proof)?;
        Ok(
            json!({"backend":"arc-full-opening", "workload":name, "batches":batches.len(), "verified":true,
            "verify_setup_seconds":setup_seconds, "verify_with_io_seconds":t.elapsed().as_secs_f64(), "proof_sha256":hex::encode(proof_sha256),
            "statement_sha256":hex::encode(digest(&settlement))}),
        )
    }
}

fn run(args: &[String]) -> Result<Value, String> {
    match args {
        [mode, name, count] if mode == "nova-witness" => {
            let batches = workload(name, count.parse().map_err(io_error)?)?;
            let steps = batches.iter().map(|b| b.step.clone()).collect::<Vec<_>>();
            let first = batches[0].step.pre.to_z();
            let end = batches.last().unwrap().end.to_z();
            let measured = fold::retained_sizes(&ClearingStep::blank(ACCOUNTS, ROWS), &steps, &first, &end)?;
            Ok(json!({"backend":"nova", "workload":name, "retained":measured}))
        }
        [mode, name, count] if mode == "plan" => {
            let batches = workload(name, count.parse().map_err(io_error)?)?;
            let first = &batches[0].step.pre;
            let last = &batches.last().unwrap().end;
            Ok(json!({"workload":name, "batches":batches.len(), "first_sequence":first.seq,
                "next_sequence":last.seq, "clearing_commitment":hex::encode(commitment_hash(&last.to_z()))}))
        }
        #[cfg(feature = "warp-experiment")]
        [mode, name, count, output] if mode == "warp-public-fixture" || mode == "arc-public-fixture" => {
            use shz_proof_runtime::warp::{public::Claim, Prepared};
            require_pq()?;
            let count: usize = count.parse().map_err(io_error)?;
            if !(2..=64).contains(&count) || !count.is_power_of_two() {
                return Err("WARP public fixture requires a power of two from 2 to 64".into());
            }
            let batches = workload(name, count)?;
            let prepared = Prepared::new(&batches[..2], false)?;
            let parameters = if mode == "warp-public-fixture" {
                prepared.parameters()
            } else {
                #[cfg(feature = "arc-experiment")]
                {
                    if count != 2 { return Err("Arc public fixture requires exactly two batches".into()); }
                    shz_proof_runtime::warp::arc_clearing::parameters(&prepared)
                }
                #[cfg(not(feature = "arc-experiment"))]
                return Err("Arc was omitted from this build".into());
            };
            let expected = statement(batches.last().unwrap(), parameters);
            let claim = Claim::from_batches(&batches, &expected)?;
            let data = serde_json::to_vec_pretty(&claim).map_err(io_error)?;
            publish(Path::new(output), &data).map_err(io_error)?;
            Ok(json!({"sha256":hex::encode(digest(&data))}))
        }
        #[cfg(feature = "warp-experiment")]
        [mode, expected, path] if mode == "warp-verify-public" => {
            require_pq()?;
            shz_proof_runtime::warp::public::Claim::load(Path::new(expected))?.verify(Path::new(path))
        }
        #[cfg(all(feature = "warp-experiment", feature = "arc-experiment"))]
        [mode, expected, path] if mode == "arc-verify-public" => {
            require_pq()?;
            shz_proof_runtime::warp::public::Claim::load(Path::new(expected))?.verify_arc(Path::new(path))
        }
        #[cfg(feature = "warp-experiment")]
        [mode, expected, source, target] if mode == "warp-terminal-archive" => {
            require_pq()?;
            let claim = shz_proof_runtime::warp::public::Claim::load(Path::new(expected))?;
            stage(Path::new(target), |dest| claim.terminal_archive(Path::new(source), dest))
        }
        [mode, output] if mode == "nova-key" => {
            let bytes = fold::derive_verifier_key(&ClearingStep::blank(ACCOUNTS, ROWS))?;
            let hash = hex::encode(digest(&bytes));
            if hash != NOVA_KEY { return Err(format!("Nova key differs from the archived pin: {hash}")); }
            publish(Path::new(output), &bytes).map_err(io_error)?;
            Ok(json!({"bytes":bytes.len(), "sha256":hash}))
        }
        [mode, index, output] if mode == "export-nullifier" => {
            let index: usize = index.parse().map_err(io_error)?;
            let out = PathBuf::from(output);
            if out.exists() || out.with_extension("wires.txt").exists() {
                return Err("export destination already exists".into());
            }
            let fixture = shz_proof_runtime::nullifiers::Fixture::new()?;
            let (cs, public) = fixture.record(index)?;
            cs.write_r1cs(&out, &public).map_err(io_error)?;
            let step = &fixture.steps[index];
            Ok(json!({"relation":"shz/mnr05-unified-bitvm3-batch-clearing/v1", "fold":index,
                "constraints":cs.rows.len(), "wires":cs.values.len(), "logical_public_wires":public,
                "start_nullifier_root":hex::encode(step.cur_nullifier_root), "end_nullifier_root":hex::encode(step.next_nullifier_root),
                "statement_hex":hex::encode(fixture.statement), "statement_sha256":hex::encode(digest(&fixture.statement)),
                "r1cs_sha256":hex::encode(digest(&std::fs::read(out).map_err(io_error)?))}))
        }
        [mode, name, position, output] if mode == "export" => {
            let position: usize = position.parse().map_err(io_error)?;
            let count = position.checked_add(1).ok_or("invalid export position")?;
            let batches = workload(name, count)?;
            let out = PathBuf::from(output);
            if out.exists() || out.with_extension("wires.txt").exists() {
                return Err("export destination already exists".into());
            }
            let recorded = Recorded::record(&batches[position])?;
            recorded.export(&out).map_err(io_error)?;
            let r1cs = std::fs::read(&out).map_err(io_error)?;
            Ok(json!({"workload":name, "position":position, "constraints":CONSTRAINTS, "state_arity":ARITY,
                "wires":recorded.cs.values.len(), "public_wires_excluding_one":recorded.wire_order().1 - 1,
                "logical_public_wires":recorded.public_wires, "r1cs_bytes":r1cs.len(), "r1cs_sha256":hex::encode(digest(&r1cs))}))
        }
        [mode, backend, name, count, path] if mode == "prove" || mode == "verify" => {
            let batches = workload(name, count.parse().map_err(io_error)?)?;
            match backend.as_str() {
                "nova" => nova(mode, name, &batches, Path::new(path)),
                #[cfg(feature = "warp-experiment")]
                "warp" => warp(mode, name, &batches, Path::new(path)),
                #[cfg(not(feature = "warp-experiment"))]
                "warp" => Err("WARP was omitted from this build".into()),
                #[cfg(all(feature = "warp-experiment", feature = "arc-experiment"))]
                "arc" => arc_clearing(mode, name, &batches, Path::new(path)),
                #[cfg(not(all(feature = "warp-experiment", feature = "arc-experiment")))]
                "arc" => Err("the Arc clearing backend requires both experiment features".into()),
                "stark" | "whir" => Err(format!("{backend} has no enabled verifier for this workload")),
                _ => Err("unknown proof backend".into()),
            }
        }
        _ => Err("usage: shz-proof-runtime plan WORKLOAD COUNT | export WORKLOAD ZERO_BASED_BATCH FILE.r1cs | export-nullifier FOLD FILE.r1cs | nova-key FILE | nova-witness WORKLOAD COUNT | (prove|verify) BACKEND WORKLOAD COUNT DIRECTORY | (warp|arc)-public-fixture WORKLOAD COUNT FILE | (warp|arc)-verify-public EXPECTED_JSON DIRECTORY | warp-terminal-archive EXPECTED_JSON SOURCE TARGET".into()),
    }
}

fn main() {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(receipt) => println!("{}", serde_json::to_string_pretty(&receipt).unwrap()),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
