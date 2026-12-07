//! Sharded Spartan-WHIR SPARK proving, disk PK/VK caching, cold verification, and
//! process RSS telemetry for arbitrarily large SatsHedgeZero trade batches.
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter},
    path::{Path, PathBuf},
    time::Instant,
};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{
    PoseidonProof, PoseidonProvingKey, PoseidonVerifyingKey, QuinticExtension as EF, engine::F,
    validate_satisfaction,
};

use crate::{
    BatchProofInputs, WhirProtocol, gc_tuned_spark_config, r1cs, recommended_spark_config,
};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn unhex_exact<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(s).map_err(|e| format!("hex decode failed: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

/// Measure peak process RSS in bytes (`VmHWM` on Linux; `0` if unavailable).
pub fn peak_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let kb: u64 = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    return kb.saturating_mul(1024);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Precomputed per-row state boundary so any shard `[start..end)` has exact incoming/outgoing state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RowBoundary {
    pub row_index: usize,
    pub transcript_hex: String,
    pub transcript_sha256_hex: String,
    pub chain_before_hex: String,
    pub chain_after_hex: String,
    pub totals_before: [u64; 3],
    pub totals_after: [u64; 3],
}

/// Canonical prepared SatsHedgeZero batch file consumed by bounded shard workers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreparedBatchFile {
    pub schema: String,
    pub label: String,
    pub rows: usize,
    pub journal_276b_hex: String,
    pub journal_sha256_hex: String,
    pub initial_chain_hex: String,
    pub final_chain_hex: String,
    pub final_totals: [u64; 3],
    pub clearing_summary: Value,
    pub row_boundaries: Vec<RowBoundary>,
}

fn nova_chain_step_native(prev_chain: &[u8; 32], row: &[u8; 600], row_sha: &[u8; 32]) -> [u8; 32] {
    let tag = Sha256::digest(b"UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/nova-v2-transcript-chain-step");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(prev_chain);
    h.update(row_sha);
    h.update(&row[564..596]);
    h.update(&row[596..600]);
    h.update(&row[496..500]);
    h.update(&row[532..564]);
    h.finalize().into()
}

fn row_amounts_totals(row: &[u8; 600]) -> Result<[u64; 3], String> {
    let read_u64 = |off: usize| -> u64 {
        u64::from_le_bytes(row[off..off + 8].try_into().unwrap())
    };
    let a0 = read_u64(532);
    let a1 = read_u64(540);
    let a2 = read_u64(548);
    let fee = read_u64(556);
    let payout = a0
        .checked_add(a1)
        .and_then(|v| v.checked_add(a2))
        .ok_or("payout overflow")?;
    let collateral = payout.checked_add(fee).ok_or("collateral overflow")?;
    Ok([collateral, payout, fee])
}

/// Build a canonical [`PreparedBatchFile`] from verified [`BatchProofInputs`].
pub fn prepare_batch_file(inputs: &BatchProofInputs) -> Result<PreparedBatchFile, String> {
    let journal_sha = unhex_exact::<32>(&inputs.expected.journal_sha256_hex)?;
    let initial_chain =
        unhex_exact::<32>(&inputs.expected.initial_state.transcript_chain_digest_hex)?;
    let final_chain = unhex_exact::<32>(&inputs.expected.final_state.transcript_chain_digest_hex)?;

    let mut cur_chain = initial_chain;
    let mut cur_totals = [0u64; 3];
    let mut boundaries = Vec::with_capacity(inputs.transcripts.len());

    for (idx, row) in inputs.transcripts.iter().enumerate() {
        let row_sha: [u8; 32] = Sha256::digest(row).into();
        let expected_sha = unhex_exact::<32>(&inputs.expected.row_transcript_digests_hex[idx])?;
        if row_sha != expected_sha {
            return Err(format!("row {idx} transcript sha mismatch"));
        }
        let next_chain = nova_chain_step_native(&cur_chain, row, &row_sha);
        let row_t = row_amounts_totals(row)?;
        let next_totals = [
            cur_totals[0] + row_t[0],
            cur_totals[1] + row_t[1],
            cur_totals[2] + row_t[2],
        ];
        boundaries.push(RowBoundary {
            row_index: idx,
            transcript_hex: hex::encode(row),
            transcript_sha256_hex: hex::encode(row_sha),
            chain_before_hex: hex::encode(cur_chain),
            chain_after_hex: hex::encode(next_chain),
            totals_before: cur_totals,
            totals_after: next_totals,
        });
        cur_chain = next_chain;
        cur_totals = next_totals;
    }

    if cur_chain != final_chain {
        return Err("recomputed final_chain differs from NovaExpectedStatement".to_owned());
    }
    let j_coll = u64::from_le_bytes(inputs.journal[252..260].try_into().unwrap());
    let j_pay = u64::from_le_bytes(inputs.journal[260..268].try_into().unwrap());
    let j_fee = u64::from_le_bytes(inputs.journal[268..276].try_into().unwrap());
    if cur_totals != [j_coll, j_pay, j_fee] {
        return Err("recomputed totals differ from 276B journal".to_owned());
    }

    Ok(PreparedBatchFile {
        schema: "shz-whir-prepared-batch/v1".to_owned(),
        label: inputs.label.clone(),
        rows: inputs.transcripts.len(),
        journal_276b_hex: hex::encode(inputs.journal),
        journal_sha256_hex: hex::encode(journal_sha),
        initial_chain_hex: hex::encode(initial_chain),
        final_chain_hex: hex::encode(final_chain),
        final_totals: cur_totals,
        clearing_summary: inputs.clearing_summary.clone(),
        row_boundaries: boundaries,
    })
}

fn load_or_setup_keys(
    shape: &spartan_whir::R1csShape<F>,
    cfg: &spartan_whir::SpartanSnarkConfig,
    cache_tag: &str,
    key_cache_dir: Option<&Path>,
) -> Result<(PoseidonProvingKey<EF>, PoseidonVerifyingKey<EF>, f64, bool, Option<PathBuf>), String> {
    if let Some(dir) = key_cache_dir {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir key_cache: {e}"))?;
        let pk_path = dir.join(format!("{cache_tag}.pk.bin"));
        let vk_path = dir.join(format!("{cache_tag}.vk.bin"));
        if pk_path.is_file() && vk_path.is_file() {
            let t0 = Instant::now();
            let mut pk: PoseidonProvingKey<EF> = bincode::deserialize_from(BufReader::new(
                File::open(&pk_path).map_err(|e| format!("open pk: {e}"))?,
            ))
            .map_err(|e| format!("deserialize pk: {e}"))?;
            pk.prepare_for_proving()
                .map_err(|e| format!("prepare cached pk for proving: {e:?}"))?;
            let mut vk: PoseidonVerifyingKey<EF> = bincode::deserialize_from(BufReader::new(
                File::open(&vk_path).map_err(|e| format!("open vk: {e}"))?,
            ))
            .map_err(|e| format!("deserialize vk: {e}"))?;
            vk.authenticate()
                .map_err(|e| format!("authenticate cached vk: {e:?}"))?;
            return Ok((pk, vk, t0.elapsed().as_secs_f64(), true, Some(vk_path)));
        }
        let t0 = Instant::now();
        let (pk, vk) = WhirProtocol::setup_with_config(shape, cfg)
            .map_err(|e| format!("SPARK setup failed: {e:?}"))?;
        let setup_s = t0.elapsed().as_secs_f64();
        // Stream to temp files + atomic rename so concurrent readers never see partial files
        // and we avoid holding a 350+ MiB serialized PK buffer in RAM.
        let pk_tmp = dir.join(format!("{cache_tag}.{}.pk.tmp", std::process::id()));
        let vk_tmp = dir.join(format!("{cache_tag}.{}.vk.tmp", std::process::id()));
        {
            let mut w = BufWriter::new(File::create(&pk_tmp).map_err(|e| format!("create pk: {e}"))?);
            bincode::serialize_into(&mut w, &pk).map_err(|e| format!("ser pk: {e}"))?;
        }
        {
            let mut w = BufWriter::new(File::create(&vk_tmp).map_err(|e| format!("create vk: {e}"))?);
            bincode::serialize_into(&mut w, &vk).map_err(|e| format!("ser vk: {e}"))?;
        }
        let _ = fs::rename(&pk_tmp, &pk_path);
        let _ = fs::rename(&vk_tmp, &vk_path);
        let _ = fs::remove_file(&pk_tmp);
        let _ = fs::remove_file(&vk_tmp);
        return Ok((pk, vk, setup_s, false, Some(vk_path)));
    }
    let t0 = Instant::now();
    let (pk, vk) = WhirProtocol::setup_with_config(shape, cfg)
        .map_err(|e| format!("SPARK setup failed: {e:?}"))?;
    Ok((pk, vk, t0.elapsed().as_secs_f64(), false, None))
}

fn export_compact_vk(vk: &PoseidonVerifyingKey<EF>, vk_sha: &str, vk_len: usize) -> Result<Value, String> {
    let fixed_commits = vk
        .spark_fixed_commitments()
        .ok_or("missing spark fixed commitments")?;
    let fixed_val_root: Vec<u32> = fixed_commits
        .value
        .clone()
        .into_roots()[0]
        .iter()
        .map(|x| x.as_canonical_u32())
        .collect();
    let fixed_audit_root: Option<Vec<u32>> = fixed_commits.audit.as_ref().map(|r| {
        r.clone()
            .into_roots()[0]
            .iter()
            .map(|x| x.as_canonical_u32())
            .collect()
    });
    Ok(json!({
        "schema": "whir-bitvm-01/spark-compact-vk/v1",
        "full_vk_sha256": vk_sha,
        "full_vk_bytes": vk_len,
        "domain_separator_bytes": vk.domain_separator().to_bytes(),
        "num_cons": vk.shape_canonical().num_cons,
        "num_vars": vk.shape_canonical().num_vars,
        "num_io": vk.num_io(),
        "pcs_config": vk.pcs_config(),
        "spark_pcs_configs": vk.spark_pcs_configs(),
        "spark_table_metadata": vk.spark_table_metadata(),
        "fixed_value_root": fixed_val_root,
        "fixed_audit_root": fixed_audit_root,
    }))
}

/// Prove the `276B` `LNMJNL01` journal anchor (`~220k` constraints, `<= 2^18`).
pub fn prove_journal_anchor(
    batch: &PreparedBatchFile,
    out_dir: &Path,
    gc_tuned: bool,
    key_cache_dir: Option<&Path>,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let journal = unhex_exact::<276>(&batch.journal_276b_hex)?;
    let journal_sha = unhex_exact::<32>(&batch.journal_sha256_hex)?;
    let initial_chain = unhex_exact::<32>(&batch.initial_chain_hex)?;

    let t_synth = Instant::now();
    let (shape, witness, public) = r1cs::nova_journal_anchor(
        &journal,
        &journal_sha,
        &initial_chain,
        batch.rows as u32,
        batch.final_totals,
    );
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("anchor R1CS failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
    let cfg = if gc_tuned {
        gc_tuned_spark_config(&shape)?
    } else {
        recommended_spark_config(&shape)?
    };
    let tag = format!("anchor_gc{}", gc_tuned as u8);
    let (pk, vk, setup_s, cache_hit, vk_cache_path) =
        load_or_setup_keys(&shape, &cfg, &tag, key_cache_dir)?;
    drop(shape);

    let t_prove = Instant::now();
    let proof = pk
        .prove(witness, public.clone())
        .map_err(|e| format!("anchor SPARK prove failed: {e:?}"))?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("anchor native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        fs::write(&p, &vk_bytes).map_err(|e| format!("write vk bin: {e}"))?;
        p
    };
    drop(vk_bytes);

    let receipt = json!({
        "schema": "shz-whir-anchor-receipt/v1",
        "ok": true,
        "kind": "journal_anchor",
        "label": batch.label,
        "total_rows": batch.rows,
        "journal_sha256_hex": batch.journal_sha256_hex,
        "initial_chain_hex": batch.initial_chain_hex,
        "final_totals": batch.final_totals,
        "constraints": num_cons,
        "witness_variables": num_vars,
        "nonzero_matrix_entries": nnz,
        "public_field_elements": public.len(),
        "gc_tuned": gc_tuned,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "native_verification": true,
            "circuit_verification": false,
            "garbled_verification": false,
            "bitcoin_enforcement": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

/// Prove one contiguous `k`-row shard `[start_row..end_row)` of a [`PreparedBatchFile`].
pub fn prove_row_shard(
    batch: &PreparedBatchFile,
    start_row: usize,
    end_row: usize,
    out_dir: &Path,
    gc_tuned: bool,
    key_cache_dir: Option<&Path>,
) -> Result<Value, String> {
    if start_row >= end_row || end_row > batch.rows {
        return Err(format!("invalid shard range [{start_row}..{end_row}) for {} rows", batch.rows));
    }
    let t_total = Instant::now();
    let slice = &batch.row_boundaries[start_row..end_row];
    let k = slice.len();
    let transcripts: Vec<[u8; 600]> = slice
        .iter()
        .map(|b| unhex_exact::<600>(&b.transcript_hex))
        .collect::<Result<Vec<_>, _>>()?;
    let transcript_shas: Vec<[u8; 32]> = slice
        .iter()
        .map(|b| unhex_exact::<32>(&b.transcript_sha256_hex))
        .collect::<Result<Vec<_>, _>>()?;
    let start_chain = unhex_exact::<32>(&slice[0].chain_before_hex)?;
    let end_chain = unhex_exact::<32>(&slice[k - 1].chain_after_hex)?;
    let start_totals = slice[0].totals_before;
    let end_totals = slice[k - 1].totals_after;

    let t_synth = Instant::now();
    let (shape, witness, public, chain_wires) = r1cs::nova_shard_rows(
        &transcripts,
        &start_chain,
        &end_chain,
        start_totals,
        end_totals,
        &transcript_shas,
    );
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("shard [{start_row}..{end_row}) R1CS failed: {e:?}"))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    // Quick negative witness mutation check
    let mut bad_w = witness.clone();
    bad_w.w[*chain_wires.last().unwrap()] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err("mutated shard chain witness unexpectedly satisfied R1CS".to_owned());
    }
    drop(bad_w);

    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
    let cfg = if gc_tuned {
        gc_tuned_spark_config(&shape)?
    } else {
        recommended_spark_config(&shape)?
    };
    let tag = format!("shard_k{k}_gc{}", gc_tuned as u8);
    let (pk, vk, setup_s, cache_hit, vk_cache_path) =
        load_or_setup_keys(&shape, &cfg, &tag, key_cache_dir)?;
    drop(shape);

    let t_prove = Instant::now();
    let proof = pk
        .prove(witness, public.clone())
        .map_err(|e| format!("shard SPARK prove failed: {e:?}"))?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("shard native verify failed: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    // Mutate end_chain byte 0 in public inputs -> MUST reject
    let mut bad_pub = public.clone();
    bad_pub[32] += F::ONE;
    if vk.verify(&bad_pub, &proof).is_ok() {
        return Err("mutated shard end_chain unexpectedly passed verify".to_owned());
    }

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk(&vk, &vk_sha, vk_len)?;

    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(out_dir.join("spark_proof.bin"), &proof_bytes).map_err(|e| format!("write proof: {e}"))?;
    fs::write(out_dir.join("public_inputs.bin"), &pub_bytes).map_err(|e| format!("write pub: {e}"))?;
    fs::write(
        out_dir.join("spark_vk_compact.json"),
        serde_json::to_string_pretty(&compact_vk).unwrap(),
    )
    .map_err(|e| format!("write compact vk: {e}"))?;
    let vk_file = if let Some(p) = vk_cache_path {
        p
    } else {
        let p = out_dir.join("spark_vk.bin");
        fs::write(&p, &vk_bytes).map_err(|e| format!("write vk bin: {e}"))?;
        p
    };
    drop(vk_bytes);

    let receipt = json!({
        "schema": "shz-whir-shard-receipt/v1",
        "ok": true,
        "kind": "row_shard",
        "label": batch.label,
        "start_row": start_row,
        "end_row": end_row,
        "k": k,
        "start_chain_hex": slice[0].chain_before_hex,
        "end_chain_hex": slice[k - 1].chain_after_hex,
        "start_totals": start_totals,
        "end_totals": end_totals,
        "transcript_shas_hex": slice.iter().map(|b| b.transcript_sha256_hex.clone()).collect::<Vec<_>>(),
        "constraints": num_cons,
        "witness_variables": num_vars,
        "nonzero_matrix_entries": nnz,
        "public_field_elements": public.len(),
        "gc_tuned": gc_tuned,
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "timing_seconds": {
            "synthesis": synth_s,
            "setup": setup_s,
            "prove": prove_s,
            "native_verify": verify_s,
            "total": t_total.elapsed().as_secs_f64(),
        },
        "capabilities": {
            "native_verification": true,
            "circuit_verification": false,
            "garbled_verification": false,
            "bitcoin_enforcement": false,
        }
    });
    fs::write(
        out_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    Ok(receipt)
}

/// Independently cold-verify a serialized shard or anchor proof from disk against a pinned VK file,
/// returning the exact decoded public state fields extracted directly from `public_inputs.bin`.
pub fn cold_verify_artifact(artifact_dir: &Path, vk_bin: &Path, kind: &str) -> Result<Value, String> {
    let t0 = Instant::now();
    let proof_bytes =
        fs::read(artifact_dir.join("spark_proof.bin")).map_err(|e| format!("read proof: {e}"))?;
    let pub_bytes =
        fs::read(artifact_dir.join("public_inputs.bin")).map_err(|e| format!("read pub: {e}"))?;
    let vk_bytes = fs::read(vk_bin).map_err(|e| format!("read vk: {e}"))?;

    let proof: PoseidonProof<EF> =
        bincode::deserialize(&proof_bytes).map_err(|e| format!("deser proof: {e}"))?;
    let public: Vec<F> =
        bincode::deserialize(&pub_bytes).map_err(|e| format!("deser pub: {e}"))?;
    let mut vk: PoseidonVerifyingKey<EF> =
        bincode::deserialize(&vk_bytes).map_err(|e| format!("deser vk: {e}"))?;
    vk.authenticate()
        .map_err(|e| format!("cold authenticate vk FAILED: {e:?}"))?;

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("cold SPARK verify FAILED: {e:?}"))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    // Decode canonical byte array directly from verified public field elements
    let pub_u8: Vec<u8> = public
        .iter()
        .map(|x| {
            let v = x.as_canonical_u32();
            if v > 255 {
                Err(format!("non-byte public input {v}"))
            } else {
                Ok(v as u8)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    let decoded = match kind {
        "journal_anchor" => {
            if pub_u8.len() != 368 {
                return Err(format!("expected 368 anchor public bytes, got {}", pub_u8.len()));
            }
            let total_rows = u32::from_le_bytes(pub_u8[340..344].try_into().unwrap());
            let totals = [
                u64::from_le_bytes(pub_u8[344..352].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[352..360].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[360..368].try_into().unwrap()),
            ];
            json!({
                "journal_sha256_hex": hex::encode(&pub_u8[276..308]),
                "initial_chain_hex": hex::encode(&pub_u8[308..340]),
                "total_rows": total_rows,
                "final_totals": totals,
            })
        }
        "row_shard" => {
            if pub_u8.len() < 144 || (pub_u8.len() - 112) % 32 != 0 {
                return Err(format!("invalid shard public byte length {}", pub_u8.len()));
            }
            let k = (pub_u8.len() - 112) / 32;
            let start_totals = [
                u64::from_le_bytes(pub_u8[64..72].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[72..80].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[80..88].try_into().unwrap()),
            ];
            let end_totals = [
                u64::from_le_bytes(pub_u8[88..96].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[96..104].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[104..112].try_into().unwrap()),
            ];
            let mut shas = Vec::with_capacity(k);
            for i in 0..k {
                shas.push(hex::encode(&pub_u8[112 + i * 32..112 + (i + 1) * 32]));
            }
            json!({
                "k": k,
                "start_chain_hex": hex::encode(&pub_u8[0..32]),
                "end_chain_hex": hex::encode(&pub_u8[32..64]),
                "start_totals": start_totals,
                "end_totals": end_totals,
                "transcript_shas_hex": shas,
            })
        }
        other => return Err(format!("unknown artifact kind '{other}'")),
    };

    Ok(json!({
        "schema": "shz-whir-cold-verify/v1",
        "verified": true,
        "kind": kind,
        "vk_sha256": sha256_hex(&vk_bytes),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "proof_bytes": proof_bytes.len(),
        "verify_seconds": verify_s,
        "total_seconds": t0.elapsed().as_secs_f64(),
        "peak_rss_bytes": peak_rss_bytes(),
        "decoded_public_state": decoded,
    }))
}
