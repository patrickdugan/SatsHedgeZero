//! Sharded Spartan-WHIR SPARK proving, disk PK/VK caching, cold verification, and
//! process RSS telemetry for arbitrarily large SatsHedgeZero trade batches.
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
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
    BatchProofInputs, WhirProfile, WhirProtocol, build_demo_batch_inputs,
    r1cs, spark_config_for_profile,
};
#[cfg(test)]
use crate::{gc_tuned_spark_config, recommended_spark_config};

pub const DEFAULT_VRAM_CAP_MIB: u64 = 12 * 1024; // 12 GiB hard VRAM cap for WHIR-GPU-01

/// Prover execution backend (`cpu` pinned Plonky3/spartan-whir or optional `gpu` CUDA backend).
///
/// Verification is ALWAYS strictly CPU-only regardless of prover backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverBackend {
    Cpu,
    Gpu { vram_cap_mib: u64 },
}

impl ProverBackend {
    pub fn parse(name: &str, vram_cap_mib: u64) -> Result<Self, String> {
        match name {
            "cpu" => Ok(Self::Cpu),
            "gpu" => {
                if vram_cap_mib == 0 {
                    return Err("positive --vram-cap-mib required for gpu backend".to_owned());
                }
                #[cfg(feature = "gpu")]
                {
                    Ok(Self::Gpu { vram_cap_mib })
                }
                #[cfg(not(feature = "gpu"))]
                {
                    let _ = vram_cap_mib;
                    Err("GPU backend requested, but whir_shard_prover was compiled without `--features gpu`".to_owned())
                }
            }
            other => Err(format!("unknown --backend '{other}', expected 'cpu' or 'gpu'")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Gpu { .. } => "gpu",
        }
    }

    pub fn vram_cap_mib(&self) -> Option<u64> {
        match self {
            Self::Cpu => None,
            Self::Gpu { vram_cap_mib } => Some(*vram_cap_mib),
        }
    }

    pub fn apply_vram_cap(&self) -> Result<(), String> {
        #[cfg(feature = "gpu")]
        if let Self::Gpu { vram_cap_mib } = self {
            shz_whir_cuda::set_vram_cap_bytes((*vram_cap_mib as usize) * 1024 * 1024);
        }
        Ok(())
    }
}

pub enum ActiveProvingKey {
    Cpu(PoseidonProvingKey<EF>),
    #[cfg(feature = "gpu")]
    Gpu(Box<shz_whir_cuda::gpu_spark::GpuSparkProvingKey>),
}

impl ActiveProvingKey {
    pub fn prove(
        &self,
        witness: spartan_whir::R1csWitness<F>,
        public: Vec<F>,
    ) -> Result<(PoseidonProof<EF>, Option<Value>), String> {
        match self {
            Self::Cpu(pk) => {
                let proof = pk
                    .prove(witness, public)
                    .map_err(|e| format!("CPU SPARK prove failed: {e:?}"))?;
                Ok((proof, None))
            }
            #[cfg(feature = "gpu")]
            Self::Gpu(gpu_pk) => {
                let (proof, tel) = gpu_pk.prove(witness, public)?;
                let tel_json = serde_json::to_value(&tel)
                    .map_err(|e| format!("serialize gpu telemetry: {e}"))?;
                Ok((proof, Some(tel_json)))
            }
        }
    }
}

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
    read_proc_status_kb("VmHWM:").saturating_mul(1024)
}

/// Measure current live process RSS in bytes (`VmRSS` on Linux; `0` if unavailable).
pub fn current_rss_bytes() -> u64 {
    read_proc_status_kb("VmRSS:").saturating_mul(1024)
}

fn read_proc_status_kb(prefix: &str) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix(prefix) {
                    return rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = prefix;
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

fn nova_chain_init_native(journal_sha: &[u8; 32], epoch_bytes: &[u8; 8]) -> [u8; 32] {
    let tag = Sha256::digest(b"UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/nova-v2-transcript-chain-init");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(journal_sha);
    h.update(epoch_bytes);
    h.finalize().into()
}

/// Build a canonical [`PreparedBatchFile`] for `rows` trades (`1..=4096`).
///
/// For `rows <= shz_nova_bitvm::MAX_ROWS` (`32`), constructs the full signed `shz-nova-bitvm`
/// fixture batch. For larger sharding benchmark workloads (`rows > 32`, e.g., `64` or `128`),
/// deterministically expands real `demo_batch(32)` rows into `rows` distinct canonical 600B
/// `lnmarkets/sha256-transcript-accounting/v2` transcripts and recomputes the exact 276B
/// `LNMJNL01` journal header, SHA-256 chain, and 56-bit cumulative totals.
pub fn prepare_demo_batch_file(rows: usize) -> Result<PreparedBatchFile, String> {
    if rows == 0 || rows > 4096 {
        return Err(format!("demo batch row count {rows} out of supported range 1..=4096"));
    }
    if rows <= shz_nova_bitvm::MAX_ROWS {
        let inputs = build_demo_batch_inputs(rows)?;
        return prepare_batch_file(&inputs);
    }

    let base_inputs = build_demo_batch_inputs(shz_nova_bitvm::MAX_ROWS)?;
    let mut transcripts: Vec<[u8; 600]> = Vec::with_capacity(rows);
    let mut total_coll = 0u64;
    let mut total_pay = 0u64;
    let mut total_fee = 0u64;

    for idx in 0..rows {
        let mut row = base_inputs.transcripts[idx % base_inputs.transcripts.len()];
        let cycle = (idx / base_inputs.transcripts.len()) as u32;
        if cycle > 0 {
            // Deterministically derive distinct per-row summary/consent digests & funding outpoint
            let mut h_sum = Sha256::new();
            h_sum.update(b"WHIR-SHARD-02/extended-row-summary/v1");
            h_sum.update((idx as u32).to_le_bytes());
            h_sum.update(&row[46..78]);
            row[46..78].copy_from_slice(&h_sum.finalize());

            let mut h_con = Sha256::new();
            h_con.update(b"WHIR-SHARD-02/extended-row-consent/v1");
            h_con.update((idx as u32).to_le_bytes());
            h_con.update(&row[78..110]);
            row[78..110].copy_from_slice(&h_con.finalize());

            let mut h_tx = Sha256::new();
            h_tx.update(b"WHIR-SHARD-02/extended-row-funding-txid/v1");
            h_tx.update((idx as u32).to_le_bytes());
            h_tx.update(&row[564..596]);
            row[564..596].copy_from_slice(&h_tx.finalize());
            row[596..600].copy_from_slice(&(idx as u32).to_le_bytes());
        }
        let rt = row_amounts_totals(&row)?;
        total_coll = total_coll.checked_add(rt[0]).ok_or("collateral overflow")?;
        total_pay = total_pay.checked_add(rt[1]).ok_or("payout overflow")?;
        total_fee = total_fee.checked_add(rt[2]).ok_or("fee overflow")?;
        transcripts.push(row);
    }

    let mut journal = base_inputs.journal;
    // Update row_count (88..92) and cumulative totals (252..276) in the 276B LNMJNL01 journal
    journal[88..92].copy_from_slice(&(rows as u32).to_le_bytes());
    journal[252..260].copy_from_slice(&total_coll.to_le_bytes());
    journal[260..268].copy_from_slice(&total_pay.to_le_bytes());
    journal[268..276].copy_from_slice(&total_fee.to_le_bytes());
    // Distinct batch_txid (offset 8..40) committing to extended row count
    let mut h_btx = Sha256::new();
    h_btx.update(b"WHIR-SHARD-02/extended-batch-txid/v1");
    h_btx.update((rows as u32).to_le_bytes());
    h_btx.update(&base_inputs.journal[8..40]);
    journal[8..40].copy_from_slice(&h_btx.finalize());

    let journal_sha: [u8; 32] = Sha256::digest(journal).into();
    let epoch_bytes: [u8; 8] = journal[40..48].try_into().unwrap();
    let initial_chain = nova_chain_init_native(&journal_sha, &epoch_bytes);

    let mut cur_chain = initial_chain;
    let mut cur_totals = [0u64; 3];
    let mut boundaries = Vec::with_capacity(rows);
    for (idx, row) in transcripts.iter().enumerate() {
        let row_sha: [u8; 32] = Sha256::digest(row).into();
        let next_chain = nova_chain_step_native(&cur_chain, row, &row_sha);
        let rt = row_amounts_totals(row)?;
        let next_totals = [
            cur_totals[0] + rt[0],
            cur_totals[1] + rt[1],
            cur_totals[2] + rt[2],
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

    if cur_totals != [total_coll, total_pay, total_fee] {
        return Err("extended batch totals mismatch".to_owned());
    }

    Ok(PreparedBatchFile {
        schema: "shz-whir-prepared-batch/v1".to_owned(),
        label: format!("shz-demo-batch-{rows}rows"),
        rows,
        journal_276b_hex: hex::encode(journal),
        journal_sha256_hex: hex::encode(journal_sha),
        initial_chain_hex: hex::encode(initial_chain),
        final_chain_hex: hex::encode(cur_chain),
        final_totals: cur_totals,
        clearing_summary: json!({
            "scenario": format!("SatsHedgeZero extended_demo_batch({rows})"),
            "row_count": rows,
            "extended_beyond_nova_max_rows_32": true,
            "batch_txid_hex": hex::encode(&journal[8..40]),
            "total_collateral_sats": total_coll,
            "total_payout_sats": total_pay,
            "total_fee_sats": total_fee,
        }),
        row_boundaries: boundaries,
    })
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

pub const KEY_CACHE_SCHEMA_VERSION: &str = "shz-whir-keycache/v4";
pub const PINNED_ANCHOR_GC1_VK_SHA256: &str =
    "718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce";
pub const PINNED_SHARD_K1_GC1_VK_SHA256: &str =
    "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";

/// Independently pinned canonical VK SHA-256 for audited `r1_f6_4_p16` relations.
///
/// NOTE: Hashing a local cache alone cannot authenticate an untrusted cache directory;
/// trust in cached keys MUST anchor to an independent expected VK pin (or fresh setup).
pub fn pinned_expected_vk_sha256_for_tag(cache_tag: &str) -> Option<&'static str> {
    match cache_tag {
        "anchor_gc1" => Some(PINNED_ANCHOR_GC1_VK_SHA256),
        "shard_k1_gc1" => Some(PINNED_SHARD_K1_GC1_VK_SHA256),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyCacheMetadata {
    schema_version: String,
    cache_tag: String,
    relation_sha256: String,
    config_sha256: String,
    binding_sha256: String,
    vk_sha256: String,
    vk_bytes: u64,
    pk_sha256: String,
    pk_bytes: u64,
    #[serde(default)]
    vk_only: bool,
}

/// Canonical full R1CS relation digest covering dimensions, matrix counts, AND EVERY
/// ordered sparse entry `(row, col, canonical_u32(val))` across `A`, `B`, and `C`.
pub fn compute_canonical_r1cs_relation_sha256(shape: &spartan_whir::R1csShape<F>) -> String {
    let mut h = Sha256::new();
    h.update(b"shz-whir-r1cs-relation/v1\0");
    h.update((shape.num_cons as u64).to_le_bytes());
    h.update((shape.num_vars as u64).to_le_bytes());
    h.update((shape.num_io as u64).to_le_bytes());
    for (tag, mat) in [(b"A", &shape.a), (b"B", &shape.b), (b"C", &shape.c)] {
        h.update(tag);
        h.update((mat.num_rows as u64).to_le_bytes());
        h.update((mat.num_cols as u64).to_le_bytes());
        h.update((mat.entries.len() as u64).to_le_bytes());
        for e in &mat.entries {
            h.update((e.row as u64).to_le_bytes());
            h.update((e.col as u64).to_le_bytes());
            h.update(e.val.as_canonical_u32().to_le_bytes());
        }
    }
    hex::encode(h.finalize())
}

fn hash_whir_params(h: &mut Sha256, tag: &[u8], p: &spartan_whir::WhirParams) {
    h.update(tag);
    h.update((p.pow_bits as u64).to_le_bytes());
    h.update((p.folding_factor as u64).to_le_bytes());
    h.update((p.starting_log_inv_rate as u64).to_le_bytes());
    h.update((p.rs_domain_initial_reduction_factor as u64).to_le_bytes());
    match &p.folding_schedule {
        None => h.update([0u8]),
        Some(spartan_whir::WhirFoldingSchedule::Constant(c)) => {
            h.update([1u8]);
            h.update((*c as u64).to_le_bytes());
        }
        Some(spartan_whir::WhirFoldingSchedule::ConstantFromSecondRound { first, rest }) => {
            h.update([2u8]);
            h.update((*first as u64).to_le_bytes());
            h.update((*rest as u64).to_le_bytes());
        }
        Some(spartan_whir::WhirFoldingSchedule::PerRound(factors)) => {
            h.update([3u8]);
            h.update((factors.len() as u64).to_le_bytes());
            for &f in factors {
                h.update((f as u64).to_le_bytes());
            }
        }
    }
    h.update((p.round_log_inv_rates.len() as u64).to_le_bytes());
    for &r in &p.round_log_inv_rates {
        h.update((r as u64).to_le_bytes());
    }
}

/// Canonical explicit digest over every structured field of `SpartanSnarkConfig`.
pub fn compute_canonical_config_sha256(cfg: &spartan_whir::SpartanSnarkConfig) -> String {
    let mut h = Sha256::new();
    h.update(b"shz-whir-snark-config/v1\0");
    h.update([match cfg.matrix_closing {
        spartan_whir::MatrixClosingMode::Spark => 1u8,
        _ => 0u8,
    }]);
    h.update((cfg.security.security_level_bits as u64).to_le_bytes());
    h.update((cfg.security.merkle_security_bits as u64).to_le_bytes());
    h.update(format!("{:?}", cfg.security.soundness_assumption).as_bytes());
    h.update(b"\0");
    hash_whir_params(&mut h, b"witness", &cfg.whir_params);
    match &cfg.spark_whir_params {
        None => h.update([0u8]),
        Some(sp) => {
            h.update([1u8]);
            hash_whir_params(&mut h, b"fixed_value", &sp.fixed_value);
            hash_whir_params(&mut h, b"fixed_audit", &sp.fixed_audit);
            hash_whir_params(&mut h, b"read", &sp.read);
        }
    }
    hex::encode(h.finalize())
}

fn compute_key_cache_binding_sha256(
    cache_tag: &str,
    relation_sha256: &str,
    config_sha256: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(KEY_CACHE_SCHEMA_VERSION.as_bytes());
    h.update(b"\0");
    h.update(cache_tag.as_bytes());
    h.update(b"\0");
    h.update(relation_sha256.as_bytes());
    h.update(b"\0");
    h.update(config_sha256.as_bytes());
    hex::encode(h.finalize())
}

fn stream_sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = File::open(path).map_err(|e| format!("open '{}' for streaming hash: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(h.finalize()), total))
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(mut self) -> io::Result<(W, String, u64)> {
        self.inner.flush()?;
        let digest = hex::encode(self.hasher.finalize());
        Ok((self.inner, digest, self.bytes))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_key_cache_metadata_v3(
    meta_path: &Path,
    vk_path: &Path,
    pk_path: Option<&Path>,
    expected_tag: &str,
    expected_relation_sha: &str,
    expected_config_sha: &str,
    expected_binding_sha: &str,
    expected_vk_pin: Option<&str>,
) -> Result<(), String> {
    if !meta_path.is_file() {
        return Err(format!(
            "key cache binding failure: missing atomic commit metadata '{}' for tag '{}' (refusing partial/unbound cache)",
            meta_path.display(),
            expected_tag
        ));
    }
    let meta_bytes = fs::read(meta_path).map_err(|e| format!("read key cache meta: {e}"))?;
    let meta: KeyCacheMetadata =
        serde_json::from_slice(&meta_bytes).map_err(|e| format!("parse key cache meta: {e}"))?;
    if meta.schema_version != KEY_CACHE_SCHEMA_VERSION {
        return Err(format!(
            "key cache version mismatch: expected '{}', got '{}'",
            KEY_CACHE_SCHEMA_VERSION, meta.schema_version
        ));
    }
    if meta.cache_tag != expected_tag {
        return Err(format!(
            "key cache tag mismatch: expected '{}', got '{}'",
            expected_tag, meta.cache_tag
        ));
    }
    if meta.relation_sha256 != expected_relation_sha {
        return Err(format!(
            "key cache canonical R1CS relation mismatch for '{}': expected {}, got {}",
            expected_tag, expected_relation_sha, meta.relation_sha256
        ));
    }
    if meta.config_sha256 != expected_config_sha {
        return Err(format!(
            "key cache SNARK config mismatch for '{}': expected {}, got {}",
            expected_tag, expected_config_sha, meta.config_sha256
        ));
    }
    if meta.binding_sha256 != expected_binding_sha {
        return Err(format!(
            "key cache composite binding mismatch for '{}': expected {}, got {}",
            expected_tag, expected_binding_sha, meta.binding_sha256
        ));
    }
    let (actual_vk_sha, actual_vk_bytes) = stream_sha256_file(vk_path)?;
    if actual_vk_sha != meta.vk_sha256 || actual_vk_bytes != meta.vk_bytes {
        return Err(format!(
            "key cache VK digest/length mismatch for '{}': meta=({}, {}), actual=({}, {})",
            expected_tag, meta.vk_sha256, meta.vk_bytes, actual_vk_sha, actual_vk_bytes
        ));
    }
    if let Some(pin) = expected_vk_pin {
        if actual_vk_sha != pin || meta.vk_sha256 != pin {
            return Err(format!(
                "key cache VK violates independent expected pin for '{}': pinned={}, cached={}",
                expected_tag, pin, actual_vk_sha
            ));
        }
    }
    if let Some(pk_p) = pk_path {
        let (actual_pk_sha, actual_pk_bytes) = stream_sha256_file(pk_p)?;
        if actual_pk_sha != meta.pk_sha256 || actual_pk_bytes != meta.pk_bytes {
            return Err(format!(
                "key cache PK streaming digest/length mismatch for '{}': meta=({}, {}), actual=({}, {})",
                expected_tag, meta.pk_sha256, meta.pk_bytes, actual_pk_sha, actual_pk_bytes
            ));
        }
    }
    Ok(())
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
        let meta_path = dir.join(format!("{cache_tag}.meta.json"));
        let rel_sha = compute_canonical_r1cs_relation_sha256(shape);
        let cfg_sha = compute_canonical_config_sha256(cfg);
        let expected_binding = compute_key_cache_binding_sha256(cache_tag, &rel_sha, &cfg_sha);
        let expected_pin = pinned_expected_vk_sha256_for_tag(cache_tag);
        if meta_path.is_file() || pk_path.is_file() || vk_path.is_file() {
            verify_key_cache_metadata_v3(
                &meta_path,
                &vk_path,
                Some(&pk_path),
                cache_tag,
                &rel_sha,
                &cfg_sha,
                &expected_binding,
                expected_pin,
            )?;
            let t0 = Instant::now();
            if !pk_path.is_file() {
                return Err(format!(
                    "key cache '{}' is VK-only (GPU mode); CPU prover requires full PK/VK cache (use a separate CPU cache dir or rebuild keys on CPU)",
                    cache_tag
                ));
            }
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
        // Failure-atomic publication: stream PK & VK to temp files while computing SHA-256,
        // fsync all temps, rename PK & VK, then rename meta LAST as the atomic commit marker.
        let pid = std::process::id();
        let pk_tmp = dir.join(format!("{cache_tag}.{pid}.pk.tmp"));
        let vk_tmp = dir.join(format!("{cache_tag}.{pid}.vk.tmp"));
        let meta_tmp = dir.join(format!("{cache_tag}.{pid}.meta.tmp"));
        let cleanup_temps = || {
            let _ = fs::remove_file(&pk_tmp);
            let _ = fs::remove_file(&vk_tmp);
            let _ = fs::remove_file(&meta_tmp);
        };
        let publish_res: Result<(), String> = (|| {
            let (pk_sha, pk_bytes) = {
                let f = File::create(&pk_tmp).map_err(|e| format!("create pk tmp: {e}"))?;
                let mut hw = HashingWriter::new(BufWriter::new(f));
                bincode::serialize_into(&mut hw, &pk).map_err(|e| format!("ser pk: {e}"))?;
                let (bw, digest, len) = hw.finish().map_err(|e| format!("flush pk tmp: {e}"))?;
                let f_inner = bw.into_inner().map_err(|e| format!("into_inner pk tmp: {e}"))?;
                f_inner.sync_all().map_err(|e| format!("fsync pk tmp: {e}"))?;
                (digest, len)
            };
            let (vk_sha, vk_bytes) = {
                let f = File::create(&vk_tmp).map_err(|e| format!("create vk tmp: {e}"))?;
                let mut hw = HashingWriter::new(BufWriter::new(f));
                bincode::serialize_into(&mut hw, &vk).map_err(|e| format!("ser vk: {e}"))?;
                let (bw, digest, len) = hw.finish().map_err(|e| format!("flush vk tmp: {e}"))?;
                let f_inner = bw.into_inner().map_err(|e| format!("into_inner vk tmp: {e}"))?;
                f_inner.sync_all().map_err(|e| format!("fsync vk tmp: {e}"))?;
                (digest, len)
            };
            if let Some(pin) = expected_pin {
                if vk_sha != pin {
                    return Err(format!(
                        "freshly generated VK for '{cache_tag}' ({vk_sha}) disagrees with independent expected pin ({pin})"
                    ));
                }
            }
            let meta = KeyCacheMetadata {
                schema_version: KEY_CACHE_SCHEMA_VERSION.to_owned(),
                cache_tag: cache_tag.to_owned(),
                relation_sha256: rel_sha,
                config_sha256: cfg_sha,
                binding_sha256: expected_binding,
                vk_sha256: vk_sha,
                vk_bytes,
                pk_sha256: pk_sha,
                pk_bytes,
                vk_only: false,
            };
            {
                let mut f = File::create(&meta_tmp).map_err(|e| format!("create meta tmp: {e}"))?;
                f.write_all(&serde_json::to_vec_pretty(&meta).unwrap())
                    .map_err(|e| format!("write meta tmp: {e}"))?;
                f.sync_all().map_err(|e| format!("fsync meta tmp: {e}"))?;
            }
            fs::rename(&pk_tmp, &pk_path).map_err(|e| format!("atomic rename pk: {e}"))?;
            fs::rename(&vk_tmp, &vk_path).map_err(|e| format!("atomic rename vk: {e}"))?;
            // Commit marker published LAST!
            fs::rename(&meta_tmp, &meta_path).map_err(|e| format!("atomic rename meta: {e}"))?;
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if let Err(e) = publish_res {
            cleanup_temps();
            return Err(e);
        }
        return Ok((pk, vk, setup_s, false, Some(vk_path)));
    }
    let t0 = Instant::now();
    let (pk, vk) = WhirProtocol::setup_with_config(shape, cfg)
        .map_err(|e| format!("SPARK setup failed: {e:?}"))?;
    Ok((pk, vk, t0.elapsed().as_secs_f64(), false, None))
}

/// Atomically publish a VK-only Key-Cache v4 entry (used by GPU provers so zero 2.5 GiB `pk.bin`
/// is ever allocated or written to disk!).
#[cfg(any(feature = "gpu", test))]
fn publish_vk_only_cache_v4(
    dir: &Path,
    cache_tag: &str,
    rel_sha: String,
    cfg_sha: String,
    expected_binding: String,
    expected_pin: Option<&str>,
    vk: &PoseidonVerifyingKey<EF>,
) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir key_cache: {e}"))?;
    let vk_path = dir.join(format!("{cache_tag}.vk.bin"));
    let meta_path = dir.join(format!("{cache_tag}.meta.json"));
    let pid = std::process::id();
    let vk_tmp = dir.join(format!("{cache_tag}.{pid}.vk.tmp"));
    let meta_tmp = dir.join(format!("{cache_tag}.{pid}.meta.tmp"));
    let cleanup = || {
        let _ = fs::remove_file(&vk_tmp);
        let _ = fs::remove_file(&meta_tmp);
    };
    let res: Result<(), String> = (|| {
        let (vk_sha, vk_bytes) = {
            let f = File::create(&vk_tmp).map_err(|e| format!("create vk tmp: {e}"))?;
            let mut hw = HashingWriter::new(BufWriter::new(f));
            bincode::serialize_into(&mut hw, vk).map_err(|e| format!("ser vk: {e}"))?;
            let (bw, digest, len) = hw.finish().map_err(|e| format!("flush vk tmp: {e}"))?;
            let f_inner = bw.into_inner().map_err(|e| format!("into_inner vk tmp: {e}"))?;
            f_inner.sync_all().map_err(|e| format!("fsync vk tmp: {e}"))?;
            (digest, len)
        };
        if let Some(pin) = expected_pin {
            if vk_sha != pin {
                return Err(format!(
                    "GPU-generated VK for '{cache_tag}' ({vk_sha}) disagrees with independent expected pin ({pin})"
                ));
            }
        }
        let meta = KeyCacheMetadata {
            schema_version: KEY_CACHE_SCHEMA_VERSION.to_owned(),
            cache_tag: cache_tag.to_owned(),
            relation_sha256: rel_sha,
            config_sha256: cfg_sha,
            binding_sha256: expected_binding,
            vk_sha256: vk_sha,
            vk_bytes,
            pk_sha256: String::new(),
            pk_bytes: 0,
            vk_only: true,
        };
        {
            let mut f = File::create(&meta_tmp).map_err(|e| format!("create meta tmp: {e}"))?;
            f.write_all(&serde_json::to_vec_pretty(&meta).unwrap())
                .map_err(|e| format!("write meta tmp: {e}"))?;
            f.sync_all().map_err(|e| format!("fsync meta tmp: {e}"))?;
        }
        fs::rename(&vk_tmp, &vk_path).map_err(|e| format!("atomic rename vk: {e}"))?;
        fs::rename(&meta_tmp, &meta_path).map_err(|e| format!("atomic rename meta: {e}"))?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = res {
        cleanup();
        return Err(e);
    }
    Ok(vk_path)
}

/// Production active key loader supporting both full CPU PK/VK caching and
/// zero-PK GPU-native setup + VK-only Key-Cache v4 (`authenticate_vk_on_cpu = false` skips
/// redundant CPU Merkle rebuild inside GPU prover processes when a separate pure-CPU verifier
/// authenticates and verifies every proof!).
pub fn load_or_setup_active_keys_opts(
    shape: &spartan_whir::R1csShape<F>,
    cfg: &spartan_whir::SpartanSnarkConfig,
    cache_tag: &str,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
    authenticate_vk_on_cpu: bool,
) -> Result<(ActiveProvingKey, PoseidonVerifyingKey<EF>, f64, bool, Option<PathBuf>, Option<Value>), String> {
    #[cfg(not(feature = "gpu"))]
    let _ = authenticate_vk_on_cpu;
    backend.apply_vram_cap()?;
    match backend {
        ProverBackend::Cpu => {
            let (pk, vk, setup_s, hit, vk_path) =
                load_or_setup_keys(shape, cfg, cache_tag, key_cache_dir)?;
            Ok((ActiveProvingKey::Cpu(pk), vk, setup_s, hit, vk_path, None))
        }
        ProverBackend::Gpu { .. } => {
            #[cfg(feature = "gpu")]
            {
                let t0 = Instant::now();
                let mut vk_cache_path = None;
                let mut disk_hit = false;

                if let Some(dir) = key_cache_dir {
                    fs::create_dir_all(dir).map_err(|e| format!("mkdir key_cache: {e}"))?;
                    let pk_path = dir.join(format!("{cache_tag}.pk.bin"));
                    let vk_path = dir.join(format!("{cache_tag}.vk.bin"));
                    let meta_path = dir.join(format!("{cache_tag}.meta.json"));
                    let rel_sha = compute_canonical_r1cs_relation_sha256(shape);
                    let cfg_sha = compute_canonical_config_sha256(cfg);
                    let expected_binding =
                        compute_key_cache_binding_sha256(cache_tag, &rel_sha, &cfg_sha);
                    let expected_pin = pinned_expected_vk_sha256_for_tag(cache_tag);

                    if meta_path.is_file() || vk_path.is_file() || pk_path.is_file() {
                        verify_key_cache_metadata_v3(
                            &meta_path,
                            &vk_path,
                            if pk_path.is_file() {
                                Some(pk_path.as_path())
                            } else {
                                None
                            },
                            cache_tag,
                            &rel_sha,
                            &cfg_sha,
                            &expected_binding,
                            expected_pin,
                        )?;
                        let mut vk: PoseidonVerifyingKey<EF> = bincode::deserialize_from(
                            BufReader::new(File::open(&vk_path).map_err(|e| format!("open vk: {e}"))?),
                        )
                        .map_err(|e| format!("deserialize vk: {e}"))?;
                        // GPU hydration recomputes fixed SPARK table commitments on RTX 5080 and
                        // fails closed if any Merkle root differs from `vk.spark_fixed_commitments()`!
                        let (gpu_pk, hyd_tel) =
                            shz_whir_cuda::gpu_spark::GpuSparkProvingKey::from_authenticated_vk(&vk)?;
                        if authenticate_vk_on_cpu {
                            vk.authenticate()
                                .map_err(|e| format!("authenticate cached vk on CPU: {e:?}"))?;
                        }
                        vk_cache_path = Some(vk_path);
                        disk_hit = true;
                        let hyd_json = serde_json::to_value(&hyd_tel)
                            .map_err(|e| format!("serialize gpu hydration telemetry: {e}"))?;
                        return Ok((
                            ActiveProvingKey::Gpu(Box::new(gpu_pk)),
                            vk,
                            t0.elapsed().as_secs_f64(),
                            disk_hit,
                            vk_cache_path,
                            Some(hyd_json),
                        ));
                    }

                    // GPU-native cold setup (ZERO CPU ProvingKey allocation, ZERO 2.5 GiB pk.bin!)
                    let (gpu_pk, mut vk, hyd_tel) =
                        shz_whir_cuda::gpu_spark::GpuSparkProvingKey::setup_on_gpu(shape, cfg)?;
                    let vp = publish_vk_only_cache_v4(
                        dir,
                        cache_tag,
                        rel_sha,
                        cfg_sha,
                        expected_binding,
                        expected_pin,
                        &vk,
                    )?;
                    if authenticate_vk_on_cpu {
                        vk.authenticate()
                            .map_err(|e| format!("authenticate GPU-built vk on CPU: {e:?}"))?;
                    }
                    vk_cache_path = Some(vp);
                    let hyd_json = serde_json::to_value(&hyd_tel)
                        .map_err(|e| format!("serialize gpu hydration telemetry: {e}"))?;
                    return Ok((
                        ActiveProvingKey::Gpu(Box::new(gpu_pk)),
                        vk,
                        t0.elapsed().as_secs_f64(),
                        disk_hit,
                        vk_cache_path,
                        Some(hyd_json),
                    ));
                }

                // Uncached GPU-native setup (ZERO CPU ProvingKey allocation!)
                let (gpu_pk, mut vk, hyd_tel) =
                    shz_whir_cuda::gpu_spark::GpuSparkProvingKey::setup_on_gpu(shape, cfg)?;
                if authenticate_vk_on_cpu {
                    vk.authenticate()
                        .map_err(|e| format!("authenticate GPU-built vk on CPU: {e:?}"))?;
                }
                let hyd_json = serde_json::to_value(&hyd_tel)
                    .map_err(|e| format!("serialize gpu hydration telemetry: {e}"))?;
                Ok((
                    ActiveProvingKey::Gpu(Box::new(gpu_pk)),
                    vk,
                    t0.elapsed().as_secs_f64(),
                    disk_hit,
                    vk_cache_path,
                    Some(hyd_json),
                ))
            }
            #[cfg(not(feature = "gpu"))]
            {
                Err("GPU backend requested without `--features gpu`".to_owned())
            }
        }
    }
}

fn load_or_setup_active_keys(
    shape: &spartan_whir::R1csShape<F>,
    cfg: &spartan_whir::SpartanSnarkConfig,
    cache_tag: &str,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<(ActiveProvingKey, PoseidonVerifyingKey<EF>, f64, bool, Option<PathBuf>, Option<Value>), String> {
    load_or_setup_active_keys_opts(shape, cfg, cache_tag, key_cache_dir, backend, true)
}

pub(crate) fn load_or_setup_active_keys_pub(
    shape: &spartan_whir::R1csShape<F>,
    cfg: &spartan_whir::SpartanSnarkConfig,
    cache_tag: &str,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<(ActiveProvingKey, PoseidonVerifyingKey<EF>, f64, bool, Option<PathBuf>, Option<Value>), String> {
    load_or_setup_active_keys(shape, cfg, cache_tag, key_cache_dir, backend)
}

pub(crate) fn export_compact_vk_json(
    vk: &PoseidonVerifyingKey<EF>,
    vk_sha: &str,
    vk_len: usize,
) -> Result<Value, String> {
    export_compact_vk(vk, vk_sha, vk_len)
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
    prove_journal_anchor_with_backend(batch, out_dir, gc_tuned, key_cache_dir, ProverBackend::Cpu)
}

/// Prove the `276B` `LNMJNL01` journal anchor using an explicit [`ProverBackend`].
pub fn prove_journal_anchor_with_backend(
    batch: &PreparedBatchFile,
    out_dir: &Path,
    gc_tuned: bool,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let profile = if gc_tuned {
        WhirProfile::GcTuned
    } else {
        WhirProfile::Recommended
    };
    prove_journal_anchor_with_profile(batch, out_dir, profile, key_cache_dir, backend)
}

/// Prove the `276B` `LNMJNL01` journal anchor using an explicit [`WhirProfile`] & [`ProverBackend`].
pub fn prove_journal_anchor_with_profile(
    batch: &PreparedBatchFile,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let gc_tuned = matches!(profile, WhirProfile::GcTuned);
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
    let cfg = spark_config_for_profile(&shape, profile)?;
    let tag = format!("anchor_{}", profile.cache_tag_suffix());
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys(&shape, &cfg, &tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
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
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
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
        "whir_profile": profile.as_str(),
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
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
            "experimental_gpu_backend": matches!(backend, ProverBackend::Gpu { .. }),
            "production_ready": false,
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
    let profile = if gc_tuned {
        WhirProfile::GcTuned
    } else {
        WhirProfile::Recommended
    };
    prove_row_shard_with_profile(batch, start_row, end_row, out_dir, profile, key_cache_dir)
}

/// Prove one contiguous `k`-row shard `[start_row..end_row)` using an explicit 116-bit [`WhirProfile`].
pub fn prove_row_shard_with_profile(
    batch: &PreparedBatchFile,
    start_row: usize,
    end_row: usize,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
) -> Result<Value, String> {
    prove_row_shard_with_backend(
        batch,
        start_row,
        end_row,
        out_dir,
        profile,
        key_cache_dir,
        ProverBackend::Cpu,
    )
}

/// Prove one contiguous `k`-row shard `[start_row..end_row)` using explicit [`WhirProfile`] & [`ProverBackend`].
pub fn prove_row_shard_with_backend(
    batch: &PreparedBatchFile,
    start_row: usize,
    end_row: usize,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    if start_row >= end_row || end_row > batch.rows {
        return Err(format!("invalid shard range [{start_row}..{end_row}) for {} rows", batch.rows));
    }
    let gc_tuned = matches!(profile, WhirProfile::GcTuned);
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

    eprintln!(
        "[phase] r1cs_synthesis backend={} profile={} k={k}",
        backend.as_str(),
        profile.as_str()
    );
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
    let cfg = spark_config_for_profile(&shape, profile)?;
    let tag = format!("shard_k{k}_{}", profile.cache_tag_suffix());
    eprintln!(
        "[phase] setup_keys backend={} profile={} tag={tag} rss_mib={:.1}",
        backend.as_str(),
        profile.as_str(),
        current_rss_bytes() as f64 / (1024.0 * 1024.0)
    );
    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys(&shape, &cfg, &tag, key_cache_dir, backend)?;
    drop(shape);

    eprintln!(
        "[phase] prove backend={} profile={} setup_s={setup_s:.2} rss_mib={:.1} peak_rss_mib={:.1}",
        backend.as_str(),
        profile.as_str(),
        current_rss_bytes() as f64 / (1024.0 * 1024.0),
        peak_rss_bytes() as f64 / (1024.0 * 1024.0)
    );
    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);
    eprintln!(
        "[phase] native_verify backend={} profile={} prove_s={prove_s:.2} peak_rss_mib={:.1}",
        backend.as_str(),
        profile.as_str(),
        peak_rss_bytes() as f64 / (1024.0 * 1024.0)
    );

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
        "backend": backend.as_str(),
        "vram_cap_mib": backend.vram_cap_mib(),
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
        "whir_profile": profile.as_str(),
        "key_cache_hit": cache_hit,
        "proof_bytes": proof_bytes.len(),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pub_bytes),
        "vk_sha256": vk_sha,
        "vk_bytes": vk_len,
        "vk_bin_path": vk_file.to_string_lossy(),
        "peak_rss_bytes": peak_rss_bytes(),
        "gpu_hydration": gpu_hydration,
        "gpu_telemetry": gpu_telemetry,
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
            "experimental_gpu_backend": matches!(backend, ProverBackend::Gpu { .. }),
            "production_ready": false,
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

fn decode_public_state_from_field(public: &[F], kind: &str) -> Result<Value, String> {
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

    match kind {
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
            Ok(json!({
                "journal_sha256_hex": hex::encode(&pub_u8[276..308]),
                "initial_chain_hex": hex::encode(&pub_u8[308..340]),
                "total_rows": total_rows,
                "final_totals": totals,
            }))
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
            Ok(json!({
                "k": k,
                "start_chain_hex": hex::encode(&pub_u8[0..32]),
                "end_chain_hex": hex::encode(&pub_u8[32..64]),
                "start_totals": start_totals,
                "end_totals": end_totals,
                "transcript_shas_hex": shas,
            }))
        }
        "rel2_shared_oracle" => {
            if pub_u8.len() != 148 {
                return Err(format!("expected 148 rel2 public bytes, got {}", pub_u8.len()));
            }
            let st = [
                u64::from_le_bytes(pub_u8[96..104].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[104..112].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[112..120].try_into().unwrap()),
            ];
            let et = [
                u64::from_le_bytes(pub_u8[120..128].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[128..136].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[136..144].try_into().unwrap()),
            ];
            Ok(json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "start_chain_hex": hex::encode(&pub_u8[32..64]),
                "end_chain_hex": hex::encode(&pub_u8[64..96]),
                "start_totals": st,
                "end_totals": et,
                "fill_count": u32::from_le_bytes(pub_u8[144..148].try_into().unwrap()),
            }))
        }
        "rel3_account_accum" => {
            if pub_u8.len() != 212 {
                return Err(format!("expected 212 rel3 public bytes, got {}", pub_u8.len()));
            }
            let st = [
                u64::from_le_bytes(pub_u8[160..168].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[168..176].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[176..184].try_into().unwrap()),
            ];
            let et = [
                u64::from_le_bytes(pub_u8[184..192].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[192..200].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[200..208].try_into().unwrap()),
            ];
            Ok(json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "start_chain_hex": hex::encode(&pub_u8[32..64]),
                "end_chain_hex": hex::encode(&pub_u8[64..96]),
                "pre_acct_root_hex": hex::encode(&pub_u8[96..128]),
                "post_acct_root_hex": hex::encode(&pub_u8[128..160]),
                "start_totals": st,
                "end_totals": et,
                "fill_count": u32::from_le_bytes(pub_u8[208..212].try_into().unwrap()),
            }))
        }
        "rel4_leaf" => {
            if pub_u8.len() != 96 {
                return Err(format!("expected 96 rel4_leaf public bytes, got {}", pub_u8.len()));
            }
            let tot = [
                u64::from_le_bytes(pub_u8[64..72].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[72..80].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[80..88].try_into().unwrap()),
            ];
            Ok(json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "leaf_digest_hex": hex::encode(&pub_u8[32..64]),
                "totals": tot,
                "leaf_index": u32::from_le_bytes(pub_u8[88..92].try_into().unwrap()),
                "fill_count": u32::from_le_bytes(pub_u8[92..96].try_into().unwrap()),
            }))
        }
        "rel4_epoch" => {
            if pub_u8.len() != 160 {
                return Err(format!("expected 160 rel4_epoch public bytes, got {}", pub_u8.len()));
            }
            let tot = [
                u64::from_le_bytes(pub_u8[128..136].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[136..144].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[144..152].try_into().unwrap()),
            ];
            Ok(json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "epoch_leaves_root_hex": hex::encode(&pub_u8[32..64]),
                "epoch_settlement_root_hex": hex::encode(&pub_u8[64..96]),
                "epoch_commitment_digest_hex": hex::encode(&pub_u8[96..128]),
                "epoch_totals": tot,
                "leaf_count": u32::from_le_bytes(pub_u8[152..156].try_into().unwrap()),
                "total_fills": u32::from_le_bytes(pub_u8[156..160].try_into().unwrap()),
            }))
        }
        other => Err(format!("unknown artifact kind '{other}'")),
    }
}

struct CachedProverEntry {
    tag: String,
    pk: ActiveProvingKey,
    vk: PoseidonVerifyingKey<EF>,
    vk_sha256: String,
    vk_bytes_len: usize,
    vk_bin_path: Option<PathBuf>,
    compact_vk_json: String,
    gpu_hydration: Option<Value>,
}

/// Persistent warm prover retaining ONE hydrated proving key (`Cpu` or optional `Gpu`) +
/// authenticated `PoseidonVerifyingKey` at a time (evicting any different tag before allocating
/// to cap RSS/VRAM) plus a parsed `PreparedBatchFile` cache across consecutive shards.
pub struct WarmProverState {
    backend: ProverBackend,
    active_key: Option<CachedProverEntry>,
    cached_batch: Option<(PathBuf, PreparedBatchFile)>,
    cached_workload: Option<(PathBuf, crate::auction_relations::AuctionProofWorkloadJson)>,
    pub tasks_served: u64,
}

impl Default for WarmProverState {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmProverState {
    pub fn new() -> Self {
        Self {
            backend: ProverBackend::Cpu,
            active_key: None,
            cached_batch: None,
            cached_workload: None,
            tasks_served: 0,
        }
    }

    pub fn with_backend(backend: ProverBackend) -> Result<Self, String> {
        backend.apply_vram_cap()?;
        Ok(Self {
            backend,
            active_key: None,
            cached_batch: None,
            cached_workload: None,
            tasks_served: 0,
        })
    }

    pub fn backend(&self) -> ProverBackend {
        self.backend
    }

    pub fn active_key_tag(&self) -> Option<&str> {
        self.active_key.as_ref().map(|e| e.tag.as_str())
    }

    fn load_batch(&mut self, batch_path: &Path) -> Result<PreparedBatchFile, String> {
        if let Some((ref p, ref b)) = self.cached_batch {
            if p == batch_path {
                return Ok(b.clone());
            }
        }
        let batch: PreparedBatchFile = serde_json::from_slice(
            &fs::read(batch_path).map_err(|e| format!("read batch: {e}"))?,
        )
        .map_err(|e| format!("parse batch: {e}"))?;
        self.cached_batch = Some((batch_path.to_path_buf(), batch.clone()));
        Ok(batch)
    }

    fn load_workload(
        &mut self,
        wl_path: &Path,
    ) -> Result<crate::auction_relations::AuctionProofWorkloadJson, String> {
        if let Some((ref p, ref w)) = self.cached_workload {
            if p == wl_path {
                return Ok(w.clone());
            }
        }
        let wl: crate::auction_relations::AuctionProofWorkloadJson = serde_json::from_slice(
            &fs::read(wl_path).map_err(|e| format!("read workload: {e}"))?,
        )
        .map_err(|e| format!("parse workload: {e}"))?;
        self.cached_workload = Some((wl_path.to_path_buf(), wl.clone()));
        Ok(wl)
    }

    /// Ensure the active in-memory hydrated PK/VK matches `tag`.
    /// Returns `(setup_or_load_seconds, disk_cache_hit, in_memory_hit)`.
    fn ensure_key_with_profile(
        &mut self,
        tag: &str,
        shape: &spartan_whir::R1csShape<F>,
        profile: WhirProfile,
        key_cache_dir: Option<&Path>,
    ) -> Result<(f64, bool, bool), String> {
        if let Some(ref cur) = self.active_key {
            if cur.tag == tag {
                return Ok((0.0, true, true));
            }
        }
        // Strictly drop prior hydrated PK/VK before allocating a different shape's key!
        self.active_key = None;
        let cfg = spark_config_for_profile(shape, profile)?;
        let (pk, vk, setup_s, disk_hit, vk_cache_path, gpu_hydration) =
            load_or_setup_active_keys(shape, &cfg, tag, key_cache_dir, self.backend)?;
        let (vk_sha256, vk_bytes_len) = if let Some(ref p) = vk_cache_path {
            let raw = fs::read(p).map_err(|e| format!("read cached vk: {e}"))?;
            (sha256_hex(&raw), raw.len())
        } else {
            let raw = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
            (sha256_hex(&raw), raw.len())
        };
        let compact_vk = export_compact_vk(&vk, &vk_sha256, vk_bytes_len)?;
        let compact_vk_json = serde_json::to_string_pretty(&compact_vk).unwrap();
        self.active_key = Some(CachedProverEntry {
            tag: tag.to_owned(),
            pk,
            vk,
            vk_sha256,
            vk_bytes_len,
            vk_bin_path: vk_cache_path,
            compact_vk_json,
            gpu_hydration,
        });
        Ok((setup_s, disk_hit, false))
    }

    pub fn prove_anchor_from_path(
        &mut self,
        batch_path: &Path,
        out_dir: &Path,
        gc_tuned: bool,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        let profile = if gc_tuned {
            WhirProfile::GcTuned
        } else {
            WhirProfile::Recommended
        };
        self.prove_anchor_from_path_with_profile(batch_path, out_dir, profile, key_cache_dir)
    }

    pub fn prove_anchor_from_path_with_profile(
        &mut self,
        batch_path: &Path,
        out_dir: &Path,
        profile: WhirProfile,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        let gc_tuned = matches!(profile, WhirProfile::GcTuned);
        let batch = self.load_batch(batch_path)?;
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
        let tag = format!("anchor_{}", profile.cache_tag_suffix());
        let (setup_s, disk_hit, mem_hit) =
            self.ensure_key_with_profile(&tag, &shape, profile, key_cache_dir)?;
        drop(shape);

        let entry = self.active_key.as_ref().unwrap();
        let t_prove = Instant::now();
        let (proof, gpu_telemetry) = entry.pk.prove(witness, public.clone())?;
        let prove_s = t_prove.elapsed().as_secs_f64();

        let t_ver = Instant::now();
        entry
            .vk
            .verify(&public, &proof)
            .map_err(|e| format!("anchor native verify failed: {e:?}"))?;
        let verify_s = t_ver.elapsed().as_secs_f64();

        let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
        let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
        fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
        fs::write(out_dir.join("spark_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write proof: {e}"))?;
        fs::write(out_dir.join("public_inputs.bin"), &pub_bytes)
            .map_err(|e| format!("write pub: {e}"))?;
        fs::write(out_dir.join("spark_vk_compact.json"), &entry.compact_vk_json)
            .map_err(|e| format!("write compact vk: {e}"))?;
        let vk_file = if let Some(ref p) = entry.vk_bin_path {
            p.clone()
        } else {
            let p = out_dir.join("spark_vk.bin");
            let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
            bincode::serialize_into(&mut w, &entry.vk).map_err(|e| format!("ser vk: {e}"))?;
            p
        };

        let gpu_hydration = if !mem_hit {
            entry.gpu_hydration.clone()
        } else {
            None
        };
        let backend = self.backend;
        self.tasks_served += 1;
        let receipt = json!({
            "schema": "shz-whir-anchor-receipt/v1",
            "ok": true,
            "kind": "journal_anchor",
            "worker_mode": "warm",
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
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
            "whir_profile": profile.as_str(),
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_hit": disk_hit,
            "key_in_memory_hit": mem_hit,
            "proof_bytes": proof_bytes.len(),
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pub_bytes),
            "vk_sha256": entry.vk_sha256,
            "vk_bytes": entry.vk_bytes_len,
            "vk_bin_path": vk_file.to_string_lossy(),
            "current_rss_bytes": current_rss_bytes(),
            "peak_rss_bytes": peak_rss_bytes(),
            "gpu_hydration": gpu_hydration,
            "gpu_telemetry": gpu_telemetry,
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
                "experimental_gpu_backend": matches!(backend, ProverBackend::Gpu { .. }),
                "production_ready": false,
            }
        });
        fs::write(
            out_dir.join("receipt.json"),
            serde_json::to_string_pretty(&receipt).unwrap(),
        )
        .map_err(|e| format!("write receipt: {e}"))?;
        Ok(receipt)
    }

    pub fn prove_shard_from_path(
        &mut self,
        batch_path: &Path,
        start_row: usize,
        end_row: usize,
        out_dir: &Path,
        gc_tuned: bool,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        let profile = if gc_tuned {
            WhirProfile::GcTuned
        } else {
            WhirProfile::Recommended
        };
        self.prove_shard_from_path_with_profile(
            batch_path,
            start_row,
            end_row,
            out_dir,
            profile,
            key_cache_dir,
        )
    }

    pub fn prove_shard_from_path_with_profile(
        &mut self,
        batch_path: &Path,
        start_row: usize,
        end_row: usize,
        out_dir: &Path,
        profile: WhirProfile,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        let gc_tuned = matches!(profile, WhirProfile::GcTuned);
        let batch = self.load_batch(batch_path)?;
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

        // Negative witness mutation check
        let mut bad_w = witness.clone();
        bad_w.w[*chain_wires.last().unwrap()] += F::ONE;
        if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
            return Err("mutated shard chain witness unexpectedly satisfied R1CS".to_owned());
        }
        drop(bad_w);

        let num_cons = shape.num_cons;
        let num_vars = shape.num_vars;
        let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
        let tag = format!("shard_k{k}_{}", profile.cache_tag_suffix());
        let (setup_s, disk_hit, mem_hit) =
            self.ensure_key_with_profile(&tag, &shape, profile, key_cache_dir)?;
        drop(shape);

        let entry = self.active_key.as_ref().unwrap();
        let t_prove = Instant::now();
        let (proof, gpu_telemetry) = entry.pk.prove(witness, public.clone())?;
        let prove_s = t_prove.elapsed().as_secs_f64();

        let t_ver = Instant::now();
        entry
            .vk
            .verify(&public, &proof)
            .map_err(|e| format!("shard native verify failed: {e:?}"))?;
        let verify_s = t_ver.elapsed().as_secs_f64();

        // Negative public-input mutation check
        let mut bad_pub = public.clone();
        bad_pub[32] += F::ONE;
        if entry.vk.verify(&bad_pub, &proof).is_ok() {
            return Err("mutated shard end_chain unexpectedly passed verify".to_owned());
        }

        let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
        let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
        fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
        fs::write(out_dir.join("spark_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write proof: {e}"))?;
        fs::write(out_dir.join("public_inputs.bin"), &pub_bytes)
            .map_err(|e| format!("write pub: {e}"))?;
        fs::write(out_dir.join("spark_vk_compact.json"), &entry.compact_vk_json)
            .map_err(|e| format!("write compact vk: {e}"))?;
        let vk_file = if let Some(ref p) = entry.vk_bin_path {
            p.clone()
        } else {
            let p = out_dir.join("spark_vk.bin");
            let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
            bincode::serialize_into(&mut w, &entry.vk).map_err(|e| format!("ser vk: {e}"))?;
            p
        };

        let gpu_hydration = if !mem_hit {
            entry.gpu_hydration.clone()
        } else {
            None
        };
        let backend = self.backend;
        self.tasks_served += 1;
        let receipt = json!({
            "schema": "shz-whir-shard-receipt/v1",
            "ok": true,
            "kind": "row_shard",
            "worker_mode": "warm",
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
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
            "whir_profile": profile.as_str(),
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_hit": disk_hit,
            "key_in_memory_hit": mem_hit,
            "proof_bytes": proof_bytes.len(),
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pub_bytes),
            "vk_sha256": entry.vk_sha256,
            "vk_bytes": entry.vk_bytes_len,
            "vk_bin_path": vk_file.to_string_lossy(),
            "current_rss_bytes": current_rss_bytes(),
            "peak_rss_bytes": peak_rss_bytes(),
            "gpu_hydration": gpu_hydration,
            "gpu_telemetry": gpu_telemetry,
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
                "experimental_gpu_backend": matches!(backend, ProverBackend::Gpu { .. }),
                "production_ready": false,
            }
        });
        fs::write(
            out_dir.join("receipt.json"),
            serde_json::to_string_pretty(&receipt).unwrap(),
        )
        .map_err(|e| format!("write receipt: {e}"))?;
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove_auction_relation_from_path(
        &mut self,
        kind: crate::auction_relations::AuctionRelationKind,
        workload_path: &Path,
        start: usize,
        end: usize,
        leaf_index: u32,
        leaf_size: usize,
        out_dir: &Path,
        profile: WhirProfile,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        use crate::auction_relations::*;
        let workload = self.load_workload(workload_path)?;
        let t_total = Instant::now();
        let t_synth = Instant::now();
        let (shape, witness, public, flip_wire, cache_shape_tag, fills_covered) = match kind {
            AuctionRelationKind::Rel2SharedOracle => {
                let (s, w, p, fw) = synth_rel2_shared_oracle_batch(&workload, start, end)?;
                (s, w, p, fw, format!("rel2_v2_m{}", end - start), end - start)
            }
            AuctionRelationKind::Rel3AccountAccum => {
                let (s, w, p, fw) = synth_rel3_account_accum_validity(&workload, start, end)?;
                (s, w, p, fw, format!("rel3_v2_m{}", end - start), end - start)
            }
            AuctionRelationKind::Rel4Leaf => {
                let (s, w, p, fw) = synth_rel4_auction_leaf(&workload, leaf_index, start, end)?;
                (s, w, p, fw, format!("rel4_leaf_v2_m{}", end - start), end - start)
            }
            AuctionRelationKind::Rel4Epoch => {
                let (s, w, p, fw) = synth_rel4_epoch_agg(&workload, leaf_size)?;
                let nl = workload.fills.len() / leaf_size;
                (s, w, p, fw, format!("rel4_epoch_v2_l{nl}"), workload.fills.len())
            }
        };
        validate_satisfaction(&shape, &witness, &public)
            .map_err(|e| format!("{} R1CS failed: {e:?}", kind.kind_str()))?;
        let synth_s = t_synth.elapsed().as_secs_f64();

        let mut bad_w = witness.clone();
        bad_w.w[flip_wire] += F::ONE;
        if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
            return Err(format!("mutated {} witness unexpectedly satisfied", kind.kind_str()));
        }
        drop(bad_w);

        let num_cons = shape.num_cons;
        let num_vars = shape.num_vars;
        let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
        let tag = format!("{cache_shape_tag}_{}", profile.cache_tag_suffix());
        let (setup_s, disk_hit, mem_hit) =
            self.ensure_key_with_profile(&tag, &shape, profile, key_cache_dir)?;
        drop(shape);

        let entry = self.active_key.as_ref().unwrap();
        let t_prove = Instant::now();
        let (proof, gpu_telemetry) = entry.pk.prove(witness, public.clone())?;
        let prove_s = t_prove.elapsed().as_secs_f64();

        let t_ver = Instant::now();
        entry
            .vk
            .verify(&public, &proof)
            .map_err(|e| format!("{} verify failed: {e:?}", kind.kind_str()))?;
        let verify_s = t_ver.elapsed().as_secs_f64();

        let mut bad_pub = public.clone();
        bad_pub[32] += F::ONE;
        if entry.vk.verify(&bad_pub, &proof).is_ok() {
            return Err(format!("mutated {} public input passed verify", kind.kind_str()));
        }

        let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
        let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
        fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
        fs::write(out_dir.join("spark_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write proof: {e}"))?;
        fs::write(out_dir.join("public_inputs.bin"), &pub_bytes)
            .map_err(|e| format!("write pub: {e}"))?;
        fs::write(out_dir.join("spark_vk_compact.json"), &entry.compact_vk_json)
            .map_err(|e| format!("write compact vk: {e}"))?;
        let vk_file = if let Some(ref p) = entry.vk_bin_path {
            p.clone()
        } else {
            let p = out_dir.join("spark_vk.bin");
            let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
            bincode::serialize_into(&mut w, &entry.vk).map_err(|e| format!("ser vk: {e}"))?;
            p
        };

        let gpu_hydration = if !mem_hit {
            entry.gpu_hydration.clone()
        } else {
            None
        };
        let backend = self.backend;
        self.tasks_served += 1;
        let receipt = json!({
            "schema": "shz-auction-01/relation-proof-receipt/v1",
            "ok": true,
            "kind": kind.kind_str(),
            "relation_id": kind.relation_id(),
            "experimental_relation": true,
            "equivalent_to_shz_v2_600b_transcript": false,
            "non_recursive_tier2_obligation": matches!(kind, AuctionRelationKind::Rel4Epoch),
            "worker_mode": "warm",
            "workload_id": workload.workload_id,
            "regime": workload.regime,
            "fills_covered": fills_covered,
            "start_row": start,
            "end_row": end,
            "whir_profile": profile.as_str(),
            "soundness_assumption": profile.soundness_assumption_name(),
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
            "constraints": num_cons,
            "constraints_per_fill": (num_cons as f64) / (fills_covered.max(1) as f64),
            "witness_variables": num_vars,
            "nonzero_matrix_entries": nnz,
            "public_field_elements": public.len(),
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_tag": tag,
            "key_cache_hit": disk_hit,
            "key_in_memory_hit": mem_hit,
            "proof_bytes": proof_bytes.len(),
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pub_bytes),
            "vk_sha256": entry.vk_sha256,
            "vk_bytes": entry.vk_bytes_len,
            "vk_bin_path": vk_file.to_string_lossy(),
            "current_rss_bytes": current_rss_bytes(),
            "peak_rss_bytes": peak_rss_bytes(),
            "gpu_hydration": gpu_hydration,
            "gpu_telemetry": gpu_telemetry,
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
                "production_ready": false,
                "funded_verdict_binding": false,
            }
        });
        fs::write(
            out_dir.join("receipt.json"),
            serde_json::to_string_pretty(&receipt).unwrap(),
        )
        .map_err(|e| format!("write receipt: {e}"))?;
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove_ledger_v2_from_path(
        &mut self,
        variant: crate::clearing_ledger_v2::LedgerVariant,
        workload_path: &Path,
        start: usize,
        end: usize,
        epoch_id: u32,
        shard_index: u32,
        chained_total_fills: Option<usize>,
        acct_slots_override: Option<usize>,
        sparse_poseidon: bool,
        out_dir: &Path,
        profile: WhirProfile,
        key_cache_dir: Option<&Path>,
    ) -> Result<Value, String> {
        use crate::clearing_ledger_v2::*;
        let workload = self.load_workload(workload_path)?;
        let t_total = Instant::now();
        let t_synth = Instant::now();
        let (ledger_w, eff_start, eff_end) = if let Some(total_f) = chained_total_fills {
            let fills_per_shard = end.saturating_sub(start);
            let shards = build_chained_epoch_shard_witnesses(
                &workload,
                total_f,
                fills_per_shard,
                epoch_id,
                DEFAULT_FEE_ACCOUNT_ID,
                acct_slots_override,
            )?;
            let idx = shard_index as usize;
            let sw = shards
                .into_iter()
                .nth(idx)
                .ok_or_else(|| format!("shard_index {idx} out of range for chained epoch"))?;
            (sw, idx * fills_per_shard, (idx + 1) * fills_per_shard)
        } else {
            let sw = build_cleared_ledger_witness(
                &workload,
                start,
                end,
                epoch_id,
                shard_index,
                DEFAULT_FEE_ACCOUNT_ID,
                acct_slots_override,
            )?;
            (sw, start, end)
        };
        let (shape, witness, public, flip_wire, breakdown, pub_summary) =
            synth_clearing_ledger_v2(variant, &ledger_w, sparse_poseidon)?;
        validate_satisfaction(&shape, &witness, &public)
            .map_err(|e| format!("{} R1CS failed: {e:?}", variant.kind_str()))?;
        let synth_s = t_synth.elapsed().as_secs_f64();

        let mut bad_w = witness.clone();
        bad_w.w[flip_wire] += F::ONE;
        if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
            return Err(format!("mutated {} witness unexpectedly satisfied", variant.kind_str()));
        }
        drop(bad_w);

        let tag = format!(
            "shz02_{}_m{}_a{}_sp{}_{}",
            variant.kind_str(),
            breakdown.fills,
            breakdown.account_slots,
            sparse_poseidon as u8,
            profile.cache_tag_suffix()
        );
        let (setup_s, disk_hit, mem_hit) =
            self.ensure_key_with_profile(&tag, &shape, profile, key_cache_dir)?;
        drop(shape);

        let entry = self.active_key.as_ref().unwrap();
        let t_prove = Instant::now();
        let (proof, gpu_telemetry) = entry.pk.prove(witness, public.clone())?;
        let prove_s = t_prove.elapsed().as_secs_f64();

        let t_ver = Instant::now();
        entry
            .vk
            .verify(&public, &proof)
            .map_err(|e| format!("{} verify failed: {e:?}", variant.kind_str()))?;
        let verify_s = t_ver.elapsed().as_secs_f64();

        let mut bad_pub = public.clone();
        bad_pub[0] += F::ONE;
        if entry.vk.verify(&bad_pub, &proof).is_ok() {
            return Err(format!("mutated {} public input passed verify", variant.kind_str()));
        }

        let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
        let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
        fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;
        fs::write(out_dir.join("spark_proof.bin"), &proof_bytes)
            .map_err(|e| format!("write proof: {e}"))?;
        fs::write(out_dir.join("public_inputs.bin"), &pub_bytes)
            .map_err(|e| format!("write pub: {e}"))?;
        fs::write(out_dir.join("spark_vk_compact.json"), &entry.compact_vk_json)
            .map_err(|e| format!("write compact vk: {e}"))?;
        let vk_file = if let Some(ref p) = entry.vk_bin_path {
            p.clone()
        } else {
            let p = out_dir.join("spark_vk.bin");
            let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
            bincode::serialize_into(&mut w, &entry.vk).map_err(|e| format!("ser vk: {e}"))?;
            p
        };

        let gpu_hydration = if !mem_hit {
            entry.gpu_hydration.clone()
        } else {
            None
        };
        let backend = self.backend;
        self.tasks_served += 1;
        let receipt = json!({
            "schema": "shz-auction-02/ledger-proof-receipt/v2",
            "ok": true,
            "variant": variant.kind_str(),
            "relation_id": variant.relation_id(),
            "experimental_relation": true,
            "equivalent_to_shz_v2_600b_transcript": false,
            "worker_mode": "warm",
            "chained_epoch_total_fills": chained_total_fills,
            "workload_id": workload.workload_id,
            "regime": workload.regime,
            "fills_covered": breakdown.fills,
            "start_row": eff_start,
            "end_row": eff_end,
            "whir_profile": profile.as_str(),
            "soundness_assumption": profile.soundness_assumption_name(),
            "backend": backend.as_str(),
            "vram_cap_mib": backend.vram_cap_mib(),
            "component_breakdown": breakdown,
            "public_summary": pub_summary,
            "key_cache_schema": KEY_CACHE_SCHEMA_VERSION,
            "key_cache_tag": tag,
            "key_cache_hit": disk_hit,
            "key_in_memory_hit": mem_hit,
            "proof_bytes": proof_bytes.len(),
            "proof_bytes_per_fill": (proof_bytes.len() as f64) / (breakdown.fills as f64),
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pub_bytes),
            "vk_sha256": entry.vk_sha256,
            "vk_bytes": entry.vk_bytes_len,
            "vk_bin_path": vk_file.to_string_lossy(),
            "current_rss_bytes": current_rss_bytes(),
            "peak_rss_bytes": peak_rss_bytes(),
            "gpu_hydration": gpu_hydration,
            "gpu_telemetry": gpu_telemetry,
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
                "experimental_gpu_backend": matches!(backend, ProverBackend::Gpu { .. }),
                "production_ready": false,
                "funded_verdict_binding": false,
            }
        });
        fs::write(
            out_dir.join("receipt.json"),
            serde_json::to_string_pretty(&receipt).unwrap(),
        )
        .map_err(|e| format!("write receipt: {e}"))?;
        Ok(receipt)
    }
}

/// Strictly isolated persistent verifier retaining ONLY authenticated `PoseidonVerifyingKey`s
/// (never touches `PoseidonProvingKey` or prover memory), reading `spark_proof.bin` and
/// `public_inputs.bin` independently from disk for every verification request.
pub struct WarmVerifierState {
    vks: HashMap<PathBuf, (PoseidonVerifyingKey<EF>, String)>,
    pub tasks_served: u64,
}

impl Default for WarmVerifierState {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmVerifierState {
    pub fn new() -> Self {
        Self {
            vks: HashMap::new(),
            tasks_served: 0,
        }
    }

    pub fn cached_vk_count(&self) -> usize {
        self.vks.len()
    }

    pub fn verify_artifact(
        &mut self,
        artifact_dir: &Path,
        vk_bin: &Path,
        kind: &str,
    ) -> Result<Value, String> {
        let t0 = Instant::now();
        let vk_path = vk_bin.to_path_buf();
        let vk_in_memory_hit = self.vks.contains_key(&vk_path);
        if !vk_in_memory_hit {
            // Keep at most 2 authenticated VKs resident (e.g., anchor + shard_k1)
            if self.vks.len() >= 2 {
                self.vks.clear();
            }
            let vk_bytes = fs::read(&vk_path).map_err(|e| format!("read vk: {e}"))?;
            let vk_sha = sha256_hex(&vk_bytes);
            let mut vk: PoseidonVerifyingKey<EF> =
                bincode::deserialize(&vk_bytes).map_err(|e| format!("deser vk: {e}"))?;
            vk.authenticate()
                .map_err(|e| format!("warm verifier authenticate vk FAILED: {e:?}"))?;
            self.vks.insert(vk_path.clone(), (vk, vk_sha));
        }

        let (vk, vk_sha) = self.vks.get(&vk_path).unwrap();
        let proof_bytes = fs::read(artifact_dir.join("spark_proof.bin"))
            .map_err(|e| format!("read proof: {e}"))?;
        let pub_bytes = fs::read(artifact_dir.join("public_inputs.bin"))
            .map_err(|e| format!("read pub: {e}"))?;

        let proof: PoseidonProof<EF> =
            bincode::deserialize(&proof_bytes).map_err(|e| format!("deser proof: {e}"))?;
        let public: Vec<F> =
            bincode::deserialize(&pub_bytes).map_err(|e| format!("deser pub: {e}"))?;

        let t_ver = Instant::now();
        vk.verify(&public, &proof)
            .map_err(|e| format!("warm isolated SPARK verify FAILED: {e:?}"))?;
        let verify_s = t_ver.elapsed().as_secs_f64();

        let decoded = if let Ok(lv) = crate::clearing_ledger_v2::LedgerVariant::parse(kind) {
            crate::clearing_ledger_v2::decode_v2_ledger_public_inputs(&public, lv)?
        } else if kind == "whir_recursive_probe_v1" {
            json!({
                "relation_id": crate::clearing_ledger_v2::REL_WHIR_REC_PROBE_V1_ID,
                "public_field_elements": public.len(),
            })
        } else {
            decode_public_state_from_field(&public, kind)?
        };
        self.tasks_served += 1;
        Ok(json!({
            "schema": "shz-whir-cold-verify/v1",
            "verified": true,
            "verifier_mode": "isolated-warm-vk",
            "vk_in_memory_hit": vk_in_memory_hit,
            "kind": kind,
            "vk_sha256": vk_sha,
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pub_bytes),
            "proof_bytes": proof_bytes.len(),
            "verify_seconds": verify_s,
            "total_seconds": t0.elapsed().as_secs_f64(),
            "current_rss_bytes": current_rss_bytes(),
            "peak_rss_bytes": peak_rss_bytes(),
            "decoded_public_state": decoded,
        }))
    }
}

#[cfg(all(test, feature = "gpu"))]
mod gpu_settlement_tests {
    use super::*;

    #[test]
    fn gpu_proves_real_shz_anchor_and_k1_shard_verified_by_cpu_cold_verifier() {
        let batch = prepare_demo_batch_file(1).expect("prepare demo-1");
        let base = std::env::temp_dir().join(format!(
            "shz_gpu_settlement_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let cache = base.join("key_cache");
        let gpu_backend = ProverBackend::Gpu {
            vram_cap_mib: DEFAULT_VRAM_CAP_MIB,
        };

        // 1. Prove journal anchor (220,052 cons) on RTX 5080 and independently CPU cold-verify
        let anchor_dir = base.join("anchor_gpu");
        let anchor_rec = prove_journal_anchor_with_backend(
            &batch,
            &anchor_dir,
            true,
            Some(&cache),
            gpu_backend,
        )
        .expect("GPU journal anchor must succeed");
        assert_eq!(anchor_rec["backend"], "gpu");
        assert_eq!(anchor_rec["capabilities"]["production_ready"], false);
        let anchor_vk = PathBuf::from(anchor_rec["vk_bin_path"].as_str().unwrap());
        let anchor_cold = cold_verify_artifact(&anchor_dir, &anchor_vk, "journal_anchor")
            .expect("CPU cold verifier MUST accept GPU anchor proof");
        assert_eq!(anchor_cold["verified"], true);
        assert_eq!(anchor_cold["vk_sha256"], anchor_rec["vk_sha256"]);

        // 2. Prove k=1 trade shard (443,699 cons) on RTX 5080 and independently CPU cold-verify
        let shard_dir = base.join("shard_0_gpu");
        let shard_rec = prove_row_shard_with_backend(
            &batch,
            0,
            1,
            &shard_dir,
            WhirProfile::GcTuned,
            Some(&cache),
            gpu_backend,
        )
        .expect("GPU k=1 shard must succeed");
        assert_eq!(shard_rec["backend"], "gpu");
        let shard_vk = PathBuf::from(shard_rec["vk_bin_path"].as_str().unwrap());
        let shard_cold = cold_verify_artifact(&shard_dir, &shard_vk, "row_shard")
            .expect("CPU cold verifier MUST accept GPU k=1 shard proof");
        assert_eq!(shard_cold["verified"], true);
        assert_eq!(shard_cold["vk_sha256"], shard_rec["vk_sha256"]);
        assert_eq!(
            shard_cold["decoded_public_state"]["start_chain_hex"],
            anchor_cold["decoded_public_state"]["initial_chain_hex"]
        );

        eprintln!(
            "SHZ GPU settlement test PASSED: anchor_prove={:.2}s (vk={}) | k1_prove={:.2}s (vk={})",
            anchor_rec["timing_seconds"]["prove"].as_f64().unwrap(),
            anchor_rec["vk_sha256"].as_str().unwrap(),
            shard_rec["timing_seconds"]["prove"].as_f64().unwrap(),
            shard_rec["vk_sha256"].as_str().unwrap(),
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gpu_vram_cap_overflow_fails_closed_without_cpu_fallback() {
        let batch = prepare_demo_batch_file(1).expect("prepare demo-1");
        let base = std::env::temp_dir().join(format!(
            "shz_gpu_vram_cap_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let anchor_dir = base.join("anchor_oom");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove_journal_anchor_with_backend(
                &batch,
                &anchor_dir,
                true,
                None,
                ProverBackend::Gpu { vram_cap_mib: 64 },
            )
        }));
        let failed_closed = match outcome {
            Ok(Err(_)) => true,
            Err(_) => true, // CudaKoalaDft asserts rc == 0 on rc=-10 (ERR_VRAM_CAP_EXCEEDED) -> fails closed!
            Ok(Ok(_)) => false,
        };
        // Restore default cap after negative test
        shz_whir_cuda::set_vram_cap_bytes((DEFAULT_VRAM_CAP_MIB as usize) * 1024 * 1024);
        assert!(
            failed_closed,
            "64 MiB VRAM cap MUST fail closed (Err or rc=-10 abort) rather than silently falling back to CPU or changing profile"
        );
        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod cache_binding_and_backend_tests {
    use super::*;

    fn sample_r1cs_shape() -> spartan_whir::R1csShape<F> {
        let mut b = r1cs::Builder::default();
        let x = b.input_bytes(&[0x5a; 32]);
        let y = b.input_bytes(&[0x3c; 32]);
        for i in 0..32 {
            b.equal(x[i][0], y[i][1]);
            b.equal(x[i][2], y[i][3]);
        }
        let (shape, _witness, _public) = b.finish();
        shape
    }

    #[test]
    fn canonical_r1cs_relation_hash_detects_same_shape_coeff_and_order_mutations() {
        let shape = sample_r1cs_shape();
        let h_orig = compute_canonical_r1cs_relation_sha256(&shape);

        // 1. Same-shape altered coefficient value (dimensions & entry counts IDENTICAL!)
        let mut altered_val = shape.clone();
        assert!(!altered_val.a.entries.is_empty());
        altered_val.a.entries[0].val += F::ONE;
        assert_eq!(altered_val.num_cons, shape.num_cons);
        assert_eq!(altered_val.num_vars, shape.num_vars);
        assert_eq!(altered_val.num_io, shape.num_io);
        assert_eq!(altered_val.a.entries.len(), shape.a.entries.len());
        assert_ne!(
            compute_canonical_r1cs_relation_sha256(&altered_val),
            h_orig,
            "same-shape altered coefficient MUST change canonical relation digest"
        );

        // 2. Same-shape reordered sparse entries (same multiset, dimensions, and counts!)
        let mut reordered = shape.clone();
        assert!(reordered.a.entries.len() >= 2);
        reordered.a.entries.swap(0, 1);
        assert_ne!(
            compute_canonical_r1cs_relation_sha256(&reordered),
            h_orig,
            "same-shape reordered sparse entries MUST change canonical relation digest"
        );

        // 3. Same-shape altered (row, col) coordinate
        let mut altered_col = shape.clone();
        altered_col.a.entries[0].col ^= 1;
        assert_ne!(
            compute_canonical_r1cs_relation_sha256(&altered_col),
            h_orig,
            "same-shape altered column coordinate MUST change canonical relation digest"
        );

        // 4. Structured config digest distinguishes WHIR profiles
        let cfg_gc = gc_tuned_spark_config(&shape).unwrap();
        let cfg_rec = recommended_spark_config(&shape).unwrap();
        assert_ne!(
            compute_canonical_config_sha256(&cfg_gc),
            compute_canonical_config_sha256(&cfg_rec),
            "structured SNARK config digest MUST distinguish r1_f6_4_p16 from r6_f7_4_p24"
        );
    }

    #[test]
    fn key_cache_v3_binding_pin_streaming_pk_and_atomic_publish_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "shz_keycache_v3_bind_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pk_path = dir.join("shard_k1_gc1.pk.bin");
        let vk_path = dir.join("shard_k1_gc1.vk.bin");
        let meta_path = dir.join("shard_k1_gc1.meta.json");

        let shape = sample_r1cs_shape();
        let cfg = gc_tuned_spark_config(&shape).unwrap();
        let rel_sha = compute_canonical_r1cs_relation_sha256(&shape);
        let cfg_sha = compute_canonical_config_sha256(&cfg);
        let bind_sha = compute_key_cache_binding_sha256("shard_k1_gc1", &rel_sha, &cfg_sha);

        let dummy_pk = b"dummy-pk-bytes-for-streaming-sha256-v3-test";
        let dummy_vk = b"dummy-vk-bytes-for-v3-binding-test";
        fs::write(&pk_path, dummy_pk).unwrap();
        fs::write(&vk_path, dummy_vk).unwrap();
        let pk_sha = sha256_hex(dummy_pk);
        let vk_sha = sha256_hex(dummy_vk);

        // 1. Missing .meta.json (simulated crash before commit marker rename) MUST fail closed
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            Some(&vk_sha),
        )
        .is_err());

        // 2. Valid v3 metadata with matching pin passes
        let good = KeyCacheMetadata {
            schema_version: KEY_CACHE_SCHEMA_VERSION.to_owned(),
            cache_tag: "shard_k1_gc1".to_owned(),
            relation_sha256: rel_sha.clone(),
            config_sha256: cfg_sha.clone(),
            binding_sha256: bind_sha.clone(),
            vk_sha256: vk_sha.clone(),
            vk_bytes: dummy_vk.len() as u64,
            pk_sha256: pk_sha.clone(),
            pk_bytes: dummy_pk.len() as u64,
            vk_only: false,
        };
        fs::write(&meta_path, serde_json::to_vec_pretty(&good).unwrap()).unwrap();
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            Some(&vk_sha),
        )
        .is_ok());

        // 3. Stale v2 metadata schema MUST fail closed
        let mut stale_v2 = good.clone();
        stale_v2.schema_version = "shz-whir-keycache/v2".to_owned();
        fs::write(&meta_path, serde_json::to_vec_pretty(&stale_v2).unwrap()).unwrap();
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            Some(&vk_sha),
        )
        .is_err());

        // 4. Same-shape altered R1CS relation digest MUST fail closed
        fs::write(&meta_path, serde_json::to_vec_pretty(&good).unwrap()).unwrap();
        let mut altered_shape = shape.clone();
        altered_shape.a.entries[0].val += F::ONE;
        let bad_rel = compute_canonical_r1cs_relation_sha256(&altered_shape);
        let bad_bind = compute_key_cache_binding_sha256("shard_k1_gc1", &bad_rel, &cfg_sha);
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &bad_rel,
            &cfg_sha,
            &bad_bind,
            Some(&vk_sha),
        )
        .is_err());

        // 5. Self-consistent substituted local meta.json + vk.bin MUST fail closed against independent expected VK pin!
        assert!(
            verify_key_cache_metadata_v3(
                &meta_path,
                &vk_path,
                Some(&pk_path),
                "shard_k1_gc1",
                &rel_sha,
                &cfg_sha,
                &bind_sha,
                pinned_expected_vk_sha256_for_tag("shard_k1_gc1"),
            )
            .is_err(),
            "self-consistent local meta+vk substitution MUST be rejected by independent expected VK pin"
        );

        // 6. Tampered PK bytes MUST fail closed via streaming pk_sha256 check
        fs::write(&pk_path, b"tampered-pk-bytes-same-or-different-length!").unwrap();
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            Some(&vk_sha),
        )
        .is_err());
        fs::write(&pk_path, dummy_pk).unwrap();

        // 7. Tampered VK bytes MUST fail closed via streaming vk_sha256 check
        fs::write(&vk_path, b"tampered-vk-bytes").unwrap();
        assert!(verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            Some(&pk_path),
            "shard_k1_gc1",
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            Some(&vk_sha),
        )
        .is_err());

        // 8. Leftover crash temp files without committed files allow clean atomic recovery
        let crash_dir = dir.join("crash_recovery");
        fs::create_dir_all(&crash_dir).unwrap();
        fs::write(crash_dir.join("custom_tag.999.pk.tmp"), b"half-written-pk").unwrap();
        fs::write(crash_dir.join("custom_tag.999.vk.tmp"), b"half-written-vk").unwrap();
        let (pk_fresh, vk_fresh, _s, hit_first, _vp) =
            load_or_setup_keys(&shape, &cfg, "custom_tag", Some(&crash_dir))
                .expect("leftover tmp files must not block clean atomic publish");
        assert!(!hit_first);
        let (_pk_hit, _vk_hit, _s2, hit_second, _vp2) =
            load_or_setup_keys(&shape, &cfg, "custom_tag", Some(&crash_dir))
                .expect("published v3 cache must verify and load cleanly");
        assert!(hit_second);
        drop((pk_fresh, vk_fresh));

        // 9. Deleting meta.json (partial publish crash after pk/vk rename) MUST fail closed on next load
        fs::remove_file(crash_dir.join("custom_tag.meta.json")).unwrap();
        assert!(
            load_or_setup_keys(&shape, &cfg, "custom_tag", Some(&crash_dir)).is_err(),
            "partial cache missing atomic commit meta.json MUST fail closed"
        );

        // 10. CPU-only build MUST refuse `--backend gpu` (no silent fallback)
        #[cfg(not(feature = "gpu"))]
        {
            assert!(ProverBackend::parse("gpu", DEFAULT_VRAM_CAP_MIB).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vk_only_key_cache_v4_roundtrip_and_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "shz_vk_only_v4_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let shape = sample_r1cs_shape();
        let cfg = crate::gc_tuned_spark_config(&shape).unwrap();
        let (_pk, vk) = crate::WhirProtocol::setup_with_config(&shape, &cfg).unwrap();
        let tag = "vk_only_v4_unit_tag";
        let rel_sha = compute_canonical_r1cs_relation_sha256(&shape);
        let cfg_sha = compute_canonical_config_sha256(&cfg);
        let bind_sha = compute_key_cache_binding_sha256(tag, &rel_sha, &cfg_sha);

        let vk_path = publish_vk_only_cache_v4(&dir, tag, rel_sha.clone(), cfg_sha.clone(), bind_sha.clone(), None, &vk)
            .expect("publish v4 vk-only cache");
        let meta_path = dir.join(format!("{tag}.meta.json"));
        let pk_path = dir.join(format!("{tag}.pk.bin"));
        assert!(vk_path.is_file());
        assert!(meta_path.is_file());
        assert!(!pk_path.exists(), "v4 vk-only cache MUST NOT create multi-GiB pk.bin");

        let meta_val: Value = serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(meta_val["schema_version"], KEY_CACHE_SCHEMA_VERSION);
        assert_eq!(meta_val["vk_only"], true);
        assert_eq!(meta_val["pk_sha256"], "");
        assert_eq!(meta_val["pk_bytes"], 0);

        // Verifies cleanly when pk_path is None
        verify_key_cache_metadata_v3(
            &meta_path,
            &vk_path,
            None,
            tag,
            &rel_sha,
            &cfg_sha,
            &bind_sha,
            None,
        )
        .expect("v4 vk-only cache must pass strict metadata verification");

        // Tampering vk.bin MUST fail closed!
        let mut raw_vk = fs::read(&vk_path).unwrap();
        raw_vk[0] ^= 0xFF;
        fs::write(&vk_path, &raw_vk).unwrap();
        assert!(
            verify_key_cache_metadata_v3(
                &meta_path,
                &vk_path,
                None,
                tag,
                &rel_sha,
                &cfg_sha,
                &bind_sha,
                None,
            )
            .is_err(),
            "tampered v4 vk.bin MUST fail closed"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
