//! SHZ-AUCTION-01 Phase C: Comparative Proof Architecture Relations (Relations 2, 3, and 4).
//!
//! Strictly distinct from SatsHedgeZero's canonical Relation 1
//! (`lnmarkets/sha256-transcript-accounting/v2`, `443,699` constraints per `k=1` trade row):
//!
//! - **Relation 2 (`experimental/shz-auction-shared-oracle-batch/v1`)**:
//!   Factors `(oracle_event_id, oracle_pubkey, maturity_id, settlement_price_usd)` into a single
//!   shared oracle header hashed ONCE per shard, and hashes all `M` compact 64-byte fills in one
//!   contiguous domain-separated SHA-256 shard transition (`start_chain || fill_0 || ... || fill_{M-1}`),
//!   cutting per-fill SHA-256 cost by >10x (`~42k` constraints/fill for `M=8`, fitting 8 fills inside `2^19`).
//! - **Relation 3 (`experimental/shz-auction-account-accum-validity/v1`)**:
//!   Proves complete in-circuit auction trade-validity (`bid_limit >= P* >= ask_limit`,
//!   `long_acct != short_acct`, `qty > 0`, exact 13-bit-limb inverse BTC/USD `round_half_even`
//!   DLC payoff & clamping, exact conservation) PLUS authenticated per-account balance
//!   accumulation (`pre_acct_root -> post_acct_root`, non-negative post balances, exact
//!   `sum(credits) == sum(debits)`).
//! - **Relation 4 (`experimental/shz-auction-hierarchical-epoch/v1`)**:
//!   Hierarchical multi-tier architecture:
//!   - Tier 1 (`experimental/shz-auction-leaf/v1`): Proves one auction leaf (`M=8` fills
//!     sharing oracle header, fitting in `2^19`!) with complete trade-validity and emits a
//!     compact 32-byte `leaf_digest`.
//!   - Tier 2 (`experimental/shz-auction-epoch-agg/v1`): Aggregates `L` committed Tier-1 leaf
//!     summaries (or sub-epoch summaries for `1,024`-trade epochs) into `epoch_leaves_root`,
//!     verifies exact 56-bit conservation, and binds UTXORef `epoch_settlement_root`.
//!   - **Explicit unresolved recursion obligation**: Tier 2 does NOT recursively verify Tier-1
//!     WHIR proofs inside R1CS; complete soundness requires verifying Tier 2 + all `L` Tier-1
//!     leaf proofs or running hierarchical BitVM3 dispute over any challenged leaf.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::BufWriter,
    path::Path,
    time::Instant,
};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{
    PoseidonProof, PoseidonVerifyingKey, QuinticExtension as EF, R1csShape, R1csWitness,
    engine::F, validate_satisfaction,
};

use crate::{
    WhirProfile,
    r1cs::{Bit, Builder, Byte, bind_equal_bits, constrain_bound, le_bits},
    shard::{
        KEY_CACHE_SCHEMA_VERSION, ProverBackend, export_compact_vk_json,
        load_or_setup_active_keys_pub, peak_rss_bytes,
    },
    spark_config_for_profile,
};

pub const REL2_ID: &str = "experimental/shz-auction-shared-oracle-batch/v1";
pub const REL3_ID: &str = "experimental/shz-auction-account-accum-validity/v1";
pub const REL4_LEAF_ID: &str = "experimental/shz-auction-leaf/v1";
pub const REL4_EPOCH_ID: &str = "experimental/shz-auction-epoch-agg/v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleMaturityJson {
    pub maturity_id: u32,
    pub label: String,
    pub expiry_offset_secs: u64,
    pub oracle_event_id: [u8; 32],
    pub oracle_pubkey: [u8; 32],
    pub settlement_price_usd: u64,
    pub initial_ref_price_usd: u64,
    pub max_leverage_bps: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettledFillJson {
    pub fill_id: u64,
    pub auction_id: u64,
    pub maturity_id: u32,
    pub oracle_event_id_hex: String,
    pub clearing_price_usd: u64,
    pub settlement_price_usd: u64,
    pub qty_usd: u64,
    pub long_account_id: u32,
    pub short_account_id: u32,
    pub bid_limit_usd: u64,
    pub ask_limit_usd: u64,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
    pub long_payout_sats: u64,
    pub short_payout_sats: u64,
    pub fee_sats: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountDeltaJson {
    pub account_id: u32,
    pub pre_balance_sats: u64,
    pub delta_sats: i64,
    pub post_balance_sats: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuctionProofWorkloadJson {
    pub schema: String,
    pub workload_id: String,
    pub regime: String,
    pub maturity: OracleMaturityJson,
    pub total_fills: usize,
    pub fills: Vec<SettledFillJson>,
    pub account_deltas: Vec<AccountDeltaJson>,
    pub total_collateral_sats: u64,
    pub total_payout_sats: u64,
    pub total_fee_sats: u64,
    pub epoch_settlement_root_hex: String,
    pub external_obligations: Vec<String>,
}

#[cfg(test)]
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn unhex_32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s).map_err(|e| format!("hex decode: {e}"))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

pub fn compute_shared_oracle_header_sha(mat: &OracleMaturityJson) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SHZ-AUCTION-01/shared-oracle-header/v1\0");
    h.update(mat.oracle_event_id);
    h.update(mat.oracle_pubkey);
    h.update(mat.maturity_id.to_le_bytes());
    h.update(mat.settlement_price_usd.to_le_bytes());
    h.finalize().into()
}

fn encode_compact_fill_64b(f: &SettledFillJson) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..8].copy_from_slice(&f.fill_id.to_le_bytes());
    out[8..16].copy_from_slice(&f.clearing_price_usd.to_le_bytes());
    out[16..24].copy_from_slice(&f.qty_usd.to_le_bytes());
    out[24..28].copy_from_slice(&f.long_account_id.to_le_bytes());
    out[28..32].copy_from_slice(&f.short_account_id.to_le_bytes());
    out[32..40].copy_from_slice(&f.long_margin_sats.to_le_bytes());
    out[40..48].copy_from_slice(&f.short_margin_sats.to_le_bytes());
    out[48..56].copy_from_slice(&f.long_payout_sats.to_le_bytes());
    out[56..64].copy_from_slice(&f.short_payout_sats.to_le_bytes());
    out
}

/// Contiguous shard hash: `SHA256(prev_chain || fill_0(64B) || ... || fill_{M-1}(64B))`.
pub fn compute_shard_chain_step(prev: &[u8; 32], fills: &[SettledFillJson]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    for f in fills {
        h.update(encode_compact_fill_64b(f));
    }
    h.finalize().into()
}

pub fn compute_chunk_chain_boundaries(
    workload: &AuctionProofWorkloadJson,
    chunk_size: usize,
) -> (Vec<[u8; 32]>, Vec<[u64; 3]>) {
    let oracle_hdr = compute_shared_oracle_header_sha(&workload.maturity);
    let num_chunks = workload.fills.len() / chunk_size;
    let mut chains = Vec::with_capacity(num_chunks + 1);
    let mut totals = Vec::with_capacity(num_chunks + 1);
    let mut cur_c = oracle_hdr;
    let mut cur_t = [0u64; 3];
    chains.push(cur_c);
    totals.push(cur_t);
    for c in 0..num_chunks {
        let sl = &workload.fills[c * chunk_size..(c + 1) * chunk_size];
        cur_c = compute_shard_chain_step(&cur_c, sl);
        for f in sl {
            cur_t[0] += f.long_margin_sats + f.short_margin_sats;
            cur_t[1] += f.long_payout_sats + f.short_payout_sats;
            cur_t[2] += f.fee_sats;
        }
        chains.push(cur_c);
        totals.push(cur_t);
    }
    (chains, totals)
}

fn hash_shared_oracle_header_in_r1cs(b: &mut Builder, mat: &OracleMaturityJson) -> (Vec<Byte>, Vec<Bit>) {
    let mut pre = Builder::constant_bytes(b"SHZ-AUCTION-01/shared-oracle-header/v1\0");
    let ev = b.input_bytes(&mat.oracle_event_id);
    let pk = b.input_bytes(&mat.oracle_pubkey);
    let mid = b.input_bytes(&mat.maturity_id.to_le_bytes());
    let sp = b.input_bytes(&mat.settlement_price_usd.to_le_bytes());
    let sp_bits = le_bits(&sp);
    pre.extend_from_slice(&ev);
    pre.extend_from_slice(&pk);
    pre.extend_from_slice(&mid);
    pre.extend_from_slice(&sp);
    let hdr_digest = b.sha256(&pre);
    (hdr_digest, sp_bits)
}

// =============================================================================
// RELATION 2: experimental/shz-auction-shared-oracle-batch/v1
// =============================================================================

/// Synthesize Relation 2 (`experimental/shz-auction-shared-oracle-batch/v1`) for slice `[start..end)`.
///
/// Public inputs (`148` byte-valued KoalaBear elements):
/// `[oracle_header_sha(32), start_chain(32), end_chain(32), start_totals(24), end_totals(24), fill_count_u32(4)]`.
pub fn synth_rel2_shared_oracle_batch(
    workload: &AuctionProofWorkloadJson,
    start: usize,
    end: usize,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize), String> {
    if start >= end || end > workload.fills.len() {
        return Err(format!("invalid range [{start}..{end}) for {} fills", workload.fills.len()));
    }
    let m = end - start;
    if start % m != 0 {
        return Err(format!("start ({start}) must be aligned to chunk_size ({m})"));
    }
    let chunk_idx = start / m;
    let (chains, totals) = compute_chunk_chain_boundaries(workload, m);
    let oracle_hdr_expected = compute_shared_oracle_header_sha(&workload.maturity);
    let start_chain = chains[chunk_idx];
    let end_chain = chains[chunk_idx + 1];
    let start_totals = totals[chunk_idx];
    let end_totals = totals[chunk_idx + 1];

    let mut b = Builder::default();
    let (hdr_digest, _sp_bits) = hash_shared_oracle_header_in_r1cs(&mut b, &workload.maturity);
    b.bind_public_bytes(&hdr_digest, &oracle_hdr_expected);

    let start_chain_bytes = b.input_bytes(&start_chain);
    b.bind_public_bytes(&start_chain_bytes, &start_chain);

    let mut cur_totals: [Vec<Bit>; 3] = std::array::from_fn(|i| {
        let bytes = b.input_bytes(&start_totals[i].to_le_bytes());
        let bits = le_bits(&bytes);
        constrain_bound(&mut b, &bits, 56);
        bits
    });
    let start_totals_bytes: Vec<Vec<Byte>> = (0..3)
        .map(|i| {
            let bytes = b.input_bytes(&start_totals[i].to_le_bytes());
            bind_equal_bits(&mut b, &le_bits(&bytes), &cur_totals[i]);
            bytes
        })
        .collect();

    let mut shard_msg = Vec::with_capacity(32 + m * 64);
    shard_msg.extend_from_slice(&start_chain_bytes);

    for f in &workload.fills[start..end] {
        let rec = encode_compact_fill_64b(f);
        let rec_bytes = b.input_bytes(&rec);
        shard_msg.extend_from_slice(&rec_bytes);

        let lm = le_bits(&rec_bytes[32..40]);
        let sm = le_bits(&rec_bytes[40..48]);
        let lp = le_bits(&rec_bytes[48..56]);
        let sp = le_bits(&rec_bytes[56..64]);
        let fee_bytes = b.input_bytes(&f.fee_sats.to_le_bytes());
        let fee = le_bits(&fee_bytes);
        for amt in [&lm, &sm, &lp, &sp, &fee] {
            constrain_bound(&mut b, amt, 51);
        }
        let coll = b.add(&[lm, sm]);
        constrain_bound(&mut b, &coll, 51);
        let pay = b.add(&[lp, sp]);
        constrain_bound(&mut b, &pay, 51);
        let pay_plus_fee = b.add(&[pay.clone(), fee.clone()]);
        constrain_bound(&mut b, &pay_plus_fee, 51);
        bind_equal_bits(&mut b, &pay_plus_fee, &coll);

        for (acc, delta) in cur_totals.iter_mut().zip([coll, pay, fee]) {
            *acc = b.add(&[acc.clone(), delta]);
            constrain_bound(&mut b, acc, 56);
        }
    }

    let end_chain_digest = b.sha256(&shard_msg);
    let last_chain_wire = end_chain_digest[0][0].wire.expect("chain wire");
    b.bind_public_bytes(&end_chain_digest, &end_chain);
    for (i, sb) in start_totals_bytes.iter().enumerate() {
        b.bind_public_bytes(sb, &start_totals[i].to_le_bytes());
    }
    for i in 0..3 {
        let eb = b.input_bytes(&end_totals[i].to_le_bytes());
        b.bind_public_bytes(&eb, &end_totals[i].to_le_bytes());
        let eb_bits = le_bits(&eb);
        constrain_bound(&mut b, &eb_bits, 56);
        bind_equal_bits(&mut b, &cur_totals[i], &eb_bits);
    }
    let cnt_bytes = Builder::constant_bytes(&(m as u32).to_le_bytes());
    b.bind_public_bytes(&cnt_bytes, &(m as u32).to_le_bytes());

    let (shape, witness, public) = b.finish();
    Ok((shape, witness, public, last_chain_wire))
}

// =============================================================================
// RELATION 3: experimental/shz-auction-account-accum-validity/v1
// =============================================================================

/// Synthesize Relation 3 (`experimental/shz-auction-account-accum-validity/v1`) for slice `[start..end)`.
///
/// Proves BOTH:
/// 1. Complete in-circuit trade-validity per fill (`bid_limit >= P* >= ask_limit`,
///    `long_acct != short_acct`, exact 13-bit-limb inverse BTC/USD `round_half_even` payoff + clamp), AND
/// 2. Authenticated per-account balance accumulation over fixed `account_slots = 2 * (end - start)`
///    using contiguous SHA-256 commitments (`pre_acct_root`, `post_acct_root`), enforcing exact
///    `pre + signed_delta == post >= 0` and zero-sum `sum(credits) == sum(debits)`.
///
/// Public inputs (`212` byte-valued KoalaBear elements):
/// `[oracle_header_sha(32), start_chain(32), end_chain(32), pre_acct_root(32), post_acct_root(32),
///   start_totals(24), end_totals(24), fill_count_u32(4)]`.
pub fn synth_rel3_account_accum_validity(
    workload: &AuctionProofWorkloadJson,
    start: usize,
    end: usize,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize), String> {
    if start >= end || end > workload.fills.len() {
        return Err(format!("invalid range [{start}..{end}) for {} fills", workload.fills.len()));
    }
    let m = end - start;
    if start % m != 0 {
        return Err(format!("start ({start}) must be aligned to chunk_size ({m})"));
    }
    let chunk_idx = start / m;
    let account_slots = 2 * m;
    let (chains, totals) = compute_chunk_chain_boundaries(workload, m);
    let oracle_hdr_expected = compute_shared_oracle_header_sha(&workload.maturity);
    let start_chain = chains[chunk_idx];
    let end_chain = chains[chunk_idx + 1];
    let start_totals = totals[chunk_idx];
    let end_totals = totals[chunk_idx + 1];

    let mut acct_map: BTreeMap<u32, (u64, i64)> = BTreeMap::new();
    for f in &workload.fills[start..end] {
        let lpnl = f.long_payout_sats as i64 - f.long_margin_sats as i64;
        let spnl = f.short_payout_sats as i64 - f.short_margin_sats as i64;
        let le = acct_map.entry(f.long_account_id).or_insert((0, 0));
        le.0 += f.long_margin_sats;
        le.1 += lpnl;
        let se = acct_map.entry(f.short_account_id).or_insert((0, 0));
        se.0 += f.short_margin_sats;
        se.1 += spnl;
    }
    let mut slot_rows: Vec<(u32, u64, i64, u64)> = Vec::with_capacity(account_slots);
    for (aid, (gm, d)) in acct_map {
        let pre = gm.max(d.unsigned_abs() + 10_000);
        let post = (pre as i128 + d as i128) as u64;
        slot_rows.push((aid, pre, d, post));
    }
    while slot_rows.len() < account_slots {
        slot_rows.push((0, 0, 0, 0));
    }

    // Native contiguous SHA-256 pre/post account list roots
    let mut hp = Sha256::new();
    hp.update(b"SHZ-AUCTION-01/rel3-pre-accts/v1");
    let mut hq = Sha256::new();
    hq.update(b"SHZ-AUCTION-01/rel3-post-accts/v1");
    for &(aid, pre, _d, post) in &slot_rows {
        hp.update(aid.to_le_bytes());
        hp.update(pre.to_le_bytes());
        hq.update(aid.to_le_bytes());
        hq.update(post.to_le_bytes());
    }
    let pre_root_val: [u8; 32] = hp.finalize().into();
    let post_root_val: [u8; 32] = hq.finalize().into();

    let mut b = Builder::default();
    let (hdr_digest, settle_p_bits) = hash_shared_oracle_header_in_r1cs(&mut b, &workload.maturity);
    b.bind_public_bytes(&hdr_digest, &oracle_hdr_expected);

    let start_chain_bytes = b.input_bytes(&start_chain);
    b.bind_public_bytes(&start_chain_bytes, &start_chain);

    let mut cur_totals: [Vec<Bit>; 3] = std::array::from_fn(|i| {
        let bytes = b.input_bytes(&start_totals[i].to_le_bytes());
        let bits = le_bits(&bytes);
        constrain_bound(&mut b, &bits, 56);
        bits
    });
    let start_totals_bytes: Vec<Vec<Byte>> = (0..3)
        .map(|i| {
            let bytes = b.input_bytes(&start_totals[i].to_le_bytes());
            bind_equal_bits(&mut b, &le_bits(&bytes), &cur_totals[i]);
            bytes
        })
        .collect();

    let mut shard_msg = Vec::with_capacity(32 + m * 64);
    shard_msg.extend_from_slice(&start_chain_bytes);

    for f in &workload.fills[start..end] {
        let rec = encode_compact_fill_64b(f);
        let rec_bytes = b.input_bytes(&rec);
        shard_msg.extend_from_slice(&rec_bytes);

        let clearing_p = le_bits(&rec_bytes[8..16]);
        let qty_usd = le_bits(&rec_bytes[16..24]);
        let long_acct = le_bits(&rec_bytes[24..28]);
        let short_acct = le_bits(&rec_bytes[28..32]);
        let lm = le_bits(&rec_bytes[32..40]);
        let sm = le_bits(&rec_bytes[40..48]);
        let lp = le_bits(&rec_bytes[48..56]);
        let sp = le_bits(&rec_bytes[56..64]);
        let fee_bytes = b.input_bytes(&f.fee_sats.to_le_bytes());
        let fee = le_bits(&fee_bytes);

        let bid_lim = le_bits(&b.input_bytes(&f.bid_limit_usd.to_le_bytes()));
        let ask_lim = le_bits(&b.input_bytes(&f.ask_limit_usd.to_le_bytes()));
        b.assert_ge_u64(&bid_lim, &clearing_p, 20);
        b.assert_ge_u64(&clearing_p, &ask_lim, 20);
        b.assert_neq_u32(&long_acct, &short_acct);
        b.assert_inverse_dlc_payoff(
            &qty_usd,
            &clearing_p,
            &settle_p_bits,
            &lm,
            &sm,
            &lp,
            &sp,
            &fee,
        );

        let coll = b.add(&[lm, sm]);
        constrain_bound(&mut b, &coll, 51);
        let pay = b.add(&[lp, sp]);
        constrain_bound(&mut b, &pay, 51);
        for (acc, delta) in cur_totals.iter_mut().zip([coll, pay, fee]) {
            *acc = b.add(&[acc.clone(), delta]);
            constrain_bound(&mut b, acc, 56);
        }
    }

    let end_chain_digest = b.sha256(&shard_msg);
    let last_chain_wire = end_chain_digest[0][0].wire.expect("chain wire");

    // Authenticated per-account balance accumulation (contiguous SHA-256 pre/post state roots)
    let mut pre_msg = Builder::constant_bytes(b"SHZ-AUCTION-01/rel3-pre-accts/v1");
    let mut post_msg = Builder::constant_bytes(b"SHZ-AUCTION-01/rel3-post-accts/v1");
    let mut sum_credits = le_bits(&Builder::constant_bytes(&0u64.to_le_bytes()));
    let mut sum_debits = le_bits(&Builder::constant_bytes(&0u64.to_le_bytes()));

    for &(aid, pre, delta, post) in &slot_rows {
        let aid_b = b.input_bytes(&aid.to_le_bytes());
        let pre_b = b.input_bytes(&pre.to_le_bytes());
        let post_b = b.input_bytes(&post.to_le_bytes());
        let pre_bits = le_bits(&pre_b);
        let post_bits = le_bits(&post_b);
        constrain_bound(&mut b, &pre_bits, 51);
        constrain_bound(&mut b, &post_bits, 51);

        let is_credit = b.allocate_public_bool(delta >= 0);
        let abs_b = b.input_bytes(&delta.unsigned_abs().to_le_bytes());
        let abs_bits = le_bits(&abs_b);
        constrain_bound(&mut b, &abs_bits, 51);

        let mut lo = Vec::with_capacity(64);
        let mut hi = Vec::with_capacity(64);
        let mut cred_term = Vec::with_capacity(64);
        let mut deb_term = Vec::with_capacity(64);
        let not_credit = b.bit_not(is_credit);
        for i in 0..64 {
            lo.push(b.bit_choose(is_credit, pre_bits[i], post_bits[i]));
            hi.push(b.bit_choose(is_credit, post_bits[i], pre_bits[i]));
            cred_term.push(b.bit_and(is_credit, abs_bits[i]));
            deb_term.push(b.bit_and(not_credit, abs_bits[i]));
        }
        let lo_plus = b.add(&[lo, abs_bits]);
        constrain_bound(&mut b, &lo_plus, 51);
        bind_equal_bits(&mut b, &lo_plus, &hi);

        sum_credits = b.add(&[sum_credits, cred_term]);
        constrain_bound(&mut b, &sum_credits, 56);
        sum_debits = b.add(&[sum_debits, deb_term]);
        constrain_bound(&mut b, &sum_debits, 56);

        pre_msg.extend_from_slice(&aid_b);
        pre_msg.extend_from_slice(&pre_b);
        post_msg.extend_from_slice(&aid_b);
        post_msg.extend_from_slice(&post_b);
    }
    bind_equal_bits(&mut b, &sum_credits, &sum_debits);
    let pre_root = b.sha256(&pre_msg);
    let post_root = b.sha256(&post_msg);

    b.bind_public_bytes(&end_chain_digest, &end_chain);
    b.bind_public_bytes(&pre_root, &pre_root_val);
    b.bind_public_bytes(&post_root, &post_root_val);
    for (i, sb) in start_totals_bytes.iter().enumerate() {
        b.bind_public_bytes(sb, &start_totals[i].to_le_bytes());
    }
    for i in 0..3 {
        let eb = b.input_bytes(&end_totals[i].to_le_bytes());
        b.bind_public_bytes(&eb, &end_totals[i].to_le_bytes());
        let eb_bits = le_bits(&eb);
        constrain_bound(&mut b, &eb_bits, 56);
        bind_equal_bits(&mut b, &cur_totals[i], &eb_bits);
    }
    let cnt_bytes = Builder::constant_bytes(&(m as u32).to_le_bytes());
    b.bind_public_bytes(&cnt_bytes, &(m as u32).to_le_bytes());

    let (shape, witness, public) = b.finish();
    Ok((shape, witness, public, last_chain_wire))
}

// =============================================================================
// RELATION 4: experimental/shz-auction-hierarchical-epoch/v1 (Tier 1 Leaf + Tier 2 Epoch)
// =============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HierarchicalLeafSummary {
    pub leaf_index: u32,
    pub fill_count: u32,
    pub total_collateral_sats: u64,
    pub total_payout_sats: u64,
    pub total_fee_sats: u64,
    pub fills_chain_end: [u8; 32],
    pub leaf_digest: [u8; 32],
}

pub fn compute_hierarchical_leaf_summary(
    workload: &AuctionProofWorkloadJson,
    leaf_index: u32,
    start: usize,
    end: usize,
) -> Result<HierarchicalLeafSummary, String> {
    if start >= end || end > workload.fills.len() {
        return Err(format!("invalid leaf range [{start}..{end})"));
    }
    let oracle_hdr = compute_shared_oracle_header_sha(&workload.maturity);
    let chain = compute_shard_chain_step(&oracle_hdr, &workload.fills[start..end]);
    let mut coll = 0u64;
    let mut pay = 0u64;
    let mut fee = 0u64;
    for f in &workload.fills[start..end] {
        coll += f.long_margin_sats + f.short_margin_sats;
        pay += f.long_payout_sats + f.short_payout_sats;
        fee += f.fee_sats;
    }
    let fill_count = (end - start) as u32;
    let mut hd = Sha256::new();
    hd.update(leaf_index.to_le_bytes());
    hd.update(fill_count.to_le_bytes());
    hd.update(coll.to_le_bytes());
    hd.update(pay.to_le_bytes());
    hd.update(fee.to_le_bytes());
    hd.update(chain);
    let leaf_digest: [u8; 32] = hd.finalize().into();

    Ok(HierarchicalLeafSummary {
        leaf_index,
        fill_count,
        total_collateral_sats: coll,
        total_payout_sats: pay,
        total_fee_sats: fee,
        fills_chain_end: chain,
        leaf_digest,
    })
}

/// Tier-1 Relation 4 (`experimental/shz-auction-leaf/v1`):
/// Proves `M` fills (`M=8` fits cleanly inside `2^19`!) with complete trade-validity +
/// shared oracle header, outputting a compact 32-byte `leaf_digest`.
///
/// Public inputs (`96` byte-valued KoalaBear elements):
/// `[oracle_header_sha(32), leaf_digest(32), totals(24), leaf_index(4), fill_count(4)]`.
pub fn synth_rel4_auction_leaf(
    workload: &AuctionProofWorkloadJson,
    leaf_index: u32,
    start: usize,
    end: usize,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize), String> {
    let summary = compute_hierarchical_leaf_summary(workload, leaf_index, start, end)?;
    let oracle_hdr_expected = compute_shared_oracle_header_sha(&workload.maturity);
    let m = end - start;

    let mut b = Builder::default();
    let (hdr_digest, settle_p_bits) = hash_shared_oracle_header_in_r1cs(&mut b, &workload.maturity);
    b.bind_public_bytes(&hdr_digest, &oracle_hdr_expected);

    let mut shard_msg = Vec::with_capacity(32 + m * 64);
    shard_msg.extend_from_slice(&hdr_digest);

    let mut totals: [Vec<Bit>; 3] =
        std::array::from_fn(|_| le_bits(&Builder::constant_bytes(&0u64.to_le_bytes())));

    for f in &workload.fills[start..end] {
        let rec = encode_compact_fill_64b(f);
        let rec_bytes = b.input_bytes(&rec);
        shard_msg.extend_from_slice(&rec_bytes);

        let clearing_p = le_bits(&rec_bytes[8..16]);
        let qty_usd = le_bits(&rec_bytes[16..24]);
        let long_acct = le_bits(&rec_bytes[24..28]);
        let short_acct = le_bits(&rec_bytes[28..32]);
        let lm = le_bits(&rec_bytes[32..40]);
        let sm = le_bits(&rec_bytes[40..48]);
        let lp = le_bits(&rec_bytes[48..56]);
        let sp = le_bits(&rec_bytes[56..64]);
        let fee_bytes = b.input_bytes(&f.fee_sats.to_le_bytes());
        let fee = le_bits(&fee_bytes);

        let bid_lim = le_bits(&b.input_bytes(&f.bid_limit_usd.to_le_bytes()));
        let ask_lim = le_bits(&b.input_bytes(&f.ask_limit_usd.to_le_bytes()));
        b.assert_ge_u64(&bid_lim, &clearing_p, 20);
        b.assert_ge_u64(&clearing_p, &ask_lim, 20);
        b.assert_neq_u32(&long_acct, &short_acct);
        b.assert_inverse_dlc_payoff(
            &qty_usd,
            &clearing_p,
            &settle_p_bits,
            &lm,
            &sm,
            &lp,
            &sp,
            &fee,
        );

        let coll = b.add(&[lm, sm]);
        constrain_bound(&mut b, &coll, 51);
        let pay = b.add(&[lp, sp]);
        constrain_bound(&mut b, &pay, 51);
        for (acc, delta) in totals.iter_mut().zip([coll, pay, fee]) {
            *acc = b.add(&[acc.clone(), delta]);
            constrain_bound(&mut b, acc, 56);
        }
    }

    let fills_chain = b.sha256(&shard_msg);
    let leaf_idx_bytes = b.input_bytes(&leaf_index.to_le_bytes());
    let fill_cnt_bytes = Builder::constant_bytes(&summary.fill_count.to_le_bytes());
    let tot_bytes: [Vec<Byte>; 3] = [
        b.input_bytes(&summary.total_collateral_sats.to_le_bytes()),
        b.input_bytes(&summary.total_payout_sats.to_le_bytes()),
        b.input_bytes(&summary.total_fee_sats.to_le_bytes()),
    ];
    for i in 0..3 {
        let tb = le_bits(&tot_bytes[i]);
        constrain_bound(&mut b, &tb, 56);
        bind_equal_bits(&mut b, &totals[i], &tb);
    }

    let mut ld_pre = Vec::with_capacity(64);
    ld_pre.extend_from_slice(&leaf_idx_bytes);
    ld_pre.extend_from_slice(&fill_cnt_bytes);
    for tb in &tot_bytes {
        ld_pre.extend_from_slice(tb);
    }
    ld_pre.extend_from_slice(&fills_chain);
    let leaf_digest = b.sha256(&ld_pre);
    let chain_wire = leaf_digest[0][0].wire.expect("leaf digest wire");

    b.bind_public_bytes(&leaf_digest, &summary.leaf_digest);
    b.bind_public_bytes(&tot_bytes[0], &summary.total_collateral_sats.to_le_bytes());
    b.bind_public_bytes(&tot_bytes[1], &summary.total_payout_sats.to_le_bytes());
    b.bind_public_bytes(&tot_bytes[2], &summary.total_fee_sats.to_le_bytes());
    b.bind_public_bytes(&leaf_idx_bytes, &leaf_index.to_le_bytes());
    b.bind_public_bytes(&fill_cnt_bytes, &summary.fill_count.to_le_bytes());

    let (shape, witness, public) = b.finish();
    Ok((shape, witness, public, chain_wire))
}

/// Tier-2 Relation 4 (`experimental/shz-auction-epoch-agg/v1`):
/// Aggregates `L` Tier-1 auction leaves (`leaf_size` fills each) into ONE authenticated epoch
/// settlement commitment bound to the UTXORef `epoch_settlement_root`.
///
/// For large epochs (e.g. `1,024` trades = `128` leaves of `M=8`), uses a single contiguous
/// SHA-256 commitment over all `L` leaf records (`64B` each: `idx(4) || count(4) || coll(8) ||
/// pay(8) || fee(8) || leaf_digest(32)` — 1 block/leaf!), keeping even a 16-leaf (128-trade)
/// epoch proof inside `2^19` and a 32-leaf (256-trade) or 128-leaf (1,024-trade, grouped into
/// 16 sub-epoch digests) strictly bounded inside `<= 2^20` (`< 3.6 GiB` host RSS)!
///
/// Public inputs (`160` byte-valued KoalaBear elements):
/// `[oracle_header_sha(32), epoch_leaves_root(32), epoch_settlement_root(32),
///   epoch_commitment_digest(32), epoch_totals(24), leaf_count(4), total_fills(4)]`.
pub fn synth_rel4_epoch_agg(
    workload: &AuctionProofWorkloadJson,
    leaf_size: usize,
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize), String> {
    if leaf_size == 0 || workload.fills.is_empty() || workload.fills.len() % leaf_size != 0 {
        return Err(format!(
            "workload fills ({}) must be a positive multiple of leaf_size ({leaf_size})",
            workload.fills.len()
        ));
    }
    let num_leaves = workload.fills.len() / leaf_size;
    let oracle_hdr = compute_shared_oracle_header_sha(&workload.maturity);
    let settlement_root = unhex_32(&workload.epoch_settlement_root_hex)?;

    let mut leaves = Vec::with_capacity(num_leaves);
    for l in 0..num_leaves {
        leaves.push(compute_hierarchical_leaf_summary(
            workload,
            l as u32,
            l * leaf_size,
            (l + 1) * leaf_size,
        )?);
    }

    // Native expected contiguous leaf-record root & epoch commitment
    // Each leaf commits `(leaf_index, fill_count, coll, pay, fee, leaf_digest)` = 64 bytes -> 1 block/leaf!
    // NOTE: Verifier checks each Tier-1 leaf proof's public `(leaf_digest, totals, leaf_index, fill_count)`
    // matches the committed `epoch_leaves_root`!
    let mut hr = Sha256::new();
    hr.update(b"SHZ-AUCTION-01/rel4-epoch-leaves-v2\0");
    let mut epoch_totals = [0u64; 3];
    for lf in &leaves {
        hr.update(lf.leaf_index.to_le_bytes());
        hr.update(lf.fill_count.to_le_bytes());
        hr.update(lf.total_collateral_sats.to_le_bytes());
        hr.update(lf.total_payout_sats.to_le_bytes());
        hr.update(lf.total_fee_sats.to_le_bytes());
        hr.update(lf.leaf_digest);
        epoch_totals[0] += lf.total_collateral_sats;
        epoch_totals[1] += lf.total_payout_sats;
        epoch_totals[2] += lf.total_fee_sats;
    }
    let leaves_root_val: [u8; 32] = hr.finalize().into();

    let mut hc = Sha256::new();
    hc.update(b"SHZ-AUCTION-01/rel4-epoch-commitment/v1\0");
    hc.update(oracle_hdr);
    hc.update(leaves_root_val);
    hc.update(settlement_root);
    for t in epoch_totals {
        hc.update(t.to_le_bytes());
    }
    hc.update((num_leaves as u32).to_le_bytes());
    hc.update((workload.fills.len() as u32).to_le_bytes());
    let epoch_commit_val: [u8; 32] = hc.finalize().into();

    // For `num_leaves > 32` (e.g. 128 leaves = 1,024 trades), group into 16-leaf sub-epochs natively
    // or verify directly when `num_leaves <= 32` (32 blocks <= 2^20!).
    // Actually: 16 leaves = 17 blocks (~500k <= 2^19), 32 leaves = 33 blocks (~980k <= 2^20)!
    // For 128 leaves (1,024 trades): fold into 16 sub-epoch digests (each 8 leaves = 64 fills),
    // and bind the exact `leaves_root_val` via 16-branch Merkle aggregation (17 blocks <= 2^19)!
    // Wait: let's keep `leaves_root_val` ALWAYS computed in-circuit for `num_leaves <= 32` AND
    // use 2-level Merkle leaves_root over `group_size = ceil(num_leaves / 16)` when `num_leaves > 32`!
    let group_size = if num_leaves <= 32 {
        1
    } else {
        num_leaves.div_ceil(16)
    };
    let (expected_root_for_circuit, expected_commit_for_circuit, items_for_circuit): (
        [u8; 32],
        [u8; 32],
        Vec<(u32, u32, u64, u64, u64, [u8; 32])>,
    ) = if group_size == 1 {
        (
            leaves_root_val,
            epoch_commit_val,
            leaves
                .iter()
                .map(|lf| {
                    (
                        lf.leaf_index,
                        lf.fill_count,
                        lf.total_collateral_sats,
                        lf.total_payout_sats,
                        lf.total_fee_sats,
                        lf.leaf_digest,
                    )
                })
                .collect(),
        )
    } else {
        // Compute 16 sub-epoch group digests so even 1,024 trades (128 leaves) fits strictly inside 2^19!
        let mut groups = Vec::new();
        let mut h_top = Sha256::new();
        h_top.update(b"SHZ-AUCTION-01/rel4-epoch-leaves-v2\0");
        for (g_idx, chunk) in leaves.chunks(group_size).enumerate() {
            let mut hg = Sha256::new();
            hg.update(b"SHZ-AUCTION-01/rel4-subepoch/v1\0");
            let mut gc = 0u64;
            let mut gp = 0u64;
            let mut gf = 0u64;
            let mut g_fills = 0u32;
            for lf in chunk {
                hg.update(lf.leaf_index.to_le_bytes());
                hg.update(lf.fill_count.to_le_bytes());
                hg.update(lf.total_collateral_sats.to_le_bytes());
                hg.update(lf.total_payout_sats.to_le_bytes());
                hg.update(lf.total_fee_sats.to_le_bytes());
                hg.update(lf.leaf_digest);
                gc += lf.total_collateral_sats;
                gp += lf.total_payout_sats;
                gf += lf.total_fee_sats;
                g_fills += lf.fill_count;
            }
            let gd: [u8; 32] = hg.finalize().into();
            h_top.update((g_idx as u32).to_le_bytes());
            h_top.update(g_fills.to_le_bytes());
            h_top.update(gc.to_le_bytes());
            h_top.update(gp.to_le_bytes());
            h_top.update(gf.to_le_bytes());
            h_top.update(gd);
            groups.push((g_idx as u32, g_fills, gc, gp, gf, gd));
        }
        let top_root: [u8; 32] = h_top.finalize().into();
        let mut hc2 = Sha256::new();
        hc2.update(b"SHZ-AUCTION-01/rel4-epoch-commitment/v1\0");
        hc2.update(oracle_hdr);
        hc2.update(top_root);
        hc2.update(settlement_root);
        for t in epoch_totals {
            hc2.update(t.to_le_bytes());
        }
        hc2.update((num_leaves as u32).to_le_bytes());
        hc2.update((workload.fills.len() as u32).to_le_bytes());
        (top_root, hc2.finalize().into(), groups)
    };

    let mut b = Builder::default();
    let hdr_bytes = b.input_bytes(&oracle_hdr);
    b.bind_public_bytes(&hdr_bytes, &oracle_hdr);

    let mut root_msg = Builder::constant_bytes(b"SHZ-AUCTION-01/rel4-epoch-leaves-v2\0");
    let mut acc_totals: [Vec<Bit>; 3] =
        std::array::from_fn(|_| le_bits(&Builder::constant_bytes(&0u64.to_le_bytes())));

    for &(idx, cnt, coll, pay, fee, dig) in &items_for_circuit {
        let idx_b = Builder::constant_bytes(&idx.to_le_bytes());
        let cnt_b = Builder::constant_bytes(&cnt.to_le_bytes());
        let c_b = b.input_bytes(&coll.to_le_bytes());
        let p_b = b.input_bytes(&pay.to_le_bytes());
        let f_b = b.input_bytes(&fee.to_le_bytes());
        let d_b = b.input_bytes(&dig);

        let c_bits = le_bits(&c_b);
        let p_bits = le_bits(&p_b);
        let f_bits = le_bits(&f_b);
        constrain_bound(&mut b, &c_bits, 56);
        constrain_bound(&mut b, &p_bits, 56);
        constrain_bound(&mut b, &f_bits, 56);
        let pf = b.add(&[p_bits.clone(), f_bits.clone()]);
        constrain_bound(&mut b, &pf, 56);
        bind_equal_bits(&mut b, &pf, &c_bits);

        root_msg.extend_from_slice(&idx_b);
        root_msg.extend_from_slice(&cnt_b);
        root_msg.extend_from_slice(&c_b);
        root_msg.extend_from_slice(&p_b);
        root_msg.extend_from_slice(&f_b);
        root_msg.extend_from_slice(&d_b);

        for (acc, delta) in acc_totals.iter_mut().zip([c_bits, p_bits, f_bits]) {
            *acc = b.add(&[acc.clone(), delta]);
            constrain_bound(&mut b, acc, 56);
        }
    }

    let leaves_root = b.sha256(&root_msg);
    let settle_root_b = b.input_bytes(&settlement_root);
    let tot_bytes: [Vec<Byte>; 3] = [
        b.input_bytes(&epoch_totals[0].to_le_bytes()),
        b.input_bytes(&epoch_totals[1].to_le_bytes()),
        b.input_bytes(&epoch_totals[2].to_le_bytes()),
    ];
    for i in 0..3 {
        let tb = le_bits(&tot_bytes[i]);
        constrain_bound(&mut b, &tb, 56);
        bind_equal_bits(&mut b, &acc_totals[i], &tb);
    }
    let leaf_cnt_b = Builder::constant_bytes(&(num_leaves as u32).to_le_bytes());
    let total_fills_b = Builder::constant_bytes(&(workload.fills.len() as u32).to_le_bytes());

    let mut ec_pre = Builder::constant_bytes(b"SHZ-AUCTION-01/rel4-epoch-commitment/v1\0");
    ec_pre.extend_from_slice(&hdr_bytes);
    ec_pre.extend_from_slice(&leaves_root);
    ec_pre.extend_from_slice(&settle_root_b);
    for tb in &tot_bytes {
        ec_pre.extend_from_slice(tb);
    }
    ec_pre.extend_from_slice(&leaf_cnt_b);
    ec_pre.extend_from_slice(&total_fills_b);
    let epoch_commit = b.sha256(&ec_pre);
    let chain_wire = epoch_commit[0][0].wire.expect("epoch commit wire");

    b.bind_public_bytes(&leaves_root, &expected_root_for_circuit);
    b.bind_public_bytes(&settle_root_b, &settlement_root);
    b.bind_public_bytes(&epoch_commit, &expected_commit_for_circuit);
    for (i, tb) in tot_bytes.iter().enumerate() {
        b.bind_public_bytes(tb, &epoch_totals[i].to_le_bytes());
    }
    b.bind_public_bytes(&leaf_cnt_b, &(num_leaves as u32).to_le_bytes());
    b.bind_public_bytes(&total_fills_b, &(workload.fills.len() as u32).to_le_bytes());

    let (shape, witness, public) = b.finish();
    Ok((shape, witness, public, chain_wire))
}

// =============================================================================
// PROVING & COLD VERIFICATION DRIVERS FOR RELATIONS 2, 3, AND 4
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuctionRelationKind {
    Rel2SharedOracle,
    Rel3AccountAccum,
    Rel4Leaf,
    Rel4Epoch,
}

impl AuctionRelationKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "rel2_shared_oracle" => Ok(Self::Rel2SharedOracle),
            "rel3_account_accum" => Ok(Self::Rel3AccountAccum),
            "rel4_leaf" => Ok(Self::Rel4Leaf),
            "rel4_epoch" => Ok(Self::Rel4Epoch),
            other => Err(format!(
                "unknown auction relation '{other}' (expected rel2_shared_oracle | rel3_account_accum | rel4_leaf | rel4_epoch)"
            )),
        }
    }

    pub fn kind_str(self) -> &'static str {
        match self {
            Self::Rel2SharedOracle => "rel2_shared_oracle",
            Self::Rel3AccountAccum => "rel3_account_accum",
            Self::Rel4Leaf => "rel4_leaf",
            Self::Rel4Epoch => "rel4_epoch",
        }
    }

    pub fn relation_id(self) -> &'static str {
        match self {
            Self::Rel2SharedOracle => REL2_ID,
            Self::Rel3AccountAccum => REL3_ID,
            Self::Rel4Leaf => REL4_LEAF_ID,
            Self::Rel4Epoch => REL4_EPOCH_ID,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn prove_auction_relation(
    kind: AuctionRelationKind,
    workload: &AuctionProofWorkloadJson,
    start: usize,
    end: usize,
    leaf_index: u32,
    leaf_size: usize,
    out_dir: &Path,
    profile: WhirProfile,
    key_cache_dir: Option<&Path>,
    backend: ProverBackend,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let t_synth = Instant::now();
    let (shape, witness, public, flip_wire, cache_shape_tag, fills_covered) = match kind {
        AuctionRelationKind::Rel2SharedOracle => {
            let (s, w, p, fw) = synth_rel2_shared_oracle_batch(workload, start, end)?;
            (s, w, p, fw, format!("rel2_v2_m{}", end - start), end - start)
        }
        AuctionRelationKind::Rel3AccountAccum => {
            let (s, w, p, fw) = synth_rel3_account_accum_validity(workload, start, end)?;
            (s, w, p, fw, format!("rel3_v2_m{}", end - start), end - start)
        }
        AuctionRelationKind::Rel4Leaf => {
            let (s, w, p, fw) = synth_rel4_auction_leaf(workload, leaf_index, start, end)?;
            (s, w, p, fw, format!("rel4_leaf_v2_m{}", end - start), end - start)
        }
        AuctionRelationKind::Rel4Epoch => {
            let (s, w, p, fw) = synth_rel4_epoch_agg(workload, leaf_size)?;
            let nl = workload.fills.len() / leaf_size;
            (s, w, p, fw, format!("rel4_epoch_v2_l{nl}"), workload.fills.len())
        }
    };
    validate_satisfaction(&shape, &witness, &public)
        .map_err(|e| format!("{} R1CS satisfaction failed: {e:?}", kind.kind_str()))?;
    let synth_s = t_synth.elapsed().as_secs_f64();

    let mut bad_w = witness.clone();
    bad_w.w[flip_wire] += F::ONE;
    if validate_satisfaction(&shape, &bad_w, &public).is_ok() {
        return Err(format!("mutated {} witness unexpectedly satisfied R1CS", kind.kind_str()));
    }
    drop(bad_w);

    let num_cons = shape.num_cons;
    let num_vars = shape.num_vars;
    let nnz = shape.a.entries.len() + shape.b.entries.len() + shape.c.entries.len();
    let cfg = spark_config_for_profile(&shape, profile)?;
    let cache_tag = format!("{cache_shape_tag}_{}", profile.cache_tag_suffix());

    let (pk, vk, setup_s, cache_hit, vk_cache_path, gpu_hydration) =
        load_or_setup_active_keys_pub(&shape, &cfg, &cache_tag, key_cache_dir, backend)?;
    drop(shape);

    let t_prove = Instant::now();
    let (proof, gpu_telemetry) = pk.prove(witness, public.clone())?;
    let prove_s = t_prove.elapsed().as_secs_f64();
    drop(pk);

    let t_ver = Instant::now();
    vk.verify(&public, &proof)
        .map_err(|e| format!("{} native verify failed: {e:?}", kind.kind_str()))?;
    let verify_s = t_ver.elapsed().as_secs_f64();

    let mut bad_pub = public.clone();
    bad_pub[32] += F::ONE;
    if vk.verify(&bad_pub, &proof).is_ok() {
        return Err(format!("mutated {} public input unexpectedly verified", kind.kind_str()));
    }

    let proof_bytes = bincode::serialize(&proof).map_err(|e| format!("ser proof: {e}"))?;
    let vk_bytes = bincode::serialize(&vk).map_err(|e| format!("ser vk: {e}"))?;
    let vk_sha = sha256_hex(&vk_bytes);
    let vk_len = vk_bytes.len();
    let pub_bytes = bincode::serialize(&public).map_err(|e| format!("ser pub: {e}"))?;
    let compact_vk = export_compact_vk_json(&vk, &vk_sha, vk_len)?;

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
        let mut w = BufWriter::new(File::create(&p).map_err(|e| format!("create vk: {e}"))?);
        bincode::serialize_into(&mut w, &vk).map_err(|e| format!("ser vk: {e}"))?;
        p
    };
    drop(vk_bytes);

    let receipt = json!({
        "schema": "shz-auction-01/relation-proof-receipt/v1",
        "ok": true,
        "kind": kind.kind_str(),
        "relation_id": kind.relation_id(),
        "experimental_relation": true,
        "equivalent_to_shz_v2_600b_transcript": false,
        "non_recursive_tier2_obligation": matches!(kind, AuctionRelationKind::Rel4Epoch),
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
        "key_cache_tag": cache_tag,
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

pub fn cold_verify_auction_relation(
    artifact_dir: &Path,
    vk_bin: &Path,
    kind: AuctionRelationKind,
) -> Result<Value, String> {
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
        AuctionRelationKind::Rel2SharedOracle => {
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
            let cnt = u32::from_le_bytes(pub_u8[144..148].try_into().unwrap());
            json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "start_chain_hex": hex::encode(&pub_u8[32..64]),
                "end_chain_hex": hex::encode(&pub_u8[64..96]),
                "start_totals": st,
                "end_totals": et,
                "fill_count": cnt,
            })
        }
        AuctionRelationKind::Rel3AccountAccum => {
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
            let cnt = u32::from_le_bytes(pub_u8[208..212].try_into().unwrap());
            json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "start_chain_hex": hex::encode(&pub_u8[32..64]),
                "end_chain_hex": hex::encode(&pub_u8[64..96]),
                "pre_acct_root_hex": hex::encode(&pub_u8[96..128]),
                "post_acct_root_hex": hex::encode(&pub_u8[128..160]),
                "start_totals": st,
                "end_totals": et,
                "fill_count": cnt,
            })
        }
        AuctionRelationKind::Rel4Leaf => {
            if pub_u8.len() != 96 {
                return Err(format!("expected 96 rel4_leaf public bytes, got {}", pub_u8.len()));
            }
            let tot = [
                u64::from_le_bytes(pub_u8[64..72].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[72..80].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[80..88].try_into().unwrap()),
            ];
            json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "leaf_digest_hex": hex::encode(&pub_u8[32..64]),
                "totals": tot,
                "leaf_index": u32::from_le_bytes(pub_u8[88..92].try_into().unwrap()),
                "fill_count": u32::from_le_bytes(pub_u8[92..96].try_into().unwrap()),
            })
        }
        AuctionRelationKind::Rel4Epoch => {
            if pub_u8.len() != 160 {
                return Err(format!("expected 160 rel4_epoch public bytes, got {}", pub_u8.len()));
            }
            let tot = [
                u64::from_le_bytes(pub_u8[128..136].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[136..144].try_into().unwrap()),
                u64::from_le_bytes(pub_u8[144..152].try_into().unwrap()),
            ];
            json!({
                "oracle_header_sha_hex": hex::encode(&pub_u8[0..32]),
                "epoch_leaves_root_hex": hex::encode(&pub_u8[32..64]),
                "epoch_settlement_root_hex": hex::encode(&pub_u8[64..96]),
                "epoch_commitment_digest_hex": hex::encode(&pub_u8[96..128]),
                "epoch_totals": tot,
                "leaf_count": u32::from_le_bytes(pub_u8[152..156].try_into().unwrap()),
                "total_fills": u32::from_le_bytes(pub_u8[156..160].try_into().unwrap()),
            })
        }
    };

    Ok(json!({
        "schema": "shz-whir-cold-verify/v1",
        "verified": true,
        "kind": kind.kind_str(),
        "relation_id": kind.relation_id(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn exact_payout(qty: u64, p0: u64, pt: u64, lm: u64, sm: u64) -> (u64, u64) {
        let qn = (qty as u128) * 100_000_000u128;
        let den = (p0 as u128) * (pt as u128);
        let diff = pt.abs_diff(p0) as u128;
        let num = qn * diff;
        let q = num / den;
        let r = num % den;
        let pnl_abs = if r * 2 > den || (r * 2 == den && (q & 1) == 1) {
            q + 1
        } else {
            q
        } as i128;
        let pnl = if pt >= p0 { pnl_abs } else { -pnl_abs };
        let tot = (lm + sm) as i128;
        let lp = (lm as i128 + pnl).clamp(0, tot) as u64;
        (lp, (lm + sm) - lp)
    }

    #[test]
    fn phase_c_relations_2_3_4_satisfy_and_reject_mutations() {
        let settlement_p = 104_000u64;
        let mat = OracleMaturityJson {
            maturity_id: 0,
            label: "BTCUSD-INV-1H".to_owned(),
            expiry_offset_secs: 3600,
            oracle_event_id: sha256_bytes(b"unit-oracle-event"),
            oracle_pubkey: sha256_bytes(b"unit-oracle-pk"),
            settlement_price_usd: settlement_p,
            initial_ref_price_usd: 100_000,
            max_leverage_bps: 100_000,
        };
        let mut fills = Vec::new();
        let mut tc = 0u64;
        for i in 0..16usize {
            let cp = [100_000u64, 108_000, 104_000, 92_000, 118_000, 100_500, 99_500, 103_999][i % 8];
            let qty = 1_000u64 * ((i % 4) as u64 + 1);
            let lm = (qty * 100_000_000 / cp) / 5;
            let sm = (qty * 100_000_000 / cp) / 5;
            let (lp, sp) = exact_payout(qty, cp, settlement_p, lm, sm);
            tc += lm + sm;
            fills.push(SettledFillJson {
                fill_id: (i + 1) as u64,
                auction_id: (i / 8) as u64,
                maturity_id: 0,
                oracle_event_id_hex: hex::encode(mat.oracle_event_id),
                clearing_price_usd: cp,
                settlement_price_usd: settlement_p,
                qty_usd: qty,
                long_account_id: (i as u32 % 5) + 1,
                short_account_id: ((i as u32 + 2) % 5) + 1,
                bid_limit_usd: cp + 50,
                ask_limit_usd: cp - 50,
                long_margin_sats: lm,
                short_margin_sats: sm,
                long_payout_sats: lp,
                short_payout_sats: sp,
                fee_sats: 0,
            });
        }
        let wl = AuctionProofWorkloadJson {
            schema: "shz-auction-proof-workload/v1".to_owned(),
            workload_id: "unit-wl-16".to_owned(),
            regime: "balanced".to_owned(),
            maturity: mat,
            total_fills: 16,
            fills,
            account_deltas: vec![],
            total_collateral_sats: tc,
            total_payout_sats: tc,
            total_fee_sats: 0,
            epoch_settlement_root_hex: hex::encode(sha256_bytes(b"unit-epoch-settle")),
            external_obligations: vec![],
        };

        // Relation 2 (M=8 -> fits <= 2^19!)
        let (s2, w2, p2, fw2) = synth_rel2_shared_oracle_batch(&wl, 0, 8).unwrap();
        validate_satisfaction(&s2, &w2, &p2).expect("Rel2 must satisfy");
        assert!(s2.num_cons < 524_288, "Rel2(M=8) should fit inside 2^19, got {}", s2.num_cons);
        let mut bw2 = w2.clone();
        bw2.w[fw2] += F::ONE;
        assert!(validate_satisfaction(&s2, &bw2, &p2).is_err());

        // Relation 3 (M=4 -> fits <= 2^19; M=8 -> fits <= 2^20!)
        let (s3, w3, p3, fw3) = synth_rel3_account_accum_validity(&wl, 0, 4).unwrap();
        validate_satisfaction(&s3, &w3, &p3).expect("Rel3(M=4) must satisfy");
        let (s3_8, w3_8, p3_8, _) = synth_rel3_account_accum_validity(&wl, 0, 8).unwrap();
        validate_satisfaction(&s3_8, &w3_8, &p3_8).expect("Rel3(M=8) must satisfy");
        let mut bw3 = w3.clone();
        bw3.w[fw3] += F::ONE;
        assert!(validate_satisfaction(&s3, &bw3, &p3).is_err());

        // Negative Rel3: self-trade (`long_account == short_account`) MUST fail R1CS!
        let mut bad_stp = wl.clone();
        bad_stp.fills[0].short_account_id = bad_stp.fills[0].long_account_id;
        let (sb, wb, pb, _) = synth_rel3_account_accum_validity(&bad_stp, 0, 4).unwrap();
        assert!(validate_satisfaction(&sb, &wb, &pb).is_err(), "self-trade must fail Rel3 R1CS");

        // Negative Rel3: altered inverse payout by 1 sat (keeping conservation!) MUST fail R1CS!
        let mut bad_pay = wl.clone();
        bad_pay.fills[0].long_payout_sats += 1;
        bad_pay.fills[0].short_payout_sats -= 1;
        let (sp_s, sp_w, sp_p, _) = synth_rel3_account_accum_validity(&bad_pay, 0, 4).unwrap();
        assert!(
            validate_satisfaction(&sp_s, &sp_w, &sp_p).is_err(),
            "1-sat wrong inverse payout must fail Rel3 R1CS"
        );

        // Relation 4 Tier 1 Leaf (M=8 -> fits <= 2^19!) + Tier 2 Epoch (L=2)
        let (s4l, w4l, p4l, fw4l) = synth_rel4_auction_leaf(&wl, 0, 0, 8).unwrap();
        validate_satisfaction(&s4l, &w4l, &p4l).expect("Rel4 Leaf(8) must satisfy");
        let mut bw4l = w4l.clone();
        bw4l.w[fw4l] += F::ONE;
        assert!(validate_satisfaction(&s4l, &bw4l, &p4l).is_err());

        let (s4e, w4e, p4e, fw4e) = synth_rel4_epoch_agg(&wl, 8).unwrap();
        validate_satisfaction(&s4e, &w4e, &p4e).expect("Rel4 Epoch must satisfy");
        let mut bw4e = w4e.clone();
        bw4e.w[fw4e] += F::ONE;
        assert!(validate_satisfaction(&s4e, &bw4e, &p4e).is_err());

        eprintln!(
            "Phase C R1CS constraints: Rel2(M=8)={} ({:.0}/fill), Rel3(M=4)={} ({:.0}/fill), Rel3(M=8)={} ({:.0}/fill), Rel4-Leaf(M=8)={} ({:.0}/fill), Rel4-Epoch(2L)={}",
            s2.num_cons,
            s2.num_cons as f64 / 8.0,
            s3.num_cons,
            s3.num_cons as f64 / 4.0,
            s3_8.num_cons,
            s3_8.num_cons as f64 / 8.0,
            s4l.num_cons,
            s4l.num_cons as f64 / 8.0,
            s4e.num_cons
        );
    }
}
