//! Proof Workload Adapter: bridges Phase A/B auction fills into canonical proof inputs for
//! both:
//! 1. Existing SHZ `lnmarkets/sha256-transcript-accounting/v2` (`shz-whir-prepared-batch/v1`
//!    consumed directly by `whir_shard_prover` and `whir_proving_shards.py`), AND
//! 2. Experimental Phase C auction relations (`shz-auction-proof-workload/v1` for Relations 2,
//!    3, and 4: shared-oracle batched transcripts, authenticated per-account accumulation with
//!    complete trade-validity, and hierarchical auction-leaf + epoch-settlement proofs).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{engine::AuctionFill, oracle::OracleMaturitySpec};

/// Canonical per-fill settled row exported into `shz-auction-proof-workload/v1`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettledAuctionFill {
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

/// Canonical per-account pre/post net balance update within an auction batch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountDeltaRecord {
    pub account_id: u32,
    pub pre_balance_sats: u64,
    pub delta_sats: i64,
    pub post_balance_sats: u64,
}

/// Canonical export consumed by `whir_shard_prover` for Phase C & D experimental proof relations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuctionProofWorkload {
    pub schema: String,
    pub workload_id: String,
    pub regime: String,
    pub maturity: OracleMaturitySpec,
    pub total_fills: usize,
    pub fills: Vec<SettledAuctionFill>,
    pub account_deltas: Vec<AccountDeltaRecord>,
    pub total_collateral_sats: u64,
    pub total_payout_sats: u64,
    pub total_fee_sats: u64,
    pub epoch_settlement_root_hex: String,
    pub external_obligations: Vec<String>,
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn nova_chain_init_native(journal_sha: &[u8; 32], epoch_bytes: &[u8; 8]) -> [u8; 32] {
    let tag = Sha256::digest(
        b"UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/nova-v2-transcript-chain-init",
    );
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(journal_sha);
    h.update(epoch_bytes);
    h.finalize().into()
}

fn nova_chain_step_native(prev_chain: &[u8; 32], row: &[u8; 600], row_sha: &[u8; 32]) -> [u8; 32] {
    let tag = Sha256::digest(
        b"UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/nova-v2-transcript-chain-step",
    );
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

/// Build an exact `shz-auction-proof-workload/v1` for `count` fills belonging to a single
/// maturity/oracle event (`maturity_id`), preserving exact integer-satoshi payout conservation.
pub fn build_auction_proof_workload(
    workload_id: &str,
    regime: &str,
    fills: &[AuctionFill],
    maturity: &OracleMaturitySpec,
    count: usize,
) -> Result<AuctionProofWorkload, String> {
    let selected: Vec<&AuctionFill> = fills
        .iter()
        .filter(|f| f.maturity_id == maturity.maturity_id)
        .take(count)
        .collect();
    if selected.len() < count {
        return Err(format!(
            "requested {} fills for maturity {}, only {} available",
            count,
            maturity.maturity_id,
            selected.len()
        ));
    }

    let mut settled = Vec::with_capacity(count);
    let mut deltas: BTreeMap<u32, (u64, i64)> = BTreeMap::new();
    let mut total_coll = 0u64;
    let mut total_pay = 0u64;
    let mut total_fee = 0u64;

    for f in selected {
        let spec = f.contract_spec();
        let split = spec.payout_at_price(maturity.settlement_price_usd);
        // Reserve a deterministic 330-sat fee slice from the larger side ONLY if needed by
        // Relation-1 LNMJNL01 non-zero fee conventions? No: SHZ v0 is strictly 0-fee matching,
        // and Relation 1 allows fee >= 0 with 51-bit bounds (payout = a0+a1+a2, coll = payout+fee).
        let fee_sats = 0u64;
        let coll = f.long_margin_sats + f.short_margin_sats;
        let pay = split.long_sats + split.short_sats;
        if coll != pay + fee_sats {
            return Err(format!("conservation mismatch on fill {}", f.fill_id));
        }
        total_coll += coll;
        total_pay += pay;
        total_fee += fee_sats;

        let l_pnl = split.long_sats as i64 - f.long_margin_sats as i64;
        let s_pnl = split.short_sats as i64 - f.short_margin_sats as i64;
        let le = deltas.entry(f.long_account_id).or_insert((0, 0));
        le.0 += f.long_margin_sats;
        le.1 += l_pnl;
        let se = deltas.entry(f.short_account_id).or_insert((0, 0));
        se.0 += f.short_margin_sats;
        se.1 += s_pnl;

        settled.push(SettledAuctionFill {
            fill_id: f.fill_id,
            auction_id: f.auction_id,
            maturity_id: f.maturity_id,
            oracle_event_id_hex: hex::encode(f.oracle_event_id),
            clearing_price_usd: f.clearing_price_usd,
            settlement_price_usd: maturity.settlement_price_usd,
            qty_usd: f.qty_usd,
            long_account_id: f.long_account_id,
            short_account_id: f.short_account_id,
            bid_limit_usd: f.bid_limit_usd,
            ask_limit_usd: f.ask_limit_usd,
            long_margin_sats: f.long_margin_sats,
            short_margin_sats: f.short_margin_sats,
            long_payout_sats: split.long_sats,
            short_payout_sats: split.short_sats,
            fee_sats,
        });
    }

    let mut account_deltas = Vec::with_capacity(deltas.len());
    let mut sum_deltas: i128 = 0;
    let mut root_h = Sha256::new();
    root_h.update(b"SHZ-AUCTION-01/epoch-settlement-root/v1\0");
    root_h.update(maturity.oracle_event_id);
    for (aid, (gross_margin, delta)) in deltas {
        sum_deltas += delta as i128;
        let pre = gross_margin.max(delta.unsigned_abs() + 10_000);
        let post = (pre as i128 + delta as i128) as u64;
        root_h.update(aid.to_le_bytes());
        root_h.update(pre.to_le_bytes());
        root_h.update(post.to_le_bytes());
        account_deltas.push(AccountDeltaRecord {
            account_id: aid,
            pre_balance_sats: pre,
            delta_sats: delta,
            post_balance_sats: post,
        });
    }
    if sum_deltas != 0 {
        return Err(format!("account deltas sum {sum_deltas} != 0"));
    }

    Ok(AuctionProofWorkload {
        schema: "shz-auction-proof-workload/v1".to_owned(),
        workload_id: workload_id.to_owned(),
        regime: regime.to_owned(),
        maturity: maturity.clone(),
        total_fills: settled.len(),
        fills: settled,
        account_deltas,
        total_collateral_sats: total_coll,
        total_payout_sats: total_pay,
        total_fee_sats: total_fee,
        epoch_settlement_root_hex: hex::encode(root_h.finalize()),
        external_obligations: vec![
            "Participant BIP-340/FROST order & net-settlement signatures remain outside the R1CS relation (verified natively before proving).".to_owned(),
            "Oracle attestation signature over settlement_price_usd remains outside the R1CS relation (bound via public oracle_event_id & settlement_price_usd).".to_owned(),
            "UTXO double-spend / nullifier non-membership and L1 Taproot custody remain enforced on Bitcoin L1 / UTXORef native checks.".to_owned(),
        ],
    })
}

/// Build an SHZ-AUCTION-02 workload with explicit integer-satoshi fees (`fee_bps`) matching the
/// exact `round_half_even` inverse DLC payoff + fee-pool clamping formula verified inside
/// `clearing_ledger_v2`, ensuring strictly increasing `fill_id`s and exact conservation.
pub fn build_auction_proof_workload_with_fee_bps(
    workload_id: &str,
    regime: &str,
    fills: &[AuctionFill],
    maturity: &OracleMaturitySpec,
    count: usize,
    fee_bps: u64,
    max_unique_accounts: Option<usize>,
) -> Result<AuctionProofWorkload, String> {
    let selected: Vec<&AuctionFill> = fills
        .iter()
        .filter(|f| f.maturity_id == maturity.maturity_id)
        .filter(|f| {
            if let Some(cap) = max_unique_accounts {
                (f.long_account_id as usize) < cap && (f.short_account_id as usize) < cap
            } else {
                true
            }
        })
        .take(count)
        .collect();
    if selected.len() < count {
        return Err(format!(
            "requested {} fills for maturity {} (max_accts={:?}), only {} available",
            count,
            maturity.maturity_id,
            max_unique_accounts,
            selected.len()
        ));
    }

    let mut settled = Vec::with_capacity(count);
    let mut deltas: BTreeMap<u32, (u64, i64)> = BTreeMap::new();
    let mut total_coll = 0u64;
    let mut total_pay = 0u64;
    let mut total_fee = 0u64;

    for f in selected {
        let p0 = f.clearing_price_usd;
        let pt = maturity.settlement_price_usd;
        let lm = f.long_margin_sats;
        let sm = f.short_margin_sats;
        let coll = lm + sm;
        let fee_sats = if fee_bps == 0 {
            0
        } else {
            ((coll.saturating_mul(fee_bps)) / 10_000)
                .max(10)
                .min(coll / 10)
        };
        let qn = (f.qty_usd as u128) * 100_000_000u128;
        let den = (p0 as u128) * (pt as u128);
        let num = qn * (pt.abs_diff(p0) as u128);
        let q = num / den;
        let r = num % den;
        let pnl_abs = if r * 2 > den || (r * 2 == den && (q & 1) == 1) {
            q + 1
        } else {
            q
        } as i128;
        let pnl = if pt >= p0 { pnl_abs } else { -pnl_abs };
        let pool = (coll - fee_sats) as i128;
        let lp = (lm as i128 + pnl).clamp(0, pool) as u64;
        let sp = (coll - fee_sats) - lp;
        if coll != lp + sp + fee_sats {
            return Err(format!("conservation mismatch on fill {}", f.fill_id));
        }
        total_coll += coll;
        total_pay += lp + sp;
        total_fee += fee_sats;

        // Export 1-indexed account IDs (`1..=N`) so `account_id == 0` stays strictly reserved for
        // inactive padding slots in `clearing_ledger_v2`!
        let la_id = f.long_account_id + 1;
        let sa_id = f.short_account_id + 1;
        let l_pnl = lp as i64 - lm as i64;
        let s_pnl = sp as i64 - sm as i64;
        let le = deltas.entry(la_id).or_insert((0, 0));
        le.0 += lm;
        le.1 += l_pnl;
        let se = deltas.entry(sa_id).or_insert((0, 0));
        se.0 += sm;
        se.1 += s_pnl;

        settled.push(SettledAuctionFill {
            fill_id: f.fill_id,
            auction_id: f.auction_id,
            maturity_id: f.maturity_id,
            oracle_event_id_hex: hex::encode(f.oracle_event_id),
            clearing_price_usd: p0,
            settlement_price_usd: pt,
            qty_usd: f.qty_usd,
            long_account_id: la_id,
            short_account_id: sa_id,
            bid_limit_usd: f.bid_limit_usd,
            ask_limit_usd: f.ask_limit_usd,
            long_margin_sats: lm,
            short_margin_sats: sm,
            long_payout_sats: lp,
            short_payout_sats: sp,
            fee_sats,
        });
    }

    let mut account_deltas = Vec::with_capacity(deltas.len());
    let mut sum_deltas: i128 = 0;
    let mut root_h = Sha256::new();
    root_h.update(b"SHZ-AUCTION-02/epoch-settlement-root/v2\0");
    root_h.update(maturity.oracle_event_id);
    for (aid, (gross_margin, delta)) in deltas {
        sum_deltas += delta as i128;
        let pre = gross_margin.max(delta.unsigned_abs() + 10_000);
        let post = (pre as i128 + delta as i128) as u64;
        root_h.update(aid.to_le_bytes());
        root_h.update(pre.to_le_bytes());
        root_h.update(post.to_le_bytes());
        account_deltas.push(AccountDeltaRecord {
            account_id: aid,
            pre_balance_sats: pre,
            delta_sats: delta,
            post_balance_sats: post,
        });
    }
    if sum_deltas + (total_fee as i128) != 0 {
        return Err(format!(
            "account deltas ({sum_deltas}) + total_fee ({total_fee}) != 0"
        ));
    }

    Ok(AuctionProofWorkload {
        schema: "shz-auction-proof-workload/v1".to_owned(),
        workload_id: workload_id.to_owned(),
        regime: regime.to_owned(),
        maturity: maturity.clone(),
        total_fills: settled.len(),
        fills: settled,
        account_deltas,
        total_collateral_sats: total_coll,
        total_payout_sats: total_pay,
        total_fee_sats: total_fee,
        epoch_settlement_root_hex: hex::encode(root_h.finalize()),
        external_obligations: vec![
            "Participant BIP-340/FROST order & net-settlement signatures remain outside the R1CS relation (verified natively before proving).".to_owned(),
            "Oracle attestation signature over settlement_price_usd remains outside the R1CS relation (bound via public oracle_event_id & settlement_price_usd).".to_owned(),
            "UTXO double-spend / nullifier non-membership and L1 Taproot custody remain enforced on Bitcoin L1 / UTXORef native checks.".to_owned(),
        ],
    })
}

/// Convert an [`AuctionProofWorkload`] into a canonical `shz-whir-prepared-batch/v1` JSON
/// directly consumable by `whir_shard_prover` AND `zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py`
/// for **Relation 1** (`lnmarkets/sha256-transcript-accounting/v2`).
pub fn export_relation1_prepared_batch(workload: &AuctionProofWorkload) -> Result<Value, String> {
    let rows = workload.fills.len();
    if rows == 0 {
        return Err("cannot export empty Relation 1 batch".to_owned());
    }
    let mut transcripts: Vec<[u8; 600]> = Vec::with_capacity(rows);
    for (idx, fill) in workload.fills.iter().enumerate() {
        let mut row = [0u8; 600];
        // Canonical prefix required by r1cs::nova_shard_rows (&row[..46])
        row[..46].copy_from_slice(b"UTXORef/LNMarkets/Nova/validated-signed-row/v1");

        // Summary digest (46..78) binding fill + shared oracle event
        let mut hs = Sha256::new();
        hs.update(b"SHZ-AUCTION-01/rel1-row-summary/v1\0");
        hs.update(fill.fill_id.to_le_bytes());
        hs.update(fill.auction_id.to_le_bytes());
        hs.update(workload.maturity.oracle_event_id);
        hs.update(fill.clearing_price_usd.to_le_bytes());
        hs.update(fill.qty_usd.to_le_bytes());
        row[46..78].copy_from_slice(&hs.finalize());

        // Consent digest (78..110) binding long/short account auth commitments
        let mut hc = Sha256::new();
        hc.update(b"SHZ-AUCTION-01/rel1-row-consent/v1\0");
        hc.update(fill.long_account_id.to_le_bytes());
        hc.update(fill.short_account_id.to_le_bytes());
        hc.update(fill.long_margin_sats.to_le_bytes());
        hc.update(fill.short_margin_sats.to_le_bytes());
        row[78..110].copy_from_slice(&hc.finalize());

        // Oracle event commitment (110..142) & maturity_id (496..500)
        row[110..142].copy_from_slice(&workload.maturity.oracle_event_id);
        row[496..500].copy_from_slice(&fill.maturity_id.to_le_bytes());

        // Exact 51-bit bounded amounts read by r1cs::nova_shard_rows ([532, 540, 548, 556]):
        // trader(long), maker(short), anchor(0), fee(0)
        let anchor_sats: u64 = 0;
        row[532..540].copy_from_slice(&fill.long_payout_sats.to_le_bytes());
        row[540..548].copy_from_slice(&fill.short_payout_sats.to_le_bytes());
        row[548..556].copy_from_slice(&anchor_sats.to_le_bytes());
        row[556..564].copy_from_slice(&fill.fee_sats.to_le_bytes());

        // Deterministic synthetic funding outpoint (564..596 txid, 596..600 vout)
        let mut hf = Sha256::new();
        hf.update(b"SHZ-AUCTION-01/rel1-funding-txid/v1\0");
        hf.update((idx as u32).to_le_bytes());
        hf.update(fill.fill_id.to_le_bytes());
        row[564..596].copy_from_slice(&hf.finalize());
        row[596..600].copy_from_slice(&(idx as u32).to_le_bytes());

        transcripts.push(row);
    }

    // Build exact 276B LNMJNL01 journal header
    let mut journal = [0u8; 276];
    journal[0..8].copy_from_slice(b"LNMJNL01");
    let mut hb = Sha256::new();
    hb.update(b"SHZ-AUCTION-01/rel1-batch-txid/v1\0");
    hb.update(workload.workload_id.as_bytes());
    hb.update((rows as u32).to_le_bytes());
    journal[8..40].copy_from_slice(&hb.finalize());
    let epoch: u64 = 1;
    journal[40..48].copy_from_slice(&epoch.to_le_bytes());
    journal[48..80].copy_from_slice(&workload.maturity.oracle_event_id);
    journal[88..92].copy_from_slice(&(rows as u32).to_le_bytes());
    journal[252..260].copy_from_slice(&workload.total_collateral_sats.to_le_bytes());
    journal[260..268].copy_from_slice(&workload.total_payout_sats.to_le_bytes());
    journal[268..276].copy_from_slice(&workload.total_fee_sats.to_le_bytes());

    let journal_sha = sha256_bytes(&journal);
    let epoch_bytes: [u8; 8] = journal[40..48].try_into().unwrap();
    let initial_chain = nova_chain_init_native(&journal_sha, &epoch_bytes);

    let mut cur_chain = initial_chain;
    let mut cur_totals = [0u64; 3];
    let mut boundaries = Vec::with_capacity(rows);
    for (idx, row) in transcripts.iter().enumerate() {
        let row_sha = sha256_bytes(row);
        let next_chain = nova_chain_step_native(&cur_chain, row, &row_sha);
        let fill = &workload.fills[idx];
        let row_coll = fill.long_margin_sats + fill.short_margin_sats;
        let row_pay = fill.long_payout_sats + fill.short_payout_sats;
        let row_fee = fill.fee_sats;
        let next_totals = [
            cur_totals[0] + row_coll,
            cur_totals[1] + row_pay,
            cur_totals[2] + row_fee,
        ];
        boundaries.push(json!({
            "row_index": idx,
            "transcript_hex": hex::encode(row),
            "transcript_sha256_hex": hex::encode(row_sha),
            "chain_before_hex": hex::encode(cur_chain),
            "chain_after_hex": hex::encode(next_chain),
            "totals_before": cur_totals,
            "totals_after": next_totals,
        }));
        cur_chain = next_chain;
        cur_totals = next_totals;
    }

    if cur_totals
        != [
            workload.total_collateral_sats,
            workload.total_payout_sats,
            workload.total_fee_sats,
        ]
    {
        return Err("Relation 1 totals mismatch".to_owned());
    }

    Ok(json!({
        "schema": "shz-whir-prepared-batch/v1",
        "label": workload.workload_id,
        "rows": rows,
        "journal_276b_hex": hex::encode(journal),
        "journal_sha256_hex": hex::encode(journal_sha),
        "initial_chain_hex": hex::encode(initial_chain),
        "final_chain_hex": hex::encode(cur_chain),
        "final_totals": cur_totals,
        "clearing_summary": {
            "scenario": format!("SHZ-AUCTION-01 Relation 1 ({}, {} fills)", workload.regime, rows),
            "workload_id": workload.workload_id,
            "maturity_id": workload.maturity.maturity_id,
            "oracle_event_id_hex": hex::encode(workload.maturity.oracle_event_id),
            "settlement_price_usd": workload.maturity.settlement_price_usd,
            "row_count": rows,
            "total_collateral_sats": workload.total_collateral_sats,
            "total_payout_sats": workload.total_payout_sats,
            "total_fee_sats": workload.total_fee_sats,
            "external_verification_required": true,
            "production_ready": false,
            "funded_verdict_binding": false,
        },
        "row_boundaries": boundaries,
    }))
}
