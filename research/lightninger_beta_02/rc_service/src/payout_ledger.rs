//! Exact Per-Channel Payout Accounting Ledger & Channel Lifecycle State Machine
//! for `LIGHTNINGER-BETA-02`.
//!
//! Design invariants:
//! - Every committed settlement entry is independently cross-checked against untouched
//!   `shz_margin::InverseContractSpec` (`CollateralAsset::VanillaBtc`, `ZeroFeePolicy::ZERO`)
//!   and `shz_pq_proof_settlement::state_validity::compute_net_payout_allocation`.
//! - Any 1-satoshi mismatch in gross payouts, net payouts, protocol fee (`!= 0`), or
//!   satoshi conservation (`long_net + short_net + anchor + fee - funded != 0`) fails closed.
//! - `build_payout_ledger` produces a strictly deterministic SHA-256 `ledger_digest_sha256`
//!   over canonically sorted immutable settlement accounting fields (excluding wall-clock
//!   timestamps and post-commit lifecycle mutations), so offline `recompute_ledger_from_receipts`
//!   reproduces the bit-exact same digest independent of worker concurrency or restart order.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use shz_margin::{CollateralAsset, InverseContractSpec, ZeroFeePolicy};
use shz_pq_proof_settlement::state_validity::compute_net_payout_allocation;
use shz_whir_batch_01::batch_protocol::{
    ActiveSettlementItem, BatchTopology, WhirBatch01BundleV1,
};

use crate::wal::channel_key_for_item;

pub const PAYOUT_LEDGER_SCHEMA: &str = "lightninger-beta-02-rc/payout-ledger/v1";
const PAYOUT_LEDGER_DIGEST_DOMAIN: &[u8] = b"SHZ/LIGHTNINGER-BETA-02/PAYOUT-LEDGER/V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelLifecyclePhase {
    Funded,
    ActiveSequential,
    BatchAnchored,
    OptimisticDisputeWindow,
    Disproved,
    FinalSettled,
}

impl ChannelLifecyclePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Funded => "funded",
            Self::ActiveSequential => "active_sequential",
            Self::BatchAnchored => "batch_anchored",
            Self::OptimisticDisputeWindow => "optimistic_dispute_window",
            Self::Disproved => "disproved",
            Self::FinalSettled => "final_settled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPayoutEntry {
    pub channel_key: String,
    pub case_id: String,
    pub topology: BatchTopology,
    pub seq_num: u64,
    pub funded_sats: u64,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
    pub settlement_price_usd: u64,
    pub exact_gross_long_sats: u64,
    pub exact_gross_short_sats: u64,
    pub long_net_sats: u64,
    pub short_net_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub conservation_delta_sats: i64,
    pub protocol_fee_sats: u64,
    pub state_root_hex: String,
    pub nullifier_root_hex: String,
    pub batch_id: String,
    pub l1_anchor_txid: Option<String>,
    pub lifecycle_phase: ChannelLifecyclePhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutAccountingLedger {
    pub schema: String,
    pub entries_count: usize,
    pub total_funded_sats: u64,
    pub total_long_net_sats: u64,
    pub total_short_net_sats: u64,
    pub total_anchor_sats: u64,
    pub total_fee_sats: u64,
    pub max_abs_conservation_delta_sats: i64,
    pub conservation_exact: bool,
    pub ledger_digest_sha256: String,
    pub entries: Vec<ChannelPayoutEntry>,
}

/// Independently verifies exact zero-fee inverse BTC/USD payoff arithmetic and satoshi
/// conservation for an active settlement item using untouched `shz_margin::InverseContractSpec`
/// and `compute_net_payout_allocation`, failing closed on any discrepancy.
pub fn verify_and_record_settlement_entry(
    item: &ActiveSettlementItem,
    topology: BatchTopology,
    batch_id: &str,
    l1_anchor_txid: Option<String>,
    phase: ChannelLifecyclePhase,
) -> Result<ChannelPayoutEntry, String> {
    let intent = &item.intent;
    let stmt = &item.statement;

    intent
        .validate()
        .map_err(|e| format!("PAYOUT_LEDGER_INVALID_INTENT ({}): {e}", item.case_id))?;
    stmt.validate()
        .map_err(|e| format!("PAYOUT_LEDGER_INVALID_STATEMENT ({}): {e}", item.case_id))?;

    if stmt.usd_notional != intent.usd_notional
        || stmt.entry_price_usd != intent.entry_price_usd
        || stmt.long_margin_sats != intent.long_margin_sats
        || stmt.short_margin_sats != intent.short_margin_sats
        || stmt.funded_sats != intent.funded_sats
        || stmt.anchor_sats != intent.anchor_sats
        || stmt.funding_outpoint != intent.funding_outpoint
    {
        return Err(format!(
            "PAYOUT_LEDGER_INTENT_MISMATCH ({}): statement contract fields diverge from signed intent",
            item.case_id
        ));
    }

    let spec = InverseContractSpec {
        usd_notional: stmt.usd_notional,
        entry_price_usd: stmt.entry_price_usd,
        long_margin_sats: stmt.long_margin_sats,
        short_margin_sats: stmt.short_margin_sats,
        collateral: CollateralAsset::VanillaBtc,
        fee_policy: ZeroFeePolicy::ZERO,
    };
    spec.validate_v0()
        .map_err(|e| format!("PAYOUT_LEDGER_INVALID_SPEC ({}): {e}", item.case_id))?;

    if spec.total_collateral_sats() != stmt.funded_sats {
        return Err(format!(
            "PAYOUT_LEDGER_FUNDED_MISMATCH ({}): spec total_collateral_sats={} != stmt funded_sats={}",
            item.case_id,
            spec.total_collateral_sats(),
            stmt.funded_sats
        ));
    }

    let alloc = compute_net_payout_allocation(
        &spec,
        stmt.settlement_price_usd,
        stmt.fee_sats,
        stmt.anchor_sats,
    )
    .map_err(|e| format!("PAYOUT_LEDGER_ALLOC_FAILED ({}): {e}", item.case_id))?;

    if alloc.gross_split.protocol_fee_sats != 0 {
        return Err(format!(
            "PAYOUT_LEDGER_PROTOCOL_FEE_NONZERO ({}): expected 0, got {}",
            item.case_id, alloc.gross_split.protocol_fee_sats
        ));
    }
    if alloc.gross_split.total_sats() != stmt.funded_sats {
        return Err(format!(
            "PAYOUT_LEDGER_GROSS_CONSERVATION_VIOLATION ({}): gross total={} != funded_sats={}",
            item.case_id,
            alloc.gross_split.total_sats(),
            stmt.funded_sats
        ));
    }

    if stmt.long_payout_sats != alloc.gross_split.long_sats
        || stmt.short_payout_sats != alloc.gross_split.short_sats
    {
        return Err(format!(
            "PAYOUT_LEDGER_GROSS_PAYOUT_MISMATCH ({}): expected ({}, {}), got ({}, {})",
            item.case_id,
            alloc.gross_split.long_sats,
            alloc.gross_split.short_sats,
            stmt.long_payout_sats,
            stmt.short_payout_sats
        ));
    }

    if stmt.long_net_sats != alloc.long_net_sats || stmt.short_net_sats != alloc.short_net_sats {
        return Err(format!(
            "PAYOUT_LEDGER_NET_PAYOUT_MISMATCH ({}): expected ({}, {}), got ({}, {})",
            item.case_id,
            alloc.long_net_sats,
            alloc.short_net_sats,
            stmt.long_net_sats,
            stmt.short_net_sats
        ));
    }

    let conservation_delta = (stmt.long_net_sats as i128)
        + (stmt.short_net_sats as i128)
        + (stmt.anchor_sats as i128)
        + (stmt.fee_sats as i128)
        - (stmt.funded_sats as i128);
    if conservation_delta != 0 {
        return Err(format!(
            "PAYOUT_LEDGER_CONSERVATION_VIOLATION ({}): conservation_delta_sats={conservation_delta} != 0",
            item.case_id
        ));
    }

    Ok(ChannelPayoutEntry {
        channel_key: channel_key_for_item(item),
        case_id: item.case_id.clone(),
        topology,
        seq_num: stmt.new_seq,
        funded_sats: stmt.funded_sats,
        long_margin_sats: stmt.long_margin_sats,
        short_margin_sats: stmt.short_margin_sats,
        settlement_price_usd: stmt.settlement_price_usd,
        exact_gross_long_sats: alloc.gross_split.long_sats,
        exact_gross_short_sats: alloc.gross_split.short_sats,
        long_net_sats: stmt.long_net_sats,
        short_net_sats: stmt.short_net_sats,
        anchor_sats: stmt.anchor_sats,
        fee_sats: stmt.fee_sats,
        conservation_delta_sats: conservation_delta as i64,
        protocol_fee_sats: alloc.gross_split.protocol_fee_sats,
        state_root_hex: hex::encode(stmt.new_state_root),
        nullifier_root_hex: hex::encode(stmt.new_nullifier_root),
        batch_id: batch_id.to_owned(),
        l1_anchor_txid,
        lifecycle_phase: phase,
    })
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Builds a canonical `PayoutAccountingLedger` with a deterministic SHA-256 `ledger_digest_sha256`
/// computed over canonically sorted immutable settlement accounting fields (no wall-clock
/// timestamps), guaranteeing bit-exact digest equality across independent replay audits.
pub fn build_payout_ledger(entries: &[ChannelPayoutEntry]) -> PayoutAccountingLedger {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        (
            a.batch_id.as_str(),
            a.channel_key.as_str(),
            a.seq_num,
            a.case_id.as_str(),
            a.state_root_hex.as_str(),
            a.nullifier_root_hex.as_str(),
        )
            .cmp(&(
                b.batch_id.as_str(),
                b.channel_key.as_str(),
                b.seq_num,
                b.case_id.as_str(),
                b.state_root_hex.as_str(),
                b.nullifier_root_hex.as_str(),
            ))
    });

    let mut total_funded_sats: u64 = 0;
    let mut total_long_net_sats: u64 = 0;
    let mut total_short_net_sats: u64 = 0;
    let mut total_anchor_sats: u64 = 0;
    let mut total_fee_sats: u64 = 0;
    let mut max_abs_conservation_delta_sats: i128 = 0;
    let mut all_protocol_fees_zero = true;

    let mut hasher = Sha256::new();
    hasher.update(PAYOUT_LEDGER_DIGEST_DOMAIN);
    hasher.update((sorted.len() as u64).to_le_bytes());

    for e in &sorted {
        total_funded_sats = total_funded_sats.saturating_add(e.funded_sats);
        total_long_net_sats = total_long_net_sats.saturating_add(e.long_net_sats);
        total_short_net_sats = total_short_net_sats.saturating_add(e.short_net_sats);
        total_anchor_sats = total_anchor_sats.saturating_add(e.anchor_sats);
        total_fee_sats = total_fee_sats.saturating_add(e.fee_sats);

        let recomputed_delta = (e.long_net_sats as i128)
            + (e.short_net_sats as i128)
            + (e.anchor_sats as i128)
            + (e.fee_sats as i128)
            - (e.funded_sats as i128);
        let abs_delta = (e.conservation_delta_sats as i128)
            .abs()
            .max(recomputed_delta.abs());
        if abs_delta > max_abs_conservation_delta_sats {
            max_abs_conservation_delta_sats = abs_delta;
        }
        if e.protocol_fee_sats != 0 {
            all_protocol_fees_zero = false;
        }

        update_len_prefixed(&mut hasher, e.channel_key.as_bytes());
        update_len_prefixed(&mut hasher, e.case_id.as_bytes());
        update_len_prefixed(&mut hasher, e.topology.as_str().as_bytes());
        hasher.update(e.seq_num.to_le_bytes());
        hasher.update(e.funded_sats.to_le_bytes());
        hasher.update(e.long_margin_sats.to_le_bytes());
        hasher.update(e.short_margin_sats.to_le_bytes());
        hasher.update(e.settlement_price_usd.to_le_bytes());
        hasher.update(e.exact_gross_long_sats.to_le_bytes());
        hasher.update(e.exact_gross_short_sats.to_le_bytes());
        hasher.update(e.long_net_sats.to_le_bytes());
        hasher.update(e.short_net_sats.to_le_bytes());
        hasher.update(e.anchor_sats.to_le_bytes());
        hasher.update(e.fee_sats.to_le_bytes());
        hasher.update(e.conservation_delta_sats.to_le_bytes());
        hasher.update(e.protocol_fee_sats.to_le_bytes());
        update_len_prefixed(&mut hasher, e.state_root_hex.as_bytes());
        update_len_prefixed(&mut hasher, e.nullifier_root_hex.as_bytes());
        update_len_prefixed(&mut hasher, e.batch_id.as_bytes());
        match e.l1_anchor_txid.as_deref() {
            Some(txid) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, txid.as_bytes());
            }
            None => {
                hasher.update([0u8]);
            }
        }
    }

    let aggregate_delta = (total_long_net_sats as i128)
        + (total_short_net_sats as i128)
        + (total_anchor_sats as i128)
        + (total_fee_sats as i128)
        - (total_funded_sats as i128);
    max_abs_conservation_delta_sats = max_abs_conservation_delta_sats.max(aggregate_delta.abs());
    let conservation_exact = max_abs_conservation_delta_sats == 0 && all_protocol_fees_zero;
    let ledger_digest_sha256 = hex::encode(hasher.finalize());

    PayoutAccountingLedger {
        schema: PAYOUT_LEDGER_SCHEMA.to_owned(),
        entries_count: sorted.len(),
        total_funded_sats,
        total_long_net_sats,
        total_short_net_sats,
        total_anchor_sats,
        total_fee_sats,
        max_abs_conservation_delta_sats: max_abs_conservation_delta_sats.min(i64::MAX as i128) as i64,
        conservation_exact,
        ledger_digest_sha256,
        entries: sorted,
    }
}

/// Independently reads all committed `receipts/*.json` under `data_dir`, sorts them by
/// `batch_id`, re-executes `verify_and_record_settlement_entry` on every active item in every
/// receipt's `bundle`, and returns the independently recomputed `PayoutAccountingLedger`.
pub fn recompute_ledger_from_receipts(data_dir: &Path) -> Result<PayoutAccountingLedger, String> {
    let receipts_dir = data_dir.join("receipts");
    if !receipts_dir.exists() {
        return Err(format!(
            "PAYOUT_LEDGER_MISSING_RECEIPTS_DIR: {}",
            receipts_dir.display()
        ));
    }

    let mut receipt_paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(&receipts_dir)
        .map_err(|e| format!("read receipts dir {}: {e}", receipts_dir.display()))?
    {
        let entry = entry_res.map_err(|e| format!("read receipts dir entry: {e}"))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
            receipt_paths.push(path);
        }
    }
    receipt_paths.sort();

    type ParsedReceipt = (
        String,
        WhirBatch01BundleV1,
        Option<String>,
        BTreeMap<(String, u64, String), ChannelLifecyclePhase>,
    );

    let mut parsed_receipts: Vec<ParsedReceipt> = Vec::with_capacity(receipt_paths.len());
    for path in receipt_paths {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("PAYOUT_LEDGER_READ_RECEIPT ({}): {e}", path.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("PAYOUT_LEDGER_PARSE_RECEIPT ({}): {e}", path.display()))?;

        let bundle_val = val
            .get("bundle")
            .cloned()
            .ok_or_else(|| format!("PAYOUT_LEDGER_MISSING_BUNDLE: {}", path.display()))?;
        let bundle: WhirBatch01BundleV1 = serde_json::from_value(bundle_val)
            .map_err(|e| format!("PAYOUT_LEDGER_PARSE_BUNDLE ({}): {e}", path.display()))?;

        if let Some(meta_bid) = val
            .get("meta")
            .and_then(|m| m.get("batch_id"))
            .and_then(Value::as_str)
            && meta_bid != bundle.batch_id
        {
            return Err(format!(
                "PAYOUT_LEDGER_BATCH_ID_MISMATCH ({}): meta.batch_id='{}' != bundle.batch_id='{}'",
                path.display(),
                meta_bid,
                bundle.batch_id
            ));
        }

        if bundle.active_items.len() != bundle.active_count {
            return Err(format!(
                "PAYOUT_LEDGER_ACTIVE_COUNT_MISMATCH ({}): active_items.len()={} != active_count={}",
                bundle.batch_id,
                bundle.active_items.len(),
                bundle.active_count
            ));
        }

        let l1_anchor_txid = val
            .get("meta")
            .and_then(|m| m.get("l1_anchor_txid"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| bundle.l1_batch_anchor_txid.clone());

        let mut recorded_phases: BTreeMap<(String, u64, String), ChannelLifecyclePhase> =
            BTreeMap::new();
        if let Some(entries_val) = val.get("payout_entries")
            && let Ok(parsed_entries) =
                serde_json::from_value::<Vec<ChannelPayoutEntry>>(entries_val.clone())
        {
            for entry in parsed_entries {
                recorded_phases.insert(
                    (entry.channel_key, entry.seq_num, entry.case_id),
                    entry.lifecycle_phase,
                );
            }
        }

        let batch_id = bundle.batch_id.clone();
        parsed_receipts.push((batch_id, bundle, l1_anchor_txid, recorded_phases));
    }

    parsed_receipts.sort_by(|a, b| a.0.cmp(&b.0));
    for window in parsed_receipts.windows(2) {
        if window[0].0 == window[1].0 {
            return Err(format!(
                "PAYOUT_LEDGER_DUPLICATE_BATCH_ID: {}",
                window[0].0
            ));
        }
    }

    let mut recomputed_entries = Vec::new();
    for (batch_id, bundle, l1_anchor_txid, recorded_phases) in parsed_receipts {
        let default_phase = if l1_anchor_txid.is_some() {
            ChannelLifecyclePhase::BatchAnchored
        } else if bundle.topology == BatchTopology::SequentialSingleChannel {
            ChannelLifecyclePhase::ActiveSequential
        } else {
            ChannelLifecyclePhase::BatchAnchored
        };

        for item in &bundle.active_items {
            let ckey = channel_key_for_item(item);
            let phase = recorded_phases
                .get(&(ckey, item.statement.new_seq, item.case_id.clone()))
                .copied()
                .unwrap_or(default_phase);
            let entry = verify_and_record_settlement_entry(
                item,
                bundle.topology,
                &batch_id,
                l1_anchor_txid.clone(),
                phase,
            )?;
            recomputed_entries.push(entry);
        }
    }

    Ok(build_payout_ledger(&recomputed_entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(batch_id: &str, seq_num: u64, case_id: &str) -> ChannelPayoutEntry {
        ChannelPayoutEntry {
            channel_key: "aa".repeat(32) + ":0",
            case_id: case_id.to_owned(),
            topology: BatchTopology::SequentialSingleChannel,
            seq_num,
            funded_sats: 200_000,
            long_margin_sats: 100_000,
            short_margin_sats: 100_000,
            settlement_price_usd: 100_000,
            exact_gross_long_sats: 100_000,
            exact_gross_short_sats: 100_000,
            long_net_sats: 99_085,
            short_net_sats: 99_085,
            anchor_sats: 330,
            fee_sats: 1_500,
            conservation_delta_sats: 0,
            protocol_fee_sats: 0,
            state_root_hex: format!("{:064x}", seq_num),
            nullifier_root_hex: format!("{:064x}", seq_num + 100),
            batch_id: batch_id.to_owned(),
            l1_anchor_txid: Some("bb".repeat(32)),
            lifecycle_phase: ChannelLifecyclePhase::BatchAnchored,
        }
    }

    #[test]
    fn test_build_payout_ledger_is_order_independent_and_detects_delta() {
        let e1 = sample_entry("batch_00001", 1, "case_1");
        let e2 = sample_entry("batch_00002", 2, "case_2");

        let l_fwd = build_payout_ledger(&[e1.clone(), e2.clone()]);
        let mut e2_settled = e2.clone();
        e2_settled.lifecycle_phase = ChannelLifecyclePhase::FinalSettled;
        let l_rev = build_payout_ledger(&[e2_settled, e1.clone()]);

        assert_eq!(l_fwd.schema, PAYOUT_LEDGER_SCHEMA);
        assert_eq!(l_fwd.entries_count, 2);
        assert_eq!(l_fwd.total_funded_sats, 400_000);
        assert_eq!(l_fwd.max_abs_conservation_delta_sats, 0);
        assert!(l_fwd.conservation_exact);
        assert_eq!(l_fwd.ledger_digest_sha256, l_rev.ledger_digest_sha256);

        let mut tampered = e1;
        tampered.long_net_sats += 1;
        let l_bad = build_payout_ledger(&[tampered]);
        assert!(!l_bad.conservation_exact);
        assert_eq!(l_bad.max_abs_conservation_delta_sats, 1);
    }
}
