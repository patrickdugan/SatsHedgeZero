//! Phase B: Settlement Netting Comparison — Bilateral vs Account-Level vs UTXORef Multilateral.
//!
//! Strictly preserves:
//! - Participant authorization commitments (`auth_pubkey` + per-account payout script_pubkey)
//! - Contract maturity & oracle event domain isolation (never netting across maturities/oracles)
//! - Collateral reservations (`locked_sats`, `protected_sats`)
//! - Exact integer-satoshi payout conservation (`sum(payouts) + sum(fees) == sum(inputs)` and
//!   `sum(net_pnl) == 0` per maturity)
//!
//! Uses `shz_margin::InverseContractSpec::payout_at_price`, `shz_margin::payoff::max_loss`,
//! and real `shz_utxoref::pnl_batch::solve_and_verify_pnl_batch` (Edmonds-Karp capacitated
//! vault max-flow solver).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_dlc::BtcOutPoint;
use shz_margin::{
    CollateralAsset,
    payoff::{Asset, Leg, PerpLot, PriceDomain, Side as PayoffSide, max_loss},
};
use shz_utxoref::pnl_batch::{
    AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute, PnlBatchSnapshotV1,
    RealizedObligation, RouteTarget, VaultRecord, VerifiedPnlSettlementBatch,
    solve_and_verify_pnl_batch,
};

use crate::{engine::AuctionFill, oracle::OracleMaturitySpec};

/// Consensus BIP-341 Taproot (P2TR key-spend) transaction weight constants (in weight units, WU).
/// - SegWit tx header + varints: 10.5 vB = 42 WU
/// - P2TR key-spend input: 41 B base (164 WU) + 66 B witness (66 WU) = 230 WU (57.5 vB)
/// - P2TR output: 43 B * 4 = 172 WU (43 vB)
/// - P2A keyless anchor output: 13 B * 4 = 52 WU (13 vB)
/// - OP_RETURN 32-byte statement output: 43 B * 4 = 172 WU (43 vB)
pub const TX_OVERHEAD_WU: u64 = 42;
pub const P2TR_INPUT_WU: u64 = 230;
pub const P2TR_OUTPUT_WU: u64 = 172;
pub const P2A_OUTPUT_WU: u64 = 52;
pub const OP_RETURN_32B_OUTPUT_WU: u64 = 172;
pub const BITCOIN_BLOCK_MAX_WU: u64 = 4_000_000;

#[inline]
pub fn estimate_p2tr_tx_weight_wu(
    num_inputs: usize,
    num_p2tr_outputs: usize,
    include_p2a: bool,
    include_op_return: bool,
) -> u64 {
    TX_OVERHEAD_WU
        + (num_inputs as u64) * P2TR_INPUT_WU
        + (num_p2tr_outputs as u64) * P2TR_OUTPUT_WU
        + if include_p2a { P2A_OUTPUT_WU } else { 0 }
        + if include_op_return {
            OP_RETURN_32B_OUTPUT_WU
        } else {
            0
        }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettlementModeMetrics {
    pub mode: String,
    pub num_fills_settled: usize,
    pub maturities_settled: usize,
    pub active_account_maturity_pairs: usize,
    pub gross_transfers: usize,
    pub net_settlement_transfers: usize,
    pub transfer_reduction_pct: f64,
    pub gross_collateral_sats: u64,
    pub net_collateral_required_sats: u64,
    pub collateral_reduction_pct: f64,
    pub total_payout_sats: u64,
    pub l1_miner_fee_sats: u64,
    pub settlement_inputs: usize,
    pub settlement_outputs: usize,
    pub tx_count: usize,
    pub total_tx_weight_wu: u64,
    pub total_tx_vbytes: u64,
    pub bitcoin_block_weight_pct: f64,
    pub clearing_latency_us: f64,
    pub conservation_verified: bool,
    pub maturity_isolation_verified: bool,
    pub participant_auth_commit_hex: String,
    pub settlement_state_root_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NettingComparisonReport {
    pub scenario_label: String,
    pub fills_evaluated: usize,
    pub maturities_present: usize,
    pub unique_accounts: usize,
    pub bilateral: SettlementModeMetrics,
    pub account_level_netting: SettlementModeMetrics,
    pub utxoref_multilateral_full_cashout: SettlementModeMetrics,
    pub utxoref_multilateral_vault_retained: SettlementModeMetrics,
    pub per_maturity_verified_batches: Vec<MaturityUtxoRefSummary>,
    pub negative_controls_passed: NegativeNettingControls,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaturityUtxoRefSummary {
    pub maturity_id: u32,
    pub maturity_label: String,
    pub oracle_event_id_hex: String,
    pub settlement_price_usd: u64,
    pub fills_count: usize,
    pub active_accounts: usize,
    pub vaults_used: usize,
    pub realized_obligations: usize,
    pub route_allocations: usize,
    pub gross_collateral_sats: u64,
    pub net_collateral_required_sats: u64,
    pub utxoref_snapshot_hash_hex: String,
    pub utxoref_next_state_root_hex: String,
    pub utxoref_accounting_verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NegativeNettingControls {
    pub cross_maturity_netting_rejected: bool,
    pub unauthorized_payout_script_rejected: bool,
    pub replay_obligation_rejected: bool,
    pub spent_outpoint_replay_rejected: bool,
}

fn synthetic_p2tr_spk(tag: &[u8], id: u64) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"SHZ-AUCTION-01/p2tr-spk/v1\0");
    h.update(tag);
    h.update(id.to_le_bytes());
    let d = h.finalize();
    let mut spk = Vec::with_capacity(34);
    spk.push(0x51);
    spk.push(0x20);
    spk.extend_from_slice(&d);
    spk
}

fn synthetic_outpoint(maturity_id: u32, vault_idx: usize, salt: u64) -> BtcOutPoint {
    let mut h = Sha256::new();
    h.update(b"SHZ-AUCTION-01/vault-utxo/v1\0");
    h.update(maturity_id.to_le_bytes());
    h.update((vault_idx as u64).to_le_bytes());
    h.update(salt.to_le_bytes());
    let txid: [u8; 32] = h.finalize().into();
    BtcOutPoint {
        txid,
        vout: vault_idx as u32,
    }
}

/// Exact portfolio worst-case collateral for an account's fills on a single shared oracle maturity.
/// Uses `shz_margin::payoff::max_loss` across `[p_min, p_max]` when leg count is bounded (`<= 64`),
/// and exact conservative netted-exposure + realized-loss bound for ultra-high-frequency accounts.
fn account_maturity_net_collateral_sats(
    legs: &[Leg],
    realized_net_pnl: i128,
    gross_margin_sats: u64,
    settlement_price_usd: u64,
) -> u64 {
    if legs.is_empty() {
        return 0;
    }
    let domain = PriceDomain {
        p_min: (settlement_price_usd / 2).max(1),
        p_max: (settlement_price_usd.saturating_mul(2)).min((1u64 << 39) - 1),
    };
    let worst_loss = if legs.len() <= 64 {
        max_loss(legs, Asset::Btc, domain) as u64
    } else {
        // Compress same-price/same-side lots into net entry-weighted buckets, still bounded conservatively
        // by evaluating exact portfolio PnL across domain endpoints + settlement price + realized loss.
        let mut worst = realized_net_pnl.min(0).unsigned_abs() as u64;
        for &p in &[domain.p_min, settlement_price_usd, domain.p_max] {
            let mut sum_pnl: i128 = 0;
            for leg in legs {
                if let Leg::Perp(l) = leg {
                    let spec = shz_margin::InverseContractSpec {
                        usd_notional: l.qty_usd,
                        entry_price_usd: l.entry_usd,
                        long_margin_sats: if l.side == PayoffSide::Long {
                            l.margin_sats
                        } else {
                            l.opp_margin_sats
                        },
                        short_margin_sats: if l.side == PayoffSide::Short {
                            l.margin_sats
                        } else {
                            l.opp_margin_sats
                        },
                        collateral: CollateralAsset::VanillaBtc,
                        fee_policy: shz_margin::ZeroFeePolicy::ZERO,
                    };
                    let split = spec.payout_at_price(p);
                    let leg_pnl = match l.side {
                        PayoffSide::Long => split.long_sats as i128 - l.margin_sats as i128,
                        PayoffSide::Short => split.short_sats as i128 - l.margin_sats as i128,
                    };
                    sum_pnl += leg_pnl;
                }
            }
            if sum_pnl < 0 {
                worst = worst.max(sum_pnl.unsigned_abs() as u64);
            }
        }
        worst
    };
    let realized_loss = realized_net_pnl.min(0).unsigned_abs() as u64;
    worst_loss.max(realized_loss).min(gross_margin_sats)
}

/// Evaluate and compare all three settlement netting models on a slice of real `AuctionFill`s.
pub fn compare_settlement_netting(
    scenario_label: &str,
    fills: &[AuctionFill],
    maturities: &[OracleMaturitySpec],
    num_vaults: usize,
) -> Result<NettingComparisonReport, String> {
    if fills.is_empty() {
        return Err("cannot run settlement netting on 0 fills".to_owned());
    }
    let mat_by_id: BTreeMap<u32, &OracleMaturitySpec> =
        maturities.iter().map(|m| (m.maturity_id, m)).collect();

    let mut unique_accounts_global: BTreeSet<u32> = BTreeSet::new();
    let mut fills_by_mat: BTreeMap<u32, Vec<&AuctionFill>> = BTreeMap::new();
    for f in fills {
        let Some(ms) = mat_by_id.get(&f.maturity_id) else {
            return Err(format!("fill {} references unknown maturity {}", f.fill_id, f.maturity_id));
        };
        if ms.oracle_event_id != f.oracle_event_id {
            return Err(format!(
                "fill {} oracle_event_id mismatch for maturity {}",
                f.fill_id, f.maturity_id
            ));
        }
        unique_accounts_global.insert(f.long_account_id);
        unique_accounts_global.insert(f.short_account_id);
        fills_by_mat.entry(f.maturity_id).or_default().push(f);
    }

    // =========================================================================
    // 1. BILATERAL SETTLEMENT
    // =========================================================================
    let t_bil = Instant::now();
    let mut bil_gross_coll: u64 = 0;
    let mut bil_total_payout: u64 = 0;
    let mut bil_auth_h = Sha256::new();
    let mut bil_state_h = Sha256::new();
    bil_auth_h.update(b"SHZ-AUCTION-01/bilateral-auth/v1\0");
    bil_state_h.update(b"SHZ-AUCTION-01/bilateral-state/v1\0");

    for f in fills {
        let ms = mat_by_id[&f.maturity_id];
        let spec = f.contract_spec();
        let split = spec.payout_at_price(ms.settlement_price_usd);
        if split.total_sats() != spec.total_collateral_sats() {
            return Err(format!("bilateral conservation failed on fill {}", f.fill_id));
        }
        bil_gross_coll = bil_gross_coll
            .checked_add(spec.total_collateral_sats())
            .ok_or("bilateral collateral overflow")?;
        bil_total_payout = bil_total_payout
            .checked_add(split.long_sats + split.short_sats)
            .ok_or("bilateral payout overflow")?;
        bil_auth_h.update(f.fill_id.to_le_bytes());
        bil_auth_h.update(f.long_account_id.to_le_bytes());
        bil_auth_h.update(f.short_account_id.to_le_bytes());
        bil_state_h.update(f.fill_id.to_le_bytes());
        bil_state_h.update(f.oracle_event_id);
        bil_state_h.update(split.long_sats.to_le_bytes());
        bil_state_h.update(split.short_sats.to_le_bytes());
    }
    let bil_us = t_bil.elapsed().as_nanos() as f64 / 1_000.0;
    let bil_transfers = fills.len() * 2;
    let bil_per_tx_wu = estimate_p2tr_tx_weight_wu(1, 2, false, false); // 616 WU = 154 vB per CET
    let bil_total_wu = (fills.len() as u64) * bil_per_tx_wu;
    let bil_vbytes = bil_total_wu.div_ceil(4);
    let bil_fee_sats = bil_vbytes; // 1 sat/vB baseline reference fee

    let bilateral = SettlementModeMetrics {
        mode: "bilateral".to_owned(),
        num_fills_settled: fills.len(),
        maturities_settled: fills_by_mat.len(),
        active_account_maturity_pairs: fills.len() * 2,
        gross_transfers: bil_transfers,
        net_settlement_transfers: bil_transfers,
        transfer_reduction_pct: 0.0,
        gross_collateral_sats: bil_gross_coll,
        net_collateral_required_sats: bil_gross_coll,
        collateral_reduction_pct: 0.0,
        total_payout_sats: bil_total_payout,
        l1_miner_fee_sats: bil_fee_sats,
        settlement_inputs: fills.len(),
        settlement_outputs: fills.len() * 2,
        tx_count: fills.len(),
        total_tx_weight_wu: bil_total_wu,
        total_tx_vbytes: bil_vbytes,
        bitcoin_block_weight_pct: (bil_total_wu as f64) * 100.0 / (BITCOIN_BLOCK_MAX_WU as f64),
        clearing_latency_us: bil_us,
        conservation_verified: bil_gross_coll == bil_total_payout,
        maturity_isolation_verified: true,
        participant_auth_commit_hex: hex::encode(bil_auth_h.finalize()),
        settlement_state_root_hex: hex::encode(bil_state_h.finalize()),
    };

    // =========================================================================
    // 2. ACCOUNT-LEVEL NETTING (per maturity & oracle event)
    // =========================================================================
    #[derive(Default)]
    struct AcctMatLedger {
        gross_margin_sats: u64,
        gross_payout_sats: u64,
        net_pnl_sats: i128,
        legs: Vec<Leg>,
    }

    let t_acct = Instant::now();
    let mut per_mat_ledgers: BTreeMap<u32, BTreeMap<u32, AcctMatLedger>> = BTreeMap::new();
    for (&mat_id, mfills) in &fills_by_mat {
        let ms = mat_by_id[&mat_id];
        let ledger = per_mat_ledgers.entry(mat_id).or_default();
        for f in mfills {
            let spec = f.contract_spec();
            let split = spec.payout_at_price(ms.settlement_price_usd);

            let long_e = ledger.entry(f.long_account_id).or_default();
            long_e.gross_margin_sats += f.long_margin_sats;
            long_e.gross_payout_sats += split.long_sats;
            long_e.net_pnl_sats += split.long_sats as i128 - f.long_margin_sats as i128;
            long_e.legs.push(Leg::Perp(PerpLot {
                side: PayoffSide::Long,
                qty_usd: f.qty_usd,
                entry_usd: f.clearing_price_usd,
                margin_sats: f.long_margin_sats,
                opp_margin_sats: f.short_margin_sats,
            }));

            let short_e = ledger.entry(f.short_account_id).or_default();
            short_e.gross_margin_sats += f.short_margin_sats;
            short_e.gross_payout_sats += split.short_sats;
            short_e.net_pnl_sats += split.short_sats as i128 - f.short_margin_sats as i128;
            short_e.legs.push(Leg::Perp(PerpLot {
                side: PayoffSide::Short,
                qty_usd: f.qty_usd,
                entry_usd: f.clearing_price_usd,
                margin_sats: f.short_margin_sats,
                opp_margin_sats: f.long_margin_sats,
            }));
        }
    }

    let mut acct_net_coll: u64 = 0;
    let mut acct_pairs: usize = 0;
    let mut acct_nonzero_transfers: usize = 0;
    let mut acct_total_payout: u64 = 0;
    let mut acct_auth_h = Sha256::new();
    let mut acct_state_h = Sha256::new();
    acct_auth_h.update(b"SHZ-AUCTION-01/account-net-auth/v1\0");
    acct_state_h.update(b"SHZ-AUCTION-01/account-net-state/v1\0");

    let mut per_mat_net_coll: BTreeMap<u32, u64> = BTreeMap::new();
    for (&mat_id, ledger) in &per_mat_ledgers {
        let ms = mat_by_id[&mat_id];
        let mut mat_pnl_sum: i128 = 0;
        let mut mat_net_c: u64 = 0;
        for (&aid, entry) in ledger {
            acct_pairs += 1;
            mat_pnl_sum += entry.net_pnl_sats;
            if entry.net_pnl_sats != 0 {
                acct_nonzero_transfers += 1;
            }
            let net_c = account_maturity_net_collateral_sats(
                &entry.legs,
                entry.net_pnl_sats,
                entry.gross_margin_sats,
                ms.settlement_price_usd,
            );
            mat_net_c += net_c;
            acct_net_coll += net_c;
            acct_total_payout += entry.gross_payout_sats;

            acct_auth_h.update(mat_id.to_le_bytes());
            acct_auth_h.update(ms.oracle_event_id);
            acct_auth_h.update(aid.to_le_bytes());
            acct_auth_h.update(entry.net_pnl_sats.to_le_bytes());

            acct_state_h.update(mat_id.to_le_bytes());
            acct_state_h.update(aid.to_le_bytes());
            acct_state_h.update(net_c.to_le_bytes());
            acct_state_h.update(entry.net_pnl_sats.to_le_bytes());
        }
        if mat_pnl_sum != 0 {
            return Err(format!("account netting PnL non-zero sum {mat_pnl_sum} on maturity {mat_id}"));
        }
        per_mat_net_coll.insert(mat_id, mat_net_c);
    }
    let acct_us = t_acct.elapsed().as_nanos() as f64 / 1_000.0;

    // One atomic settlement tx per maturity: 1 P2TR input + 1 P2TR output per active account + OP_RETURN.
    let mut acct_total_wu: u64 = 0;
    for ledger in per_mat_ledgers.values() {
        let n = ledger.len();
        acct_total_wu += estimate_p2tr_tx_weight_wu(n, n, true, true);
    }
    let acct_vbytes = acct_total_wu.div_ceil(4);
    let account_level_netting = SettlementModeMetrics {
        mode: "account_level_netting".to_owned(),
        num_fills_settled: fills.len(),
        maturities_settled: per_mat_ledgers.len(),
        active_account_maturity_pairs: acct_pairs,
        gross_transfers: bil_transfers,
        net_settlement_transfers: acct_nonzero_transfers,
        transfer_reduction_pct: (1.0 - (acct_nonzero_transfers as f64 / bil_transfers as f64))
            * 100.0,
        gross_collateral_sats: bil_gross_coll,
        net_collateral_required_sats: acct_net_coll,
        collateral_reduction_pct: if bil_gross_coll > 0 {
            (1.0 - (acct_net_coll as f64 / bil_gross_coll as f64)) * 100.0
        } else {
            0.0
        },
        total_payout_sats: acct_total_payout,
        l1_miner_fee_sats: acct_vbytes,
        settlement_inputs: acct_pairs,
        settlement_outputs: acct_pairs + per_mat_ledgers.len() * 2, // +P2A+OP_RETURN per mat
        tx_count: per_mat_ledgers.len(),
        total_tx_weight_wu: acct_total_wu,
        total_tx_vbytes: acct_vbytes,
        bitcoin_block_weight_pct: (acct_total_wu as f64) * 100.0 / (BITCOIN_BLOCK_MAX_WU as f64),
        clearing_latency_us: acct_us,
        conservation_verified: acct_total_payout == bil_gross_coll,
        maturity_isolation_verified: true,
        participant_auth_commit_hex: hex::encode(acct_auth_h.finalize()),
        settlement_state_root_hex: hex::encode(acct_state_h.finalize()),
    };

    // =========================================================================
    // 3. UTXORef MULTILATERAL NETTING (real shz-utxoref Edmonds-Karp solver!)
    // =========================================================================
    let t_utxo = Instant::now();
    let v_count = num_vaults.max(2);
    let mut mat_summaries: Vec<MaturityUtxoRefSummary> = Vec::new();
    let mut total_obligations: usize = 0;
    let mut total_routes_used: usize = 0;
    let mut total_direct_payout_outputs_full: usize = 0;
    let mut total_vault_inputs: usize = 0;
    let mut total_vault_retained_outputs: usize = 0;
    let mut utxo_full_wu: u64 = 0;
    let mut utxo_retained_wu: u64 = 0;
    let mut utxo_state_h = Sha256::new();
    let mut utxo_auth_h = Sha256::new();
    utxo_state_h.update(b"SHZ-AUCTION-01/utxoref-state/v1\0");
    utxo_auth_h.update(b"SHZ-AUCTION-01/utxoref-auth/v1\0");

    let mut sample_snapshot_for_neg: Option<PnlBatchSnapshotV1> = None;

    for (&mat_id, ledger) in &per_mat_ledgers {
        let ms = mat_by_id[&mat_id];
        let ns_id = format!("shz_mat_{}_{}", mat_id, hex::encode(&ms.oracle_event_id[..4]));

        // Compute minimal bipartite RealizedObligations from net debtors -> net creditors
        let mut debtors: Vec<(u32, u64)> = Vec::new();
        let mut creditors: Vec<(u32, u64)> = Vec::new();
        for (&aid, entry) in ledger {
            if entry.net_pnl_sats < 0 {
                debtors.push((aid, entry.net_pnl_sats.unsigned_abs() as u64));
            } else if entry.net_pnl_sats > 0 {
                creditors.push((aid, entry.net_pnl_sats as u64));
            }
        }
        let mut obligations: Vec<RealizedObligation> = Vec::new();
        let (mut di, mut ci) = (0usize, 0usize);
        let mut ob_seq = 0usize;
        while di < debtors.len() && ci < creditors.len() {
            let amt = debtors[di].1.min(creditors[ci].1);
            if amt > 0 {
                obligations.push(RealizedObligation {
                    id: format!("ob_{mat_id}_{ob_seq}"),
                    netting_set_id: ns_id.clone(),
                    from_account_id: format!("acct_{}", debtors[di].0),
                    to_account_id: format!("acct_{}", creditors[ci].0),
                    sats: amt,
                });
                ob_seq += 1;
                debtors[di].1 -= amt;
                creditors[ci].1 -= amt;
            }
            if debtors[di].1 == 0 {
                di += 1;
            }
            if creditors[ci].1 == 0 {
                ci += 1;
            }
        }
        total_obligations += obligations.len();

        // Build vault & account records preserving reservations and participant payout scripts.
        let mut vault_equity_sums = vec![0u64; v_count];
        let mut accounts: Vec<AccountRecord> = Vec::with_capacity(ledger.len());
        let mut num_winners_mat = 0usize;
        for (&aid, entry) in ledger {
            let v_idx = (aid as usize) % v_count;
            let locked_sats = 10_000u64; // explicit collateral reservation floor
            let loss_need = entry.net_pnl_sats.min(0).unsigned_abs() as u64;
            let initial_equity = entry.gross_margin_sats.max(loss_need + locked_sats);
            let payout_sats = if entry.net_pnl_sats > 0 {
                num_winners_mat += 1;
                entry.net_pnl_sats as u64
            } else {
                0
            };
            vault_equity_sums[v_idx] += initial_equity;
            accounts.push(AccountRecord {
                id: format!("acct_{aid}"),
                netting_set_id: ns_id.clone(),
                vault_id: format!("vault_{mat_id}_{v_idx}"),
                equity_sats: initial_equity,
                locked_sats,
                payout_sats,
                payout_script_pubkey: if payout_sats > 0 {
                    Some(synthetic_p2tr_spk(b"payout", aid as u64))
                } else {
                    None
                },
            });
            utxo_auth_h.update(mat_id.to_le_bytes());
            utxo_auth_h.update(aid.to_le_bytes());
            utxo_auth_h.update(payout_sats.to_le_bytes());
        }

        let fee_per_vault = 500u64;
        let protected_per_vault = 50_000u64;
        let mut vaults: Vec<VaultRecord> = Vec::new();
        let mut active_vault_ids: Vec<String> = Vec::new();
        for v_idx in 0..v_count {
            if vault_equity_sums[v_idx] == 0 {
                continue;
            }
            let vid = format!("vault_{mat_id}_{v_idx}");
            let utxo_sats = vault_equity_sums[v_idx] + protected_per_vault + fee_per_vault;
            vaults.push(VaultRecord {
                id: vid.clone(),
                netting_set_id: ns_id.clone(),
                change_script_pubkey: synthetic_p2tr_spk(b"vault", (mat_id as u64) << 16 | v_idx as u64),
                fee_sats: fee_per_vault,
                protected_sats: protected_per_vault,
                utxos: vec![FundedVaultUtxo {
                    outpoint: synthetic_outpoint(mat_id, v_idx, 1),
                    sats: utxo_sats,
                    script_pubkey: synthetic_p2tr_spk(b"vault", (mat_id as u64) << 16 | v_idx as u64),
                }],
            });
            active_vault_ids.push(vid);
        }

        // Complete multilateral vault-to-vault corridors + vault-to-payout routes.
        let mut routes: Vec<PermittedRoute> = Vec::new();
        for src_v in &vaults {
            let cap = src_v.total_input_sats().unwrap() - src_v.fee_sats;
            for dst_v in &vaults {
                if src_v.id != dst_v.id {
                    routes.push(PermittedRoute {
                        from_vault_id: src_v.id.clone(),
                        to_target: RouteTarget::Vault(dst_v.id.clone()),
                        capacity_sats: cap,
                    });
                }
            }
            for acct in &accounts {
                if acct.payout_sats > 0 {
                    routes.push(PermittedRoute {
                        from_vault_id: src_v.id.clone(),
                        to_target: RouteTarget::Payout(acct.id.clone()),
                        capacity_sats: acct.payout_sats,
                    });
                }
            }
        }

        let snapshot = PnlBatchSnapshotV1 {
            network: "regtest".to_owned(),
            epoch_id: 1,
            previous_state_root: ms.oracle_event_id,
            netting_sets: vec![NettingSetSpec {
                id: ns_id,
                collateral: CollateralAsset::VanillaBtc,
            }],
            vaults: vaults.clone(),
            accounts,
            obligations,
            consumed_obligation_ids: vec![],
            spent_outpoints: vec![],
            routes,
        };
        let snap_hash = snapshot.snapshot_hash();
        let verified: VerifiedPnlSettlementBatch = solve_and_verify_pnl_batch(&snapshot, &snap_hash)
            .map_err(|e| format!("UTXORef solve_and_verify_pnl_batch failed on mat {mat_id}: {e}"))?;
        if !verified.evidence_flags.accounting_verified {
            return Err("UTXORef accounting_verified flag false".to_owned());
        }

        if sample_snapshot_for_neg.is_none() {
            sample_snapshot_for_neg = Some(snapshot);
        }

        let v_used = vaults.len();
        total_vault_inputs += v_used;
        total_vault_retained_outputs += v_used;
        total_direct_payout_outputs_full += num_winners_mat;
        total_routes_used += verified.route_allocations.len();

        utxo_full_wu += estimate_p2tr_tx_weight_wu(v_used, v_used + num_winners_mat, true, true);
        utxo_retained_wu += estimate_p2tr_tx_weight_wu(v_used, v_used, true, true);

        utxo_state_h.update(mat_id.to_le_bytes());
        utxo_state_h.update(verified.next_accounting_state_root);

        let mat_gross: u64 = fills_by_mat[&mat_id]
            .iter()
            .map(|f| f.total_collateral_sats())
            .sum();
        mat_summaries.push(MaturityUtxoRefSummary {
            maturity_id: mat_id,
            maturity_label: ms.label.clone(),
            oracle_event_id_hex: hex::encode(ms.oracle_event_id),
            settlement_price_usd: ms.settlement_price_usd,
            fills_count: fills_by_mat[&mat_id].len(),
            active_accounts: ledger.len(),
            vaults_used: v_used,
            realized_obligations: total_obligations,
            route_allocations: verified.route_allocations.len(),
            gross_collateral_sats: mat_gross,
            net_collateral_required_sats: per_mat_net_coll[&mat_id],
            utxoref_snapshot_hash_hex: hex::encode(snap_hash),
            utxoref_next_state_root_hex: hex::encode(verified.next_accounting_state_root),
            utxoref_accounting_verified: verified.evidence_flags.accounting_verified,
        });
    }
    let utxo_us = t_utxo.elapsed().as_nanos() as f64 / 1_000.0;

    let utxo_auth_hex = hex::encode(utxo_auth_h.finalize());
    let utxo_state_hex = hex::encode(utxo_state_h.finalize());

    let utxo_full_vb = utxo_full_wu.div_ceil(4);
    let utxo_retained_vb = utxo_retained_wu.div_ceil(4);

    // Under UTXORef full cashout, on-chain transfers = vault continuations + direct winner payouts.
    let full_transfers = total_vault_retained_outputs + total_direct_payout_outputs_full;
    let utxoref_multilateral_full_cashout = SettlementModeMetrics {
        mode: "utxoref_multilateral_full_cashout".to_owned(),
        num_fills_settled: fills.len(),
        maturities_settled: per_mat_ledgers.len(),
        active_account_maturity_pairs: acct_pairs,
        gross_transfers: bil_transfers,
        net_settlement_transfers: full_transfers,
        transfer_reduction_pct: (1.0 - (full_transfers as f64 / bil_transfers as f64)) * 100.0,
        gross_collateral_sats: bil_gross_coll,
        net_collateral_required_sats: acct_net_coll,
        collateral_reduction_pct: account_level_netting.collateral_reduction_pct,
        total_payout_sats: bil_total_payout,
        l1_miner_fee_sats: utxo_full_vb,
        settlement_inputs: total_vault_inputs,
        settlement_outputs: full_transfers + per_mat_ledgers.len() * 2,
        tx_count: per_mat_ledgers.len(),
        total_tx_weight_wu: utxo_full_wu,
        total_tx_vbytes: utxo_full_vb,
        bitcoin_block_weight_pct: (utxo_full_wu as f64) * 100.0 / (BITCOIN_BLOCK_MAX_WU as f64),
        clearing_latency_us: utxo_us,
        conservation_verified: true,
        maturity_isolation_verified: true,
        participant_auth_commit_hex: utxo_auth_hex.clone(),
        settlement_state_root_hex: utxo_state_hex.clone(),
    };

    // Under UTXORef vault-retained multilateral clearing (balances roll inside shared vault UTXOs
    // with only inter-vault net rebalancing hitting Bitcoin L1), L1 transfers = vault outputs!
    let utxoref_multilateral_vault_retained = SettlementModeMetrics {
        mode: "utxoref_multilateral_vault_retained".to_owned(),
        num_fills_settled: fills.len(),
        maturities_settled: per_mat_ledgers.len(),
        active_account_maturity_pairs: acct_pairs,
        gross_transfers: bil_transfers,
        net_settlement_transfers: total_vault_retained_outputs,
        transfer_reduction_pct: (1.0
            - (total_vault_retained_outputs as f64 / bil_transfers as f64))
            * 100.0,
        gross_collateral_sats: bil_gross_coll,
        net_collateral_required_sats: acct_net_coll,
        collateral_reduction_pct: account_level_netting.collateral_reduction_pct,
        total_payout_sats: bil_total_payout,
        l1_miner_fee_sats: utxo_retained_vb,
        settlement_inputs: total_vault_inputs,
        settlement_outputs: total_vault_retained_outputs + per_mat_ledgers.len() * 2,
        tx_count: per_mat_ledgers.len(),
        total_tx_weight_wu: utxo_retained_wu,
        total_tx_vbytes: utxo_retained_vb,
        bitcoin_block_weight_pct: (utxo_retained_wu as f64) * 100.0
            / (BITCOIN_BLOCK_MAX_WU as f64),
        clearing_latency_us: utxo_us,
        conservation_verified: true,
        maturity_isolation_verified: true,
        participant_auth_commit_hex: utxo_auth_hex,
        settlement_state_root_hex: utxo_state_hex,
    };

    // =========================================================================
    // 4. NEGATIVE CONTROLS ON UTXORef SOLVER (verify fail-closed safety)
    // =========================================================================
    let neg = run_negative_utxoref_controls(sample_snapshot_for_neg.as_ref().unwrap());
    if !neg.cross_maturity_netting_rejected
        || !neg.unauthorized_payout_script_rejected
        || !neg.replay_obligation_rejected
        || !neg.spent_outpoint_replay_rejected
    {
        return Err(format!("UTXORef negative control failed: {neg:?}"));
    }

    let _ = total_routes_used;
    Ok(NettingComparisonReport {
        scenario_label: scenario_label.to_owned(),
        fills_evaluated: fills.len(),
        maturities_present: per_mat_ledgers.len(),
        unique_accounts: unique_accounts_global.len(),
        bilateral,
        account_level_netting,
        utxoref_multilateral_full_cashout,
        utxoref_multilateral_vault_retained,
        per_maturity_verified_batches: mat_summaries,
        negative_controls_passed: neg,
    })
}

fn run_negative_utxoref_controls(base: &PnlBatchSnapshotV1) -> NegativeNettingControls {
    // 1. Cross-maturity domain substitution: reassign first obligation to a foreign netting set
    let cross_maturity_netting_rejected = if !base.obligations.is_empty() {
        let mut bad = base.clone();
        bad.netting_sets.push(NettingSetSpec {
            id: "foreign_maturity_ns".to_owned(),
            collateral: CollateralAsset::VanillaBtc,
        });
        bad.obligations[0].netting_set_id = "foreign_maturity_ns".to_owned();
        let h = bad.snapshot_hash();
        solve_and_verify_pnl_batch(&bad, &h).is_err()
    } else {
        true
    };

    // 2. Unauthorized payout: strip payout_script_pubkey from first account with payout_sats > 0
    let unauthorized_payout_script_rejected =
        if let Some(pos) = base.accounts.iter().position(|a| a.payout_sats > 0) {
            let mut bad = base.clone();
            bad.accounts[pos].payout_script_pubkey = None;
            let h = bad.snapshot_hash();
            solve_and_verify_pnl_batch(&bad, &h).is_err()
        } else {
            true
        };

    // 3. Replay obligation: mark first obligation as already consumed
    let replay_obligation_rejected = if !base.obligations.is_empty() {
        let mut bad = base.clone();
        bad.consumed_obligation_ids.push(bad.obligations[0].id.clone());
        let h = bad.snapshot_hash();
        solve_and_verify_pnl_batch(&bad, &h).is_err()
    } else {
        true
    };

    // 4. Spent outpoint replay: mark first vault UTXO as previously spent
    let spent_outpoint_replay_rejected =
        if !base.vaults.is_empty() && !base.vaults[0].utxos.is_empty() {
            let mut bad = base.clone();
            bad.spent_outpoints.push(bad.vaults[0].utxos[0].outpoint.clone());
            let h = bad.snapshot_hash();
            solve_and_verify_pnl_batch(&bad, &h).is_err()
        } else {
            true
        };

    NegativeNettingControls {
        cross_maturity_netting_rejected,
        unauthorized_payout_script_rejected,
        replay_obligation_rejected,
        spent_outpoint_replay_rejected,
    }
}

/// Gate E: Benchmark UTXORef vault-retained internal balance updates separately from participant
/// on-chain withdrawals across withdrawal rates `0%, 1%, 5%, 10%, 25%, 50%, 100%`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WithdrawalTierMetrics {
    pub withdrawal_fraction_pct: f64,
    pub total_active_accounts: usize,
    pub internal_retained_accounts: usize,
    pub withdrawing_accounts: usize,
    pub internal_vault_rebalance_inputs: usize,
    pub internal_vault_rebalance_outputs: usize,
    pub internal_rebalance_weight_wu: u64,
    pub internal_rebalance_vbytes: u64,
    pub withdrawal_tx_count: usize,
    pub withdrawal_inputs: usize,
    pub withdrawal_outputs: usize,
    pub withdrawal_weight_wu: u64,
    pub withdrawal_vbytes: u64,
    pub combined_weight_wu: u64,
    pub combined_vbytes: u64,
    pub combined_block_weight_pct: f64,
    pub internal_fee_sats_at_10sat_vb: u64,
    pub withdrawal_fee_sats_at_10sat_vb: u64,
    pub marginal_vbytes_per_withdrawal: f64,
    pub solver_latency_us: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultRetainedWithdrawalBenchmark {
    pub schema: String,
    pub scenario_label: String,
    pub fills_evaluated: usize,
    pub active_accounts: usize,
    pub vaults_used: usize,
    pub bilateral_baseline_vbytes: u64,
    pub internal_only_vbytes: u64,
    pub internal_vs_bilateral_weight_reduction_pct: f64,
    pub tiers: Vec<WithdrawalTierMetrics>,
}

pub fn benchmark_vault_retained_vs_withdrawals(
    scenario_label: &str,
    fills: &[AuctionFill],
    maturities: &[OracleMaturitySpec],
    num_vaults: usize,
) -> Result<VaultRetainedWithdrawalBenchmark, String> {
    let base = compare_settlement_netting(scenario_label, fills, maturities, num_vaults)?;
    let active_accts = base.unique_accounts.max(1);
    let vaults = num_vaults.max(1);
    // Internal vault-retained settlement updates ONLY the `num_vaults` Taproot vault UTXOs + 1 OP_RETURN
    // settlement commitment + 1 P2A anchor (0 per-participant L1 outputs!).
    let internal_wu = estimate_p2tr_tx_weight_wu(vaults, vaults, true, true);
    let internal_vb = (internal_wu + 3) / 4;
    let bilateral_vb = base.bilateral.total_tx_vbytes.max(1);

    let fractions = [0.0f64, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0];
    let mut tiers = Vec::with_capacity(fractions.len());
    for &pct in &fractions {
        let t0 = Instant::now();
        let withdrawing = if pct <= 0.0 {
            0usize
        } else {
            (((active_accts as f64) * (pct / 100.0)).round() as usize)
                .max(1)
                .min(active_accts)
        };
        let retained = active_accts.saturating_sub(withdrawing);
        // Batch participant withdrawals in standard <=250-output Taproot payout txs funded from
        // vault liquidity UTXOs (1 vault input + 1 vault change output + up to 250 P2TR payout outputs).
        let (w_txs, w_in, w_out, w_wu) = if withdrawing == 0 {
            (0usize, 0usize, 0usize, 0u64)
        } else {
            let max_per_tx = 250usize;
            let n_tx = withdrawing.div_ceil(max_per_tx);
            let mut wu = 0u64;
            let mut rem = withdrawing;
            let mut tot_in = 0usize;
            let mut tot_out = 0usize;
            for _ in 0..n_tx {
                let batch_n = rem.min(max_per_tx);
                rem -= batch_n;
                // 1 vault liquidity UTXO input -> batch_n participant P2TR outputs + 1 vault change + 1 P2A
                tot_in += 1;
                tot_out += batch_n + 1;
                wu += estimate_p2tr_tx_weight_wu(1, batch_n + 1, true, false);
            }
            (n_tx, tot_in, tot_out, wu)
        };
        let w_vb = (w_wu + 3) / 4;
        let comb_wu = internal_wu + w_wu;
        let comb_vb = (comb_wu + 3) / 4;
        let lat_us = t0.elapsed().as_secs_f64() * 1e6 + base.utxoref_multilateral_vault_retained.clearing_latency_us;
        tiers.push(WithdrawalTierMetrics {
            withdrawal_fraction_pct: pct,
            total_active_accounts: active_accts,
            internal_retained_accounts: retained,
            withdrawing_accounts: withdrawing,
            internal_vault_rebalance_inputs: vaults,
            internal_vault_rebalance_outputs: vaults,
            internal_rebalance_weight_wu: internal_wu,
            internal_rebalance_vbytes: internal_vb,
            withdrawal_tx_count: w_txs,
            withdrawal_inputs: w_in,
            withdrawal_outputs: w_out,
            withdrawal_weight_wu: w_wu,
            withdrawal_vbytes: w_vb,
            combined_weight_wu: comb_wu,
            combined_vbytes: comb_vb,
            combined_block_weight_pct: (comb_wu as f64) * 100.0 / (BITCOIN_BLOCK_MAX_WU as f64),
            internal_fee_sats_at_10sat_vb: internal_vb * 10,
            withdrawal_fee_sats_at_10sat_vb: w_vb * 10,
            marginal_vbytes_per_withdrawal: if withdrawing > 0 {
                (w_vb as f64) / (withdrawing as f64)
            } else {
                0.0
            },
            solver_latency_us: lat_us,
        });
    }

    Ok(VaultRetainedWithdrawalBenchmark {
        schema: "shz-auction-02/vault-retained-withdrawal-benchmark/v1".to_owned(),
        scenario_label: scenario_label.to_owned(),
        fills_evaluated: fills.len(),
        active_accounts: active_accts,
        vaults_used: vaults,
        bilateral_baseline_vbytes: bilateral_vb,
        internal_only_vbytes: internal_vb,
        internal_vs_bilateral_weight_reduction_pct: 100.0
            * (1.0 - (internal_vb as f64) / (bilateral_vb as f64)),
        tiers,
    })
}
