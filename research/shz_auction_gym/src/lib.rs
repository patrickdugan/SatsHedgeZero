//! SHZ-AUCTION-01: High-TPS DLC Batch Auction and Settlement Gym.
//!
//! - Phase A: Deterministic Frequent Batch Auction engine (`engine`, `oracle`, `workload`)
//! - Phase B: Bilateral vs Account-Level vs UTXORef Multilateral settlement netting (`netting`)
//! - Phase C/D bridge: Proof workload exporter (`adapter`)

pub mod adapter;
pub mod engine;
pub mod netting;
pub mod oracle;
pub mod workload;

#[cfg(test)]
mod tests {
    use crate::{
        adapter::{build_auction_proof_workload, export_relation1_prepared_batch},
        engine::{FbaEngine, IncomingAction, RejectReason, Side},
        netting::compare_settlement_netting,
        oracle::build_default_maturities,
        workload::{MarketRegime, SessionConfig, run_market_session},
    };

    #[test]
    fn uniform_price_clearing_partial_fill_stp_cancel_and_collateral_admission() {
        let mats = build_default_maturities(7, 100_000, [105_000, 98_000, 102_000]);
        let mut eng = FbaEngine::new(10, 2, 50_000_000, mats, 100);

        // Account 0 places bid $100,100 for $2,000, then same account places crossing ask $99,900 (STP!)
        // Account 1 places ask $99,950 for $1,200 (partial fill against Account 0's bid!)
        // Account 2 places bid $100,050 for $500 and cancels it before clear.
        // Account 3 tries an oversized $5,000,000 order (rejected by collateral admission!).
        let actions = vec![
            IncomingAction::LimitOrder {
                order_id: 1,
                account_id: 0,
                maturity_id: 0,
                side: Side::Bid,
                limit_price_usd: 100_100,
                qty_usd: 2_000,
                leverage_bps: 50_000,
            },
            IncomingAction::LimitOrder {
                order_id: 2,
                account_id: 0,
                maturity_id: 0,
                side: Side::Ask,
                limit_price_usd: 99_900,
                qty_usd: 1_000,
                leverage_bps: 50_000,
            },
            IncomingAction::LimitOrder {
                order_id: 3,
                account_id: 1,
                maturity_id: 0,
                side: Side::Ask,
                limit_price_usd: 99_950,
                qty_usd: 1_200,
                leverage_bps: 50_000,
            },
            IncomingAction::LimitOrder {
                order_id: 4,
                account_id: 2,
                maturity_id: 0,
                side: Side::Bid,
                limit_price_usd: 100_050,
                qty_usd: 500,
                leverage_bps: 50_000,
            },
            IncomingAction::CancelOrder {
                order_id: 4,
                account_id: 2,
            },
            IncomingAction::LimitOrder {
                order_id: 5,
                account_id: 3,
                maturity_id: 0,
                side: Side::Bid,
                limit_price_usd: 100_000,
                qty_usd: 5_000_000,
                leverage_bps: 10_000,
            },
        ];

        let summary = eng.process_auction_batch(&actions);
        assert_eq!(summary.cancels_applied, 1);
        assert_eq!(summary.orders_rejected_collateral, 1);
        assert_eq!(summary.stp_prevented, 1, "self-trade between acct 0 orders must trigger STP");
        assert_eq!(summary.fills_executed, 1);
        assert_eq!(summary.partial_fills, 1, "bid $2,000 vs ask $1,200 must leave $800 partial");
        assert_eq!(summary.matched_notional_usd, 1_200);
        assert_eq!(eng.retained_fills.len(), 1);
        let fill = &eng.retained_fills[0];
        assert_eq!(fill.long_account_id, 0);
        assert_eq!(fill.short_account_id, 1);
        assert!(fill.bid_limit_usd >= fill.clearing_price_usd);
        assert!(fill.clearing_price_usd >= fill.ask_limit_usd);

        // Unauthorized cancel by wrong account rejected
        assert_eq!(
            eng.submit_action(IncomingAction::CancelOrder {
                order_id: 1,
                account_id: 9
            }),
            Err(RejectReason::OrderNotFoundOrNotOwner)
        );
        // Exact integer-satoshi collateral conservation
        assert_eq!(eng.verify_collateral_conservation().unwrap(), 10 * 50_000_000);
    }

    #[test]
    fn deterministic_session_netting_and_workload_export() {
        let cfg = SessionConfig {
            session_id: "unit-balanced-1k".to_owned(),
            seed: 42,
            regime: MarketRegime::ConcentratedLiquidity,
            duration_secs: 5,
            simulated_orders_per_sec: 1_000,
            auction_interval_ms: 100,
            num_accounts: 200,
            num_vaults: 8,
            deposit_sats_per_account: 200_000_000,
            base_price_usd: 100_000,
            max_retained_fills: 4_096,
        };
        let run1 = run_market_session(cfg.clone());
        let run2 = run_market_session(cfg);
        assert_eq!(run1.summary.total_fills, run2.summary.total_fills);
        assert_eq!(run1.fills, run2.fills, "auction engine must be 100% deterministic");
        assert!(run1.summary.total_fills >= 128);
        assert!(run1.summary.collateral_conservation_verified);
        assert!(run1.summary.total_stp_prevented > 0);
        assert!(run1.summary.total_partial_fills > 0);

        let report = compare_settlement_netting(
            "unit-concentrated",
            &run1.fills,
            &run1.maturities,
            8,
        )
        .expect("netting comparison must pass all conservation and negative checks");
        assert!(report.bilateral.conservation_verified);
        assert!(report.account_level_netting.conservation_verified);
        assert!(report.utxoref_multilateral_full_cashout.conservation_verified);
        assert!(report.utxoref_multilateral_vault_retained.transfer_reduction_pct > 50.0);
        assert!(report.account_level_netting.collateral_reduction_pct > 0.0);

        let wl = build_auction_proof_workload(
            "unit_wl_16",
            "concentrated_liquidity",
            &run1.fills,
            &run1.maturities[0],
            16,
        )
        .unwrap();
        let rel1 = export_relation1_prepared_batch(&wl).unwrap();
        assert_eq!(rel1["rows"].as_u64(), Some(16));
        assert_eq!(rel1["schema"].as_str(), Some("shz-whir-prepared-batch/v1"));
    }
}
