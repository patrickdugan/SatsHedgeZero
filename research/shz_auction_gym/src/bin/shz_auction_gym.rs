//! CLI driver for SHZ-AUCTION-01 Phase A (60s FBA benchmark matrix), Phase B (netting comparison),
//! and Phase C/D/E deterministic proof workload exports.

use std::{fs, path::PathBuf, process::ExitCode};

use serde_json::json;
use shz_auction_gym::{
    adapter::{build_auction_proof_workload, export_relation1_prepared_batch},
    netting::compare_settlement_netting,
    workload::{MarketRegime, SessionConfig, run_market_session},
};

fn flag_opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag_val(args: &[String], name: &str) -> Result<String, String> {
    flag_opt(args, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn run_full_matrix(out_dir: &PathBuf) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir: {e}"))?;

    // Phase A Matrix:
    // 1. Rate x Interval x Accounts sweep across 1k, 10k, 100k orders/sec; 10ms, 100ms, 1000ms; 2k & 10k accounts (all 60s!)
    // 2. All 4 market regimes (balanced, directional_imbalance, volatility_shock, concentrated_liquidity) at 60s!
    let configs: Vec<(&str, u64, MarketRegime, u64, u64, usize)> = vec![
        // (id, seed, regime, rate_ops, interval_ms, accounts)
        ("a01_bal_1k_10ms_2k", 101, MarketRegime::Balanced, 1_000, 10, 2_000),
        ("a02_bal_1k_100ms_2k", 102, MarketRegime::Balanced, 1_000, 100, 2_000),
        ("a03_bal_1k_1000ms_2k", 103, MarketRegime::Balanced, 1_000, 1_000, 2_000),
        ("a04_bal_10k_10ms_2k", 104, MarketRegime::Balanced, 10_000, 10, 2_000),
        ("a05_bal_10k_100ms_2k", 105, MarketRegime::Balanced, 10_000, 100, 2_000),
        ("a06_bal_10k_1000ms_2k", 106, MarketRegime::Balanced, 10_000, 1_000, 2_000),
        ("a07_bal_10k_100ms_10k", 107, MarketRegime::Balanced, 10_000, 100, 10_000),
        ("a08_bal_100k_10ms_2k", 108, MarketRegime::Balanced, 100_000, 10, 2_000),
        ("a09_bal_100k_100ms_2k", 109, MarketRegime::Balanced, 100_000, 100, 2_000),
        ("a10_bal_100k_1000ms_10k", 110, MarketRegime::Balanced, 100_000, 1_000, 10_000),
        ("a11_bal_100k_100ms_10k", 111, MarketRegime::Balanced, 100_000, 100, 10_000),
        ("a12_imb_10k_100ms_2k", 112, MarketRegime::DirectionalImbalance, 10_000, 100, 2_000),
        ("a13_imb_100k_100ms_10k", 113, MarketRegime::DirectionalImbalance, 100_000, 100, 10_000),
        ("a14_vol_10k_100ms_2k", 114, MarketRegime::VolatilityShock, 10_000, 100, 2_000),
        ("a15_vol_100k_100ms_10k", 115, MarketRegime::VolatilityShock, 100_000, 100, 10_000),
        ("a16_conc_10k_100ms_2k", 116, MarketRegime::ConcentratedLiquidity, 10_000, 100, 2_000),
        ("a17_conc_100k_100ms_10k", 117, MarketRegime::ConcentratedLiquidity, 100_000, 100, 10_000),
    ];

    let mut phase_a_results = Vec::new();
    let mut phase_b_reports = Vec::new();
    let mut exported_workloads = Vec::new();

    for (sid, seed, regime, rate, interval_ms, accts) in configs {
        let retain_cap = match sid {
            "a05_bal_10k_100ms_2k"
            | "a12_imb_10k_100ms_2k"
            | "a14_vol_10k_100ms_2k"
            | "a16_conc_10k_100ms_2k"
            | "a17_conc_100k_100ms_10k" => 20_000,
            _ => 4_096,
        };
        let cfg = SessionConfig {
            session_id: sid.to_owned(),
            seed,
            regime,
            duration_secs: 60,
            simulated_orders_per_sec: rate,
            auction_interval_ms: interval_ms,
            num_accounts: accts,
            num_vaults: 16,
            deposit_sats_per_account: 1_000_000_000, // 10 BTC synthetic test collateral
            base_price_usd: 100_000,
            max_retained_fills: retain_cap,
        };
        eprintln!(
            "[phase-a] running {sid} ({} 60s @ {rate} ops, {interval_ms}ms, {accts} accts)...",
            regime.as_str()
        );
        let exec = run_market_session(cfg);
        eprintln!(
            "  -> actual {:.0} ops ({:.2}s match wall), fills={}, p99={:.1}us, rt_ok={}",
            exec.summary.actual_matching_orders_per_sec,
            exec.summary.actual_matching_wall_secs,
            exec.summary.total_fills,
            exec.summary.auction_latency_us.p99_us,
            exec.summary.real_time_interval_met
        );

        // Run Phase B netting comparison on all 4 regimes (10k ops 2k accts + concentrated 100k 10k accts)
        if matches!(
            sid,
            "a05_bal_10k_100ms_2k"
                | "a12_imb_10k_100ms_2k"
                | "a14_vol_10k_100ms_2k"
                | "a16_conc_10k_100ms_2k"
                | "a17_conc_100k_100ms_10k"
        ) {
            let slice_len = exec.fills.len().min(8_192);
            let net_rep = compare_settlement_netting(
                sid,
                &exec.fills[..slice_len],
                &exec.maturities,
                16,
            )?;
            eprintln!(
                "  [phase-b] {sid}: fills={}, acct_coll_red={:.1}%, utxoref_full_tx_red={:.1}%, utxoref_ret_tx_red={:.1}%, utxoref_ms={:.2}",
                net_rep.fills_evaluated,
                net_rep.account_level_netting.collateral_reduction_pct,
                net_rep.utxoref_multilateral_full_cashout.transfer_reduction_pct,
                net_rep.utxoref_multilateral_vault_retained.transfer_reduction_pct,
                net_rep.utxoref_multilateral_full_cashout.clearing_latency_us / 1_000.0
            );
            phase_b_reports.push(net_rep);
        }

        // Export deterministic proof workloads (16, 64, 128, 1024 fills) from concentrated 10k session
        // and held-out volatility_shock session!
        if sid == "a16_conc_10k_100ms_2k" {
            let wl_dir = out_dir.join("workloads");
            fs::create_dir_all(&wl_dir).map_err(|e| format!("mkdir workloads: {e}"))?;
            for &n in &[16usize, 64, 128, 1024] {
                let wid = format!("shz_auction_conc_{n}");
                let wl = build_auction_proof_workload(
                    &wid,
                    regime.as_str(),
                    &exec.fills,
                    &exec.maturities[0],
                    n,
                )?;
                let rel1 = export_relation1_prepared_batch(&wl)?;
                let wl_path = wl_dir.join(format!("{wid}.workload.json"));
                let r1_path = wl_dir.join(format!("{wid}.rel1_prepared_batch.json"));
                fs::write(&wl_path, serde_json::to_vec_pretty(&wl).unwrap())
                    .map_err(|e| format!("write wl: {e}"))?;
                fs::write(&r1_path, serde_json::to_vec_pretty(&rel1).unwrap())
                    .map_err(|e| format!("write r1: {e}"))?;
                exported_workloads.push(json!({
                    "workload_id": wid,
                    "regime": regime.as_str(),
                    "split": "calibration",
                    "fills": n,
                    "unique_accounts": wl.account_deltas.len(),
                    "total_collateral_sats": wl.total_collateral_sats,
                    "epoch_settlement_root_hex": wl.epoch_settlement_root_hex,
                    "workload_file": format!("workloads/{wid}.workload.json"),
                    "rel1_prepared_batch_file": format!("workloads/{wid}.rel1_prepared_batch.json"),
                }));
            }
        }
        if sid == "a14_vol_10k_100ms_2k" {
            let wl_dir = out_dir.join("workloads");
            fs::create_dir_all(&wl_dir).map_err(|e| format!("mkdir workloads: {e}"))?;
            let wid = "shz_auction_volshock_heldout_64";
            let wl = build_auction_proof_workload(
                wid,
                regime.as_str(),
                &exec.fills,
                &exec.maturities[0],
                64,
            )?;
            let rel1 = export_relation1_prepared_batch(&wl)?;
            fs::write(
                wl_dir.join(format!("{wid}.workload.json")),
                serde_json::to_vec_pretty(&wl).unwrap(),
            )
            .map_err(|e| format!("write heldout wl: {e}"))?;
            fs::write(
                wl_dir.join(format!("{wid}.rel1_prepared_batch.json")),
                serde_json::to_vec_pretty(&rel1).unwrap(),
            )
            .map_err(|e| format!("write heldout r1: {e}"))?;
            exported_workloads.push(json!({
                "workload_id": wid,
                "regime": regime.as_str(),
                "split": "held_out",
                "fills": 64,
                "unique_accounts": wl.account_deltas.len(),
                "total_collateral_sats": wl.total_collateral_sats,
                "epoch_settlement_root_hex": wl.epoch_settlement_root_hex,
                "workload_file": format!("workloads/{wid}.workload.json"),
                "rel1_prepared_batch_file": format!("workloads/{wid}.rel1_prepared_batch.json"),
            }));
        }

        phase_a_results.push(exec.summary);
    }

    let receipt = json!({
        "schema": "shz-auction-01/phase-a-b-receipt/v1",
        "production_ready": false,
        "funded_verdict_binding": false,
        "phase_a_sessions": phase_a_results,
        "phase_b_netting_comparisons": phase_b_reports,
        "exported_proof_workloads": exported_workloads,
    });
    fs::write(
        out_dir.join("phase_a_b_receipt.json"),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .map_err(|e| format!("write receipt: {e}"))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "sessions_executed": phase_a_results.len(),
            "netting_comparisons": phase_b_reports.len(),
            "exported_workloads": exported_workloads.len(),
        }))
        .unwrap()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("run-matrix") => flag_val(&args, "--out-dir")
            .map(PathBuf::from)
            .and_then(|d| run_full_matrix(&d)),
        _ => Err("usage: shz_auction_gym run-matrix --out-dir <dir>".to_owned()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
