//! Deterministic 60-second synthetic market session generator and throughput/latency harness.
//!
//! Strictly separates:
//! - **Simulated arrival rate** (`1,000`, `10,000`, `100,000` orders/sec across `10 ms`, `100 ms`, `1 s` intervals)
//! - **Actual matching throughput & latency** (`p50`, `p95`, `p99`, `max` auction clearing wall-time in microseconds,
//!   achieved wall-clock orders/sec, and achieved fills/sec).

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    engine::{AuctionFill, FbaEngine, IncomingAction, Side},
    oracle::{OracleMaturitySpec, build_default_maturities},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketRegime {
    Balanced,
    DirectionalImbalance,
    VolatilityShock,
    ConcentratedLiquidity,
}

impl MarketRegime {
    pub const ALL: [Self; 4] = [
        Self::Balanced,
        Self::DirectionalImbalance,
        Self::VolatilityShock,
        Self::ConcentratedLiquidity,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::DirectionalImbalance => "directional_imbalance",
            Self::VolatilityShock => "volatility_shock",
            Self::ConcentratedLiquidity => "concentrated_liquidity",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "balanced" => Ok(Self::Balanced),
            "directional_imbalance" => Ok(Self::DirectionalImbalance),
            "volatility_shock" => Ok(Self::VolatilityShock),
            "concentrated_liquidity" => Ok(Self::ConcentratedLiquidity),
            other => Err(format!("unknown market regime '{other}'")),
        }
    }
}

/// Deterministic fast SplitMix64 PRNG seeded via SHA-256 domain separation.
#[derive(Clone)]
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn from_seed_tag(tag: &str, seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"SHZ-AUCTION-01/fast-rng/v1\0");
        h.update(tag.as_bytes());
        h.update(b"\0");
        h.update(seed.to_le_bytes());
        let d = h.finalize();
        Self {
            state: u64::from_le_bytes(d[0..8].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range_u64(&mut self, lo: u64, hi_excl: u64) -> u64 {
        if hi_excl <= lo {
            lo
        } else {
            lo + (self.next_u64() % (hi_excl - lo))
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionConfig {
    pub session_id: String,
    pub seed: u64,
    pub regime: MarketRegime,
    pub duration_secs: u64,
    pub simulated_orders_per_sec: u64,
    pub auction_interval_ms: u64,
    pub num_accounts: usize,
    pub num_vaults: usize,
    pub deposit_sats_per_account: u64,
    pub base_price_usd: u64,
    pub max_retained_fills: usize,
}

impl SessionConfig {
    pub fn total_simulated_events(&self) -> u64 {
        self.duration_secs * self.simulated_orders_per_sec
    }

    pub fn num_auctions(&self) -> u64 {
        (self.duration_secs * 1_000) / self.auction_interval_ms
    }

    pub fn events_per_auction(&self) -> usize {
        ((self.simulated_orders_per_sec * self.auction_interval_ms) / 1_000).max(1) as usize
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencySummaryUs {
    pub mean_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionResult {
    pub config: SessionConfig,
    pub maturities: Vec<OracleMaturitySpec>,
    pub auctions_cleared: u64,
    pub simulated_events_total: u64,
    pub simulated_arrival_orders_per_sec: u64,
    /// Actual wall-clock time spent strictly inside the matching engine (`process_auction_batch`),
    /// excluding synthetic event generation overhead.
    pub actual_matching_wall_secs: f64,
    /// Total end-to-end wall time including deterministic workload generation.
    pub total_wall_secs: f64,
    /// Actual achieved orders/sec in the Rust FBA matching engine.
    pub actual_matching_orders_per_sec: f64,
    /// Actual achieved fills/sec in the Rust FBA matching engine.
    pub actual_matching_fills_per_sec: f64,
    /// Simulated fill rate (`total_fills / duration_secs`) seen by downstream proving/settlement.
    pub simulated_fills_per_sec: f64,
    pub auction_latency_us: LatencySummaryUs,
    /// True iff `p99_us <= auction_interval_ms * 1000` (engine clears inside its real-time slot).
    pub real_time_interval_met: bool,
    pub orders_received: u64,
    pub orders_admitted: u64,
    pub orders_rejected_collateral: u64,
    pub orders_rejected_other: u64,
    pub cancels_applied: u64,
    pub cancels_missed: u64,
    pub total_fills: u64,
    pub total_partial_fills: u64,
    pub total_stp_prevented: u64,
    pub total_matched_notional_usd: u64,
    pub retained_fills_count: usize,
    pub collateral_conservation_verified: bool,
    pub total_system_sats: u64,
}

pub struct ExecutedSession {
    pub summary: SessionResult,
    pub fills: Vec<AuctionFill>,
    pub maturities: Vec<OracleMaturitySpec>,
}

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

/// Run a complete deterministic simulated market session (e.g. 60 seconds) and return
/// separated simulated-vs-actual metrics plus retained fills for Phase B/C/D/E.
pub fn run_market_session(cfg: SessionConfig) -> ExecutedSession {
    let t_total_start = Instant::now();
    let settlement_prices = match cfg.regime {
        MarketRegime::Balanced => [
            cfg.base_price_usd + 1_250,
            cfg.base_price_usd - 1_800,
            cfg.base_price_usd + 4_100,
        ],
        MarketRegime::DirectionalImbalance => [
            cfg.base_price_usd + 5_800,
            cfg.base_price_usd + 8_400,
            cfg.base_price_usd + 11_200,
        ],
        MarketRegime::VolatilityShock => [
            cfg.base_price_usd - 11_500,
            cfg.base_price_usd - 6_200,
            cfg.base_price_usd + 7_900,
        ],
        MarketRegime::ConcentratedLiquidity => [
            cfg.base_price_usd + 2_100,
            cfg.base_price_usd - 2_400,
            cfg.base_price_usd + 3_300,
        ],
    };
    let maturities = build_default_maturities(cfg.seed, cfg.base_price_usd, settlement_prices);
    let mut engine = FbaEngine::new(
        cfg.num_accounts,
        cfg.num_vaults,
        cfg.deposit_sats_per_account,
        maturities.clone(),
        cfg.max_retained_fills,
    );

    let mut rng = FastRng::from_seed_tag(&cfg.session_id, cfg.seed);
    let num_auctions = cfg.num_auctions();
    let events_per_auction = cfg.events_per_auction();
    let mut batch_buf: Vec<IncomingAction> = Vec::with_capacity(events_per_auction);
    let mut auction_latencies_ns: Vec<u64> = Vec::with_capacity(num_auctions as usize);
    let mut matching_ns_total: u128 = 0;

    // Ring buffer of recent order_ids + account_ids for realistic explicit cancellations.
    const RECENT_CAP: usize = 4096;
    let mut recent_orders: Vec<(u64, u32)> = Vec::with_capacity(RECENT_CAP);
    let mut recent_cursor = 0usize;
    let mut next_order_id: u64 = 1;
    let mut fair_price: i64 = cfg.base_price_usd as i64;
    let concentrated_mm_count = (cfg.num_accounts / 50).max(4) as u64; // top 2% market makers

    for auction_idx in 0..num_auctions {
        let frac = (auction_idx as f64) / (num_auctions.max(1) as f64);

        // Regime-specific price evolution per auction tick
        match cfg.regime {
            MarketRegime::Balanced => {
                let step = (rng.next_u64() % 41) as i64 - 20;
                let revert = ((cfg.base_price_usd as i64) - fair_price) / 25;
                fair_price = (fair_price + step + revert).clamp(50_000, 200_000);
            }
            MarketRegime::DirectionalImbalance => {
                let step = (rng.next_u64() % 51) as i64 - 18; // upward drift
                fair_price = (fair_price + step).clamp(50_000, 220_000);
            }
            MarketRegime::VolatilityShock => {
                if frac >= 0.33 && frac < 0.45 {
                    let drop = -((rng.next_u64() % 180) as i64 + 40);
                    fair_price = (fair_price + drop).clamp(60_000, 200_000);
                } else if frac >= 0.45 && frac < 0.65 {
                    let bounce = (rng.next_u64() % 160) as i64 + 20;
                    fair_price = (fair_price + bounce).clamp(60_000, 200_000);
                } else {
                    let step = (rng.next_u64() % 61) as i64 - 30;
                    fair_price = (fair_price + step).clamp(60_000, 200_000);
                }
            }
            MarketRegime::ConcentratedLiquidity => {
                let step = (rng.next_u64() % 31) as i64 - 15;
                let revert = ((cfg.base_price_usd as i64) - fair_price) / 20;
                fair_price = (fair_price + step + revert).clamp(50_000, 200_000);
            }
        }

        let cancel_pct: u64 = match cfg.regime {
            MarketRegime::VolatilityShock if (0.33..0.67).contains(&frac) => 40,
            MarketRegime::ConcentratedLiquidity => 30,
            _ => 22,
        };
        let bid_pct: u64 = match cfg.regime {
            MarketRegime::DirectionalImbalance => 72,
            MarketRegime::VolatilityShock if (0.33..0.45).contains(&frac) => 30,
            _ => 50,
        };
        let half_spread: i64 = match cfg.regime {
            MarketRegime::VolatilityShock if (0.33..0.67).contains(&frac) => 220,
            MarketRegime::ConcentratedLiquidity => 65,
            _ => 95,
        };

        batch_buf.clear();
        for _ in 0..events_per_auction {
            let roll = rng.next_u64() % 100;
            if roll < cancel_pct && !recent_orders.is_empty() {
                let pick = (rng.next_u64() as usize) % recent_orders.len();
                let (oid, aid) = recent_orders[pick];
                batch_buf.push(IncomingAction::CancelOrder {
                    order_id: oid,
                    account_id: aid,
                });
                continue;
            }

            let account_id = match cfg.regime {
                MarketRegime::ConcentratedLiquidity => {
                    if (rng.next_u64() % 100) < 70 {
                        (rng.next_u64() % concentrated_mm_count) as u32
                    } else {
                        (rng.next_u64() % (cfg.num_accounts as u64)) as u32
                    }
                }
                _ => (rng.next_u64() % (cfg.num_accounts as u64)) as u32,
            };

            // 60% T+1h, 28% T+24h, 12% T+7d
            let m_roll = rng.next_u64() % 100;
            let maturity_id: u32 = if m_roll < 60 {
                0
            } else if m_roll < 88 {
                1
            } else {
                2
            };

            let side = if (rng.next_u64() % 100) < bid_pct {
                Side::Bid
            } else {
                Side::Ask
            };

            // Price distribution overlapping across fair_price so auctions match realistically
            // with both strictly marketable orders and marginal partial-fill limit orders.
            let offset = (rng.next_u64() % ((half_spread * 2 + 1) as u64)) as i64 - half_spread;
            let skew = match side {
                Side::Bid => (rng.next_u64() % 75) as i64 - 25,
                Side::Ask => 25 - (rng.next_u64() % 75) as i64,
            };
            let limit_price_usd = ((fair_price + offset + skew).max(1_000) / 10 * 10) as u64;

            // Varied USD notionals ($100..$25,000) so partial fills occur naturally.
            let qty_tiers: [u64; 6] = [250, 500, 1_000, 2_500, 5_000, 10_000];
            let qty_usd = qty_tiers[(rng.next_u64() as usize) % qty_tiers.len()];

            let leverage_bps = match maturity_id {
                0 => [20_000u32, 50_000, 100_000][(rng.next_u64() as usize) % 3],
                1 => [20_000u32, 30_000, 50_000][(rng.next_u64() as usize) % 3],
                _ => [10_000u32, 20_000, 30_000][(rng.next_u64() as usize) % 3],
            };

            let order_id = next_order_id;
            next_order_id += 1;
            if recent_orders.len() < RECENT_CAP {
                recent_orders.push((order_id, account_id));
            } else {
                recent_orders[recent_cursor] = (order_id, account_id);
                recent_cursor = (recent_cursor + 1) % RECENT_CAP;
            }

            batch_buf.push(IncomingAction::LimitOrder {
                order_id,
                account_id,
                maturity_id,
                side,
                limit_price_usd,
                qty_usd,
                leverage_bps,
            });
        }

        let t_match = Instant::now();
        let _clear = engine.process_auction_batch(&batch_buf);
        let dt_ns = t_match.elapsed().as_nanos() as u64;
        matching_ns_total += dt_ns as u128;
        auction_latencies_ns.push(dt_ns);
    }

    let total_wall_secs = t_total_start.elapsed().as_secs_f64();
    let total_system_sats = engine
        .verify_collateral_conservation()
        .expect("exact integer-satoshi collateral conservation must hold");

    auction_latencies_ns.sort_unstable();
    let mean_us = (matching_ns_total as f64) / (num_auctions.max(1) as f64) / 1_000.0;
    let p50_us = percentile_us(&auction_latencies_ns, 0.50);
    let p95_us = percentile_us(&auction_latencies_ns, 0.95);
    let p99_us = percentile_us(&auction_latencies_ns, 0.99);
    let max_us = (*auction_latencies_ns.last().unwrap_or(&0) as f64) / 1_000.0;

    let actual_matching_wall_secs = (matching_ns_total as f64) / 1e9;
    let total_events = (num_auctions as usize * events_per_auction) as u64;
    let actual_matching_orders_per_sec =
        (total_events as f64) / actual_matching_wall_secs.max(1e-9);
    let actual_matching_fills_per_sec =
        (engine.total_fills as f64) / actual_matching_wall_secs.max(1e-9);
    let simulated_fills_per_sec = (engine.total_fills as f64) / (cfg.duration_secs.max(1) as f64);
    let real_time_interval_met = p99_us <= (cfg.auction_interval_ms as f64) * 1_000.0;

    let summary = SessionResult {
        simulated_events_total: total_events,
        simulated_arrival_orders_per_sec: cfg.simulated_orders_per_sec,
        config: cfg,
        maturities: maturities.clone(),
        auctions_cleared: num_auctions,
        actual_matching_wall_secs,
        total_wall_secs,
        actual_matching_orders_per_sec,
        actual_matching_fills_per_sec,
        simulated_fills_per_sec,
        auction_latency_us: LatencySummaryUs {
            mean_us,
            p50_us,
            p95_us,
            p99_us,
            max_us,
        },
        real_time_interval_met,
        orders_received: engine.total_orders_received,
        orders_admitted: engine.total_orders_admitted,
        orders_rejected_collateral: engine.total_orders_rejected_collateral,
        orders_rejected_other: engine.total_orders_rejected_other,
        cancels_applied: engine.total_cancels_applied,
        cancels_missed: engine.total_cancels_missed,
        total_fills: engine.total_fills,
        total_partial_fills: engine.total_partial_fills,
        total_stp_prevented: engine.total_stp_prevented,
        total_matched_notional_usd: engine.total_matched_notional_usd,
        retained_fills_count: engine.retained_fills.len(),
        collateral_conservation_verified: true,
        total_system_sats,
    };

    ExecutedSession {
        summary,
        fills: engine.retained_fills,
        maturities,
    }
}
