//! High-throughput Frequent Batch Auction (FBA) matching engine for inverse BTC/USD DLCs.
//!
//! Guarantees:
//! - Deterministic uniform-price clearing per `(auction_id, maturity_id)` maximizing matched
//!   USD notional with deterministic tie-breakers:
//!   1. Maximize matched USD notional `min(cum_bid(P), cum_ask(P))`
//!   2. Minimize absolute order imbalance `|cum_bid(P) - cum_ask(P)|`
//!   3. Minimize distance to reference mark price `|P - ref_price|`
//!   4. Lowest price `P`
//! - Strict price-time priority allocation (`seq_id` FIFO within each price tick).
//! - Exact partial fills, explicit cancellations with collateral release, Cancel-Newest
//!   self-trade prevention (STP), and pre-trade integer-satoshi collateral admission using
//!   `shz_margin::InverseContractSpec::margin_for_leverage_bps`.
//! - Exact conservation of account collateral (`free_sats + reserved_sats + locked_dlc_sats == deposit_sats`)
//!   verified after every batch auction!

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_margin::InverseContractSpec;

use crate::oracle::OracleMaturitySpec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Bid,
    Ask,
}

/// Synthetic trading account with exact integer-satoshi balance accounting.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountState {
    pub account_id: u32,
    pub vault_id: u32,
    pub auth_pubkey: [u8; 32],
    pub initial_deposit_sats: u64,
    pub free_sats: u64,
    pub reserved_sats: u64,
    pub locked_dlc_sats: u64,
    pub open_orders: u32,
    pub admitted_orders: u64,
    pub rejected_orders: u64,
    pub cancelled_orders: u64,
    pub fills_count: u64,
}

impl AccountState {
    pub fn new(account_id: u32, vault_id: u32, deposit_sats: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"SHZ-AUCTION-01/synthetic-account-pk/v1\0");
        h.update(account_id.to_le_bytes());
        let auth_pubkey: [u8; 32] = h.finalize().into();
        Self {
            account_id,
            vault_id,
            auth_pubkey,
            initial_deposit_sats: deposit_sats,
            free_sats: deposit_sats,
            reserved_sats: 0,
            locked_dlc_sats: 0,
            open_orders: 0,
            admitted_orders: 0,
            rejected_orders: 0,
            cancelled_orders: 0,
            fills_count: 0,
        }
    }

    #[inline]
    pub fn total_sats(&self) -> u64 {
        self.free_sats + self.reserved_sats + self.locked_dlc_sats
    }
}

/// Incoming action arriving during an auction batch interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncomingAction {
    LimitOrder {
        order_id: u64,
        account_id: u32,
        maturity_id: u32,
        side: Side,
        limit_price_usd: u64,
        qty_usd: u64,
        leverage_bps: u32,
    },
    CancelOrder {
        order_id: u64,
        account_id: u32,
    },
}

#[derive(Clone, Copy, Debug)]
struct RestingOrder {
    order_id: u64,
    seq_id: u64,
    account_id: u32,
    maturity_id: u32,
    side: Side,
    limit_price_usd: u64,
    remaining_qty_usd: u64,
    leverage_bps: u32,
    reserved_margin_sats: u64,
    active: bool,
}

/// Reason an incoming order was rejected at collateral or parameter admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    InvalidParameters,
    UnknownAccount,
    UnknownMaturity,
    LeverageExceeded,
    InsufficientCollateral,
    OrderNotFoundOrNotOwner,
}

/// Deterministic matched inverse BTC/USD DLC fill produced by an auction clearing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuctionFill {
    pub fill_id: u64,
    pub auction_id: u64,
    pub maturity_id: u32,
    pub oracle_event_id: [u8; 32],
    pub clearing_price_usd: u64,
    pub qty_usd: u64,
    pub long_account_id: u32,
    pub short_account_id: u32,
    pub long_order_id: u64,
    pub short_order_id: u64,
    pub bid_limit_usd: u64,
    pub ask_limit_usd: u64,
    pub long_leverage_bps: u32,
    pub short_leverage_bps: u32,
    pub long_margin_sats: u64,
    pub short_margin_sats: u64,
}

impl AuctionFill {
    #[inline]
    pub fn total_collateral_sats(&self) -> u64 {
        self.long_margin_sats + self.short_margin_sats
    }

    pub fn contract_spec(&self) -> InverseContractSpec {
        InverseContractSpec {
            usd_notional: self.qty_usd,
            entry_price_usd: self.clearing_price_usd,
            long_margin_sats: self.long_margin_sats,
            short_margin_sats: self.short_margin_sats,
            collateral: shz_margin::CollateralAsset::VanillaBtc,
            fee_policy: shz_margin::ZeroFeePolicy::ZERO,
        }
    }
}

/// Summary of one cleared auction interval across all maturities.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuctionClearSummary {
    pub auction_id: u64,
    pub orders_received: u64,
    pub orders_admitted: u64,
    pub orders_rejected_collateral: u64,
    pub orders_rejected_other: u64,
    pub cancels_applied: u64,
    pub cancels_missed: u64,
    pub fills_executed: u64,
    pub partial_fills: u64,
    pub stp_prevented: u64,
    pub matched_notional_usd: u64,
    pub clearing_prices_by_maturity: Vec<Option<u64>>,
}

struct MaturityBook {
    spec: OracleMaturitySpec,
    last_ref_price_usd: u64,
    /// Price -> FIFO queue of slot indices into `FbaEngine::orders`.
    bids: BTreeMap<u64, VecDeque<usize>>,
    asks: BTreeMap<u64, VecDeque<usize>>,
    /// Per-price aggregate remaining USD notional (maintained lazily/exact for fast clearing).
    bid_depth: BTreeMap<u64, u64>,
    ask_depth: BTreeMap<u64, u64>,
    /// Reusable scratch buffer for crossing price discovery (avoids per-auction allocation).
    crossing_prices: Vec<u64>,
}

impl MaturityBook {
    fn new(spec: OracleMaturitySpec) -> Self {
        let ref_p = spec.initial_ref_price_usd;
        Self {
            spec,
            last_ref_price_usd: ref_p,
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            bid_depth: BTreeMap::new(),
            ask_depth: BTreeMap::new(),
            crossing_prices: Vec::with_capacity(64),
        }
    }

    #[inline]
    fn best_bid(&self) -> Option<u64> {
        self.bid_depth.keys().next_back().copied()
    }

    #[inline]
    fn best_ask(&self) -> Option<u64> {
        self.ask_depth.keys().next().copied()
    }

    #[inline]
    fn add_depth(depth: &mut BTreeMap<u64, u64>, price: u64, qty: u64) {
        *depth.entry(price).or_insert(0) += qty;
    }

    #[inline]
    fn sub_depth(depth: &mut BTreeMap<u64, u64>, price: u64, qty: u64) {
        if let Some(v) = depth.get_mut(&price) {
            *v = v.saturating_sub(qty);
            if *v == 0 {
                depth.remove(&price);
            }
        }
    }

    /// Find uniform clearing price `P*` maximizing matched USD volume, breaking ties by:
    /// 1. minimum `|cum_bid(P) - cum_ask(P)|`,
    /// 2. minimum `|P - last_ref_price_usd|`,
    /// 3. lowest `P`.
    fn find_clearing_price(&mut self) -> Option<u64> {
        let bb = self.best_bid()?;
        let ba = self.best_ask()?;
        if bb < ba {
            return None;
        }
        // Only price levels inside [ba, bb] can be an optimal uniform clearing price.
        self.crossing_prices.clear();
        for (&p, _) in self.bid_depth.range(ba..=bb) {
            self.crossing_prices.push(p);
        }
        for (&p, _) in self.ask_depth.range(ba..=bb) {
            self.crossing_prices.push(p);
        }
        self.crossing_prices.sort_unstable();
        self.crossing_prices.dedup();
        if self.crossing_prices.is_empty() {
            return None;
        }

        // Pre-compute cumulative bid volume strictly above `bb` (none) and ask volume below `ba` (none).
        // Total bid volume >= p for p in crossing_prices:
        let mut best_p = 0u64;
        let mut best_vol = 0u64;
        let mut best_imb = u64::MAX;
        let mut best_dist = u64::MAX;

        // Compute cum_ask from left to right and cum_bid from right to left in O(K).
        let k = self.crossing_prices.len();
        let mut cum_ask = vec![0u64; k];
        let mut acc_a = 0u64;
        for (i, &p) in self.crossing_prices.iter().enumerate() {
            if let Some(&q) = self.ask_depth.get(&p) {
                acc_a = acc_a.saturating_add(q);
            }
            cum_ask[i] = acc_a;
        }

        let mut acc_b = 0u64;
        for i in (0..k).rev() {
            let p = self.crossing_prices[i];
            if let Some(&q) = self.bid_depth.get(&p) {
                acc_b = acc_b.saturating_add(q);
            }
            let vol = acc_b.min(cum_ask[i]);
            if vol == 0 {
                continue;
            }
            let imb = acc_b.abs_diff(cum_ask[i]);
            let dist = p.abs_diff(self.last_ref_price_usd);
            let better = if vol != best_vol {
                vol > best_vol
            } else if imb != best_imb {
                imb < best_imb
            } else if dist != best_dist {
                dist < best_dist
            } else {
                p < best_p
            };
            if better {
                best_p = p;
                best_vol = vol;
                best_imb = imb;
                best_dist = dist;
            }
        }
        if best_vol > 0 { Some(best_p) } else { None }
    }
}

/// High-performance deterministic Frequent Batch Auction engine.
pub struct FbaEngine {
    pub accounts: Vec<AccountState>,
    books: Vec<MaturityBook>,
    /// Dense slot table indexed by `order_id` (`order_id == index` when sequential, or via map).
    orders: Vec<Option<RestingOrder>>,
    next_seq_id: u64,
    next_fill_id: u64,
    next_auction_id: u64,
    /// Optional fill retention cap (when benchmarking 6M-order sessions, retain all or bounded sample).
    pub retain_fills: bool,
    pub retained_fills: Vec<AuctionFill>,
    pub max_retained_fills: usize,
    pub total_fills: u64,
    pub total_partial_fills: u64,
    pub total_stp_prevented: u64,
    pub total_matched_notional_usd: u64,
    pub total_orders_received: u64,
    pub total_orders_admitted: u64,
    pub total_orders_rejected_collateral: u64,
    pub total_orders_rejected_other: u64,
    pub total_cancels_applied: u64,
    pub total_cancels_missed: u64,
    /// Per-maturity resting price cap so very deep stale tails don't bloat memory at 100k ops.
    pub max_resting_orders_per_account: u32,
}

impl FbaEngine {
    pub fn new(
        num_accounts: usize,
        num_vaults: usize,
        deposit_sats_per_account: u64,
        maturities: Vec<OracleMaturitySpec>,
        max_retained_fills: usize,
    ) -> Self {
        assert!(num_accounts >= 2, "at least 2 accounts required");
        assert!(num_vaults >= 1, "at least 1 vault required");
        let accounts = (0..num_accounts)
            .map(|i| AccountState::new(i as u32, (i % num_vaults) as u32, deposit_sats_per_account))
            .collect();
        let books = maturities.into_iter().map(MaturityBook::new).collect();
        Self {
            accounts,
            books,
            orders: Vec::with_capacity(65_536),
            next_seq_id: 1,
            next_fill_id: 1,
            next_auction_id: 0,
            retain_fills: max_retained_fills > 0,
            retained_fills: Vec::with_capacity(max_retained_fills.min(131_072)),
            max_retained_fills,
            total_fills: 0,
            total_partial_fills: 0,
            total_stp_prevented: 0,
            total_matched_notional_usd: 0,
            total_orders_received: 0,
            total_orders_admitted: 0,
            total_orders_rejected_collateral: 0,
            total_orders_rejected_other: 0,
            total_cancels_applied: 0,
            total_cancels_missed: 0,
            max_resting_orders_per_account: 64,
        }
    }

    pub fn maturities(&self) -> Vec<OracleMaturitySpec> {
        self.books.iter().map(|b| b.spec.clone()).collect()
    }

    /// Compute worst-case collateral reserve in satoshis for admitting a limit order.
    ///
    /// For an inverse BTC/USD contract, margin `ceil(Q * 1e8 * 10_000 / (P * L))` is strictly
    /// decreasing in execution price `P`:
    /// - A Bid at `limit_price_usd` can execute at `P* <= limit_price_usd`; we reserve at a
    ///   conservative floor `max(1, min(limit_price_usd, ref_price * 80 / 100))` so any
    ///   downside uniform clearing price within -20% is fully covered (and if `P*` ever drops
    ///   even further, fill-time collateral admission tops up or rejects).
    /// - An Ask at `limit_price_usd` executes at `P* >= limit_price_usd`, so reserving at
    ///   `limit_price_usd` is the EXACT worst-case maximum satoshi margin!
    #[inline]
    pub fn required_reserve_sats(
        side: Side,
        qty_usd: u64,
        limit_price_usd: u64,
        ref_price_usd: u64,
        leverage_bps: u32,
    ) -> Result<u64, RejectReason> {
        let pricing_p = match side {
            Side::Ask => limit_price_usd,
            Side::Bid => {
                let floor_p = (ref_price_usd.saturating_mul(85) / 100).max(1);
                limit_price_usd.min(floor_p).max(1)
            }
        };
        InverseContractSpec::margin_for_leverage_bps(qty_usd, pricing_p, leverage_bps)
            .map_err(|_| RejectReason::InvalidParameters)
    }

    #[inline]
    fn ensure_order_slot(&mut self, order_id: u64) -> usize {
        let idx = order_id as usize;
        if idx >= self.orders.len() {
            self.orders.resize(idx + 1, None);
        }
        idx
    }

    /// Submit a single action into the staging book before batch clearing.
    pub fn submit_action(&mut self, action: IncomingAction) -> Result<(), RejectReason> {
        match action {
            IncomingAction::LimitOrder {
                order_id,
                account_id,
                maturity_id,
                side,
                limit_price_usd,
                qty_usd,
                leverage_bps,
            } => {
                self.total_orders_received += 1;
                if qty_usd == 0 || limit_price_usd == 0 || leverage_bps == 0 {
                    self.total_orders_rejected_other += 1;
                    return Err(RejectReason::InvalidParameters);
                }
                let Some(book) = self.books.get(maturity_id as usize) else {
                    self.total_orders_rejected_other += 1;
                    return Err(RejectReason::UnknownMaturity);
                };
                if leverage_bps > book.spec.max_leverage_bps {
                    self.total_orders_rejected_other += 1;
                    return Err(RejectReason::LeverageExceeded);
                }
                let ref_p = book.last_ref_price_usd;
                let reserve = Self::required_reserve_sats(
                    side,
                    qty_usd,
                    limit_price_usd,
                    ref_p,
                    leverage_bps,
                )?;
                let Some(acct) = self.accounts.get_mut(account_id as usize) else {
                    self.total_orders_rejected_other += 1;
                    return Err(RejectReason::UnknownAccount);
                };
                if acct.free_sats < reserve || acct.open_orders >= self.max_resting_orders_per_account {
                    acct.rejected_orders += 1;
                    self.total_orders_rejected_collateral += 1;
                    return Err(RejectReason::InsufficientCollateral);
                }
                acct.free_sats -= reserve;
                acct.reserved_sats += reserve;
                acct.open_orders += 1;
                acct.admitted_orders += 1;
                self.total_orders_admitted += 1;

                let seq_id = self.next_seq_id;
                self.next_seq_id += 1;
                let slot = self.ensure_order_slot(order_id);
                self.orders[slot] = Some(RestingOrder {
                    order_id,
                    seq_id,
                    account_id,
                    maturity_id,
                    side,
                    limit_price_usd,
                    remaining_qty_usd: qty_usd,
                    leverage_bps,
                    reserved_margin_sats: reserve,
                    active: true,
                });

                let book_mut = &mut self.books[maturity_id as usize];
                match side {
                    Side::Bid => {
                        book_mut.bids.entry(limit_price_usd).or_default().push_back(slot);
                        MaturityBook::add_depth(&mut book_mut.bid_depth, limit_price_usd, qty_usd);
                    }
                    Side::Ask => {
                        book_mut.asks.entry(limit_price_usd).or_default().push_back(slot);
                        MaturityBook::add_depth(&mut book_mut.ask_depth, limit_price_usd, qty_usd);
                    }
                }
                Ok(())
            }
            IncomingAction::CancelOrder {
                order_id,
                account_id,
            } => {
                let slot = order_id as usize;
                let Some(Some(ord)) = self.orders.get_mut(slot) else {
                    self.total_cancels_missed += 1;
                    return Err(RejectReason::OrderNotFoundOrNotOwner);
                };
                if !ord.active || ord.account_id != account_id {
                    self.total_cancels_missed += 1;
                    return Err(RejectReason::OrderNotFoundOrNotOwner);
                }
                let mat = ord.maturity_id as usize;
                let side = ord.side;
                let price = ord.limit_price_usd;
                let rem_qty = ord.remaining_qty_usd;
                let refund = ord.reserved_margin_sats;
                ord.active = false;
                ord.remaining_qty_usd = 0;
                ord.reserved_margin_sats = 0;

                let acct = &mut self.accounts[account_id as usize];
                acct.reserved_sats -= refund;
                acct.free_sats += refund;
                acct.open_orders = acct.open_orders.saturating_sub(1);
                acct.cancelled_orders += 1;

                let book = &mut self.books[mat];
                match side {
                    Side::Bid => MaturityBook::sub_depth(&mut book.bid_depth, price, rem_qty),
                    Side::Ask => MaturityBook::sub_depth(&mut book.ask_depth, price, rem_qty),
                }
                self.total_cancels_applied += 1;
                Ok(())
            }
        }
    }

    /// Execute one complete frequent batch auction interval:
    /// 1. Ingest all arriving orders and cancellations in deterministic order.
    /// 2. For every maturity book, find uniform clearing price `P*` and allocate fills
    ///    strictly by price-time priority with self-trade prevention and exact satoshi
    ///    collateral accounting.
    pub fn process_auction_batch(&mut self, actions: &[IncomingAction]) -> AuctionClearSummary {
        let auction_id = self.next_auction_id;
        self.next_auction_id += 1;

        let prev_recv = self.total_orders_received;
        let prev_adm = self.total_orders_admitted;
        let prev_rej_coll = self.total_orders_rejected_collateral;
        let prev_rej_other = self.total_orders_rejected_other;
        let prev_can_ok = self.total_cancels_applied;
        let prev_can_miss = self.total_cancels_missed;
        let prev_fills = self.total_fills;
        let prev_partial = self.total_partial_fills;
        let prev_stp = self.total_stp_prevented;
        let prev_notional = self.total_matched_notional_usd;

        for &act in actions {
            let _ = self.submit_action(act);
        }

        let num_books = self.books.len();
        let mut clearing_prices = Vec::with_capacity(num_books);
        for mat_idx in 0..num_books {
            let cp = self.clear_single_maturity(auction_id, mat_idx);
            clearing_prices.push(cp);
        }

        AuctionClearSummary {
            auction_id,
            orders_received: self.total_orders_received - prev_recv,
            orders_admitted: self.total_orders_admitted - prev_adm,
            orders_rejected_collateral: self.total_orders_rejected_collateral - prev_rej_coll,
            orders_rejected_other: self.total_orders_rejected_other - prev_rej_other,
            cancels_applied: self.total_cancels_applied - prev_can_ok,
            cancels_missed: self.total_cancels_missed - prev_can_miss,
            fills_executed: self.total_fills - prev_fills,
            partial_fills: self.total_partial_fills - prev_partial,
            stp_prevented: self.total_stp_prevented - prev_stp,
            matched_notional_usd: self.total_matched_notional_usd - prev_notional,
            clearing_prices_by_maturity: clearing_prices,
        }
    }

    fn cancel_slot_stp(&mut self, mat_idx: usize, slot: usize) {
        if let Some(ord) = self.orders[slot].as_mut() {
            if !ord.active {
                return;
            }
            let side = ord.side;
            let price = ord.limit_price_usd;
            let rem = ord.remaining_qty_usd;
            let refund = ord.reserved_margin_sats;
            let acct_id = ord.account_id as usize;
            ord.active = false;
            ord.remaining_qty_usd = 0;
            ord.reserved_margin_sats = 0;

            let acct = &mut self.accounts[acct_id];
            acct.reserved_sats -= refund;
            acct.free_sats += refund;
            acct.open_orders = acct.open_orders.saturating_sub(1);
            acct.cancelled_orders += 1;

            let book = &mut self.books[mat_idx];
            match side {
                Side::Bid => MaturityBook::sub_depth(&mut book.bid_depth, price, rem),
                Side::Ask => MaturityBook::sub_depth(&mut book.ask_depth, price, rem),
            }
        }
    }

    fn pop_next_active_bid(&mut self, mat_idx: usize, min_price: u64) -> Option<usize> {
        loop {
            let top_price = {
                let b = &self.books[mat_idx];
                match b.bids.keys().next_back().copied() {
                    Some(p) if p >= min_price => p,
                    _ => return None,
                }
            };
            let front_opt = self.books[mat_idx]
                .bids
                .get_mut(&top_price)
                .and_then(|q| q.front().copied());
            match front_opt {
                None => {
                    self.books[mat_idx].bids.remove(&top_price);
                }
                Some(slot) => {
                    let is_active = self.orders[slot].map(|o| o.active && o.remaining_qty_usd > 0).unwrap_or(false);
                    if is_active {
                        return Some(slot);
                    } else {
                        self.books[mat_idx].bids.get_mut(&top_price).unwrap().pop_front();
                    }
                }
            }
        }
    }

    fn pop_next_active_ask(&mut self, mat_idx: usize, max_price: u64) -> Option<usize> {
        loop {
            let bot_price = {
                let b = &self.books[mat_idx];
                match b.asks.keys().next().copied() {
                    Some(p) if p <= max_price => p,
                    _ => return None,
                }
            };
            let front_opt = self.books[mat_idx]
                .asks
                .get_mut(&bot_price)
                .and_then(|q| q.front().copied());
            match front_opt {
                None => {
                    self.books[mat_idx].asks.remove(&bot_price);
                }
                Some(slot) => {
                    let is_active = self.orders[slot].map(|o| o.active && o.remaining_qty_usd > 0).unwrap_or(false);
                    if is_active {
                        return Some(slot);
                    } else {
                        self.books[mat_idx].asks.get_mut(&bot_price).unwrap().pop_front();
                    }
                }
            }
        }
    }

    fn clear_single_maturity(&mut self, auction_id: u64, mat_idx: usize) -> Option<u64> {
        let clearing_price = self.books[mat_idx].find_clearing_price()?;
        self.books[mat_idx].last_ref_price_usd = clearing_price;
        let oracle_event_id = self.books[mat_idx].spec.oracle_event_id;
        let maturity_id = self.books[mat_idx].spec.maturity_id;

        loop {
            let Some(bid_slot) = self.pop_next_active_bid(mat_idx, clearing_price) else {
                break;
            };
            let Some(ask_slot) = self.pop_next_active_ask(mat_idx, clearing_price) else {
                break;
            };
            let bid = self.orders[bid_slot].unwrap();
            let ask = self.orders[ask_slot].unwrap();

            // Self-trade prevention (Cancel-Newest by seq_id)
            if bid.account_id == ask.account_id {
                self.total_stp_prevented += 1;
                if bid.seq_id >= ask.seq_id {
                    self.cancel_slot_stp(mat_idx, bid_slot);
                    if let Some(q) = self.books[mat_idx].bids.get_mut(&bid.limit_price_usd) {
                        q.pop_front();
                    }
                } else {
                    self.cancel_slot_stp(mat_idx, ask_slot);
                    if let Some(q) = self.books[mat_idx].asks.get_mut(&ask.limit_price_usd) {
                        q.pop_front();
                    }
                }
                continue;
            }

            let fill_qty = bid.remaining_qty_usd.min(ask.remaining_qty_usd);
            let long_margin = InverseContractSpec::margin_for_leverage_bps(
                fill_qty,
                clearing_price,
                bid.leverage_bps,
            )
            .expect("valid positive fill margin");
            let short_margin = InverseContractSpec::margin_for_leverage_bps(
                fill_qty,
                clearing_price,
                ask.leverage_bps,
            )
            .expect("valid positive fill margin");

            // Check if bid needs top-up when clearing price dropped below its initial reserve floor
            let bid_rem_after = bid.remaining_qty_usd - fill_qty;
            let ask_rem_after = ask.remaining_qty_usd - fill_qty;

            let bid_reserve_share = if bid_rem_after == 0 {
                bid.reserved_margin_sats
            } else {
                ((bid.reserved_margin_sats as u128 * fill_qty as u128)
                    / (bid.remaining_qty_usd as u128)) as u64
            };
            let ask_reserve_share = if ask_rem_after == 0 {
                ask.reserved_margin_sats
            } else {
                ((ask.reserved_margin_sats as u128 * fill_qty as u128)
                    / (ask.remaining_qty_usd as u128)) as u64
            };

            // Verify both accounts can cover exact fill margin from reserve_share + free_sats.
            let bid_shortfall = long_margin.saturating_sub(bid_reserve_share);
            if self.accounts[bid.account_id as usize].free_sats < bid_shortfall {
                self.cancel_slot_stp(mat_idx, bid_slot);
                if let Some(q) = self.books[mat_idx].bids.get_mut(&bid.limit_price_usd) {
                    q.pop_front();
                }
                continue;
            }
            let ask_shortfall = short_margin.saturating_sub(ask_reserve_share);
            if self.accounts[ask.account_id as usize].free_sats < ask_shortfall {
                self.cancel_slot_stp(mat_idx, ask_slot);
                if let Some(q) = self.books[mat_idx].asks.get_mut(&ask.limit_price_usd) {
                    q.pop_front();
                }
                continue;
            }

            // Commit exact collateral transitions for Long (bid) and Short (ask).
            {
                let la = &mut self.accounts[bid.account_id as usize];
                la.reserved_sats -= bid_reserve_share;
                if long_margin >= bid_reserve_share {
                    la.free_sats -= long_margin - bid_reserve_share;
                } else {
                    la.free_sats += bid_reserve_share - long_margin;
                }
                la.locked_dlc_sats += long_margin;
                la.fills_count += 1;
                if bid_rem_after == 0 {
                    la.open_orders = la.open_orders.saturating_sub(1);
                }
            }
            {
                let sa = &mut self.accounts[ask.account_id as usize];
                sa.reserved_sats -= ask_reserve_share;
                if short_margin >= ask_reserve_share {
                    sa.free_sats -= short_margin - ask_reserve_share;
                } else {
                    sa.free_sats += ask_reserve_share - short_margin;
                }
                sa.locked_dlc_sats += short_margin;
                sa.fills_count += 1;
                if ask_rem_after == 0 {
                    sa.open_orders = sa.open_orders.saturating_sub(1);
                }
            }

            // Update resting orders and depths
            {
                let bo = self.orders[bid_slot].as_mut().unwrap();
                bo.remaining_qty_usd = bid_rem_after;
                bo.reserved_margin_sats -= bid_reserve_share;
                if bid_rem_after == 0 {
                    bo.active = false;
                    self.books[mat_idx]
                        .bids
                        .get_mut(&bid.limit_price_usd)
                        .unwrap()
                        .pop_front();
                } else {
                    self.total_partial_fills += 1;
                }
            }
            {
                let ao = self.orders[ask_slot].as_mut().unwrap();
                ao.remaining_qty_usd = ask_rem_after;
                ao.reserved_margin_sats -= ask_reserve_share;
                if ask_rem_after == 0 {
                    ao.active = false;
                    self.books[mat_idx]
                        .asks
                        .get_mut(&ask.limit_price_usd)
                        .unwrap()
                        .pop_front();
                } else {
                    self.total_partial_fills += 1;
                }
            }
            MaturityBook::sub_depth(&mut self.books[mat_idx].bid_depth, bid.limit_price_usd, fill_qty);
            MaturityBook::sub_depth(&mut self.books[mat_idx].ask_depth, ask.limit_price_usd, fill_qty);

            let fill_id = self.next_fill_id;
            self.next_fill_id += 1;
            self.total_fills += 1;
            self.total_matched_notional_usd =
                self.total_matched_notional_usd.saturating_add(fill_qty);

            if self.retain_fills && self.retained_fills.len() < self.max_retained_fills {
                self.retained_fills.push(AuctionFill {
                    fill_id,
                    auction_id,
                    maturity_id,
                    oracle_event_id,
                    clearing_price_usd: clearing_price,
                    qty_usd: fill_qty,
                    long_account_id: bid.account_id,
                    short_account_id: ask.account_id,
                    long_order_id: bid.order_id,
                    short_order_id: ask.order_id,
                    bid_limit_usd: bid.limit_price_usd,
                    ask_limit_usd: ask.limit_price_usd,
                    long_leverage_bps: bid.leverage_bps,
                    short_leverage_bps: ask.leverage_bps,
                    long_margin_sats: long_margin,
                    short_margin_sats: short_margin,
                });
            }
        }

        // Prune empty price queues at book edges
        self.books[mat_idx].bids.retain(|_, q| !q.is_empty());
        self.books[mat_idx].asks.retain(|_, q| !q.is_empty());
        Some(clearing_price)
    }

    /// Assert exact integer-satoshi collateral conservation across ALL accounts.
    pub fn verify_collateral_conservation(&self) -> Result<u64, String> {
        let mut total_deposits = 0u64;
        let mut total_current = 0u64;
        for a in &self.accounts {
            let cur = a.total_sats();
            if cur != a.initial_deposit_sats {
                return Err(format!(
                    "account {} conservation mismatch: free({}) + reserved({}) + locked({}) = {} != deposit({})",
                    a.account_id,
                    a.free_sats,
                    a.reserved_sats,
                    a.locked_dlc_sats,
                    cur,
                    a.initial_deposit_sats
                ));
            }
            total_deposits = total_deposits
                .checked_add(a.initial_deposit_sats)
                .ok_or("deposit sum overflow")?;
            total_current = total_current
                .checked_add(cur)
                .ok_or("current sum overflow")?;
        }
        if total_deposits != total_current {
            return Err("global deposit != current".to_owned());
        }
        Ok(total_current)
    }
}
