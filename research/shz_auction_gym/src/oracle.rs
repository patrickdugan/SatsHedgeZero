//! Shared oracle event definitions and multiple contract maturities for SHZ-AUCTION-01.
//!
//! Every contract maturity binds to a distinct deterministic `oracle_event_id` and
//! oracle public key commitment. Trades sharing `(maturity_id, oracle_event_id)`
//! settle against the same attested integer BTC/USD outcome price, while netting
//! strictly forbids crossing distinct maturities or oracle events.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Deterministic contract maturity backed by a shared DLC oracle event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleMaturitySpec {
    /// Numeric maturity identifier (`0 = T+1h`, `1 = T+24h`, `2 = T+7d`).
    pub maturity_id: u32,
    /// Human-readable label.
    pub label: String,
    /// Maturity horizon in seconds from session epoch start.
    pub expiry_offset_secs: u64,
    /// Deterministic 32-byte oracle event digest committed across all fills of this maturity.
    pub oracle_event_id: [u8; 32],
    /// Deterministic 32-byte synthetic x-only oracle group pubkey (public test key only).
    pub oracle_pubkey: [u8; 32],
    /// Deterministic attested integer BTC/USD settlement price for the session.
    pub settlement_price_usd: u64,
    /// Reference opening BTC/USD price at session start.
    pub initial_ref_price_usd: u64,
    /// Maximum allowed leverage in basis points (`10_000 = 1x`, `100_000 = 10x`).
    pub max_leverage_bps: u32,
}

impl OracleMaturitySpec {
    /// Compute canonical commitment digest for this `(maturity_id, oracle_event_id, oracle_pubkey)`.
    pub fn header_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"SHZ-AUCTION-01/oracle-maturity-header/v1\0");
        h.update(self.maturity_id.to_le_bytes());
        h.update(self.expiry_offset_secs.to_le_bytes());
        h.update(self.oracle_event_id);
        h.update(self.oracle_pubkey);
        h.update(self.settlement_price_usd.to_le_bytes());
        h.finalize().into()
    }
}

/// Build the default three-maturity inverse BTC/USD DLC suite (`T+1h`, `T+24h`, `T+7d`)
/// for a given session seed and reference/settlement prices.
pub fn build_default_maturities(
    session_seed: u64,
    ref_price_usd: u64,
    settlement_prices: [u64; 3],
) -> Vec<OracleMaturitySpec> {
    let defs: [(u32, &str, u64, u32); 3] = [
        (0, "BTCUSD-INV-1H", 3_600, 100_000),   // up to 10x
        (1, "BTCUSD-INV-24H", 86_400, 50_000),  // up to 5x
        (2, "BTCUSD-INV-7D", 604_800, 30_000),  // up to 3x
    ];
    defs.into_iter()
        .enumerate()
        .map(|(idx, (maturity_id, label, expiry_offset_secs, max_leverage_bps))| {
            let mut he = Sha256::new();
            he.update(b"SHZ-AUCTION-01/oracle-event/v1\0");
            he.update(session_seed.to_le_bytes());
            he.update(maturity_id.to_le_bytes());
            he.update(label.as_bytes());
            let oracle_event_id: [u8; 32] = he.finalize().into();

            let mut hp = Sha256::new();
            hp.update(b"SHZ-AUCTION-01/oracle-pubkey/v1\0");
            hp.update(maturity_id.to_le_bytes());
            let oracle_pubkey: [u8; 32] = hp.finalize().into();

            OracleMaturitySpec {
                maturity_id,
                label: label.to_owned(),
                expiry_offset_secs,
                oracle_event_id,
                oracle_pubkey,
                settlement_price_usd: settlement_prices[idx],
                initial_ref_price_usd: ref_price_usd,
                max_leverage_bps,
            }
        })
        .collect()
}
