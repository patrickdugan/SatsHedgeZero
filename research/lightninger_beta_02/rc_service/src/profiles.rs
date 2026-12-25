//! Selectable zero-swap operational profiles for `LIGHTNINGER-BETA-02`.
//!
//! `BETA-01` demonstrated that cold-spawning `K = 8` mid-flight under a `10 GiB` RSS ceiling
//! triggers eviction/respawn stalls (`> 4 s` cold setup). `BETA-02` eliminates ALL runtime cold
//! rung swaps by pinning three explicit operational profiles whose pre-warmed worker pools fit
//! strictly inside the host RSS ceiling at startup:
//! - `latency_first`: `P = 2` (configurable `1..=4`) pre-warmed `K = 1` workers, `8` Rayon threads
//!   each, `0 ms` idle window (`~2,700 MiB` RSS for `P = 2`), serving independent channels in
//!   parallel while strictly serializing sequential single-channel causal updates.
//! - `bandwidth_first`: pre-warmed zero-swap SPARK ladder `{1, 2, 4}` (`1,350 + 2,600 + 5,100 =
//!   9,050 MiB <= 10,240 MiB`), `16` Rayon threads, `250 ms` work-conserving idle window, achieving
//!   ~4x WHIR wire-bandwidth reduction under bursts with `0` runtime cold rung swaps.
//! - `fallback_single`: single pre-warmed `K = 1` worker, `16` Rayon threads, `0 ms` idle window
//!   (`~1,350 MiB` RSS) for minimal-footprint single-settlement operation and deterministic rollback.

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationalProfile {
    /// Parallel `K = 1` workers (`P = 2`, `8` threads/worker, `0 ms` idle wait) minimizing finality latency.
    LatencyFirst,
    /// Pre-warmed zero-swap SPARK ladder (`{1, 2, 4}`, `16` threads, `250 ms` work-conserving window)
    /// minimizing amortized WHIR wire bytes per settlement without ever swapping rungs at runtime.
    BandwidthFirst,
    /// Single pre-warmed `K = 1` fallback worker (`P = 1`, `16` threads, `0 ms` idle wait).
    FallbackSingle,
}

impl OperationalProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LatencyFirst => "latency_first",
            Self::BandwidthFirst => "bandwidth_first",
            Self::FallbackSingle => "fallback_single",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "latency_first" | "latency-first" => Ok(Self::LatencyFirst),
            "bandwidth_first" | "bandwidth-first" => Ok(Self::BandwidthFirst),
            "fallback_single" | "fallback-single" => Ok(Self::FallbackSingle),
            other => Err(format!(
                "INVALID_OPERATIONAL_PROFILE: '{other}' (expected 'latency_first', 'bandwidth_first', or 'fallback_single')"
            )),
        }
    }

    pub fn recommended_rungs(self) -> Vec<usize> {
        match self {
            Self::LatencyFirst => vec![1],
            Self::BandwidthFirst => vec![1, 2, 4],
            Self::FallbackSingle => vec![1],
        }
    }

    pub const fn recommended_workers_p(self) -> usize {
        match self {
            Self::LatencyFirst => 2,
            Self::BandwidthFirst => 1,
            Self::FallbackSingle => 1,
        }
    }

    pub const fn recommended_threads(self) -> usize {
        match self {
            Self::LatencyFirst => 8,
            Self::BandwidthFirst => 16,
            Self::FallbackSingle => 16,
        }
    }

    pub const fn recommended_idle_window_ms(self) -> u64 {
        match self {
            Self::LatencyFirst => 0,
            Self::BandwidthFirst => 250,
            Self::FallbackSingle => 0,
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::LatencyFirst => {
                "Parallel pre-warmed K=1 workers (P=2, 8 threads each, 0 ms wait) optimizing sub-second single-settlement finality while serializing sequential channels."
            }
            Self::BandwidthFirst => {
                "Zero-swap pre-warmed SPARK ladder ({1, 2, 4}, 16 threads, 250 ms work-conserving window, ~9,050 MiB <= 10,240 MiB ceiling) optimizing WHIR bytes/settlement with zero runtime cold rung swaps."
            }
            Self::FallbackSingle => {
                "Single pre-warmed K=1 fallback worker (P=1, 16 threads, 0 ms wait, ~1,350 MiB) for minimal-footprint deterministic operation and rollback."
            }
        }
    }
}

impl fmt::Display for OperationalProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Conservative peak RSS estimate (MiB) for a single pre-warmed `(prover worker + warm verifier)`
/// pair at capacity `K`, calibrated from `WHIR-BATCH-01 @ c5671a8` (`r1_f6_4_p16`):
/// - `K = 1`: measured `1,242 MiB` -> budgeted `1,350 MiB`
/// - `K = 2`: measured `2,427 MiB` -> budgeted `2,600 MiB`
/// - `K = 4`: measured `4,831 MiB` -> budgeted `5,100 MiB`
/// - `K = 8`: measured `9,406 MiB` -> budgeted `9,800 MiB`
pub const fn estimated_rung_rss_mib(k: usize) -> u64 {
    match k {
        1 => 1_350,
        2 => 2_600,
        4 => 5_100,
        8 => 9_800,
        _ => u64::MAX,
    }
}

/// Total startup pre-warm RSS budget (MiB) required to satisfy the hard zero-swap invariant.
///
/// - `LatencyFirst`: `workers_p * 1_350 MiB` (`P` independent `K = 1` worker+verifier pairs).
/// - `BandwidthFirst`: sum of `estimated_rung_rss_mib(k)` over unique rungs in `rungs`
///   (for `{1, 2, 4}`: `1_350 + 2_600 + 5_100 = 9_050 MiB <= 10_240 MiB`).
/// - `FallbackSingle`: `1_350 MiB` (one `K = 1` worker+verifier pair).
pub fn total_prewarm_rss_mib(
    profile: OperationalProfile,
    rungs: &[usize],
    workers_p: usize,
) -> u64 {
    match profile {
        OperationalProfile::LatencyFirst => {
            (workers_p as u64).saturating_mul(estimated_rung_rss_mib(1))
        }
        OperationalProfile::BandwidthFirst => {
            let unique: BTreeSet<usize> = rungs.iter().copied().collect();
            unique
                .into_iter()
                .fold(0u64, |acc, k| acc.saturating_add(estimated_rung_rss_mib(k)))
        }
        OperationalProfile::FallbackSingle => estimated_rung_rss_mib(1),
    }
}

/// Zero-swap rung selector: picks the smallest pre-warmed rung `k >= active_m`, falling back
/// to the largest pre-warmed rung (`*prewarmed_sorted.last().unwrap_or(&1)`).
///
/// Because it ONLY chooses from `prewarmed_sorted`, dispatch can never trigger a runtime cold
/// rung spawn or eviction (`runtime_cold_rung_swaps == 0`).
pub fn select_zero_swap_rung(prewarmed_sorted: &[usize], active_m: usize) -> usize {
    prewarmed_sorted
        .iter()
        .copied()
        .filter(|&k| k >= active_m)
        .min()
        .unwrap_or_else(|| prewarmed_sorted.iter().copied().max().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_defaults_and_parse_roundtrip() {
        for p in [
            OperationalProfile::LatencyFirst,
            OperationalProfile::BandwidthFirst,
            OperationalProfile::FallbackSingle,
        ] {
            assert_eq!(OperationalProfile::parse(p.as_str()).unwrap(), p);
            let encoded = serde_json::to_string(&p).unwrap();
            assert_eq!(encoded, format!("\"{}\"", p.as_str()));
            let decoded: OperationalProfile = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, p);
            assert!(!p.description().is_empty());
        }

        assert_eq!(OperationalProfile::LatencyFirst.recommended_rungs(), vec![1]);
        assert_eq!(OperationalProfile::LatencyFirst.recommended_workers_p(), 2);
        assert_eq!(OperationalProfile::LatencyFirst.recommended_threads(), 8);
        assert_eq!(OperationalProfile::LatencyFirst.recommended_idle_window_ms(), 0);

        assert_eq!(
            OperationalProfile::BandwidthFirst.recommended_rungs(),
            vec![1, 2, 4]
        );
        assert_eq!(OperationalProfile::BandwidthFirst.recommended_workers_p(), 1);
        assert_eq!(OperationalProfile::BandwidthFirst.recommended_threads(), 16);
        assert_eq!(
            OperationalProfile::BandwidthFirst.recommended_idle_window_ms(),
            250
        );

        assert_eq!(
            OperationalProfile::FallbackSingle.recommended_rungs(),
            vec![1]
        );
        assert_eq!(OperationalProfile::FallbackSingle.recommended_workers_p(), 1);
        assert_eq!(OperationalProfile::FallbackSingle.recommended_threads(), 16);
        assert_eq!(
            OperationalProfile::FallbackSingle.recommended_idle_window_ms(),
            0
        );

        assert!(OperationalProfile::parse("unknown_profile").is_err());
    }

    #[test]
    fn zero_swap_rss_and_rung_selection() {
        assert_eq!(estimated_rung_rss_mib(1), 1_350);
        assert_eq!(estimated_rung_rss_mib(2), 2_600);
        assert_eq!(estimated_rung_rss_mib(4), 5_100);
        assert_eq!(estimated_rung_rss_mib(8), 9_800);
        assert_eq!(estimated_rung_rss_mib(16), u64::MAX);

        // BandwidthFirst {1, 2, 4} = 9,050 MiB <= 10,240 MiB ceiling
        assert_eq!(
            total_prewarm_rss_mib(OperationalProfile::BandwidthFirst, &[1, 2, 4], 1),
            9_050
        );
        // Duplicates do not double-count
        assert_eq!(
            total_prewarm_rss_mib(OperationalProfile::BandwidthFirst, &[1, 2, 4, 2, 4], 1),
            9_050
        );
        // Adding K=8 exceeds 10 GiB ceiling
        assert_eq!(
            total_prewarm_rss_mib(OperationalProfile::BandwidthFirst, &[1, 2, 4, 8], 1),
            18_850
        );
        // LatencyFirst P=2 = 2,700 MiB
        assert_eq!(
            total_prewarm_rss_mib(OperationalProfile::LatencyFirst, &[1], 2),
            2_700
        );
        // FallbackSingle = 1,350 MiB
        assert_eq!(
            total_prewarm_rss_mib(OperationalProfile::FallbackSingle, &[1], 1),
            1_350
        );

        let ladder = [1, 2, 4];
        assert_eq!(select_zero_swap_rung(&ladder, 1), 1);
        assert_eq!(select_zero_swap_rung(&ladder, 2), 2);
        assert_eq!(select_zero_swap_rung(&ladder, 3), 4);
        assert_eq!(select_zero_swap_rung(&ladder, 4), 4);
        assert_eq!(select_zero_swap_rung(&ladder, 5), 4);
        assert_eq!(select_zero_swap_rung(&[], 2), 1);
    }
}
