//! Discrete-event queueing simulator ported directly from TradeLayer `TL-QPROOF-WHIR-04`
//! (`ee560bca`, Section 5.2), parameterized strictly by live-measured CPU proving, verifying,
//! signing, and proof-byte vectors from `LIGHTNINGER-WHIR-BATCH-01`.
//!
//! Compares:
//! - Independent parallel workers `P = 1, 2, 4` (`W = 0 ms`)
//! - Open-loop fixed-window batching (`W = 250, 500, 1000, 2000 ms`, closing even when prover busy)
//! - Work-conserving fixed-capacity batching (`K = 8`, `K = 15`, `W = 250, 500 ms`)
//! - Work-conserving power-of-two ladder (`{1, 2, 4, 8, 16}`, `W = 250, 500 ms` — TradeLayer ladder)
//! - Work-conserving domain-aligned ladder (`rungs` chosen from measured SPARK/R1CS domain profile,
//!   `W = 250, 500 ms` — Lightninger's native domain-aligned ladder!)

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use shz_pq_proof_settlement::replay::LatencySummary;

/// Measured per-capacity service & wire vector fed strictly from actual CPU runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasuredCapacityProfile {
    pub capacity_k: usize,
    /// Per-settlement application-layer signing + 3/5 PQ oracle ack (`ms`).
    pub sign_ack_ms_per_settlement: f64,
    /// Measured batch witness + WHIR prove time (`ms`).
    pub prove_service_ms: f64,
    /// Measured warm verification IPC roundtrip (`ms`) for this batch capacity.
    pub warm_verify_ms: f64,
    /// Measured `SHZW01` WHIR proof envelope bytes for this batch capacity.
    pub whir_envelope_bytes: usize,
    /// Per-settlement irreducible PQ auth + oracle metadata bytes (`4,840 + 7,260 = 12,100 B`).
    pub pq_auth_bytes_per_settlement: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasuredParallelProfile {
    pub workers_p: usize,
    pub per_proof_service_ms: f64,
    pub warm_verify_ms: f64,
    pub sign_ack_ms: f64,
    pub whir_envelope_bytes: usize,
    pub pq_auth_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueSimRow {
    pub classification: String,
    pub load_label: String,
    pub arrival_rate_cps: f64,
    pub policy_name: String,
    pub window_ms: f64,
    pub ladder_rungs: Vec<usize>,
    pub settlements_total: usize,
    pub batches_flushed: usize,
    pub mean_fill: f64,
    pub whir_bytes_per_settlement: f64,
    pub total_bytes_per_settlement: f64,
    pub verified_throughput_cps: f64,
    pub fill_wait_p50_ms: f64,
    pub fill_wait_p95_ms: f64,
    pub queue_wait_p50_ms: f64,
    pub queue_wait_p95_ms: f64,
    pub finality_p50_ms: f64,
    pub finality_p95_ms: f64,
    pub finality_max_ms: f64,
    pub max_queue_depth: usize,
    pub queue_stable: bool,
}

/// Deterministic Poisson arrival trace (`n` events at mean rate `lambda_cps` settlements/s).
pub fn generate_poisson_arrivals_ms(n: usize, lambda_cps: f64, seed: u64) -> Vec<f64> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut t = 0.0f64;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let u = ((rng.next_u64() >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
        let dt_ms = -(u.ln()) * (1000.0 / lambda_cps);
        t += dt_ms;
        out.push(t);
    }
    out
}

/// Deterministic bursty arrival trace: alternating quiet intervals (`0.1/s`) and 12-settlement bursts (`10/s`).
pub fn generate_bursty_arrivals_ms(n: usize, seed: u64) -> Vec<f64> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut t = 0.0f64;
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        // 8 quiet settlements
        for _ in 0..8 {
            if i >= n {
                break;
            }
            let u = ((rng.next_u64() >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
            t += -(u.ln()) * 8_000.0;
            out.push(t);
            i += 1;
        }
        // 12 burst settlements spaced ~100ms apart
        for _ in 0..12 {
            if i >= n {
                break;
            }
            let u = ((rng.next_u64() >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
            t += -(u.ln()) * 100.0;
            out.push(t);
            i += 1;
        }
    }
    out
}

fn find_capacity<'a>(
    caps: &'a [MeasuredCapacityProfile],
    rungs: &[usize],
    active_m: usize,
) -> &'a MeasuredCapacityProfile {
    let chosen_k = rungs
        .iter()
        .copied()
        .find(|&k| k >= active_m)
        .unwrap_or(*rungs.last().unwrap());
    caps.iter()
        .find(|c| c.capacity_k == chosen_k)
        .unwrap_or_else(|| panic!("missing measured capacity profile for K={chosen_k}"))
}

/// Simulate `P` independent parallel single-proof workers (`W = 0 ms`, FIFO assignment to earliest-free worker).
pub fn simulate_parallel_independent(
    load_label: &str,
    arrival_rate_cps: f64,
    arrivals_ms: &[f64],
    prof: &MeasuredParallelProfile,
) -> QueueSimRow {
    let mut worker_free_at = vec![0.0f64; prof.workers_p];
    let mut queue_waits = Vec::with_capacity(arrivals_ms.len());
    let mut finalities = Vec::with_capacity(arrivals_ms.len());
    let mut max_end = 0.0f64;
    let mut max_q = 0usize;
    let mut queue_end_times: Vec<f64> = Vec::new();

    for &arr in arrivals_ms {
        queue_end_times.retain(|&end_t| end_t > arr);
        max_q = max_q.max(queue_end_times.len());

        let (idx, &free_t) = worker_free_at
            .iter()
            .enumerate()
            .min_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .unwrap();
        let ready = arr + prof.sign_ack_ms;
        let start = ready.max(free_t);
        let q_wait = (start - ready).max(0.0);
        let prove_end = start + prof.per_proof_service_ms;
        let finish = prove_end + prof.warm_verify_ms;
        worker_free_at[idx] = prove_end;
        queue_end_times.push(prove_end);

        queue_waits.push(q_wait);
        finalities.push(finish - arr);
        max_end = max_end.max(finish);
    }

    let span_secs = ((max_end - arrivals_ms[0]) / 1000.0).max(0.001);
    let q_sum = LatencySummary::from_samples(&queue_waits);
    let f_sum = LatencySummary::from_samples(&finalities);
    // Stable if queue wait did not grow unboundedly across the second half of the trace
    let half = queue_waits.len() / 2;
    let first_half_q = LatencySummary::from_samples(&queue_waits[..half]).mean_ms;
    let second_half_q = LatencySummary::from_samples(&queue_waits[half..]).mean_ms;
    let stable = second_half_q < (first_half_q * 2.0 + 10_000.0) && q_sum.p95_ms < 25_000.0;

    QueueSimRow {
        classification: "QUEUE_SIMULATION_MEASURED_VECTORS".to_owned(),
        load_label: load_label.to_owned(),
        arrival_rate_cps,
        policy_name: format!("Independent_P{}", prof.workers_p),
        window_ms: 0.0,
        ladder_rungs: vec![1],
        settlements_total: arrivals_ms.len(),
        batches_flushed: arrivals_ms.len(),
        mean_fill: 1.0,
        whir_bytes_per_settlement: prof.whir_envelope_bytes as f64,
        total_bytes_per_settlement: (prof.whir_envelope_bytes + prof.pq_auth_bytes) as f64,
        verified_throughput_cps: arrivals_ms.len() as f64 / span_secs,
        fill_wait_p50_ms: 0.0,
        fill_wait_p95_ms: 0.0,
        queue_wait_p50_ms: q_sum.p50_ms,
        queue_wait_p95_ms: q_sum.p95_ms,
        finality_p50_ms: f_sum.p50_ms,
        finality_p95_ms: f_sum.p95_ms,
        finality_max_ms: f_sum.max_ms,
        max_queue_depth: max_q,
        queue_stable: stable,
    }
}

/// Simulate **Open-Loop Fixed-Window** batching: every settlement arriving starts a strict timer
/// `W` ms from the first settlement in the window (or flushes early at `max_k`), closing the batch
/// strictly at `min(first_arr + W, kth_arr)` EVEN WHILE the prover is still busy (reproducing
/// TradeLayer's §5.2 open-loop fragmentation collapse!).
pub fn simulate_open_loop_fixed_window(
    load_label: &str,
    arrival_rate_cps: f64,
    arrivals_ms: &[f64],
    window_ms: f64,
    rungs: &[usize],
    caps: &[MeasuredCapacityProfile],
    policy_name: &str,
) -> QueueSimRow {
    let max_k = *rungs.last().unwrap();
    let mut prover_free_at = 0.0f64;
    let mut fill_waits = Vec::with_capacity(arrivals_ms.len());
    let mut queue_waits = Vec::with_capacity(arrivals_ms.len());
    let mut finalities = Vec::with_capacity(arrivals_ms.len());
    let mut batches = 0usize;
    let mut total_whir_bytes = 0usize;
    let mut total_pq_bytes = 0usize;
    let mut max_end = 0.0f64;
    let mut max_q = 0usize;

    let mut idx = 0usize;
    while idx < arrivals_ms.len() {
        let first_arr = arrivals_ms[idx];
        let deadline = first_arr + window_ms;
        let mut end = idx + 1;
        while end < arrivals_ms.len() && (end - idx) < max_k && arrivals_ms[end] <= deadline {
            end += 1;
        }
        let m = end - idx;
        let flush_t = if m == max_k {
            arrivals_ms[end - 1]
        } else {
            deadline
        };
        let cap = find_capacity(caps, rungs, m);
        let ready = flush_t + cap.sign_ack_ms_per_settlement;
        let start = ready.max(prover_free_at);
        let prove_end = start + cap.prove_service_ms;
        let finish = prove_end + cap.warm_verify_ms;
        prover_free_at = prove_end;

        // Track approximate backlog
        let backlog = arrivals_ms[end..]
            .iter()
            .take_while(|&&a| a < start)
            .count();
        max_q = max_q.max(backlog + m);

        for &a in &arrivals_ms[idx..end] {
            fill_waits.push((flush_t - a).max(0.0));
            queue_waits.push((start - flush_t).max(0.0));
            finalities.push(finish - a);
        }
        batches += 1;
        total_whir_bytes += cap.whir_envelope_bytes;
        total_pq_bytes += m * cap.pq_auth_bytes_per_settlement;
        max_end = max_end.max(finish);
        idx = end;
    }

    build_sim_row(
        load_label,
        arrival_rate_cps,
        policy_name,
        window_ms,
        rungs,
        arrivals_ms,
        batches,
        total_whir_bytes,
        total_pq_bytes,
        &fill_waits,
        &queue_waits,
        &finalities,
        max_end,
        max_q,
    )
}

/// Simulate **Work-Conserving Bounded-Window Ladder** (TradeLayer §5.2 recommended policy):
/// - When prover is **idle** (`prover_free_at <= first_arr`): wait at most `window_ms` (or until
///   `max_k` items arrive) before dispatching, picking the smallest rung `K >= m`.
/// - When prover is **busy** (`prover_free_at > first_arr`): DO NOT fragment into tiny batches!
///   Keep accumulating arriving settlements up to `max_k` until `prover_free_at`, then flush the
///   entire accumulated batch immediately at `prover_free_at` using the smallest rung `K >= m`!
pub fn simulate_work_conserving_ladder(
    load_label: &str,
    arrival_rate_cps: f64,
    arrivals_ms: &[f64],
    window_ms: f64,
    rungs: &[usize],
    caps: &[MeasuredCapacityProfile],
    policy_name: &str,
) -> QueueSimRow {
    let max_k = *rungs.last().unwrap();
    let mut prover_free_at = 0.0f64;
    let mut fill_waits = Vec::with_capacity(arrivals_ms.len());
    let mut queue_waits = Vec::with_capacity(arrivals_ms.len());
    let mut finalities = Vec::with_capacity(arrivals_ms.len());
    let mut batches = 0usize;
    let mut total_whir_bytes = 0usize;
    let mut total_pq_bytes = 0usize;
    let mut max_end = 0.0f64;
    let mut max_q = 0usize;

    let mut idx = 0usize;
    while idx < arrivals_ms.len() {
        let first_arr = arrivals_ms[idx];
        // Work-conserving dispatch time: if prover is idle, hold up to window_ms; if busy, wait until prover_free_at!
        let flush_deadline = if prover_free_at <= first_arr {
            first_arr + window_ms
        } else {
            prover_free_at
        };
        let mut end = idx + 1;
        while end < arrivals_ms.len() && (end - idx) < max_k && arrivals_ms[end] <= flush_deadline {
            end += 1;
        }
        let m = end - idx;
        let dispatch_t = if prover_free_at <= first_arr {
            if m == max_k {
                arrivals_ms[end - 1]
            } else {
                flush_deadline
            }
        } else {
            prover_free_at
        };

        let cap = find_capacity(caps, rungs, m);
        let start = (dispatch_t + cap.sign_ack_ms_per_settlement).max(prover_free_at);
        let prove_end = start + cap.prove_service_ms;
        let finish = prove_end + cap.warm_verify_ms;
        prover_free_at = prove_end;

        let waiting_now = arrivals_ms[idx..]
            .iter()
            .take_while(|&&a| a <= start)
            .count();
        max_q = max_q.max(waiting_now);

        for &a in &arrivals_ms[idx..end] {
            let idle_fill = if a + window_ms >= dispatch_t {
                (dispatch_t - a).max(0.0)
            } else {
                window_ms
            };
            let q_w = (start - a - idle_fill).max(0.0);
            fill_waits.push(idle_fill);
            queue_waits.push(q_w);
            finalities.push(finish - a);
        }
        batches += 1;
        total_whir_bytes += cap.whir_envelope_bytes;
        total_pq_bytes += m * cap.pq_auth_bytes_per_settlement;
        max_end = max_end.max(finish);
        idx = end;
    }

    build_sim_row(
        load_label,
        arrival_rate_cps,
        policy_name,
        window_ms,
        rungs,
        arrivals_ms,
        batches,
        total_whir_bytes,
        total_pq_bytes,
        &fill_waits,
        &queue_waits,
        &finalities,
        max_end,
        max_q,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_sim_row(
    load_label: &str,
    arrival_rate_cps: f64,
    policy_name: &str,
    window_ms: f64,
    rungs: &[usize],
    arrivals_ms: &[f64],
    batches: usize,
    total_whir_bytes: usize,
    total_pq_bytes: usize,
    fill_waits: &[f64],
    queue_waits: &[f64],
    finalities: &[f64],
    max_end: f64,
    max_q: usize,
) -> QueueSimRow {
    let n = arrivals_ms.len();
    let span_secs = ((max_end - arrivals_ms[0]) / 1000.0).max(0.001);
    let fw = LatencySummary::from_samples(fill_waits);
    let qw = LatencySummary::from_samples(queue_waits);
    let fin = LatencySummary::from_samples(finalities);
    let half = finalities.len() / 2;
    let first_half_f = LatencySummary::from_samples(&finalities[..half]).mean_ms;
    let second_half_f = LatencySummary::from_samples(&finalities[half..]).mean_ms;
    let stable = second_half_f < (first_half_f * 1.75 + 15_000.0) && qw.p95_ms < 45_000.0;

    QueueSimRow {
        classification: "QUEUE_SIMULATION_MEASURED_VECTORS".to_owned(),
        load_label: load_label.to_owned(),
        arrival_rate_cps,
        policy_name: policy_name.to_owned(),
        window_ms,
        ladder_rungs: rungs.to_vec(),
        settlements_total: n,
        batches_flushed: batches,
        mean_fill: n as f64 / batches.max(1) as f64,
        whir_bytes_per_settlement: total_whir_bytes as f64 / n as f64,
        total_bytes_per_settlement: (total_whir_bytes + total_pq_bytes) as f64 / n as f64,
        verified_throughput_cps: n as f64 / span_secs,
        fill_wait_p50_ms: fw.p50_ms,
        fill_wait_p95_ms: fw.p95_ms,
        queue_wait_p50_ms: qw.p50_ms,
        queue_wait_p95_ms: qw.p95_ms,
        finality_p50_ms: fin.p50_ms,
        finality_p95_ms: fin.p95_ms,
        finality_max_ms: fin.max_ms,
        max_queue_depth: max_q,
        queue_stable: stable,
    }
}
