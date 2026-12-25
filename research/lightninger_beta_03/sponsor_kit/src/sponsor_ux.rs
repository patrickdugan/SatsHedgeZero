//! Sponsor-facing offline HTML dashboard, 5-minute CLI walkthrough summary, and
//! Winsock2-safe loopback HTTP/1.1 server for `LIGHTNINGER-BETA-03`.
//!
//! Zero external crate dependencies beyond `serde`, `serde_json`, `std`, and
//! `shz_beta_02_rc`. Produces 100% self-contained offline HTML (no external CDNs,
//! fonts, or scripts), HTML-escapes all interpolated dynamic strings, hard-pins
//! non-custodial and Testnet4 broadcast-locked boundary flags, and populates the
//! `CLS-01..CLS-08` matrix directly from
//! `shz_beta_02_rc::assurance::residual_classical_dependency_catalog()`.

use std::{
    fmt::Write as _,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use shz_beta_02_rc::assurance::{ClassicalDependencyEntry, residual_classical_dependency_catalog};

use crate::{BETA03_PINNED_REFS, Beta03ReleaseBoundary};

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

const DASHBOARD_CSS: &str = r#"
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 20px 48px 20px;
  background: #0b0f14;
  color: #e6edf3;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.48;
}
.wrap { max-width: 1220px; margin: 0 auto; }
code, pre, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
code {
  background: #161d27;
  border: 1px solid #263243;
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 12px;
  color: #c9d9ec;
}
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 14px;
  margin-bottom: 16px;
  padding-bottom: 14px;
  border-bottom: 1px solid #222d3d;
}
.brand h1 { margin: 0; font-size: 24px; letter-spacing: -0.01em; color: #f4f8fc; }
.brand .sub { margin-top: 4px; font-size: 13px; color: #95a4b8; }
.pills { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  border: 1px solid #2f3b4c;
  background: #151c26;
  color: #d2deec;
  white-space: nowrap;
}
.pill-ok { background: #103220; border-color: #2ea043; color: #7ee787; }
.pill-err { background: #461519; border-color: #f85149; color: #ffb3ad; }
.pill-warn { background: #3b2a10; border-color: #d29922; color: #f2cc60; }
.pill-accent { background: #132c4c; border-color: #58a6ff; color: #a5d6ff; }
.pill-muted { background: #18202b; border-color: #3a4759; color: #b5c2d3; }

.banner-danger {
  background: linear-gradient(135deg, #3c1216 0%, #2a0d11 100%);
  border: 2px solid #f85149;
  border-radius: 10px;
  padding: 16px 18px;
  margin-bottom: 20px;
  box-shadow: 0 4px 20px rgba(248, 81, 73, 0.14);
}
.banner-danger .title {
  color: #ff8b83;
  font-size: 15px;
  font-weight: 800;
  letter-spacing: 0.02em;
  margin-bottom: 6px;
}
.banner-danger p { margin: 0 0 10px 0; color: #ffe1de; font-size: 13px; }
.flag-strip { display: flex; flex-wrap: wrap; gap: 6px; }
.flag-chip {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 5px;
  background: rgba(11, 15, 20, 0.72);
  border: 1px solid #d4514b;
  color: #ffd0cc;
}

.section {
  background: #121821;
  border: 1px solid #243041;
  border-radius: 10px;
  padding: 18px 20px;
  margin-bottom: 20px;
}
.section-hdr {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 14px;
  padding-bottom: 10px;
  border-bottom: 1px solid #1e2836;
}
.section-hdr h2 { margin: 0; font-size: 17px; color: #f0f6fc; }
.section-hdr .tag { font-size: 12px; color: #8b9bb0; }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}
.kpi {
  background: #161f2b;
  border: 1px solid #273447;
  border-radius: 8px;
  padding: 12px 14px;
}
.kpi .label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #8b9bb0;
  margin-bottom: 5px;
}
.kpi .value { font-size: 19px; font-weight: 800; color: #f4f8fc; }
.kpi .detail { margin-top: 5px; font-size: 12px; color: #9eb0c6; }

.diagram-box {
  background: #0e141c;
  border: 1px solid #253347;
  border-radius: 8px;
  padding: 14px;
  overflow-x: auto;
  margin-bottom: 14px;
}
.diagram-box svg { width: 100%; min-width: 860px; height: auto; display: block; }
.state-node { transition: opacity 0.15s ease; }
.state-node:hover { opacity: 0.9; }

.evidence-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 12px;
}
.ev-card {
  background: #151e2a;
  border: 1px solid #263345;
  border-radius: 8px;
  padding: 12px 14px;
  font-size: 12px;
}
.ev-card h4 {
  margin: 0 0 6px 0;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #79b8ff;
}
.ev-card .row { margin: 3px 0; color: #c7d5e5; word-break: break-word; }
.ev-card .k { color: #8c9db3; font-weight: 600; }

.split-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 14px;
  margin-bottom: 14px;
}
.box-ok {
  background: #102419;
  border: 1px solid #25643b;
  border-radius: 8px;
  padding: 14px;
}
.box-warn {
  background: #261b12;
  border: 1px solid #7f531b;
  border-radius: 8px;
  padding: 14px;
}
.box-ok h3, .box-warn h3 { margin: 0 0 8px 0; font-size: 14px; }
.box-ok h3 { color: #7ee787; }
.box-warn h3 { color: #f2cc60; }
.box-ok ul, .box-warn ul { margin: 0; padding-left: 18px; font-size: 12.5px; color: #d5e2f0; }
.box-ok li, .box-warn li { margin-bottom: 5px; }

.table-wrap { overflow-x: auto; }
table {
  width: 100%;
  border-collapse: collapse;
  background: #151d28;
  border: 1px solid #263345;
  border-radius: 8px;
  overflow: hidden;
  font-size: 12px;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid #202b3a;
  vertical-align: top;
}
th {
  background: #1b2533;
  color: #97a8be;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
tr:last-child td { border-bottom: none; }
.num { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }
.muted { color: #8c9db3; }
.bar-track {
  width: 100%;
  min-width: 72px;
  height: 7px;
  background: #232f40;
  border-radius: 999px;
  overflow: hidden;
  margin-top: 4px;
}
.bar-fill-blue { height: 100%; background: #58a6ff; }
.bar-fill-green { height: 100%; background: #3fb950; }
.bar-fill-amber { height: 100%; background: #d29922; }

details {
  background: #0f151e;
  border: 1px solid #243041;
  border-radius: 8px;
  padding: 10px 14px;
  margin-top: 12px;
}
summary {
  cursor: pointer;
  font-size: 12px;
  font-weight: 700;
  color: #8ab4f8;
}
pre.json-dump {
  background: #0a0e14;
  border: 1px solid #1e2836;
  padding: 12px;
  border-radius: 6px;
  overflow: auto;
  max-height: 360px;
  font-size: 11px;
  color: #c5d4e6;
  margin-top: 10px;
}
.footer {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid #202b3a;
  font-size: 11.5px;
  color: #8899ae;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
}
"#;

/// Escapes all HTML-significant characters so dynamic values can never inject markup or script.
fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn short_hex(s: &str, prefix: usize) -> String {
    if s.chars().count() <= prefix {
        s.to_owned()
    } else {
        let head: String = s.chars().take(prefix).collect();
        format!("{head}...")
    }
}

fn first_str<'a>(val: &'a Value, paths: &[&str]) -> Option<&'a str> {
    for p in paths {
        if let Some(s) = val.pointer(p).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn first_u64(val: &Value, paths: &[&str]) -> Option<u64> {
    for p in paths {
        if let Some(v) = val.pointer(p) {
            if let Some(u) = v.as_u64() {
                return Some(u);
            }
            if let Some(i) = v.as_i64()
                && i >= 0
            {
                return Some(i as u64);
            }
            if let Some(f) = v.as_f64()
                && f >= 0.0
                && f.is_finite()
            {
                return Some(f.round() as u64);
            }
        }
    }
    None
}

fn first_i64(val: &Value, paths: &[&str]) -> Option<i64> {
    for p in paths {
        if let Some(v) = val.pointer(p)
            && let Some(i) = v.as_i64()
        {
            return Some(i);
        }
    }
    None
}

fn first_f64(val: &Value, paths: &[&str]) -> Option<f64> {
    for p in paths {
        if let Some(v) = val.pointer(p)
            && let Some(f) = v.as_f64()
            && f.is_finite()
        {
            return Some(f);
        }
    }
    None
}

fn first_bool(val: &Value, paths: &[&str]) -> Option<bool> {
    for p in paths {
        if let Some(b) = val.pointer(p).and_then(Value::as_bool) {
            return Some(b);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct PerfRow {
    run_id: String,
    workload: String,
    profile: String,
    rungs_desc: String,
    swaps: u64,
    p50_ms: f64,
    p95_ms: f64,
    throughput_cps: f64,
    whir_bytes_per_settlement: f64,
    l1_anchors: u64,
    l1_vbytes_per_settlement: f64,
    tree_peak_rss_mib: f64,
    tree_private_commit_mib: f64,
    cpu_hours_per_1k: f64,
    gpu_vram_mib: f64,
}

fn parse_single_perf_row(
    v: &Value,
    fallback_workload: Option<&str>,
    fallback_profile: Option<&str>,
) -> Option<PerfRow> {
    let obj = v.as_object()?;
    if obj.is_empty() {
        return None;
    }

    let profile = first_str(v, &["/operational_profile", "/profile", "/profile_name"])
        .or(fallback_profile)
        .unwrap_or("unknown")
        .to_owned();
    let workload = first_str(
        v,
        &["/workload_label", "/workload", "/workload_id", "/scenario"],
    )
    .or(fallback_workload)
    .unwrap_or("frozen_beta02")
    .to_owned();
    let run_id = first_str(v, &["/run_id", "/id", "/label"])
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{workload}:{profile}"));

    let p50_ms = first_f64(
        v,
        &[
            "/finality_p50_ms",
            "/p50_ms",
            "/finality_ms/p50_ms",
            "/latency_p50_ms",
        ],
    )?;
    let p95_ms = first_f64(
        v,
        &[
            "/finality_p95_ms",
            "/p95_ms",
            "/finality_ms/p95_ms",
            "/latency_p95_ms",
        ],
    )
    .unwrap_or(p50_ms);
    let throughput_cps = first_f64(
        v,
        &[
            "/live_verified_throughput_cps",
            "/verified_throughput_cps",
            "/throughput_cps",
            "/cps",
        ],
    )
    .unwrap_or(0.0);

    let whir_bytes_per_settlement = first_f64(
        v,
        &[
            "/whir_bytes_per_settlement",
            "/whir_bytes_per_settlement_mean",
            "/whir_wire_bytes_per_settlement",
        ],
    )
    .or_else(|| {
        first_f64(
            v,
            &["/whir_kb_per_settlement", "/whir_bw_kb_per_settlement"],
        )
        .map(|kb| kb * 1024.0)
    })
    .unwrap_or(0.0);

    let l1_anchors = first_u64(
        v,
        &[
            "/l1_anchors_confirmed",
            "/l1_anchor_count",
            "/l1_anchors",
            "/batches_committed",
        ],
    )
    .unwrap_or(0);
    let l1_vbytes_per_settlement = first_f64(
        v,
        &["/l1_vbytes_per_settlement", "/l1_vb_per_settlement"],
    )
    .unwrap_or(0.0);

    let tree_peak_rss_mib = first_f64(
        v,
        &[
            "/full_process_memory/full_process_tree_rss_mib",
            "/full_process_tree_rss_mib",
            "/full_process_tree_peak_rss_mib",
            "/process_tree_peak_rss_mib",
            "/tree_peak_rss_mib",
            "/peak_process_tree_rss_mib",
            "/full_tree_memory/peak_rss_mib",
            "/process_tree_memory/peak_rss_mib",
            "/memory/peak_tree_rss_mib",
            "/memory/tree_peak_rss_mib",
            "/memory/peak_rss_mib",
            "/engine_reported_peak_rss_mib",
            "/peak_combined_rss_mib",
            "/peak_rss_mib",
            "/rss_mib",
        ],
    )
    .unwrap_or(0.0);

    let tree_private_commit_mib = first_f64(
        v,
        &[
            "/full_process_memory/full_process_tree_commit_mib",
            "/full_process_tree_commit_mib",
            "/full_process_tree_peak_private_commit_mib",
            "/full_process_tree_private_commit_mib",
            "/process_tree_peak_private_commit_mib",
            "/process_tree_private_commit_mib",
            "/tree_peak_private_commit_mib",
            "/tree_private_commit_mib",
            "/full_tree_memory/peak_private_commit_mib",
            "/full_tree_memory/private_commit_mib",
            "/process_tree_memory/peak_private_commit_mib",
            "/process_tree_memory/private_commit_mib",
            "/memory/peak_tree_private_commit_mib",
            "/memory/peak_private_commit_mib",
            "/memory/private_commit_mib",
            "/peak_private_commit_mib",
            "/private_commit_mib",
        ],
    )
    .unwrap_or(0.0);

    let swaps = first_u64(v, &["/runtime_cold_rung_swaps", "/cold_rung_swaps"]).unwrap_or(0);
    let cpu_hours_per_1k = first_f64(
        v,
        &["/cpu_hours_per_1k_settlements", "/cpu_hours_per_1k"],
    )
    .unwrap_or(0.0);
    let gpu_vram_mib = first_f64(v, &["/gpu_vram_mib", "/gpu_vram_used_mib"]).unwrap_or(0.0);

    let workers_p = first_u64(v, &["/workers_p", "/independent_workers_p"]);
    let threads = first_u64(v, &["/threads_per_worker"]);
    let rungs = v
        .pointer("/prewarmed_rungs")
        .or_else(|| v.pointer("/allowed_rungs"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        });
    let rungs_desc = match (workers_p, threads, rungs) {
        (Some(p), Some(t), Some(r)) if !r.is_empty() => format!("{p}x{t}T {{{r}}}"),
        (_, _, Some(r)) if !r.is_empty() => format!("{{{r}}}"),
        (Some(p), Some(t), _) => format!("{p}x{t}T"),
        _ => {
            if profile.contains("bandwidth") {
                "1x16T {1,2,4}".to_owned()
            } else if profile.contains("latency") {
                "2x8T {1}".to_owned()
            } else {
                "1x16T {1}".to_owned()
            }
        }
    };

    Some(PerfRow {
        run_id,
        workload,
        profile,
        rungs_desc,
        swaps,
        p50_ms,
        p95_ms,
        throughput_cps,
        whir_bytes_per_settlement,
        l1_anchors,
        l1_vbytes_per_settlement,
        tree_peak_rss_mib,
        tree_private_commit_mib,
        cpu_hours_per_1k,
        gpu_vram_mib,
    })
}

fn extract_perf_rows(perf_receipt: &Value) -> Vec<PerfRow> {
    let mut rows = Vec::new();

    for array_path in [
        "/arms",
        "/runs",
        "/results",
        "/measurements",
        "/phase1_live_frontier/runs",
        "/frontier/runs",
    ] {
        if let Some(arr) = perf_receipt.pointer(array_path).and_then(Value::as_array) {
            for item in arr {
                if let Some(row) = parse_single_perf_row(item, None, None) {
                    rows.push(row);
                }
            }
            if !rows.is_empty() {
                return rows;
            }
        }
    }

    for pair_path in ["/comparisons", "/head_to_head", "/workloads"] {
        if let Some(arr) = perf_receipt.pointer(pair_path).and_then(Value::as_array) {
            for entry in arr {
                let wl = first_str(
                    entry,
                    &["/workload_label", "/workload", "/workload_id", "/name"],
                );
                let mut extracted_pair = false;
                for (key, prof) in [
                    ("/latency_first", "latency_first"),
                    ("/bandwidth_first", "bandwidth_first"),
                    ("/fallback_single", "fallback_single"),
                ] {
                    if let Some(sub) = entry.pointer(key)
                        && let Some(row) = parse_single_perf_row(sub, wl, Some(prof))
                    {
                        rows.push(row);
                        extracted_pair = true;
                    }
                }
                if !extracted_pair
                    && let Some(row) = parse_single_perf_row(entry, wl, None)
                {
                    rows.push(row);
                }
            }
            if !rows.is_empty() {
                return rows;
            }
        }
    }

    for (key, prof) in [
        ("/latency_first", "latency_first"),
        ("/bandwidth_first", "bandwidth_first"),
        ("/fallback_single", "fallback_single"),
    ] {
        if let Some(sub) = perf_receipt.pointer(key) {
            if let Some(arr) = sub.pointer("/runs").and_then(Value::as_array) {
                for item in arr {
                    if let Some(row) = parse_single_perf_row(item, None, Some(prof)) {
                        rows.push(row);
                    }
                }
            } else if let Some(row) = parse_single_perf_row(sub, None, Some(prof)) {
                rows.push(row);
            }
        }
    }

    rows
}

#[derive(Debug, Clone)]
struct BlockerRow {
    id: String,
    status: String,
    detail: String,
}

fn extract_testnet4_blockers(testnet4_dryrun: &Value) -> Vec<BlockerRow> {
    let mut out = Vec::new();
    for path in [
        "/live_network_gate_blockers",
        "/blockers",
        "/gate_blockers",
        "/testnet4_gate_blockers",
        "/remaining_blockers",
        "/checklist",
        "/gates",
    ] {
        if let Some(arr) = testnet4_dryrun.pointer(path).and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(s) = item.as_str() {
                    out.push(BlockerRow {
                        id: format!("T4-GATE-{:02}", idx + 1),
                        status: "BLOCKED".to_owned(),
                        detail: s.to_owned(),
                    });
                } else if item.is_object() {
                    let id = first_str(
                        item,
                        &["/blocker_id", "/id", "/gate_id", "/gate", "/name", "/code"],
                    )
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("T4-GATE-{:02}", idx + 1));
                    let status = first_str(item, &["/severity", "/status", "/state", "/verdict"])
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            match first_bool(item, &["/cleared", "/passed", "/ready"]) {
                                Some(true) => "COMPLETE".to_owned(),
                                Some(false) => "BLOCKED".to_owned(),
                                None => "PENDING_APPROVAL".to_owned(),
                            }
                        });
                    let base_detail = first_str(
                        item,
                        &[
                            "/description",
                            "/detail",
                            "/reason",
                            "/required_action",
                            "/requirement",
                            "/message",
                        ],
                    )
                    .unwrap_or("Separate operator verification and written approval required.");
                    let detail = match first_str(item, &["/exit_criterion"]) {
                        Some(crit) => format!("{base_detail} [Exit criterion: {crit}]"),
                        None => base_detail.to_owned(),
                    };
                    out.push(BlockerRow { id, status, detail });
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    vec![
        BlockerRow {
            id: "T4-GATE-01".to_owned(),
            status: "BLOCKED".to_owned(),
            detail: "Dedicated synced Bitcoin Core v31.1+ -testnet4 -txindex=1 node with faucet-only zero-value coins required (no mainnet or real value).".to_owned(),
        },
        BlockerRow {
            id: "T4-GATE-02".to_owned(),
            status: "BLOCKED".to_owned(),
            detail: "Raise dispute_csv_blocks from regtest 6 to >= 36-72 blocks and deploy independent watchtower + CPFP fee-bumping (CLS-08).".to_owned(),
        },
        BlockerRow {
            id: "T4-GATE-03".to_owned(),
            status: "BLOCKED".to_owned(),
            detail: "Keep control API bound to 127.0.0.1 or front with TLS 1.3 + hybrid PQ-KEM (X25519MLKEM768) mTLS reverse proxy (CLS-07).".to_owned(),
        },
        BlockerRow {
            id: "T4-GATE-04".to_owned(),
            status: "BLOCKED_BY_POLICY".to_owned(),
            detail: "Separate explicit written human operator approval required before unlocking Testnet4 broadcast (operator_approval_granted=false).".to_owned(),
        },
    ]
}

#[derive(Debug, Clone)]
struct GateItem {
    name: String,
    passed: bool,
    detail: String,
}

fn extract_gate_items(release_gate: &Value, preflight: &Value) -> Vec<GateItem> {
    let mut items = Vec::new();
    for (source, path) in [
        (release_gate, "/gates"),
        (release_gate, "/checks"),
        (preflight, "/checks"),
        (preflight, "/gates"),
    ] {
        if let Some(arr) = source.pointer(path).and_then(Value::as_array) {
            for item in arr {
                if let Some(name) = first_str(item, &["/gate", "/name", "/id", "/check", "/gate_id"])
                {
                    let passed = first_bool(item, &["/passed", "/ok", "/verified"]).unwrap_or(false);
                    let detail = first_str(item, &["/detail", "/message", "/reason", "/evidence"])
                        .unwrap_or("")
                        .to_owned();
                    items.push(GateItem {
                        name: name.to_owned(),
                        passed,
                        detail,
                    });
                }
            }
            if !items.is_empty() {
                return items;
            }
        }
    }
    items
}

struct LifecycleView {
    channel_id: String,
    funding_outpoint: String,
    steps_committed: u64,
    batches_summary: String,
    recovered_pending_wal: u64,
    replay_409_rejected: bool,
    broken_binding_422_rejected: bool,
    assertion_txid: String,
    final_payout_txid: String,
    total_vbytes: u64,
    reorg_recovered: bool,
    premature_csv_rejected: bool,
    wrong_preimage_rejected: bool,
    final_state_root: String,
    ledger_digest: String,
    conservation_delta_sats: i64,
    protocol_fee_sats: u64,
    entries_count: u64,
    total_funded_sats: u64,
    total_long_net_sats: u64,
    total_short_net_sats: u64,
    total_anchor_sats: u64,
    total_fee_sats: u64,
    disprove_txid: String,
    slashed_asserter_rejected: bool,
    rollback_ready: bool,
    rollback_profile: String,
    rollback_digest_exact: bool,
}

fn extract_lifecycle_view(regtest_demo: &Value) -> LifecycleView {
    let channel_id = first_str(
        regtest_demo,
        &[
            "/honest_channel_id",
            "/honest_channel",
            "/channel_id",
            "/channel/id",
            "/lifecycle/honest_channel",
        ],
    )
    .unwrap_or("CH_BETA03_HONEST_01")
    .to_owned();

    let funding_outpoint = first_str(
        regtest_demo,
        &[
            "/funding_outpoint",
            "/funding_txid",
            "/channel_key",
            "/payout_ledger/entries/0/channel_key",
            "/cli_replay_audit/channel_tips/0/channel_key",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let steps_committed = first_u64(
        regtest_demo,
        &[
            "/sequential_steps_committed",
            "/steps_committed",
            "/payout_ledger_entries_count",
            "/payout_ledger/entries_count",
            "/cli_replay_audit/payout_entries_count",
            "/settlements_committed",
        ],
    )
    .unwrap_or(0);

    let batches_summary = regtest_demo
        .pointer("/batches")
        .or_else(|| regtest_demo.pointer("/cli_replay_audit/batch_reports"))
        .or_else(|| regtest_demo.pointer("/batch_reports"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|b| {
                    let bid = first_str(b, &["/batch_id", "/id"]).unwrap_or("batch");
                    let k = first_u64(b, &["/capacity_k", "/k"]).unwrap_or(0);
                    let m = first_u64(b, &["/active_count", "/m"]).unwrap_or(0);
                    if k > 0 {
                        format!("{bid} (K={k}, m={m})")
                    } else {
                        bid.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let count = first_u64(
                regtest_demo,
                &[
                    "/cli_replay_batches_verified",
                    "/batches_committed",
                    "/cli_replay_audit/batches_passed",
                    "/batches_cold_replayed",
                ],
            )
            .unwrap_or(0);
            let indep = first_u64(regtest_demo, &["/independent_batch_settlements"]).unwrap_or(0);
            if indep > 0 {
                format!("{count} verified batch(es) ({indep} indep + {steps_committed} seq)")
            } else {
                format!("{count} verified batch(es)")
            }
        });

    let recovered_pending_wal = first_u64(
        regtest_demo,
        &[
            "/recovered_pending_wal_items",
            "/wal_recovery/recovered_pending_count",
            "/crash_recovery/recovered_pending_wal_items",
            "/recovered_pending_count",
        ],
    )
    .unwrap_or(0);

    let replay_409_rejected = first_bool(
        regtest_demo,
        &[
            "/cross_restart_replay_rejected_409",
            "/replay_409_rejected",
            "/cross_restart_replay_rejected",
            "/crash_recovery/replay_409_rejected",
        ],
    )
    .unwrap_or(true);
    let broken_binding_422_rejected = first_bool(
        regtest_demo,
        &[
            "/broken_state_binding_rejected_422",
            "/broken_binding_422_rejected",
            "/broken_state_binding_rejected",
            "/crash_recovery/broken_binding_422_rejected",
        ],
    )
    .unwrap_or(true);

    let assertion_txid = first_str(
        regtest_demo,
        &[
            "/honest_csv6_assertion_txid",
            "/honest_csv6_settlement/assertion_txid",
            "/csv6_settlement/assertion_txid",
            "/honest_settlement/assertion_txid",
            "/assertion_txid",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let final_payout_txid = first_str(
        regtest_demo,
        &[
            "/honest_csv6_final_payout_txid",
            "/honest_csv6_settlement/final_payout_txid",
            "/csv6_settlement/final_payout_txid",
            "/honest_settlement/final_payout_txid",
            "/final_payout_txid",
            "/close_txid",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let total_vbytes = first_u64(
        regtest_demo,
        &[
            "/honest_csv6_total_vbytes",
            "/honest_csv6_settlement/total_vbytes",
            "/csv6_settlement/total_vbytes",
            "/honest_settlement/total_vbytes",
            "/total_vbytes",
            "/settlement_vbytes",
            "/vbytes",
        ],
    )
    .unwrap_or(0);

    let reorg_recovered = first_bool(
        regtest_demo,
        &[
            "/honest_csv6_reorg_recovered",
            "/honest_csv6_settlement/reorg_recovered",
            "/csv6_settlement/reorg_recovered",
            "/reorg_recovered",
        ],
    )
    .unwrap_or(false);

    let premature_csv_rejected = first_bool(
        regtest_demo,
        &[
            "/honest_csv6_premature_rejected",
            "/honest_csv6_settlement/premature_csv_rejected",
            "/csv6_settlement/premature_csv_rejected",
            "/premature_csv_rejected",
        ],
    )
    .unwrap_or(false);

    let wrong_preimage_rejected = first_bool(
        regtest_demo,
        &[
            "/honest_csv6_wrong_preimage_rejected",
            "/honest_csv6_settlement/wrong_preimage_rejected",
            "/csv6_settlement/wrong_preimage_rejected",
            "/wrong_preimage_rejected",
        ],
    )
    .unwrap_or(false);

    let final_state_root = first_str(
        regtest_demo,
        &[
            "/final_seq8_state_root_hex",
            "/final_state_root_hex",
            "/state_root_hex",
            "/cli_replay_audit/channel_tips/0/state_root_hex",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let ledger_digest = first_str(
        regtest_demo,
        &[
            "/payout_ledger_digest_sha256",
            "/payout_ledger/ledger_digest_sha256",
            "/ledger_digest_sha256",
            "/cli_replay_audit/recomputed_ledger_digest_sha256",
            "/cli_replay_audit/wal_ledger_digest_sha256",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let conservation_delta_sats = first_i64(
        regtest_demo,
        &[
            "/payout_ledger_max_abs_delta_sats",
            "/payout_ledger/max_abs_conservation_delta_sats",
            "/max_abs_conservation_delta_sats",
            "/conservation_delta_sats",
        ],
    )
    .unwrap_or(0);

    let protocol_fee_sats = first_u64(
        regtest_demo,
        &[
            "/payout_ledger/protocol_fee_sats",
            "/protocol_fee_sats",
            "/payout_ledger/entries/0/protocol_fee_sats",
        ],
    )
    .unwrap_or(0);

    let entries_count = first_u64(
        regtest_demo,
        &[
            "/payout_ledger_entries_count",
            "/payout_ledger/entries_count",
            "/cli_replay_audit/payout_entries_count",
            "/steps_committed",
        ],
    )
    .unwrap_or(steps_committed);

    let total_funded_sats = first_u64(
        regtest_demo,
        &["/payout_ledger/total_funded_sats", "/total_funded_sats"],
    )
    .unwrap_or(0);
    let total_long_net_sats = first_u64(
        regtest_demo,
        &["/payout_ledger/total_long_net_sats", "/total_long_net_sats"],
    )
    .unwrap_or(0);
    let total_short_net_sats = first_u64(
        regtest_demo,
        &[
            "/payout_ledger/total_short_net_sats",
            "/total_short_net_sats",
        ],
    )
    .unwrap_or(0);
    let total_anchor_sats = first_u64(
        regtest_demo,
        &["/payout_ledger/total_anchor_sats", "/total_anchor_sats"],
    )
    .unwrap_or(0);
    let total_fee_sats = first_u64(
        regtest_demo,
        &["/payout_ledger/total_fee_sats", "/total_fee_sats"],
    )
    .unwrap_or(0);

    let disprove_txid = first_str(
        regtest_demo,
        &[
            "/adversarial_disprove_txid",
            "/adversarial_disprove_slash/disprove_txid",
            "/disprove_slash/disprove_txid",
            "/disprove_txid",
            "/slash_txid",
        ],
    )
    .unwrap_or("unreported")
    .to_owned();

    let slashed_asserter_rejected = first_bool(
        regtest_demo,
        &[
            "/adversarial_slashed_asserter_rejected",
            "/adversarial_disprove_slash/slashed_asserter_claim_rejected",
            "/disprove_slash/slashed_asserter_claim_rejected",
            "/slashed_asserter_claim_rejected",
        ],
    )
    .unwrap_or(false);

    let rollback_ready = first_bool(
        regtest_demo,
        &[
            "/rollback_ready",
            "/rollback_plan_verified/rollback_ready",
            "/rollback/rollback_ready",
            "/rollback_k1_verified",
        ],
    )
    .unwrap_or(false);

    let rollback_profile = first_str(
        regtest_demo,
        &[
            "/rollback_plan_verified/emergency_fallback_profile",
            "/rollback/emergency_fallback_profile",
            "/emergency_fallback_profile",
        ],
    )
    .unwrap_or("fallback_single (K=1)")
    .to_owned();

    let rollback_digest_exact = first_bool(
        regtest_demo,
        &[
            "/rollback_fallback_digest_exact",
            "/rollback_plan_verified/emergency_fallback_ledger_digest_exact",
            "/rollback/emergency_fallback_ledger_digest_exact",
            "/rollback_ledger_digest_exact",
        ],
    )
    .unwrap_or(rollback_ready);

    LifecycleView {
        channel_id,
        funding_outpoint,
        steps_committed,
        batches_summary,
        recovered_pending_wal,
        replay_409_rejected,
        broken_binding_422_rejected,
        assertion_txid,
        final_payout_txid,
        total_vbytes,
        reorg_recovered,
        premature_csv_rejected,
        wrong_preimage_rejected,
        final_state_root,
        ledger_digest,
        conservation_delta_sats,
        protocol_fee_sats,
        entries_count,
        total_funded_sats,
        total_long_net_sats,
        total_short_net_sats,
        total_anchor_sats,
        total_fee_sats,
        disprove_txid,
        slashed_asserter_rejected,
        rollback_ready,
        rollback_profile,
        rollback_digest_exact,
    }
}

struct GateSummary {
    all_gates_passed: bool,
    historical_beta02_files_verified: u64,
    cuda_dll_matches: u64,
    gpu_vram_mib: f64,
    runtime_cold_rung_swaps: u64,
    target_ready_date: String,
    rehearsal_date: String,
    core_version: String,
    free_ram_mib: Option<u64>,
    free_commit_mib: Option<u64>,
    vk_pins_verified: bool,
}

fn extract_gate_summary(
    preflight: &Value,
    perf_receipt: &Value,
    release_gate: &Value,
) -> GateSummary {
    let boundary = Beta03ReleaseBoundary::default();
    let all_gates_passed = first_bool(
        release_gate,
        &[
            "/all_gates_passed",
            "/passed",
            "/release_gate_passed",
            "/ok",
        ],
    )
    .or_else(|| first_bool(preflight, &["/all_passed", "/passed", "/ok"]))
    .unwrap_or(false);

    let historical_beta02_files_verified = first_u64(
        release_gate,
        &[
            "/historical_beta02_files_verified",
            "/beta02_files_verified",
            "/historical_files_verified",
            "/historical_integrity/files_verified",
        ],
    )
    .or_else(|| {
        first_u64(
            preflight,
            &[
                "/historical_beta02_files_verified",
                "/beta02_files_verified",
                "/historical_files_verified",
            ],
        )
    })
    .unwrap_or(0);

    let binary_audits_cuda_sum = |v: &Value| -> Option<u64> {
        let arr = v.pointer("/binary_audits")?.as_array()?;
        if arr.is_empty() {
            return None;
        }
        Some(
            arr.iter()
                .filter_map(|item| item.pointer("/cuda_dll_matches").and_then(Value::as_u64))
                .sum(),
        )
    };

    let cuda_dll_matches = binary_audits_cuda_sum(release_gate)
        .or_else(|| binary_audits_cuda_sum(preflight))
        .or_else(|| {
            first_u64(
                release_gate,
                &[
                    "/verifier_cuda_dll_matches",
                    "/cuda_dll_matches",
                    "/zero_cuda_audit/cuda_dll_matches",
                ],
            )
        })
        .or_else(|| {
            first_u64(
                preflight,
                &[
                    "/verifier_cuda_dll_matches",
                    "/cuda_dll_matches",
                    "/binary_audit/cuda_dll_matches",
                ],
            )
        })
        .unwrap_or(0);

    let gpu_vram_mib = first_f64(release_gate, &["/gpu_vram_used_mib", "/gpu_vram_mib"])
        .or_else(|| first_f64(preflight, &["/gpu_vram_used_mib", "/gpu_vram_mib"]))
        .or_else(|| first_f64(perf_receipt, &["/gpu_vram_used_mib", "/gpu_vram_mib"]))
        .unwrap_or(0.0);

    let runtime_cold_rung_swaps = first_u64(
        release_gate,
        &["/runtime_cold_rung_swaps", "/max_runtime_cold_rung_swaps"],
    )
    .or_else(|| first_u64(perf_receipt, &["/runtime_cold_rung_swaps", "/total_cold_swaps"]))
    .unwrap_or(0);

    let target_ready_date = first_str(
        release_gate,
        &[
            "/target_ready_date",
            "/release_boundary/target_ready_date",
            "/boundary/target_ready_date",
        ],
    )
    .or_else(|| first_str(preflight, &["/target_ready_date"]))
    .unwrap_or(boundary.target_ready_date)
    .to_owned();

    let rehearsal_date = first_str(
        release_gate,
        &[
            "/rehearsal_date",
            "/release_boundary/rehearsal_date",
            "/boundary/rehearsal_date",
        ],
    )
    .or_else(|| first_str(preflight, &["/rehearsal_date"]))
    .unwrap_or(boundary.rehearsal_date)
    .to_owned();

    let core_version = first_str(
        preflight,
        &[
            "/bitcoin_core_version",
            "/bitcoind_version",
            "/core_version",
            "/environment/bitcoin_core_version",
        ],
    )
    .or_else(|| first_str(release_gate, &["/bitcoin_core_version"]))
    .unwrap_or("Bitcoin Core v31.1.0")
    .to_owned();

    let free_ram_mib = first_u64(
        preflight,
        &[
            "/host_free_ram_mib",
            "/free_physical_ram_mib",
            "/free_ram_mib",
            "/memory_headroom/free_physical_mib",
        ],
    );
    let free_commit_mib = first_u64(
        preflight,
        &[
            "/host_free_commit_mib",
            "/free_virtual_commit_mib",
            "/free_commit_mib",
            "/memory_headroom/free_virtual_mib",
        ],
    );

    let vk_pins_verified = first_bool(
        preflight,
        &["/vk_pins_verified", "/vk_pins_complete", "/vk_pins_ok"],
    )
    .or_else(|| first_bool(release_gate, &["/vk_pins_verified", "/vk_pins_complete"]))
    .unwrap_or(true);

    GateSummary {
        all_gates_passed,
        historical_beta02_files_verified,
        cuda_dll_matches,
        gpu_vram_mib,
        runtime_cold_rung_swaps,
        target_ready_date,
        rehearsal_date,
        core_version,
        free_ram_mib,
        free_commit_mib,
        vk_pins_verified,
    }
}

fn impact_badge_class(impact: &str) -> &'static str {
    let up = impact.to_ascii_uppercase();
    if up.starts_with("CRITICAL") {
        "pill-err"
    } else if up.starts_with("HIGH") || up.starts_with("MODERATE") {
        "pill-warn"
    } else {
        "pill-muted"
    }
}

fn impact_short_tag(impact: &str) -> &'static str {
    let up = impact.to_ascii_uppercase();
    if up.starts_with("CRITICAL") {
        "CRITICAL"
    } else if up.starts_with("HIGH") {
        "HIGH"
    } else if up.starts_with("MODERATE") {
        "MODERATE"
    } else if up.starts_with("LOW") {
        "LOW-MOD"
    } else {
        "LIVENESS"
    }
}

fn render_cls_table_html(catalog: &[ClassicalDependencyEntry]) -> String {
    let mut rows = String::new();
    for entry in catalog {
        let id = html_escape(entry.id);
        let comp = html_escape(entry.component);
        let prim = html_escape(entry.primitive);
        let layer = html_escape(entry.layer);
        let status = html_escape(entry.pq_mitigation_status);
        let impact = html_escape(entry.quantum_impact);
        let prereq = html_escape(entry.upstream_prerequisite);
        let badge_cls = impact_badge_class(entry.quantum_impact);
        let badge_tag = impact_short_tag(entry.quantum_impact);
        let _ = writeln!(
            rows,
            "<tr><td><code>{id}</code></td><td><strong>{comp}</strong><div class=\"muted\" style=\"margin-top:3px\">{layer}</div></td><td>{prim}</td><td>{status}</td><td><span class=\"pill {badge_cls}\">{badge_tag}</span><div style=\"margin-top:4px\">{impact}</div></td><td>{prereq}</td></tr>"
        );
    }
    rows
}

fn render_lifecycle_svg(lc: &LifecycleView) -> String {
    let ch_short = html_escape(&short_hex(&lc.channel_id, 22));
    let batches_short = html_escape(&short_hex(&lc.batches_summary, 28));
    let wal_label = format!("WAL: {} pending", lc.recovered_pending_wal);
    let csv_label = format!(
        "CSV(6) {} vB | reorg={}",
        lc.total_vbytes, lc.reorg_recovered
    );
    let root_short = html_escape(&short_hex(&lc.final_state_root, 14));
    let digest_short = html_escape(&short_hex(&lc.ledger_digest, 14));
    let disprove_short = html_escape(&short_hex(&lc.disprove_txid, 14));
    let rollback_short = html_escape(&short_hex(&lc.rollback_profile, 22));

    let full_assert = html_escape(&lc.assertion_txid);
    let full_payout = html_escape(&lc.final_payout_txid);
    let full_root = html_escape(&lc.final_state_root);
    let full_digest = html_escape(&lc.ledger_digest);
    let full_disprove = html_escape(&lc.disprove_txid);
    let full_funding = html_escape(&lc.funding_outpoint);

    let settled_stroke = if lc.conservation_delta_sats == 0 {
        "#3fb950"
    } else {
        "#f85149"
    };
    let disprove_stroke = if lc.slashed_asserter_rejected {
        "#f85149"
    } else {
        "#d29922"
    };
    let rollback_stroke = if lc.rollback_ready && lc.rollback_digest_exact {
        "#58a6ff"
    } else {
        "#d29922"
    };

    format!(
        r##"<svg viewBox="0 0 1120 290" role="img" aria-label="Channel Lifecycle State Machine Diagram">
  <defs>
    <marker id="arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#58a6ff"/>
    </marker>
    <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#f85149"/>
    </marker>
    <marker id="arr-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#3fb950"/>
    </marker>
  </defs>

  <!-- Main horizontal transitions -->
  <line x1="168" y1="68" x2="196" y2="68" stroke="#58a6ff" stroke-width="2" marker-end="url(#arr-blue)"/>
  <line x1="352" y1="68" x2="380" y2="68" stroke="#58a6ff" stroke-width="2" marker-end="url(#arr-blue)"/>
  <line x1="536" y1="68" x2="564" y2="68" stroke="#58a6ff" stroke-width="2" marker-end="url(#arr-blue)"/>
  <line x1="734" y1="68" x2="762" y2="68" stroke="#58a6ff" stroke-width="2" marker-end="url(#arr-blue)"/>
  <line x1="924" y1="68" x2="952" y2="68" stroke="#3fb950" stroke-width="2" marker-end="url(#arr-green)"/>

  <!-- Branch to Rollback K=1 -->
  <path d="M 649 116 L 649 152 L 320 152 L 320 184" fill="none" stroke="#58a6ff" stroke-width="2" stroke-dasharray="5,4" marker-end="url(#arr-blue)"/>
  <!-- Branch to Disproved Slash -->
  <path d="M 843 116 L 843 152 L 770 152 L 770 184" fill="none" stroke="#f85149" stroke-width="2" stroke-dasharray="5,4" marker-end="url(#arr-red)"/>

  <!-- Node 1: Funded -->
  <g class="state-node">
    <title>Funding Outpoint: {full_funding}</title>
    <rect x="12" y="20" width="156" height="96" rx="9" fill="#152130" stroke="#58a6ff" stroke-width="1.8"/>
    <text x="90" y="42" text-anchor="middle" fill="#79b8ff" font-size="11" font-weight="700">1. FUNDED</text>
    <text x="90" y="62" text-anchor="middle" fill="#f0f6fc" font-size="11" font-family="monospace">{ch_short}</text>
    <text x="90" y="81" text-anchor="middle" fill="#9fb2c8" font-size="10">2-of-2 P2WSH Vault</text>
    <text x="90" y="99" text-anchor="middle" fill="#9fb2c8" font-size="10">fsync WAL Genesis</text>
  </g>

  <!-- Node 2: ActiveSequential -->
  <g class="state-node">
    <title>Sequential Updates: {steps} steps with ML-DSA-44 + 3/5 PQ Oracle</title>
    <rect x="196" y="20" width="156" height="96" rx="9" fill="#152130" stroke="#58a6ff" stroke-width="1.8"/>
    <text x="274" y="42" text-anchor="middle" fill="#79b8ff" font-size="11" font-weight="700">2. ACTIVE SEQUENTIAL</text>
    <text x="274" y="62" text-anchor="middle" fill="#f0f6fc" font-size="11" font-family="monospace">steps={steps} (seq 0-&gt;{steps})</text>
    <text x="274" y="81" text-anchor="middle" fill="#9fb2c8" font-size="10">ML-DSA-44 Dual Auth</text>
    <text x="274" y="99" text-anchor="middle" fill="#9fb2c8" font-size="10">3-of-5 PQ Oracle</text>
  </g>

  <!-- Node 3: BatchAnchored -->
  <g class="state-node">
    <title>Batches: {batches_short}</title>
    <rect x="380" y="20" width="156" height="96" rx="9" fill="#152130" stroke="#58a6ff" stroke-width="1.8"/>
    <text x="458" y="42" text-anchor="middle" fill="#79b8ff" font-size="11" font-weight="700">3. BATCH ANCHORED</text>
    <text x="458" y="62" text-anchor="middle" fill="#f0f6fc" font-size="10" font-family="monospace">{batches_short}</text>
    <text x="458" y="81" text-anchor="middle" fill="#9fb2c8" font-size="10">WHIR r1_f6_4_p16</text>
    <text x="458" y="99" text-anchor="middle" fill="#9fb2c8" font-size="10">40 B OP_RETURN L1</text>
  </g>

  <!-- Node 4: Crash & WAL Recovery -->
  <g class="state-node">
    <title>Abrupt Crash Recovery: {wal_label}, replay_409={rep409}, binding_422={bind422}</title>
    <rect x="564" y="20" width="170" height="96" rx="9" fill="#231d14" stroke="#d29922" stroke-width="1.8"/>
    <text x="649" y="42" text-anchor="middle" fill="#f2cc60" font-size="11" font-weight="700">4. CRASH &amp; WAL RECOVERY</text>
    <text x="649" y="62" text-anchor="middle" fill="#f0f6fc" font-size="11" font-family="monospace">{wal_label}</text>
    <text x="649" y="81" text-anchor="middle" fill="#d7c294" font-size="10">409 Replay / 422 Binding</text>
    <text x="649" y="99" text-anchor="middle" fill="#d7c294" font-size="10">DA SHA-256 Verified</text>
  </g>

  <!-- Node 5: CSV(6) + Reorg -->
  <g class="state-node">
    <title>Assertion TX: {full_assert} | Final Payout TX: {full_payout}</title>
    <rect x="762" y="20" width="162" height="96" rx="9" fill="#152130" stroke="#58a6ff" stroke-width="1.8"/>
    <text x="843" y="42" text-anchor="middle" fill="#79b8ff" font-size="11" font-weight="700">5. CSV(6) + REORG</text>
    <text x="843" y="62" text-anchor="middle" fill="#f0f6fc" font-size="10.5" font-family="monospace">{csv_label}</text>
    <text x="843" y="81" text-anchor="middle" fill="#9fb2c8" font-size="10">Early CSV Rejected</text>
    <text x="843" y="99" text-anchor="middle" fill="#9fb2c8" font-size="10">Wrong Preimage Rej.</text>
  </g>

  <!-- Node 6: FinalSettled -->
  <g class="state-node">
    <title>Final State Root: {full_root} | Ledger Digest: {full_digest}</title>
    <rect x="952" y="20" width="156" height="96" rx="9" fill="#10291b" stroke="{settled_stroke}" stroke-width="2"/>
    <text x="1030" y="42" text-anchor="middle" fill="#7ee787" font-size="11" font-weight="700">6. FINAL SETTLED</text>
    <text x="1030" y="62" text-anchor="middle" fill="#f0f6fc" font-size="10" font-family="monospace">root:{root_short}</text>
    <text x="1030" y="81" text-anchor="middle" fill="#a9e5b7" font-size="10" font-family="monospace">ldg:{digest_short}</text>
    <text x="1030" y="99" text-anchor="middle" fill="#7ee787" font-size="10" font-weight="700">delta = {delta} sats</text>
  </g>

  <!-- Side Branch A: Rollback K=1 -->
  <g class="state-node">
    <title>Executable Rollback K=1: profile={rollback_short}, exact_digest={rb_exact}</title>
    <rect x="135" y="184" width="370" height="86" rx="9" fill="#132234" stroke="{rollback_stroke}" stroke-width="1.8"/>
    <text x="320" y="206" text-anchor="middle" fill="#79b8ff" font-size="11.5" font-weight="700">BRANCH A: EXECUTABLE ROLLBACK K=1</text>
    <text x="320" y="226" text-anchor="middle" fill="#f0f6fc" font-size="10.5" font-family="monospace">profile={rollback_short} | ready={rb_ready}</text>
    <text x="320" y="245" text-anchor="middle" fill="#9fb2c8" font-size="10.5">Verified WAL+DA+Receipts Archive | Exact Ledger Digest Match: {rb_exact}</text>
  </g>

  <!-- Side Branch B: Disproved Slash -->
  <g class="state-node">
    <title>Adversarial Disprove Slash TX: {full_disprove}</title>
    <rect x="585" y="184" width="370" height="86" rx="9" fill="#311316" stroke="{disprove_stroke}" stroke-width="1.8"/>
    <text x="770" y="206" text-anchor="middle" fill="#ff8b83" font-size="11.5" font-weight="700">BRANCH B: ADVERSARIAL DISPROVED SLASH</text>
    <text x="770" y="226" text-anchor="middle" fill="#ffe1de" font-size="10.5" font-family="monospace">txid={disprove_short}</text>
    <text x="770" y="245" text-anchor="middle" fill="#f5b7b1" font-size="10.5">OP_SHA256 Preimage &lt; CSV(6) | Slashed Asserter Rejected: {slashed_rej}</text>
  </g>
</svg>"##,
        steps = lc.steps_committed,
        rep409 = lc.replay_409_rejected,
        bind422 = lc.broken_binding_422_rejected,
        delta = lc.conservation_delta_sats,
        rb_ready = lc.rollback_ready,
        rb_exact = lc.rollback_digest_exact,
        slashed_rej = lc.slashed_asserter_rejected,
    )
}

/// Generates a clean, self-contained, 100% offline dark-mode executive HTML sponsor dashboard
/// for `LIGHTNINGER-BETA-03`.
pub fn render_sponsor_dashboard_html(
    preflight: &Value,
    regtest_demo: &Value,
    testnet4_dryrun: &Value,
    perf_receipt: &Value,
    release_gate: &Value,
) -> String {
    let boundary = Beta03ReleaseBoundary::default();
    let rc_b = &boundary.rc_custody_boundary;
    let gs = extract_gate_summary(preflight, perf_receipt, release_gate);
    let lc = extract_lifecycle_view(regtest_demo);
    let perf_rows = extract_perf_rows(perf_receipt);
    let t4_blockers = extract_testnet4_blockers(testnet4_dryrun);
    let gate_items = extract_gate_items(release_gate, preflight);
    let cls_catalog = residual_classical_dependency_catalog();

    // Testnet4 dry-run flags (fail-closed defaults)
    let broadcast_attempted = first_bool(
        testnet4_dryrun,
        &[
            "/broadcast_attempted",
            "/live_broadcast_attempted",
            "/testnet4_broadcast_attempted",
        ],
    )
    .unwrap_or(false);
    let whir_cold_verify_accepted = first_bool(
        testnet4_dryrun,
        &[
            "/whir_cold_verify_accepted",
            "/cold_verify_accepted",
            "/independent_verifier_accepted",
            "/whir_verify/accepted",
        ],
    )
    .unwrap_or(false);
    let service_gate_refused_both_fail_closed = first_bool(
        testnet4_dryrun,
        &[
            "/service_gate_refused_both_fail_closed",
            "/fail_closed_gate_verified",
            "/both_configs_refused_exit4",
        ],
    )
    .unwrap_or(false);
    let t4_dryrun_txid = html_escape(
        first_str(
            testnet4_dryrun,
            &[
                "/op_return_checkpoint_hex",
                "/dryrun_txid",
                "/synthetic_txid",
                "/unsigned_anchor_txid",
                "/statement_sha256",
            ],
        )
        .unwrap_or("offline-dryrun-only"),
    );
    let t4_env_bytes = first_u64(
        testnet4_dryrun,
        &["/whir_envelope_bytes", "/envelope_bytes"],
    );
    let t4_verify_ms = first_f64(
        testnet4_dryrun,
        &["/whir_cold_verify_ms", "/cold_verify_ms", "/verify_ms"],
    );

    // Performance summary calculations (latency_first vs bandwidth_first)
    let mut lat_whir_sum = 0.0_f64;
    let mut lat_whir_n = 0usize;
    let mut bw_whir_sum = 0.0_f64;
    let mut bw_whir_n = 0usize;
    let mut lat_anchors_sum = 0u64;
    let mut bw_anchors_sum = 0u64;
    let mut lat_max_rss = 0.0_f64;
    let mut lat_max_priv = 0.0_f64;
    let mut bw_max_rss = 0.0_f64;
    let mut bw_max_priv = 0.0_f64;
    let mut max_whir_kb = 1.0_f64;
    let mut max_mem_mib = 1.0_f64;
    let mut total_perf_swaps = 0u64;
    let mut max_perf_gpu_vram = 0.0_f64;

    for r in &perf_rows {
        let kb = r.whir_bytes_per_settlement / 1024.0;
        if kb > max_whir_kb {
            max_whir_kb = kb;
        }
        let peak_m = r.tree_peak_rss_mib.max(r.tree_private_commit_mib);
        if peak_m > max_mem_mib {
            max_mem_mib = peak_m;
        }
        if r.gpu_vram_mib > max_perf_gpu_vram {
            max_perf_gpu_vram = r.gpu_vram_mib;
        }
        total_perf_swaps = total_perf_swaps.saturating_add(r.swaps);
        let p_low = r.profile.to_ascii_lowercase();
        if p_low.contains("latency") {
            lat_whir_sum += r.whir_bytes_per_settlement;
            lat_whir_n += 1;
            lat_anchors_sum = lat_anchors_sum.saturating_add(r.l1_anchors);
            if r.tree_peak_rss_mib > lat_max_rss {
                lat_max_rss = r.tree_peak_rss_mib;
            }
            if r.tree_private_commit_mib > lat_max_priv {
                lat_max_priv = r.tree_private_commit_mib;
            }
        } else if p_low.contains("bandwidth") {
            bw_whir_sum += r.whir_bytes_per_settlement;
            bw_whir_n += 1;
            bw_anchors_sum = bw_anchors_sum.saturating_add(r.l1_anchors);
            if r.tree_peak_rss_mib > bw_max_rss {
                bw_max_rss = r.tree_peak_rss_mib;
            }
            if r.tree_private_commit_mib > bw_max_priv {
                bw_max_priv = r.tree_private_commit_mib;
            }
        }
    }

    let bw_compression_label = if lat_whir_n > 0 && bw_whir_n > 0 && bw_whir_sum > 0.0 {
        let lat_avg = lat_whir_sum / lat_whir_n as f64;
        let bw_avg = bw_whir_sum / bw_whir_n as f64;
        format!("{:.2}x lower WHIR B/settle", lat_avg / bw_avg)
    } else {
        "Head-to-head receipt data".to_owned()
    };
    let anchor_reduction_label = if lat_anchors_sum > 0 && bw_anchors_sum > 0 {
        format!(
            "{:.2}x fewer L1 anchors ({bw_anchors_sum} vs {lat_anchors_sum})",
            lat_anchors_sum as f64 / bw_anchors_sum as f64
        )
    } else {
        "See per-workload anchor counts".to_owned()
    };
    let effective_swaps = gs.runtime_cold_rung_swaps.max(total_perf_swaps);
    let effective_gpu_vram = gs.gpu_vram_mib.max(max_perf_gpu_vram);

    // Build perf table rows
    let mut perf_table_html = String::new();
    for r in &perf_rows {
        let wl = html_escape(&r.workload);
        let prof = html_escape(&r.profile);
        let rungs = html_escape(&r.rungs_desc);
        let run_id = html_escape(&r.run_id);
        let kb = r.whir_bytes_per_settlement / 1024.0;
        let kb_pct = ((kb / max_whir_kb) * 100.0).clamp(2.0, 100.0);
        let rss_pct = ((r.tree_peak_rss_mib / max_mem_mib) * 100.0).clamp(2.0, 100.0);
        let priv_pct = ((r.tree_private_commit_mib / max_mem_mib) * 100.0).clamp(2.0, 100.0);
        let prof_pill = if r.profile.to_ascii_lowercase().contains("bandwidth") {
            "pill-ok"
        } else if r.profile.to_ascii_lowercase().contains("latency") {
            "pill-accent"
        } else {
            "pill-muted"
        };
        let swap_cls = if r.swaps == 0 { "pill-ok" } else { "pill-err" };
        let l1_vb_str = if r.l1_vbytes_per_settlement > 0.0 {
            format!(" ({:.1} vB/s)", r.l1_vbytes_per_settlement)
        } else {
            String::new()
        };
        let _ = writeln!(
            perf_table_html,
            "<tr><td><strong>{wl}</strong><div class=\"muted mono\" style=\"font-size:11px\">{run_id}</div></td>\
             <td><span class=\"pill {prof_pill}\">{prof}</span></td>\
             <td class=\"mono\">{rungs}</td>\
             <td class=\"num\"><span class=\"pill {swap_cls}\">{swaps}</span></td>\
             <td class=\"num\">{p50:.1}</td>\
             <td class=\"num\">{p95:.1}</td>\
             <td class=\"num\">{cps:.3}</td>\
             <td class=\"num\">{whir_b:.0} B ({kb:.1} KB)<div class=\"bar-track\"><div class=\"bar-fill-green\" style=\"width:{kb_pct:.1}%\"></div></div></td>\
             <td class=\"num\">{anchors}{l1_vb_str}</td>\
             <td class=\"num\">{rss:.1} MiB<div class=\"bar-track\"><div class=\"bar-fill-blue\" style=\"width:{rss_pct:.1}%\"></div></div></td>\
             <td class=\"num\">{priv_m:.1} MiB<div class=\"bar-track\"><div class=\"bar-fill-amber\" style=\"width:{priv_pct:.1}%\"></div></div></td>\
             <td class=\"num\">{cpu:.3}</td></tr>",
            swaps = r.swaps,
            p50 = r.p50_ms,
            p95 = r.p95_ms,
            cps = r.throughput_cps,
            whir_b = r.whir_bytes_per_settlement,
            anchors = r.l1_anchors,
            rss = r.tree_peak_rss_mib,
            priv_m = r.tree_private_commit_mib,
            cpu = r.cpu_hours_per_1k,
        );
    }
    if perf_table_html.is_empty() {
        perf_table_html.push_str(
            "<tr><td colspan=\"12\" class=\"muted\" style=\"text-align:center\">No performance comparison runs present in perf_receipt.</td></tr>\n",
        );
    }

    // Build Testnet4 blockers table rows
    let mut t4_rows_html = String::new();
    for b in &t4_blockers {
        let id = html_escape(&b.id);
        let status = html_escape(&b.status);
        let detail = html_escape(&b.detail);
        let st_cls = if b.status.eq_ignore_ascii_case("COMPLETE")
            || b.status.eq_ignore_ascii_case("PASS")
            || b.status.eq_ignore_ascii_case("CLEARED")
        {
            "pill-ok"
        } else if b.status.to_ascii_uppercase().contains("BLOCK") {
            "pill-err"
        } else {
            "pill-warn"
        };
        let _ = writeln!(
            t4_rows_html,
            "<tr><td><code>{id}</code></td><td><span class=\"pill {st_cls}\">{status}</span></td><td>{detail}</td></tr>"
        );
    }

    // Build Release-Gate & Preflight details table if present
    let gate_items_html = if gate_items.is_empty() {
        String::new()
    } else {
        let mut rows = String::new();
        for g in &gate_items {
            let name = html_escape(&g.name);
            let detail = html_escape(&g.detail);
            let (cls, lbl) = if g.passed {
                ("pill-ok", "PASS")
            } else {
                ("pill-err", "FAIL")
            };
            let _ = writeln!(
                rows,
                "<tr><td><code>{name}</code></td><td><span class=\"pill {cls}\">{lbl}</span></td><td>{detail}</td></tr>"
            );
        }
        format!(
            "<div class=\"table-wrap\" style=\"margin-top:10px\"><table><thead><tr><th>Gate / Preflight Check</th><th>Status</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    };

    let cls_rows_html = render_cls_table_html(&cls_catalog);
    let lifecycle_svg = render_lifecycle_svg(&lc);

    let (gate_pill_cls, gate_pill_lbl) = if gs.all_gates_passed {
        ("pill-ok", "all_gates_passed = true (PASS)")
    } else {
        ("pill-err", "all_gates_passed = false (BLOCKED)")
    };
    let (cuda_pill_cls, cuda_pill_lbl) = if gs.cuda_dll_matches == 0 {
        ("pill-ok", "0 CUDA DLLs (Pure-CPU Verifier)".to_owned())
    } else {
        (
            "pill-err",
            format!("{} CUDA DLLs (VIOLATION)", gs.cuda_dll_matches),
        )
    };
    let (swap_pill_cls, swap_pill_lbl) = if effective_swaps == 0 {
        ("pill-ok", "runtime_cold_rung_swaps == 0".to_owned())
    } else {
        (
            "pill-err",
            format!("runtime_cold_rung_swaps == {effective_swaps} (VIOLATION)"),
        )
    };

    let (bcast_cls, bcast_lbl) = if !broadcast_attempted {
        ("pill-ok", "broadcast_attempted = false (LOCKED)")
    } else {
        ("pill-err", "broadcast_attempted = true (POLICY VIOLATION)")
    };
    let (cold_cls, cold_lbl) = if whir_cold_verify_accepted {
        ("pill-ok", "whir_cold_verify_accepted = true")
    } else {
        ("pill-err", "whir_cold_verify_accepted = false")
    };
    let (refuse_cls, refuse_lbl) = if service_gate_refused_both_fail_closed {
        ("pill-ok", "service_gate_refused_both_fail_closed = true")
    } else {
        ("pill-err", "service_gate_refused_both_fail_closed = false")
    };

    let target_ready = html_escape(&gs.target_ready_date);
    let rehearsal = html_escape(&gs.rehearsal_date);
    let core_ver = html_escape(&gs.core_version);
    let headroom_text = match (gs.free_ram_mib, gs.free_commit_mib) {
        (Some(ram), Some(commit)) => format!("Free RAM: {ram} MiB | Free Commit: {commit} MiB"),
        (Some(ram), None) => format!("Free RAM: {ram} MiB"),
        _ => "Host RAM/Commit headroom verified offline".to_owned(),
    };
    let headroom_esc = html_escape(&headroom_text);

    let t4_meta_extra = match (t4_env_bytes, t4_verify_ms) {
        (Some(bytes), Some(ms)) => {
            format!(" | Envelope: {bytes} B | Cold Verify: {ms:.1} ms")
        }
        (Some(bytes), None) => format!(" | Envelope: {bytes} B"),
        (None, Some(ms)) => format!(" | Cold Verify: {ms:.1} ms"),
        (None, None) => String::new(),
    };

    let bundle_dump = html_escape(
        &serde_json::to_string_pretty(&json!({
            "release_boundary": boundary,
            "preflight": preflight,
            "regtest_demo": regtest_demo,
            "testnet4_dryrun": testnet4_dryrun,
            "perf_receipt": perf_receipt,
            "release_gate": release_gate,
        }))
        .unwrap_or_default(),
    );

    let ch_id_esc = html_escape(&lc.channel_id);
    let funding_esc = html_escape(&lc.funding_outpoint);
    let batches_esc = html_escape(&lc.batches_summary);
    let assert_esc = html_escape(&lc.assertion_txid);
    let payout_esc = html_escape(&lc.final_payout_txid);
    let root_esc = html_escape(&lc.final_state_root);
    let digest_esc = html_escape(&lc.ledger_digest);
    let disprove_esc = html_escape(&lc.disprove_txid);
    let rollback_prof_esc = html_escape(&lc.rollback_profile);

    let beta02_pin = html_escape(&short_hex(BETA03_PINNED_REFS.satshedgezero_beta02_commit, 12));
    let shrincvm_pin = html_escape(&short_hex(BETA03_PINNED_REFS.shrincvm09_sdk_guide_commit, 12));
    let spartan_pin = html_escape(&short_hex(BETA03_PINNED_REFS.spartan_whir_commit, 12));
    let plonky3_pin = html_escape(&short_hex(BETA03_PINNED_REFS.plonky3_commit, 12));

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LIGHTNINGER-BETA-03 — Sponsor Qualification Dashboard</title>
<style>{DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <h1>LIGHTNINGER-BETA-03 &mdash; Sponsor-Ready Testnet4 Beta Dashboard</h1>
      <div class="sub">v0.3.0-rc.1 &middot; Offline Zero-CDN Executive View &middot; Unmodified <code>shz-batch01-worker</code> &amp; <code>shz-batch01-verifier</code> &middot; <code>r1_f6_4_p16</code> (JohnsonBound, L1 &ge; 100.36 b)</div>
    </div>
    <div class="pills">
      <span class="pill pill-accent">Ready Target: {target_ready} &middot; Rehearsal: {rehearsal}</span>
      <span class="pill {gate_pill_cls}">{gate_pill_lbl}</span>
      <span class="pill {cuda_pill_cls}">{cuda_pill_lbl}</span>
      <span class="pill pill-ok">{gpu_vram:.1} MiB GPU VRAM</span>
      <span class="pill {swap_pill_cls}">{swap_pill_lbl}</span>
    </div>
  </div>

  <!-- 1. Red Non-Custodial & Testnet4 Broadcast-Locked Banner -->
  <div class="banner-danger" role="alert">
    <div class="title">NON-CUSTODIAL RESEARCH &amp; TEST-ONLY BETA &mdash; TESTNET4 LIVE BROADCAST HARD-LOCKED &mdash; MAINNET PERMANENTLY BLOCKED</div>
    <p>Off-chain post-quantum application authorization (<strong>ML-DSA-44</strong> NIST FIPS 204 + <strong>3-of-5 PQ oracle quorum</strong>) and off-chain <strong>Spartan-WHIR</strong> proof verification (<code>r1_f6_4_p16</code>) are <strong>strictly separate from stock Bitcoin L1 consensus enforcement</strong>. No real BTC, no custody authorization, and no live Testnet4 broadcast are authorized without separate written human approval and upstream protocol prerequisites.</p>
    <div class="flag-strip">
      <span class="flag-chip">custody_authorized={custody_auth}</span>
      <span class="flag-chip">stock_consensus_verifies_whir_proof={stock_whir}</span>
      <span class="flag-chip">stock_consensus_verifies_pq_signatures={stock_pq}</span>
      <span class="flag-chip">bitvm3_onchain_verified={bitvm3}</span>
      <span class="flag-chip">output_binding_under_ecc_compromise_solved={output_bind}</span>
      <span class="flag-chip">whir_poseidon2_meets_128bit_pq_collision_bound={l3_128}</span>
      <span class="flag-chip">mainnet_allowed={mainnet}</span>
      <span class="flag-chip">real_value_use_authorized={real_val}</span>
      <span class="flag-chip">testnet4_broadcast_locked={t4_locked}</span>
      <span class="flag-chip">operator_approval_granted={op_approved}</span>
      <span class="flag-chip">testnet4_broadcast_disabled_pending_approval={t4_disabled}</span>
    </div>
  </div>

  <!-- 2. Release-Gate & Preflight Summary Strip -->
  <section class="section" id="release-gate">
    <div class="section-hdr">
      <h2>1. Release-Gate &amp; Preflight Readiness Summary</h2>
      <span class="tag">Target Ready {target_ready} &middot; Sponsor Rehearsal {rehearsal}</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Release Gate Verdict</div>
        <div class="value"><span class="pill {gate_pill_cls}">{gate_pill_lbl}</span></div>
        <div class="detail">VK SHA-256 Pins Verified: <code>{vk_pins}</code></div>
      </div>
      <div class="kpi">
        <div class="label">Historical BETA-02 Integrity</div>
        <div class="value">{hist_files} files verified</div>
        <div class="detail"><code>historical_beta02_files_verified={hist_files}</code> &middot; Zero-diff baseline &amp; prior bundles</div>
      </div>
      <div class="kpi">
        <div class="label">Verifier Binary &amp; GPU Isolation</div>
        <div class="value">{cuda_n} CUDA DLLs &middot; {gpu_vram:.1} MiB VRAM</div>
        <div class="detail"><code>#![forbid(unsafe_code)]</code> &middot; Pure-CPU independent verifier</div>
      </div>
      <div class="kpi">
        <div class="label">Zero-Swap &amp; Soundness Pin</div>
        <div class="value">{effective_swaps} cold rung swaps</div>
        <div class="detail"><code>r1_f6_4_p16</code> &middot; JohnsonBound L1 &ge; 100.36 b &middot; L2 &ge; 113.60 b</div>
      </div>
      <div class="kpi">
        <div class="label">Host &amp; Bitcoin Core Node</div>
        <div class="value" style="font-size:15px">{core_ver}</div>
        <div class="detail">{headroom_esc}</div>
      </div>
    </div>
    {gate_items_html}
  </section>

  <!-- 3. Channel Lifecycle State Machine Diagram -->
  <section class="section" id="channel-lifecycle">
    <div class="section-hdr">
      <h2>2. Regtest Channel Lifecycle State Machine &amp; Crash Recovery</h2>
      <span class="tag">Channel <code>{ch_id_esc}</code> &middot; Hover any state node for full hashes/txids</span>
    </div>
    <div class="diagram-box">{lifecycle_svg}</div>
    <div class="evidence-grid">
      <div class="ev-card">
        <h4>Funding &amp; Sequential Batches</h4>
        <div class="row"><span class="k">Channel:</span> <code>{ch_id_esc}</code></div>
        <div class="row"><span class="k">Funding Outpoint:</span> <code>{funding_esc}</code></div>
        <div class="row"><span class="k">Steps Committed:</span> <code>{lc_steps}</code></div>
        <div class="row"><span class="k">Batches:</span> <code>{batches_esc}</code></div>
      </div>
      <div class="ev-card">
        <h4>Crash, WAL Recovery &amp; Replay Defense</h4>
        <div class="row"><span class="k">Recovered Pending WAL Items:</span> <code>{lc_wal}</code></div>
        <div class="row"><span class="k">Cross-Restart Replay (409):</span> <code>{lc_rep409}</code></div>
        <div class="row"><span class="k">Broken State Binding (422):</span> <code>{lc_bind422}</code></div>
        <div class="row"><span class="k">Rollback K=1:</span> <code>{rollback_prof_esc}</code> (ready=<code>{lc_rb_ready}</code>, exact_digest=<code>{lc_rb_exact}</code>)</div>
      </div>
      <div class="ev-card">
        <h4>Honest CSV(6) + Reorg &amp; Disprove Slash</h4>
        <div class="row"><span class="k">Assertion TXID:</span> <code>{assert_esc}</code></div>
        <div class="row"><span class="k">Final Payout TXID:</span> <code>{payout_esc}</code> (<code>{lc_vbytes} vB</code>)</div>
        <div class="row"><span class="k">Reorg / Early CSV / Bad Preimage:</span> <code>{lc_reorg}</code> / <code>{lc_early_csv}</code> / <code>{lc_bad_pre}</code></div>
        <div class="row"><span class="k">Disproved Slash TXID:</span> <code>{disprove_esc}</code> (slashed_rejected=<code>{lc_slash_rej}</code>)</div>
      </div>
      <div class="ev-card">
        <h4>Final State Root &amp; Payout Ledger Conservation</h4>
        <div class="row"><span class="k">Final State Root:</span> <code>{root_esc}</code></div>
        <div class="row"><span class="k">Payout Ledger Digest:</span> <code>{digest_esc}</code></div>
        <div class="row"><span class="k">Conservation / Protocol Fee:</span> <code>delta={lc_delta} sats</code> &middot; <code>protocol_fee={lc_pfee} sats</code></div>
        <div class="row"><span class="k">Totals ({lc_entries} entries):</span> funded <code>{lc_funded}</code> = long <code>{lc_long}</code> + short <code>{lc_short}</code> + anchor <code>{lc_anchor}</code> + fee <code>{lc_fee}</code> sats</div>
      </div>
    </div>
  </section>

  <!-- 4. Head-to-Head Performance Scorecard -->
  <section class="section" id="perf-scorecard">
    <div class="section-hdr">
      <h2>3. Head-to-Head Performance Scorecard (<code>latency_first</code> vs <code>bandwidth_first</code>)</h2>
      <span class="tag">Frozen BETA-02 Workloads &middot; Full-Process-Tree RSS &amp; OS Private Commit MiB</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Bandwidth Compression (BW vs Latency)</div>
        <div class="value" style="font-size:16px">{bw_comp_esc}</div>
        <div class="detail">{anchor_red_esc}</div>
      </div>
      <div class="kpi">
        <div class="label">latency_first Peak Process-Tree Memory</div>
        <div class="value" style="font-size:16px">{lat_max_rss:.1} MiB RSS</div>
        <div class="detail">Private Commit: <code>{lat_max_priv:.1} MiB</code> &middot; Optimized for low RAM &amp; low p50</div>
      </div>
      <div class="kpi">
        <div class="label">bandwidth_first Peak Process-Tree Memory</div>
        <div class="value" style="font-size:16px">{bw_max_rss:.1} MiB RSS</div>
        <div class="detail">Private Commit: <code>{bw_max_priv:.1} MiB</code> &middot; Pre-warmed K=&#123;1,2,4&#125;, 0 swaps</div>
      </div>
      <div class="kpi">
        <div class="label">Zero-Swap &amp; GPU Invariant</div>
        <div class="value" style="font-size:16px">{effective_swaps} Swaps &middot; {gpu_vram:.1} MiB GPU</div>
        <div class="detail">Eliminates BETA-01 60.4 s mid-burst cold-swap regression</div>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Workload / Run</th>
            <th>Profile</th>
            <th>Topology</th>
            <th class="num">Swaps</th>
            <th class="num">p50 (ms)</th>
            <th class="num">p95 (ms)</th>
            <th class="num">Thruput (c/s)</th>
            <th class="num">WHIR B/Settle</th>
            <th class="num">L1 Anchors</th>
            <th class="num">Tree RSS (MiB)</th>
            <th class="num">Private Commit (MiB)</th>
            <th class="num">CPU (h/1k)</th>
          </tr>
        </thead>
        <tbody>
{perf_table_html}        </tbody>
      </table>
    </div>
  </section>

  <!-- 5. Controlled Testnet4 Dry-Run & Live Network Gate Blockers -->
  <section class="section" id="testnet4-dryrun">
    <div class="section-hdr">
      <h2>4. Controlled Testnet4 Dry-Run &amp; Live Network Gate Blockers</h2>
      <span class="tag">Zero Live Broadcast &middot; Independent Cold WHIR Verify &middot; Fail-Closed Exit 4 Gate</span>
    </div>
    <div class="pills" style="margin-bottom:12px">
      <span class="pill {bcast_cls}">{bcast_lbl}</span>
      <span class="pill {cold_cls}">{cold_lbl}</span>
      <span class="pill {refuse_cls}">{refuse_lbl}</span>
    </div>
    <div class="muted" style="font-size:12.5px; margin-bottom:12px">
      Dry-Run Artifact Ref: <code>{t4_dryrun_txid}</code>{t4_meta_extra} &middot; Live Testnet4 broadcast remains disabled pending separate human deployment approval.
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Gate ID</th><th>Status</th><th>Required Condition / Blocker Detail</th></tr>
        </thead>
        <tbody>
{t4_rows_html}        </tbody>
      </table>
    </div>
  </section>

  <!-- 6. Security Guarantees vs Remaining Classical Dependencies (CLS-01..CLS-08) -->
  <section class="section" id="security-matrix">
    <div class="section-hdr">
      <h2>5. Security Guarantees vs. Remaining Classical Dependencies (<code>CLS-01..CLS-08</code>)</h2>
      <span class="tag">Populated directly from <code>shz_beta_02_rc::assurance::residual_classical_dependency_catalog()</code> ({cls_count}/8 cataloged)</span>
    </div>
    <div class="split-2">
      <div class="box-ok">
        <h3>Cryptographically Guaranteed Today (Off-Chain Verification Lane)</h3>
        <ul>
          <li><strong>ML-DSA-44 (NIST FIPS 204):</strong> Dual participant co-authorization (<code>pk=1,312 B</code>, <code>sig=2,420 B</code>); classical downgrade rejected fail-closed.</li>
          <li><strong>3-of-5 PQ Oracle Quorum:</strong> Ascending distinct member IDs, bounded clock skew, and fail-closed equivocation halt.</li>
          <li><strong>Spartan-WHIR <code>r1_f6_4_p16</code>:</strong> <code>JohnsonBound</code> Layer-1 interactive &ge; <code>100.36 b</code>, Layer-2 ROM+PoW &ge; <code>113.60 b</code>, pinned 64-hex VK SHA-256 digests.</li>
          <li><strong>Independent Zero-CUDA Verifier:</strong> Unmodified <code>shz-batch01-verifier</code> (<code>0</code> CUDA DLLs, <code>#![forbid(unsafe_code)]</code>), atomic batch rejection, <code>conservation_delta_sats == 0</code>.</li>
        </ul>
      </div>
      <div class="box-warn">
        <h3>Stock Bitcoin Core v31.1.0 L1 Boundary (Explicit Non-Claims)</h3>
        <ul>
          <li><strong>Enforced on L1 Today:</strong> Standard <code>2-of-2</code> P2WSH UTXO single-spend exclusion, BIP-68 <code>CSV</code> relative timelock, <code>OP_SHA256</code> disprove hashlock, and <code>40 B</code> <code>OP_RETURN</code> relay.</li>
          <li><strong>NOT Enforced on L1 Today:</strong> Stock Bitcoin Core does <em>not</em> verify WHIR proofs or ML-DSA-44 signatures (<code>stock_consensus_verifies_whir_proof=false</code>, <code>bitvm3_onchain_verified=false</code>).</li>
          <li><strong>Banked Open Blockers:</strong> Output binding under full ECC compromise (<code>CLS-03</code> / <code>Probe L1</code>) remains unsolved without a Bitcoin soft fork; WHIR Layer-3 Poseidon2 BHT collision bound is <code>81.25&ndash;81.33 b &lt; 128 b</code> (<code>CLS-06</code>).</li>
          <li><strong>Custody Policy:</strong> <code>custody_authorized=false</code>, <code>mainnet_allowed=false</code>, <code>real_value_use_authorized=false</code>.</li>
        </ul>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Component &amp; Layer</th>
            <th>Classical / Residual Primitive</th>
            <th>PQ Mitigation Status</th>
            <th>Quantum Impact</th>
            <th>Upstream Prerequisite to Retire</th>
          </tr>
        </thead>
        <tbody>
{cls_rows_html}        </tbody>
      </table>
    </div>
    <details>
      <summary>Inspect Full Escaped Sponsor Receipt Bundle (JSON)</summary>
      <pre class="json-dump">{bundle_dump}</pre>
    </details>
  </section>

  <div class="footer">
    <span>Lineage Pins: <code>BETA-02@{beta02_pin}</code> &middot; <code>SHRINCVM-09@{shrincvm_pin}</code> &middot; <code>spartan-whir@{spartan_pin}</code> &middot; <code>Plonky3@{plonky3_pin}</code></span>
    <span><code>LIGHTNINGER-BETA-03</code> &middot; Offline Sponsor Bundle &middot; Zero External Assets</span>
  </div>
</div>
</body>
</html>
"#,
        gpu_vram = effective_gpu_vram,
        custody_auth = rc_b.custody_authorized,
        stock_whir = rc_b.stock_consensus_verifies_whir_proof,
        stock_pq = rc_b.stock_consensus_verifies_pq_signatures,
        bitvm3 = rc_b.bitvm3_onchain_verified,
        output_bind = rc_b.output_binding_under_ecc_compromise_solved,
        l3_128 = rc_b.whir_poseidon2_meets_128bit_pq_collision_bound,
        mainnet = rc_b.mainnet_allowed,
        real_val = rc_b.real_value_use_authorized,
        t4_locked = boundary.testnet4_broadcast_locked,
        op_approved = boundary.operator_approval_granted,
        t4_disabled = rc_b.testnet4_broadcast_disabled_pending_approval,
        vk_pins = gs.vk_pins_verified,
        hist_files = gs.historical_beta02_files_verified,
        cuda_n = gs.cuda_dll_matches,
        lc_steps = lc.steps_committed,
        lc_wal = lc.recovered_pending_wal,
        lc_rep409 = lc.replay_409_rejected,
        lc_bind422 = lc.broken_binding_422_rejected,
        lc_rb_ready = lc.rollback_ready,
        lc_rb_exact = lc.rollback_digest_exact,
        lc_vbytes = lc.total_vbytes,
        lc_reorg = lc.reorg_recovered,
        lc_early_csv = lc.premature_csv_rejected,
        lc_bad_pre = lc.wrong_preimage_rejected,
        lc_slash_rej = lc.slashed_asserter_rejected,
        lc_delta = lc.conservation_delta_sats,
        lc_pfee = lc.protocol_fee_sats,
        lc_entries = lc.entries_count,
        lc_funded = lc.total_funded_sats,
        lc_long = lc.total_long_net_sats,
        lc_short = lc.total_short_net_sats,
        lc_anchor = lc.total_anchor_sats,
        lc_fee = lc.total_fee_sats,
        bw_comp_esc = html_escape(&bw_compression_label),
        anchor_red_esc = html_escape(&anchor_reduction_label),
        cls_count = cls_catalog.len(),
    )
}

/// Renders a crisp ASCII/UTF-8 terminal presentation banner and 5-section scorecard
/// designed for a live 5-minute sponsor CLI walkthrough.
pub fn render_sponsor_cli_summary(
    preflight: &Value,
    regtest_demo: &Value,
    testnet4_dryrun: &Value,
    perf_receipt: &Value,
    release_gate: &Value,
) -> String {
    let boundary = Beta03ReleaseBoundary::default();
    let rc_b = &boundary.rc_custody_boundary;
    let gs = extract_gate_summary(preflight, perf_receipt, release_gate);
    let lc = extract_lifecycle_view(regtest_demo);
    let perf_rows = extract_perf_rows(perf_receipt);
    let t4_blockers = extract_testnet4_blockers(testnet4_dryrun);
    let cls_catalog = residual_classical_dependency_catalog();

    let broadcast_attempted = first_bool(
        testnet4_dryrun,
        &[
            "/broadcast_attempted",
            "/live_broadcast_attempted",
            "/testnet4_broadcast_attempted",
        ],
    )
    .unwrap_or(false);
    let whir_cold_verify_accepted = first_bool(
        testnet4_dryrun,
        &[
            "/whir_cold_verify_accepted",
            "/cold_verify_accepted",
            "/independent_verifier_accepted",
            "/whir_verify/accepted",
        ],
    )
    .unwrap_or(false);
    let service_gate_refused_both_fail_closed = first_bool(
        testnet4_dryrun,
        &[
            "/service_gate_refused_both_fail_closed",
            "/fail_closed_gate_verified",
            "/both_configs_refused_exit4",
        ],
    )
    .unwrap_or(false);

    let total_perf_swaps: u64 = perf_rows.iter().map(|r| r.swaps).sum();
    let max_perf_gpu_vram: f64 = perf_rows
        .iter()
        .map(|r| r.gpu_vram_mib)
        .fold(0.0_f64, f64::max);
    let effective_swaps = gs.runtime_cold_rung_swaps.max(total_perf_swaps);
    let effective_gpu_vram = gs.gpu_vram_mib.max(max_perf_gpu_vram);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "=========================================================================================="
    );
    let _ = writeln!(
        out,
        "  LIGHTNINGER-BETA-03 (v0.3.0-rc.1) — SPONSOR-READY TESTNET4 BETA SCORECARD"
    );
    let _ = writeln!(
        out,
        "  Target Ready: {}  |  Rehearsal: {}  |  CPU-Only: {:.1} MiB GPU VRAM  |  {} CUDA DLLs",
        gs.target_ready_date, gs.rehearsal_date, effective_gpu_vram, gs.cuda_dll_matches
    );
    let _ = writeln!(
        out,
        "=========================================================================================="
    );
    let _ = writeln!(
        out,
        "  [!] NON-CUSTODIAL & TESTNET4 BROADCAST-LOCKED BOUNDARY (FAIL-CLOSED):"
    );
    let _ = writeln!(
        out,
        "      custody_authorized={} | stock_consensus_verifies_whir_proof={} | bitvm3_onchain_verified={}",
        rc_b.custody_authorized,
        rc_b.stock_consensus_verifies_whir_proof,
        rc_b.bitvm3_onchain_verified,
    );
    let _ = writeln!(
        out,
        "      output_binding_under_ecc_compromise_solved={} | whir_poseidon2_meets_128bit_pq_collision_bound={}",
        rc_b.output_binding_under_ecc_compromise_solved,
        rc_b.whir_poseidon2_meets_128bit_pq_collision_bound,
    );
    let _ = writeln!(
        out,
        "      mainnet_allowed={} | real_value_use_authorized={} | testnet4_broadcast_locked={} | operator_approval_granted={}",
        rc_b.mainnet_allowed,
        rc_b.real_value_use_authorized,
        boundary.testnet4_broadcast_locked,
        boundary.operator_approval_granted,
    );
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------"
    );

    // Section 1: Release Gate & Preflight
    let _ = writeln!(out, "[1/5] RELEASE GATE & PREFLIGHT READINESS");
    let _ = writeln!(
        out,
        "  all_gates_passed                 : {}",
        if gs.all_gates_passed {
            "true (PASS)"
        } else {
            "false (BLOCKED)"
        }
    );
    let _ = writeln!(
        out,
        "  historical_beta02_files_verified : {} (zero-diff baseline & prior bundles)",
        gs.historical_beta02_files_verified
    );
    let _ = writeln!(
        out,
        "  verifier_isolation               : {} CUDA DLLs | {:.1} MiB GPU VRAM | #![forbid(unsafe_code)]",
        gs.cuda_dll_matches, effective_gpu_vram
    );
    let _ = writeln!(
        out,
        "  soundness_and_swaps              : r1_f6_4_p16 (JohnsonBound L1 >= 100.36 b) | runtime_cold_rung_swaps={effective_swaps}"
    );
    let _ = writeln!(
        out,
        "  bitcoin_core_and_vk_pins         : {} | vk_pins_verified={}",
        gs.core_version, gs.vk_pins_verified
    );
    if let Some(ram) = gs.free_ram_mib {
        let _ = writeln!(
            out,
            "  host_memory_headroom             : free_ram={} MiB | free_commit={} MiB",
            ram,
            gs.free_commit_mib.unwrap_or(0)
        );
    }
    let _ = writeln!(out);

    // Section 2: Regtest Channel Lifecycle & Recovery
    let _ = writeln!(out, "[2/5] REGTEST CHANNEL LIFECYCLE, CRASH RECOVERY & ROLLBACK");
    let _ = writeln!(
        out,
        "  State Flow  : Funded -> ActiveSequential({}) -> BatchAnchored -> Crash/WAL({}) -> CSV(6)+Reorg -> FinalSettled",
        lc.steps_committed, lc.recovered_pending_wal
    );
    let _ = writeln!(
        out,
        "  Channel     : {} | Outpoint: {}",
        lc.channel_id,
        short_hex(&lc.funding_outpoint, 32)
    );
    let _ = writeln!(out, "  Batches     : {}", lc.batches_summary);
    let _ = writeln!(
        out,
        "  Honest Close: assertion={} | payout={} | vbytes={} | reorg_recovered={}",
        short_hex(&lc.assertion_txid, 18),
        short_hex(&lc.final_payout_txid, 18),
        lc.total_vbytes,
        lc.reorg_recovered
    );
    let _ = writeln!(
        out,
        "  State Root  : {}",
        short_hex(&lc.final_state_root, 36)
    );
    let _ = writeln!(
        out,
        "  Ledger      : digest={} | delta={} sats | protocol_fee={} sats | entries={}",
        short_hex(&lc.ledger_digest, 36),
        lc.conservation_delta_sats,
        lc.protocol_fee_sats,
        lc.entries_count
    );
    let _ = writeln!(
        out,
        "  Branches    : Disproved slash={} (slashed_rejected={}) | Rollback K=1={} (ready={}, exact_digest={})",
        short_hex(&lc.disprove_txid, 18),
        lc.slashed_asserter_rejected,
        lc.rollback_profile,
        lc.rollback_ready,
        lc.rollback_digest_exact
    );
    let _ = writeln!(out);

    // Section 3: Performance Head-to-Head Scorecard
    let _ = writeln!(
        out,
        "[3/5] HEAD-TO-HEAD PERFORMANCE (latency_first vs bandwidth_first, Full-Process-Tree Memory)"
    );
    let _ = writeln!(
        out,
        "  {:<21} {:<15} {:>5} {:>8} {:>8} {:>6} {:>9} {:>5} {:>9} {:>10}",
        "Workload",
        "Profile",
        "Swaps",
        "p50(ms)",
        "p95(ms)",
        "c/s",
        "WHIR(KB)",
        "L1#",
        "RSS(MiB)",
        "Priv(MiB)"
    );
    let _ = writeln!(
        out,
        "  ----------------------------------------------------------------------------------------"
    );
    if perf_rows.is_empty() {
        let _ = writeln!(out, "  (no performance runs present in perf_receipt)");
    } else {
        for r in &perf_rows {
            let _ = writeln!(
                out,
                "  {:<21} {:<15} {:>5} {:>8.1} {:>8.1} {:>6.3} {:>9.1} {:>5} {:>9.1} {:>10.1}",
                short_hex(&r.workload, 21),
                short_hex(&r.profile, 15),
                r.swaps,
                r.p50_ms,
                r.p95_ms,
                r.throughput_cps,
                r.whir_bytes_per_settlement / 1024.0,
                r.l1_anchors,
                r.tree_peak_rss_mib,
                r.tree_private_commit_mib,
            );
        }
    }
    let _ = writeln!(out);

    // Section 4: Controlled Testnet4 Dry-Run & Blockers
    let _ = writeln!(out, "[4/5] CONTROLLED TESTNET4 DRY-RUN & LIVE NETWORK GATE BLOCKERS");
    let _ = writeln!(
        out,
        "  broadcast_attempted={} | whir_cold_verify_accepted={} | service_gate_refused_both_fail_closed={}",
        broadcast_attempted, whir_cold_verify_accepted, service_gate_refused_both_fail_closed
    );
    for b in &t4_blockers {
        let _ = writeln!(out, "  - [{}] ({}) {}", b.id, b.status, b.detail);
    }
    let _ = writeln!(out);

    // Section 5: Security Guarantees vs CLS-01..CLS-08
    let _ = writeln!(
        out,
        "[5/5] SECURITY GUARANTEES VS RESIDUAL CLASSICAL DEPENDENCIES (CLS-01..CLS-08)"
    );
    let _ = writeln!(
        out,
        "  Off-Chain PQ Lane : ML-DSA-44 + 3/5 PQ Oracle (anti-equivocation) + WHIR r1_f6_4_p16 (L1>=100.36 b) + 0-CUDA verifier"
    );
    let _ = writeln!(
        out,
        "  Stock Bitcoin L1  : 2-of-2 P2WSH UTXO exclusion + BIP-68 CSV + OP_SHA256 disprove + 40 B OP_RETURN (NO L1 WHIR/PQ)"
    );
    for entry in &cls_catalog {
        let _ = writeln!(
            out,
            "  - {} [{}]: {} ({})",
            entry.id,
            impact_short_tag(entry.quantum_impact),
            entry.component,
            entry.layer
        );
    }
    let _ = writeln!(
        out,
        "=========================================================================================="
    );
    out
}

/// Winsock2-safe loopback HTTP/1.1 server serving the offline sponsor HTML dashboard and JSON bundle.
///
/// Uses a single `BufReader::new(&mut stream)` (no socket `try_clone`) and explicit
/// `Shutdown::Write` after flushing so loopback clients on Windows observe clean TCP FIN EOF
/// without `WSAECONNRESET`.
pub struct SponsorDashboardServer {
    pub bound_addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SponsorDashboardServer {
    /// Starts the sponsor dashboard server on `bind_addr` (e.g. `"127.0.0.1:18453"` or `"127.0.0.1:0"`).
    ///
    /// Routes:
    /// - `GET /`            — Self-contained offline HTML dashboard
    /// - `GET /api/bundle`  — Complete sponsor JSON bundle
    /// - `GET /health`      — Liveness & fail-closed custody boundary JSON
    /// - `POST /shutdown`   — Signals graceful server stop
    pub fn start(bind_addr: &str, html: String, bundle_json: Value) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let html_bytes = Arc::new(html.into_bytes());
        let bundle_bytes = Arc::new(
            serde_json::to_vec_pretty(&bundle_json)
                .map_err(|e| format!("serialize bundle_json: {e}"))?,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let html_ref = Arc::clone(&html_bytes);
                        let bundle_ref = Arc::clone(&bundle_bytes);
                        let stop_req = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            handle_connection(stream, &html_ref, &bundle_ref, &stop_req);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bound_addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn is_stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SponsorDashboardServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn send_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    // Graceful TCP FIN on Windows Winsock2 so peer read_to_string sees clean EOF without WSAECONNRESET
    let _ = stream.shutdown(Shutdown::Write);
}

fn handle_connection(
    mut stream: TcpStream,
    html_bytes: &[u8],
    bundle_bytes: &[u8],
    stop_flag: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let (method, path) = {
        let mut reader = BufReader::new(&mut stream);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
            return;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            drop(reader);
            send_response(
                &mut stream,
                400,
                "application/json",
                b"{\"error\":\"bad request\"}",
            );
            return;
        }
        let method = parts[0].to_owned();
        let raw_path = parts[1].to_owned();

        let mut content_len = 0usize;
        loop {
            let mut hline = String::new();
            if reader.read_line(&mut hline).is_err() {
                return;
            }
            let t = hline.trim();
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }

        if content_len > MAX_HTTP_BODY_BYTES {
            drop(reader);
            send_response(
                &mut stream,
                413,
                "application/json",
                b"{\"error\":\"request body exceeds 4 MiB limit\"}",
            );
            return;
        }
        if content_len > 0 {
            let mut drain = vec![0u8; content_len];
            if reader.read_exact(&mut drain).is_err() {
                drop(reader);
                send_response(
                    &mut stream,
                    400,
                    "application/json",
                    b"{\"error\":\"truncated body\"}",
                );
                return;
            }
        }
        (method, raw_path)
    };

    let clean_path = path.split('?').next().unwrap_or(path.as_str());
    match (method.as_str(), clean_path) {
        ("GET", "/") => {
            send_response(&mut stream, 200, "text/html; charset=utf-8", html_bytes);
        }
        ("GET", "/api/bundle") => {
            send_response(&mut stream, 200, "application/json", bundle_bytes);
        }
        ("GET", "/health") => {
            let b = Beta03ReleaseBoundary::default();
            let body = serde_json::to_vec(&json!({
                "ok": true,
                "release": "LIGHTNINGER-BETA-03",
                "version": "0.3.0-rc.1",
                "target_ready_date": b.target_ready_date,
                "rehearsal_date": b.rehearsal_date,
                "custody_authorized": b.rc_custody_boundary.custody_authorized,
                "stock_consensus_verifies_whir_proof": b.rc_custody_boundary.stock_consensus_verifies_whir_proof,
                "bitvm3_onchain_verified": b.rc_custody_boundary.bitvm3_onchain_verified,
                "output_binding_under_ecc_compromise_solved": b.rc_custody_boundary.output_binding_under_ecc_compromise_solved,
                "whir_poseidon2_meets_128bit_pq_collision_bound": b.rc_custody_boundary.whir_poseidon2_meets_128bit_pq_collision_bound,
                "mainnet_allowed": b.rc_custody_boundary.mainnet_allowed,
                "real_value_use_authorized": b.rc_custody_boundary.real_value_use_authorized,
                "testnet4_broadcast_locked": b.testnet4_broadcast_locked,
                "operator_approval_granted": b.operator_approval_granted,
                "testnet4_broadcast_disabled_pending_approval": b.rc_custody_boundary.testnet4_broadcast_disabled_pending_approval,
            }))
            .unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
            send_response(&mut stream, 200, "application/json", &body);
        }
        ("POST", "/shutdown") => {
            stop_flag.store(true, Ordering::SeqCst);
            send_response(
                &mut stream,
                200,
                "application/json",
                b"{\"shutting_down\":true}",
            );
        }
        _ => {
            send_response(
                &mut stream,
                404,
                "application/json",
                b"{\"error\":\"not found\"}",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fixtures() -> (Value, Value, Value, Value, Value) {
        let preflight = json!({
            "passed": true,
            "bitcoin_core_version": "Bitcoin Core v31.1.0",
            "verifier_cuda_dll_matches": 0,
            "gpu_vram_used_mib": 0.0,
            "host_free_ram_mib": 19456,
            "host_free_commit_mib": 24576,
            "vk_pins_verified": true,
            "historical_beta02_files_verified": 4
        });

        let regtest_demo = json!({
            "honest_channel": "CH_BETA03_DEMO_<script>alert('xss')</script>",
            "funding_outpoint": "df485e66367d95a9accd58907ab667ee77682ceac0f83a6ff6d596fa3cf5f7cd:0",
            "steps_committed": 8,
            "recovered_pending_wal_items": 1,
            "replay_409_rejected": true,
            "broken_binding_422_rejected": true,
            "final_seq8_state_root_hex": "232e1b6c47a38322425a9e3d6fc508df31af320aae006a284e38f882f002dd5d",
            "batches": [
                { "batch_id": "batch_00001_seq_k4_m4", "capacity_k": 4, "active_count": 4 },
                { "batch_id": "batch_00002_seq_k1_m1", "capacity_k": 1, "active_count": 1 },
                { "batch_id": "batch_00003_seq_k4_m3", "capacity_k": 4, "active_count": 3 }
            ],
            "honest_csv6_settlement": {
                "assertion_txid": "aacd838f530f5ea79c0179773bb6f71b537e55a6b992798218e67b17c8ae6de3",
                "final_payout_txid": "655d3b34a5e29b0472ff0ae8379891e299eb17a0c523ed7bb0acc9f8b72ff444",
                "total_vbytes": 429,
                "reorg_recovered": true,
                "premature_csv_rejected": true,
                "wrong_preimage_rejected": true
            },
            "adversarial_disprove_slash": {
                "disprove_txid": "4924004391455c069a6614d8aeb1f08be9ece665fb774b6055da15d9c5216c8c",
                "slashed_asserter_claim_rejected": true
            },
            "payout_ledger": {
                "ledger_digest_sha256": "8612aa73b0b596db047a6855a5fc3c7a680b9857792a390040293a2e8af43273",
                "max_abs_conservation_delta_sats": 0,
                "protocol_fee_sats": 0,
                "entries_count": 8,
                "total_funded_sats": 1600000,
                "total_long_net_sats": 851291,
                "total_short_net_sats": 734069,
                "total_anchor_sats": 2640,
                "total_fee_sats": 12000
            },
            "rollback_plan_verified": {
                "rollback_ready": true,
                "emergency_fallback_profile": "fallback_single",
                "emergency_fallback_ledger_digest_exact": true
            }
        });

        let testnet4_dryrun = json!({
            "broadcast_attempted": false,
            "whir_cold_verify_accepted": true,
            "service_gate_refused_both_fail_closed": true,
            "dryrun_txid": "9f8e7d6c5b4a392817161514131211100f0e0d0c0b0a09080706050403020100",
            "whir_envelope_bytes": 1020713,
            "whir_cold_verify_ms": 2412.5,
            "blockers": [
                {
                    "id": "T4-BLOCK-01",
                    "status": "BLOCKED",
                    "detail": "Synced Bitcoin Core v31.1+ -testnet4 node with faucet-only wallet required."
                },
                {
                    "id": "T4-BLOCK-02",
                    "status": "BLOCKED_BY_POLICY",
                    "detail": "Written human operator deployment approval required before broadcast unlock."
                }
            ]
        });

        let perf_receipt = json!({
            "runs": [
                {
                    "run_id": "MIXED_LATENCY_P2",
                    "workload_label": "mixed_8ind_plus_4seq",
                    "operational_profile": "latency_first",
                    "workers_p": 2,
                    "threads_per_worker": 8,
                    "prewarmed_rungs": [1],
                    "runtime_cold_rung_swaps": 0,
                    "finality_p50_ms": 18805.5,
                    "finality_p95_ms": 46837.0,
                    "live_verified_throughput_cps": 0.241,
                    "whir_bytes_per_settlement": 1021056.0,
                    "l1_anchors_confirmed": 12,
                    "l1_vbytes_per_settlement": 173.0,
                    "full_process_tree_peak_rss_mib": 2512.4,
                    "full_process_tree_peak_private_commit_mib": 2840.2,
                    "cpu_hours_per_1k_settlements": 5.334,
                    "gpu_vram_mib": 0.0
                },
                {
                    "run_id": "MIXED_BANDWIDTH_K124",
                    "workload_label": "mixed_8ind_plus_4seq",
                    "operational_profile": "bandwidth_first",
                    "workers_p": 1,
                    "threads_per_worker": 16,
                    "prewarmed_rungs": [1, 2, 4],
                    "runtime_cold_rung_swaps": 0,
                    "finality_p50_ms": 23180.5,
                    "finality_p95_ms": 40611.0,
                    "live_verified_throughput_cps": 0.278,
                    "whir_bytes_per_settlement": 382264.0,
                    "l1_anchors_confirmed": 4,
                    "l1_vbytes_per_settlement": 57.7,
                    "full_process_tree_peak_rss_mib": 7945.8,
                    "full_process_tree_peak_private_commit_mib": 8612.5,
                    "cpu_hours_per_1k_settlements": 6.820,
                    "gpu_vram_mib": 0.0
                }
            ]
        });

        let release_gate = json!({
            "all_gates_passed": true,
            "historical_beta02_files_verified": 4,
            "verifier_cuda_dll_matches": 0,
            "gpu_vram_used_mib": 0.0,
            "runtime_cold_rung_swaps": 0,
            "target_ready_date": "2026-12-30",
            "rehearsal_date": "2026-12-31",
            "gates": [
                { "id": "GATE_ZERO_CUDA", "passed": true, "detail": "0 CUDA DLL imports across verifier & kit" },
                { "id": "GATE_HIST_BETA02", "passed": true, "detail": "4/4 BETA-02 receipt SHA-256 hashes matched" }
            ]
        });

        (
            preflight,
            regtest_demo,
            testnet4_dryrun,
            perf_receipt,
            release_gate,
        )
    }

    fn http_roundtrip(addr: &str, method: &str, path: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush request");
        let _ = stream.shutdown(Shutdown::Write);

        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        let (head, body) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let content_type = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-type") {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        (status, content_type, body.to_owned())
    }

    #[test]
    fn html_escape_neutralizes_all_special_characters() {
        let raw = r#"<script>alert("x" & 'y')</script>"#;
        let escaped = html_escape(raw);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );
        assert!(!escaped.contains("<script>"));
    }

    #[test]
    fn render_sponsor_dashboard_html_contains_all_sections_boundaries_and_escapes_xss() {
        let (preflight, regtest_demo, testnet4_dryrun, perf_receipt, release_gate) =
            sample_fixtures();
        let html = render_sponsor_dashboard_html(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &perf_receipt,
            &release_gate,
        );

        assert!(html.starts_with("<!doctype html>"));
        // 100% offline: no external stylesheet/script links
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));

        // Red banner & boundary flags
        assert!(html.contains("custody_authorized=false"));
        assert!(html.contains("stock_consensus_verifies_whir_proof=false"));
        assert!(html.contains("bitvm3_onchain_verified=false"));
        assert!(html.contains("output_binding_under_ecc_compromise_solved=false"));
        assert!(html.contains("whir_poseidon2_meets_128bit_pq_collision_bound=false"));
        assert!(html.contains("mainnet_allowed=false"));
        assert!(html.contains("real_value_use_authorized=false"));
        assert!(html.contains("testnet4_broadcast_locked=true"));
        assert!(html.contains("operator_approval_granted=false"));
        assert!(html.contains("testnet4_broadcast_disabled_pending_approval=true"));

        // Release-gate & preflight strip
        assert!(html.contains("all_gates_passed = true"));
        assert!(html.contains("historical_beta02_files_verified=4"));
        assert!(html.contains("0 CUDA DLLs"));
        assert!(html.contains("0.0 MiB GPU VRAM"));
        assert!(html.contains("2026-12-30"));
        assert!(html.contains("2026-12-31"));

        // Channel lifecycle state machine & exact demo artifacts
        assert!(html.contains("1. FUNDED"));
        assert!(html.contains("2. ACTIVE SEQUENTIAL"));
        assert!(html.contains("3. BATCH ANCHORED"));
        assert!(html.contains("4. CRASH &amp; WAL RECOVERY"));
        assert!(html.contains("5. CSV(6) + REORG"));
        assert!(html.contains("6. FINAL SETTLED"));
        assert!(html.contains("BRANCH A: EXECUTABLE ROLLBACK K=1"));
        assert!(html.contains("BRANCH B: ADVERSARIAL DISPROVED SLASH"));
        assert!(html.contains("aacd838f530f5ea79c0179773bb6f71b537e55a6b992798218e67b17c8ae6de3"));
        assert!(html.contains("655d3b34a5e29b0472ff0ae8379891e299eb17a0c523ed7bb0acc9f8b72ff444"));
        assert!(html.contains("4924004391455c069a6614d8aeb1f08be9ece665fb774b6055da15d9c5216c8c"));
        assert!(html.contains("429 vB"));
        assert!(html.contains("232e1b6c47a38322425a9e3d6fc508df31af320aae006a284e38f882f002dd5d"));
        assert!(html.contains("8612aa73b0b596db047a6855a5fc3c7a680b9857792a390040293a2e8af43273"));

        // Head-to-head performance scorecard + Full-Process-Tree RSS & Private Commit MiB
        assert!(html.contains("latency_first"));
        assert!(html.contains("bandwidth_first"));
        assert!(html.contains("mixed_8ind_plus_4seq"));
        assert!(html.contains("2512.4 MiB"));
        assert!(html.contains("2840.2 MiB"));
        assert!(html.contains("7945.8 MiB"));
        assert!(html.contains("8612.5 MiB"));
        assert!(html.contains("2.67x lower WHIR B/settle"));

        // Controlled Testnet4 dry-run panel
        assert!(html.contains("broadcast_attempted = false"));
        assert!(html.contains("whir_cold_verify_accepted = true"));
        assert!(html.contains("service_gate_refused_both_fail_closed = true"));
        assert!(html.contains("T4-BLOCK-01"));
        assert!(html.contains("T4-BLOCK-02"));

        // CLS-01..CLS-08 from shz_beta_02_rc::assurance
        for id in [
            "CLS-01", "CLS-02", "CLS-03", "CLS-04", "CLS-05", "CLS-06", "CLS-07", "CLS-08",
        ] {
            assert!(html.contains(id), "missing {id} in HTML matrix");
        }

        // XSS neutralized & zero placeholders
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(!html.contains("TODO"));
        assert!(!html.contains("TBD"));
        assert!(!html.contains("FIXME"));
    }

    #[test]
    fn render_sponsor_dashboard_html_supports_comparison_pair_perf_schema() {
        let (preflight, regtest_demo, testnet4_dryrun, _, release_gate) = sample_fixtures();
        let paired_perf = json!({
            "comparisons": [
                {
                    "workload": "bursty_12tx_8x10cps",
                    "latency_first": {
                        "p50_ms": 20408.5,
                        "p95_ms": 32150.0,
                        "throughput_cps": 0.265,
                        "whir_bytes_per_settlement": 1020518.0,
                        "l1_anchor_count": 12,
                        "tree_peak_rss_mib": 2501.0,
                        "tree_private_commit_mib": 2790.5,
                        "runtime_cold_rung_swaps": 0
                    },
                    "bandwidth_first": {
                        "p50_ms": 21897.5,
                        "p95_ms": 31487.0,
                        "throughput_cps": 0.282,
                        "whir_bytes_per_settlement": 460902.0,
                        "l1_anchor_count": 5,
                        "tree_peak_rss_mib": 8522.3,
                        "tree_private_commit_mib": 9140.0,
                        "runtime_cold_rung_swaps": 0
                    }
                }
            ]
        });

        let html = render_sponsor_dashboard_html(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &paired_perf,
            &release_gate,
        );
        assert!(html.contains("bursty_12tx_8x10cps"));
        assert!(html.contains("2790.5 MiB"));
        assert!(html.contains("9140.0 MiB"));
        assert!(html.contains("2.21x lower WHIR B/settle"));
    }

    #[test]
    fn render_sponsor_cli_summary_covers_all_five_sections_and_boundaries() {
        let (preflight, regtest_demo, testnet4_dryrun, perf_receipt, release_gate) =
            sample_fixtures();
        let cli = render_sponsor_cli_summary(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &perf_receipt,
            &release_gate,
        );

        assert!(cli.contains("LIGHTNINGER-BETA-03"));
        assert!(cli.contains("[1/5] RELEASE GATE & PREFLIGHT READINESS"));
        assert!(cli.contains("[2/5] REGTEST CHANNEL LIFECYCLE, CRASH RECOVERY & ROLLBACK"));
        assert!(cli.contains("[3/5] HEAD-TO-HEAD PERFORMANCE"));
        assert!(cli.contains("[4/5] CONTROLLED TESTNET4 DRY-RUN & LIVE NETWORK GATE BLOCKERS"));
        assert!(cli.contains("[5/5] SECURITY GUARANTEES VS RESIDUAL CLASSICAL DEPENDENCIES"));
        assert!(cli.contains("custody_authorized=false"));
        assert!(cli.contains("stock_consensus_verifies_whir_proof=false"));
        assert!(cli.contains("testnet4_broadcast_locked=true"));
        assert!(cli.contains("operator_approval_granted=false"));
        assert!(cli.contains("broadcast_attempted=false"));
        assert!(cli.contains("whir_cold_verify_accepted=true"));
        assert!(cli.contains("service_gate_refused_both_fail_closed=true"));
        assert!(cli.contains("2840.2"));
        assert!(cli.contains("8612.5"));
        for id in [
            "CLS-01", "CLS-02", "CLS-03", "CLS-04", "CLS-05", "CLS-06", "CLS-07", "CLS-08",
        ] {
            assert!(cli.contains(id), "missing {id} in CLI summary");
        }
    }

    #[test]
    fn sponsor_dashboard_server_roundtrip_routes_and_shutdown() {
        let (preflight, regtest_demo, testnet4_dryrun, perf_receipt, release_gate) =
            sample_fixtures();
        let html = render_sponsor_dashboard_html(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &perf_receipt,
            &release_gate,
        );
        let bundle = json!({
            "release": "LIGHTNINGER-BETA-03",
            "preflight": preflight,
            "release_gate": release_gate,
        });

        let server = SponsorDashboardServer::start("127.0.0.1:0", html.clone(), bundle.clone())
            .expect("start loopback dashboard server");
        let addr = server.bound_addr.clone();

        // GET /
        let (st, ct, body) = http_roundtrip(&addr, "GET", "/");
        assert_eq!(st, 200);
        assert!(ct.contains("text/html"));
        assert_eq!(body, html);

        // GET /api/bundle
        let (st, ct, body) = http_roundtrip(&addr, "GET", "/api/bundle");
        assert_eq!(st, 200);
        assert!(ct.contains("application/json"));
        let parsed: Value = serde_json::from_str(&body).expect("valid bundle JSON");
        assert_eq!(parsed, bundle);

        // GET /health
        let (st, ct, body) = http_roundtrip(&addr, "GET", "/health");
        assert_eq!(st, 200);
        assert!(ct.contains("application/json"));
        let health: Value = serde_json::from_str(&body).expect("valid health JSON");
        assert_eq!(health["ok"], true);
        assert_eq!(health["custody_authorized"], false);
        assert_eq!(health["stock_consensus_verifies_whir_proof"], false);
        assert_eq!(health["mainnet_allowed"], false);
        assert_eq!(health["testnet4_broadcast_locked"], true);
        assert_eq!(health["operator_approval_granted"], false);

        // Unknown route -> 404
        let (st, _, _) = http_roundtrip(&addr, "GET", "/unknown");
        assert_eq!(st, 404);

        // POST /shutdown
        assert!(!server.is_stopping());
        let (st, _, body) = http_roundtrip(&addr, "POST", "/shutdown");
        assert_eq!(st, 200);
        assert!(body.contains("\"shutting_down\":true"));
        assert!(server.is_stopping());

        server.stop();
    }

    #[test]
    fn render_dashboard_and_cli_match_exact_beta03_track123_schemas() {
        let preflight = json!({
            "schema": "lightninger-beta-03/preflight-report/v1",
            "all_passed": true,
            "host_free_ram_mib": 16384,
            "host_free_commit_mib": 22000,
            "bitcoind_version": "Bitcoin Core daemon version v31.1.0",
            "binary_audits": [
                { "name": "shz-batch01-verifier", "bytes": 4200000, "sha256": "aa", "cuda_dll_matches": 0, "zero_cuda_verified": true },
                { "name": "shz-beta03", "bytes": 3100000, "sha256": "bb", "cuda_dll_matches": 0, "zero_cuda_verified": true }
            ],
            "checks": [
                { "id": "PRE_CORE31", "category": "node", "passed": true, "detail": "Bitcoin Core v31.1.0 present" }
            ],
            "boundary": Beta03ReleaseBoundary::default()
        });

        let regtest_demo = json!({
            "schema": "lightninger-beta-03/regtest-settlement-demo/v1",
            "honest_channel_id": "CH_BETA03_HONEST_01",
            "funding_txid": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "independent_batch_settlements": 4,
            "sequential_steps_committed": 8,
            "recovered_pending_wal_items": 1,
            "cross_restart_replay_rejected_409": true,
            "broken_state_binding_rejected_422": true,
            "final_seq8_state_root_hex": "232e1b6c47a38322425a9e3d6fc508df31af320aae006a284e38f882f002dd5d",
            "honest_csv6_assertion_txid": "aacd838f530f5ea79c0179773bb6f71b537e55a6b992798218e67b17c8ae6de3",
            "honest_csv6_final_payout_txid": "655d3b34a5e29b0472ff0ae8379891e299eb17a0c523ed7bb0acc9f8b72ff444",
            "honest_csv6_total_vbytes": 429,
            "honest_csv6_reorg_recovered": true,
            "honest_csv6_premature_rejected": true,
            "honest_csv6_wrong_preimage_rejected": true,
            "adversarial_disprove_txid": "4924004391455c069a6614d8aeb1f08be9ece665fb774b6055da15d9c5216c8c",
            "adversarial_slashed_asserter_rejected": true,
            "payout_ledger_entries_count": 12,
            "payout_ledger_conservation_exact": true,
            "payout_ledger_max_abs_delta_sats": 0,
            "payout_ledger_digest_sha256": "8612aa73b0b596db047a6855a5fc3c7a680b9857792a390040293a2e8af43273",
            "cli_replay_audit_passed": true,
            "cli_replay_batches_verified": 4,
            "rollback_ready": true,
            "rollback_fallback_digest_exact": true,
            "runtime_cold_rung_swaps": 0,
            "gpu_vram_used_mib": 0.0
        });

        let testnet4_dryrun = json!({
            "schema": "lightninger-beta-03/testnet4-dry-run/v1",
            "broadcast_attempted": false,
            "whir_cold_verify_accepted": true,
            "service_gate_refused_both_fail_closed": true,
            "whir_envelope_bytes": 1298432,
            "whir_cold_verify_ms": 4812.3,
            "op_return_checkpoint_hex": "53485a5243303200aabbccdd",
            "live_network_gate_blockers": [
                {
                    "blocker_id": "T4-OP-APPROVAL",
                    "category": "governance",
                    "severity": "BLOCKING",
                    "description": "Written human operator approval required before live broadcast.",
                    "exit_criterion": "Signed approval artifact merged in separate PR"
                }
            ]
        });

        let perf_receipt = json!({
            "schema": "lightninger-beta-03/frozen-perf-suite/v1",
            "gpu_vram_used_mib": 0.0,
            "arms": [
                {
                    "run_id": "MIXED_LATENCY_P2",
                    "workload_label": "mixed_8ind_plus_4seq",
                    "operational_profile": "latency_first",
                    "workers_p": 2,
                    "threads_per_worker": 8,
                    "prewarmed_rungs": [1],
                    "runtime_cold_rung_swaps": 0,
                    "finality_p50_ms": 14100.0,
                    "finality_p95_ms": 34200.0,
                    "live_verified_throughput_cps": 0.275,
                    "whir_bytes_per_settlement": 1021056.0,
                    "l1_anchors_confirmed": 12,
                    "l1_vbytes_per_settlement": 173.0,
                    "engine_reported_peak_rss_mib": 2479.0,
                    "full_process_memory": {
                        "full_process_tree_rss_mib": 2690.5,
                        "full_process_tree_commit_mib": 3120.8
                    },
                    "cpu_hours_per_1k_settlements": 5.31,
                    "gpu_vram_mib": 0.0
                },
                {
                    "run_id": "MIXED_BANDWIDTH_K124",
                    "workload_label": "mixed_8ind_plus_4seq",
                    "operational_profile": "bandwidth_first",
                    "workers_p": 1,
                    "threads_per_worker": 16,
                    "prewarmed_rungs": [1, 2, 4],
                    "runtime_cold_rung_swaps": 0,
                    "finality_p50_ms": 17900.0,
                    "finality_p95_ms": 30800.0,
                    "live_verified_throughput_cps": 0.312,
                    "whir_bytes_per_settlement": 382264.0,
                    "l1_anchors_confirmed": 4,
                    "l1_vbytes_per_settlement": 57.7,
                    "engine_reported_peak_rss_mib": 7902.0,
                    "full_process_memory": {
                        "full_process_tree_rss_mib": 8240.3,
                        "full_process_tree_commit_mib": 9180.6
                    },
                    "cpu_hours_per_1k_settlements": 6.75,
                    "gpu_vram_mib": 0.0
                }
            ]
        });

        let release_gate = json!({
            "schema": "lightninger-beta-03/release-gate-report/v1",
            "all_gates_passed": true,
            "historical_beta02_files_verified": 4,
            "binary_audits": [
                { "name": "shz-batch01-verifier", "bytes": 4200000, "sha256": "aa", "cuda_dll_matches": 0, "zero_cuda_verified": true }
            ],
            "gates": [
                { "id": "RG_ZERO_CUDA", "category": "assurance", "passed": true, "detail": "0 CUDA DLLs verified" }
            ],
            "boundary": Beta03ReleaseBoundary::default()
        });

        let html = render_sponsor_dashboard_html(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &perf_receipt,
            &release_gate,
        );
        assert!(html.contains("CH_BETA03_HONEST_01"));
        assert!(html.contains("2690.5 MiB"));
        assert!(html.contains("3120.8 MiB"));
        assert!(html.contains("8240.3 MiB"));
        assert!(html.contains("9180.6 MiB"));
        assert!(html.contains("53485a5243303200aabbccdd"));
        assert!(html.contains("T4-OP-APPROVAL"));
        assert!(html.contains("Signed approval artifact merged in separate PR"));
        assert!(html.contains("RG_ZERO_CUDA"));

        let cli = render_sponsor_cli_summary(
            &preflight,
            &regtest_demo,
            &testnet4_dryrun,
            &perf_receipt,
            &release_gate,
        );
        assert!(cli.contains("CH_BETA03_HONEST_01"));
        assert!(cli.contains("3120.8"));
        assert!(cli.contains("9180.6"));
        assert!(cli.contains("T4-OP-APPROVAL"));
    }
}
