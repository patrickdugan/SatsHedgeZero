//! Zero-dependency HTTP/1.1 JSON, Prometheus metrics, and live HTML Operator Dashboard server
//! for `LIGHTNINGER-BETA-02` (`shz-rc-service`).
//!
//! Preserves Windows Winsock2 graceful TCP FIN (`Shutdown::Write`, single `BufReader::new(&mut stream)`
//! without `try_clone()`) so loopback/local clients observe clean EOF without `WSAECONNRESET`.
//!
//! Endpoints:
//! - `GET /`                    — Polished live HTML operator dashboard with red non-custodial banner
//! - `GET /health`              — Liveness JSON
//! - `GET /status`              — Structured live RC service status JSON
//! - `GET /status?resources=1`  — Live status JSON including out-of-band OS CPU/RSS samples
//! - `GET /metrics`             — Prometheus text exposition (`text/plain; version=0.0.4`)
//! - `GET /channels`            — Channel lifecycle & causal tips snapshot JSON
//! - `GET /ledger`              — Conservation-checked payout ledger snapshot JSON
//! - `GET /assurance`           — Residual classical dependency & PQ/WHIR assurance audit JSON
//! - `GET /receipt/<batch_id>`  — Fetch persisted verified settlement receipt JSON
//! - `POST /submit`             — Submit `SubmitSettlementRequest` JSON (`202` / `429` / `409` / `422`)
//! - `POST /verify-replay`      — Run independent `shz-batch01-verifier cold` replay audit
//! - `POST /shutdown`           — Trigger graceful drain & stop

use std::{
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

use crate::scheduler::{RcServiceEngine, SubmitSettlementRequest};

pub struct RcHttpServer {
    pub bound_addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RcHttpServer {
    pub fn start(bind_addr: &str, engine: Arc<RcServiceEngine>) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let eng = Arc::clone(&engine);
                        let stop_req = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            handle_connection(stream, &eng, &stop_req);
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

fn send_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    // Graceful TCP FIN on Windows Winsock2 so peer `read_to_string` sees clean EOF instead of WSAECONNRESET
    let _ = stream.shutdown(Shutdown::Write);
}

fn handle_connection(mut stream: TcpStream, engine: &RcServiceEngine, stop_flag: &AtomicBool) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let (method, path, body) = {
        let mut reader = BufReader::new(&mut stream);
        let mut req_line = String::new();
        if let Err(e) = reader.read_line(&mut req_line) {
            eprintln!("[rc-http] read_line failed: {e}");
            return;
        }
        if req_line.is_empty() {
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
        let path = parts[1].to_owned();

        let mut content_len = 0usize;
        loop {
            let mut hline = String::new();
            if let Err(e) = reader.read_line(&mut hline) {
                eprintln!("[rc-http] header read failed: {e}");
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

        const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
        if content_len > MAX_BODY_BYTES {
            drop(reader);
            send_response(
                &mut stream,
                413,
                "application/json",
                b"{\"error\":\"request body exceeds 16 MiB limit\"}",
            );
            return;
        }

        let mut body = vec![0u8; content_len];
        if content_len > 0
            && let Err(e) = reader.read_exact(&mut body)
        {
            eprintln!("[rc-http] body read_exact ({content_len} B) failed: {e}");
            drop(reader);
            send_response(
                &mut stream,
                400,
                "application/json",
                b"{\"error\":\"truncated body\"}",
            );
            return;
        }
        (method, path, body)
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let snap = engine.status_snapshot(false);
            let ledger_val =
                serde_json::to_value(engine.payout_ledger_snapshot()).unwrap_or_else(|_| json!({}));
            let channels_val =
                serde_json::to_value(engine.channels_snapshot()).unwrap_or_else(|_| json!([]));
            let html = render_dashboard_html(&snap, &ledger_val, &channels_val);
            send_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/health") => {
            let b = serde_json::to_vec(&json!({
                "ok": true,
                "service_id": engine.config.service_id,
                "network": engine.config.network,
                "profile": engine.config.profile.as_str(),
                "testnet4_broadcast_enabled": engine.config.testnet4_broadcast_enabled,
                "custody_authorized": false,
                "stock_consensus_verifies_whir_proof": false,
                "mainnet_allowed": false,
            }))
            .unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", "/status") => {
            let snap = engine.status_snapshot(false);
            let b = serde_json::to_vec_pretty(&snap).unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", "/status?resources=1") => {
            let snap = engine.status_snapshot(true);
            let b = serde_json::to_vec_pretty(&snap).unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", "/metrics") => {
            let metrics = engine.prometheus_metrics_text();
            send_response(
                &mut stream,
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                metrics.as_bytes(),
            );
        }
        ("GET", "/channels") => {
            let ch = engine.channels_snapshot();
            let b = serde_json::to_vec_pretty(&ch).unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", "/ledger") => {
            let ledger = engine.payout_ledger_snapshot();
            let b = serde_json::to_vec_pretty(&ledger).unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", "/assurance") => {
            let report = engine.assurance_report();
            let b = serde_json::to_vec_pretty(&report).unwrap();
            send_response(&mut stream, 200, "application/json", &b);
        }
        ("GET", p) if p.starts_with("/receipt/") => {
            let bid = &p["/receipt/".len()..];
            if bid.is_empty()
                || bid.contains('/')
                || bid.contains('\\')
                || bid.contains("..")
            {
                send_response(
                    &mut stream,
                    400,
                    "application/json",
                    b"{\"error\":\"invalid batch_id\"}",
                );
                return;
            }
            match engine.get_receipt(bid) {
                Some(r) => {
                    let b = serde_json::to_vec_pretty(&r).unwrap();
                    send_response(&mut stream, 200, "application/json", &b);
                }
                None => {
                    send_response(
                        &mut stream,
                        404,
                        "application/json",
                        b"{\"error\":\"receipt not found\"}",
                    );
                }
            }
        }
        ("POST", "/submit") => {
            let req: SubmitSettlementRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    let b = serde_json::to_vec(&json!({
                        "code": "PARSER_REJECTED",
                        "detail": format!("invalid submit JSON: {e}")
                    }))
                    .unwrap();
                    send_response(&mut stream, 400, "application/json", &b);
                    return;
                }
            };
            let outcome = engine.submit_settlement(req);
            let status = outcome.http_status;
            let b = serde_json::to_vec(&outcome).unwrap();
            send_response(&mut stream, status, "application/json", &b);
        }
        ("POST", "/verify-replay") => {
            let target: Option<String> = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v["batch_id"].as_str().map(str::to_owned));
            match engine.cold_replay_audit(target.as_deref()) {
                Ok(res) => {
                    let status = if res["all_passed"].as_bool() == Some(true) {
                        200
                    } else {
                        422
                    };
                    let b = serde_json::to_vec_pretty(&res).unwrap();
                    send_response(&mut stream, status, "application/json", &b);
                }
                Err(e) => {
                    let b = serde_json::to_vec(&json!({
                        "all_passed": false,
                        "error": e
                    }))
                    .unwrap();
                    send_response(&mut stream, 422, "application/json", &b);
                }
            }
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

fn short_hex(h: &str, prefix: usize) -> String {
    if h.len() <= prefix {
        h.to_owned()
    } else {
        format!("{}...", &h[..prefix])
    }
}

fn render_dashboard_html(snap: &Value, ledger: &Value, channels: &Value) -> String {
    let svc = html_escape(snap["service_id"].as_str().unwrap_or("lightninger-beta02-rc"));
    let net = html_escape(snap["network"].as_str().unwrap_or("regtest"));
    let profile = html_escape(
        snap["profile"]
            .as_str()
            .or_else(|| snap["operational_profile"].as_str())
            .unwrap_or("unknown"),
    );
    let idle_ms = snap["idle_window_ms"].as_u64().unwrap_or(0);
    let rungs = html_escape(&snap["allowed_rungs"].to_string());

    let swaps = snap["counters"]["runtime_cold_rung_swaps"]
        .as_u64()
        .or_else(|| snap["performance_live_actual"]["runtime_cold_rung_swaps"].as_u64())
        .or_else(|| snap["runtime_cold_rung_swaps"].as_u64())
        .unwrap_or(0);
    let (swap_class, swap_label) = if swaps == 0 {
        ("badge-ok", "runtime_cold_rung_swaps == 0 (ZERO-SWAP VERIFIED)".to_owned())
    } else {
        ("badge-err", format!("runtime_cold_rung_swaps == {swaps} (VIOLATION)"))
    };

    let q = snap["queues"]["total_queued"].as_u64().unwrap_or(0);
    let qmax = snap["queues"]["max_queue_depth"].as_u64().unwrap_or(1).max(1);
    let in_flight = snap["queues"]["in_flight_batches"].as_u64().unwrap_or(0);
    let max_in_flight = snap["queues"]["max_in_flight_batches"].as_u64().unwrap_or(1);
    let q_pct = ((q as f64 / qmax as f64) * 100.0).clamp(0.0, 100.0);
    let q_bar_color = if q_pct >= 85.0 {
        "#f85149"
    } else if q_pct >= 60.0 {
        "#d29922"
    } else {
        "#3fb950"
    };

    let committed_s = snap["counters"]["committed_settlements_total"]
        .as_u64()
        .unwrap_or(0);
    let committed_b = snap["counters"]["committed_batches_total"]
        .as_u64()
        .unwrap_or(0);
    let rejected_b = snap["counters"]["rejected_batches_total"]
        .as_u64()
        .unwrap_or(0);
    let l1_anchors = snap["counters"]["l1_anchors_confirmed_total"]
        .as_u64()
        .unwrap_or(0);
    let bp429 = snap["counters"]["backpressure_429_total"].as_u64().unwrap_or(0);
    let rep409 = snap["counters"]["replay_409_total"].as_u64().unwrap_or(0);
    let inv422 = snap["counters"]["invalid_422_total"].as_u64().unwrap_or(0);

    let p50 = snap["performance_live_actual"]["finality_ms"]["p50_ms"]
        .as_f64()
        .unwrap_or(0.0);
    let p95 = snap["performance_live_actual"]["finality_ms"]["p95_ms"]
        .as_f64()
        .unwrap_or(0.0);
    let bw_kb = snap["performance_live_actual"]["whir_bytes_per_settlement_mean"]
        .as_f64()
        .unwrap_or(0.0)
        / 1024.0;
    let peak_rss = snap["performance_live_actual"]["peak_combined_rss_mib"]
        .as_f64()
        .unwrap_or(0.0);
    let rss_ceil = snap["performance_live_actual"]["max_rss_mib_ceiling"]
        .as_u64()
        .unwrap_or(0);
    let cpu_hrs = snap["performance_live_actual"]["cumulative_cpu_hours"]
        .as_f64()
        .unwrap_or(0.0);
    let gpu_vram = snap["performance_live_actual"]["gpu_vram_used_mib"]
        .as_f64()
        .unwrap_or(0.0);

    let ledger_digest_raw = ledger["ledger_digest_sha256"]
        .as_str()
        .or_else(|| snap["payout_ledger"]["ledger_digest_sha256"].as_str())
        .unwrap_or("none");
    let ledger_digest = html_escape(&short_hex(ledger_digest_raw, 24));
    let ledger_digest_full = html_escape(ledger_digest_raw);
    let cons_delta = ledger["max_abs_conservation_delta_sats"]
        .as_i64()
        .or_else(|| ledger["conservation_delta_sats"].as_i64())
        .or_else(|| snap["payout_ledger"]["max_abs_conservation_delta_sats"].as_i64())
        .or_else(|| snap["payout_ledger"]["conservation_delta_sats"].as_i64())
        .unwrap_or(0);
    let cons_exact = ledger["conservation_exact"]
        .as_bool()
        .or_else(|| snap["payout_ledger"]["conservation_exact"].as_bool())
        .unwrap_or(cons_delta == 0);
    let entries_count = ledger["entries_count"]
        .as_u64()
        .or_else(|| snap["payout_ledger"]["entries_count"].as_u64())
        .unwrap_or(0);
    let total_funded = ledger["total_funded_sats"]
        .as_u64()
        .or_else(|| snap["payout_ledger"]["total_funded_sats"].as_u64())
        .unwrap_or(0);
    let total_fees = ledger["total_fee_sats"]
        .as_u64()
        .or_else(|| ledger["total_fees_sats"].as_u64())
        .or_else(|| snap["payout_ledger"]["total_fee_sats"].as_u64())
        .unwrap_or(0);
    let cons_badge = if cons_exact && cons_delta == 0 {
        "<span class=\"pill badge-ok\">EXACT (delta = 0 sats)</span>".to_owned()
    } else {
        format!("<span class=\"pill badge-err\">DRIFT (delta = {cons_delta} sats)</span>")
    };

    let mut batch_rows = String::new();
    if let Some(arr) = snap["recent_batches"].as_array() {
        for b in arr {
            let bid = html_escape(b["batch_id"].as_str().unwrap_or("?"));
            let cap_k = b["capacity_k"].as_u64().unwrap_or(0);
            let act = b["active_count"].as_u64().unwrap_or(0);
            let prove = b["prove_ms"].as_f64().unwrap_or(0.0);
            let ver = b["warm_verify_ms"].as_f64().unwrap_or(0.0);
            let env_kb = b["envelope_bytes"].as_f64().unwrap_or(0.0) / 1024.0;
            let txid = html_escape(
                &b["l1_anchor_txid"]
                    .as_str()
                    .map(|s| short_hex(s, 16))
                    .unwrap_or_else(|| "off-chain".to_owned()),
            );
            batch_rows.push_str(&format!(
                "<tr><td><a href=\"/receipt/{bid}\"><code>{bid}</code></a></td><td>K={cap_k}</td><td>{act}</td><td>{prove:.1} ms</td><td>{ver:.2} ms</td><td>{env_kb:.1} KB</td><td><code>{txid}</code></td></tr>\n"
            ));
        }
    }
    if batch_rows.is_empty() {
        batch_rows.push_str(
            "<tr><td colspan=\"7\" class=\"muted\">No committed batches yet.</td></tr>\n",
        );
    }

    let channel_list = channels["channels"]
        .as_array()
        .or_else(|| channels.as_array())
        .or_else(|| snap["channel_tips"].as_array());
    let mut chan_rows = String::new();
    if let Some(arr) = channel_list {
        for ch in arr {
            let ckey = html_escape(&short_hex(
                ch["channel_key"].as_str().unwrap_or("?"),
                24,
            ));
            let state = html_escape(
                ch["lifecycle_phase"]
                    .as_str()
                    .or_else(|| ch["lifecycle_state"].as_str())
                    .or_else(|| ch["state"].as_str())
                    .or_else(|| ch["status"].as_str())
                    .unwrap_or("active"),
            );
            let seq = ch["last_seq"]
                .as_u64()
                .or_else(|| ch["seq"].as_u64())
                .unwrap_or(0);
            let sroot = html_escape(&short_hex(
                ch["state_root_hex"].as_str().unwrap_or("-"),
                16,
            ));
            let last_b = html_escape(ch["last_batch_id"].as_str().unwrap_or("-"));
            let anchor = html_escape(
                &ch["last_l1_anchor_txid"]
                    .as_str()
                    .or_else(|| ch["close_txid"].as_str())
                    .map(|s| short_hex(s, 16))
                    .unwrap_or_else(|| "-".to_owned()),
            );
            chan_rows.push_str(&format!(
                "<tr><td><code>{ckey}</code></td><td><span class=\"pill badge-info\">{state}</span></td><td>{seq}</td><td><code>{sroot}</code></td><td><code>{last_b}</code></td><td><code>{anchor}</code></td></tr>\n"
            ));
        }
    }
    if chan_rows.is_empty() {
        chan_rows.push_str(
            "<tr><td colspan=\"6\" class=\"muted\">No active or committed channel tips yet.</td></tr>\n",
        );
    }

    let pretty_snap = html_escape(&serde_json::to_string_pretty(snap).unwrap_or_default());

    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{svc} — LIGHTNINGER-BETA-02 RC Dashboard</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:#0d1117; color:#e6edf3; padding:24px; max-width:1120px; margin:auto; line-height:1.45; }}
  a {{ color:#58a6ff; text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  .hdr {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; margin-bottom:14px; }}
  .pills {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; }}
  .pill {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:700; border:1px solid #30363d; }}
  .badge-profile {{ background:#1f3a5f; border-color:#58a6ff; color:#a5d6ff; }}
  .badge-ok {{ background:#143520; border-color:#3fb950; color:#7ee787; }}
  .badge-err {{ background:#4a1518; border-color:#f85149; color:#ffa198; }}
  .badge-info {{ background:#21262d; border-color:#8b949e; color:#c9d1d9; }}
  .warn {{ background:#3d1417; border:2px solid #f85149; color:#ffdcd7; padding:14px 18px; border-radius:8px; margin-bottom:18px; }}
  .warn strong {{ color:#ff7b72; }}
  .nav {{ display:flex; flex-wrap:wrap; gap:12px; margin-bottom:18px; font-size:12px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:12px; margin-bottom:18px; }}
  .card {{ background:#161b22; border:1px solid #30363d; padding:14px; border-radius:8px; }}
  .card h4 {{ margin:0 0 6px 0; font-size:12px; text-transform:uppercase; color:#8b949e; letter-spacing:0.04em; }}
  .metric {{ font-size:18px; font-weight:700; color:#f0f6fc; }}
  .sub {{ font-size:12px; color:#8b949e; margin-top:4px; }}
  .bar-bg {{ width:100%; height:10px; background:#21262d; border-radius:999px; overflow:hidden; margin:8px 0; }}
  .bar-fill {{ height:100%; background:{q_bar_color}; width:{q_pct:.1}%; }}
  table {{ width:100%; border-collapse:collapse; background:#161b22; border:1px solid #30363d; border-radius:8px; overflow:hidden; margin-bottom:18px; font-size:12px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #21262d; }}
  th {{ background:#1f242c; color:#8b949e; text-transform:uppercase; font-size:11px; }}
  .muted {{ color:#8b949e; text-align:center; }}
  pre {{ background:#161b22; border:1px solid #30363d; padding:14px; border-radius:8px; overflow:auto; font-size:11px; max-height:420px; }}
</style></head>
<body>
<div class="hdr">
  <h2 style="margin:0">LIGHTNINGER-BETA-02 RC &mdash; {svc} ({net})</h2>
  <div class="pills">
    <span class="pill badge-profile">profile: {profile}</span>
    <span class="pill {swap_class}">{swap_label}</span>
    <span class="pill badge-info">CPU-only: {gpu_vram:.1} MiB GPU VRAM</span>
  </div>
</div>

<div class="warn">
  <strong>TEST-ONLY / NON-CUSTODIAL BOUNDARY (NO BITCOIN L1 CONSENSUS ENFORCEMENT):</strong><br>
  Off-chain WHIR proof verification and ML-DSA-44 authorization are <u>NOT</u> Bitcoin L1 consensus rules.
  <code>custody_authorized=false</code> | <code>stock_consensus_verifies_whir_proof=false</code> |
  <code>stock_consensus_verifies_pq_signatures=false</code> | <code>mainnet_allowed=false</code> |
  <code>real_value_use_authorized=false</code> | <code>testnet4_broadcast_disabled_pending_approval=true</code>
</div>

<div class="nav">
  <span>Endpoints:</span>
  <a href="/health">/health</a>
  <a href="/status">/status</a>
  <a href="/status?resources=1">/status?resources=1</a>
  <a href="/metrics">/metrics</a>
  <a href="/channels">/channels</a>
  <a href="/ledger">/ledger</a>
  <a href="/assurance">/assurance</a>
</div>

<div class="grid">
  <div class="card">
    <h4>Queue &amp; Backpressure</h4>
    <div class="metric">{q} / {qmax} queued ({q_pct:.0}%)</div>
    <div class="bar-bg"><div class="bar-fill"></div></div>
    <div class="sub">In-flight: {in_flight}/{max_in_flight} | 429s: {bp429} | 409s: {rep409} | 422s: {inv422}</div>
  </div>
  <div class="card">
    <h4>Finality Latency (p50 / p95)</h4>
    <div class="metric">{p50:.1} ms / {p95:.1} ms</div>
    <div class="sub">Committed: {committed_s} settlements in {committed_b} batches (rej: {rejected_b}, L1: {l1_anchors})</div>
  </div>
  <div class="card">
    <h4>WHIR Wire Bandwidth</h4>
    <div class="metric">{bw_kb:.1} KB / settlement</div>
    <div class="sub">Rungs: {rungs} | IdleWindow: {idle_ms} ms | Pin: r1_f6_4_p16 (L1 &ge; 100.36 b)</div>
  </div>
  <div class="card">
    <h4>RSS Ceiling &amp; CPU Accounting</h4>
    <div class="metric">{peak_rss:.0} / {rss_ceil} MiB</div>
    <div class="sub">CPU: {cpu_hrs:.4} CPU-hours | GPU VRAM: {gpu_vram:.1} MiB</div>
  </div>
  <div class="card">
    <h4>Payout Ledger Conservation</h4>
    <div class="metric">{cons_badge}</div>
    <div class="sub" title="{ledger_digest_full}">Digest: <code>{ledger_digest}</code><br>Entries: {entries_count} | Funded: {total_funded} sats | Fees: {total_fees} sats</div>
  </div>
</div>

<h3>Recent Committed Batches</h3>
<table>
  <thead><tr><th>Batch ID</th><th>Cap K</th><th>Active</th><th>Prove</th><th>Warm Verify</th><th>SHZW01 Size</th><th>L1 Anchor</th></tr></thead>
  <tbody>{batch_rows}</tbody>
</table>

<h3>Channel Lifecycle &amp; Causal Tips</h3>
<table>
  <thead><tr><th>Channel Key</th><th>State</th><th>Seq</th><th>State Root</th><th>Last Batch</th><th>Anchor / Close TX</th></tr></thead>
  <tbody>{chan_rows}</tbody>
</table>

<h3>Live Status Snapshot (<code>GET /status</code>)</h3>
<pre>{pretty_snap}</pre>
</body></html>"#
    )
}

/// Minimal zero-dependency HTTP/1.1 client helper for `shz-rc-cli` and `shz-rc-qual`.
pub fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&[u8]>,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let body = json_body.unwrap_or(&[]);
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    let (head, resp_body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {resp}"))?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    Ok((status, resp_body.to_owned()))
}
