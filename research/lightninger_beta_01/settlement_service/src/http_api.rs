//! Lightweight zero-dependency HTTP/1.1 JSON + HTML status dashboard server for `shz-beta01-service`.
//!
//! Endpoints:
//! - `GET /`                 — Human-readable live beta status UI (explicit PQ vs L1 custody banner)
//! - `GET /health`           — Liveness JSON
//! - `GET /status`           — Full structured live service status JSON
//! - `POST /submit`          — Submit `SubmitSettlementRequest` JSON (`202` / `429` / `409` / `422`)
//! - `GET /receipt/<id>`     — Fetch persisted verified settlement receipt JSON
//! - `POST /verify-replay`   — Run independent `shz-batch01-verifier cold` replay audit
//! - `POST /shutdown`        — Trigger graceful drain & stop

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

use crate::scheduler::{BetaServiceEngine, SubmitSettlementRequest};

pub struct BetaHttpServer {
    pub bound_addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BetaHttpServer {
    pub fn start(bind_addr: &str, engine: Arc<BetaServiceEngine>) -> Result<Self, String> {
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
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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

fn handle_connection(mut stream: TcpStream, engine: &BetaServiceEngine, stop_flag: &AtomicBool) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let (method, path, body) = {
        let mut reader = BufReader::new(&mut stream);
        let mut req_line = String::new();
        if let Err(e) = reader.read_line(&mut req_line) {
            eprintln!("[http] read_line failed: {e}");
            return;
        }
        if req_line.is_empty() {
            return;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            drop(reader);
            send_response(&mut stream, 400, "application/json", b"{\"error\":\"bad request\"}");
            return;
        }
        let method = parts[0].to_owned();
        let path = parts[1].to_owned();

        let mut content_len = 0usize;
        loop {
            let mut hline = String::new();
            if let Err(e) = reader.read_line(&mut hline) {
                eprintln!("[http] header read failed: {e}");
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

        let mut body = vec![0u8; content_len.min(16 * 1024 * 1024)];
        if content_len > 0
            && let Err(e) = reader.read_exact(&mut body)
        {
            eprintln!("[http] body read_exact ({content_len} B) failed: {e}");
            drop(reader);
            send_response(&mut stream, 400, "application/json", b"{\"error\":\"truncated body\"}");
            return;
        }
        (method, path, body)
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            let b = serde_json::to_vec(&json!({
                "ok": true,
                "service_id": engine.config.service_id,
                "network": engine.config.network,
                "custody_authorized": false,
                "stock_consensus_verifies_whir_proof": false,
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
        ("GET", "/") => {
            let snap = engine.status_snapshot(false);
            let html = render_status_html(&snap);
            send_response(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes());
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
                    send_response(&mut stream, status, "application/json", &serde_json::to_vec_pretty(&res).unwrap());
                }
                Err(e) => {
                    let b = serde_json::to_vec(&json!({ "all_passed": false, "error": e })).unwrap();
                    send_response(&mut stream, 422, "application/json", &b);
                }
            }
        }
        ("POST", "/shutdown") => {
            stop_flag.store(true, Ordering::SeqCst);
            send_response(&mut stream, 200, "application/json", b"{\"shutting_down\":true}");
        }
        ("GET", p) if p.starts_with("/receipt/") => {
            let bid = &p["/receipt/".len()..];
            match engine.get_receipt(bid) {
                Some(r) => {
                    send_response(&mut stream, 200, "application/json", &serde_json::to_vec_pretty(&r).unwrap());
                }
                None => {
                    send_response(&mut stream, 404, "application/json", b"{\"error\":\"receipt not found\"}");
                }
            }
        }
        _ => {
            send_response(&mut stream, 404, "application/json", b"{\"error\":\"not found\"}");
        }
    }
}

fn render_status_html(snap: &Value) -> String {
    let svc = snap["service_id"].as_str().unwrap_or("lightninger-beta01");
    let net = snap["network"].as_str().unwrap_or("regtest");
    let mode = snap["scheduler_mode"].as_str().unwrap_or("unknown");
    let q = snap["queues"]["total_queued"].as_u64().unwrap_or(0);
    let qmax = snap["queues"]["max_queue_depth"].as_u64().unwrap_or(0);
    let committed = snap["counters"]["committed_settlements_total"].as_u64().unwrap_or(0);
    let batches = snap["counters"]["committed_batches_total"].as_u64().unwrap_or(0);
    let bp429 = snap["counters"]["backpressure_429_total"].as_u64().unwrap_or(0);
    let rep409 = snap["counters"]["replay_409_total"].as_u64().unwrap_or(0);
    let p50 = snap["performance_live_actual"]["finality_ms"]["p50_ms"].as_f64().unwrap_or(0.0);
    let p95 = snap["performance_live_actual"]["finality_ms"]["p95_ms"].as_f64().unwrap_or(0.0);
    let bw = snap["performance_live_actual"]["whir_bytes_per_settlement_mean"].as_f64().unwrap_or(0.0) / 1024.0;
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{svc} — Lightninger Beta Status</title>
<style>body{{font-family:ui-monospace,monospace;background:#0e1116;color:#e6edf3;padding:24px;max-width:960px;margin:auto}}
.warn{{background:#3b1d1d;border:1px solid #f85149;padding:12px 16px;border-radius:6px;margin-bottom:18px}}
.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}
.card{{background:#161b22;border:1px solid #30363d;padding:14px;border-radius:6px}}
pre{{background:#161b22;border:1px solid #30363d;padding:14px;overflow:auto;font-size:12px}}</style></head>
<body>
<h2>Lightninger Beta-01 Settlement Service ({net})</h2>
<div class="warn"><strong>TEST-ONLY / NON-CUSTODIAL BOUNDARY:</strong> Off-chain WHIR verification is <u>NOT</u> Bitcoin L1 consensus enforcement.
<code>custody_authorized=false</code> | <code>stock_consensus_verifies_whir_proof=false</code> | <code>mainnet_allowed=false</code> | <code>testnet4_deployment_requires_separate_approval=true</code></div>
<div class="grid">
  <div class="card"><b>Mode</b><br>{mode}</div>
  <div class="card"><b>Bounded Queue</b><br>{q} / {qmax} (429s: {bp429}, 409s: {rep409})</div>
  <div class="card"><b>Committed</b><br>{committed} settlements in {batches} batches</div>
  <div class="card"><b>Finality p50 / p95</b><br>{p50:.1} ms / {p95:.1} ms</div>
  <div class="card"><b>WHIR Wire BW</b><br>{bw:.1} KB / settlement</div>
  <div class="card"><b>Soundness Pin</b><br>r1_f6_4_p16 (L1 &ge; 100 b, ML-DSA-44)</div>
</div>
<h3>Live Status Snapshot (<code>GET /status</code>)</h3>
<pre>{}</pre>
</body></html>"#,
        serde_json::to_string_pretty(snap).unwrap_or_default()
    )
}

/// Minimal zero-dependency HTTP/1.1 client helper for `shz-beta01-cli` and `shz-beta01-qual`.
pub fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&[u8]>,
) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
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
    stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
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
