//! HTTP/1.1 + WebSocket front end (no framework): REST API, BitcornWisdom
//! relay protocol, venue event stream, explorer endpoints and static files.

use std::{path::PathBuf, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use k256::{ProjectivePoint, Scalar, elliptic_curve::PrimeField};
use serde_json::{Value, json};
use shz_dlc::{BtcOutPoint, tagged_hash};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, broadcast},
};
use tokio_tungstenite::tungstenite::{
    Message,
    handshake::server::{Request, Response},
};

use crate::core::{MARKET, OrderSigner, SignatureItem, Venue, now_us, packet_json, parse_key, parse_sig, parse_tier, spot::SPOT_MARKET, trade_json};
#[cfg(feature = "pq-authorization")]
use shz_dex::routing::pq_orders::OrderAuthorization;

pub struct App {
    pub venue: Arc<Mutex<Venue>>,
    pub events: broadcast::Sender<String>,
    pub ui_dir: PathBuf,
    pub mempool_api: String,
    /// Agent API v1 state (rate buckets, idempotency cache, sequenced event bus).
    pub agent: Arc<crate::agent_api::ApiState>,
}

const INTERVALS: [(&str, u64); 4] = [("1m", 60_000), ("5m", 300_000), ("15m", 900_000), ("1h", 3_600_000)];

pub async fn serve(app: Arc<App>, listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        tokio::spawn(async move {
            let mut peek = [0u8; 4096];
            let n = match tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut peek)).await {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let head = String::from_utf8_lossy(&peek[..n]).to_ascii_lowercase();
            if head.contains("upgrade: websocket") {
                ws(app, stream).await;
            } else {
                http(app, stream).await;
            }
        });
    }
}

// ------------------------------------------------------------------ http ----

async fn http(app: Arc<App>, mut s: TcpStream) {
    let peer = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let (head_end, content_len) = loop {
        let n = match tokio::time::timeout(Duration::from_secs(10), s.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 256 * 1024 {
            return;
        }
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..p]).to_string();
            let cl = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
            break (p + 4, cl.min(256 * 1024));
        }
    };
    while buf.len() < head_end + content_len {
        let n = match tokio::time::timeout(Duration::from_secs(10), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let body = &buf[head_end..head_end + content_len];
    let (path, query) = target.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((target.clone(), String::new()));
    let mut extra = String::new();
    // One per-address bucket for every API request (REST, relay protocol, agent API); static
    // files are not charged. The client is the right-most X-Forwarded-For hop only when the peer
    // is the local reverse proxy (agent_api::client_addr); direct local processes are not limited.
    let is_api = path.starts_with("/api/") || path.starts_with("/v1/") || path.starts_with("/agent/v1/");
    let client = crate::agent_api::client_addr(&peer, &crate::agent_api::forwarded_values(&head));
    let rate = if is_api && method != "OPTIONS" { crate::agent_api::limit(&app, &client) } else { None };
    if is_api {
        for (k, v) in crate::agent_api::rate_headers(&rate) {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    let (code, ctype, payload) = if method == "OPTIONS" {
        (204, "text/plain", vec![])
    } else if let Some(r) = rate.as_ref().filter(|r| !r.ok) {
        let body = if path.starts_with("/agent/v1/") {
            json!({"error": crate::agent_api::error_json(&crate::agent_api::rate_limited_error(r))})
        } else {
            json!({"error": "rate limited", "retry_after_ms": r.reset_ms})
        };
        (429, "application/json", body.to_string().into_bytes())
    } else if path.starts_with("/agent/v1/") {
        extra.clear();
        let r = crate::agent_api::rest(&app, &method, &path, &query, &head, body, &rate).await;
        for (k, v) in &r.headers {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        (r.code, r.ctype, r.body)
    } else if path.starts_with("/api/") || path.starts_with("/v1/") {
        let (c, v) = api(&app, &method, &path, &query, &head, body).await;
        (c, "application/json", v.to_string().into_bytes())
    } else {
        static_file(&app, &path)
    };
    let reason = match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type, idempotency-key\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Expose-Headers: x-ratelimit-limit, x-ratelimit-remaining, x-ratelimit-reset, retry-after, x-agent-api\r\nCache-Control: no-store\r\n{extra}Connection: close\r\n\r\n",
        payload.len()
    );
    let _ = s.write_all(resp.as_bytes()).await;
    let _ = s.write_all(&payload).await;
}

fn static_file(app: &App, path: &str) -> (u16, &'static str, Vec<u8>) {
    let rel = if path == "/" { "index.html" } else { path.trim_start_matches('/') };
    if rel.contains("..") || rel.contains('\\') || rel.contains(':') {
        return (400, "text/plain", b"bad path".to_vec());
    }
    let p = app.ui_dir.join(rel);
    match std::fs::read(&p) {
        Ok(b) => {
            let ct = match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "html" => "text/html; charset=utf-8",
                "js" | "mjs" => "text/javascript; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "svg" => "image/svg+xml",
                "json" => "application/json",
                "png" => "image/png",
                "wasm" => "application/wasm",
                _ => "application/octet-stream",
            };
            (200, ct, b)
        }
        Err(_) => (404, "text/plain", b"not found".to_vec()),
    }
}

fn q(query: &str, k: &str) -> Option<String> {
    query.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, b)| b.replace("%3A", ":").replace("%2F", "/")))
}
fn err(code: u16, m: impl ToString) -> (u16, Value) {
    (code, json!({"error": m.to_string()}))
}
/// Value of request header `name` (lower-case).
fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
}
/// 200 with the value, or 409 with the venue's refusal.
fn wrap(r: Result<Value, String>) -> (u16, Value) {
    match r {
        Ok(x) => (200, x),
        Err(e) if e.contains("are off on this venue") => err(404, e),
        Err(e) => err(409, e),
    }
}

fn desk_order_signer(body: &Value) -> Result<OrderSigner, (u16, Value)> {
    let Some(value) = body.get("authorization") else { return Ok(OrderSigner::Owner) };
    #[cfg(feature = "pq-authorization")]
    return match value.as_str() {
        Some(encoded) if encoded.len() <= 2 * shz_dex::routing::pq_orders::MAX_ENVELOPE_BYTES =>
            Ok(OrderSigner::Hybrid(encoded.to_owned())),
        _ => Err(err(400, "expected a bounded hex authorization envelope")),
    };
    #[cfg(not(feature = "pq-authorization"))]
    {
        let _ = value;
        Err(err(409, "post-quantum order authorization is off on this venue"))
    }
}

fn intent_id_response(id: [u8; 32], #[cfg(feature = "pq-authorization")] context: Result<Option<Value>, String>) -> (u16, Value) {
    #[cfg(feature = "pq-authorization")]
    match context {
        Ok(Some(pq)) => return (200, json!({"id": hex::encode(id), "pq": pq})),
        Ok(None) => (),
        Err(e) => return err(409, e),
    }
    (200, json!({"id": hex::encode(id)}))
}

async fn api(app: &App, method: &str, path: &str, query: &str, head: &str, body: &[u8]) -> (u16, Value) {
    let jb: Value = if body.is_empty() { Value::Null } else { serde_json::from_slice(body).unwrap_or(Value::Null) };
    let get = method == "GET";
    let post = method == "POST";
    match (get, post, path) {
        (true, _, "/api/status") => (200, app.venue.lock().await.status()),
        (true, _, "/api/template") => (200, app.venue.lock().await.template()),
        (true, _, "/api/book") => {
            let depth = q(query, "depth").and_then(|d| d.parse().ok()).unwrap_or(25usize).min(200);
            (200, app.venue.lock().await.book(depth))
        }
        (true, _, "/api/trades") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(100usize).min(1000);
            let v = app.venue.lock().await;
            (200, json!(v.trades.iter().take(limit).map(trade_json).collect::<Vec<_>>()))
        }
        (true, _, p) if p.starts_with("/api/account/") => match parse_key(&p["/api/account/".len()..]) {
            Ok(k) => {
                let v = app.venue.lock().await;
                let view = v.account_view(&k);
                if view.is_null() { err(404, "no such account") } else { (200, view) }
            }
            Err(e) => err(400, e),
        },
        (_, true, "/api/register/draft") => register_draft(app, &jb).await,
        (_, true, "/api/register") => {
            let draft = jb["draft_id"].as_str().unwrap_or("");
            match jb["owner_signature"].as_str().map(parse_sig) {
                Some(Ok(sig)) => {
                    let mut v = app.venue.lock().await;
                    match v.register(draft, sig) {
                        Ok(a) => (200, json!({"account": a})),
                        Err(e) => err(409, e),
                    }
                }
                _ => err(400, "owner_signature required"),
            }
        }
        (_, true, "/api/entitlement") => {
            let owner = jb["owner"].as_str().map(parse_key);
            let tier = jb["tier"].as_str().map(parse_tier);
            match (owner, tier) {
                (Some(Ok(o)), Some(Ok(t))) => match app.venue.lock().await.entitlement(o, t) {
                    Ok(x) => (200, x),
                    Err(e) => err(409, e),
                },
                _ => err(400, "owner and tier required"),
            }
        }
        (_, true, "/api/intent-id") => {
            let v = app.venue.lock().await;
            match v.intent_from_json(&jb["intent"]) {
                Ok(i) => intent_id_response(i.id(), #[cfg(feature = "pq-authorization")] v.pq_order_message(&i)),
                Err(e) => err(400, e),
            }
        }
        (_, true, "/api/intents") => {
            let mut v = app.venue.lock().await;
            match v.intent_from_json(&jb["intent"]) {
                Ok(i) => {
                    if let Some(value) = jb.get("authorization") {
                        #[cfg(feature = "pq-authorization")]
                        return match value.as_str() {
                            Some(encoded) if encoded.len() <= 2 * shz_dex::routing::pq_orders::MAX_ENVELOPE_BYTES =>
                                wrap(v.submit_pq(i, encoded.to_owned())),
                            _ => err(400, "expected a bounded hex authorization envelope"),
                        };
                        #[cfg(not(feature = "pq-authorization"))]
                        {
                            let _ = value;
                            return err(409, "post-quantum order authorization is off on this venue");
                        }
                    }
                    wrap(v.submit(i))
                }
                Err(e) => err(400, e),
            }
        }
        (_, true, "/api/signatures") => {
            let owner = jb["owner"].as_str().map(parse_key);
            let items: Result<Vec<_>, String> = jb["items"]
                .as_array()
                .map(|a| a.iter().map(|it| {
                    let authorization = it.get("authorization").map(|field| field.as_str()
                        .map(str::to_owned).ok_or("authorization must be a string")).transpose()?;
                    Ok(SignatureItem {
                        id: it["id"].as_str().unwrap_or("").to_string(),
                        signature: parse_sig(it["signature"].as_str().unwrap_or(""))?,
                        authorization,
                    })
                }).collect())
                .unwrap_or(Ok(vec![]));
            match (owner, items) {
                (Some(Ok(o)), Ok(items)) => match app.venue.lock().await.add_signature_items(o, &items) {
                    Ok(n) => (200, json!({"accepted": n})),
                    Err(e) => err(409, e),
                },
                _ => err(400, "owner and items required"),
            }
        }
        (_, true, "/api/wallet/nostr/challenge") => match (jb["wallet"].as_str().map(parse_key), jb["trade_key"].as_str().map(parse_key)) {
            (Some(Ok(w)), Some(Ok(t))) => match app.venue.lock().await.wallet_nostr_challenge(w, t) {
                Ok(x) => (200, x),
                Err(e) => err(409, e),
            },
            _ => err(400, "wallet and trade_key required"),
        },
        (_, true, "/api/wallet/nostr/link") => match app.venue.lock().await.wallet_nostr_link(&jb) {
            Ok(x) => (200, x),
            Err(e) => err(409, e),
        },
        (_, true, "/api/wallet/lnurl/start") => match (jb["trade_key"].as_str().map(parse_key), jb["origin"].as_str()) {
            (Some(Ok(t)), Some(o)) => match app.venue.lock().await.wallet_lnurl_start(t, o) {
                Ok(x) => (200, x),
                Err(e) => err(409, e),
            },
            _ => err(400, "trade_key and origin required"),
        },
        // LUD-04 callback: errors are reported in the body with HTTP 200.
        (true, _, "/api/wallet/lnurl/callback") => {
            let g = |k| q(query, k).unwrap_or_default();
            (200, app.venue.lock().await.wallet_lnurl_callback(&g("k1"), &g("sig"), &g("key"), &g("t"), &g("e")))
        }
        (true, _, "/api/wallet/lnurl/status") => match app.venue.lock().await.wallet_lnurl_status(&q(query, "k1").unwrap_or_default()) {
            Ok(x) => (200, x),
            Err(e) => err(404, e),
        },
        (_, true, "/api/wallet/lnurl/confirm") => match app.venue.lock().await.wallet_lnurl_confirm(&jb) {
            Ok(x) => (200, x),
            Err(e) => err(409, e),
        },
        (true, _, p) if p.starts_with("/api/wallet/link/") => match parse_key(&p["/api/wallet/link/".len()..]) {
            Ok(k) => {
                let x = app.venue.lock().await.wallet_link_view(&k);
                if x.is_null() { err(404, "no wallet link") } else { (200, x) }
            }
            Err(e) => err(400, e),
        },
        (true, _, "/api/options/series") => (200, app.venue.lock().await.options_series_view()),
        (true, _, p) if p.starts_with("/api/options/book/") => match parse_key(&p["/api/options/book/".len()..]) {
            Ok(k) => {
                let depth = q(query, "depth").and_then(|d| d.parse().ok()).unwrap_or(25usize).min(200);
                match app.venue.lock().await.options_book(&k, depth) {
                    Ok(x) => (200, x),
                    Err(e) => err(404, e),
                }
            }
            Err(e) => err(400, e),
        },
        (true, _, "/api/options/batches") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(50usize).min(500);
            let v = app.venue.lock().await;
            if v.opts.is_none() { err(404, "options are off on this venue") } else { (200, v.option_batches(limit)) }
        }
        (true, _, p) if p.starts_with("/api/options/account/") => match parse_key(&p["/api/options/account/".len()..]) {
            Ok(k) => {
                let x = app.venue.lock().await.options_account(&k);
                if x.is_null() { err(404, "no such account, or options are off") } else { (200, x) }
            }
            Err(e) => err(400, e),
        },
        (_, true, "/api/options/intent-id") => {
            let v = app.venue.lock().await;
            match v.option_intent_from_json(&jb["intent"]) {
                Ok(i) => intent_id_response(i.id(), #[cfg(feature = "pq-authorization")]
                    v.pq_desk_order_message(&i.owner, |deployment| OrderAuthorization::option(&i, deployment))),
                Err(e) => err(400, e),
            }
        }
        (_, true, "/api/options/intents") => {
            let mut v = app.venue.lock().await;
            if v.opts.is_none() {
                return err(404, "options are off on this venue");
            }
            match v.option_intent_from_json(&jb["intent"]) {
                Ok(i) => match desk_order_signer(&jb) {
                    Ok(signer) => wrap(v.option_submit_with(i, signer)),
                    Err(response) => response,
                },
                Err(e) => err(400, e),
            }
        }
        (_, true, p) if crate::core::options::transfer_op(p.trim_start_matches("/api/options/")).is_some() && p.starts_with("/api/options/") => {
            let mut v = app.venue.lock().await;
            if v.opts.is_none() {
                return err(404, "options are off on this venue");
            }
            match v.option_transfer(&p["/api/options/".len()..], &jb) {
                Ok(x) => (200, x),
                Err(e) => err(409, e),
            }
        }
        (true, _, "/api/spot/book") => {
            let depth = q(query, "depth").and_then(|d| d.parse().ok()).unwrap_or(25usize).min(200);
            match app.venue.lock().await.spot_book(depth) {
                Ok(x) => (200, x),
                Err(e) => err(404, e),
            }
        }
        (true, _, "/api/spot/trades") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(60usize).min(500);
            let v = app.venue.lock().await;
            if v.spot.is_none() { err(404, "spot is off on this venue") } else { (200, json!(v.spot_trades(limit))) }
        }
        (true, _, p) if p.starts_with("/api/spot/account/") => match parse_key(&p["/api/spot/account/".len()..]) {
            Ok(k) => {
                let x = app.venue.lock().await.spot_account(&k);
                if x.is_null() { err(404, "no such account, or spot is off") } else { (200, x) }
            }
            Err(e) => err(400, e),
        },
        (_, true, "/api/spot/intent-id") => {
            let v = app.venue.lock().await;
            match v.spot_intent_from_json(&jb["intent"]) {
                Ok(i) => intent_id_response(i.id(), #[cfg(feature = "pq-authorization")]
                    v.pq_desk_order_message(&i.owner, |deployment| OrderAuthorization::spot(&i, deployment))),
                Err(e) => err(400, e),
            }
        }
        (_, true, "/api/spot/intents") => {
            let mut v = app.venue.lock().await;
            if v.spot.is_none() {
                return err(404, "spot is off on this venue");
            }
            match v.spot_intent_from_json(&jb["intent"]) {
                Ok(i) => match desk_order_signer(&jb) {
                    Ok(signer) => wrap(v.spot_submit_with(i, signer)),
                    Err(response) => response,
                },
                Err(e) => err(400, e),
            }
        }
        (true, _, "/api/settlement/epoch") => wrap(app.venue.lock().await.settlement_epoch()),
        (true, _, "/api/settlement/open") => wrap(app.venue.lock().await.settlement_open()),
        (true, _, "/api/settlement/withdrawals") => wrap(app.venue.lock().await.collateral_withdrawals()),
        (true, _, "/api/explorer/settlements") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(50usize).min(500);
            wrap(app.venue.lock().await.settlement_results(limit))
        }
        (true, _, "/api/settlement/package") => match q(query, "owner").map(|o| parse_key(&o)) {
            Some(Ok(o)) => match app.venue.lock().await.settlement_package_for(&o) {
                Ok(x) => (200, x),
                Err(e) if e.contains("are off") || e.contains("no open package") => err(404, e),
                Err(e) => err(409, e),
            },
            _ => err(400, "owner required"),
        },
        (true, _, "/api/settlement/signatures") => {
            let seg = q(query, "segment").and_then(|s| s.parse().ok()).unwrap_or(0u64);
            match app.venue.lock().await.settlement_signatures(&q(query, "epoch").unwrap_or_default(), seg) {
                Ok(x) => (200, x),
                Err(e) => err(404, e),
            }
        }
        (_, true, "/api/settlement/package") => wrap(app.venue.lock().await.settlement_package(body, header(head, "x-shz-batcher").as_deref())),
        (_, true, "/api/settlement/result") => wrap(app.venue.lock().await.settlement_result(body, header(head, "x-shz-batcher").as_deref())),
        (_, true, "/api/settlement/signature") => match app.venue.lock().await.settlement_signature(&jb) {
            Ok(x) => (200, x),
            Err(e) if e.starts_with("BAD") || e.contains("65 bytes") => err(400, e),
            Err(e) => err(409, e),
        },
        (_, true, "/api/settlement/withdraw") => wrap(app.venue.lock().await.collateral_withdraw(&jb)),
        (_, true, "/api/collateral/address") => match jb["owner"].as_str().map(parse_key) {
            Some(Ok(o)) => wrap(app.venue.lock().await.collateral_address(o)),
            _ => err(400, "owner required"),
        },
        (true, _, p) if p.starts_with("/api/collateral/") => match parse_key(&p["/api/collateral/".len()..]) {
            Ok(k) => match app.venue.lock().await.collateral_view(&k) {
                Ok(x) => (200, x),
                Err(e) => err(404, e),
            },
            Err(e) => err(400, e),
        },
        (true, _, "/v1/candles") => candles(app, query).await,
        (true, _, "/api/explorer/packets") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(50usize).min(600);
            let v = app.venue.lock().await;
            (200, json!(v.packets.iter().rev().take(limit).map(packet_json).collect::<Vec<_>>()))
        }
        (true, _, p) if p.starts_with("/api/explorer/packet/") => {
            let seq: u64 = p.rsplit('/').next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let v = app.venue.lock().await;
            let fills: Vec<Value> = v.trades.iter().filter(|t| t.packet.as_ref().is_some_and(|p| p.seq == seq)).map(trade_json).collect();
            match v.packets.iter().find(|p| p.seq == seq) {
                Some(p) => (200, json!({"packet": packet_json(p), "fills": fills})),
                None => err(404, "packet not retained"),
            }
        }
        (true, _, p) if p.starts_with("/api/explorer/fill/") => match parse_key(&p["/api/explorer/fill/".len()..]) {
            Ok(k) => {
                let v = app.venue.lock().await;
                let x = v.fill_explorer(&k);
                if x.is_null() { err(404, "no such fill") } else { (200, x) }
            }
            Err(e) => err(400, e),
        },
        (true, _, "/api/explorer/batches") => {
            let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(50usize).min(500);
            let v = app.venue.lock().await;
            (200, json!(v.batches.values().rev().take(limit).map(|b| v.batch_json(b)).collect::<Vec<_>>()))
        }
        (true, _, p) if p.starts_with("/api/explorer/batch/") => {
            let seq: u64 = p.rsplit('/').next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let v = app.venue.lock().await;
            match v.batches.get(&seq) {
                Some(b) => {
                    let fills: Vec<Value> = v.trades.iter().filter(|t| t.batch_seq == Some(seq)).map(trade_json).collect();
                    (200, json!({"batch": v.batch_json(b), "fills": fills}))
                }
                None => err(404, "no such batch"),
            }
        }
        (true, _, "/api/explorer/accounts") => {
            let v = app.venue.lock().await;
            (200, json!(v.accounts.values().map(|a| json!({
                "owner": hex::encode(a.owner), "kind": a.kind, "label": a.label, "cap_sats": a.cap_sats,
                "outpoint": {"txid": hex::encode(a.outpoint.txid), "vout": a.outpoint.vout},
                "explorer_url": (a.kind == "utxo" && v.coll.as_ref().is_none_or(|c| c.cfg.net == crate::core::collateral::Net::Testnet4)).then(|| format!("https://mempool.space/testnet4/tx/{}", hex::encode(a.outpoint.txid))),
                "balance": v.balance(&a.owner).map(|b| crate::core::balance_json(&b)),
                "account": v.collateral_explorer(&a.owner),
                "position": v.position(&a.owner),
            })).collect::<Vec<_>>()))
        }
        (true, _, "/api/explorer/journal") => {
            let v = app.venue.lock().await;
            (200, json!({"journal": v.journal(), "fee_ledger": v.ledger_totals()}))
        }
        (true, _, "/api/explorer/dlc") => {
            let relay = app.venue.lock().await.relay_url.clone();
            match crate::feed::relay_get(&relay, "/v1/dlc/events").await {
                Ok(x) => (200, x),
                Err(e) => err(502, e),
            }
        }
        _ => err(404, "not found"),
    }
}

async fn register_draft(app: &App, jb: &Value) -> (u16, Value) {
    let owner = match jb["owner"].as_str().map(parse_key) {
        Some(Ok(o)) => o,
        _ => return err(400, "owner required"),
    };
    let kind = jb["kind"].as_str().unwrap_or("demo").to_string();
    let coll = app.venue.lock().await.coll.as_ref().map(|c| c.cfg.clone());
    if let (Some(cfg), "utxo") = (coll, kind.as_str()) {
        // --collateral-chain: the outpoint must pay account(owner, B, refund_height), checked on our node.
        let rh = match jb["refund_height"].as_u64() {
            Some(h) => h as u32,
            None => return err(400, "refund_height required (the outpoint pays account(owner, B, refund_height))"),
        };
        let (txid, vout) = match (jb["outpoint"]["txid"].as_str().map(parse_key), jb["outpoint"]["vout"].as_u64()) {
            (Some(Ok(t)), Some(v)) if v <= u32::MAX as u64 => (t, v as u32),
            _ => return err(400, "outpoint {txid, vout} required"),
        };
        match crate::core::collateral::check_outpoint(&cfg, &owner, rh, &txid, vout).await {
            Ok(seen) => {
                let mut v = app.venue.lock().await;
                if let Err(e) = v.collateral_explicit(owner, rh, seen) {
                    return err(409, e);
                }
                return match v.register_draft(owner, "collateral", None, None) {
                    Ok(x) => (200, x),
                    Err(e) => err(409, e),
                };
            }
            Err(e) => return err(409, e),
        }
    }
    let (outpoint, value) = if kind == "utxo" {
        let txid = match jb["outpoint"]["txid"].as_str().map(parse_key) {
            Some(Ok(t)) => t,
            _ => return err(400, "outpoint.txid required"),
        };
        let vout = jb["outpoint"]["vout"].as_u64().unwrap_or(u64::MAX);
        if vout > u32::MAX as u64 {
            return err(400, "outpoint.vout required");
        }
        match verify_utxo(&app.mempool_api, &owner, &txid, vout as u32).await {
            Ok(v) => (Some(BtcOutPoint { txid, vout: vout as u32 }), Some(v)),
            Err(e) => return err(409, e),
        }
    } else {
        (None, None)
    };
    match app.venue.lock().await.register_draft(owner, &kind, outpoint, value) {
        Ok(x) => (200, x),
        Err(e) => err(409, e),
    }
}

/// BIP341 key-path output key for an x-only internal key with no script tree.
pub fn p2tr_output_key(internal: &[u8; 32]) -> Option<[u8; 32]> {
    let p = shz_dlc::lift_x_even(internal).ok()?;
    let t = tagged_hash(b"TapTweak", internal);
    let ts: Scalar = Option::from(Scalar::from_repr(t.into()))?;
    let q = (p + ProjectivePoint::GENERATOR * ts).to_affine();
    let enc = k256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&q, true);
    enc.as_bytes()[1..33].try_into().ok()
}

async fn curl_json(url: String) -> Result<Value, String> {
    let out = tokio::task::spawn_blocking(move || std::process::Command::new("curl").args(["-s", "-m", "10", "-A", "shz-venue/1", &url]).output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("curl: {e}"))?;
    serde_json::from_slice(&out.stdout).map_err(|_| format!("unexpected response: {}", String::from_utf8_lossy(&out.stdout).chars().take(120).collect::<String>()))
}

/// The outpoint must be unspent and pay P2TR (key path) to the owner's key.
async fn verify_utxo(api: &str, owner: &[u8; 32], txid: &[u8; 32], vout: u32) -> Result<u64, String> {
    let txid_hex = hex::encode(txid);
    let tx = curl_json(format!("{api}/tx/{txid_hex}")).await?;
    let out = tx["vout"].get(vout as usize).ok_or("no such output")?;
    let expected = format!("5120{}", hex::encode(p2tr_output_key(owner).ok_or("bad owner key")?));
    if out["scriptpubkey"].as_str() != Some(expected.as_str()) {
        return Err("output does not pay P2TR to the owner key".into());
    }
    // Unconfirmed collateral can be replaced or double-spent: require one confirmation.
    if tx["status"]["confirmed"].as_bool() != Some(true) {
        return Err("funding transaction is unconfirmed; register after 1 confirmation".into());
    }
    let spent = curl_json(format!("{api}/tx/{txid_hex}/outspend/{vout}")).await?;
    if spent["spent"].as_bool() != Some(false) {
        return Err("output is spent or unknown".into());
    }
    out["value"].as_u64().ok_or_else(|| "missing value".into())
}

fn interval_ms(query: &str) -> Option<(String, u64)> {
    let iv = q(query, "interval").unwrap_or_else(|| "1m".into());
    INTERVALS.iter().find(|(n, _)| *n == iv).map(|(n, ms)| (n.to_string(), *ms))
}

/// Chart instruments this relay serves: the perpetual (oracle marks and fills) and, with
/// `--spot`, the BTC/USDT spot pair (committed spot fills).
fn instrument_ok(v: &Venue, instrument: Option<&str>) -> Option<&'static str> {
    match instrument {
        Some(MARKET) => Some(MARKET),
        Some(SPOT_MARKET) if v.spot.is_some() => Some(SPOT_MARKET),
        _ => None,
    }
}

fn candles_for(v: &Venue, instrument: &str, ms: u64, limit: usize) -> Vec<Value> {
    let mut agg: std::collections::BTreeMap<u64, [f64; 5]> = std::collections::BTreeMap::new();
    let src = if instrument == SPOT_MARKET { v.spot.as_ref().map(|s| &s.candles).unwrap_or(&v.candles) } else { &v.candles };
    for (&minute, c) in src {
        let b = minute / ms * ms;
        let e = agg.entry(b).or_insert([c[0], c[1], c[2], c[3], 0.0]);
        e[1] = e[1].max(c[1]);
        e[2] = e[2].min(c[2]);
        e[3] = c[3];
        e[4] += c[4];
    }
    let all: Vec<_> = agg.into_iter().collect();
    let start = all.len().saturating_sub(limit);
    all[start..]
        .iter()
        .map(|(t, c)| json!({"time": t, "open": c[0], "high": c[1], "low": c[2], "close": c[3], "volume": c[4]}))
        .collect()
}

async fn candles(app: &App, query: &str) -> (u16, Value) {
    let v = app.venue.lock().await;
    let Some(inst) = instrument_ok(&v, q(query, "instrument").as_deref()) else {
        return err(404, format!("unsupported instrument; this relay serves {MARKET}{}", if v.spot.is_some() { format!(" and {SPOT_MARKET}") } else { String::new() }));
    };
    let Some((name, ms)) = interval_ms(query) else { return err(400, "unsupported interval") };
    let limit = q(query, "limit").and_then(|d| d.parse().ok()).unwrap_or(900usize).min(900);
    (200, json!({"instrument": inst, "interval": name, "candles": candles_for(&v, inst, ms, limit)}))
}

// -------------------------------------------------------------------- ws ----

async fn ws(app: Arc<App>, stream: TcpStream) {
    let peer = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let mut path = String::new();
    // The callback signature is fixed by tungstenite (its error type is an HTTP response).
    let mut client = None;
    // Every upgrade is charged to the client's per-address bucket (same rule as HTTP); a client
    // over its limit gets 429 instead of the handshake.
    #[allow(clippy::result_large_err)]
    let cb = |req: &Request, resp: Response| {
        path = req.uri().to_string();
        let fwd: Vec<String> = req.headers().get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok().map(String::from)).collect();
        client = crate::agent_api::client_addr(&peer, &fwd);
        match crate::agent_api::limit(&app, &client).filter(|r| !r.ok) {
            None => Ok(resp),
            Some(r) => {
                let mut e = tokio_tungstenite::tungstenite::http::Response::new(Some("rate limited".to_string()));
                *e.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::TOO_MANY_REQUESTS;
                if let Ok(v) = r.reset_ms.div_ceil(1000).max(1).to_string().parse() {
                    e.headers_mut().insert("retry-after", v);
                }
                Err(e)
            }
        }
    };
    let Ok(ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else { return };
    let (mut tx, mut rx) = ws.split();
    let (p, query) = path.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((path.clone(), String::new()));
    if p == "/agent/v1/ws" {
        crate::agent_api::ws(app, tx, rx, client).await;
        return;
    }
    let mut events = app.events.subscribe();
    let candle_mode = p == "/v1/stream";
    let iv = interval_ms(&query);
    let inst_ok = { instrument_ok(&*app.venue.lock().await, q(&query, "instrument").as_deref()) };
    let inst = inst_ok.unwrap_or(MARKET);
    if candle_mode && (inst_ok.is_none() || iv.is_none()) {
        let _ = tx.send(Message::text(json!({"type": "error", "error": "unsupported instrument or interval"}).to_string())).await;
        return;
    }
    if !candle_mode {
        let hello = { app.venue.lock().await.status() };
        if tx.send(Message::text(json!({"type": "status", "status": hello}).to_string())).await.is_err() {
            return;
        }
    }
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Ok(ev) = ev else { continue };
                let frame = if candle_mode {
                    let kind: Value = serde_json::from_str(&ev).unwrap_or(Value::Null);
                    let feeds = if inst == SPOT_MARKET { kind["type"] == "spot_trade" } else { kind["type"] == "trade" || kind["type"] == "mark" };
                    if !feeds { continue }
                    let (name, ms) = iv.clone().unwrap();
                    let last = { candles_for(&*app.venue.lock().await, inst, ms, 1).pop() };
                    match last {
                        Some(c) => json!({"type": "candle", "instrument": inst, "interval": name, "candle": c}).to_string(),
                        None => continue,
                    }
                } else { ev };
                if tx.send(Message::text(frame)).await.is_err() { break }
            }
            _ = heartbeat.tick() => {
                let hb = if candle_mode {
                    json!({"type": "heartbeat", "instrument": inst, "interval": iv.as_ref().map(|x| x.0.clone())})
                } else {
                    json!({"type": "heartbeat", "server_us": now_us()})
                };
                if tx.send(Message::text(hb.to_string())).await.is_err() { break }
            }
            m = rx.next() => if m.is_none() || matches!(m, Some(Err(_)) | Some(Ok(Message::Close(_)))) { break },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "pq-authorization")]
    #[tokio::test]
    async fn hybrid_intent_api_accepts_a_bound_envelope_and_restores_the_queue() {
        use rand_core::OsRng;
        use shz_dex::routing::{public, tiered::IntentV6};
        use shz_dlc::bip340_sign;
        use shz_pq_signatures::{Action, Algorithm, Envelope, Intent, Policy, SigningKey};

        let dir = std::env::temp_dir().join(format!("shz-venue-pq-{}-{}", std::process::id(), now_us()));
        let mut venue = Venue::open(&dir, [7; 32], "http://127.0.0.1:9".into()).unwrap();
        let legacy_key = [23; 32];
        let owner = public(&legacy_key);
        let draft = venue.register_draft(owner, "demo", None, None).unwrap();
        let digest = parse_key(draft["allocation_digest"].as_str().unwrap()).unwrap();
        venue.register(draft["draft_id"].as_str().unwrap(), bip340_sign(&legacy_key, &digest).unwrap()).unwrap();
        let received_us = now_us();
        venue.ingest_packet(crate::core::PacketRec {
            seq: 1, slot_us: received_us - 300_000, status: "VALID".into(),
            median_e8: Some(100_000 * 100_000_000), digest: [66; 32], signers: json!([]),
            verified: true, received_us,
        }).unwrap();
        let signer = SigningKey::generate(Algorithm::SlhDsaShake128f, 5, &mut OsRng).unwrap();
        venue.set_pq_order_key(owner, hex::encode(signer.public_key().encode())).unwrap();
        let mut order = json!({
            "owner": hex::encode(owner), "channel": draft["outpoint"], "sequence": 1,
            "expires_us": now_us() + 30_000_000,
            "action": "post", "side": "short", "tier": "standard",
            "quantity": 100, "limit_usd": 100_000, "leverage_bps": 10_000,
            "max_fee_ppm": 0, "max_fee_sats": 10_000, "max_mark_age_us": 5_000_000
        });
        let typed: IntentV6 = venue.intent_from_json(&order).unwrap();
        let id = typed.id();
        order["signature"] = json!(hex::encode(bip340_sign(&legacy_key, &id).unwrap().to_bytes()));
        let mut overflow = order.clone();
        overflow["leverage_bps"] = json!((1u64 << 32) + 10_000);
        assert!(venue.intent_from_json(&overflow).is_err());
        let app = App {
            venue: Arc::new(Mutex::new(venue)), events: broadcast::channel(16).0,
            ui_dir: dir.join("ui"), mempool_api: String::new(),
            agent: Arc::new(crate::agent_api::ApiState::with_rate(0.01, crate::agent_api::BURST)),
        };
        let bare = serde_json::to_vec(&json!({"intent": order})).unwrap();
        let (status, response) = api(&app, "POST", "/api/intent-id", "", "", &bare).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(api(&app, "POST", "/api/intents", "", "", &bare).await.0, 409);
        let message = &response["pq"];
        let parse = |field: &str| parse_key(message[field].as_str().unwrap()).unwrap();
        let payload = hex::decode(message["payload_hex"].as_str().unwrap()).unwrap();
        let signed_intent = Intent {
            deployment: parse("deployment"), principal: parse("principal"),
            request_id: parse("request_id"), action: Action::TradeIntent, payload: &payload,
        };
        assert_eq!(message["action"], Action::TradeIntent as u8);
        let policy = Policy::all(5, vec![signer.public_key().clone()]).unwrap();
        let signature = signer.sign(&policy, &signed_intent, &mut OsRng).unwrap();
        let envelope = Envelope::assemble(5, vec![signature]).unwrap();
        let body = serde_json::to_vec(&json!({"intent": order, "authorization": hex::encode(envelope.encode())})).unwrap();
        let (status, admission) = api(&app, "POST", "/api/intents", "", "", &body).await;
        assert_eq!(status, 200, "{admission}");
        drop(app);

        let mut restored = Venue::open(&dir, [7; 32], "http://127.0.0.1:9".into()).unwrap();
        assert_eq!(restored.intents[&id].status, "queued");
        assert_eq!(restored.pq_order_message(&typed).unwrap().unwrap()["epoch"], 5);
        restored.tick().unwrap();
        assert_eq!(restored.intents[&id].status, "resting");
        drop(restored);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "pq-authorization")]
    #[tokio::test]
    async fn hybrid_settlement_prepares_restarts_commits_and_fence_aborts() {
        use rand_core::OsRng;
        use shz_dex::routing::{
            COALESCE_US, durable::Disposition, pq_orders::SettlementAction, public,
            tiered_durable::ABORT_AFTER_US,
        };
        use shz_dlc::bip340_sign;
        use shz_pq_signatures::{Algorithm, Envelope, Intent, Policy, SigningKey};

        async fn request(addr: std::net::SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
            let header = format!(
                "{method} {path} HTTP/1.1\r\nHost: venue\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            let mut reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await.unwrap().unwrap();
            let split = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = std::str::from_utf8(&reply[..split]).unwrap();
            let code = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            (code, serde_json::from_slice(&reply[split + 4..]).unwrap())
        }

        async fn post(addr: std::net::SocketAddr, path: &str, value: Value) -> (u16, Value) {
            request(addr, "POST", path, &serde_json::to_vec(&value).unwrap()).await
        }

        fn proof(signer: &SigningKey, intent: Intent<'_>) -> String {
            let epoch = signer.public_key().epoch();
            let policy = Policy::all(epoch, vec![signer.public_key().clone()]).unwrap();
            let signature = signer.sign(&policy, &intent, &mut OsRng).unwrap();
            hex::encode(Envelope::assemble(epoch, vec![signature]).unwrap().encode())
        }

        async fn trade(app: &App, addr: std::net::SocketAddr, seq: u64, keys: &[([u8; 32], [u8; 32], Value)], signer: &SigningKey) {
            let mut venue = app.venue.lock().await;
            let stamp = now_us().max(venue.router.router().unwrap().clock_us());
            venue.ingest_packet(crate::core::PacketRec {
                seq, slot_us: stamp - 300_000, status: "VALID".into(),
                median_e8: Some(100_000 * 100_000_000), digest: [seq as u8; 32],
                signers: json!([]), verified: true, received_us: stamp,
            }).unwrap();
            drop(venue);
            let mut due = stamp;
            for (i, (secret, owner, outpoint)) in keys.iter().enumerate() {
                let mut order = json!({
                    "owner": hex::encode(owner), "channel": outpoint, "sequence": seq,
                    "expires_us": stamp + 30_000_000, "tier": "standard",
                    "action": if i == 0 { "post" } else { "take" },
                    "side": if i == 0 { "short" } else { "long" },
                    "quantity": 100, "limit_usd": 100_000, "leverage_bps": 10_000,
                    "max_fee_ppm": 0, "max_fee_sats": 10_000, "max_mark_age_us": 5_000_000
                });
                let (status, response) = post(addr, "/api/intent-id", json!({"intent": order})).await;
                assert_eq!(status, 200, "{response}");
                let id = parse_key(response["id"].as_str().unwrap()).unwrap();
                order["signature"] = json!(hex::encode(bip340_sign(secret, &id).unwrap().to_bytes()));
                let mut body = json!({"intent": order});
                if i == 0 {
                    let context = &response["pq"];
                    let parse = |name: &str| parse_key(context[name].as_str().unwrap()).unwrap();
                    let payload = hex::decode(context["payload_hex"].as_str().unwrap()).unwrap();
                    body["authorization"] = json!(proof(signer, Intent {
                        deployment: parse("deployment"), principal: *owner, request_id: id,
                        action: shz_pq_signatures::Action::TradeIntent, payload: &payload,
                    }));
                }
                let (status, result) = post(addr, "/api/intents", body).await;
                assert_eq!(status, 200, "{result}");
                due = result["due_us"].as_u64().unwrap();
                app.venue.lock().await.tick_at(due).unwrap();
            }
            let mut venue = app.venue.lock().await;
            let window_end = (due / COALESCE_US + 1) * COALESCE_US;
            venue.tick_at(window_end).unwrap();
            assert_eq!(venue.batches[&seq].phase, "sealed");
            assert_eq!(venue.batches[&seq].window.1, window_end);
        }

        async fn items(addr: std::net::SocketAddr, owner: [u8; 32], secret: &[u8; 32], expected: &str) -> (Value, [u8; 32], [u8; 32]) {
            let path = format!("/api/account/{}", hex::encode(owner));
            let (status, account) = request(addr, "GET", &path, &[]).await;
            assert_eq!(status, 200, "{account}");
            let pending = account["pending_signatures"].as_array().unwrap();
            let item = pending.iter().find(|entry| entry["kind"] == expected).unwrap();
            let digest = parse_key(item["message"].as_str().unwrap()).unwrap();
            let signature = hex::encode(bip340_sign(secret, &digest).unwrap().to_bytes());
            let deployment = account["pq_order"]["deployment"].as_str().map(|s| parse_key(s).unwrap()).unwrap_or_default();
            (json!({"owner": hex::encode(owner), "items": [{"id": item["id"], "signature": signature}]}), digest, deployment)
        }

        async fn expect_signatures(addr: std::net::SocketAddr, body: Value, accepted: u64) {
            assert_eq!(
                post(addr, "/api/signatures", body).await,
                (200, json!({"accepted": accepted})),
            );
        }

        fn abort_at_deadline(venue: &mut Venue, seq: u64, phase: &str) {
            let deadline = venue.batches[&seq].window.1 + ABORT_AFTER_US;
            venue.tick_at(deadline - 1).unwrap();
            assert_eq!(venue.batches[&seq].phase, phase);
            assert!(venue.router.acknowledgement(seq).unwrap().is_none());
            for (_, owner, _, _) in &venue.batches[&seq].accounts {
                assert!(venue.balance(owner).unwrap().pending > 0);
            }

            venue.tick_at(deadline).unwrap();
            assert_eq!(venue.batches[&seq].phase, "aborted");
            assert!(venue.pending.is_empty());
            let bundle = venue.router.acknowledgement(seq).unwrap().unwrap();
            assert_eq!(bundle.disposition, Disposition::FencedAbort);
            for lane in &bundle.channels {
                assert_eq!(lane.next.revision, lane.previous.revision + 1);
                assert_eq!(lane.next.commitment, lane.previous.commitment);
                assert_eq!(lane.next.state, lane.previous.state);
                assert_eq!(venue.router.head(&lane.channel).unwrap(), Some(lane.next));
            }
            for (_, owner, _, _) in &venue.batches[&seq].accounts {
                let balance = venue.balance(owner).unwrap();
                assert_eq!(balance.pending, 0);
                assert!(balance.conserved());
            }
        }

        let dir = std::env::temp_dir().join(format!("shz-venue-settlement-{}-{}", std::process::id(), now_us()));
        let open = |minimum| Venue::open_at_tip(&dir, [7; 32], "http://127.0.0.1:9".into(), minimum).unwrap();
        let launch = |venue| {
            let app = Arc::new(App {
                venue: Arc::new(Mutex::new(venue)), events: broadcast::channel(16).0,
                ui_dir: dir.join("ui"), mempool_api: String::new(),
                agent: Arc::new(crate::agent_api::ApiState::with_rate(0.01, crate::agent_api::BURST)),
            });
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(serve(app.clone(), listener));
                (app, addr, server)
            }
        };
        let mut venue = open(None);
        let keys = [[23; 32], [24; 32]].map(|secret| {
            let owner = public(&secret);
            let draft = venue.register_draft(owner, "demo", None, None).unwrap();
            let digest = parse_key(draft["allocation_digest"].as_str().unwrap()).unwrap();
            venue.register(draft["draft_id"].as_str().unwrap(), bip340_sign(&secret, &digest).unwrap()).unwrap();
            (secret, owner, draft["outpoint"].clone())
        });
        let signer = SigningKey::generate(Algorithm::SlhDsaShake128f, 5, &mut OsRng).unwrap();
        venue.set_pq_order_key(keys[0].1, hex::encode(signer.public_key().encode())).unwrap();
        venue.enable_pq_settlement().unwrap();
        let (app, addr, server) = launch(venue).await;
        trade(&app, addr, 1, &keys, &signer).await;
        let (mut secure, approval_digest, deployment) = items(addr, keys[0].1, &keys[0].0, "batch_approval").await;
        let (legacy, _, _) = items(addr, keys[1].1, &keys[1].0, "batch_approval").await;
        expect_signatures(addr, legacy, 1).await;
        assert_eq!(post(addr, "/api/signatures", secure.clone()).await.0, 409);
        let approval = proof(&signer, SettlementAction::BatchApproval.intent(deployment, keys[0].1, &approval_digest));
        secure["items"][0]["authorization"] = json!(approval);
        let mut invalid = secure.clone();
        invalid["items"][0]["signature"] = json!(hex::encode(bip340_sign(&keys[1].0, &approval_digest).unwrap().to_bytes()));
        assert_eq!(post(addr, "/api/signatures", invalid).await.0, 409);
        expect_signatures(addr, secure, 1).await;
        let prepared_tip = {
            let venue = app.venue.lock().await;
            assert_eq!(venue.batches[&1].phase, "prepared");
            venue.router.tip().unwrap()
        };
        let (partial, partial_digest, _) = items(addr, keys[1].1, &keys[1].0, "channel_ack").await;
        expect_signatures(addr, partial.clone(), 1).await;
        assert_eq!(app.venue.lock().await.router.tip().unwrap(), prepared_tip);
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        drop(app);

        let (app, addr, server) = launch(open(Some(prepared_tip))).await;
        {
            let venue = app.venue.lock().await;
            assert_eq!(venue.batches[&1].phase, "prepared");
            assert_eq!(venue.router.tip().unwrap(), prepared_tip);
        }
        let (mut secure, ack_digest, deployment) = items(addr, keys[0].1, &keys[0].0, "channel_ack").await;
        let (legacy, replayed_digest, _) = items(addr, keys[1].1, &keys[1].0, "channel_ack").await;
        assert_eq!(partial["items"][0]["id"], legacy["items"][0]["id"]);
        assert_eq!(partial_digest, replayed_digest);
        expect_signatures(addr, partial, 1).await;
        assert_eq!(post(addr, "/api/signatures", secure.clone()).await.0, 409);
        secure["items"][0]["authorization"] = json!(approval);
        assert_eq!(post(addr, "/api/signatures", secure.clone()).await.0, 409);
        assert_eq!(app.venue.lock().await.router.tip().unwrap(), prepared_tip);
        let ack = proof(&signer, SettlementAction::ChannelAcknowledgement.intent(deployment, keys[0].1, &ack_digest));
        secure["items"][0]["authorization"] = json!(ack);
        expect_signatures(addr, secure.clone(), 1).await;
        let committed_balances = {
            let venue = app.venue.lock().await;
            assert_eq!(venue.batches[&1].phase, "committed");
            assert_eq!(venue.router.acknowledgement(1).unwrap().unwrap().disposition, Disposition::Commit);
            [&keys[0].1, &keys[1].1].map(|owner| venue.balance(owner).unwrap())
        };
        let committed_tip = app.venue.lock().await.router.tip().unwrap();
        expect_signatures(addr, secure, 0).await;
        assert_eq!(app.venue.lock().await.router.tip().unwrap(), committed_tip);

        trade(&app, addr, 2, &keys, &signer).await;
        let (late_approval, _, _) = items(addr, keys[1].1, &keys[1].0, "batch_approval").await;
        abort_at_deadline(&mut *app.venue.lock().await, 2, "sealed");
        expect_signatures(addr, late_approval, 0).await;

        trade(&app, addr, 3, &keys, &signer).await;
        let (mut secure, digest, deployment) = items(addr, keys[0].1, &keys[0].0, "batch_approval").await;
        let (legacy, _, _) = items(addr, keys[1].1, &keys[1].0, "batch_approval").await;
        let approval = proof(&signer, SettlementAction::BatchApproval.intent(deployment, keys[0].1, &digest));
        secure["items"][0]["authorization"] = json!(approval);
        expect_signatures(addr, legacy, 1).await;
        expect_signatures(addr, secure, 1).await;
        let (mut secure, digest, deployment) = items(addr, keys[0].1, &keys[0].0, "channel_ack").await;
        let (late_ack, _, _) = items(addr, keys[1].1, &keys[1].0, "channel_ack").await;
        let ack = proof(&signer, SettlementAction::ChannelAcknowledgement.intent(deployment, keys[0].1, &digest));
        secure["items"][0]["authorization"] = json!(ack);
        expect_signatures(addr, secure, 1).await;
        abort_at_deadline(&mut *app.venue.lock().await, 3, "prepared");
        let aborted_tip = app.venue.lock().await.router.tip().unwrap();
        expect_signatures(addr, late_ack, 0).await;
        assert_eq!(app.venue.lock().await.router.tip().unwrap(), aborted_tip);
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        drop(app);
        let venue = open(Some(aborted_tip));
        assert_eq!(venue.router.tip().unwrap(), aborted_tip);
        assert_eq!(venue.batches[&1].phase, "committed");
        assert_eq!(venue.batches[&2].phase, "aborted");
        assert_eq!(venue.batches[&3].phase, "aborted");
        assert_eq!([&keys[0].1, &keys[1].1].map(|owner| venue.balance(owner).unwrap()), committed_balances);
        assert!(venue.pending.is_empty());
        assert_eq!(venue.account_view(&keys[0].1)["pq_order"]["settlement"], true);
        drop(venue);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "pq-authorization")]
    #[tokio::test]
    async fn hybrid_desk_orders_match_cancel_and_replay_in_both_markets() {
        use crate::core::options::{NUM_BITS, transfer_digest};
        use rand_core::OsRng;
        use shz_dex::routing::{
            options::{Series, SettleAsset}, public, tiered::TierReject, tiered_durable::TieredDurableError,
        };
        use shz_dlc::{OracleAnnouncement, bip340_sign};
        use shz_margin::payoff::OptionKind;
        use shz_pq_signatures::{Action, Algorithm, Envelope, Intent, Policy, SigningKey};

        async fn post(app: &App, path: &str, value: Value) -> (u16, Value) {
            api(app, "POST", path, "", "", &serde_json::to_vec(&value).unwrap()).await
        }

        async fn order_body(app: &App, market: &str, mut order: Value, secret: &[u8; 32], signer: &SigningKey) -> (Value, Value) {
            let (status, response) = post(app, &format!("/api/{market}/intent-id"), json!({"intent": order})).await;
            assert_eq!(status, 200, "{response}");
            let id = parse_key(response["id"].as_str().unwrap()).unwrap();
            order["signature"] = json!(hex::encode(bip340_sign(secret, &id).unwrap().to_bytes()));
            let pq = &response["pq"];
            let mut body = json!({"intent": order});
            if !pq.is_null() {
                let epoch = signer.public_key().epoch();
                let policy = Policy::all(epoch, vec![signer.public_key().clone()]).unwrap();
                let field = |name| parse_key(pq[name].as_str().unwrap()).unwrap();
                let action = if body["intent"]["action"] == "cancel" { Action::CancelIntent } else { Action::TradeIntent };
                assert_eq!(field("request_id"), id);
                assert_eq!(pq["action"], action as u8);
                let payload = hex::decode(pq["payload_hex"].as_str().unwrap()).unwrap();
                let signature = signer.sign(&policy, &Intent {
                    deployment: field("deployment"), principal: field("principal"), request_id: id,
                    action, payload: &payload,
                }, &mut OsRng).unwrap();
                body["authorization"] = json!(hex::encode(Envelope::assemble(epoch, vec![signature]).unwrap().encode()));
            }
            (body, response)
        }

        async fn settle(app: &App, accounts: &[([u8; 32], [u8; 32], Value)]) {
            for (secret, owner, _) in accounts {
                let account = app.venue.lock().await.account_view(owner);
                let pending = account["pending_signatures"].as_array().unwrap();
                let item = pending.iter().find(|entry| entry["kind"] == "option_ack").unwrap();
                let digest = parse_key(item["message"].as_str().unwrap()).unwrap();
                let signature = hex::encode(bip340_sign(secret, &digest).unwrap().to_bytes());
                assert_eq!(post(app, "/api/signatures", json!({
                    "owner": hex::encode(owner), "items": [{"id": item["id"], "signature": signature}],
                })).await.0, 200);
            }
        }

        let dir = std::env::temp_dir().join(format!("shz-desk-pq-{}-{}", std::process::id(), now_us()));
        let oracle = public(&[9; 32]);
        let usdt = [0xab; 32];
        let open = || {
            let mut venue = Venue::open(&dir, oracle, "http://127.0.0.1:9".into()).unwrap();
            venue.options_enable(Some(usdt)).unwrap();
            venue.spot_enable().unwrap();
            venue
        };
        let mut venue = open();
        let accounts = [[23; 32], [24; 32]].map(|secret| {
            let owner = public(&secret);
            let draft = venue.register_draft(owner, "demo", None, None).unwrap();
            let digest = parse_key(draft["allocation_digest"].as_str().unwrap()).unwrap();
            venue.register(draft["draft_id"].as_str().unwrap(), bip340_sign(&secret, &digest).unwrap()).unwrap();
            (secret, owner, draft["outpoint"].clone())
        });
        let funding_expiry = now_us() + 300_000_000;
        let stable = json!({"kind": "stable", "protocol": "rgb", "id": hex::encode(usdt), "decimals": 6});
        let asset = crate::core::options::asset_from_json(&stable).unwrap();
        for (i, op, asset, amount) in [
            (0, "fund", SettleAsset::Btc, 180_000),
            (1, "fund", SettleAsset::Btc, 40_000),
            (1, "deposit", asset, 500_000_000),
        ] {
            let (secret, owner, _) = &accounts[i];
            let code = crate::core::options::transfer_op(op).unwrap();
            let expiry = funding_expiry + code as u64;
            let digest = transfer_digest(code, owner, &asset, amount, expiry);
            venue.option_transfer(op, &json!({"owner": hex::encode(owner), "amount": amount, "expires_us": expiry,
                "asset": if op == "deposit" { stable.clone() } else { json!({"kind": "btc"}) },
                "signature": hex::encode(bip340_sign(secret, &digest).unwrap().to_bytes())})).unwrap();
        }
        let series = venue.router.list_series(
            Series { kind: OptionKind::Call, asset: SettleAsset::Btc, strike_usd: 100_000, event_id: "desk-pq".into() },
            OracleAnnouncement { event_id: "desk-pq".into(), maturity_unix: 2_000_000_000,
                oracle_pubkey_x: oracle, digit_nonces_x: vec![[1; 32]; NUM_BITS as usize] },
        ).unwrap();
        let signer = SigningKey::generate(Algorithm::SlhDsaShake128f, 4, &mut OsRng).unwrap();
        for (_, owner, _) in &accounts {
            venue.set_pq_order_key(*owner, hex::encode(signer.public_key().encode())).unwrap();
        }
        let launch = |venue| App { venue: Arc::new(Mutex::new(venue)), events: broadcast::channel(16).0,
            ui_dir: dir.join("ui"), mempool_api: String::new(),
            agent: Arc::new(crate::agent_api::ApiState::with_rate(0.01, crate::agent_api::BURST)) };
        let app = launch(venue);
        let raw = |account: usize, seq, action| {
            let (_, owner, channel) = &accounts[account];
            json!({"owner": hex::encode(owner), "channel": channel, "sequence": seq,
                   "expires_us": funding_expiry, "action": action})
        };
        let spot = |account, seq, action, buy, qty| {
            let mut intent = raw(account, seq, action);
            intent["buy"] = json!(buy);
            intent["qty_sats"] = json!(qty);
            intent["price"] = json!(90_000_000_000u64);
            intent
        };
        let option = |account, seq, action, long, premium| {
            let mut intent = raw(account, seq, action);
            intent["legs"] = json!([{"series": hex::encode(series), "long": long, "qty": 1}]);
            intent["premium_milli"] = json!(premium);
            intent
        };
        let (legacy, context) = order_body(&app, "spot", spot(0, 1, "post", false, 100_000), &accounts[0].0, &signer).await;
        assert!(context["pq"].is_null());
        assert_eq!(post(&app, "/api/spot/intents", legacy).await.0, 200);
        assert!(app.venue.lock().await.enable_pq_desk_orders().unwrap());
        let mut cancel = raw(0, 2, "cancel");
        cancel["cancel_target"] = context["id"].clone();
        let (cancel, _) = order_body(&app, "spot", cancel, &accounts[0].0, &signer).await;
        let tip = app.venue.lock().await.router.tip().unwrap();
        assert_eq!(post(&app, "/api/spot/intents", json!({"intent": cancel["intent"]})).await.0, 409);
        assert_eq!(app.venue.lock().await.router.tip().unwrap(), tip);
        assert_eq!(post(&app, "/api/spot/intents", cancel.clone()).await.0, 200);
        assert_eq!(post(&app, "/api/spot/intents", cancel).await.0, 409);
        let (ask, _) = order_body(&app, "spot", spot(0, 3, "post", false, 100_000), &accounts[0].0, &signer).await;
        let (post_option, _) = order_body(&app, "options", option(0, 3, "post", false, 3000), &accounts[0].0, &signer).await;
        {
            let mut venue = app.venue.lock().await;
            let tip = venue.router.tip().unwrap();
            let option = venue.option_intent_from_json(&post_option["intent"]).unwrap();
            let spot = venue.spot_intent_from_json(&ask["intent"]).unwrap();
            let signature_required = |e| matches!(e, TieredDurableError::Rejected(TierReject::Signature));
            assert!(venue.router.submit_option_agent(option, now_us(), [0; 32]).is_err_and(signature_required));
            assert!(venue.router.submit_spot_agent(spot, now_us(), [0; 32]).is_err_and(signature_required));
            assert_eq!(venue.router.tip().unwrap(), tip);
        }
        let mut overflow = post_option["intent"].clone();
        overflow["channel"]["vout"] = json!(1u64 << 32);
        assert_eq!(post(&app, "/api/options/intent-id", json!({"intent": overflow})).await.0, 400);
        assert_eq!(post(&app, "/api/options/intents", json!({"intent": post_option["intent"], "authorization": ask["authorization"]})).await.0, 409);
        let (mut edited, _) = order_body(&app, "options", option(0, 3, "post", false, 4000), &accounts[0].0, &signer).await;
        edited["authorization"] = post_option["authorization"].clone();
        assert_eq!(post(&app, "/api/options/intents", edited).await.0, 409);
        assert_eq!(post(&app, "/api/options/intents", post_option).await.0, 200);
        assert_eq!(post(&app, "/api/spot/intents", ask).await.0, 409);
        let (take, _) = order_body(&app, "options", option(1, 1, "take", true, 4000), &accounts[1].0, &signer).await;
        assert_eq!(post(&app, "/api/options/intents", take).await.1["outcome"], "staged");
        settle(&app, &accounts).await;

        let (post_option, context) = order_body(&app, "options", option(0, 4, "post", false, 3000), &accounts[0].0, &signer).await;
        assert_eq!(post(&app, "/api/options/intents", post_option).await.0, 200);
        let mut cancel = raw(0, 5, "cancel");
        cancel["cancel_target"] = context["id"].clone();
        let (cancel, _) = order_body(&app, "options", cancel, &accounts[0].0, &signer).await;
        assert_eq!(post(&app, "/api/options/intents", cancel).await.1["outcome"], "cancelled");
        let (ask, context) = order_body(&app, "spot", spot(0, 6, "post", false, 100_000), &accounts[0].0, &signer).await;
        let open_ask = context["id"].clone();
        assert_eq!(post(&app, "/api/spot/intents", ask).await.0, 200);
        let (take, _) = order_body(&app, "spot", spot(1, 2, "take", true, 40_000), &accounts[1].0, &signer).await;
        assert_eq!(post(&app, "/api/spot/intents", take).await.1["outcome"], "staged");
        settle(&app, &accounts).await;
        let rotated = SigningKey::generate(Algorithm::SlhDsaShake128f, 5, &mut OsRng).unwrap();
        app.venue.lock().await.set_pq_order_key(accounts[0].1, hex::encode(rotated.public_key().encode())).unwrap();
        drop(app);

        let app = launch(open());
        let venue = app.venue.lock().await;
        assert_eq!(venue.account_view(&accounts[0].1)["pq_order"]["desk_orders"], true);
        assert_eq!(venue.sequences(&accounts[0].1)["spot"], 6);
        assert_eq!(venue.sequences(&accounts[1].1)["option"], 2);
        assert_eq!(venue.spot_trades(10).len(), 1);
        drop(venue);
        let mut cancel = raw(0, 7, "cancel");
        cancel["cancel_target"] = open_ask;
        let (with_old_key, context) = order_body(&app, "spot", cancel.clone(), &accounts[0].0, &signer).await;
        assert_eq!(context["pq"]["epoch"], 5);
        assert_eq!(post(&app, "/api/spot/intents", with_old_key).await.0, 409);
        let (with_new_key, _) = order_body(&app, "spot", cancel, &accounts[0].0, &rotated).await;
        assert_eq!(post(&app, "/api/spot/intents", with_new_key).await.1["outcome"], "cancelled");
        drop(app);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Status code of one raw request on a fresh connection (the front end serves one per connection).
    async fn status(addr: std::net::SocketAddr, req: String) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        // Read the status line and, for a WebSocket, the first frame after the 101 head.
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1500), s.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            if let Some(p) = got.windows(4).position(|w| w == b"\r\n\r\n")
                && (!got.starts_with(b"HTTP/1.1 101") || got.len() > p + 4)
            {
                break;
            }
        }
        let code = String::from_utf8_lossy(&got).split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        (code, got)
    }
    fn get(path: &str, xff: Option<&str>) -> String {
        let f = xff.map(|x| format!("X-Forwarded-For: {x}\r\n")).unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: venue\r\n{f}\r\n")
    }
    fn upgrade(path: &str, xff: Option<&str>) -> String {
        let f = xff.map(|x| format!("X-Forwarded-For: {x}\r\n")).unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: venue\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{f}\r\n")
    }

    /// Behind the loopback proxy each forwarded client has its own bucket across /api, /v1,
    /// /agent/v1 and WebSocket upgrades; one client exhausting it does not touch another; the
    /// client-sent part of X-Forwarded-For cannot move a request to another bucket; static files
    /// and direct local processes are not limited.
    #[tokio::test(flavor = "multi_thread")]
    async fn per_address_buckets_through_the_proxy() {
        let dir = std::env::temp_dir().join(format!("shz-venue-http-rate-{}", crate::core::now_us()));
        let venue = Venue::open(&dir, [7; 32], "http://127.0.0.1:9".into()).unwrap();
        let ui = dir.join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::write(ui.join("index.html"), "<!doctype html>ok").unwrap();
        let app = Arc::new(App { venue: Arc::new(Mutex::new(venue)), events: broadcast::channel(16).0, ui_dir: ui, mempool_api: String::new(),
            // Burst 60 with a refill too slow to matter inside the test: no timing dependence.
            agent: Arc::new(crate::agent_api::ApiState::with_rate(0.01, crate::agent_api::BURST)) });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(app.clone(), listener));
        let (a, b) = (Some("203.0.113.1"), Some("203.0.113.2"));
        // Client A spends its burst across the API surfaces.
        let mut codes = vec![];
        for i in 0..(crate::agent_api::BURST as usize + 10) {
            let path = ["/api/status", "/v1/candles?instrument=SHZ-BTCUSD-INV&interval=1m", "/agent/v1/time"][i % 3];
            codes.push(status(addr, get(path, a)).await.0);
        }
        assert!(codes.iter().filter(|c| **c == 429).count() >= 9, "A is limited: {codes:?}");
        assert_eq!(status(addr, upgrade("/api/stream", a)).await.0, 429, "A's WebSocket upgrade is limited too");
        assert_eq!(status(addr, upgrade("/agent/v1/ws", a)).await.0, 429);
        // A cannot escape by prepending another address: the proxy's right-most hop decides.
        assert_eq!(status(addr, get("/api/status", Some("198.51.100.77, 203.0.113.1"))).await.0, 429);
        let (c, body) = status(addr, get("/agent/v1/time", a)).await;
        let text = String::from_utf8_lossy(&body).to_ascii_lowercase();
        assert!(c == 429 && text.contains("retry-after:") && text.contains("rate_limited"), "{text}");
        // Static files are not charged.
        assert_eq!(status(addr, get("/", a)).await.0, 200);
        // Client B is untouched: REST, the UI stream and the agent stream all work.
        let (c, body) = status(addr, get("/api/status", b)).await;
        assert_eq!(c, 200);
        assert!(String::from_utf8_lossy(&body).to_ascii_lowercase().contains("x-ratelimit-scope: address"));
        let (c, frame) = status(addr, upgrade("/api/stream", b)).await;
        assert_eq!(c, 101);
        assert!(String::from_utf8_lossy(&frame).contains("\"type\":\"status\""), "the UI stream sends its status hello");
        let (c, frame) = status(addr, upgrade("/agent/v1/ws", b)).await;
        assert!(c == 101 && String::from_utf8_lossy(&frame).contains("\"hello\""));
        // A direct local process (no X-Forwarded-For) is not limited.
        for _ in 0..(crate::agent_api::BURST as usize + 10) {
            assert_eq!(status(addr, get("/api/status", None)).await.0, 200);
        }
        let (_, body) = status(addr, get("/agent/v1/time", None)).await;
        assert!(String::from_utf8_lossy(&body).to_ascii_lowercase().contains("x-ratelimit-scope: local"));
        assert_eq!(status(addr, upgrade("/api/stream", None)).await.0, 101);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
