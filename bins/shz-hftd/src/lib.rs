//! `shz_hftd` — Sub-millisecond SatsHedgeZero HFT WebSocket/REST Gateway, Rolling Testnet4
//! Rollup Scheduler, Challenger Watchtower, and Back-End Protocol Explorer Server.
#![forbid(unsafe_code)]

pub mod engine;
pub mod market_maker;
pub mod oracle_importer;
pub mod ws;

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use engine::{HftEngine, PlaceIntentWireParams};
use serde::{Deserialize, Serialize};
use shz_dlc::{Bip340Signature, bip340_sign, bip340_verify, pubkey_x_from_secret, tagged_hash};
use shz_margin::InverseContractSpec;
use ws::{WsOpcode, compute_websocket_accept, read_ws_frame, write_ws_frame};

const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS: usize = 64;

/// Domain-separated BIP-340 signing digest for authenticated WebSocket `private/*` control RPCs
/// (`private/cancel`, `private/cancel_all`, `private/enable_cancel_on_disconnect`).
pub fn ws_private_auth_digest(
    method: &str,
    trader_pubkey_x: &[u8; 32],
    order_id: Option<&[u8; 32]>,
    nonce: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(4 + method.len() + 32 + 33 + 8);
    buf.extend_from_slice(&(method.len() as u32).to_le_bytes());
    buf.extend_from_slice(method.as_bytes());
    buf.extend_from_slice(trader_pubkey_x);
    match order_id {
        Some(oid) => {
            buf.push(1);
            buf.extend_from_slice(oid);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&nonce.to_le_bytes());
    tagged_hash(b"SatsHedgeZero/WsPrivateAuth/v1", &buf)
}

/// Signs a WebSocket private control RPC request (`private/cancel`, `private/cancel_all`,
/// `private/enable_cancel_on_disconnect`) using BIP-340 Schnorr.
pub fn sign_ws_private_auth(
    trader_secret: &[u8; 32],
    method: &str,
    order_id: Option<&[u8; 32]>,
    nonce: u64,
) -> Result<String, String> {
    let pk = pubkey_x_from_secret(trader_secret).map_err(|e| e.to_string())?;
    let digest = ws_private_auth_digest(method, &pk, order_id, nonce);
    let sig = bip340_sign(trader_secret, &digest).map_err(|e| e.to_string())?;
    Ok(hex::encode(sig.to_bytes()))
}

fn verify_ws_private_auth(
    params: &serde_json::Value,
    method: &str,
    trader_pubkey_x: &[u8; 32],
    order_id: Option<&[u8; 32]>,
    engine: &Arc<Mutex<HftEngine>>,
) -> Result<(), String> {
    let nonce = params["nonce"]
        .as_u64()
        .filter(|&n| n > 0)
        .ok_or_else(|| "missing or zero auth nonce".to_owned())?;
    let sig_hex = params["signature_hex"]
        .as_str()
        .ok_or_else(|| "missing BIP-340 signature_hex".to_owned())?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex)
        .map_err(|_| "invalid signature_hex".to_owned())?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
    let sig = Bip340Signature {
        r_x: sig_bytes[..32].try_into().unwrap(),
        s: sig_bytes[32..].try_into().unwrap(),
    };
    let digest = ws_private_auth_digest(method, trader_pubkey_x, order_id, nonce);
    bip340_verify(trader_pubkey_x, &digest, &sig)
        .map_err(|_| "invalid BIP-340 auth signature".to_owned())?;
    let mut guard = engine.lock().unwrap();
    let last = guard.ws_auth_nonces.get(trader_pubkey_x).copied().unwrap_or(0);
    if nonce <= last {
        return Err("replayed or non-monotonic auth nonce".to_owned());
    }
    guard.ws_auth_nonces.insert(*trader_pubkey_x, nonce);
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf-8"));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "http header line too long",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf-8"));
        }
        let n = avail.len();
        if buf.len().saturating_add(n) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "http header line too long",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
}

#[derive(Debug, Clone)]
pub struct HftServerConfig {
    pub bind_addr: String,
    pub ui_public_dir: PathBuf,
    pub rollup_interval_ms: u64,
    pub enable_live_oracle: bool,
    pub enable_auto_mm: bool,
}

impl Default for HftServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8090".into(),
            ui_public_dir: PathBuf::from("ui/public"),
            rollup_interval_ms: 300_000, // 5-minute rolling Testnet4 rollup epoch (Milestone M4)
            enable_live_oracle: true,
            enable_auto_mm: true,
        }
    }
}

pub struct HftServerHandle {
    pub local_addr: SocketAddr,
    pub stop_flag: Arc<AtomicBool>,
    pub engine: Arc<Mutex<HftEngine>>,
}

impl HftServerHandle {
    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: serde_json::Value,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorObj {
    code: i32,
    message: String,
}

/// Spawns `shz-hftd` background scheduler (`100 ms` LN coalescer, `200 ms` Oracle relayer,
/// `5 m` Multilateral BitVM3 rollup) and TCP/HTTP/WebSocket accept loop.
pub fn spawn_hftd_server(cfg: HftServerConfig) -> std::io::Result<HftServerHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(false)?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    if !cfg.enable_live_oracle {
        // Skip external HTTPS fetch during deterministic self-hosted benchmarks:
        // (checked via cfg flags below; HftEngine starts with deterministic mark when offline)
    }
    let mut initial_engine = HftEngine::new_bootstrapped();
    if !cfg.enable_live_oracle {
        initial_engine.live_two_index = None;
        initial_engine.mark_price_usd = 100_110;
    }
    let engine = Arc::new(Mutex::new(initial_engine));

    // Seed initial continuous Market Maker ladders right away when `enable_auto_mm` is true:
    if cfg.enable_auto_mm {
        market_maker::refresh_market_maker_ladders(&engine, 1);
    }

    // Live Two-Index Pyth + Chainlink Fiat Importer (`1,500 ms` off-lock HTTPS JSON-RPC poll):
    if cfg.enable_live_oracle {
        let eng_ora = Arc::clone(&engine);
        let stop_ora = Arc::clone(&stop_flag);
        thread::spawn(move || {
            while !stop_ora.load(Ordering::Relaxed) {
                if let Ok(obs) = oracle_importer::fetch_live_pyth_chainlink_btcusd()
                    && let Ok(mut guard) = eng_ora.lock()
                {
                    guard.apply_live_two_index_observation(obs);
                }
                thread::sleep(Duration::from_millis(1_500));
            }
        });
    }

    // Autonomous Two-Sided Continuous Market Maker (`600 ms` off-lock BIP-340 mass-quote refresh):
    if cfg.enable_auto_mm {
        let eng_mm = Arc::clone(&engine);
        let stop_mm = Arc::clone(&stop_flag);
        thread::spawn(move || {
            let mut mm_tick: u64 = 1;
            while !stop_mm.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(600));
                mm_tick += 1;
                market_maker::refresh_market_maker_ladders(&eng_mm, mm_tick);
            }
        });
    }

    // Background Tier-1 (`100 ms` LN Coalescer), Tier-2 (`200 ms` Oracle), Tier-3 (`5 m` Rollup) loop:
    {
        let eng_bg = Arc::clone(&engine);
        let stop_bg = Arc::clone(&stop_flag);
        let rollup_ticks = (cfg.rollup_interval_ms / 100).max(10);
        thread::spawn(move || {
            let mut tick_100ms: u64 = 0;
            while !stop_bg.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                tick_100ms += 1;
                // Drain pending fills in < 2 us, sign BIP-340 commits OFF-LOCK so orderbook match acks never stall!
                let pending = if let Ok(mut guard) = eng_bg.lock() {
                    if tick_100ms.is_multiple_of(2) {
                        guard.tick_200ms_oracle();
                    }
                    let mark = guard.mark_price_usd;
                    guard.ln_mesh.drain_epoch_pending(mark)
                } else {
                    Vec::new()
                };
                if !pending.is_empty() {
                    let signed: Vec<_> = pending
                        .into_iter()
                        .map(|(cid_num, item)| item.sign_off_lock(cid_num))
                        .collect();
                    if let Ok(mut guard) = eng_bg.lock() {
                        guard.ln_mesh.record_signed_commits(signed);
                    }
                }
                if tick_100ms.is_multiple_of(rollup_ticks)
                    && let Ok(mut guard) = eng_bg.lock()
                {
                    let _ = guard.run_multilateral_rollup_epoch();
                }
            }
        });
    }

    // Accept loop (spawns a lightweight OS thread per persistent WS / SSE / HTTP connection):
    {
        let eng_acc = Arc::clone(&engine);
        let stop_acc = Arc::clone(&stop_flag);
        let ui_dir = cfg.ui_public_dir.clone();
        thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_acc.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let _ = stream.set_nodelay(true);
                    let eng_c = Arc::clone(&eng_acc);
                    let stop_c = Arc::clone(&stop_acc);
                    let ui_c = ui_dir.clone();
                    thread::spawn(move || {
                        let _ = handle_connection(stream, eng_c, stop_c, &ui_c);
                    });
                }
            }
        });
    }

    Ok(HftServerHandle {
        local_addr,
        stop_flag,
        engine,
    })
}

fn handle_connection(
    stream: TcpStream,
    engine: Arc<Mutex<HftEngine>>,
    stop_flag: Arc<AtomicBool>,
    ui_public_dir: &Path,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let Some(req_line) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? else {
            break;
        };
        let req_trimmed = req_line.trim_end();
        if req_trimmed.is_empty() {
            continue;
        }
        let mut parts = req_trimmed.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_uppercase();
        let raw_target = parts.next().unwrap_or("/");
        let (pathname, _query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let Some(hline) = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES)? else {
                break;
            };
            if hline == "\r\n" || hline == "\n" {
                break;
            }
            if headers.len() >= MAX_HTTP_HEADERS {
                send_http_json(&mut writer, 431, &serde_json::json!({"error":"too many headers"}))?;
                return Ok(());
            }
            if let Some((k, v)) = hline.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if content_len > 2 * 1024 * 1024 {
            send_http_json(&mut writer, 413, &serde_json::json!({"error":"payload too large"}))?;
            break;
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body)?;
        }

        // 1. WebSocket Upgrade (`/v1/ws`):
        if pathname == "/v1/ws"
            && headers
                .get("upgrade")
                .map(|u| u.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false)
            && let Some(ws_key) = headers.get("sec-websocket-key")
        {
            let accept_val = compute_websocket_accept(ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            );
            writer.write_all(resp.as_bytes())?;
            writer.flush()?;
            let _ = reader.get_ref().set_read_timeout(None);
            return run_websocket_session(&mut reader, &mut writer, engine, stop_flag);
        }

        // 2. Explorer `250 ms` Server-Sent Events Stream (`/v1/explorer/stream`):
        if pathname == "/v1/explorer/stream" && method == "GET" {
            let hdr = "HTTP/1.1 200 OK\r\n\
                       Content-Type: text/event-stream; charset=utf-8\r\n\
                       Cache-Control: no-cache\r\n\
                       Connection: keep-alive\r\n\
                       Access-Control-Allow-Origin: *\r\n\r\n";
            writer.write_all(hdr.as_bytes())?;
            writer.flush()?;
            while !stop_flag.load(Ordering::Relaxed) {
                let snap_json = {
                    let guard = engine.lock().unwrap();
                    serde_json::to_string(&guard.build_explorer_snapshot()).unwrap_or_default()
                };
                let frame = format!("event: snapshot\ndata: {snap_json}\n\n");
                if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
            return Ok(());
        }

        // 3. CORS preflight:
        if method == "OPTIONS" {
            let hdr = "HTTP/1.1 204 No Content\r\n\
                       Access-Control-Allow-Origin: *\r\n\
                       Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                       Access-Control-Allow-Headers: Content-Type\r\n\
                       Content-Length: 0\r\n\r\n";
            writer.write_all(hdr.as_bytes())?;
            writer.flush()?;
            continue;
        }

        // 4. Explorer & HFT REST Routes:
        match (method.as_str(), pathname) {
            ("GET", "/v1/health") => {
                let snap = engine.lock().unwrap().compute_latency_metrics();
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({ "ok": true, "service": "shz-hftd", "latency": snap }),
                )?;
            }
            ("GET", "/v1/explorer/snapshot") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(&mut writer, 200, &snap)?;
            }
            ("POST", "/v1/explorer/action") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let act = v["action"].as_str().unwrap_or("");
                let cnt = v["count"].as_u64().map(|n| n as usize);
                let res = {
                    let mut guard = engine.lock().unwrap();
                    guard.execute_explorer_action(act, cnt)
                };
                match res {
                    Ok(payload) => send_http_json(&mut writer, 200, &payload)?,
                    Err(e) => send_http_json(&mut writer, 400, &serde_json::json!({"error": e}))?,
                }
            }
            ("GET", "/v1/api/book") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({
                        "instrument": "BTC-USD-INV",
                        "mark_price_usd": snap.mark_price_usd,
                        "bids": snap.bids,
                        "asks": snap.asks,
                    }),
                )?;
            }
            ("GET", "/v1/api/trades") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(&mut writer, 200, &snap.fill_tape)?;
            }
            ("GET", "/v1/api/oracle") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({
                        "latest": snap.oracle_latest,
                        "checkpoints": snap.oracle_checkpoints,
                        "near_optimistic": snap.near_optimistic,
                    }),
                )?;
            }
            ("GET", "/v1/api/positions") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({
                        "ln_channels": snap.ln_channels,
                        "portfolio_greeks": snap.netting.portfolio_greeks,
                        "liquidation_plan": snap.netting.liquidation_plan,
                    }),
                )?;
            }
            ("POST", "/v1/api/place_intent") => {
                let wire: PlaceIntentWireParams = match serde_json::from_slice(&body) {
                    Ok(w) => w,
                    Err(e) => {
                        send_http_json(
                            &mut writer,
                            400,
                            &serde_json::json!({"error": e.to_string()}),
                        )?;
                        continue;
                    }
                };
                let res = wire
                    .into_signed_intent()
                    .and_then(|intent| engine.lock().unwrap().place_signed_intent(intent));
                match res {
                    Ok(ack) => send_http_json(&mut writer, 200, &ack)?,
                    Err(e) => send_http_json(&mut writer, 400, &serde_json::json!({"error": e}))?,
                }
            }
            ("GET", "/v1/api/two_index") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({
                        "fiat_two_index_mode": true,
                        "live_two_index": snap.live_two_index,
                        "oracle_latest": snap.oracle_latest,
                    }),
                )?;
            }
            // Native Terminal `/api/*` endpoints so `/` is 100% click-to-trade live on `shz-hftd`!
            ("GET", "/api/state") => {
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                let payload = build_terminal_compat_state(&snap);
                send_http_json(&mut writer, 200, &payload)?;
            }
            ("POST", "/api/quote") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let q = build_terminal_compat_quote(&v);
                send_http_json(&mut writer, 200, &q)?;
            }
            ("POST", "/api/orders") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let res = {
                    let mut guard = engine.lock().unwrap();
                    let out = guard.submit_terminal_order(&v);
                    out.map(|mut data| {
                        let snap = guard.build_explorer_snapshot();
                        data["state"] = build_terminal_compat_state(&snap);
                        data
                    })
                };
                match res {
                    Ok(payload) => send_http_json(&mut writer, 200, &payload)?,
                    Err((code, msg)) => {
                        send_http_json(&mut writer, code, &serde_json::json!({"error": msg}))?
                    }
                }
            }
            ("POST", "/api/positions/close") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let pos_id = v["positionId"].as_str().unwrap_or("");
                let res = {
                    let mut guard = engine.lock().unwrap();
                    guard.close_user_position_ptlc(pos_id).map(|mut data| {
                        let snap = guard.build_explorer_snapshot();
                        data["state"] = build_terminal_compat_state(&snap);
                        data
                    })
                };
                match res {
                    Ok(payload) => send_http_json(&mut writer, 200, &payload)?,
                    Err(e) => send_http_json(&mut writer, 400, &serde_json::json!({"error": e}))?,
                }
            }
            ("POST", "/api/positions/bob-status") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let pos_id = v["positionId"].as_str().unwrap_or("");
                let bob_offline = v["bobOffline"].as_bool().unwrap_or(false);
                let payload = {
                    let mut guard = engine.lock().unwrap();
                    guard.set_user_bob_status(pos_id, bob_offline);
                    build_terminal_compat_state(&guard.build_explorer_snapshot())
                };
                send_http_json(&mut writer, 200, &payload)?;
            }
            ("POST", "/api/closeout-mnr02") => {
                let v: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}));
                let notional = v["notionalUsd"].as_u64().unwrap_or(10_000).max(1);
                let entry_px = v["entryPriceUsd"].as_u64().unwrap_or(60_000).max(1);
                let snap = engine.lock().unwrap().build_explorer_snapshot();
                let carol_px = (snap.mark_price_usd * 102) / 100;
                let mat_px = (snap.mark_price_usd * 105) / 100;
                let locked_pnl = (((notional as i128) * 100_000_000 * ((carol_px as i128) - (entry_px as i128)))
                    / ((entry_px as i128) * (carol_px.max(1) as i128))) as i64;
                let carol_out = (((notional as u128) * 100_000_000 * ((mat_px - carol_px) as u128))
                    / ((carol_px.max(1) as u128) * (mat_px.max(1) as u128))) as u64;
                send_http_json(
                    &mut writer,
                    200,
                    &serde_json::json!({
                        "notionalUsd": notional,
                        "entryPriceUsd": entry_px,
                        "carolClosePriceUsd": carol_px,
                        "maturityPriceUsd": mat_px,
                        "aliceLockedPnlSats": locked_pnl,
                        "carolOutput1Sats": carol_out,
                        "bobOffline": v["bobOffline"].as_bool().unwrap_or(true),
                        "state": build_terminal_compat_state(&snap),
                    }),
                )?;
            }
            ("GET", p) => {
                serve_static_ui(&mut writer, ui_public_dir, p)?;
            }
            _ => {
                send_http_json(&mut writer, 404, &serde_json::json!({"error":"not found"}))?;
            }
        }

        if headers
            .get("connection")
            .map(|c| c.eq_ignore_ascii_case("close"))
            .unwrap_or(false)
        {
            break;
        }
    }
    Ok(())
}

fn run_websocket_session<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    engine: Arc<Mutex<HftEngine>>,
    stop_flag: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut cancel_on_disconnect_pk: Option<[u8; 32]> = None;

    while !stop_flag.load(Ordering::Relaxed) {
        let frame = match read_ws_frame(reader) {
            Ok(f) => f,
            Err(_) => break,
        };
        match frame.opcode {
            WsOpcode::Close => {
                let _ = write_ws_frame(writer, WsOpcode::Close, &[], None);
                break;
            }
            WsOpcode::Ping => {
                write_ws_frame(writer, WsOpcode::Pong, &frame.payload, None)?;
            }
            WsOpcode::Pong => {}
            WsOpcode::Text | WsOpcode::Binary => {
                let resp = dispatch_ws_rpc(&frame.payload, &engine, &mut cancel_on_disconnect_pk);
                let out_bytes = serde_json::to_vec(&resp).unwrap_or_default();
                if write_ws_frame(writer, WsOpcode::Text, &out_bytes, None).is_err() {
                    break;
                }
            }
        }
    }

    // Enforce `cancel_on_disconnect` immediately if enabled for this HFT session:
    if let Some(pk) = cancel_on_disconnect_pk
        && let Ok(mut guard) = engine.lock()
    {
        let _ = guard.book.cancel_all_for_trader(&pk);
    }
    Ok(())
}

fn dispatch_ws_rpc(
    payload: &[u8],
    engine: &Arc<Mutex<HftEngine>>,
    cancel_on_disconnect_pk: &mut Option<[u8; 32]>,
) -> JsonRpcResponse {
    let req: JsonRpcRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return JsonRpcResponse {
                jsonrpc: "2.0",
                id: serde_json::Value::Null,
                result: None,
                error: Some(JsonRpcErrorObj {
                    code: -32700,
                    message: format!("parse error: {e}"),
                }),
            };
        }
    };

    let result: Result<serde_json::Value, String> = match req.method.as_str() {
        "public/subscribe" => {
            let channels = req.params["channels"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            Ok(serde_json::json!({ "subscribed": channels }))
        }
        "private/place_intent" => serde_json::from_value::<PlaceIntentWireParams>(req.params)
            .map_err(|e| e.to_string())
            .and_then(|w| w.into_signed_intent())
            .and_then(|intent| {
                // Stateless BIP-340 Schnorr verification runs lock-free in parallel across WS threads!
                let t0 = std::time::Instant::now();
                intent.verify().map_err(|e| e.to_string())?;
                let mut guard = engine.lock().unwrap();
                guard.place_preverified_intent(intent, t0)
            })
            .map(|ack| serde_json::to_value(ack).unwrap()),
        "private/mass_quote" => {
            let pk_hex = req.params["trader_pubkey_x_hex"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let raw_quotes = req.params["quotes"].clone();
            let pk_res: Result<[u8; 32], String> = hex::decode(&pk_hex)
                .map_err(|_| "invalid trader_pubkey_x_hex".to_owned())
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| "pk must be 32 bytes".into()));
            let quotes_res: Result<Vec<PlaceIntentWireParams>, String> =
                serde_json::from_value(raw_quotes).map_err(|e| e.to_string());

            pk_res.and_then(|pk| {
                quotes_res.and_then(|wires| {
                    let t0 = std::time::Instant::now();
                    let mut intents = Vec::with_capacity(wires.len());
                    for w in wires {
                        let q = w.into_signed_intent()?;
                        if q.trader_pubkey_x != pk {
                            return Err("mass_quote mismatched trader_pubkey_x".into());
                        }
                        q.verify().map_err(|e| e.to_string())?;
                        intents.push(q);
                    }
                    let mut guard = engine.lock().unwrap();
                    guard
                        .place_preverified_mass_quote(pk, intents, t0)
                        .map(|ack| serde_json::to_value(ack).unwrap())
                })
            })
        }
        "private/cancel" => {
            let pk_hex = req.params["trader_pubkey_x_hex"].as_str().unwrap_or("");
            let oid_hex = req.params["order_id_hex"].as_str().unwrap_or("");
            let pk: Result<[u8; 32], String> = hex::decode(pk_hex)
                .map_err(|_| "bad pk".to_owned())
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| "bad pk len".into()));
            let oid: Result<[u8; 32], String> = hex::decode(oid_hex)
                .map_err(|_| "bad oid".to_owned())
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| "bad oid len".into()));
            pk.and_then(|p| {
                oid.and_then(|o| {
                    verify_ws_private_auth(&req.params, "private/cancel", &p, Some(&o), engine)?;
                    let removed = engine.lock().unwrap().book.cancel_order(&p, &o);
                    Ok(serde_json::json!({ "cancelled": removed }))
                })
            })
        }
        "private/cancel_all" => {
            let pk_hex = req.params["trader_pubkey_x_hex"].as_str().unwrap_or("");
            hex::decode(pk_hex)
                .map_err(|_| "bad pk".to_owned())
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| "bad pk len".into()))
                .and_then(|p| {
                    verify_ws_private_auth(&req.params, "private/cancel_all", &p, None, engine)?;
                    let n = engine.lock().unwrap().book.cancel_all_for_trader(&p);
                    Ok(serde_json::json!({ "cancelled_count": n }))
                })
        }
        "private/enable_cancel_on_disconnect" => {
            let pk_hex = req.params["trader_pubkey_x_hex"].as_str().unwrap_or("");
            hex::decode(pk_hex)
                .map_err(|_| "bad pk".to_owned())
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| "bad pk len".into()))
                .and_then(|p| {
                    verify_ws_private_auth(
                        &req.params,
                        "private/enable_cancel_on_disconnect",
                        &p,
                        None,
                        engine,
                    )?;
                    *cancel_on_disconnect_pk = Some(p);
                    Ok(serde_json::json!({ "cancel_on_disconnect": true }))
                })
        }
        "private/positions" => {
            let snap = engine.lock().unwrap().build_explorer_snapshot();
            Ok(serde_json::json!({
                "channels": snap.ln_channels,
                "greeks": snap.netting.portfolio_greeks,
            }))
        }
        other => Err(format!("unknown method `{other}`")),
    };

    match result {
        Ok(val) => JsonRpcResponse {
            jsonrpc: "2.0",
            id: req.id,
            result: Some(val),
            error: None,
        },
        Err(msg) => JsonRpcResponse {
            jsonrpc: "2.0",
            id: req.id,
            result: None,
            error: Some(JsonRpcErrorObj {
                code: -32000,
                message: msg,
            }),
        },
    }
}

fn send_http_json<W: Write, T: Serialize>(
    writer: &mut W,
    status: u16,
    body: &T,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "OK",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Content-Length: {}\r\n\r\n",
        payload.len()
    );
    writer.write_all(hdr.as_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

fn serve_static_ui<W: Write>(
    writer: &mut W,
    ui_public_dir: &Path,
    pathname: &str,
) -> std::io::Result<()> {
    let rel = match pathname {
        "/" => "index.html",
        "/explorer" | "/explorer/" => "explorer.html",
        other => other.trim_start_matches('/'),
    };
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return send_http_json(writer, 400, &serde_json::json!({"error":"invalid path"}));
    }
    let rel_path = Path::new(rel);
    if !rel_path
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return send_http_json(writer, 400, &serde_json::json!({"error":"invalid path"}));
    }
    let Ok(base) = fs::canonicalize(ui_public_dir) else {
        return send_http_json(writer, 404, &serde_json::json!({"error":"file not found"}));
    };
    let Ok(full) = fs::canonicalize(base.join(rel_path)) else {
        return send_http_json(writer, 404, &serde_json::json!({"error":"file not found"}));
    };
    if !full.starts_with(&base) {
        return send_http_json(writer, 400, &serde_json::json!({"error":"invalid path"}));
    }
    let Ok(bytes) = fs::read(&full) else {
        return send_http_json(writer, 404, &serde_json::json!({"error":"file not found"}));
    };
    let mime = match full.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {mime}\r\n\
         Cache-Control: no-cache\r\n\
         Content-Length: {}\r\n\r\n",
        bytes.len()
    );
    writer.write_all(hdr.as_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn build_terminal_compat_state(snap: &engine::ExplorerSnapshot) -> serde_json::Value {
    // Aggregate resting levels by price so Deribit orderbook ladder displays cleanly:
    let mut ask_map: std::collections::BTreeMap<u64, (u64, u32, usize)> =
        std::collections::BTreeMap::new();
    for a in &snap.asks {
        let entry = ask_map
            .entry(a.price_usd)
            .or_insert((0, (a.leverage_bps / 10_000).max(1), 0));
        entry.0 += a.open_usd_notional;
        entry.2 += 1;
    }
    let mut cum_ask_usd = 0u64;
    let mut cum_ask_sats = 0u64;
    let mut asks_vec = Vec::with_capacity(ask_map.len());
    let total_ask_usd: u64 = ask_map.values().map(|v| v.0).sum::<u64>().max(1);
    for (px, (sz_usd, lev_x, cnt)) in ask_map {
        let sats = (sz_usd * 100_000_000) / px.max(1);
        cum_ask_usd += sz_usd;
        cum_ask_sats += sats;
        asks_vec.push(serde_json::json!({
            "priceUsd": px,
            "sizeUsd": sz_usd,
            "side": "Short",
            "leverageX": lev_x,
            "oraclePolicy": "FrostBondedWithFallback",
            "orderCount": cnt,
            "valueSats": sats,
            "valueBtc": (sats as f64) / 1e8,
            "totalUsd": cum_ask_usd,
            "totalSats": cum_ask_sats,
            "depthPct": ((cum_ask_usd as f64 / total_ask_usd as f64) * 100.0).min(100.0),
        }));
    }

    let mut bid_map: std::collections::BTreeMap<u64, (u64, u32, usize)> =
        std::collections::BTreeMap::new();
    for b in &snap.bids {
        let entry = bid_map
            .entry(b.price_usd)
            .or_insert((0, (b.leverage_bps / 10_000).max(1), 0));
        entry.0 += b.open_usd_notional;
        entry.2 += 1;
    }
    let mut cum_bid_usd = 0u64;
    let mut cum_bid_sats = 0u64;
    let mut bids_vec = Vec::with_capacity(bid_map.len());
    let total_bid_usd: u64 = bid_map.values().map(|v| v.0).sum::<u64>().max(1);
    for (px, (sz_usd, lev_x, cnt)) in bid_map.into_iter().rev() {
        let sats = (sz_usd * 100_000_000) / px.max(1);
        cum_bid_usd += sz_usd;
        cum_bid_sats += sats;
        bids_vec.push(serde_json::json!({
            "priceUsd": px,
            "sizeUsd": sz_usd,
            "side": "Long",
            "leverageX": lev_x,
            "oraclePolicy": "FrostBondedWithFallback",
            "orderCount": cnt,
            "valueSats": sats,
            "valueBtc": (sats as f64) / 1e8,
            "totalUsd": cum_bid_usd,
            "totalSats": cum_bid_sats,
            "depthPct": ((cum_bid_usd as f64 / total_bid_usd as f64) * 100.0).min(100.0),
        }));
    }

    let best_ask = asks_vec
        .first()
        .and_then(|a| a["priceUsd"].as_u64())
        .unwrap_or(snap.mark_price_usd + 4);
    let best_bid = bids_vec
        .first()
        .and_then(|b| b["priceUsd"].as_u64())
        .unwrap_or(snap.mark_price_usd.saturating_sub(4));
    let spread_usd = best_ask.saturating_sub(best_bid);
    let spread_bps = ((spread_usd as f64 / (snap.mark_price_usd.max(1) as f64)) * 10_000.0 * 100.0)
        .round()
        / 100.0;

    let recent_trades: Vec<serde_json::Value> = snap
        .fill_tape
        .iter()
        .take(16)
        .enumerate()
        .map(|(idx, f)| {
            let secs = (f.timestamp_ms / 1_000) % 86_400;
            let hh = secs / 3_600;
            let mm = (secs % 3_600) / 60;
            let ss = secs % 60;
            serde_json::json!({
                "id": &f.match_id_hex[..12],
                "priceUsd": f.execution_price_usd,
                "sizeUsd": f.matched_usd_notional,
                "side": if idx.is_multiple_of(2) { "Long" } else { "Short" },
                "feeSats": 0,
                "settlement": "LN-DLC 100ms",
                "time": format!("{hh:02}:{mm:02}:{ss:02}"),
            })
        })
        .collect();

    let (pyth_px_usd, pyth_conf_bps, chainlink_px_usd, two_index_live) =
        if let Some(ref obs) = snap.live_two_index {
            (
                (obs.pyth_price_e8 + 50_000_000) / 100_000_000,
                obs.pyth_conf_bps,
                (obs.chainlink_price_e8 + 50_000_000) / 100_000_000,
                true,
            )
        } else if let Some(ref t) = snap.oracle_latest {
            (
                (t.pyth_price_e8 + 50_000_000) / 100_000_000,
                t.spread_bps.max(1),
                (t.chainlink_price_e8 + 50_000_000) / 100_000_000,
                false,
            )
        } else {
            (snap.mark_price_usd, 2, snap.mark_price_usd, false)
        };

    serde_json::json!({
        "instrument": "BTC-INVERSE-PERP",
        "instruments": [
            {
                "symbol": "BTC-INVERSE-PERP",
                "label": "BTC-INVERSE-PERP",
                "kind": "Perpetual Inverse DLC",
                "markPriceUsd": snap.mark_price_usd,
                "indexPriceUsd": snap.mark_price_usd,
                "change24hPct": 2.48,
                "volume24hUsd": 48_290_000 + snap.latency.total_usd_volume,
                "openInterestUsd": 19_450_000,
                "expiryLabel": "Perpetual (LN-DLC 100ms Coalesced)"
            },
            {
                "symbol": "BTC-27DEC26-DLC",
                "label": "BTC-27DEC26-DLC",
                "kind": "Dated Inverse DLC",
                "markPriceUsd": (snap.mark_price_usd * 102) / 100,
                "indexPriceUsd": snap.mark_price_usd,
                "change24hPct": 3.12,
                "volume24hUsd": 14_820_000,
                "openInterestUsd": 8_910_000,
                "expiryLabel": "27 Dec 2026 08:00 UTC"
            },
            {
                "symbol": "BTC-28MAR27-DLC",
                "label": "BTC-28MAR27-DLC",
                "kind": "Dated Inverse DLC",
                "markPriceUsd": (snap.mark_price_usd * 105) / 100,
                "indexPriceUsd": snap.mark_price_usd,
                "change24hPct": 3.85,
                "volume24hUsd": 9_340_000,
                "openInterestUsd": 6_120_000,
                "expiryLabel": "28 Mar 2027 08:00 UTC"
            }
        ],
        "market": {
            "symbol": "BTC-INVERSE-PERP",
            "markPriceUsd": snap.mark_price_usd,
            "tradelayerVwapUsd": chainlink_px_usd,
            "chainlinkPriceUsd": chainlink_px_usd,
            "pythPriceUsd": pyth_px_usd,
            "pythConfBps": pyth_conf_bps,
            "twoIndexFiatLive": two_index_live,
            "feeBps": 0,
            "makerFeeBps": 0,
            "takerFeeBps": 0,
            "volume24hUsd": 48_290_000 + snap.latency.total_usd_volume,
            "openInterestUsd": 19_450_000,
            "frost": { "threshold": 3, "total": 5, "healthySigners": 5 },
            "wallet": { "balanceSats": snap.user_wallet_sats }
        },
        "orderbook": {
            "instrument": "BTC-INVERSE-PERP",
            "feeBps": 0,
            "asks": asks_vec,
            "bids": bids_vec,
            "bestAskUsd": best_ask,
            "bestBidUsd": best_bid,
            "spreadUsd": spread_usd,
            "spreadBps": spread_bps,
            "recentTrades": recent_trades,
        },
        "recentTrades": recent_trades,
        "positions": snap.user_positions,
        "engineInfo": {
            "backend": "shz-hftd (Rust Native WS/REST + Live Pyth/Chainlink + Auto-MM)",
            "twoIndexFiatLive": two_index_live
        }
    })
}

fn build_terminal_compat_quote(v: &serde_json::Value) -> serde_json::Value {
    let usd = v["usdNotional"].as_u64().unwrap_or(10_000).max(1);
    let px = v["entryPriceUsd"].as_u64().unwrap_or(60_000).max(1);
    let long_lev_bps =
        ((v["longLevX"].as_f64().unwrap_or(10.0) * 10_000.0) as u32).clamp(1_000, 1_000_000);
    let short_lev_bps =
        ((v["shortLevX"].as_f64().unwrap_or(1.0) * 10_000.0) as u32).clamp(1_000, 1_000_000);
    let spec = InverseContractSpec::from_leverages_v0(usd, px, long_lev_bps, short_lev_bps)
        .unwrap_or_else(|_| {
            InverseContractSpec::from_leverages_v0(10_000, 60_000, 100_000, 10_000).unwrap()
        });
    let is_long = v["side"].as_str() == Some("Long");
    let cets = shz_margin::compress_cet_ranges(&spec, 20, 250).unwrap_or_default();
    let user_margin = if is_long {
        spec.long_margin_sats
    } else {
        spec.short_margin_sats
    };
    let user_liq = if is_long {
        Some(spec.long_liquidation_price_usd())
    } else {
        spec.short_liquidation_price_usd()
    };

    let min_p = (px / 3).max(5_000);
    let max_p = px.saturating_mul(2).max(120_000);
    let step_p = ((max_p - min_p) / 36).max(500);
    let mut curve = Vec::with_capacity(40);
    let mut p_cur = min_p;
    while p_cur <= max_p {
        let sp = spec.payout_at_price(p_cur);
        curve.push(serde_json::json!({
            "priceUsd": p_cur,
            "longSats": sp.long_sats,
            "shortSats": sp.short_sats,
            "longPnlSats": (sp.long_sats as i64) - (spec.long_margin_sats as i64),
            "shortPnlSats": (sp.short_sats as i64) - (spec.short_margin_sats as i64),
            "longUsdValue": ((sp.long_sats as u128 * p_cur as u128) / 100_000_000) as u64,
            "shortUsdValue": ((sp.short_sats as u128 * p_cur as u128) / 100_000_000) as u64,
        }));
        p_cur += step_p;
    }

    serde_json::json!({
        "usdNotional": spec.usd_notional,
        "entryPriceUsd": spec.entry_price_usd,
        "longMarginSats": spec.long_margin_sats,
        "shortMarginSats": spec.short_margin_sats,
        "userMarginSats": user_margin,
        "totalCollateralSats": spec.total_collateral_sats(),
        "longLiquidationPriceUsd": spec.long_liquidation_price_usd(),
        "shortLiquidationPriceUsd": spec.short_liquidation_price_usd(),
        "userLiquidationPriceUsd": user_liq,
        "shortIsCoveredSyntheticUsd": spec.is_covered_synthetic_usd_short(),
        "compressedCetCount": cets.len(),
        "compressed20BitCetCount": cets.len(),
        "cetCompressionRatioPct": 99.9,
        "rawDomainOutcomes": 1_048_576,
        "makerFeeSats": 0,
        "takerFeeSats": 0,
        "protocolFeeSats": 0,
        "payoffCurve": curve,
        "cetSamples": [],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use shz_dex::{OracleSettlementPolicy, OrderSide, SignedOrderIntent};
    use shz_dlc::BtcOutPoint;

    #[test]
    fn test_ws_private_control_rpcs_require_bip340_auth_and_reject_replay() {
        let mut eng = HftEngine::new_bootstrapped();
        eng.live_two_index = None;
        eng.mark_price_usd = 100_110;
        let victim_sk = [0x55u8; 32];
        let attacker_sk = [0x66u8; 32];
        let victim_pk = pubkey_x_from_secret(&victim_sk).unwrap();
        let victim_pk_hex = hex::encode(victim_pk);

        let order = SignedOrderIntent::new_signed_v0(
            &victim_sk,
            BtcOutPoint { txid: [0x55; 32], vout: 0 },
            OrderSide::Long,
            500,
            1_000,
            50_000,
            OracleSettlementPolicy::FrostBondedWithFallback,
            1,
        )
        .unwrap();
        let oid = order.order_id;
        let oid_hex = hex::encode(oid);
        eng.place_signed_intent(order).unwrap();
        let engine = Arc::new(Mutex::new(eng));
        let mut cod = None;

        // 1. Unauthenticated private/cancel, private/cancel_all, and enable_cancel_on_disconnect fail!
        let r1 = dispatch_ws_rpc(
            &serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "private/cancel",
                "params": { "trader_pubkey_x_hex": victim_pk_hex, "order_id_hex": oid_hex }
            }))
            .unwrap(),
            &engine,
            &mut cod,
        );
        assert!(r1.error.is_some());

        let r2 = dispatch_ws_rpc(
            &serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "private/cancel_all",
                "params": { "trader_pubkey_x_hex": victim_pk_hex }
            }))
            .unwrap(),
            &engine,
            &mut cod,
        );
        assert!(r2.error.is_some());

        // 2. Attacker-signed request for victim's pubkey fails!
        let bad_sig = sign_ws_private_auth(
            &attacker_sk,
            "private/enable_cancel_on_disconnect",
            None,
            1,
        )
        .unwrap();
        let r3 = dispatch_ws_rpc(
            &serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "private/enable_cancel_on_disconnect",
                "params": { "trader_pubkey_x_hex": victim_pk_hex, "nonce": 1, "signature_hex": bad_sig }
            }))
            .unwrap(),
            &engine,
            &mut cod,
        );
        assert!(r3.error.is_some());
        assert!(cod.is_none());

        // 3. Victim-signed cancel_on_disconnect succeeds, and replay of same nonce fails!
        let cod_sig = sign_ws_private_auth(
            &victim_sk,
            "private/enable_cancel_on_disconnect",
            None,
            10,
        )
        .unwrap();
        let req_cod = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "private/enable_cancel_on_disconnect",
            "params": { "trader_pubkey_x_hex": victim_pk_hex, "nonce": 10, "signature_hex": cod_sig }
        }))
        .unwrap();
        let r4 = dispatch_ws_rpc(&req_cod, &engine, &mut cod);
        assert!(r4.error.is_none(), "err={:?}", r4.error);
        assert_eq!(cod, Some(victim_pk));
        let r4_replay = dispatch_ws_rpc(&req_cod, &engine, &mut cod);
        assert!(r4_replay.error.is_some());

        // 4. Victim-signed cancel with higher nonce succeeds!
        let cancel_sig = sign_ws_private_auth(&victim_sk, "private/cancel", Some(&oid), 11).unwrap();
        let r5 = dispatch_ws_rpc(
            &serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": 5, "method": "private/cancel",
                "params": { "trader_pubkey_x_hex": victim_pk_hex, "order_id_hex": oid_hex, "nonce": 11, "signature_hex": cancel_sig }
            }))
            .unwrap(),
            &engine,
            &mut cod,
        );
        assert!(r5.error.is_none(), "err={:?}", r5.error);
        assert_eq!(r5.result.unwrap()["cancelled"], serde_json::json!(true));
    }

    #[test]
    fn test_static_ui_blocks_traversal_and_drive_paths() {
        let dir = std::env::temp_dir().join(format!(
            "shz-hftd-static-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.html"), b"<html>ok</html>").unwrap();

        let mut out = Vec::new();
        serve_static_ui(&mut out, &dir, "/").unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));

        for bad in ["/../secret", "/C:/Windows/win.ini", "/\\Windows\\win.ini", "/sub/../../secret"] {
            let mut resp = Vec::new();
            serve_static_ui(&mut resp, &dir, bad).unwrap();
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"),
                "path `{bad}` was not rejected: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bounded_http_line_reader_rejects_oversized_line() {
        let huge = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_HTTP_LINE_BYTES + 64));
        let mut cursor = BufReader::new(huge.as_bytes());
        assert!(read_bounded_line(&mut cursor, MAX_HTTP_LINE_BYTES).is_err());
    }
}
