//! Outbound agent: keeps one WebSocket open to the cloud relay so Duet can
//! reach this machine without any inbound port.
//!
//! The relay can only ask for one of the MCP tools by name; it gets back the
//! same redacted text the local server would return. Proposals that arrived
//! while this machine was away are delivered into the local queue, where they
//! wait for a human like any other.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{bail, Context};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::header::AUTHORIZATION, protocol::WebSocketConfig, Message};

use crate::{config, queue, server, state};

const PING_EVERY: Duration = Duration::from_secs(20);
const DEAD_AFTER: Duration = Duration::from_secs(50);
const SNAPSHOT_EVERY: Duration = Duration::from_secs(120);
const WARM_EVERY: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Whatever the relay sends, this machine runs at most this many tools at once
/// and this many per minute. The rest are answered "busy" without doing work.
const MAX_CONCURRENT: usize = 6;
const MAX_PER_MINUTE: u32 = 240;
const MAX_MAILBOX_ITEMS: usize = 40;
const SLOT_WAIT: Duration = Duration::from_secs(4);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const BUSY: &str = "Ocupado: demasiadas consultas seguidas. Reintenta en unos segundos.";

/// Messages being handled at once, and the largest one accepted. Beyond that
/// the relay's messages are dropped unread.
const MAX_INFLIGHT: usize = 64;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

static SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT);
static INFLIGHT: Semaphore = Semaphore::const_new(MAX_INFLIGHT);
static BUDGET: Mutex<Option<(Instant, u32)>> = Mutex::new(None);

fn within_budget() -> bool {
    let mut b = BUDGET.lock().unwrap_or_else(|e| e.into_inner());
    match b.as_mut() {
        Some((start, n)) if start.elapsed() < Duration::from_secs(60) => {
            *n += 1;
            *n <= MAX_PER_MINUTE
        }
        _ => {
            *b = Some((Instant::now(), 1));
            true
        }
    }
}

fn agent_url(base: &str) -> anyhow::Result<String> {
    let base = base.trim().trim_end_matches('/');
    let ws = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        // The token travels in a header: plain HTTP only to this same machine.
        let host = rest.split('/').next().unwrap_or("");
        let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
        if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
            bail!("la URL del relay debe ser https:// (http:// solo se acepta hacia 127.0.0.1)");
        }
        format!("ws://{rest}")
    } else {
        bail!("la URL del relay debe empezar por https:// o http://");
    };
    Ok(format!("{ws}/agent"))
}

async fn snapshot_message() -> Option<String> {
    let d = state::collect(false).await?;
    if !d.live {
        return None; // never replace the relay's copy with something older
    }
    let summary = state::now_summary(&d);
    let body = summary.split_once('\n').map(|(_, rest)| rest.trim_start()).unwrap_or(&summary);
    let workspaces: Vec<Value> = state::workspace_entries(&d)
        .into_iter()
        .map(|(name, hay, text)| json!({"name": name, "hay": hay, "text": text}))
        .collect();
    Some(json!({"type": "snapshot", "generated": d.generated, "now": body, "workspaces": workspaces}).to_string())
}

/// Deliver mailbox items into the local queue; returns the keys that are settled.
fn deliver(items: Vec<Value>) -> Vec<String> {
    let mut done = Vec::new();
    for it in items {
        let s = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (key, title, details, project, ikey) = (s("key"), s("title"), s("details"), s("project"), s("ikey"));
        let res = queue::propose(
            &title,
            &details,
            Some(project.as_str()).filter(|p| !p.is_empty()),
            Some(ikey.as_str()).filter(|k| !k.is_empty()),
            "duet",
        );
        match res {
            // Stored, already there, or can never be stored: the relay may forget it.
            Ok(_) | Err(queue::ProposeError::Invalid(_)) => done.push(key),
            // Queue full or database busy: leave it in the mailbox for the next round.
            Err(_) => {}
        }
    }
    done
}

async fn handle(text: String, out: mpsc::Sender<Message>) {
    let Ok(m) = serde_json::from_str::<Value>(&text) else { return };
    match m.get("type").and_then(Value::as_str) {
        Some("call") => {
            let (Some(id), Some(tool)) = (m.get("id").and_then(Value::as_str), m.get("tool").and_then(Value::as_str)) else {
                return;
            };
            let args = m.get("args").cloned().unwrap_or_else(|| json!({}));
            let started = Instant::now();
            let answer = match tokio::time::timeout(SLOT_WAIT, SLOTS.acquire()).await {
                Ok(Ok(_slot)) if within_budget() => server::run_tool(tool, args).await,
                _ => BUSY.to_string(),
            };
            if started.elapsed() > Duration::from_secs(1) {
                eprintln!("relay: {tool} tardó {} ms", started.elapsed().as_millis());
            }
            let _ = out.send(Message::text(json!({"type": "result", "id": id, "text": answer}).to_string())).await;
        }
        Some("mailbox") => {
            let mut items = m.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
            items.truncate(MAX_MAILBOX_ITEMS);
            let Ok(Ok(_slot)) = tokio::time::timeout(SEND_TIMEOUT, SLOTS.acquire()).await else { return };
            if let Ok(keys) = tokio::task::spawn_blocking(move || deliver(items)).await {
                if !keys.is_empty() {
                    eprintln!("relay: {} propuesta(s) del buzón entregadas a la cola local", keys.len());
                    let _ = out.send(Message::text(json!({"type": "ack", "keys": keys}).to_string())).await;
                }
            }
        }
        _ => {}
    }
}

async fn session(url: &str, token: &str) -> anyhow::Result<()> {
    let mut req = url.into_client_request()?;
    req.headers_mut().insert(AUTHORIZATION, format!("Bearer {token}").parse()?);
    let (ws, _) = tokio::time::timeout(Duration::from_secs(15), tokio_tungstenite::connect_async_with_config(
        req,
        Some(WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE_BYTES)).max_frame_size(Some(MAX_MESSAGE_BYTES))),
        false,
    ))
        .await
        .context("tiempo de espera al conectar")??;
    eprintln!("relay: conectado");
    let (mut tx, mut rx) = ws.split();
    let (out, mut outbox) = mpsc::channel::<Message>(64);

    let hello = json!({"type": "hello", "version": env!("CARGO_PKG_VERSION"), "instructions": server::instructions(), "owner": config::owner(),
                       "tools": server::tool_list()});
    tx.send(Message::text(hello.to_string())).await?;

    let mut ping = tokio::time::interval(PING_EVERY);
    let mut snap = tokio::time::interval(SNAPSHOT_EVERY);
    let mut last_seen = Instant::now();
    loop {
        tokio::select! {
            Some(m) = outbox.recv() => tokio::time::timeout(SEND_TIMEOUT, tx.send(m)).await.context("el relay dejó de leer")??,
            incoming = rx.next() => match incoming {
                None => return Ok(()),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(Message::Close(_))) => return Ok(()),
                Some(Ok(Message::Text(t))) => {
                    last_seen = Instant::now();
                    if let Ok(permit) = INFLIGHT.try_acquire() {
                        let out = out.clone();
                        tokio::spawn(async move {
                            handle(t.to_string(), out).await;
                            drop(permit);
                        });
                    }
                }
                Some(Ok(_)) => last_seen = Instant::now(),
            },
            _ = ping.tick() => {
                if last_seen.elapsed() > DEAD_AFTER {
                    bail!("el relay dejó de responder");
                }
                tokio::time::timeout(SEND_TIMEOUT, tx.send(Message::Ping(Default::default()))).await.context("el relay dejó de leer")??;
            }
            _ = snap.tick() => {
                let out = out.clone();
                tokio::spawn(async move {
                    if let Some(msg) = snapshot_message().await {
                        let _ = out.send(Message::text(msg)).await;
                    }
                });
            }
        }
    }
}

/// Run forever: connect, serve, and reconnect with capped exponential backoff.
pub async fn run() -> anyhow::Result<()> {
    // Pick the TLS implementation explicitly; rustls refuses to guess.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url = agent_url(&config::relay_url()?)?;
    let token = config::relay_agent_token()?;
    tokio::spawn(state::keep_warm(WARM_EVERY));
    let mut backoff = Duration::from_secs(1);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let started = Instant::now();
        tokio::select! {
            r = session(&url, &token) => match r {
                Ok(()) => eprintln!("relay: conexión cerrada"),
                Err(e) => eprintln!("relay: {e:#}"),
            },
            _ = term.recv() => return Ok(()),
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
        if started.elapsed() > Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        let mut jitter = [0u8; 1];
        let _ = getrandom::fill(&mut jitter);
        tokio::select! {
            _ = tokio::time::sleep(backoff + Duration::from_millis(jitter[0] as u64 * 2)) => {}
            _ = term.recv() => return Ok(()),
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}
