// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};
use tower_http::services::ServeDir;
use tracing::{debug, warn};

pub mod tls;
pub mod turn;

const MAX_WS_MSG_BYTES: usize = 64 * 1024;
const MAX_ID_LEN: usize = 64;
const OUTBOUND_QUEUE_CAP: usize = 64;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILURE_BUCKETS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct SignalConfig {
    pub stun_urls: Vec<String>,
    pub turn_urls: Vec<String>,
    pub turn_secret: Option<String>,
    pub turn_ttl_secs: u64,
    pub web_dir: Option<PathBuf>,
    pub register_token: Option<String>,
    pub min_code_len: usize,
    pub trust_proxy: bool,
    pub allowed_origins: Vec<String>,
    pub max_connections: usize,
    pub max_conns_per_ip: usize,
    pub max_sessions_per_host: usize,
    pub max_sessions_per_viewer: usize,
    pub join_max_failures_per_target: usize,
    pub join_lockout_secs: u64,
    pub join_max_failures_per_ip: usize,
    pub ping_interval_secs: u64,
    pub unregistered_timeout_secs: u64,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            stun_urls: vec!["stun:stun.example.com:3478".to_string()],
            turn_urls: vec![],
            turn_secret: None,
            turn_ttl_secs: 3600,
            web_dir: None,
            register_token: None,
            min_code_len: 6,
            trust_proxy: false,
            allowed_origins: vec![],
            max_connections: 4096,
            max_conns_per_ip: 64,
            max_sessions_per_host: 16,
            max_sessions_per_viewer: 16,
            join_max_failures_per_target: 5,
            join_lockout_secs: 60,
            join_max_failures_per_ip: 20,
            ping_interval_secs: 20,
            unregistered_timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Register {
        peer_id: String,
        code: String,
        #[serde(default)]
        token: Option<String>,
    },
    Join {
        target_id: String,
        code: String,
    },
    Signal {
        session_id: String,
        payload: serde_json::Value,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Registered {
        peer_id: String,
    },
    Joined {
        session_id: String,
        ice_servers: Vec<IceServer>,
    },
    ViewerJoined {
        session_id: String,
        ice_servers: Vec<IceServer>,
    },
    ViewerLeft {
        session_id: String,
    },
    PeerDisconnected {
        session_id: String,
    },
    Signal {
        session_id: String,
        payload: serde_json::Value,
    },
    Error {
        code: String,
        message: String,
    },
    Pong,
}

#[derive(Debug)]
enum OutboundItem {
    Msg(ServerMsg),
    CloseAndDrop { code: u16, reason: String },
}

struct HostEntry {
    conn_id: u64,
    code: String,
    tx: mpsc::Sender<OutboundItem>,
    close_tx: watch::Sender<bool>,
}

struct SessionEntry {
    host_conn_id: u64,
    host_tx: mpsc::Sender<OutboundItem>,
    host_close_tx: watch::Sender<bool>,
    viewer_conn_id: u64,
    viewer_tx: mpsc::Sender<OutboundItem>,
    viewer_close_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct FailureBucket {
    attempts: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

struct AppState {
    config: Arc<SignalConfig>,
    hosts: DashMap<String, HostEntry>,
    sessions: DashMap<String, SessionEntry>,
    conn_sessions: DashMap<u64, HashSet<String>>,
    ip_conns: DashMap<IpAddr, usize>,
    target_failures: DashMap<String, FailureBucket>,
    ip_failures: DashMap<IpAddr, FailureBucket>,
    total_conns: AtomicUsize,
    next_conn_id: AtomicU64,
    shutdown_rx: watch::Receiver<bool>,
}

impl AppState {
    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn ice_servers(&self, session_id: &str) -> Vec<IceServer> {
        turn::build_ice_servers_for_session(&self.config, Self::now_unix(), session_id)
    }

    fn prune_failure_map<K: Eq + std::hash::Hash>(map: &DashMap<K, FailureBucket>, now: Instant) {
        if map.len() >= MAX_FAILURE_BUCKETS {
            map.retain(|_, b| {
                b.locked_until.is_some_and(|u| u > now)
                    || b.attempts
                        .iter()
                        .any(|t| now.duration_since(*t) <= RATE_WINDOW)
            });
        }
    }

    fn check_and_record_ip_failure(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Some(mut bucket) = self.ip_failures.get_mut(&ip) else {
            return true;
        };
        if let Some(until) = bucket.locked_until {
            if until > now {
                return false;
            }
            bucket.locked_until = None;
        }
        while bucket
            .attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            bucket.attempts.pop_front();
        }
        if bucket.attempts.len() >= self.config.join_max_failures_per_ip {
            bucket.locked_until = Some(now + Duration::from_secs(self.config.join_lockout_secs));
            return false;
        }
        true
    }

    fn record_ip_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        Self::prune_failure_map(&self.ip_failures, now);
        if !self.ip_failures.contains_key(&ip) && self.ip_failures.len() >= MAX_FAILURE_BUCKETS {
            return;
        }
        let mut bucket = self.ip_failures.entry(ip).or_default();
        while bucket
            .attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            bucket.attempts.pop_front();
        }
        bucket.attempts.push_back(now);
        if bucket.attempts.len() >= self.config.join_max_failures_per_ip {
            bucket.locked_until = Some(now + Duration::from_secs(self.config.join_lockout_secs));
        }
    }

    fn is_target_locked(&self, target_id: &str) -> bool {
        let now = Instant::now();
        if let Some(mut bucket) = self.target_failures.get_mut(target_id) {
            if let Some(until) = bucket.locked_until {
                if until > now {
                    return true;
                }
                bucket.locked_until = None;
            }
        }
        false
    }

    fn record_target_failure(&self, target_id: &str) {
        let now = Instant::now();
        Self::prune_failure_map(&self.target_failures, now);
        if !self.target_failures.contains_key(target_id)
            && self.target_failures.len() >= MAX_FAILURE_BUCKETS
        {
            return;
        }
        let mut bucket = self
            .target_failures
            .entry(target_id.to_string())
            .or_default();
        while bucket
            .attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            bucket.attempts.pop_front();
        }
        bucket.attempts.push_back(now);
        if bucket.attempts.len() >= self.config.join_max_failures_per_target {
            bucket.locked_until = Some(now + Duration::from_secs(self.config.join_lockout_secs));
        }
    }

    fn clear_target_failures(&self, target_id: &str) {
        self.target_failures.remove(target_id);
    }

    fn try_add_conn_session(&self, conn_id: u64, session_id: &str, max: usize) -> bool {
        let mut set = self.conn_sessions.entry(conn_id).or_default();
        if set.len() >= max {
            return false;
        }
        set.insert(session_id.to_string());
        true
    }

    fn remove_conn_session(&self, conn_id: u64, session_id: &str) {
        if let Some(mut set) = self.conn_sessions.get_mut(&conn_id) {
            set.remove(session_id);
        }
        self.conn_sessions
            .remove_if(&conn_id, |_, set| set.is_empty());
    }
}

pub fn build_router(config: Arc<SignalConfig>) -> Router {
    let (_tx, rx) = watch::channel(false);
    build_router_with_shutdown(config, rx)
}

pub fn build_router_with_shutdown(
    config: Arc<SignalConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let web_dir = config.web_dir.clone();
    let state = Arc::new(AppState {
        config,
        hosts: DashMap::new(),
        sessions: DashMap::new(),
        conn_sessions: DashMap::new(),
        ip_conns: DashMap::new(),
        target_failures: DashMap::new(),
        ip_failures: DashMap::new(),
        total_conns: AtomicUsize::new(0),
        next_conn_id: AtomicU64::new(1),
        shutdown_rx,
    });

    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/ws", get(ws_handler))
        .with_state(state);

    if let Some(dir) = web_dir {
        router = router.fallback_service(ServeDir::new(dir));
    }
    router
}

fn client_ip(headers: &HeaderMap, peer: SocketAddr, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = xff.split(',').next_back() {
                if let Ok(ip) = last.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    peer.ip()
}

struct ConnGuard {
    state: Arc<AppState>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.total_conns.fetch_sub(1, Ordering::SeqCst);
        if let Some(mut entry) = self.state.ip_conns.get_mut(&self.ip) {
            *entry = entry.saturating_sub(1);
        }
        self.state
            .ip_conns
            .remove_if(&self.ip, |_, count| *count == 0);
    }
}

fn origin_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    allowed.iter().any(|a| a.eq_ignore_ascii_case(origin))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    if *state.shutdown_rx.borrow() {
        return (StatusCode::SERVICE_UNAVAILABLE, "Server shutting down").into_response();
    }
    if !origin_allowed(&headers, &state.config.allowed_origins) {
        return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
    }

    let ip = client_ip(&headers, peer_addr, state.config.trust_proxy);

    let prev_total = state.total_conns.fetch_add(1, Ordering::SeqCst);
    if prev_total >= state.config.max_connections {
        state.total_conns.fetch_sub(1, Ordering::SeqCst);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Server connection limit reached",
        )
            .into_response();
    }

    let mut ip_ok = true;
    {
        let mut count = state.ip_conns.entry(ip).or_insert(0);
        if *count >= state.config.max_conns_per_ip {
            ip_ok = false;
        } else {
            *count += 1;
        }
    }
    if !ip_ok {
        state.total_conns.fetch_sub(1, Ordering::SeqCst);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many connections from IP",
        )
            .into_response();
    }

    let guard = ConnGuard {
        state: state.clone(),
        ip,
    };

    ws.max_message_size(MAX_WS_MSG_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, ip, guard))
}

fn valid_id(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty() && trimmed.len() == s.len() && s.len() <= MAX_ID_LEN
}

fn valid_code(s: &str, min_len: usize) -> bool {
    let trimmed = s.trim();
    trimmed.len() >= min_len && trimmed.len() == s.len() && s.len() <= MAX_ID_LEN
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn gen_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn send_error(tx: &mpsc::Sender<OutboundItem>, code: &str, message: &str) -> bool {
    tx.send(OutboundItem::Msg(ServerMsg::Error {
        code: code.to_string(),
        message: message.to_string(),
    }))
    .await
    .is_ok()
}

fn try_enqueue_or_close(
    tx: &mpsc::Sender<OutboundItem>,
    msg: ServerMsg,
    close_tx: &watch::Sender<bool>,
) {
    if tx.try_send(OutboundItem::Msg(msg)).is_err() {
        let _ = close_tx.send(true);
    }
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>, ip: IpAddr, _guard: ConnGuard) {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<OutboundItem>(OUTBOUND_QUEUE_CAP);
    let (close_tx, mut close_rx) = watch::channel(false);
    let mut reader_close_rx = close_rx.clone();

    let ping_secs = state.config.ping_interval_secs.max(1);
    let unreg_secs = state.config.unregistered_timeout_secs.max(1);
    let mut shutdown_rx = state.shutdown_rx.clone();

    let (pong_tx, mut pong_rx) = mpsc::channel::<()>(4);
    let mut writer = tokio::spawn(async move {
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(ping_secs));
        ping_ticker.tick().await;
        let mut missed_pongs: u8 = 0;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = ws_tx.send(Message::Close(Some(CloseFrame {
                            code: 1001,
                            reason: "Server shutting down".into(),
                        }))).await;
                        break;
                    }
                }
                _ = close_rx.changed() => {
                    if *close_rx.borrow() {
                        let _ = ws_tx.send(Message::Close(Some(CloseFrame {
                            code: 1008,
                            reason: "Slow consumer / queue full".into(),
                        }))).await;
                        break;
                    }
                }
                Some(_) = pong_rx.recv() => {
                    missed_pongs = 0;
                }
                _ = ping_ticker.tick() => {
                    if missed_pongs >= 2 {
                        let _ = ws_tx.send(Message::Close(Some(CloseFrame {
                            code: 1001,
                            reason: "Heartbeat timeout".into(),
                        }))).await;
                        break;
                    }
                    missed_pongs += 1;
                    if ws_tx.send(Message::Ping(Vec::new())).await.is_err() {
                        break;
                    }
                }
                item = rx.recv() => {
                    match item {
                        Some(OutboundItem::Msg(msg)) => {
                            let Ok(text) = serde_json::to_string(&msg) else {
                                continue;
                            };
                            if ws_tx.send(Message::Text(text)).await.is_err() {
                                break;
                            }
                        }
                        Some(OutboundItem::CloseAndDrop { code, reason }) => {
                            let _ = ws_tx.send(Message::Close(Some(CloseFrame {
                                code,
                                reason: reason.into(),
                            }))).await;
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    });

    let mut registered_peer_id: Option<String> = None;
    let mut is_active = false;
    let unreg_deadline = tokio::time::sleep(Duration::from_secs(unreg_secs));
    tokio::pin!(unreg_deadline);

    loop {
        let frame_opt = if !is_active {
            tokio::select! {
                _ = &mut unreg_deadline => {
                    let _ = tx.send(OutboundItem::CloseAndDrop {
                        code: 1008,
                        reason: "Idle unregistered timeout".into(),
                    }).await;
                    break;
                }
                _ = reader_close_rx.changed() => {
                    if *reader_close_rx.borrow() {
                        break;
                    }
                    continue;
                }
                f = ws_rx.next() => f,
            }
        } else {
            tokio::select! {
                _ = reader_close_rx.changed() => {
                    if *reader_close_rx.borrow() {
                        break;
                    }
                    continue;
                }
                f = ws_rx.next() => f,
            }
        };

        let Some(Ok(frame)) = frame_opt else {
            break;
        };

        let text = match frame {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Ping(_) => continue,
            Message::Pong(_) => {
                let _ = pong_tx.try_send(());
                continue;
            }
            Message::Binary(_) => {
                if !send_error(&tx, "unsupported_frame", "Binary frames are not supported").await {
                    break;
                }
                continue;
            }
        };

        if text.len() > MAX_WS_MSG_BYTES {
            if !send_error(&tx, "payload_too_large", "Message exceeds size limit").await {
                break;
            }
            continue;
        }

        let msg: ClientMsg = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                if !send_error(&tx, "bad_json", &format!("Invalid message: {e}")).await {
                    break;
                }
                continue;
            }
        };

        match msg {
            ClientMsg::Ping => {
                if tx.send(OutboundItem::Msg(ServerMsg::Pong)).await.is_err() {
                    break;
                }
            }
            ClientMsg::Register {
                peer_id,
                code,
                token,
            } => {
                if let Some(ref expected) = state.config.register_token {
                    let provided = token.as_deref().unwrap_or("");
                    if !ct_eq(expected, provided) {
                        let _ = send_error(&tx, "auth_failed", "Invalid register token").await;
                        continue;
                    }
                }
                if !valid_id(&peer_id) || !valid_code(&code, state.config.min_code_len) {
                    let _ = send_error(
                        &tx,
                        "invalid_credentials",
                        &format!(
                            "peer_id must be non-empty and code at least {} chars",
                            state.config.min_code_len
                        ),
                    )
                    .await;
                    continue;
                }
                if registered_peer_id.is_some() {
                    let _ = send_error(&tx, "already_registered", "Connection already registered")
                        .await;
                    continue;
                }
                let inserted = {
                    match state.hosts.entry(peer_id.clone()) {
                        dashmap::mapref::entry::Entry::Occupied(_) => false,
                        dashmap::mapref::entry::Entry::Vacant(v) => {
                            v.insert(HostEntry {
                                conn_id,
                                code,
                                tx: tx.clone(),
                                close_tx: close_tx.clone(),
                            });
                            true
                        }
                    }
                };
                if !inserted {
                    let _ = send_error(&tx, "id_in_use", "Peer ID is already online").await;
                    continue;
                }
                registered_peer_id = Some(peer_id.clone());
                is_active = true;
                debug!("host registered: {peer_id} (conn {conn_id})");

                if tx
                    .send(OutboundItem::Msg(ServerMsg::Registered { peer_id }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientMsg::Join { target_id, code } => {
                if !valid_id(&target_id) || !valid_code(&code, state.config.min_code_len) {
                    let _ =
                        send_error(&tx, "auth_failed", "Invalid peer ID or security code").await;
                    continue;
                }
                if !state.check_and_record_ip_failure(ip) || state.is_target_locked(&target_id) {
                    let _ = send_error(
                        &tx,
                        "rate_limited",
                        "Too many failed join attempts; try again later",
                    )
                    .await;
                    continue;
                }

                let host_info = state
                    .hosts
                    .get(&target_id)
                    .map(|h| (h.conn_id, h.code.clone(), h.tx.clone(), h.close_tx.clone()));

                let Some((host_conn_id, expected_code, host_tx, host_close_tx)) = host_info else {
                    state.record_ip_failure(ip);
                    state.record_target_failure(&target_id);
                    let _ =
                        send_error(&tx, "auth_failed", "Invalid peer ID or security code").await;
                    continue;
                };

                if !ct_eq(&expected_code, &code) {
                    state.record_ip_failure(ip);
                    state.record_target_failure(&target_id);
                    let _ =
                        send_error(&tx, "auth_failed", "Invalid peer ID or security code").await;
                    continue;
                }

                let session_id = gen_session_id();
                let effective_host_max = if host_conn_id == conn_id {
                    state
                        .config
                        .max_sessions_per_host
                        .min(state.config.max_sessions_per_viewer)
                } else {
                    state.config.max_sessions_per_host
                };
                if !state.try_add_conn_session(host_conn_id, &session_id, effective_host_max) {
                    let _ =
                        send_error(&tx, "host_busy", "Host has reached maximum active sessions")
                            .await;
                    continue;
                }
                if host_conn_id != conn_id
                    && !state.try_add_conn_session(
                        conn_id,
                        &session_id,
                        state.config.max_sessions_per_viewer,
                    )
                {
                    state.remove_conn_session(host_conn_id, &session_id);
                    let _ = send_error(
                        &tx,
                        "viewer_busy",
                        "Viewer has reached maximum active sessions",
                    )
                    .await;
                    continue;
                }

                if state
                    .hosts
                    .get(&target_id)
                    .is_none_or(|h| h.conn_id != host_conn_id)
                {
                    state.remove_conn_session(host_conn_id, &session_id);
                    if host_conn_id != conn_id {
                        state.remove_conn_session(conn_id, &session_id);
                    }
                    let _ =
                        send_error(&tx, "auth_failed", "Invalid peer ID or security code").await;
                    continue;
                }

                state.clear_target_failures(&target_id);
                is_active = true;

                let ice_servers = state.ice_servers(&session_id);
                state.sessions.insert(
                    session_id.clone(),
                    SessionEntry {
                        host_conn_id,
                        host_tx: host_tx.clone(),
                        host_close_tx: host_close_tx.clone(),
                        viewer_conn_id: conn_id,
                        viewer_tx: tx.clone(),
                        viewer_close_tx: close_tx.clone(),
                    },
                );

                if tx
                    .send(OutboundItem::Msg(ServerMsg::Joined {
                        session_id: session_id.clone(),
                        ice_servers: ice_servers.clone(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }

                try_enqueue_or_close(
                    &host_tx,
                    ServerMsg::ViewerJoined {
                        session_id,
                        ice_servers,
                    },
                    &host_close_tx,
                );
            }
            ClientMsg::Signal {
                session_id,
                payload,
            } => {
                let target = state.sessions.get(&session_id).and_then(|sess| {
                    if sess.host_conn_id == conn_id {
                        Some((sess.viewer_tx.clone(), sess.viewer_close_tx.clone()))
                    } else if sess.viewer_conn_id == conn_id {
                        Some((sess.host_tx.clone(), sess.host_close_tx.clone()))
                    } else {
                        None
                    }
                });

                match target {
                    Some((peer_tx, peer_close_tx)) => {
                        if peer_tx
                            .try_send(OutboundItem::Msg(ServerMsg::Signal {
                                session_id,
                                payload,
                            }))
                            .is_err()
                        {
                            warn!("closing slow peer (queue full)");
                            let _ = peer_close_tx.send(true);
                        }
                    }
                    None => {
                        if !send_error(&tx, "invalid_session", "Unknown or unauthorized session_id")
                            .await
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    // O(1) cleanup via conn_sessions index
    if let Some(peer_id) = registered_peer_id {
        state
            .hosts
            .remove_if(&peer_id, |_, entry| entry.conn_id == conn_id);
        debug!("host disconnected: {peer_id} (conn {conn_id})");
    }

    if let Some((_, sids)) = state.conn_sessions.remove(&conn_id) {
        for sid in sids {
            if let Some((_, sess)) = state.sessions.remove(&sid) {
                if sess.host_conn_id == conn_id {
                    state.remove_conn_session(sess.viewer_conn_id, &sid);
                    try_enqueue_or_close(
                        &sess.viewer_tx,
                        ServerMsg::PeerDisconnected { session_id: sid },
                        &sess.viewer_close_tx,
                    );
                } else {
                    state.remove_conn_session(sess.host_conn_id, &sid);
                    try_enqueue_or_close(
                        &sess.host_tx,
                        ServerMsg::ViewerLeft { session_id: sid },
                        &sess.host_close_tx,
                    );
                }
            }
        }
    }

    drop(tx);
    if tokio::time::timeout(Duration::from_millis(200), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
}
