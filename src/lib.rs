// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    routing::get,
    Router,
};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tower_http::services::ServeDir;
use tracing::{debug, warn};

pub mod turn;

const MAX_WS_MSG_BYTES: usize = 64 * 1024;
const MAX_ID_LEN: usize = 64;
const OUTBOUND_QUEUE_CAP: usize = 64;
const MAX_SESSIONS_PER_HOST: usize = 16;

#[derive(Debug, Clone)]
pub struct SignalConfig {
    pub stun_urls: Vec<String>,
    pub turn_urls: Vec<String>,
    pub turn_secret: Option<String>,
    pub turn_ttl_secs: u64,
    pub web_dir: Option<PathBuf>,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            stun_urls: vec!["stun:stun.example.com:3478".to_string()],
            turn_urls: vec![],
            turn_secret: None,
            turn_ttl_secs: 3600,
            web_dir: None,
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
        ice_servers: Vec<IceServer>,
    },
    Joined {
        session_id: String,
        ice_servers: Vec<IceServer>,
    },
    ViewerJoined {
        session_id: String,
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

struct HostEntry {
    conn_id: u64,
    code: String,
    tx: mpsc::Sender<ServerMsg>,
}

struct SessionEntry {
    host_conn_id: u64,
    host_tx: mpsc::Sender<ServerMsg>,
    viewer_conn_id: u64,
    viewer_tx: mpsc::Sender<ServerMsg>,
}

struct AppState {
    config: Arc<SignalConfig>,
    hosts: DashMap<String, HostEntry>,
    sessions: DashMap<String, SessionEntry>,
    next_conn_id: AtomicU64,
}

impl AppState {
    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn ice_servers(&self) -> Vec<IceServer> {
        turn::build_ice_servers(&self.config, Self::now_unix())
    }
}

pub fn build_router(config: Arc<SignalConfig>) -> Router {
    let web_dir = config.web_dir.clone();
    let state = Arc::new(AppState {
        config,
        hosts: DashMap::new(),
        sessions: DashMap::new(),
        next_conn_id: AtomicU64::new(1),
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

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.max_message_size(MAX_WS_MSG_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

fn valid_token(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty() && trimmed.len() == s.len() && s.len() <= MAX_ID_LEN
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn gen_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(OUTBOUND_QUEUE_CAP);

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let Ok(text) = serde_json::to_string(&msg) else {
                continue;
            };
            if ws_tx.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    });

    let mut registered_peer_id: Option<String> = None;

    while let Some(Ok(frame)) = ws_rx.next().await {
        let text = match frame {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Binary(_) => {
                let _ = tx.try_send(ServerMsg::Error {
                    code: "unsupported_frame".into(),
                    message: "Binary frames are not supported".into(),
                });
                continue;
            }
        };

        if text.len() > MAX_WS_MSG_BYTES {
            let _ = tx.try_send(ServerMsg::Error {
                code: "payload_too_large".into(),
                message: "Message exceeds size limit".into(),
            });
            continue;
        }

        let msg: ClientMsg = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                let _ = tx.try_send(ServerMsg::Error {
                    code: "bad_json".into(),
                    message: format!("Invalid message: {e}"),
                });
                continue;
            }
        };

        match msg {
            ClientMsg::Ping => {
                let _ = tx.try_send(ServerMsg::Pong);
            }
            ClientMsg::Register { peer_id, code } => {
                if !valid_token(&peer_id) || !valid_token(&code) {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "invalid_credentials".into(),
                        message:
                            "peer_id and code must be non-empty without surrounding whitespace"
                                .into(),
                    });
                    continue;
                }
                if registered_peer_id.is_some() {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "already_registered".into(),
                        message: "Connection already registered".into(),
                    });
                    continue;
                }
                if state.hosts.contains_key(&peer_id) {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "id_in_use".into(),
                        message: "Peer ID is already online".into(),
                    });
                    continue;
                }

                state.hosts.insert(
                    peer_id.clone(),
                    HostEntry {
                        conn_id,
                        code,
                        tx: tx.clone(),
                    },
                );
                registered_peer_id = Some(peer_id.clone());
                debug!("host registered: {peer_id} (conn {conn_id})");

                let _ = tx.try_send(ServerMsg::Registered {
                    peer_id,
                    ice_servers: state.ice_servers(),
                });
            }
            ClientMsg::Join { target_id, code } => {
                if !valid_token(&target_id) || !valid_token(&code) {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "invalid_credentials".into(),
                        message: "target_id and code must be non-empty".into(),
                    });
                    continue;
                }

                let host_info = state
                    .hosts
                    .get(&target_id)
                    .map(|h| (h.conn_id, h.code.clone(), h.tx.clone()));

                let Some((host_conn_id, expected_code, host_tx)) = host_info else {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "peer_offline".into(),
                        message: "Target peer is offline".into(),
                    });
                    continue;
                };

                if !ct_eq(&expected_code, &code) {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "invalid_code".into(),
                        message: "Invalid security code".into(),
                    });
                    continue;
                }

                let active_for_host = state
                    .sessions
                    .iter()
                    .filter(|s| s.host_conn_id == host_conn_id)
                    .count();
                if active_for_host >= MAX_SESSIONS_PER_HOST {
                    let _ = tx.try_send(ServerMsg::Error {
                        code: "host_busy".into(),
                        message: "Host has reached maximum active sessions".into(),
                    });
                    continue;
                }

                let session_id = gen_session_id();
                state.sessions.insert(
                    session_id.clone(),
                    SessionEntry {
                        host_conn_id,
                        host_tx: host_tx.clone(),
                        viewer_conn_id: conn_id,
                        viewer_tx: tx.clone(),
                    },
                );

                let _ = tx.try_send(ServerMsg::Joined {
                    session_id: session_id.clone(),
                    ice_servers: state.ice_servers(),
                });
                let _ = host_tx.try_send(ServerMsg::ViewerJoined { session_id });
            }
            ClientMsg::Signal {
                session_id,
                payload,
            } => {
                let target_tx = state.sessions.get(&session_id).and_then(|sess| {
                    if sess.host_conn_id == conn_id {
                        Some(sess.viewer_tx.clone())
                    } else if sess.viewer_conn_id == conn_id {
                        Some(sess.host_tx.clone())
                    } else {
                        None
                    }
                });

                match target_tx {
                    Some(peer_tx) => {
                        if peer_tx
                            .try_send(ServerMsg::Signal {
                                session_id,
                                payload,
                            })
                            .is_err()
                        {
                            warn!("dropped signal for overloaded peer on conn {conn_id}");
                        }
                    }
                    None => {
                        let _ = tx.try_send(ServerMsg::Error {
                            code: "invalid_session".into(),
                            message: "Unknown or unauthorized session_id".into(),
                        });
                    }
                }
            }
        }
    }

    if let Some(peer_id) = registered_peer_id {
        state
            .hosts
            .remove_if(&peer_id, |_, entry| entry.conn_id == conn_id);
        debug!("host disconnected: {peer_id} (conn {conn_id})");
    }

    let dead_sessions: Vec<String> = state
        .sessions
        .iter()
        .filter(|s| s.host_conn_id == conn_id || s.viewer_conn_id == conn_id)
        .map(|s| s.key().clone())
        .collect();

    for sid in dead_sessions {
        if let Some((_, sess)) = state.sessions.remove(&sid) {
            if sess.host_conn_id == conn_id {
                let _ = sess
                    .viewer_tx
                    .try_send(ServerMsg::PeerDisconnected { session_id: sid });
            } else {
                let _ = sess
                    .host_tx
                    .try_send(ServerMsg::ViewerLeft { session_id: sid });
            }
        }
    }

    writer.abort();
}
