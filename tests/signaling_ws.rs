// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use futures_util::{SinkExt, StreamExt};
use signal_turn::{build_router, turn::build_ice_servers, ClientMsg, ServerMsg, SignalConfig};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message};

async fn spawn_test_server(config: SignalConfig) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(Arc::new(config));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("ws://{}/ws", addr)
}

async fn recv_msg(
    ws: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) -> ServerMsg {
    while let Some(Ok(msg)) = ws.next().await {
        if let Message::Text(txt) = msg {
            return serde_json::from_str(&txt).expect("valid ServerMsg JSON");
        }
    }
    panic!("websocket closed before receiving ServerMsg");
}

async fn send_msg(
    ws: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    msg: &ClientMsg,
) {
    ws.send(Message::Text(serde_json::to_string(msg).unwrap()))
        .await
        .unwrap();
}

#[test]
fn turn_credentials_use_coturn_hmac_sha1_format() {
    let cfg = SignalConfig {
        stun_urls: vec!["stun:stun.example.com:3478".into()],
        turn_urls: vec!["turn:turn.example.com:3478?transport=udp".into()],
        turn_secret: Some("supersecret".into()),
        turn_ttl_secs: 600,
        web_dir: None,
    };
    let servers = build_ice_servers(&cfg, 1_700_000_000);
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].urls, cfg.stun_urls);
    assert!(servers[0].username.is_none());

    let turn = &servers[1];
    assert_eq!(turn.urls, cfg.turn_urls);
    let username = turn.username.as_deref().expect("turn username");
    assert!(username.starts_with("1700000600:"), "got {username}");
    let cred = turn.credential.as_deref().expect("turn credential");
    assert!(!cred.is_empty());
}

#[tokio::test]
async fn host_registers_viewer_joins_and_signals_are_relayed() {
    let ws_url = spawn_test_server(SignalConfig::default()).await;

    let (host_ws, _) = connect_async(&ws_url).await.expect("host connect");
    let (mut host_tx, mut host_rx) = host_ws.split();

    send_msg(
        &mut host_tx,
        &ClientMsg::Register {
            peer_id: "123456789".into(),
            code: "654321".into(),
        },
    )
    .await;

    match recv_msg(&mut host_rx).await {
        ServerMsg::Registered {
            peer_id,
            ice_servers,
        } => {
            assert_eq!(peer_id, "123456789");
            assert!(!ice_servers.is_empty());
        }
        other => panic!("expected Registered, got {other:?}"),
    }

    let (viewer_ws, _) = connect_async(&ws_url).await.expect("viewer connect");
    let (mut viewer_tx, mut viewer_rx) = viewer_ws.split();

    send_msg(
        &mut viewer_tx,
        &ClientMsg::Join {
            target_id: "123456789".into(),
            code: "654321".into(),
        },
    )
    .await;

    let session_id = match recv_msg(&mut viewer_rx).await {
        ServerMsg::Joined { session_id, .. } => session_id,
        other => panic!("expected Joined, got {other:?}"),
    };

    match recv_msg(&mut host_rx).await {
        ServerMsg::ViewerJoined {
            session_id: host_sid,
        } => assert_eq!(host_sid, session_id),
        other => panic!("expected ViewerJoined, got {other:?}"),
    }

    let offer = serde_json::json!({"sdp": "v=0...", "type": "offer"});
    send_msg(
        &mut viewer_tx,
        &ClientMsg::Signal {
            session_id: session_id.clone(),
            payload: offer.clone(),
        },
    )
    .await;

    match recv_msg(&mut host_rx).await {
        ServerMsg::Signal {
            session_id: sid,
            payload,
        } => {
            assert_eq!(sid, session_id);
            assert_eq!(payload, offer);
        }
        other => panic!("expected Signal on host, got {other:?}"),
    }

    drop(host_tx);
    drop(host_rx);
    match recv_msg(&mut viewer_rx).await {
        ServerMsg::PeerDisconnected { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("expected PeerDisconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn join_rejects_wrong_code_and_offline_peer() {
    let ws_url = spawn_test_server(SignalConfig::default()).await;

    let (v1, _) = connect_async(&ws_url).await.unwrap();
    let (mut v1_tx, mut v1_rx) = v1.split();
    send_msg(
        &mut v1_tx,
        &ClientMsg::Join {
            target_id: "999999999".into(),
            code: "111111".into(),
        },
    )
    .await;
    match recv_msg(&mut v1_rx).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "peer_offline"),
        other => panic!("expected peer_offline, got {other:?}"),
    }

    let (h, _) = connect_async(&ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = h.split();
    send_msg(
        &mut h_tx,
        &ClientMsg::Register {
            peer_id: "111222333".into(),
            code: "correct".into(),
        },
    )
    .await;
    let _ = recv_msg(&mut h_rx).await;

    send_msg(
        &mut v1_tx,
        &ClientMsg::Join {
            target_id: "111222333".into(),
            code: "wrong".into(),
        },
    )
    .await;
    match recv_msg(&mut v1_rx).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "invalid_code"),
        other => panic!("expected invalid_code, got {other:?}"),
    }
}
