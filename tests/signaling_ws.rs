// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use futures_util::{SinkExt, StreamExt};
use signal_turn::{
    build_router_with_shutdown, turn::build_ice_servers_for_session, ClientMsg, ServerMsg,
    SignalConfig,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

async fn spawn_test_server(config: SignalConfig) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let router = build_router_with_shutdown(Arc::new(config), rx);
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("ws://{}/ws", addr), tx)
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
fn turn_credentials_use_coturn_hmac_sha1_with_session_id() {
    let cfg = SignalConfig {
        stun_urls: vec!["stun:stun.example.com:3478".into()],
        turn_urls: vec!["turn:turn.example.com:3478?transport=udp".into()],
        turn_secret: Some("supersecret".into()),
        turn_ttl_secs: 600,
        ..Default::default()
    };
    let servers = build_ice_servers_for_session(&cfg, 1_700_000_000, "sess42");
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].urls, cfg.stun_urls);
    assert!(servers[0].username.is_none());

    let turn = &servers[1];
    assert_eq!(
        turn.username.as_deref(),
        Some("1700000600:sess42"),
        "expected expiry:session_id"
    );
    assert!(!turn.credential.as_deref().unwrap_or("").is_empty());
}

#[tokio::test]
async fn host_registers_viewer_joins_and_signals_are_relayed_with_per_session_turn() {
    let cfg = SignalConfig {
        turn_urls: vec!["turn:turn.example.com:3478?transport=udp".into()],
        turn_secret: Some("secret123".into()),
        register_token: Some("host-secret".into()),
        ..Default::default()
    };
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    // Unauthenticated register rejected when register_token is configured
    let (bad_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut bad_tx, mut bad_rx) = bad_ws.split();
    send_msg(
        &mut bad_tx,
        &ClientMsg::Register {
            peer_id: "123456789".into(),
            code: "654321".into(),
            token: None,
        },
    )
    .await;
    match recv_msg(&mut bad_rx).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "auth_failed"),
        other => panic!("expected auth_failed, got {other:?}"),
    }

    // Authenticated register succeeds and does NOT leak TURN credentials yet
    let (host_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut host_tx, mut host_rx) = host_ws.split();
    send_msg(
        &mut host_tx,
        &ClientMsg::Register {
            peer_id: "123456789".into(),
            code: "654321".into(),
            token: Some("host-secret".into()),
        },
    )
    .await;
    match recv_msg(&mut host_rx).await {
        ServerMsg::Registered { peer_id } => assert_eq!(peer_id, "123456789"),
        other => panic!("expected Registered, got {other:?}"),
    }

    let (viewer_ws, _) = connect_async(&ws_url).await.unwrap();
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
        ServerMsg::Joined {
            session_id,
            ice_servers,
        } => {
            assert_eq!(ice_servers.len(), 2);
            assert!(ice_servers[1]
                .username
                .as_deref()
                .unwrap()
                .ends_with(&format!(":{session_id}")));
            session_id
        }
        other => panic!("expected Joined, got {other:?}"),
    };

    match recv_msg(&mut host_rx).await {
        ServerMsg::ViewerJoined {
            session_id: host_sid,
            ice_servers,
        } => {
            assert_eq!(host_sid, session_id);
            assert_eq!(ice_servers.len(), 2);
        }
        other => panic!("expected ViewerJoined, got {other:?}"),
    }

    // Signal relay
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
        other => panic!("expected Signal, got {other:?}"),
    }

    // Disconnect host -> viewer notified
    drop(host_tx);
    drop(host_rx);
    match recv_msg(&mut viewer_rx).await {
        ServerMsg::PeerDisconnected { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("expected PeerDisconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn brute_force_triggers_lockout_and_offline_matches_wrong_code() {
    let cfg = SignalConfig {
        join_max_failures_per_target: 3,
        join_lockout_secs: 60,
        ..Default::default()
    };
    let (ws_url, _sd) = spawn_test_server(cfg).await;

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
        ServerMsg::Error { code, .. } => assert_eq!(code, "auth_failed"),
        other => panic!("expected auth_failed, got {other:?}"),
    }

    let (h, _) = connect_async(&ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = h.split();
    send_msg(
        &mut h_tx,
        &ClientMsg::Register {
            peer_id: "111222333".into(),
            code: "secret99".into(),
            token: None,
        },
    )
    .await;
    let _ = recv_msg(&mut h_rx).await;

    for _ in 0..3 {
        send_msg(
            &mut v1_tx,
            &ClientMsg::Join {
                target_id: "111222333".into(),
                code: "wrong999".into(),
            },
        )
        .await;
        match recv_msg(&mut v1_rx).await {
            ServerMsg::Error { code, .. } => assert_eq!(code, "auth_failed"),
            other => panic!("expected auth_failed, got {other:?}"),
        }
    }

    send_msg(
        &mut v1_tx,
        &ClientMsg::Join {
            target_id: "111222333".into(),
            code: "secret99".into(),
        },
    )
    .await;
    match recv_msg(&mut v1_rx).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "rate_limited"),
        other => panic!("expected rate_limited lockout, got {other:?}"),
    }
}

#[tokio::test]
async fn allowed_origin_and_connection_caps_are_enforced() {
    let cfg = SignalConfig {
        allowed_origins: vec!["https://app.example.com".into()],
        max_conns_per_ip: 1,
        ..Default::default()
    };
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    let mut bad_req = ws_url.clone().into_client_request().unwrap();
    bad_req
        .headers_mut()
        .insert("Origin", "https://evil.example.com".parse().unwrap());
    let err = connect_async(bad_req).await.unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 403),
        other => panic!("expected 403, got {other:?}"),
    }

    let mut ok_req = ws_url.clone().into_client_request().unwrap();
    ok_req
        .headers_mut()
        .insert("Origin", "https://app.example.com".parse().unwrap());
    let (_ws1, _) = connect_async(ok_req).await.expect("first conn allowed");

    let mut ok_req2 = ws_url.into_client_request().unwrap();
    ok_req2
        .headers_mut()
        .insert("Origin", "https://app.example.com".parse().unwrap());
    let err2 = connect_async(ok_req2).await.unwrap_err();
    match err2 {
        tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 429),
        other => panic!("expected 429, got {other:?}"),
    }
}

#[tokio::test]
async fn unregistered_idle_socket_times_out_and_shutdown_sends_close() {
    let cfg = SignalConfig {
        unregistered_timeout_secs: 1,
        ..Default::default()
    };
    let (ws_url, shutdown_tx) = spawn_test_server(cfg).await;

    let (ws_idle, _) = connect_async(&ws_url).await.unwrap();
    let (_tx, mut rx) = ws_idle.split();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(3), rx.next())
        .await
        .expect("idle timeout should close within 3s");
    match frame {
        Some(Ok(Message::Close(_))) | None => {}
        other => panic!("expected close on idle socket, got {other:?}"),
    }

    let (h_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = h_ws.split();
    send_msg(
        &mut h_tx,
        &ClientMsg::Register {
            peer_id: "555666777".into(),
            code: "123456".into(),
            token: None,
        },
    )
    .await;
    let _ = recv_msg(&mut h_rx).await;

    let _ = shutdown_tx.send(true);
    let close_frame = tokio::time::timeout(std::time::Duration::from_secs(2), h_rx.next())
        .await
        .expect("shutdown close frame");
    assert!(matches!(close_frame, Some(Ok(Message::Close(_))) | None));
}

#[tokio::test]
async fn trust_proxy_uses_rightmost_xff_ip() {
    let cfg = SignalConfig {
        trust_proxy: true,
        max_conns_per_ip: 1,
        ..Default::default()
    };
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    let mut req1 = ws_url.clone().into_client_request().unwrap();
    req1.headers_mut()
        .insert("X-Forwarded-For", "1.1.1.1, 203.0.113.10".parse().unwrap());
    let (_ws1, _) = connect_async(req1).await.expect("first IP allowed");

    // Spoofing leftmost XFF IP must not bypass the rightmost proxy-added IP cap
    let mut req_spoof = ws_url.clone().into_client_request().unwrap();
    req_spoof
        .headers_mut()
        .insert("X-Forwarded-For", "9.9.9.9, 203.0.113.10".parse().unwrap());
    let err = connect_async(req_spoof).await.unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 429),
        other => panic!("expected 429 for same rightmost XFF IP, got {other:?}"),
    }

    // Different rightmost IP is allowed
    let mut req2 = ws_url.into_client_request().unwrap();
    req2.headers_mut()
        .insert("X-Forwarded-For", "1.1.1.1, 203.0.113.11".parse().unwrap());
    let (_ws2, _) = connect_async(req2)
        .await
        .expect("different rightmost IP allowed");
}

#[tokio::test]
async fn slow_peer_outbound_queue_overflow_closes_slow_peer_only() {
    let cfg = SignalConfig::default();
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    let (h_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = h_ws.split();
    send_msg(
        &mut h_tx,
        &ClientMsg::Register {
            peer_id: "777888999".into(),
            code: "secret99".into(),
            token: None,
        },
    )
    .await;
    let _ = recv_msg(&mut h_rx).await;

    let (v_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut v_tx, mut v_rx) = v_ws.split();
    send_msg(
        &mut v_tx,
        &ClientMsg::Join {
            target_id: "777888999".into(),
            code: "secret99".into(),
        },
    )
    .await;

    let session_id = match recv_msg(&mut v_rx).await {
        ServerMsg::Joined { session_id, .. } => session_id,
        other => panic!("expected Joined, got {other:?}"),
    };
    let _ = recv_msg(&mut h_rx).await; // ViewerJoined

    // Stop reading on host socket and flood 32 KiB signals so host's TCP + mpsc(64) queue overflows
    let big_payload = serde_json::json!({ "pad": "x".repeat(32 * 1024) });
    for _ in 0..400 {
        let _ = v_tx
            .send(Message::Text(
                serde_json::to_string(&ClientMsg::Signal {
                    session_id: session_id.clone(),
                    payload: big_payload.clone(),
                })
                .unwrap(),
            ))
            .await;
    }

    // Healthy viewer remains connected and receives PeerDisconnected when slow host is dropped
    let msg = tokio::time::timeout(std::time::Duration::from_secs(5), recv_msg(&mut v_rx))
        .await
        .expect("viewer should receive PeerDisconnected within 5s");
    match msg {
        ServerMsg::PeerDisconnected { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("expected PeerDisconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn concurrent_duplicate_register_allows_only_one_host() {
    let cfg = SignalConfig::default();
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    let (ws1, _) = connect_async(&ws_url).await.unwrap();
    let (ws2, _) = connect_async(&ws_url).await.unwrap();
    let (mut tx1, mut rx1) = ws1.split();
    let (mut tx2, mut rx2) = ws2.split();

    let reg = ClientMsg::Register {
        peer_id: "888999000".into(),
        code: "secret99".into(),
        token: None,
    };
    let (_, _) = tokio::join!(send_msg(&mut tx1, &reg), send_msg(&mut tx2, &reg));
    let (r1, r2) = tokio::join!(recv_msg(&mut rx1), recv_msg(&mut rx2));

    let results = [r1, r2];
    let registered = results
        .iter()
        .filter(|m| matches!(m, ServerMsg::Registered { .. }))
        .count();
    let in_use = results
        .iter()
        .filter(|m| matches!(m, ServerMsg::Error { code, .. } if code == "id_in_use"))
        .count();
    assert_eq!(registered, 1, "expected 1 Registered, got {results:?}");
    assert_eq!(in_use, 1, "expected 1 id_in_use, got {results:?}");
}

#[tokio::test]
async fn concurrent_join_respects_max_sessions_per_host() {
    let cfg = SignalConfig {
        max_sessions_per_host: 1,
        ..Default::default()
    };
    let (ws_url, _sd) = spawn_test_server(cfg).await;

    let (h_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = h_ws.split();
    send_msg(
        &mut h_tx,
        &ClientMsg::Register {
            peer_id: "123123123".into(),
            code: "secret99".into(),
            token: None,
        },
    )
    .await;
    let _ = recv_msg(&mut h_rx).await;

    let (v1_ws, _) = connect_async(&ws_url).await.unwrap();
    let (v2_ws, _) = connect_async(&ws_url).await.unwrap();
    let (mut v1_tx, mut v1_rx) = v1_ws.split();
    let (mut v2_tx, mut v2_rx) = v2_ws.split();

    let join = ClientMsg::Join {
        target_id: "123123123".into(),
        code: "secret99".into(),
    };
    let (_, _) = tokio::join!(send_msg(&mut v1_tx, &join), send_msg(&mut v2_tx, &join));
    let (r1, r2) = tokio::join!(recv_msg(&mut v1_rx), recv_msg(&mut v2_rx));

    let results = [r1, r2];
    let joined = results
        .iter()
        .filter(|m| matches!(m, ServerMsg::Joined { .. }))
        .count();
    let busy = results
        .iter()
        .filter(|m| matches!(m, ServerMsg::Error { code, .. } if code == "host_busy"))
        .count();
    assert_eq!(joined, 1, "expected 1 Joined, got {results:?}");
    assert_eq!(busy, 1, "expected 1 host_busy, got {results:?}");
}

async fn spawn_tls_test_server(
    pqc_only: bool,
) -> (SocketAddr, rustls::RootCertStore, watch::Sender<bool>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let tls_cfg =
        signal_turn::tls::build_server_config_from_der(vec![cert_der], key_der, pqc_only).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let router = build_router_with_shutdown(Arc::new(SignalConfig::default()), rx.clone());
    tokio::spawn(async move {
        signal_turn::tls::serve_tls(listener, router, tls_cfg, rx).await;
    });
    (addr, roots, tx)
}

fn client_tls_connector(roots: rustls::RootCertStore, pqc: bool) -> tokio_rustls::TlsConnector {
    let mut provider = rustls_post_quantum::provider();
    if !pqc {
        provider
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::X25519);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn tls_prefers_pqc_x25519mlkem768_with_classical_fallback() {
    let (addr, roots, _sd) = spawn_tls_test_server(false).await;
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    // PQC-capable client negotiates TLS 1.3 + X25519MLKEM768 and completes wss:// Register
    let pqc_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let pqc_tls = client_tls_connector(roots.clone(), true)
        .connect(server_name.clone(), pqc_tcp)
        .await
        .unwrap();
    let (_, conn) = pqc_tls.get_ref();
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );

    let (ws, _) = tokio_tungstenite::client_async("wss://localhost/ws", pqc_tls)
        .await
        .unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    ws_tx
        .send(Message::Text(
            serde_json::to_string(&ClientMsg::Register {
                peer_id: "pqc-host-1".into(),
                code: "secret99".into(),
                token: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    while let Some(Ok(msg)) = ws_rx.next().await {
        if let Message::Text(txt) = msg {
            let parsed: ServerMsg = serde_json::from_str(&txt).unwrap();
            assert!(matches!(parsed, ServerMsg::Registered { .. }));
            break;
        }
    }

    // Classical-only client falls back to X25519 when pqc_only is false
    let classic_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let classic_tls = client_tls_connector(roots, false)
        .connect(server_name, classic_tcp)
        .await
        .expect("classical fallback should succeed");
    assert_eq!(
        classic_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519)
    );
}

#[tokio::test]
async fn tls_pqc_only_rejects_classical_client() {
    let (addr, roots, _sd) = spawn_tls_test_server(true).await;
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let classic_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let res = client_tls_connector(roots.clone(), false)
        .connect(server_name.clone(), classic_tcp)
        .await;
    assert!(res.is_err(), "pqc_only must reject classical-only client");

    let pqc_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let pqc_tls = client_tls_connector(roots, true)
        .connect(server_name, pqc_tcp)
        .await
        .expect("pqc_only must accept X25519MLKEM768 client");
    assert_eq!(
        pqc_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}

async fn spawn_tls_test_server(
    pqc_only: bool,
) -> (
    SocketAddr,
    rustls::RootCertStore,
    watch::Sender<bool>,
) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let tls_cfg =
        signal_turn::tls::build_server_config_from_der(vec![cert_der], key_der, pqc_only).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let router = build_router_with_shutdown(Arc::new(SignalConfig::default()), rx.clone());
    tokio::spawn(async move {
        signal_turn::tls::serve_tls(listener, router, tls_cfg, rx).await;
    });
    (addr, roots, tx)
}

fn client_tls_connector(
    roots: rustls::RootCertStore,
    pqc: bool,
) -> tokio_rustls::TlsConnector {
    let mut provider = rustls_post_quantum::provider();
    if !pqc {
        provider
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::X25519);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn tls_prefers_pqc_x25519mlkem768_with_classical_fallback() {
    let (addr, roots, _sd) = spawn_tls_test_server(false).await;
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    // PQC-capable client negotiates TLS 1.3 + X25519MLKEM768 and completes wss:// Register
    let pqc_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let pqc_tls = client_tls_connector(roots.clone(), true)
        .connect(server_name.clone(), pqc_tcp)
        .await
        .unwrap();
    let (_, conn) = pqc_tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );

    let (ws, _) = tokio_tungstenite::client_async("wss://localhost/ws", pqc_tls)
        .await
        .unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    ws_tx
        .send(Message::Text(
            serde_json::to_string(&ClientMsg::Register {
                peer_id: "pqc-host-1".into(),
                code: "secret99".into(),
                token: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    while let Some(Ok(msg)) = ws_rx.next().await {
        if let Message::Text(txt) = msg {
            let parsed: ServerMsg = serde_json::from_str(&txt).unwrap();
            assert!(matches!(parsed, ServerMsg::Registered { .. }));
            break;
        }
    }

    // Classical-only client falls back to X25519 when pqc_only is false
    let classic_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let classic_tls = client_tls_connector(roots, false)
        .connect(server_name, classic_tcp)
        .await
        .expect("classical fallback should succeed");
    assert_eq!(
        classic_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519)
    );
}

#[tokio::test]
async fn tls_pqc_only_rejects_classical_client() {
    let (addr, roots, _sd) = spawn_tls_test_server(true).await;
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let classic_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let res = client_tls_connector(roots.clone(), false)
        .connect(server_name.clone(), classic_tcp)
        .await;
    assert!(res.is_err(), "pqc_only must reject classical-only client");

    let pqc_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let pqc_tls = client_tls_connector(roots, true)
        .connect(server_name, pqc_tcp)
        .await
        .expect("pqc_only must accept X25519MLKEM768 client");
    assert_eq!(
        pqc_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}
