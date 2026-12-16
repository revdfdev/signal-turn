// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use signal_turn::{build_router_with_shutdown, tls, SignalConfig};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "signal-turn",
    about = "WebSocket WebRTC signaling server with coturn ephemeral TURN auth"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0")]
    bind: IpAddr,
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(
        long,
        env = "SIGNAL_STUN_URL",
        default_value = "stun:stun.l.google.com:19302"
    )]
    stun_url: Vec<String>,
    #[arg(long, env = "SIGNAL_TURN_URL")]
    turn_url: Vec<String>,
    #[arg(long, env = "SIGNAL_TURN_SECRET")]
    turn_secret: Option<String>,
    #[arg(long, env = "SIGNAL_TURN_TTL_SECS", default_value_t = 3600)]
    turn_ttl_secs: u64,
    #[arg(long, env = "SIGNAL_WEB_DIR")]
    web_dir: Option<PathBuf>,
    #[arg(long, env = "SIGNAL_REGISTER_TOKEN")]
    register_token: Option<String>,
    #[arg(long, env = "SIGNAL_MIN_CODE_LEN", default_value_t = 6)]
    min_code_len: usize,
    #[arg(long, env = "SIGNAL_TRUST_PROXY", default_value_t = false)]
    trust_proxy: bool,
    #[arg(long, env = "SIGNAL_ALLOWED_ORIGIN")]
    allowed_origin: Vec<String>,
    #[arg(long, env = "SIGNAL_MAX_CONNECTIONS", default_value_t = 4096)]
    max_connections: usize,
    #[arg(long, env = "SIGNAL_MAX_CONNS_PER_IP", default_value_t = 64)]
    max_conns_per_ip: usize,
    #[arg(long, env = "SIGNAL_MAX_SESSIONS_PER_HOST", default_value_t = 16)]
    max_sessions_per_host: usize,
    #[arg(long, env = "SIGNAL_MAX_SESSIONS_PER_VIEWER", default_value_t = 16)]
    max_sessions_per_viewer: usize,
    #[arg(long, env = "SIGNAL_JOIN_MAX_FAILURES_PER_TARGET", default_value_t = 5)]
    join_max_failures_per_target: usize,
    #[arg(long, env = "SIGNAL_JOIN_LOCKOUT_SECS", default_value_t = 60)]
    join_lockout_secs: u64,
    #[arg(long, env = "SIGNAL_JOIN_MAX_FAILURES_PER_IP", default_value_t = 20)]
    join_max_failures_per_ip: usize,
    #[arg(long, env = "SIGNAL_PING_INTERVAL_SECS", default_value_t = 20)]
    ping_interval_secs: u64,
    #[arg(long, env = "SIGNAL_UNREGISTERED_TIMEOUT_SECS", default_value_t = 30)]
    unregistered_timeout_secs: u64,
    #[arg(long, env = "SIGNAL_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    #[arg(long, env = "SIGNAL_TLS_KEY")]
    tls_key: Option<PathBuf>,
    #[arg(long, env = "SIGNAL_PQC_ONLY", default_value_t = false)]
    pqc_only: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "signal_turn=info".into()),
        )
        .init();

    let args = Args::parse();
    if !args.turn_url.is_empty() && args.register_token.is_none() {
        warn!("TURN is configured without --register-token; any client can register as a host");
    }
    if !args.turn_url.is_empty() && args.turn_secret.as_deref().is_none_or(str::is_empty) {
        warn!("TURN URL is configured without --turn-secret; TURN servers will be omitted from ICE config");
    }

    let tls_config = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tls::load_server_config(cert, key, args.pqc_only)?),
        (None, None) => {
            if args.pqc_only {
                return Err("--pqc-only requires --tls-cert and --tls-key".into());
            }
            None
        }
        _ => {
            return Err("both --tls-cert and --tls-key must be provided together".into());
        }
    };

    let config = Arc::new(SignalConfig {
        stun_urls: args.stun_url,
        turn_urls: args.turn_url,
        turn_secret: args.turn_secret,
        turn_ttl_secs: args.turn_ttl_secs,
        web_dir: args.web_dir,
        register_token: args.register_token,
        min_code_len: args.min_code_len,
        trust_proxy: args.trust_proxy,
        allowed_origins: args.allowed_origin,
        max_connections: args.max_connections,
        max_conns_per_ip: args.max_conns_per_ip,
        max_sessions_per_host: args.max_sessions_per_host,
        max_sessions_per_viewer: args.max_sessions_per_viewer,
        join_max_failures_per_target: args.join_max_failures_per_target,
        join_lockout_secs: args.join_lockout_secs,
        join_max_failures_per_ip: args.join_max_failures_per_ip,
        ping_interval_secs: args.ping_interval_secs,
        unregistered_timeout_secs: args.unregistered_timeout_secs,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let app = build_router_with_shutdown(config, shutdown_rx.clone());

    let addr = SocketAddr::new(args.bind, args.port);
    let listener = TcpListener::bind(addr).await?;

    if let Some(tls_cfg) = tls_config {
        info!(
            "signal-turn listening on {} (TLS 1.3 PQC X25519MLKEM768{})",
            addr,
            if args.pqc_only {
                " strict"
            } else {
                " + fallback"
            }
        );
        tokio::spawn(shutdown_signal(shutdown_tx));
        tls::serve_tls(listener, app, tls_cfg, shutdown_rx).await;
    } else {
        info!("signal-turn listening on {}", addr);
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal(shutdown_tx))
        .await?;
    }

    Ok(())
}

async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Shutdown signal received, closing active connections");
    let _ = shutdown_tx.send(true);
}
