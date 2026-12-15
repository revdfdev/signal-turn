// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use signal_turn::{build_router, SignalConfig};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;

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
    let config = Arc::new(SignalConfig {
        stun_urls: args.stun_url,
        turn_urls: args.turn_url,
        turn_secret: args.turn_secret,
        turn_ttl_secs: args.turn_ttl_secs,
        web_dir: args.web_dir,
    });

    let addr = SocketAddr::new(args.bind, args.port);
    let listener = TcpListener::bind(addr).await?;
    info!("signal-turn listening on {}", addr);
    axum::serve(listener, build_router(config)).await?;
    Ok(())
}
