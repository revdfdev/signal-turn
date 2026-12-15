// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use crate::{IceServer, SignalConfig};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// Build ICE server list for WebRTC peers, including ephemeral coturn REST credentials
/// when `turn_urls` and `turn_secret` are configured.
pub fn build_ice_servers(config: &SignalConfig, now_unix: u64) -> Vec<IceServer> {
    let mut servers = Vec::new();
    if !config.stun_urls.is_empty() {
        servers.push(IceServer {
            urls: config.stun_urls.clone(),
            username: None,
            credential: None,
        });
    }
    if !config.turn_urls.is_empty() {
        if let Some(secret) = config.turn_secret.as_deref().filter(|s| !s.is_empty()) {
            let expiry = now_unix.saturating_add(config.turn_ttl_secs);
            let username = format!("{expiry}:peer");
            if let Ok(mut mac) = HmacSha1::new_from_slice(secret.as_bytes()) {
                mac.update(username.as_bytes());
                let credential = BASE64.encode(mac.finalize().into_bytes());
                servers.push(IceServer {
                    urls: config.turn_urls.clone(),
                    username: Some(username),
                    credential: Some(credential),
                });
            }
        }
    }
    servers
}
