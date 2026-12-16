# Changelog

## 0.2.1 (2026-12-16)

### Security & TLS
- Added native TLS 1.3 (`wss://` / `https://`) support via `rustls` + `rustls-post-quantum`, preferring hybrid post-quantum `X25519MLKEM768` with classical fallback by default.
- Added `--tls-cert` (`SIGNAL_TLS_CERT`), `--tls-key` (`SIGNAL_TLS_KEY`), and `--pqc-only` (`SIGNAL_PQC_ONLY`) flags to enforce strict `X25519MLKEM768` when needed.
- Installed `cmake` in the Docker builder stage for `aws-lc-sys`.

## 0.2.0 (2026-12-16)

### Breaking Changes
- `ServerMsg::Registered` no longer includes `ice_servers`; TURN credentials are now issued per session in `ServerMsg::ViewerJoined` and `ServerMsg::Joined`.
- `ServerMsg::Error` on `join` now returns `"auth_failed"` for both offline peers and wrong codes (instead of `"peer_offline"` / `"invalid_code"`).
- `turn::build_ice_servers` replaced by `turn::build_ice_servers_for_session` using `{expiry}:{session_id}` as the TURN username.

### Security & Reliability
- Added per-target and per-IP `join` rate limiting and lockout (`--join-max-failures-per-target`, `--join-lockout-secs`, `--join-max-failures-per-ip`), `--min-code-len`, and `--trust-proxy`.
- Added optional `--register-token` host authentication (with startup warning if TURN is enabled without it).
- Closed slow/full outbound queues instead of silently dropping `Signal` messages; ensured `Error` replies are awaited before closing.
- Added WebSocket Ping/Pong heartbeat (`--ping-interval-secs`, closes after 2 missed pongs) and idle unregistered socket timeout (`--unregistered-timeout-secs`).
- Added global, per-IP, and per-viewer connection/session caps and an O(1) `conn_id -> sessions` index.
- Added `--allowed-origin` allowlist for WebSocket upgrades and graceful shutdown on `SIGTERM`/`SIGINT`.
- Hardened `coturn` in `docker-compose.yml` and `k8s/stack.yaml` with `--denied-peer-ip`, `turns:` on port 443, and quotas; updated `Dockerfile` to run as non-root with cached dependencies.
