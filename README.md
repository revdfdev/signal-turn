<div align="center">

# signal-turn

**Single-binary Rust WebSocket WebRTC signaling server + ephemeral `coturn` TURN credential issuer.**  
*Early release (`v0.2.1`) — native PQC TLS 1.3 (`X25519MLKEM768`), built for 1-to-1 WebRTC apps.*

[![CI](https://github.com/revdfdev/signal-turn/actions/workflows/ci.yml/badge.svg)](https://github.com/revdfdev/signal-turn/actions/workflows/ci.yml)
[![Release](https://github.com/revdfdev/signal-turn/actions/workflows/release.yml/badge.svg)](https://github.com/revdfdev/signal-turn/actions/workflows/release.yml)
[![crates.io](https://img.shields.io/crates/v/signal-turn.svg)](https://crates.io/crates/signal-turn)
[![docs.rs](https://docs.rs/signal-turn/badge.svg)](https://docs.rs/signal-turn)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

[Download `.deb` / `.exe` / `.tar.gz`](https://github.com/revdfdev/signal-turn/releases/latest) · [Docker Image](https://github.com/revdfdev/signal-turn/pkgs/container/signal-turn) · [Kubernetes Manifest](k8s/stack.yaml)

</div>

---

## Why `signal-turn`?

When you build a **remote desktop**, **IoT/robot camera feed**, **P2P file share**, or **browser support tool** with WebRTC, you only need two peers to find each other and punch through NAT.

Multi-party SFUs (LiveKit / Janus / Mediasoup) are built for multi-person video calls, while DIY Node.js `ws` scripts often leave `coturn` passwords static and lack rate limiting or heartbeats.

**`signal-turn`** gives you peer registration, constant-time code pairing with brute-force lockouts, WebRTC SDP/ICE relay, and time-limited HMAC-SHA1 `coturn` credentials in one small Rust binary.

| | `signal-turn` | DIY Node `ws` | LiveKit / Mediasoup | Tailscale / WireGuard |
| :--- | :---: | :---: | :---: | :---: |
| **Built for** | **1-to-1 P2P WebRTC** | Prototypes | Multi-party SFU | Mesh VPN |
| **Viewer install** | **None (any browser)** | None | None | VPN client required |
| **Ephemeral `coturn` auth** | **Built-in (HMAC-SHA1)** | Usually static | Built-in | DERP |
| **Rate limiting & lockouts** | **Built-in** | Manual | Room JWTs | Tailnet ACLs |
| **License** | **Apache-2.0** | Varies | Apache-2.0 / ISC | Open-source / Commercial |

---

## Architecture

```mermaid
flowchart LR
  Host["Host Peer (Native / Browser)"] -- "1. register(id, code, token) over WSS" --> Sig["signal-turn (Rust)"]
  Viewer["Viewer Browser"] -- "2. join(id, code) over WSS" --> Sig
  Sig -- "3. Per-session STUN/TURN creds + SDP/ICE" --> Host
  Sig -- "3. Per-session STUN/TURN creds + SDP/ICE" --> Viewer
  Host <-- "4. Direct P2P WebRTC (DTLS/SRTP)" --> Viewer
  Host -. "5. Fallback via coturn (strict NAT)" .-> Turn["coturn (STUN/TURN)"]
  Viewer -. "5. Fallback via coturn (strict NAT)" .-> Turn
```

---

## Quick Start

### 1. Docker Compose (`signal-turn` + `coturn`)
```sh
git clone https://github.com/revdfdev/signal-turn.git && cd signal-turn
export SIGNAL_TURN_SECRET="$(openssl rand -hex 32)"
export SIGNAL_REGISTER_TOKEN="$(openssl rand -hex 16)"
export PUBLIC_HOST="turn.yourdomain.com"
export EXTERNAL_IP="YOUR_SERVER_PUBLIC_IP"
docker compose up -d
```

### 2. Kubernetes (`signal-turn` + `coturn`)
```sh
kubectl create secret generic signal-turn-secret \
  --from-literal=secret="$(openssl rand -hex 32)" \
  --from-literal=register-token="$(openssl rand -hex 16)"

# Edit EXTERNAL_IP and hostnames in k8s/stack.yaml, then:
kubectl apply -f k8s/stack.yaml
```

### 3. Native Packages & Cargo (`crates.io`)
Install via Cargo (`cargo install signal-turn`), or download prebuilt `x86_64` binaries for **Linux** (`.deb`, `.tar.gz`) and **Windows** (`.exe`, `.zip`) from [GitHub Releases](https://github.com/revdfdev/signal-turn/releases/latest) (no macOS prebuilt binaries; build from source with `cargo run --release`).

### 4. Live Browser Demo (`examples/demo`)
```sh
cargo run -- --web-dir examples/demo
# Open http://localhost:8080/host.html in one tab and follow the generated viewer URL
```

---

## WebSocket Protocol (`/ws`)

| Direction | `type` | JSON |
| :--- | :--- | :--- |
| Host → Server | `register` | `{"type":"register","peer_id":"123456789","code":"654321","token":"..."}` |
| Server → Host | `registered` | `{"type":"registered","peer_id":"123456789"}` |
| Viewer → Server | `join` | `{"type":"join","target_id":"123456789","code":"654321"}` |
| Server → Viewer | `joined` | `{"type":"joined","session_id":"...","ice_servers":[...]}` |
| Server → Host | `viewer_joined` | `{"type":"viewer_joined","session_id":"...","ice_servers":[...]}` |
| Peer ↔ Peer | `signal` | `{"type":"signal","session_id":"...","payload":{...}}` |
| Server → Peer | `viewer_left` / `peer_disconnected` | `{"type":"...","session_id":"..."}` |

Health check: `GET /healthz` → `200 ok`.

---

## Security & Hardening (`v0.2.0`)

`v0.2.0` addresses the security and reliability findings from the `v0.1.0` audit (full breakdown in [docs/v0.2-security-findings.md](docs/v0.2-security-findings.md)):

- **Brute-force & enumeration defense:** Constant-time code checks, unified `auth_failed` responses for offline/wrong-code peers, per-IP and per-target lockouts, `--min-code-len`, and opt-in `--trust-proxy`.
- **Per-session TURN auth:** Optional `--register-token` for hosts; ephemeral HMAC-SHA1 `coturn` credentials (`{expiry}:{session_id}`) issued only after `join` succeeds.
- **Backpressure & timeouts:** Slow-consumer WebSocket teardown on full outbound queues, `Ping`/`Pong` heartbeats, idle unregistered socket timeout, connection/session caps, `--allowed-origin`, and graceful `SIGTERM`/`SIGINT` shutdown.
- **Container & `coturn` hardening:** Non-root container image, `--denied-peer-ip` SSRF blocks for private/loopback/metadata ranges, and `coturn` user/total quotas.
- **Native PQC TLS 1.3 (`v0.2.1`):** Optional `--tls-cert` / `--tls-key` terminates `wss://` directly with hybrid `X25519MLKEM768` (classical fallback by default, or strict `--pqc-only`).

---

## CLI Flags & Environment Variables

| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bind` | — | `0.0.0.0` | Listen IP |
| `--port` | — | `8080` | Listen port |
| `--stun-url` | `SIGNAL_STUN_URL` | `stun:stun.l.google.com:19302` | STUN URL (repeatable) |
| `--turn-url` | `SIGNAL_TURN_URL` | — | TURN/TURNS URL (repeatable) |
| `--turn-secret` | `SIGNAL_TURN_SECRET` | — | Shared `coturn` static-auth-secret |
| `--turn-ttl-secs` | `SIGNAL_TURN_TTL_SECS` | `3600` | Ephemeral TURN credential TTL |
| `--web-dir` | `SIGNAL_WEB_DIR` | — | Optional static frontend directory |
| `--register-token` | `SIGNAL_REGISTER_TOKEN` | — | Optional shared secret required on `register` |
| `--min-code-len` | `SIGNAL_MIN_CODE_LEN` | `6` | Minimum pairing code length |
| `--trust-proxy` | `SIGNAL_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` for client IP |
| `--allowed-origin` | `SIGNAL_ALLOWED_ORIGIN` | — | Allowed `Origin` headers for `/ws` (repeatable) |
| `--max-connections` | `SIGNAL_MAX_CONNECTIONS` | `4096` | Global WebSocket connection cap |
| `--max-conns-per-ip` | `SIGNAL_MAX_CONNS_PER_IP` | `64` | Per-IP WebSocket connection cap |
| `--max-sessions-per-host` | `SIGNAL_MAX_SESSIONS_PER_HOST` | `16` | Max active sessions per host |
| `--max-sessions-per-viewer` | `SIGNAL_MAX_SESSIONS_PER_VIEWER` | `16` | Max active sessions per viewer |
| `--join-max-failures-per-target` | `SIGNAL_JOIN_MAX_FAILURES_PER_TARGET` | `5` | Failed joins/min before locking target |
| `--join-lockout-secs` | `SIGNAL_JOIN_LOCKOUT_SECS` | `60` | Lockout duration in seconds |
| `--join-max-failures-per-ip` | `SIGNAL_JOIN_MAX_FAILURES_PER_IP` | `20` | Failed joins/min before locking IP |
| `--ping-interval-secs` | `SIGNAL_PING_INTERVAL_SECS` | `20` | WebSocket Ping interval |
| `--unregistered-timeout-secs` | `SIGNAL_UNREGISTERED_TIMEOUT_SECS` | `30` | Timeout for idle unregistered sockets |
| `--tls-cert` | `SIGNAL_TLS_CERT` | — | Optional PEM certificate chain for native TLS 1.3 (`wss://`) |
| `--tls-key` | `SIGNAL_TLS_KEY` | — | Optional PEM private key for native TLS 1.3 (`wss://`) |
| `--pqc-only` | `SIGNAL_PQC_ONLY` | `false` | Require `X25519MLKEM768` (reject non-PQC TLS clients) |

---

## License & Author

Licensed under **Apache-2.0** ([LICENSE](LICENSE) · [NOTICE](NOTICE)).  
Built by **Rehan Kodekar** ([@revdfdev](https://github.com/revdfdev) · mkodekar@zoho.com).
