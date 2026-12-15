# signal-turn

**A single-binary Rust WebSocket signaling server + ephemeral `coturn` TURN credential issuer for 1-to-1 WebRTC.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Stop deploying 50-container SFUs or paying per-minute cloud TURN bills just to connect two peers.**  
> `signal-turn` gives any browser or native WebRTC app peer discovery, constant-time code pairing, NAT traversal, and time-limited `coturn` credentials in one tiny binary.

---

## Why `signal-turn`?

When you build a **remote desktop**, **IoT/robot camera stream**, **P2P file transfer**, or **browser support tool**, you don't need a multi-party SFU (LiveKit / Janus / Mediasoup) — and you definitely shouldn't ship a 30-line Node.js WebSocket script with hardcoded TURN passwords.

| | `signal-turn` | DIY Node `ws` script | LiveKit / Mediasoup | Tailscale / VPN |
| :--- | :---: | :---: | :---: | :---: |
| **Target use case** | **1-to-1 P2P WebRTC** | Prototypes only | Multi-party SFU calls | Private mesh VPN |
| **Zero client VPN install** | **Yes (any browser)** | Yes | Yes | No (VPN required on both) |
| **Ephemeral TURN auth (HMAC-SHA1)** | **Built-in** | Manual / static secret | Built-in | DERP |
| **Constant-time code pairing** | **Built-in** | Usually missing | Room tokens | Tailnet ACLs |
| **Memory footprint** | **~5 MB** | ~60–150 MB | ~200 MB–2 GB+ | Daemon on every peer |
| **License** | **Apache-2.0** | Varies | Apache-2.0 / ISC | Proprietary client |

---

## How It Works

```mermaid
flowchart LR
  Host["Host Peer (Browser / Native)"] -- "1. register(id, code) via WSS" --> Sig["signal-turn (Rust)"]
  Viewer["Viewer Browser"] -- "2. join(id, code) via WSS" --> Sig
  Sig -- "3. Short-lived STUN/TURN creds + SDP/ICE" --> Host
  Sig -- "3. Short-lived STUN/TURN creds + SDP/ICE" --> Viewer
  Host <-- "4. Direct P2P WebRTC (DTLS/SRTP)" --> Viewer
  Host -. "5. Fallback via coturn (strict NAT)" .-> Turn["coturn (STUN/TURN)"]
  Viewer -. "5. Fallback via coturn (strict NAT)" .-> Turn
```

1. **Direct P2P first:** Standard STUN discovers public addresses so peers stream directly with zero relay bandwidth.
2. **Automatic TURN fallback:** Behind symmetric NATs or corporate firewalls, `signal-turn` mints short-lived HMAC-SHA1 `coturn` REST credentials (`expiry:peer`) so connections still succeed without exposing a static password.
3. **End-to-end encrypted:** WebRTC enforces DTLS 1.2 + SRTP between peers—neither `signal-turn` nor `coturn` can decrypt media or DataChannels.

---

## 60-Second Quick Start

### Option 1: Prebuilt Binaries (`.deb`, `.exe`, `.tar.gz`)
Download the latest release from [GitHub Releases](https://github.com/revdfdev/signal-turn/releases/latest):

- **Debian / Ubuntu (`.deb`):**
  ```sh
  sudo dpkg -i signal-turn_*_amd64.deb
  signal-turn --bind 0.0.0.0 --port 8080
  ```
- **Windows (`.exe`):**
  Download `signal-turn-v*-x86_64-pc-windows-msvc.exe` (or `.zip`) and run:
  ```powershell
  .\signal-turn.exe --bind 0.0.0.0 --port 8080
  ```
- **Linux / macOS (`.tar.gz`):**
  ```sh
  tar -xzf signal-turn-*.tar.gz
  ./signal-turn --bind 0.0.0.0 --port 8080
  ```

### Option 2: Docker & Docker Compose (`signal-turn` + `coturn`)
Run the complete signaling + `coturn` stack with one command using [docker-compose.yml](docker-compose.yml):
```sh
export SIGNAL_TURN_SECRET="$(openssl rand -hex 32)"
export PUBLIC_HOST="turn.example.com"
export EXTERNAL_IP="YOUR_PUBLIC_IP"
docker compose up -d
```

Or run the published container directly:
```sh
docker run -p 8080:8080 \
  -e SIGNAL_STUN_URL=stun:stun.example.com:3478 \
  -e SIGNAL_TURN_URL=turn:turn.example.com:3478?transport=udp \
  -e SIGNAL_TURN_SECRET="replace-with-32-byte-secret" \
  ghcr.io/revdfdev/signal-turn:latest
```

### Option 3: Kubernetes (`signal-turn` + `coturn`)
1. Create your TURN shared secret:
   ```sh
   kubectl create secret generic signal-turn-secret \
     --from-literal=secret="$(openssl rand -hex 32)"
   ```
2. Update `EXTERNAL_IP` and hostnames in [k8s/stack.yaml](k8s/stack.yaml), then apply:
   ```sh
   kubectl apply -f k8s/stack.yaml
   ```

### Option 4: Build from Source
```sh
cargo run --release -- \
  --bind 0.0.0.0 \
  --port 8080 \
  --stun-url stun:stun.example.com:3478 \
  --turn-url turn:turn.example.com:3478?transport=udp \
  --turn-secret "replace-with-32-byte-secret"
```

Optional: pass `--web-dir ./public` to serve your static WebRTC HTML/JS client from the same binary on `/`.

---

## WebSocket Protocol (`/ws`)

All messages are JSON over WebSocket text frames (max 64 KiB).

| Direction | `type` | Payload |
| :--- | :--- | :--- |
| Host → Server | `register` | `{"type":"register","peer_id":"123456789","code":"654321"}` |
| Server → Host | `registered` | `{"type":"registered","peer_id":"123456789","ice_servers":[...]}` |
| Viewer → Server | `join` | `{"type":"join","target_id":"123456789","code":"654321"}` |
| Server → Viewer | `joined` | `{"type":"joined","session_id":"...","ice_servers":[...]}` |
| Server → Host | `viewer_joined` | `{"type":"viewer_joined","session_id":"..."}` |
| Peer ↔ Peer | `signal` | `{"type":"signal","session_id":"...","payload":{...}}` |
| Server → Peer | `viewer_left` / `peer_disconnected` | `{"type":"...","session_id":"..."}` |

Health check: `GET /healthz` → `200 ok`.

---

## Security Defaults
- **Constant-time code verification** (`subtle::ConstantTimeEq`) to prevent timing leaks.
- **Ephemeral `coturn` credentials** (HMAC-SHA1 with configurable TTL, default 3600s).
- **Bounded queues & limits:** 64 KiB max WebSocket frame, 64-message per-connection outbound queue, max 16 concurrent sessions per host, and immediate cleanup on disconnect.

---

## License & Author

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).  
Free for commercial, proprietary, and open-source use.

Built by **Rehan Kodekar** ([`revdfdev`](https://github.com/revdfdev) · mkodekar@zoho.com).
