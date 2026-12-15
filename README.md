<div align="center">

# signal-turn

**1 binary. ~5 MB RAM. Zero SFU bloat. Zero VPN.**  
**Production WebRTC signaling + ephemeral `coturn` TURN auth, self-hosted in 30 seconds.**

[![CI](https://github.com/revdfdev/signal-turn/actions/workflows/ci.yml/badge.svg)](https://github.com/revdfdev/signal-turn/actions/workflows/ci.yml)
[![Release](https://github.com/revdfdev/signal-turn/actions/workflows/release.yml/badge.svg)](https://github.com/revdfdev/signal-turn/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

[Download `.deb` / `.exe` / `.tar.gz`](https://github.com/revdfdev/signal-turn/releases/latest) · [Docker Image](https://github.com/revdfdev/signal-turn/pkgs/container/signal-turn) · [Kubernetes Manifest](k8s/stack.yaml)

</div>

---

## The Problem

You are building a **remote desktop**, **IoT/robot camera feed**, **P2P file share**, or **browser support tool** with WebRTC. You only need two peers to find each other and punch through NAT.

Instead, you get forced into two bad options:
1. **Deploy a 50-container SFU** (LiveKit / Janus / Mediasoup) built for 100-person video calls, or
2. **Pay per-GB cloud TURN bills** or hack together an insecure Node.js `ws` script with a hardcoded `coturn` password.

**`signal-turn` is the missing 400-line Rust binary.**  
It handles peer registration, constant-time code pairing, WebRTC SDP/ICE relay, and time-limited HMAC-SHA1 `coturn` credentials—so peers connect **direct P2P first** and fall back to **your own `coturn` relay** behind strict firewalls.

---

## Why Teams Pick `signal-turn`

| | `signal-turn` | DIY Node `ws` | LiveKit / Mediasoup | Tailscale / WireGuard |
| :--- | :---: | :---: | :---: | :---: |
| **Built for** | **1-to-1 P2P WebRTC** | Prototypes | Multi-party SFU | Mesh VPN |
| **Viewer install** | **None (any browser)** | None | None | VPN client required |
| **Ephemeral `coturn` auth** | **Built-in (HMAC-SHA1)** | Usually static | Built-in | DERP |
| **Timing-safe code check** | **Built-in** | Rarely | Room JWTs | Tailnet ACLs |
| **Idle RAM** | **~5 MB** | ~80–150 MB | ~250 MB–2 GB+ | Daemon per device |
| **Install** | **`.deb` / `.exe` / Docker / k8s** | `node` + `npm` | Multi-service helm | OS package + login |
| **License** | **Apache-2.0** | Varies | Apache-2.0 / ISC | Proprietary client |

---

## Architecture

```mermaid
flowchart LR
  Host["Host Peer (Native / Browser)"] -- "1. register(id, code) over WSS" --> Sig["signal-turn (Rust)"]
  Viewer["Viewer Browser"] -- "2. join(id, code) over WSS" --> Sig
  Sig -- "3. Short-lived STUN/TURN creds + SDP/ICE" --> Host
  Sig -- "3. Short-lived STUN/TURN creds + SDP/ICE" --> Viewer
  Host <-- "4. Direct P2P WebRTC (DTLS/SRTP)" --> Viewer
  Host -. "5. Fallback via coturn (strict NAT)" .-> Turn["coturn (STUN/TURN)"]
  Viewer -. "5. Fallback via coturn (strict NAT)" .-> Turn
```

---

## Deploy in 30 Seconds

### 1. Docker Compose (Full `signal-turn` + `coturn` Stack)
```sh
git clone https://github.com/revdfdev/signal-turn.git && cd signal-turn
export SIGNAL_TURN_SECRET="$(openssl rand -hex 32)"
export PUBLIC_HOST="turn.yourdomain.com"
export EXTERNAL_IP="YOUR_SERVER_PUBLIC_IP"
docker compose up -d
```

### 2. Docker (Signaling Container Only)
```sh
docker run -d --name signal-turn -p 8080:8080 \
  -e SIGNAL_STUN_URL=stun:stun.yourdomain.com:3478 \
  -e SIGNAL_TURN_URL=turn:turn.yourdomain.com:3478?transport=udp \
  -e SIGNAL_TURN_SECRET="your-32-byte-secret" \
  ghcr.io/revdfdev/signal-turn:latest
```

### 3. Kubernetes (`signal-turn` + `coturn`)
```sh
kubectl create secret generic signal-turn-secret \
  --from-literal=secret="$(openssl rand -hex 32)"

# Edit EXTERNAL_IP and hostnames in k8s/stack.yaml, then:
kubectl apply -f k8s/stack.yaml
```

### 4. Native Packages (`.deb`, `.exe`, `.tar.gz`)
Grab the latest artifact from [GitHub Releases](https://github.com/revdfdev/signal-turn/releases/latest):

- **Ubuntu / Debian (`.deb`):**
  ```sh
  sudo dpkg -i signal-turn_*_amd64.deb
  signal-turn --bind 0.0.0.0 --port 8080
  ```
- **Windows (`.exe`):**
  ```powershell
  .\signal-turn-v0.1.0-x86_64-pc-windows-msvc.exe --bind 0.0.0.0 --port 8080
  ```
- **Linux / macOS (`.tar.gz`):**
  ```sh
  tar -xzf signal-turn-*.tar.gz
  ./signal-turn --bind 0.0.0.0 --port 8080
  ```

---

## Drop-In Browser Example (20 Lines)

Connect any browser `RTCPeerConnection` to `wss://your-domain/ws`:

```js
const ws = new WebSocket("wss://your-domain/ws");
ws.onopen = () => ws.send(JSON.stringify({ type: "join", target_id: "123456789", code: "654321" }));

ws.onmessage = async ({ data }) => {
  const msg = JSON.parse(data);
  if (msg.type === "joined") {
    const pc = new RTCPeerConnection({ iceServers: msg.ice_servers });
    pc.onicecandidate = (e) => e.candidate && ws.send(JSON.stringify({
      type: "signal", session_id: msg.session_id, payload: { type: "candidate", candidate: e.candidate }
    }));
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    ws.send(JSON.stringify({
      type: "signal", session_id: msg.session_id, payload: { type: "sdp", sdp: pc.localDescription }
    }));
  }
};
```

Pass `--web-dir ./public` to serve your static frontend directly from `signal-turn` on `/`.

---

## WebSocket Protocol (`/ws`) & Configuration

| Direction | `type` | JSON |
| :--- | :--- | :--- |
| Host → Server | `register` | `{"type":"register","peer_id":"123456789","code":"654321"}` |
| Server → Host | `registered` | `{"type":"registered","peer_id":"123456789","ice_servers":[...]}` |
| Viewer → Server | `join` | `{"type":"join","target_id":"123456789","code":"654321"}` |
| Server → Viewer | `joined` | `{"type":"joined","session_id":"...","ice_servers":[...]}` |
| Server → Host | `viewer_joined` | `{"type":"viewer_joined","session_id":"..."}` |
| Peer ↔ Peer | `signal` | `{"type":"signal","session_id":"...","payload":{...}}` |
| Server → Peer | `viewer_left` / `peer_disconnected` | `{"type":"...","session_id":"..."}` |

**Flags / Env Vars:** `--bind` (`0.0.0.0`), `--port` (`8080`), `--stun-url` (`SIGNAL_STUN_URL`), `--turn-url` (`SIGNAL_TURN_URL`), `--turn-secret` (`SIGNAL_TURN_SECRET`), `--turn-ttl-secs` (`SIGNAL_TURN_TTL_SECS`, default `3600`), `--web-dir` (`SIGNAL_WEB_DIR`). Health check: `GET /healthz` → `200 ok`.

---

## License & Author

Licensed under **Apache-2.0** ([LICENSE](LICENSE) · [NOTICE](NOTICE)). Free for commercial, proprietary, and open-source products.

Built by **Rehan Kodekar** ([@revdfdev](https://github.com/revdfdev) · mkodekar@zoho.com).
