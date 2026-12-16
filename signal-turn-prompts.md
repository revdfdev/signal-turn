# Claude Code prompts for signal-turn

Use one prompt per session, in order. Start each session in the repo root.
After each one: review the diff, run the demo yourself, then tag a release.

---

## Prompt 1: v0.2 security and reliability

```
You are working on signal-turn, a Rust (axum + tokio) WebSocket WebRTC signaling
server that also issues coturn TURN REST credentials. Read README.md, src/lib.rs,
src/turn.rs, src/main.rs, tests/, docker-compose.yml and k8s/stack.yaml first.

Goal: make v0.2.0 safe to run on a public URL. Before writing any code, show me
a short plan and wait for my OK.

Problems found in a review of v0.1.0 (each one was reproduced):

1. The pairing code can be brute-forced. One client tried about 11k codes/sec and
   cracked a 6-digit code in 5 seconds.
   - Rate-limit join attempts per client IP and per target peer_id (for example
     5 failures per minute per target, then lock that target for a while, plus a
     per-IP limit). Make the limits configurable through flags and env vars.
   - Return the same error for "peer offline" and "wrong code", so attackers
     can't find out which IDs are online.
   - Add an optional --min-code-len (default 6).
   - Get the client IP from the socket, and trust X-Forwarded-For only when
     --trust-proxy is set.

2. Any anonymous client gets TURN credentials just by sending "register".
   - Add optional host authentication: --register-token (a shared secret the
     host sends in register). Warn loudly at startup when TURN is configured
     but no register token is set.
   - Give TURN credentials to the viewer only after a successful join, and to
     the host per session (in viewer_joined), not on register.
   - Use the session ID in the TURN username ("{expiry}:{session_id}"), so
     coturn logs can be traced back to a session.

3. Messages are dropped silently. The per-connection outbound queue is 64 and
   uses try_send. Signaling messages must never be lost without notice: if a
   peer's queue is full, close that peer's connection with a clear reason
   instead of dropping the message. Make sure error replies are never dropped.

4. There's no heartbeat. Dead connections keep their peer_id "online", so
   reconnecting fails with id_in_use. Send WebSocket pings (default every
   20 s) and close connections that miss 2 pongs. Close sockets that haven't
   registered or joined within 30 s.

5. There are no global limits. Add configurable caps for total connections,
   connections per IP, and sessions per viewer connection.

6. Every join and disconnect loops over all sessions. Index sessions by
   connection ID so these lookups don't scan the whole map.

7. Add an --allowed-origin allowlist (repeatable) for the WebSocket upgrade.
   When it's empty, allow everything, as today.

8. Add graceful shutdown on SIGTERM/SIGINT: stop accepting connections, send
   close frames, then exit.

9. Harden coturn in docker-compose.yml and k8s/stack.yaml:
   - Add --denied-peer-ip for all private, loopback, link-local and metadata
     ranges (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, ::1,
     fc00::/7, fe80::/10).
   - Add a TURN-over-TLS listener on 443 (turns:) and include it in the
     example SIGNAL_TURN_URL values.
   - Add a total quota and a per-user quota.

10. Docker: run as a non-root user, add a .dockerignore, and cache dependency
    builds.

Rules:
- Keep the existing JSON protocol backward compatible where possible. Write
  any breaking change down in CHANGELOG.md under 0.2.0.
- Add an integration test in tests/ for every item above. Include a
  brute-force test proving that the lockout triggers, and a test proving that
  an unauthenticated register gets no TURN credentials when a token is set.
- No new heavy dependencies. Ask me before adding any crate except
  tokio/tower utilities you already use.
- Run cargo fmt, cargo clippy --all-targets -D warnings and cargo test before
  you finish.
- Update the README: document every new flag, mark the project as early
  (v0.2), and remove the claims "50-container SFU", "Proprietary client" for
  Tailscale and "Production".
- Bump the version to 0.2.0. Don't create a tag or push anything.
- At the end, list what you changed, anything you didn't do, and why.
```

---

## Prompt 2: v0.3 developer experience and features

```
signal-turn v0.2 is done (security hardening). Read the repo and CHANGELOG.md
first. Goal for v0.3.0: make it easy to try and easy to build on. Show me a
plan first and wait for my OK.

1. A working demo in examples/demo/: host.html and viewer.html (plain JS, no
   build step). The host shares its screen or camera and shows its ID and
   code. The viewer enters the ID and code and sees the stream. Handle offer,
   answer and trickle ICE in both directions, plus viewer_left and
   peer_disconnected. Serve it with --web-dir examples/demo. Make sure
   it works across two different networks via TURN.

2. Automatic HTTPS: add a Caddy service to docker-compose.yml that proxies
   wss://PUBLIC_HOST/ws to signal-turn and gets certificates automatically.
   Document a one-command setup.

3. Host approval: an optional flow where the host receives join_request
   {session_id, viewer_ip_hint} and replies accept or reject before the viewer
   is connected. Controlled by a field in register; off by default.

4. Reconnect: give each session a resume token, so a viewer whose network
   changes can rejoin the same session within 30 s and do an ICE restart.

5. Observability: a GET /metrics Prometheus endpoint (active connections,
   hosts, sessions, joins ok and failed, lockouts, TURN credentials issued,
   dropped or closed-for-backpressure counts). Add JSON log output with
   --log-format json.

6. A protocol version: an optional "version" field in register and join, and
   the server's version in registered and joined. Write the full protocol in
   docs/PROTOCOL.md, including every error code.

7. Secret rotation: accept multiple TURN secrets (sign with the first;
   coturn accepts any of them during a rollover). Document the rollover steps.

8. Release: add back a macOS (aarch64 + x86_64) build and linux aarch64
   (Raspberry Pi). Build multi-arch Docker images (amd64 + arm64). Fix the
   duplicate "Full Changelog" in release notes. Make the workflow_dispatch
   tag input actually work. Prepare the crate for crates.io (cargo publish
   --dry-run must pass), but don't publish it.

9. A small load-test tool in examples/loadtest (Rust) that opens N host/viewer
   pairs and relays signals. Put the measured memory and latency numbers in
   the README instead of estimates.

Same rules as before: tests for each feature, fmt/clippy/test clean, ask
before adding crates, update the README and CHANGELOG, bump to 0.3.0, and
don't tag or push.
```

---

## Prompt 3 (separate repo): TypeScript client SDK

```
Create a new TypeScript package, signal-turn-client, for the signal-turn
WebSocket protocol (read docs/PROTOCOL.md in the signal-turn repo, which I'll
paste or link).

API sketch:
  const host = await SignalTurn.host({ url, peerId, code, registerToken })
  host.on("viewer", async (session) => { session.pc /* RTCPeerConnection */ })
  const conn = await SignalTurn.join({ url, targetId, code })
  conn.pc, conn.on("close"), conn.close()

It should handle the RTCPeerConnection setup, offer/answer, trickle ICE,
reconnect with the resume token, and typed errors. Use zero runtime
dependencies, ESM + CJS builds, full types, and vitest tests with a mocked
WebSocket. Include a README with a 10-line example. Show me a plan first.
```

---

## Tips for working with Claude Code

- **One milestone per session.** Big prompts with 10 goals get done
  half-well; if a session gets long, split prompt 1 into items 1–5 and 6–10.
- **Always ask for a plan first** (already in the prompts), and correct it
  before any code is written.
- **Make it prove things.** Ask it to reproduce a bug in a test before it
  fixes it ("write a failing test first").
- **Review the diff yourself.** Especially check the security items:
  rate limits, token checks and coturn flags.
- **Test it yourself.** Run the demo between your phone (on mobile data) and
  your laptop (on Wi-Fi). That is the real test of TURN.
