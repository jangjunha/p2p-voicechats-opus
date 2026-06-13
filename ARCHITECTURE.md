# Architecture & Decision Record

A lightweight, self-hostable Discord alternative for gaming with friends.
Small group (handful of friends in Seoul), Windows-first, gaming-focused.

This document records the locked design decisions and the reasoning behind
them. It is the agreed contract for what we build. Anything not listed here is
out of scope (see "Non-goals") — propose before adding.

## Priorities (tie-breakers, in order)

1. **Low-latency, high-quality screen share (game broadcast).** The point of the product.
2. **Lightweight client.** Must not feel heavy.
3. **Cheap, simple self-hosting.** Low RAM/CPU; simple ops.
4. **Privacy.** E2E media; chat unreadable to a non-member operator.

---

## Locked decisions

### 1. Language / runtime — **Rust everywhere**

- **Server:** Rust + `axum` + SQLite. The server does *only* signaling
  (WebSocket), ciphertext message storage, space/channel/membership/invite
  metadata, and public-key directory. It **never touches media.** A single
  static binary with tens-of-MB RAM serves priority #3 (cheap self-host).
- **Client:** Rust core via **Tauri v2**, UI in web tech (SolidJS or Svelte —
  small bundle, not React). Satisfies "avoid Electron" and "prefer Rust/TS."

### 2. Client architecture — **Tauri v2 + WebView2, media via the webview's native WebRTC**

- WebView2 is system-provided on Windows → small installers, no bundled
  Chromium (priority #2).
- We **do not use `webrtc-rs`** for media: it has the documented
  RTP-timestamp/telemetry trap, and lacks mature hardware encoding and
  congestion control. We ride the `libwebrtc` *already inside WebView2*, which
  gives real `getStats()`, automatic hardware encoders, and Google Congestion
  Control (adaptive bitrate) for free.
- **Open fork (gated on the media spike):** if WebView2's `getDisplayMedia`
  system-audio / hardware-encode quality is insufficient on real hardware, fall
  back to **native libwebrtc** in the Rust core fed by **Windows.Graphics.Capture
  (video) + WASAPI loopback (system audio)**. See `spike/webview-media/`.

### 3. Real-time media stack — **WebRTC, full P2P mesh**

- **Mesh, no SFU.** Media flows peer-to-peer only (hard requirement).
- **Media E2E is free:** in a mesh, DTLS-SRTP encrypts media end-to-end between
  the two peers. No SFrame/insertable-streams needed. (A future TURN relay would
  only ever see SRTP ciphertext.)
- **Sender controls** map to standard APIs:
  - max bitrate → `RTCRtpSender.setParameters()` `encodings[].maxBitrate`
  - resolution → `scaleResolutionDownBy` (and capture constraints)
  - frame rate → `encodings[].maxFramerate`
  - codec → `RTCRtpTransceiver.setCodecPreferences()`
  - CPU-vs-quality → `degradationPreference`
- **Hardware encoding:** Chromium auto-selects HW encoders (NVENC/AMF/QSV) for
  the chosen codec. Verified via `getStats()` `encoderImplementation` /
  `powerEfficientEncoder`.
- **Fan-out discipline:** to broadcast to N viewers without N hardware-encode
  sessions (consumer NVENC session limits), share **one identical encoding
  config** across all viewer PeerConnections → single encode, N transmissions.
  Sender budgets **total upload** (e.g. 20 Mbps × 4 = 80 Mbps; fine on Seoul
  symmetric fiber). The UI surfaces total upload so the broadcaster can choose.
- **System/game audio:** `getDisplayMedia({ video, audio: true, systemAudio:
  "include" })` on full-screen capture (full-screen is sufficient per brief).
  Mic is a separate `getUserMedia` track → trivial mic/system toggle.
- **Telemetry (no `webrtc-rs` trap):** `getStats()` → RTT, jitter-buffer delay,
  bitrate, framerate, freeze count, quality-limitation reason.

### 4. Connectivity — **STUN-only for v1**

- Pure P2P. The signaling server hands clients STUN server(s); ICE connects
  peers directly. No media on the server.
- **Known tradeoff (accepted):** some peers behind symmetric NAT / Korean CGNAT
  may fail to connect directly and therefore can't join calls in v1.
- **Forward-compatibility:** the ICE config and the server's credential-minting
  surface are kept clean so a **last-resort TURN (coturn)** can be added later
  *without rework* — short-lived HMAC credentials, `relay` candidates only used
  when direct fails. Documented as the planned fallback if CGNAT bites.

### 5. Encryption design

- **Calls:** DTLS-SRTP, end-to-end between peers (free with mesh, see #3).
- **Chat: per-channel sealed-key scheme with key epochs (not MLS).**
  - **Identity:** each user has a long-term keypair — Ed25519 (sign) + X25519
    (encrypt). Generated client-side; private key stored in the OS keystore;
    public key published to the server's directory.
  - **Channel content key:** each channel has a symmetric key per **epoch**.
    Messages are AEAD-encrypted (XChaCha20-Poly1305) and tagged with the epoch
    id. The server stores **only ciphertext**.
  - **Key distribution:** the current epoch key is sealed (X25519 sealed box) to
    each member's public key and stored as per-member wrapped key blobs on the
    server.
  - **Offline catch-up:** a returning user pulls ciphertext + their wrapped epoch
    keys, unwraps with their private key, decrypts. Works trivially because keys
    persist.
  - **Membership change rotates the epoch.**
  - **New-member history = from join forward:** on join, rotate to a new epoch;
    the new member is given keys only for epochs from their join onward. Past
    epochs are simply never wrapped to them.
  - **Security properties we provide:** confidentiality against a passive /
    honest-but-curious **non-member operator** and anyone without keys (the
    requirement). **What we do NOT provide:** defense against an *active*
    operator substituting public keys (MITM) — mitigated by optional out-of-band
    key-fingerprint verification (friends are physically close). No forward
    secrecy for stored history (by design — members must read history forever).

### 6. Deployment packaging

- **Server:** single Rust binary + SQLite. Shipped as a multi-arch Docker image
  *and* a static binary. Config via TOML/env. TLS via Caddy reverse proxy
  (auto-HTTPS) or built-in. Runs on a Raspberry Pi or cheapest VPS.
- **Client:** Tauri-built **signed Windows installer** (`.msi` / NSIS),
  auto-update via Tauri updater pulling from GitHub Releases. macOS `.dmg`
  later (needs the native-capture path — WKWebView lacks `getDisplayMedia`).

---

## Feature scope (build exactly these)

- **Spaces & channels.** A space = a group of friends. Channels are untyped:
  every channel supports both text chat and a live voice/video/screen-share call.
  Text always available; joining the call is an explicit action. Minimal roles:
  owner creates channels and invites.
- **Text chat.** Encrypted per channel, persisted as ciphertext for offline
  catch-up.
- **Voice calls.** Join a channel's call, talk via mic.
- **Screen share / broadcast.** The headline feature. Sender controls (codec /
  max bitrate / resolution / fps), prefer hardware encoding, capture system/game
  audio, monitor (full-screen) capture. Supports 2–5 concurrent viewers.

## Non-goals (v1) — do not build without asking

DMs, reactions, file/image uploads, threads, message search, read receipts,
elaborate roles/permissions, moderation tooling, mobile app, screen-share
recording. The data model must not *preclude* DMs / reactions / uploads later,
but we do not implement them now.

---

## Build order (proposed)

1. **Media spike (current).** Validate WebView2/Chromium system-audio capture +
   hardware encoding + telemetry on real Windows hardware. Resolves the #2/#3
   open fork. → `spike/webview-media/`
2. Server skeleton: axum, SQLite schema, WebSocket signaling, auth, public-key
   directory, invite flow. (Independent of the spike — can parallelize.)
3. Client shell: Tauri v2 + UI framework, space/channel navigation.
4. Chat: sealed-key crypto, send/receive, persistence, offline catch-up.
5. Calls: mesh WebRTC signaling, voice.
6. Screen share: capture + sender controls + telemetry UI.
7. Packaging: Docker server image, signed Windows installer, auto-update.
