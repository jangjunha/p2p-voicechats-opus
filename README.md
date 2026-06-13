# p2p-voicechats

A lightweight, self-hostable Discord alternative for gaming with friends.
Voice, text, and **low-latency game broadcast** over peer-to-peer WebRTC, with
end-to-end encryption and a tiny server you can run on a home box.

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the design decisions and rationale.

## Status

| Component | State |
|-----------|-------|
| Media capability spike (`spike/webview-media/`) | ✅ ready to run on Windows |
| `p2pvc-crypto` — identity, sealed-box key distribution, message AEAD | ✅ built + tested |
| `p2pvc-protocol` — shared wire types (REST + signaling) | ✅ built |
| `p2pvc-server` — auth, spaces/channels/invites, ciphertext storage, signaling | ✅ built + tested |
| Desktop client (Tauri) | ⏳ next |

The server is feature-complete for v1's backend surface and never touches media.
The desktop client is the next milestone (gated on the spike result for the
media path — see ARCHITECTURE.md §2).

## Repository layout

```
crates/
  crypto/      p2pvc-crypto   — all cryptography, no I/O, unit-tested
  protocol/    p2pvc-protocol — REST DTOs + WebRTC signaling messages (serde)
  server/      p2pvc-server   — axum + bundled SQLite signaling/storage server
spike/
  webview-media/              — Windows screen + system-audio + HW-encode test
```

## Running the server

### From source

```bash
cargo run -p p2pvc-server
```

### With Docker

```bash
docker build -t p2pvc-server .
docker run -p 8080:8080 -v p2pvc-data:/data p2pvc-server
```

The binary is ~6 MB and idles at a few MB of RAM — comfortable on a Raspberry
Pi or the cheapest VPS. SQLite is bundled (no external database).

### Configuration (environment variables)

| Variable | Default | Purpose |
|----------|---------|---------|
| `P2PVC_BIND` | `0.0.0.0:8080` | Listen address |
| `P2PVC_DB` | `p2pvc.db` | SQLite file path (use a mounted volume in Docker) |
| `P2PVC_STUN_URLS` | `stun:stun.l.google.com:19302` | Comma-separated STUN (and later TURN) URLs sent to clients for ICE |
| `P2PVC_INVITE_TTL` | `604800` | Default invite lifetime, seconds |
| `RUST_LOG` | `p2pvc_server=info` | Log filter |

> v1 is **STUN-only** (see ARCHITECTURE.md §4). A last-resort TURN relay can be
> added later by extending the ICE-server config without other code changes.

Put the server behind a TLS-terminating reverse proxy (e.g. Caddy for
automatic HTTPS) for production.

## HTTP / WebSocket API (summary)

All bodies are JSON; binary fields (keys, ciphertext, nonces, signatures) are
base64. Authenticated routes need `Authorization: Bearer <token>`.

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/register` | Register username + identity public keys |
| `POST` | `/api/auth/challenge` | Get a nonce to sign |
| `POST` | `/api/auth/verify` | Return a bearer token for a valid Ed25519 signature over the nonce |
| `GET`  | `/api/users/{id}` | Public identity (key directory) |
| `POST`/`GET` | `/api/spaces` | Create / list your spaces |
| `GET`  | `/api/spaces/{id}` | Space detail: channels + members |
| `POST` | `/api/spaces/{id}/channels` | Create a channel (owner) |
| `POST` | `/api/spaces/{id}/invites` | Mint an invite (owner) |
| `POST` | `/api/invites/{code}/accept` | Join a space |
| `POST` | `/api/channels/{id}/epochs` | Publish a new epoch's sealed keys |
| `GET`  | `/api/channels/{id}/epochs/me` | Fetch my wrapped epoch keys |
| `GET`/`POST` | `/api/channels/{id}/messages` | List (catch-up) / send ciphertext |
| `GET`  | `/api/ws?token=` | WebRTC signaling + presence WebSocket |

## Development

```bash
cargo test       # crypto unit tests + server in-process integration tests
cargo clippy --workspace --all-targets
```
