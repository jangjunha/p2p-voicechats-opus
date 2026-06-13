//! p2p-voicechats signaling + storage server.
//!
//! Responsibilities (and nothing more): user directory, challenge-response
//! auth, spaces/channels/membership/invites, ciphertext message storage, sealed
//! epoch-key distribution, and WebRTC signaling. Media never touches this
//! server — it flows peer-to-peer (see ARCHITECTURE.md).

mod api;
mod auth;
mod db;
mod error;
mod state;
mod util;
mod ws;

use axum::routing::{get, post};
use axum::Router;
use state::{AppState, Config, Hub};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "p2pvc_server=info,tower_http=warn".into()),
        )
        .init();

    let config = Config::from_env();
    let db = match db::open(&config.db_path) {
        Ok(p) => p,
        Err(_) => {
            tracing::error!("failed to open database at {}", config.db_path);
            std::process::exit(1);
        }
    };
    let state = AppState {
        db,
        config: Arc::new(config.clone()),
        hub: Arc::new(Hub::default()),
    };

    let app = router(state);

    let listener = match tokio::net::TcpListener::bind(&config.bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("failed to bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };
    tracing::info!("p2pvc-server listening on {}", config.bind);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        // auth
        .route("/api/register", post(auth::register))
        .route("/api/auth/challenge", post(auth::challenge))
        .route("/api/auth/verify", post(auth::verify))
        // directory
        .route("/api/users/{id}", get(api::get_user))
        // spaces
        .route("/api/spaces", post(api::create_space).get(api::list_spaces))
        .route("/api/spaces/{id}", get(api::get_space))
        .route("/api/spaces/{id}/channels", post(api::create_channel))
        .route("/api/spaces/{id}/invites", post(api::create_invite))
        // invites
        .route("/api/invites/{code}/accept", post(api::accept_invite))
        // channels: epoch keys & messages
        .route("/api/channels/{id}/epochs", post(api::publish_epoch))
        .route("/api/channels/{id}/epochs/me", get(api::my_epoch_keys))
        .route(
            "/api/channels/{id}/messages",
            get(api::list_messages).post(api::send_message),
        )
        // signaling
        .route("/api/ws", get(ws::ws_handler))
        .layer(TraceLayer::new_for_http())
        // The desktop client is a separate origin (Tauri webview), so allow CORS.
        .layer(CorsLayer::very_permissive())
        .with_state(state)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use p2pvc_crypto::Identity;
    use p2pvc_protocol::IceServer;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    fn test_state() -> (AppState, String) {
        let path = std::env::temp_dir()
            .join(format!("p2pvc-test-{}.db", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .to_string();
        let db = db::open(&path).unwrap();
        let config = Config {
            bind: "127.0.0.1:0".into(),
            db_path: path.clone(),
            default_invite_ttl_secs: 3600,
            ice_servers: vec![IceServer {
                urls: vec!["stun:example:3478".into()],
                username: None,
                credential: None,
            }],
        };
        let state = AppState {
            db,
            config: Arc::new(config),
            hub: Arc::new(Hub::default()),
        };
        (state, path)
    }

    async fn call(
        app: &Router,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }

    /// Register + challenge-response login, returning (user_id, token).
    async fn onboard(app: &Router, id: &Identity, username: &str) -> (String, String) {
        let pubid = id.public();
        let (st, reg) = call(
            app,
            Method::POST,
            "/api/register",
            None,
            Some(json!({
                "username": username,
                "ed25519": pubid.ed25519_b64(),
                "x25519": pubid.x25519_b64(),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "register: {reg:?}");
        let user_id = reg["user_id"].as_str().unwrap().to_string();

        let (st, ch) = call(
            app,
            Method::POST,
            "/api/auth/challenge",
            None,
            Some(json!({ "user_id": user_id })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "challenge: {ch:?}");
        let nonce = ch["nonce"].as_str().unwrap().to_string();
        let sig = id.sign(nonce.as_bytes());

        let (st, tok) = call(
            app,
            Method::POST,
            "/api/auth/verify",
            None,
            Some(json!({
                "user_id": user_id,
                "nonce": nonce,
                "signature": B64.encode(sig),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "verify: {tok:?}");
        (user_id, tok["token"].as_str().unwrap().to_string())
    }

    #[tokio::test]
    async fn full_flow_register_space_invite_message() {
        let (state, _path) = test_state();
        let app = router(state);

        // Owner onboards and creates a space + channel.
        let owner = Identity::generate();
        let (_owner_id, owner_tok) = onboard(&app, &owner, "owner").await;

        let (st, space) = call(
            &app,
            Method::POST,
            "/api/spaces",
            Some(&owner_tok),
            Some(json!({ "name": "Squad" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create space: {space:?}");
        let space_id = space["id"].as_str().unwrap().to_string();
        assert_eq!(space["membership_version"], 1);

        let (st, channel) = call(
            &app,
            Method::POST,
            &format!("/api/spaces/{space_id}/channels"),
            Some(&owner_tok),
            Some(json!({ "name": "general" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create channel: {channel:?}");
        let channel_id = channel["id"].as_str().unwrap().to_string();

        // A non-owner cannot create channels.
        let intruder = Identity::generate();
        let (_iid, intruder_tok) = onboard(&app, &intruder, "intruder").await;
        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/spaces/{space_id}/channels"),
            Some(&intruder_tok),
            Some(json!({ "name": "nope" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Owner mints an invite; a friend accepts it and joins.
        let (st, invite) = call(
            &app,
            Method::POST,
            &format!("/api/spaces/{space_id}/invites"),
            Some(&owner_tok),
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "invite: {invite:?}");
        let code = invite["code"].as_str().unwrap().to_string();

        let friend = Identity::generate();
        let (friend_id, friend_tok) = onboard(&app, &friend, "friend").await;
        let (st, joined) = call(
            &app,
            Method::POST,
            &format!("/api/invites/{code}/accept"),
            Some(&friend_tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "accept: {joined:?}");
        // Membership bumped, which signals clients to rotate the epoch.
        assert_eq!(joined["membership_version"], 2);

        // Space detail lists both members.
        let (st, detail) = call(
            &app,
            Method::GET,
            &format!("/api/spaces/{space_id}"),
            Some(&friend_tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(detail["members"].as_array().unwrap().len(), 2);

        // Owner publishes epoch 1 keys sealed to both members.
        let owner_x = owner.public().x25519;
        let friend_x = friend.public().x25519;
        let key = p2pvc_crypto::ChannelKey::generate();
        let wrap_owner = B64.encode(p2pvc_crypto::seal(&owner_x, key.as_bytes()));
        let wrap_friend = B64.encode(p2pvc_crypto::seal(&friend_x, key.as_bytes()));
        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/channels/{channel_id}/epochs"),
            Some(&owner_tok),
            Some(json!({
                "epoch": 1,
                "membership_version": 2,
                "keys": [
                    { "recipient_id": _owner_id, "wrapped_key": wrap_owner },
                    { "recipient_id": friend_id, "wrapped_key": wrap_friend },
                ]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Friend fetches their wrapped key, unwraps, and it matches.
        let (st, mykeys) = call(
            &app,
            Method::GET,
            &format!("/api/channels/{channel_id}/epochs/me"),
            Some(&friend_tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let blob = B64
            .decode(mykeys[0]["wrapped_key"].as_str().unwrap())
            .unwrap();
        let unwrapped = p2pvc_crypto::unseal(&friend, &blob).unwrap();
        assert_eq!(&unwrapped[..], key.as_bytes());

        // Owner sends an encrypted message; friend lists and decrypts it.
        let sealed = key.encrypt(&channel_id, 1, b"first blood");
        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/channels/{channel_id}/messages"),
            Some(&owner_tok),
            Some(json!({
                "epoch": 1,
                "nonce": B64.encode(sealed.nonce),
                "ciphertext": B64.encode(&sealed.ciphertext),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, msgs) = call(
            &app,
            Method::GET,
            &format!("/api/channels/{channel_id}/messages"),
            Some(&friend_tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let arr = msgs.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let nonce: [u8; 24] = B64
            .decode(arr[0]["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let ct = B64.decode(arr[0]["ciphertext"].as_str().unwrap()).unwrap();
        let member_key = p2pvc_crypto::ChannelKey::from_bytes(unwrapped.try_into().unwrap());
        let plain = member_key.decrypt(&channel_id, 1, &nonce, &ct).unwrap();
        assert_eq!(plain, b"first blood");
    }

    #[tokio::test]
    async fn unauthorized_without_token() {
        let (state, _path) = test_state();
        let app = router(state);
        let (st, _) = call(&app, Method::GET, "/api/spaces", None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
}
