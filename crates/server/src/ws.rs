use crate::db::Pool;
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use p2pvc_protocol::{ClientSignal, ServerSignal};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    token: String,
}

/// `GET /api/ws?token=...` — upgrades to the signaling WebSocket.
pub async fn ws_handler(
    State(state): State<AppState>,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let user = match authenticate(&state.db, q.token).await {
        Some(u) => u,
        None => {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        }
    };
    ws.on_upgrade(move |socket| handle_socket(state, user, socket))
}

async fn authenticate(pool: &Pool, token: String) -> Option<Uuid> {
    let pool = pool.clone();
    let id = tokio::task::spawn_blocking(move || -> Option<String> {
        let conn = pool.get().ok()?;
        conn.query_row(
            "SELECT user_id FROM sessions WHERE token = ?1",
            [&token],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
    })
    .await
    .ok()??;
    Uuid::parse_str(&id).ok()
}

/// Confirm `user` may join `channel`'s call (must be a member of its space).
async fn can_join(pool: &Pool, user: Uuid, channel: Uuid) -> bool {
    let pool = pool.clone();
    tokio::task::spawn_blocking(move || -> bool {
        let Ok(conn) = pool.get() else { return false };
        conn.query_row(
            "SELECT 1 FROM channels c JOIN space_members m ON m.space_id = c.space_id
             WHERE c.id = ?1 AND m.user_id = ?2",
            rusqlite::params![channel.to_string(), user.to_string()],
            |_| Ok(()),
        )
        .optional()
        .map(|o| o.is_some())
        .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

async fn handle_socket(state: AppState, user: Uuid, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<ServerSignal>();
    state.hub.connect(user, tx.clone());

    // Tell the client which ICE servers to use up front.
    let _ = tx.send(ServerSignal::IceServers {
        urls: state.config.ice_servers.clone(),
    });

    // Outbound pump: serialize server signals to the socket.
    let mut send_task = tokio::spawn(async move {
        while let Some(signal) = rx.recv().await {
            let Ok(text) = serde_json::to_string(&signal) else {
                continue;
            };
            if sink.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
    });

    // Inbound loop: handle client signals.
    let recv_state = state.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                Message::Text(text) => {
                    let signal: ClientSignal = match serde_json::from_str(text.as_str()) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = tx.send(ServerSignal::Error {
                                message: "malformed signal".into(),
                            });
                            continue;
                        }
                    };
                    handle_signal(&recv_state, user, signal, &tx).await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    // When either task ends, tear the connection down.
    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
    state.hub.disconnect(user);
}

async fn handle_signal(
    state: &AppState,
    user: Uuid,
    signal: ClientSignal,
    tx: &mpsc::UnboundedSender<ServerSignal>,
) {
    match signal {
        ClientSignal::Join { channel_id } => {
            if !can_join(&state.db, user, channel_id).await {
                let _ = tx.send(ServerSignal::Error {
                    message: "not a member of this channel".into(),
                });
                return;
            }
            let peers = state.hub.join_call(user, channel_id);
            let _ = tx.send(ServerSignal::Peers { channel_id, peers });
        }
        ClientSignal::Leave => state.hub.leave_call(user),
        ClientSignal::Offer { to, sdp } => {
            state.hub.send_to(to, ServerSignal::Offer { from: user, sdp });
        }
        ClientSignal::Answer { to, sdp } => {
            state.hub.send_to(to, ServerSignal::Answer { from: user, sdp });
        }
        ClientSignal::IceCandidate { to, candidate } => {
            state
                .hub
                .send_to(to, ServerSignal::IceCandidate { from: user, candidate });
        }
        ClientSignal::Ping => {
            let _ = tx.send(ServerSignal::Pong);
        }
    }
}
