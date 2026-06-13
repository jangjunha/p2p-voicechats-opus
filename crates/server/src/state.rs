use crate::db::Pool;
use p2pvc_protocol::{IceServer, ServerSignal};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Configuration the operator sets via environment variables.
#[derive(Clone)]
pub struct Config {
    pub bind: String,
    pub db_path: String,
    pub default_invite_ttl_secs: i64,
    /// STUN/TURN servers advertised to clients for ICE. STUN-only by default
    /// (see ARCHITECTURE.md §4); TURN can be added here later without code
    /// changes elsewhere.
    pub ice_servers: Vec<IceServer>,
}

impl Config {
    pub fn from_env() -> Self {
        let stun = std::env::var("P2PVC_STUN_URLS")
            .unwrap_or_else(|_| "stun:stun.l.google.com:19302".to_string());
        let ice_servers = vec![IceServer {
            urls: stun.split(',').map(|s| s.trim().to_string()).collect(),
            username: None,
            credential: None,
        }];
        Self {
            bind: std::env::var("P2PVC_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            db_path: std::env::var("P2PVC_DB").unwrap_or_else(|_| "p2pvc.db".to_string()),
            default_invite_ttl_secs: std::env::var("P2PVC_INVITE_TTL")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(7 * 24 * 3600),
            ice_servers,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Pool,
    pub config: Arc<Config>,
    pub hub: Arc<Hub>,
}

/// In-memory presence + signaling relay. Holds no media and no persistent
/// state — purely the live WebSocket fan-out for call setup.
#[derive(Default)]
pub struct Hub {
    inner: Mutex<HubInner>,
}

#[derive(Default)]
struct HubInner {
    /// One live connection per user (a reconnect replaces the old sender).
    connections: HashMap<Uuid, mpsc::UnboundedSender<ServerSignal>>,
    /// Members currently in each channel's call.
    calls: HashMap<Uuid, HashSet<Uuid>>,
    /// Reverse index: which call a user is in (each user in at most one call).
    user_call: HashMap<Uuid, Uuid>,
}

impl Hub {
    /// Register a connection, returning the previous one (to be closed) if the
    /// user reconnected.
    pub fn connect(&self, user: Uuid, tx: mpsc::UnboundedSender<ServerSignal>) {
        let mut g = self.inner.lock().unwrap();
        g.connections.insert(user, tx);
    }

    /// Drop a connection and leave any call. Returns the channel left (if any)
    /// and the remaining peers to notify.
    pub fn disconnect(&self, user: Uuid) {
        let left = {
            let mut g = self.inner.lock().unwrap();
            g.connections.remove(&user);
            self.leave_locked(&mut g, user)
        };
        if let Some((channel, peers)) = left {
            self.broadcast(&peers, ServerSignal::PeerLeft { channel_id: channel, user_id: user });
        }
    }

    /// Add `user` to `channel`'s call. Returns the set of peers already present
    /// (so the joiner can offer to each); also notifies those peers.
    pub fn join_call(&self, user: Uuid, channel: Uuid) -> Vec<Uuid> {
        let (existing, notify) = {
            let mut g = self.inner.lock().unwrap();
            // Leave a previous call first (one call per user).
            if let Some((prev, peers)) = self.leave_locked(&mut g, user) {
                drop(g);
                self.broadcast(&peers, ServerSignal::PeerLeft { channel_id: prev, user_id: user });
                g = self.inner.lock().unwrap();
            }
            let room = g.calls.entry(channel).or_default();
            let existing: Vec<Uuid> = room.iter().copied().collect();
            room.insert(user);
            g.user_call.insert(user, channel);
            (existing.clone(), existing)
        };
        self.broadcast(&notify, ServerSignal::PeerJoined { channel_id: channel, user_id: user });
        existing
    }

    /// Explicit leave (ClientSignal::Leave). Notifies remaining peers.
    pub fn leave_call(&self, user: Uuid) {
        let left = {
            let mut g = self.inner.lock().unwrap();
            self.leave_locked(&mut g, user)
        };
        if let Some((channel, peers)) = left {
            self.broadcast(&peers, ServerSignal::PeerLeft { channel_id: channel, user_id: user });
        }
    }

    fn leave_locked(&self, g: &mut HubInner, user: Uuid) -> Option<(Uuid, Vec<Uuid>)> {
        let channel = g.user_call.remove(&user)?;
        let mut remaining = Vec::new();
        if let Some(room) = g.calls.get_mut(&channel) {
            room.remove(&user);
            remaining = room.iter().copied().collect();
            if room.is_empty() {
                g.calls.remove(&channel);
            }
        }
        Some((channel, remaining))
    }

    /// Send a signal to one user if connected. Returns false if not reachable.
    pub fn send_to(&self, user: Uuid, signal: ServerSignal) -> bool {
        let g = self.inner.lock().unwrap();
        match g.connections.get(&user) {
            Some(tx) => tx.send(signal).is_ok(),
            None => false,
        }
    }

    fn broadcast(&self, users: &[Uuid], signal: ServerSignal) {
        let g = self.inner.lock().unwrap();
        for u in users {
            if let Some(tx) = g.connections.get(u) {
                let _ = tx.send(signal.clone());
            }
        }
    }
}
