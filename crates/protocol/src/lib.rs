//! Wire types shared by the server and clients.
//!
//! Keeping these in one crate means the (Rust) server and any Rust client share
//! one source of truth, and the JSON shapes are documented in one place for a
//! future non-Rust client (the protocol must stay clean enough to not foreclose
//! a mobile app — see the brief).
//!
//! All binary blobs (public keys, ciphertext, nonces, wrapped keys, signatures)
//! are base64 strings on the wire.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type UserId = Uuid;
pub type SpaceId = Uuid;
pub type ChannelId = Uuid;
pub type MessageId = Uuid;

/// Public identity as published in the server directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// base64 Ed25519 verifying key (32 bytes).
    pub ed25519: String,
    /// base64 X25519 public key (32 bytes).
    pub x25519: String,
}

// ----- auth -----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    #[serde(flatten)]
    pub identity: PublicIdentity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub user_id: UserId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub user_id: UserId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// base64 random nonce to be signed with the identity's Ed25519 key.
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub user_id: UserId,
    pub nonce: String,
    /// base64 Ed25519 signature (64 bytes) over the UTF-8 bytes of `nonce`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthToken {
    /// Opaque bearer token; send as `Authorization: Bearer <token>`.
    pub token: String,
    pub user_id: UserId,
}

// ----- directory -----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub id: UserId,
    pub username: String,
    #[serde(flatten)]
    pub identity: PublicIdentity,
}

// ----- spaces & channels -----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSpaceRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceInfo {
    pub id: SpaceId,
    pub name: String,
    pub owner_id: UserId,
    /// Bumped on every membership change so clients know when to rotate epochs.
    pub membership_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateChannelRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: ChannelId,
    pub space_id: SpaceId,
    pub name: String,
    /// Current epoch; messages should be encrypted under this epoch's key.
    pub current_epoch: i64,
    /// `membership_version` the current epoch was minted for. If this is behind
    /// the space's `membership_version`, the next sender must rotate the epoch.
    pub epoch_membership_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberInfo {
    pub user_id: UserId,
    pub username: String,
    pub role: Role,
    #[serde(flatten)]
    pub identity: PublicIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Member,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceDetail {
    pub space: SpaceInfo,
    pub channels: Vec<ChannelInfo>,
    pub members: Vec<MemberInfo>,
}

// ----- invites -----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInviteRequest {
    /// Seconds until expiry; `None` = server default.
    pub ttl_secs: Option<i64>,
    /// Max number of uses; `None` = unlimited.
    pub max_uses: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteInfo {
    pub code: String,
    pub space_id: SpaceId,
    pub expires_at: Option<i64>,
    pub max_uses: Option<i64>,
    pub uses: i64,
}

// ----- chat: epoch keys & messages -----

/// One member's sealed copy of an epoch key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedEpochKey {
    pub recipient_id: UserId,
    /// base64 sealed-box blob containing the 32-byte epoch key.
    pub wrapped_key: String,
}

/// Client publishes a new epoch (after generating its key and sealing it to
/// every current member). The server stores the wrapped keys and, if `epoch`
/// advances the channel, updates `current_epoch`/`epoch_membership_version`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishEpochRequest {
    pub epoch: i64,
    /// The space membership_version this epoch covers.
    pub membership_version: i64,
    pub keys: Vec<WrappedEpochKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MyEpochKey {
    pub epoch: i64,
    /// base64 sealed-box blob; unseal with the caller's identity.
    pub wrapped_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub epoch: i64,
    /// base64 XChaCha20Poly1305 nonce (24 bytes).
    pub nonce: String,
    /// base64 ciphertext (+ AEAD tag).
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageInfo {
    pub id: MessageId,
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub epoch: i64,
    pub nonce: String,
    pub ciphertext: String,
    /// Monotonic per-channel sequence number for incremental catch-up.
    pub seq: i64,
    pub created_at: i64,
}

// ----- WebRTC signaling over WebSocket -----

/// Sent by the client to the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientSignal {
    /// Join a channel's live call. Server replies with `Peers` and notifies
    /// existing participants with `PeerJoined`.
    Join { channel_id: ChannelId },
    /// Leave the current call.
    Leave,
    /// Relay an SDP offer to a specific peer.
    Offer { to: UserId, sdp: String },
    /// Relay an SDP answer to a specific peer.
    Answer { to: UserId, sdp: String },
    /// Relay an ICE candidate to a specific peer.
    IceCandidate { to: UserId, candidate: String },
    /// Application-level keepalive.
    Ping,
}

/// Sent by the server to the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerSignal {
    /// The set of peers already in the call when you joined (you initiate
    /// offers to each of them).
    Peers { channel_id: ChannelId, peers: Vec<UserId> },
    /// A new peer joined the call (they will send you an offer).
    PeerJoined { channel_id: ChannelId, user_id: UserId },
    /// A peer left the call; tear down that connection.
    PeerLeft { channel_id: ChannelId, user_id: UserId },
    Offer { from: UserId, sdp: String },
    Answer { from: UserId, sdp: String },
    IceCandidate { from: UserId, candidate: String },
    /// A new chat message was posted to a channel you can see (fetch it).
    MessagePosted { channel_id: ChannelId, seq: i64 },
    /// STUN/TURN servers the client should use for ICE.
    IceServers { urls: Vec<IceServer> },
    Pong,
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}
