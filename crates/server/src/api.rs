use crate::auth::AuthUser;
use crate::db::{now_ms, Conn};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::{blocking, random_token};
use axum::extract::{Path, Query, State};
use axum::Json;
use p2pvc_protocol::*;
use rusqlite::OptionalExtension;
use serde::Deserialize;
use uuid::Uuid;

// ---- shared membership helpers (run inside a blocking closure) ----

/// Returns the caller's role in the space, or an error if they're not a member.
fn require_member(conn: &Conn, space_id: &str, user_id: &str) -> AppResult<Role> {
    let role: Option<String> = conn
        .query_row(
            "SELECT role FROM space_members WHERE space_id = ?1 AND user_id = ?2",
            rusqlite::params![space_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    match role.as_deref() {
        Some("owner") => Ok(Role::Owner),
        Some(_) => Ok(Role::Member),
        None => Err(AppError::Forbidden),
    }
}

fn require_owner(conn: &Conn, space_id: &str, user_id: &str) -> AppResult<()> {
    match require_member(conn, space_id, user_id)? {
        Role::Owner => Ok(()),
        Role::Member => Err(AppError::Forbidden),
    }
}

/// The space a channel belongs to, or NotFound.
fn channel_space(conn: &Conn, channel_id: &str) -> AppResult<String> {
    conn.query_row(
        "SELECT space_id FROM channels WHERE id = ?1",
        [channel_id],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(AppError::NotFound)
}

fn parse_id(s: &str) -> AppResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| AppError::Internal)
}

// ---- directory ----

pub async fn get_user(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<Uuid>,
) -> AppResult<Json<UserInfo>> {
    let pool = state.db.clone();
    let info = blocking(move || {
        let conn = pool.get()?;
        conn.query_row(
            "SELECT id, username, ed25519, x25519 FROM users WHERE id = ?1",
            [id.to_string()],
            |r| {
                Ok(UserInfo {
                    id: Uuid::parse_str(&r.get::<_, String>(0)?).unwrap(),
                    username: r.get(1)?,
                    identity: PublicIdentity {
                        ed25519: r.get(2)?,
                        x25519: r.get(3)?,
                    },
                })
            },
        )
        .optional()?
        .ok_or(AppError::NotFound)
    })
    .await?;
    Ok(Json(info))
}

// ---- spaces ----

pub async fn create_space(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateSpaceRequest>,
) -> AppResult<Json<SpaceInfo>> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::bad("space name must be 1-100 chars"));
    }
    let id = Uuid::new_v4();
    let pool = state.db.clone();
    let owner = auth.id.to_string();
    let info = blocking(move || {
        let mut conn = pool.get()?;
        let tx = conn.transaction()?;
        let now = now_ms();
        tx.execute(
            "INSERT INTO spaces (id, name, owner_id, membership_version, created_at) VALUES (?1,?2,?3,1,?4)",
            rusqlite::params![id.to_string(), name, owner, now],
        )?;
        tx.execute(
            "INSERT INTO space_members (space_id, user_id, role, joined_at) VALUES (?1,?2,'owner',?3)",
            rusqlite::params![id.to_string(), owner, now],
        )?;
        tx.commit()?;
        Ok(SpaceInfo {
            id,
            name,
            owner_id: auth.id,
            membership_version: 1,
        })
    })
    .await?;
    Ok(Json(info))
}

pub async fn list_spaces(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Vec<SpaceInfo>>> {
    let pool = state.db.clone();
    let user = auth.id.to_string();
    let spaces = blocking(move || {
        let conn = pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT s.id, s.name, s.owner_id, s.membership_version
             FROM spaces s JOIN space_members m ON m.space_id = s.id
             WHERE m.user_id = ?1 ORDER BY s.created_at",
        )?;
        let rows = stmt
            .query_map([user], |r| {
                Ok(SpaceInfo {
                    id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    name: r.get(1)?,
                    owner_id: parse_id(&r.get::<_, String>(2)?).unwrap(),
                    membership_version: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await?;
    Ok(Json(spaces))
}

pub async fn get_space(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> AppResult<Json<SpaceDetail>> {
    let pool = state.db.clone();
    let user = auth.id.to_string();
    let sid = id.to_string();
    let detail = blocking(move || {
        let conn = pool.get()?;
        require_member(&conn, &sid, &user)?;

        let space = conn
            .query_row(
                "SELECT id, name, owner_id, membership_version FROM spaces WHERE id = ?1",
                [&sid],
                |r| {
                    Ok(SpaceInfo {
                        id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                        name: r.get(1)?,
                        owner_id: parse_id(&r.get::<_, String>(2)?).unwrap(),
                        membership_version: r.get(3)?,
                    })
                },
            )
            .optional()?
            .ok_or(AppError::NotFound)?;

        let mut cstmt = conn.prepare(
            "SELECT id, space_id, name, current_epoch, epoch_membership_version
             FROM channels WHERE space_id = ?1 ORDER BY created_at",
        )?;
        let channels = cstmt
            .query_map([&sid], |r| {
                Ok(ChannelInfo {
                    id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    space_id: parse_id(&r.get::<_, String>(1)?).unwrap(),
                    name: r.get(2)?,
                    current_epoch: r.get(3)?,
                    epoch_membership_version: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut mstmt = conn.prepare(
            "SELECT m.user_id, u.username, m.role, u.ed25519, u.x25519
             FROM space_members m JOIN users u ON u.id = m.user_id
             WHERE m.space_id = ?1 ORDER BY m.joined_at",
        )?;
        let members = mstmt
            .query_map([&sid], |r| {
                let role = match r.get::<_, String>(2)?.as_str() {
                    "owner" => Role::Owner,
                    _ => Role::Member,
                };
                Ok(MemberInfo {
                    user_id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    username: r.get(1)?,
                    role,
                    identity: PublicIdentity {
                        ed25519: r.get(3)?,
                        x25519: r.get(4)?,
                    },
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(SpaceDetail {
            space,
            channels,
            members,
        })
    })
    .await?;
    Ok(Json(detail))
}

// ---- channels ----

pub async fn create_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateChannelRequest>,
) -> AppResult<Json<ChannelInfo>> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::bad("channel name must be 1-100 chars"));
    }
    let id = Uuid::new_v4();
    let pool = state.db.clone();
    let (sid, user) = (space_id.to_string(), auth.id.to_string());
    let info = blocking(move || {
        let conn = pool.get()?;
        require_owner(&conn, &sid, &user)?;
        conn.execute(
            "INSERT INTO channels (id, space_id, name, current_epoch, epoch_membership_version, created_at)
             VALUES (?1,?2,?3,0,0,?4)",
            rusqlite::params![id.to_string(), sid, name, now_ms()],
        )?;
        Ok(ChannelInfo {
            id,
            space_id,
            name,
            current_epoch: 0,
            epoch_membership_version: 0,
        })
    })
    .await?;
    Ok(Json(info))
}

// ---- invites ----

pub async fn create_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateInviteRequest>,
) -> AppResult<Json<InviteInfo>> {
    let code = random_token(12);
    let ttl = req.ttl_secs.unwrap_or(state.config.default_invite_ttl_secs);
    let expires_at = if ttl > 0 { Some(now_ms() + ttl * 1000) } else { None };
    let max_uses = req.max_uses;
    let pool = state.db.clone();
    let (sid, user, code_c) = (space_id.to_string(), auth.id.to_string(), code.clone());
    blocking(move || {
        let conn = pool.get()?;
        require_owner(&conn, &sid, &user)?;
        conn.execute(
            "INSERT INTO invites (code, space_id, created_by, expires_at, max_uses, uses, created_at)
             VALUES (?1,?2,?3,?4,?5,0,?6)",
            rusqlite::params![code_c, sid, user, expires_at, max_uses, now_ms()],
        )?;
        Ok(())
    })
    .await?;
    Ok(Json(InviteInfo {
        code,
        space_id,
        expires_at,
        max_uses,
        uses: 0,
    }))
}

pub async fn accept_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(code): Path<String>,
) -> AppResult<Json<SpaceInfo>> {
    let pool = state.db.clone();
    let user = auth.id.to_string();
    let info = blocking(move || {
        let mut conn = pool.get()?;
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT space_id, expires_at, max_uses, uses FROM invites WHERE code = ?1",
                [&code],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or(AppError::NotFound)?;
        let (space_id, expires_at, max_uses, uses) = row;
        if expires_at.is_some_and(|e| e < now_ms()) {
            return Err(AppError::Conflict("invite expired".into()));
        }
        if max_uses.is_some_and(|m| uses >= m) {
            return Err(AppError::Conflict("invite exhausted".into()));
        }

        // Idempotent: already a member -> return the space without bumping.
        let already: bool = tx
            .query_row(
                "SELECT 1 FROM space_members WHERE space_id = ?1 AND user_id = ?2",
                rusqlite::params![space_id, user],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !already {
            tx.execute(
                "INSERT INTO space_members (space_id, user_id, role, joined_at) VALUES (?1,?2,'member',?3)",
                rusqlite::params![space_id, user, now_ms()],
            )?;
            // Bump membership_version so clients rotate channel epochs, which is
            // how the new member only gets history from join onward.
            tx.execute(
                "UPDATE spaces SET membership_version = membership_version + 1 WHERE id = ?1",
                [&space_id],
            )?;
            tx.execute("UPDATE invites SET uses = uses + 1 WHERE code = ?1", [&code])?;
        }

        let space = tx.query_row(
            "SELECT id, name, owner_id, membership_version FROM spaces WHERE id = ?1",
            [&space_id],
            |r| {
                Ok(SpaceInfo {
                    id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    name: r.get(1)?,
                    owner_id: parse_id(&r.get::<_, String>(2)?).unwrap(),
                    membership_version: r.get(3)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(space)
    })
    .await?;
    Ok(Json(info))
}

// ---- epoch keys ----

pub async fn publish_epoch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Json(req): Json<PublishEpochRequest>,
) -> AppResult<Json<ChannelInfo>> {
    if req.keys.is_empty() {
        return Err(AppError::bad("no wrapped keys"));
    }
    let pool = state.db.clone();
    let (cid, user) = (channel_id.to_string(), auth.id.to_string());
    let info = blocking(move || {
        let mut conn = pool.get()?;
        let space_id = channel_space(&conn, &cid)?;
        require_member(&conn, &space_id, &user)?;
        let tx = conn.transaction()?;
        for k in &req.keys {
            tx.execute(
                "INSERT OR REPLACE INTO epoch_keys (channel_id, epoch, recipient_id, wrapped_key)
                 VALUES (?1,?2,?3,?4)",
                rusqlite::params![cid, req.epoch, k.recipient_id.to_string(), k.wrapped_key],
            )?;
        }
        // Advance the channel pointer only if this epoch is newer.
        tx.execute(
            "UPDATE channels SET current_epoch = ?2, epoch_membership_version = ?3
             WHERE id = ?1 AND ?2 > current_epoch",
            rusqlite::params![cid, req.epoch, req.membership_version],
        )?;
        let info = tx.query_row(
            "SELECT id, space_id, name, current_epoch, epoch_membership_version FROM channels WHERE id = ?1",
            [&cid],
            |r| {
                Ok(ChannelInfo {
                    id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    space_id: parse_id(&r.get::<_, String>(1)?).unwrap(),
                    name: r.get(2)?,
                    current_epoch: r.get(3)?,
                    epoch_membership_version: r.get(4)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(info)
    })
    .await?;
    Ok(Json(info))
}

pub async fn my_epoch_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
) -> AppResult<Json<Vec<MyEpochKey>>> {
    let pool = state.db.clone();
    let (cid, user) = (channel_id.to_string(), auth.id.to_string());
    let keys = blocking(move || {
        let conn = pool.get()?;
        let space_id = channel_space(&conn, &cid)?;
        require_member(&conn, &space_id, &user)?;
        let mut stmt = conn.prepare(
            "SELECT epoch, wrapped_key FROM epoch_keys
             WHERE channel_id = ?1 AND recipient_id = ?2 ORDER BY epoch",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![cid, user], |r| {
                Ok(MyEpochKey {
                    epoch: r.get(0)?,
                    wrapped_key: r.get(1)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await?;
    Ok(Json(keys))
}

// ---- messages ----

#[derive(Debug, Deserialize)]
pub struct ListMessagesQuery {
    /// Return messages with seq strictly greater than this (incremental catch-up).
    #[serde(default)]
    pub after: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
}
fn default_limit() -> i64 {
    500
}

pub async fn list_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Query(q): Query<ListMessagesQuery>,
) -> AppResult<Json<Vec<MessageInfo>>> {
    let limit = q.limit.clamp(1, 1000);
    let pool = state.db.clone();
    let (cid, user) = (channel_id.to_string(), auth.id.to_string());
    let msgs = blocking(move || {
        let conn = pool.get()?;
        let space_id = channel_space(&conn, &cid)?;
        require_member(&conn, &space_id, &user)?;
        let mut stmt = conn.prepare(
            "SELECT id, seq, channel_id, sender_id, epoch, nonce, ciphertext, created_at
             FROM messages WHERE channel_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![cid, q.after, limit], |r| {
                Ok(MessageInfo {
                    id: parse_id(&r.get::<_, String>(0)?).unwrap(),
                    seq: r.get(1)?,
                    channel_id: parse_id(&r.get::<_, String>(2)?).unwrap(),
                    sender_id: parse_id(&r.get::<_, String>(3)?).unwrap(),
                    epoch: r.get(4)?,
                    nonce: r.get(5)?,
                    ciphertext: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await?;
    Ok(Json(msgs))
}

pub async fn send_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Json(req): Json<SendMessageRequest>,
) -> AppResult<Json<MessageInfo>> {
    let id = Uuid::new_v4();
    let pool = state.db.clone();
    let (cid, user) = (channel_id.to_string(), auth.id.to_string());
    // Returns the stored message plus the space members to notify.
    let (msg, members) = blocking(move || {
        let conn = pool.get()?;
        let space_id = channel_space(&conn, &cid)?;
        require_member(&conn, &space_id, &user)?;
        let now = now_ms();
        conn.execute(
            "INSERT INTO messages (id, channel_id, sender_id, epoch, nonce, ciphertext, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![id.to_string(), cid, user, req.epoch, req.nonce, req.ciphertext, now],
        )?;
        let seq: i64 = conn.query_row(
            "SELECT seq FROM messages WHERE id = ?1",
            [id.to_string()],
            |r| r.get(0),
        )?;
        let mut stmt =
            conn.prepare("SELECT user_id FROM space_members WHERE space_id = ?1")?;
        let members = stmt
            .query_map([&space_id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let msg = MessageInfo {
            id,
            channel_id,
            sender_id: auth.id,
            epoch: req.epoch,
            nonce: req.nonce,
            ciphertext: req.ciphertext,
            seq,
            created_at: now,
        };
        Ok((msg, members))
    })
    .await?;

    // Wake any connected member so they fetch the new ciphertext.
    for m in members {
        if let Ok(uid) = Uuid::parse_str(&m) {
            if uid != auth.id {
                state.hub.send_to(
                    uid,
                    ServerSignal::MessagePosted {
                        channel_id,
                        seq: msg.seq,
                    },
                );
            }
        }
    }
    Ok(Json(msg))
}
