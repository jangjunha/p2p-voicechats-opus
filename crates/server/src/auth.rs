use crate::db::now_ms;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::{blocking, random_token};
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::Json;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p2pvc_protocol::{
    AuthToken, ChallengeRequest, ChallengeResponse, RegisterRequest, RegisterResponse,
    VerifyRequest,
};
use uuid::Uuid;

const CHALLENGE_TTL_MS: i64 = 2 * 60 * 1000;

/// Authenticated caller, extracted from the `Authorization: Bearer` header.
#[derive(Debug, Clone, Copy)]
pub struct AuthUser {
    pub id: Uuid,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|s| s.to_string())
            .ok_or(AppError::Unauthorized)?;
        let pool = state.db.clone();
        let user_id = blocking(move || {
            let conn = pool.get()?;
            let id: Option<String> = conn
                .query_row(
                    "SELECT user_id FROM sessions WHERE token = ?1",
                    [&token],
                    |r| r.get(0),
                )
                .optional()?;
            id.ok_or(AppError::Unauthorized)
        })
        .await?;
        Ok(AuthUser {
            id: Uuid::parse_str(&user_id).map_err(|_| AppError::Unauthorized)?,
        })
    }
}

// rusqlite's `.optional()` helper trait.
use rusqlite::OptionalExtension;

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> AppResult<Json<RegisterResponse>> {
    let username = req.username.trim().to_string();
    if username.is_empty() || username.len() > 64 {
        return Err(AppError::bad("username must be 1-64 chars"));
    }
    // Validate key material is well-formed base64 of the right length.
    for (b64, n) in [(&req.identity.ed25519, 32), (&req.identity.x25519, 32)] {
        match B64.decode(b64) {
            Ok(v) if v.len() == n => {}
            _ => return Err(AppError::bad("malformed identity key")),
        }
    }
    let id = Uuid::new_v4();
    let pool = state.db.clone();
    let (ed, x) = (req.identity.ed25519.clone(), req.identity.x25519.clone());
    blocking(move || {
        let conn = pool.get()?;
        conn.execute(
            "INSERT INTO users (id, username, ed25519, x25519, created_at) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![id.to_string(), username, ed, x, now_ms()],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                AppError::Conflict("username already taken".into())
            }
            other => other.into(),
        })?;
        Ok(())
    })
    .await?;
    Ok(Json(RegisterResponse { user_id: id }))
}

pub async fn challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> AppResult<Json<ChallengeResponse>> {
    let nonce = random_token(32);
    let pool = state.db.clone();
    let (uid, nonce_c) = (req.user_id.to_string(), nonce.clone());
    blocking(move || {
        let conn = pool.get()?;
        // Confirm the user exists before issuing a challenge.
        let exists: bool = conn
            .query_row("SELECT 1 FROM users WHERE id = ?1", [&uid], |_| Ok(()))
            .optional()?
            .is_some();
        if !exists {
            return Err(AppError::NotFound);
        }
        conn.execute(
            "INSERT INTO challenges (nonce, user_id, expires_at) VALUES (?1,?2,?3)",
            rusqlite::params![nonce_c, uid, now_ms() + CHALLENGE_TTL_MS],
        )?;
        Ok(())
    })
    .await?;
    Ok(Json(ChallengeResponse { nonce }))
}

pub async fn verify(
    State(state): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> AppResult<Json<AuthToken>> {
    let sig_bytes: [u8; 64] = B64
        .decode(&req.signature)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| AppError::bad("malformed signature"))?;
    // The signature is over the UTF-8 bytes of the nonce string itself.
    let nonce_bytes = req.nonce.clone().into_bytes();

    let token = random_token(32);
    let pool = state.db.clone();
    let (uid, nonce, token_c) = (req.user_id.to_string(), req.nonce.clone(), token.clone());
    blocking(move || {
        let conn = pool.get()?;
        // Consume the challenge (single-use); reject if missing or expired.
        let row: Option<i64> = conn
            .query_row(
                "SELECT expires_at FROM challenges WHERE nonce = ?1 AND user_id = ?2",
                rusqlite::params![nonce, uid],
                |r| r.get(0),
            )
            .optional()?;
        let expires_at = row.ok_or(AppError::Unauthorized)?;
        conn.execute("DELETE FROM challenges WHERE nonce = ?1", [&nonce])?;
        if expires_at < now_ms() {
            return Err(AppError::Unauthorized);
        }
        // Verify the signature against the user's published Ed25519 key.
        let ed_b64: String =
            conn.query_row("SELECT ed25519 FROM users WHERE id = ?1", [&uid], |r| r.get(0))?;
        let ed: [u8; 32] = B64
            .decode(&ed_b64)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(AppError::Internal)?;
        if !p2pvc_crypto::verify_signature(&ed, &nonce_bytes, &sig_bytes) {
            return Err(AppError::Unauthorized);
        }
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?1,?2,?3)",
            rusqlite::params![token_c, uid, now_ms()],
        )?;
        Ok(())
    })
    .await?;

    Ok(Json(AuthToken {
        token,
        user_id: req.user_id,
    }))
}
