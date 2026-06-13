use crate::error::{AppError, AppResult};
use r2d2_sqlite::SqliteConnectionManager;
use std::time::{SystemTime, UNIX_EPOCH};

pub type Pool = r2d2::Pool<SqliteConnectionManager>;
pub type Conn = r2d2::PooledConnection<SqliteConnectionManager>;

/// Open (or create) the SQLite database and run migrations.
pub fn open(path: &str) -> AppResult<Pool> {
    let manager = if path == ":memory:" {
        SqliteConnectionManager::memory()
    } else {
        SqliteConnectionManager::file(path)
    };
    // Pragmas applied to every pooled connection: WAL for concurrent readers,
    // foreign keys on, a busy timeout so brief write contention waits instead
    // of erroring.
    let manager = manager.with_init(|c| {
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
    });
    let pool = r2d2::Pool::builder()
        .max_size(8)
        .build(manager)
        .map_err(|e| {
            tracing::error!("failed to build pool: {e}");
            AppError::Internal
        })?;
    migrate(&pool.get()?)?;
    Ok(pool)
}

fn migrate(conn: &Conn) -> AppResult<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id          TEXT PRIMARY KEY,
            username    TEXT NOT NULL UNIQUE,
            ed25519     TEXT NOT NULL,
            x25519      TEXT NOT NULL,
            created_at  INTEGER NOT NULL
        );

        -- Short-lived login challenges (nonce signed by the identity key).
        CREATE TABLE IF NOT EXISTS challenges (
            nonce       TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at  INTEGER NOT NULL
        );

        -- Opaque bearer sessions.
        CREATE TABLE IF NOT EXISTS sessions (
            token       TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS spaces (
            id                  TEXT PRIMARY KEY,
            name                TEXT NOT NULL,
            owner_id            TEXT NOT NULL REFERENCES users(id),
            membership_version  INTEGER NOT NULL DEFAULT 1,
            created_at          INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS space_members (
            space_id    TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
            user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role        TEXT NOT NULL,        -- 'owner' | 'member'
            joined_at   INTEGER NOT NULL,
            PRIMARY KEY (space_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS channels (
            id                          TEXT PRIMARY KEY,
            space_id                    TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
            name                        TEXT NOT NULL,
            current_epoch               INTEGER NOT NULL DEFAULT 0,
            epoch_membership_version    INTEGER NOT NULL DEFAULT 0,
            created_at                  INTEGER NOT NULL
        );

        -- Per-member sealed copies of each epoch key. The server cannot read
        -- the keys; it only stores/serves blobs.
        CREATE TABLE IF NOT EXISTS epoch_keys (
            channel_id      TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            epoch           INTEGER NOT NULL,
            recipient_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            wrapped_key     TEXT NOT NULL,
            PRIMARY KEY (channel_id, epoch, recipient_id)
        );

        -- Ciphertext-only message log. `seq` is a global autoincrement; clients
        -- catch up with `?after_seq=`.
        CREATE TABLE IF NOT EXISTS messages (
            id          TEXT NOT NULL UNIQUE,
            seq         INTEGER PRIMARY KEY AUTOINCREMENT,
            channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            sender_id   TEXT NOT NULL REFERENCES users(id),
            epoch       INTEGER NOT NULL,
            nonce       TEXT NOT NULL,
            ciphertext  TEXT NOT NULL,
            created_at  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_messages_channel_seq ON messages(channel_id, seq);

        CREATE TABLE IF NOT EXISTS invites (
            code        TEXT PRIMARY KEY,
            space_id    TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
            created_by  TEXT NOT NULL REFERENCES users(id),
            expires_at  INTEGER,
            max_uses    INTEGER,
            uses        INTEGER NOT NULL DEFAULT 0,
            created_at  INTEGER NOT NULL
        );
        "#,
    )?;
    Ok(())
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
