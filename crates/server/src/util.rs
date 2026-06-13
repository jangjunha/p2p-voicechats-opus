use crate::error::{AppError, AppResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64U, Engine as _};
use rand::RngCore;

/// Run blocking (rusqlite) work off the async runtime.
pub async fn blocking<F, T>(f: F) -> AppResult<T>
where
    F: FnOnce() -> AppResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!("blocking task join error: {e}");
        AppError::Internal
    })?
}

/// A URL-safe random token of `n` bytes of entropy.
pub fn random_token(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    B64U.encode(buf)
}
