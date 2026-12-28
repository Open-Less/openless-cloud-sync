pub mod auth;
pub mod config;
pub mod http;
pub mod legal;
pub mod storage;
pub mod webdav;

use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq)]
pub struct Failure(pub StatusCode);
pub type Result<T> = std::result::Result<T, Failure>;
const INTERNAL: Failure = Failure(StatusCode::INTERNAL_SERVER_ERROR);
const BAD: Failure = Failure(StatusCode::BAD_REQUEST);
const DENIED: Failure = Failure(StatusCode::FORBIDDEN);
const UNAUTHORIZED: Failure = Failure(StatusCode::UNAUTHORIZED);
const MISSING: Failure = Failure(StatusCode::NOT_FOUND);
const UNAVAILABLE: Failure = Failure(StatusCode::SERVICE_UNAVAILABLE);
const FULL: Failure = Failure(StatusCode::INSUFFICIENT_STORAGE);

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| INTERNAL)?;
    Ok(bytes)
}
fn secret() -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random::<32>()?))
}
fn digest(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(verifier))
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| INTERNAL)?
}

#[cfg(test)]
mod contract;
