pub mod audit;
mod dav;
mod login;
use crate::{
    BAD, Failure, Result, UNAUTHORIZED,
    auth::{Broker, Grant},
    blocking, digest,
    legal::Legal,
    webdav::Documents,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub struct Service {
    pub broker: Broker,
    pub documents: Arc<dyn Documents>,
    pub legal: Legal,
    pub max_object: usize,
    pub limit: u32,
    pub auth_limit: u32,
    pub capacity: Semaphore,
}
pub fn router(service: Service) -> Router {
    Router::new().fallback(handle).with_state(Arc::new(service))
}
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str().map_err(|_| BAD))
        .transpose()?;
    if values.next().is_some() {
        return Err(BAD);
    }
    Ok(value)
}
async fn read(body: Body, limit: usize) -> Result<Vec<u8>> {
    Ok(to_bytes(body, limit)
        .await
        .map_err(|_| Failure(StatusCode::PAYLOAD_TOO_LARGE))?
        .to_vec())
}
impl Service {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Grant> {
        let (scheme, token) = single(headers, "authorization")?
            .and_then(|v| v.split_once(' '))
            .ok_or(UNAUTHORIZED)?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.len() > 256 {
            return Err(UNAUTHORIZED);
        }
        let hash = digest(token);
        let verifier = self.broker.verifier.clone();
        let accounts = self.broker.accounts.clone();
        let limit = self.limit;
        blocking(move || {
            let grant = verifier.bearer(hash)?;
            accounts.rate(&grant.tenant, limit)?;
            Ok(grant)
        })
        .await
    }
    async fn dispatch(&self, route: &str, request: Request<Body>) -> Result<Response> {
        if request.uri().path() == "/healthz" && request.method() == "GET" {
            return Ok(StatusCode::OK.into_response());
        }
        let _permit = self
            .capacity
            .try_acquire()
            .map_err(|_| crate::UNAVAILABLE)?;
        match route {
            "dav" => dav::dispatch(self, request).await,
            "auth" => login::dispatch(self, request).await,
            _ => self.legal.respond(request.method(), request.uri().path()),
        }
    }
}
async fn handle(State(service): State<Arc<Service>>, request: Request<Body>) -> Response {
    let start = Instant::now();
    let route = match request.uri().path() {
        p if p.starts_with("/dav/") => "dav",
        p if p.starts_with("/auth/sync/") => "auth",
        "/healthz" => "health",
        _ => "other",
    };
    let mut response =
        match tokio::time::timeout(Duration::from_secs(45), service.dispatch(route, request)).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(Failure(code))) => code.into_response(),
            Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
        };
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"dav\""),
        );
    }
    if response.status() == StatusCode::METHOD_NOT_ALLOWED && route == "dav" {
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(dav::ALLOW));
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    tracing::info!(target:"sync_access",status=response.status().as_u16() as u64,route,latency_ms=start.elapsed().as_millis() as u64);
    response
}
