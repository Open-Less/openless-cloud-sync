use crate::{
    auth::{self, IdentityVerifier},
    clock,
    config::Config,
    error::{ApiError, Result},
    opaque, protocol,
    store::{Mutation, Store},
    usage,
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub verifier: Arc<dyn IdentityVerifier>,
    in_flight: Arc<Semaphore>,
}

struct Download {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Download {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl AppState {
    pub fn new(config: Config, store: Store, verifier: Arc<dyn IdentityVerifier>) -> Self {
        Self {
            config,
            store,
            verifier,
            in_flight: Arc::new(Semaphore::new(8)),
        }
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    // A single dispatcher makes every rejection (including wrong method/path) structured JSON.
    Router::new().fallback(dispatch).with_state(state)
}

async fn dispatch(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let start = Instant::now();
    let request_id = uuid::Uuid::new_v4().to_string();
    let origin = one_header(request.headers(), "origin")
        .ok()
        .flatten()
        .map(str::to_owned);
    let allowed_origin = origin.filter(|o| state.config.allowed_origins.contains(o));
    let result = match state.in_flight.clone().try_acquire_owned() {
        Ok(permit) => {
            match tokio::time::timeout(Duration::from_secs(60), handle(&state, request, permit))
                .await
            {
                Ok(result) => result,
                Err(_) => Err(ApiError::unavailable()),
            }
        }
        Err(_) => Err(ApiError::unavailable()),
    };
    let mut response = result.unwrap_or_else(|error| error.response_with_id(request_id.clone()));
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("x-frame-options", HeaderValue::from_static("DENY"));
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
        .headers_mut()
        .insert("x-request-id", request_id.parse().expect("UUID header"));
    if let Some(origin) = allowed_origin {
        response.headers_mut().insert(
            "access-control-allow-origin",
            origin.parse().expect("validated origin"),
        );
        response
            .headers_mut()
            .insert("vary", HeaderValue::from_static("Origin"));
        response.headers_mut().insert(
            "access-control-expose-headers",
            HeaderValue::from_static("ETag, Idempotency-Replayed, Retry-After, X-Request-Id"),
        );
    }
    // No URI, IP, account, headers, body, or upstream error text in logs.
    tracing::info!(
        request_id,
        status = response.status().as_u16(),
        elapsed_ms = start.elapsed().as_millis() as u64
    );
    response
}

async fn handle(
    state: &AppState,
    request: Request,
    permit: OwnedSemaphorePermit,
) -> Result<Response> {
    if request.uri().query().is_some() {
        return Err(ApiError::invalid());
    }
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .ok_or_else(ApiError::unavailable)?;
    if !peer.is_loopback() {
        return Err(ApiError::invalid());
    }
    let headers = request.headers();
    let origin = one_header(headers, "origin")?;
    if origin.is_some_and(|o| !state.config.allowed_origins.contains(o)) {
        return Err(ApiError::invalid());
    }
    if path == "/healthz" && method == Method::GET {
        read_body(request, protocol::MAX_CONTROL, false).await?;
        state.store.health().await?;
        return Ok(
            Json(serde_json::json!({"status":"ok","version":env!("CARGO_PKG_VERSION")}))
                .into_response(),
        );
    }
    let ip = if state.config.require_https_proxy {
        if one_header(headers, "x-forwarded-proto")? != Some("https") {
            return Err(ApiError::invalid());
        }
        one_header(headers, "x-real-ip")?
            .ok_or_else(ApiError::invalid)?
            .parse::<IpAddr>()
            .map_err(|_| ApiError::invalid())?
    } else {
        peer
    };
    let now = clock::now();
    if method == Method::OPTIONS {
        if origin.is_none() {
            return Err(ApiError::invalid());
        }
        let requested =
            one_header(headers, "access-control-request-method")?.ok_or_else(ApiError::invalid)?;
        if !matches!(requested, "GET" | "POST" | "PUT" | "DELETE") {
            return Err(ApiError::invalid());
        }
        if let Some(names) = one_header(headers, "access-control-request-headers")?
            && !names.split(',').all(|h| {
                matches!(
                    h.trim().to_ascii_lowercase().as_str(),
                    "authorization"
                        | "content-type"
                        | "if-match"
                        | "if-none-match"
                        | "idempotency-key"
                )
            })
        {
            return Err(ApiError::invalid());
        }
        read_body(request, protocol::MAX_CONTROL, false).await?;
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().insert(
            "access-control-allow-methods",
            HeaderValue::from_static("GET, POST, PUT, DELETE"),
        );
        response.headers_mut().insert(
            "access-control-allow-headers",
            HeaderValue::from_static(
                "Authorization, Content-Type, If-Match, If-None-Match, Idempotency-Key",
            ),
        );
        return Ok(response);
    }
    if matches!(
        path.as_str(),
        "/v1/capabilities" | usage::FEATURE | opaque::FEATURE
    ) && method == Method::GET
    {
        state
            .store
            .rate(
                "public",
                protocol::hash(ip.to_string().as_bytes()),
                120,
                now,
            )
            .await?;
        read_body(request, protocol::MAX_CONTROL, false).await?;
        if path == opaque::FEATURE {
            return Ok(Json(serde_json::json!({"protocolVersion":2,
                "maxBlobBytes":protocol::MAX_CIPHERTEXT,"maxBodyBytes":opaque::MAX_BODY}))
            .into_response());
        }
        if path == usage::FEATURE {
            return Ok(Json(serde_json::json!({"protocolVersion":1,
                "maxCiphertextBytes":usage::MAX_CIPHERTEXT,"maxBodyBytes":usage::MAX_BODY}))
            .into_response());
        }
        return Ok(Json(serde_json::json!({"protocolVersion":1,"cryptoProfile":protocol::PROFILE,
            "githubClientId":state.config.github_client_id,"maxHttpBodyBytes":protocol::MAX_BODY,
            "maxCiphertextBytes":protocol::MAX_CIPHERTEXT,"maxPlaintextJsonBytes":protocol::MAX_JSON,
            "idempotencyRetentionSeconds":protocol::RETENTION,"maxBackupRetentionDays":7})).into_response());
    }
    if path == "/v1/auth/github" && method == Method::POST {
        state
            .store
            .rate(
                "exchange",
                protocol::hash(ip.to_string().as_bytes()),
                20,
                now,
            )
            .await?;
        let token = Zeroizing::new(bearer(headers)?.to_owned());
        read_body(request, protocol::MAX_CONTROL, false).await?;
        let account = state.verifier.verify(&token).await?;
        if !state.config.public_access
            && !state.config.allowed_github_ids.contains(&account.github_id)
        {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"));
        }
        return Ok(Json(auth::session(&state.store, account).await?).into_response());
    }
    let known_route = (path == "/v1/auth/session" && method == Method::DELETE)
        || (matches!(path.as_str(), "/v1/me/vault" | opaque::VAULT)
            && matches!(method, Method::GET | Method::DELETE))
        || (matches!(path.as_str(), "/v1/me/vault/snapshot" | opaque::SNAPSHOT)
            && matches!(method, Method::GET | Method::PUT))
        || ((path.starts_with("/v1/me/operations/") || path.starts_with(opaque::OPERATIONS))
            && method == Method::GET)
        || (path == usage::RESOURCE && method == Method::GET)
        || (path == usage::SNAPSHOT && matches!(method, Method::GET | Method::PUT))
        || (path == usage::ROTATE && method == Method::PUT)
        || (path.starts_with(usage::OPERATIONS) && method == Method::GET);
    if !known_route {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invalid_request"));
    }
    // Limit invalid authentication attempts independently of valid account quotas.
    let token_hash = protocol::hash(bearer(headers)?.as_bytes());
    let owner = match state.store.authenticate(token_hash.clone()).await {
        Ok(owner) => owner,
        Err(error) => {
            state
                .store
                .rate(
                    "invalid_auth",
                    protocol::hash(ip.to_string().as_bytes()),
                    120,
                    now,
                )
                .await?;
            return Err(error);
        }
    };
    if !state.config.public_access && !state.config.allowed_github_ids.contains(&owner) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"));
    }
    let write = method != Method::GET;
    state
        .store
        .rate(
            if write { "write" } else { "read" },
            owner.clone(),
            if write { 30 } else { 120 },
            now,
        )
        .await?;
    match (method.as_str(), path.as_str()) {
        ("DELETE", "/v1/auth/session") => {
            read_body(request, protocol::MAX_CONTROL, false).await?;
            state.store.revoke(token_hash).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        ("GET", "/v1/me/vault" | usage::RESOURCE | opaque::VAULT) => {
            let is_usage = path == usage::RESOURCE;
            let condition = one_header(headers, "if-none-match")?.map(str::to_owned);
            if let Some(tag) = &condition {
                if is_usage {
                    usage::etag(Some(tag))?;
                } else {
                    protocol::etag(Some(tag))?;
                }
            }
            read_body(request, protocol::MAX_CONTROL, false).await?;
            if is_usage {
                let metadata = state.store.usage_metadata(owner).await?;
                let tag = metadata.etag();
                Ok(conditional_json(metadata, tag, condition))
            } else {
                let metadata = if path == opaque::VAULT {
                    state.store.opaque_metadata(owner).await?
                } else {
                    state.store.metadata(owner).await?
                };
                let tag = metadata.etag();
                Ok(conditional_json(metadata, tag, condition))
            }
        }
        ("GET", "/v1/me/vault/snapshot" | usage::SNAPSHOT | opaque::SNAPSHOT) => {
            let is_usage = path == usage::SNAPSHOT;
            let header = one_header(headers, "if-match")?;
            let tag = if is_usage {
                usage::etag(header)?
            } else {
                protocol::etag(header)?
            }
            .to_owned();
            read_body(request, protocol::MAX_CONTROL, false).await?;
            let bytes = if is_usage {
                state.store.usage_download(owner, tag.clone()).await?
            } else if path == opaque::SNAPSHOT {
                state.store.download_version(owner, tag.clone(), 2).await?
            } else {
                state.store.download(owner, tag.clone()).await?
            };
            // Every clone or slice held by Hyper also retains the request slot.
            let length = bytes.len();
            let bytes = Bytes::from_owner(Download {
                bytes,
                _permit: permit,
            });
            let mut response = Body::from(bytes).into_response();
            let media_type = if path == opaque::SNAPSHOT {
                "application/octet-stream"
            } else {
                "application/json"
            };
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static(media_type));
            response.headers_mut().insert(
                "content-length",
                length.to_string().parse().expect("byte count"),
            );
            response
                .headers_mut()
                .insert("etag", tag.parse().expect("validated ETag"));
            Ok(response)
        }
        ("PUT", "/v1/me/vault/snapshot" | usage::SNAPSHOT | usage::ROTATE | opaque::SNAPSHOT)
        | ("DELETE", "/v1/me/vault" | opaque::VAULT) => {
            let tag = one_header(headers, "if-match")?.map(str::to_owned);
            let id = one_header(headers, "idempotency-key")?
                .ok_or_else(ApiError::invalid)?
                .to_owned();
            protocol::uuid(&id)?;
            let limit = if path == opaque::SNAPSHOT {
                opaque::MAX_BODY
            } else if path == usage::SNAPSHOT {
                usage::MAX_BODY
            } else if method == Method::PUT {
                protocol::MAX_BODY
            } else {
                protocol::MAX_CONTROL
            };
            let bytes = if path == opaque::SNAPSHOT {
                read_wire(request, limit, Some("application/octet-stream")).await?
            } else {
                read_body(request, limit, true).await?
            };
            let mutation = Mutation::new(owner, method.as_str(), &path, tag, id, bytes);
            match path.as_str() {
                opaque::SNAPSHOT => {
                    let (receipt, replayed) = state.store.opaque_mutate(mutation).await?;
                    Ok(receipt_json(receipt, replayed))
                }
                usage::SNAPSHOT => {
                    let (receipt, replayed) = state
                        .store
                        .usage_mutate(mutation, state.config.usage_mode)
                        .await?;
                    Ok(receipt_json(receipt, replayed))
                }
                usage::ROTATE => {
                    let (receipt, replayed) = state.store.rotate_usage(mutation).await?;
                    Ok(receipt_json(receipt, replayed))
                }
                _ => {
                    let (receipt, replayed) = state.store.mutate(mutation).await?;
                    Ok(receipt_json(receipt, replayed))
                }
            }
        }
        ("GET", _) if path.starts_with(usage::OPERATIONS) => {
            let id = path[usage::OPERATIONS.len()..].to_owned();
            protocol::uuid(&id)?;
            read_body(request, protocol::MAX_CONTROL, false).await?;
            Ok(Json(state.store.usage_operation(owner, id).await?).into_response())
        }
        ("GET", _) if path.starts_with(opaque::OPERATIONS) => {
            let id = path[opaque::OPERATIONS.len()..].to_owned();
            protocol::uuid(&id)?;
            read_body(request, protocol::MAX_CONTROL, false).await?;
            Ok(Json(state.store.opaque_operation(owner, id).await?).into_response())
        }
        _ => {
            let id = path
                .strip_prefix("/v1/me/operations/")
                .ok_or_else(ApiError::invalid)?
                .to_owned();
            protocol::uuid(&id)?;
            read_body(request, protocol::MAX_CONTROL, false).await?;
            Ok(Json(state.store.operation(owner, id).await?).into_response())
        }
    }
}

fn conditional_json(
    value: impl serde::Serialize,
    tag: String,
    condition: Option<String>,
) -> Response {
    let mut response = if condition.as_ref() == Some(&tag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        Json(value).into_response()
    };
    response
        .headers_mut()
        .insert("etag", tag.parse().expect("generated ETag"));
    response
}

fn receipt_json(receipt: impl serde::Serialize, replayed: bool) -> Response {
    let mut response = Json(receipt).into_response();
    response.headers_mut().insert(
        "idempotency-replayed",
        HeaderValue::from_static(if replayed { "true" } else { "false" }),
    );
    response
}

fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(ApiError::invalid());
    }
    first
        .map(|v| v.to_str().map_err(|_| ApiError::invalid()))
        .transpose()
}
fn bearer(headers: &HeaderMap) -> Result<&str> {
    let header = one_header(headers, "authorization")?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
    let (scheme, token) = header
        .split_once(' ')
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.len() > 2048
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"));
    }
    Ok(token)
}
async fn read_body(request: Request, limit: usize, json: bool) -> Result<Bytes> {
    read_wire(request, limit, json.then_some("application/json")).await
}

async fn read_wire(request: Request, limit: usize, media_type: Option<&str>) -> Result<Bytes> {
    let mut size_hint = 0;
    if let Some(length) = one_header(request.headers(), "content-length")? {
        let length = length.parse::<u64>().map_err(|_| ApiError::invalid())?;
        if length > limit as u64 {
            return Err(ApiError::too_large());
        }
        size_hint = length as usize;
    }
    if one_header(request.headers(), "content-encoding")?.is_some_and(|e| e != "identity") {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ));
    }
    if let Some(media_type) = media_type
        && !one_header(request.headers(), "content-type")?.is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(media_type)
        })
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ));
    }
    let mut body = request.into_body();
    let mut first: Option<Bytes> = None;
    let mut assembled = Vec::new();
    let mut len = 0;
    while let Some(frame) = body.frame().await {
        let Ok(chunk) = frame.map_err(|_| ApiError::too_large())?.into_data() else {
            continue;
        };
        if chunk.is_empty() {
            continue;
        }
        if chunk.len() > limit - len {
            return Err(ApiError::too_large());
        }
        if len == 0 {
            len = chunk.len();
            first = Some(chunk);
            continue;
        }
        len += chunk.len();
        // Coalesce as frames arrive; one-byte chunks must not accumulate per-frame state.
        if len > assembled.capacity() {
            let capacity = size_hint
                .max(len)
                .max(assembled.capacity().saturating_mul(2))
                .min(limit);
            assembled
                .try_reserve_exact(capacity - assembled.len())
                .map_err(|_| ApiError::unavailable())?;
        }
        if let Some(first) = first.take() {
            assembled.extend_from_slice(&first);
        }
        assembled.extend_from_slice(&chunk);
    }
    let bytes = first.unwrap_or_else(|| Bytes::from(assembled));
    if media_type.is_none() && !bytes.is_empty() {
        return Err(ApiError::invalid());
    }
    Ok(bytes)
}
