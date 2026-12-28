use super::{Service, read};
use crate::{BAD, Failure, INTERNAL, MISSING, Result, UNAUTHORIZED, auth::opaque, blocking};
use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode, header},
    response::{IntoResponse, Response},
};
use reqwest::Url;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Login {
    github_access_token: String,
    device_label_hash: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Start {
    #[serde(alias = "challenge", alias = "code_challenge")]
    code_challenge: String,
    #[serde(alias = "code_challenge_method")]
    code_challenge_method: Option<String>,
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: String,
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Exchange {
    code: String,
    #[serde(alias = "codeVerifier", alias = "code_verifier")]
    verifier: String,
}

async fn parse<T: DeserializeOwned>(body: Body) -> Result<T> {
    let bytes = Zeroizing::new(read(body, 8192).await?);
    serde_json::from_slice(&bytes).map_err(|_| BAD)
}
fn json(value: impl Serialize) -> Result<Response> {
    let bytes = Bytes::from_owner(Zeroizing::new(
        serde_json::to_vec(&value).map_err(|_| INTERNAL)?,
    ));
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}
pub async fn dispatch(service: &Service, request: Request<Body>) -> Result<Response> {
    let (head, body) = request.into_parts();
    let broker = &service.broker;
    let provider = broker.verifier.provider();
    let path = head.uri.path().strip_prefix("/auth/sync/").ok_or(MISSING)?;
    let method = head.method.as_str();
    if path != "pkce/callback" && head.uri.query().is_some() {
        return Err(BAD);
    }
    if (method, path) == ("GET", "capabilities") {
        let methods = if provider.is_some() {
            vec!["github_token", "github_pkce"]
        } else {
            vec!["static"]
        };
        return json(
            json!({"protocol":"openless-webdav-e2ee-v1","davBasePath":"/dav/",
            "authMethods":methods,"githubClientId":provider.map(|p|p.client_id()),
            "maxObjectBytes":service.max_object,"tokenTtlSeconds":if provider.is_some(){broker.ttl}else{0}}),
        );
    }
    let provider = provider.ok_or(MISSING)?;
    let accounts = broker.accounts.clone();
    if matches!(path, "session" | "sessions") || path.starts_with("sessions/") {
        let grant = service.authenticate(&head.headers).await?;
        if (method, path) == ("GET", "sessions") {
            let sessions = blocking(move || accounts.sessions(&grant)).await?;
            return json(json!({"sessions":sessions}));
        }
        if method != "DELETE" {
            return Err(Failure(StatusCode::METHOD_NOT_ALLOWED));
        }
        let id = if path == "session" {
            grant.session.clone().ok_or(UNAUTHORIZED)?
        } else {
            path.strip_prefix("sessions/")
                .filter(|id| opaque(id))
                .ok_or(BAD)?
                .to_string()
        };
        blocking(move || accounts.revoke(&grant, &id)).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if head.headers.contains_key(header::AUTHORIZATION) {
        return Err(BAD);
    }
    let limit = service.auth_limit;
    blocking(move || accounts.rate("auth", limit)).await?;
    let redirect = format!("{}/auth/sync/pkce/callback", broker.origin);
    match (method, path) {
        ("POST", "github") => {
            let mut login: Login = parse(body).await?;
            if login.device_label_hash.as_ref().is_some_and(|v| !opaque(v)) {
                return Err(BAD);
            }
            let token = Zeroizing::new(std::mem::take(&mut login.github_access_token));
            let id = provider.verify(token).await?;
            json(broker.issue(id).await?)
        }
        ("POST", "pkce/start") => {
            let input: Start = parse(body).await?;
            if input.code_challenge_method.as_deref().unwrap_or("S256") != "S256" {
                return Err(BAD);
            }
            let (state, challenge) = broker.pending.start(input.code_challenge)?;
            let mut url =
                Url::parse("https://github.com/login/oauth/authorize").map_err(|_| INTERNAL)?;
            url.query_pairs_mut().extend_pairs([
                ("client_id", provider.client_id()),
                ("redirect_uri", &redirect),
                ("state", &state),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
                ("scope", ""),
            ]);
            json(json!({"authorizationUrl":url.as_str(),"state":state}))
        }
        ("GET", "pkce/callback") => {
            let callback: Callback =
                serde_urlencoded::from_str(head.uri.query().ok_or(BAD)?).map_err(|_| BAD)?;
            if !opaque(&callback.code) {
                return Err(BAD);
            }
            let login = broker.pending.callback(&callback.state)?;
            let id = provider
                .callback(callback.code, redirect, login.github_verifier)
                .await?;
            let code = broker.pending.confirmed(id, login.client_challenge)?;
            let location = format!(
                "openless://auth/sync/callback?code={code}&state={}",
                callback.state
            );
            Ok((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
        }
        ("POST", "exchange") => {
            let input: Exchange = parse(body).await?;
            let id = broker.pending.exchange(&input.code, &input.verifier)?;
            json(broker.issue(id).await?)
        }
        _ => Err(MISSING),
    }
}
