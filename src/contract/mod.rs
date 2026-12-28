mod dav;
mod sessions;

use crate::{
    auth::{Broker, Github, Official},
    http::{Service, router},
    legal::Legal,
    storage::Sqlite,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use tokio::{net::TcpListener, sync::Semaphore};
use tower::ServiceExt;

const UPSTREAM: &str = "gh_mock_never_persist_this_secret";
const OTHER: &str = "gh_mock_another_person";
const NAME: &str = "name_never_persist_in_clear";
const DATA: &str = "secret_upload_never_persist_in_clear";
async fn github(request: Request<Body>) -> Response {
    let (head, body) = request.into_parts();
    assert_eq!(head.method, "POST");
    let data = to_bytes(body, 8192).await.unwrap();
    if head.uri.path() == "/login/oauth/access_token" {
        let form: std::collections::HashMap<String, String> =
            serde_urlencoded::from_bytes(&data).unwrap();
        assert_eq!(form["code"], "mock-github-code");
        assert_eq!(
            form["redirect_uri"],
            "https://apic.openless.top/auth/sync/pkce/callback"
        );
        assert_eq!(form["code_verifier"].len(), 43);
        assert_eq!(form["client_secret"], "appsecret");
        return json!({"access_token":UPSTREAM}).to_string().into_response();
    }
    assert_eq!(head.uri.path(), "/applications/example/token");
    assert_eq!(
        head.headers["authorization"],
        "Basic ZXhhbXBsZTphcHBzZWNyZXQ="
    );
    let input: Value = serde_json::from_slice(&data).unwrap();
    let (id, client) = match input["access_token"].as_str().unwrap() {
        UPSTREAM => (87196542, "example"),
        OTHER => (13579246, "example"),
        "wrong-app" => (87196542, "foreign"),
        "bad" => return StatusCode::NOT_FOUND.into_response(),
        value if value == format!("{}+/=", "x".repeat(4093)) => (87196542, "example"),
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    json!({"app":{"client_id":client},"user":{"id":id,"login":"private_name"},"token":UPSTREAM})
        .to_string()
        .into_response()
}
async fn listen(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}
async fn application(path: &Path, quota: u64, limit: u32) -> Router {
    let origin = listen(Router::new().fallback(github)).await;
    let store = Arc::new(Sqlite::open(path, &[55; 32], quota).unwrap());
    router(Service {
        broker: Broker {
            accounts: store.clone(),
            verifier: Arc::new(Official {
                accounts: store.clone(),
                provider: Box::new(Github::mock(&origin)),
            }),
            origin: "https://apic.openless.top".into(),
            ttl: 900,
            pending: Default::default(),
        },
        documents: store,
        legal: Legal {
            revision: "test".into(),
            source: Default::default(),
        },
        max_object: 1024,
        limit,
        auth_limit: 100,
        capacity: Semaphore::new(16),
    })
}
struct Reply {
    headers: HeaderMap,
    body: String,
}
impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
    fn etag(&self) -> &str {
        self.headers["etag"].to_str().unwrap()
    }
}
async fn call(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: &str,
    status: u16,
) -> Reply {
    let mut request = Request::builder().method(method).uri(path);
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"))
    }
    for &(key, value) in headers {
        request = request.header(key, value)
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), status, "{method} expected {status}");
    let (parts, body) = response.into_parts();
    Reply {
        headers: parts.headers,
        body: String::from_utf8(to_bytes(body, 65536).await.unwrap().to_vec()).unwrap(),
    }
}
async fn post(app: &Router, name: &str, input: Value, status: u16) -> Reply {
    call(
        app,
        "POST",
        &format!("/auth/sync/{name}"),
        "",
        &[],
        &input.to_string(),
        status,
    )
    .await
}
async fn login(app: &Router, token: &str) -> Value {
    post(
        app,
        "github",
        json!({"githubAccessToken":token,"deviceLabelHash":"unrecorded_device"}),
        200,
    )
    .await
    .json()
}
fn credentials(ticket: &Value) -> (&str, String) {
    (
        ticket["accessToken"].as_str().unwrap(),
        format!("/dav/{}/", ticket["tenantId"].as_str().unwrap()),
    )
}
