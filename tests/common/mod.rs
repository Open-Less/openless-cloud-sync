#![allow(dead_code)]
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use openless_cloud_sync::{
    auth::{Account, IdentityVerifier, StaticTokenVerifier, VerifyFuture},
    config::{AuthConfig, AuthMode, Config},
    error::ApiError,
    protocol::{
        AEAD, CODEC, ED25519_SIGNATURE_BYTES, KEM_CIPHERTEXT_BYTES, MIN_CIPHERTEXT,
        ML_DSA_SIGNATURE_BYTES, PAYLOAD_SCHEMA_VERSION, PROFILE, PROTOCOL_VERSION, hash,
    },
    server::{AppState, router},
    store::{SNAPSHOT_PATH, Store},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Arc};
use tower::ServiceExt;
use zeroize::Zeroizing;

pub const TEST_STATIC_TOKEN: &str = "synthetic-self-hosted-bearer-token-at-least-32-bytes";
pub const TEST_SELF_HOSTED_USER_ID: &str = "777";
pub const TEST_SELF_HOSTED_LOGIN: &str = "self-hosted-owner";

struct FakeGithub;
impl IdentityVerifier for FakeGithub {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(async move {
            let (id, login) = match token {
                "github-alice" => ("11", "alice"),
                "github-alice-renamed" => ("11", "new-name"),
                "github-bob" => ("22", "alice"),
                "wrong-app" => return Err(ApiError::new(StatusCode::FORBIDDEN, "wrong_oauth_app")),
                _ => return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated")),
            };
            Ok(Account {
                github_id: id.into(),
                login: login.into(),
            })
        })
    }
}

pub struct Fixture {
    pub app: Router,
    pub store: Store,
    pub dir: tempfile::TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        Self::https(false)
    }

    pub fn https(require_https_proxy: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-v2.db");
        let store = Store::open(&path, AuthMode::Github).unwrap();
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            database: path,
            auth: AuthConfig::Github {
                client_id: "test-app".into(),
                client_secret: "fixture-secret-not-a-real-credential".to_owned().into(),
                allowed_github_ids: HashSet::from(["11".into(), "22".into()]),
                public_access: false,
            },
            allowed_origins: HashSet::from(["https://allowed.example".into()]),
            require_https_proxy,
        };
        let app = router(Arc::new(AppState::new(
            config,
            store.clone(),
            Arc::new(FakeGithub),
        )));
        Self { app, store, dir }
    }

    pub fn token_mode(require_https_proxy: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-v2-token.db");
        let store = Store::open(&path, AuthMode::Token).unwrap();
        let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
            TEST_STATIC_TOKEN.as_bytes(),
        )));
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            database: path,
            auth: AuthConfig::Token {
                token_sha256: digest.clone(),
                user_id: TEST_SELF_HOSTED_USER_ID.into(),
                login: TEST_SELF_HOSTED_LOGIN.into(),
            },
            allowed_origins: HashSet::from(["https://allowed.example".into()]),
            require_https_proxy,
        };
        let verifier = StaticTokenVerifier::new(
            digest,
            TEST_SELF_HOSTED_USER_ID.into(),
            TEST_SELF_HOSTED_LOGIN.into(),
        );
        let app = router(Arc::new(AppState::new(
            config,
            store.clone(),
            Arc::new(verifier),
        )));
        Self { app, store, dir }
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(
                "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
            ));
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let json = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(headers["cache-control"], "no-store");
        Reply {
            status,
            headers,
            body,
            json,
        }
    }

    pub async fn login(&self, github_token: &str) -> String {
        let reply = self
            .request("POST", "/v2/auth/github", Some(github_token), &[], vec![])
            .await;
        assert_eq!(reply.status, 200);
        reply.json["accessToken"].as_str().unwrap().into()
    }

    pub async fn login_token(&self, static_token: &str) -> String {
        let reply = self
            .request("POST", "/v2/auth/token", Some(static_token), &[], vec![])
            .await;
        assert_eq!(reply.status, 200);
        reply.json["accessToken"].as_str().unwrap().into()
    }

    pub async fn meta(&self, token: &str) -> Reply {
        self.request("GET", "/v2/me/vault", Some(token), &[], vec![])
            .await
    }

    pub async fn put(&self, token: &str, tag: &str, value: &Value) -> Reply {
        self.request(
            "PUT",
            SNAPSHOT_PATH,
            Some(token),
            &[
                ("if-match", tag),
                ("idempotency-key", value["operationId"].as_str().unwrap()),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(value).unwrap(),
        )
        .await
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: axum::http::HeaderMap,
    pub body: Vec<u8>,
    pub json: Value,
}

impl Reply {
    pub fn tag(&self) -> &str {
        self.headers["etag"].to_str().unwrap()
    }

    pub fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap()
    }
}

pub fn sample(owner: &str) -> Value {
    let ciphertext = vec![42u8; MIN_CIPHERTEXT];
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "payloadSchemaVersion": PAYLOAD_SCHEMA_VERSION,
        "ownerGithubId": owner,
        "vaultId": uuid::Uuid::new_v4().to_string(),
        "keyId": uuid::Uuid::new_v4().to_string(),
        "baseRevision": "0",
        "revision": "1",
        "operationId": uuid::Uuid::new_v4().to_string(),
        "kind": "create",
        "cryptoProfile": PROFILE,
        "kdf": {
            "name": "argon2id",
            "version": 19,
            "memoryKiB": 65536,
            "iterations": 3,
            "parallelism": 4,
            "salt": URL_SAFE_NO_PAD.encode(uuid::Uuid::new_v4().as_bytes())
        },
        "aead": AEAD,
        "codec": CODEC,
        "nonce": URL_SAFE_NO_PAD.encode([2u8; 24]),
        "kemCiphertext": URL_SAFE_NO_PAD.encode(vec![7u8; KEM_CIPHERTEXT_BYTES]),
        "mlDsaSignature": URL_SAFE_NO_PAD.encode(vec![8u8; ML_DSA_SIGNATURE_BYTES]),
        "ed25519Signature": URL_SAFE_NO_PAD.encode(vec![9u8; ED25519_SIGNATURE_BYTES]),
        "ciphertextSha256": hash(&ciphertext),
        "ciphertext": URL_SAFE_NO_PAD.encode(ciphertext)
    })
}

pub fn next_full(previous: &Value, nonce: u8, kind: &str) -> Value {
    let mut value = previous.clone();
    value.as_object_mut().unwrap().remove("parentSha256");
    value["baseRevision"] = previous["revision"].clone();
    value["revision"] = (previous["revision"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        + 1)
    .to_string()
    .into();
    value["kind"] = kind.into();
    value["operationId"] = uuid::Uuid::new_v4().to_string().into();
    value["nonce"] = URL_SAFE_NO_PAD.encode([nonce; 24]).into();
    let ciphertext = vec![nonce.wrapping_add(10); MIN_CIPHERTEXT];
    value["ciphertextSha256"] = hash(&ciphertext).into();
    value["ciphertext"] = URL_SAFE_NO_PAD.encode(ciphertext).into();
    value
}

pub fn next_delta(previous: &Value, nonce: u8) -> Value {
    let mut value = next_full(previous, nonce, "snapshot");
    value["parentSha256"] = previous["ciphertextSha256"].clone();
    value
}
