mod common;

use common::*;
use openless_cloud_sync::{opaque::MAX_BODY, protocol::hash};
use serde_json::json;
use uuid::Uuid;

const SNAPSHOT: &str = "/v2/me/vault/snapshot";
const VAULT: &str = "/v2/me/vault";

fn wire(
    kind: u8,
    owner: u64,
    vault: Uuid,
    key: Uuid,
    base: u64,
    op: Uuid,
    usage: [u8; 32],
) -> Vec<u8> {
    // Deliberately not a recognized crypto suite: the transport must preserve opaque bytes.
    [
        &b"OLS2"[..],
        &[kind],
        &owner.to_be_bytes(),
        vault.as_bytes(),
        key.as_bytes(),
        &base.to_be_bytes(),
        op.as_bytes(),
        &usage,
        b"\xffclient-only",
    ]
    .concat()
}

async fn put(f: &Fixture, token: &str, tag: &str, op: Uuid, body: Vec<u8>) -> Reply {
    f.request(
        "PUT",
        SNAPSHOT,
        Some(token),
        &[
            ("content-type", "application/octet-stream"),
            ("if-match", tag),
            ("idempotency-key", &op.to_string()),
        ],
        body,
    )
    .await
}

async fn head(f: &Fixture, token: &str) -> Reply {
    f.request("GET", VAULT, Some(token), &[], vec![]).await
}

#[tokio::test]
async fn opaque_lifecycle_isolated_replayable_and_pinned_through_tombstone() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let bob = f.login("github-bob").await;
    let empty = head(&f, &token).await;
    let (v, k, op) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let body = wire(0, 11, v, k, 0, op, [0; 32]);
    let capability = f
        .request("GET", "/v2/capabilities", None, &[], vec![])
        .await;
    assert_eq!(
        capability.json,
        json!({"protocolVersion":2,"maxBlobBytes":16777232,"maxBodyBytes":16777333})
    );
    assert_eq!(
        put(&f, &bob, empty.tag(), op, body.clone()).await.code(),
        "owner_mismatch"
    );
    assert_eq!(
        put(&f, &token, empty.tag(), op, body[..100].into())
            .await
            .code(),
        "invalid_request"
    );
    assert_eq!(
        put(&f, &token, empty.tag(), op, vec![0; MAX_BODY + 1])
            .await
            .status,
        413
    );
    let receipt = put(&f, &token, empty.tag(), op, body.clone()).await;
    assert_eq!(receipt.status, 200);
    assert_eq!(receipt.json["ciphertextSha256"], hash(&body[101..]));
    let replay = put(&f, &token, empty.tag(), op, body.clone()).await;
    assert_eq!(receipt.json, replay.json);
    assert_eq!(replay.headers["idempotency-replayed"], "true");
    let active = head(&f, &token).await;
    assert_eq!(active.json["protocolVersion"], 2);
    assert!(active.json["payloadSchemaVersion"].is_null());
    assert_eq!(f.meta(&token).await.code(), "unsupported_protocol");
    assert_eq!(f.usage_meta(&token).await.code(), "unsupported_protocol");
    assert_eq!(
        f.request(
            "GET",
            SNAPSHOT,
            Some(&token),
            &[("if-match", empty.tag())],
            vec![]
        )
        .await
        .status,
        412
    );
    let got = f
        .request(
            "GET",
            SNAPSHOT,
            Some(&token),
            &[("if-match", active.tag())],
            vec![],
        )
        .await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body, body);
    assert_eq!(
        f.request(
            "GET",
            SNAPSHOT,
            Some(&bob),
            &[("if-match", active.tag())],
            vec![]
        )
        .await
        .code(),
        "revision_conflict"
    );
    assert_eq!(
        f.request(
            "GET",
            &format!("/v2/me/operations/{op}"),
            Some(&bob),
            &[],
            vec![]
        )
        .await
        .status,
        404
    );
    assert_eq!(
        f.request(
            "GET",
            &format!("/v2/me/operations/{op}"),
            Some(&token),
            &[],
            vec![]
        )
        .await
        .json,
        receipt.json
    );
    assert_eq!(
        f.operation(&token, false, &json!(op.to_string()))
            .await
            .status,
        404
    );
    let next_id = Uuid::new_v4();
    let mut changed = body.clone();
    changed[101] ^= 1;
    assert_eq!(
        put(&f, &token, empty.tag(), op, changed).await.code(),
        "idempotency_key_reused"
    );
    assert_eq!(
        put(
            &f,
            &token,
            active.tag(),
            next_id,
            wire(1, 11, Uuid::new_v4(), k, 1, next_id, [0; 32])
        )
        .await
        .status,
        412
    );
    assert_eq!(
        put(
            &f,
            &token,
            active.tag(),
            next_id,
            wire(1, 11, v, Uuid::new_v4(), 1, next_id, [0; 32])
        )
        .await
        .code(),
        "key_epoch_changed"
    );
    let next = wire(1, 11, v, k, 1, next_id, [0; 32]);
    let competing_id = Uuid::new_v4();
    let (one, two) = tokio::join!(
        put(&f, &token, active.tag(), next_id, next),
        put(
            &f,
            &token,
            active.tag(),
            competing_id,
            wire(1, 11, v, k, 1, competing_id, [0; 32])
        )
    );
    assert_eq!(
        (one.status.min(two.status), one.status.max(two.status)),
        (200, 412)
    );
    let rekey = Uuid::new_v4();
    let k2 = Uuid::new_v4();
    let active = head(&f, &token).await;
    assert_eq!(
        put(
            &f,
            &token,
            active.tag(),
            rekey,
            wire(2, 11, v, k2, 2, rekey, [0; 32])
        )
        .await
        .status,
        200
    );
    let active = head(&f, &token).await;
    let delete_id = Uuid::new_v4().to_string();
    let delete = json!({"protocolVersion":2,"baseRevision":"3","operationId":delete_id,"expectedVaultId":v.to_string()});
    assert_eq!(
        f.json_mutation("DELETE", VAULT, &token, active.tag(), &delete_id, &delete)
            .await
            .status,
        200
    );
    let tomb = head(&f, &token).await;
    assert_eq!(tomb.json["state"], "deleted");
    assert_eq!(tomb.json["protocolVersion"], 2);
    let mut legacy = sample("11");
    legacy["baseRevision"] = json!("4");
    legacy["revision"] = json!("5");
    assert_eq!(
        f.put(&token, tomb.tag(), &legacy).await.code(),
        "unsupported_protocol"
    );
    let op2 = Uuid::new_v4();
    assert_eq!(
        put(
            &f,
            &token,
            tomb.tag(),
            op2,
            wire(0, 11, v, k2, 4, op2, [0; 32])
        )
        .await
        .code(),
        "invalid_crypto_header"
    );
    assert_eq!(
        put(
            &f,
            &token,
            tomb.tag(),
            op2,
            wire(0, 11, Uuid::new_v4(), Uuid::new_v4(), 4, op2, [0; 32])
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn migration_requires_both_legacy_heads_and_rolls_back_on_failure() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let create = sample("11");
    let before = f.meta(&token).await;
    let receipt = f.put(&token, before.tag(), &create).await;
    assert_eq!(receipt.status, 200);
    let legacy = f.meta(&token).await;
    assert_eq!(head(&f, &token).await.tag(), legacy.tag());
    let empty_usage = f.usage_meta(&token).await;
    let usage = usage_upload(&create, 0, 8);
    assert_eq!(
        f.usage_put(&token, empty_usage.tag(), &usage).await.status,
        200
    );
    let actual_usage = f.usage_meta(&token).await;
    let op = Uuid::new_v4();
    let key = Uuid::new_v4();
    let vault = create["vaultId"].as_str().unwrap().parse().unwrap();
    let usage_digest = |tag: &str| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, tag.as_bytes())
            .as_ref()
            .try_into()
            .unwrap()
    };
    let stale = wire(3, 11, vault, key, 1, op, usage_digest(empty_usage.tag()));
    assert_eq!(put(&f, &token, legacy.tag(), op, stale).await.status, 412);
    let body = wire(3, 11, vault, key, 1, op, usage_digest(actual_usage.tag()));
    let db = rusqlite::Connection::open(f.dir.path().join("sync.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_v2 BEFORE INSERT ON opaque_operations BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert_eq!(
        put(&f, &token, legacy.tag(), op, body.clone()).await.status,
        503
    );
    assert_eq!(f.meta(&token).await.tag(), legacy.tag());
    assert_eq!(
        f.usage_download(&token, actual_usage.tag()).await.json,
        usage
    );
    db.execute_batch("DROP TRIGGER fail_v2;").unwrap();
    let result = put(&f, &token, legacy.tag(), op, body.clone()).await;
    assert_eq!(result.status, 200);
    assert_eq!(result.json["kind"], "upgrade");
    assert_eq!(
        f.put(&token, before.tag(), &create).await.json,
        receipt.json
    );
    assert_eq!(
        f.usage_put(&token, empty_usage.tag(), &usage).await.status,
        200
    );
    assert_eq!(
        f.usage_put(&token, actual_usage.tag(), &usage_upload(&create, 1, 9))
            .await
            .code(),
        "unsupported_protocol"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM service_usage", [], |r| r
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
    drop(db);
    let f = f.reopen(openless_cloud_sync::config::UsageMode::Rescue);
    let h = head(&f, &token).await;
    assert_eq!(h.json["revision"], "2");
    assert_eq!(
        f.request(
            "GET",
            SNAPSHOT,
            Some(&token),
            &[("if-match", h.tag())],
            vec![]
        )
        .await
        .body,
        body
    );
}

#[tokio::test]
async fn undrained_downloads_hold_the_same_bounded_request_slots() {
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt;

    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let create = sample("11");
    assert_eq!(
        f.put(&token, f.meta(&token).await.tag(), &create)
            .await
            .status,
        200
    );
    let head = f.meta(&token).await;
    let mut pending = Vec::new();
    for _ in 0..8 {
        let req = Request::builder()
            .uri(VAULT_SNAPSHOT)
            .extension(ConnectInfo(
                "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("if-match", head.tag())
            .body(Body::empty())
            .unwrap();
        let response = f.app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 200);
        pending.push(response);
    }
    assert_eq!(f.meta(&token).await.status, 503);
    drop(pending.pop().unwrap());
    assert_eq!(f.meta(&token).await.status, 200);
}
