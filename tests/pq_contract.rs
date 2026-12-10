mod common;

use common::*;
use openless_cloud_sync::{protocol, usage};
use serde_json::{Value, json};
use uuid::Uuid;

const ROOT: &str = "/v2/me/vault";
const SNAPSHOT: &str = "/v2/me/vault/snapshot";

fn bundle(vault: &Value) -> Value {
    let fixture: Value = serde_json::from_str(include_str!("vectors/v2.json")).unwrap();
    let mut bundle = fixture["bundle"].clone();
    for field in [
        "ownerGithubId",
        "vaultId",
        "keyId",
        "baseRevision",
        "revision",
        "operationId",
        "kind",
    ] {
        bundle[field] = vault[field].clone();
    }
    bundle
}

async fn upload(f: &Fixture, token: &str, tag: &str, body: &Value) -> Reply {
    f.json_mutation(
        "PUT",
        SNAPSHOT,
        token,
        tag,
        body["operationId"].as_str().unwrap(),
        body,
    )
    .await
}

#[tokio::test]
async fn v2_lifecycle_preserves_v1_and_binds_usage_to_the_same_atomic_commit() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let other = f.login("github-bob").await;
    let old = sample("11");
    assert_eq!(
        f.put(&token, f.meta(&token).await.tag(), &old).await.status,
        200
    );
    let v1_tag = f.meta(&token).await.tag().to_owned();
    let v1_usage = usage_upload(&old, 0, 77);
    assert_eq!(
        f.usage_put(&token, f.usage_meta(&token).await.tag(), &v1_usage)
            .await
            .status,
        200
    );
    let v1_usage_tag = f.usage_meta(&token).await.tag().to_owned();
    let mut fresh = bundle(&old);
    let head = f.request("GET", ROOT, Some(&token), &[], vec![]).await;
    assert_eq!(head.json["state"], "empty");
    assert_eq!(head.json["protocolVersion"], 2);
    assert_eq!(
        upload(&f, &token, &v1_tag, &fresh).await.code(),
        "invalid_request"
    );
    assert_eq!(
        upload(&f, &other, head.tag(), &fresh).await.code(),
        "owner_mismatch"
    );
    let result = upload(&f, &token, head.tag(), &fresh).await;
    assert_eq!(result.status, 200);
    assert_eq!(
        upload(&f, &token, head.tag(), &fresh).await.json,
        result.json
    );
    assert_eq!(f.meta(&token).await.tag(), v1_tag);
    assert_eq!(f.usage_meta(&token).await.tag(), v1_usage_tag);
    assert_eq!(
        f.operation(&token, false, &old["operationId"]).await.json["kind"],
        "create"
    );

    let active = f.request("GET", ROOT, Some(&token), &[], vec![]).await;
    let download = f
        .request(
            "GET",
            SNAPSHOT,
            Some(&token),
            &[("if-match", active.tag())],
            vec![],
        )
        .await;
    assert_eq!(download.body, serde_json::to_vec(&fresh).unwrap());
    let mut rotate = bundle(&rekey(&old, 6));
    rotate["kind"] = "key_rotation".into();
    let mut no_usage = rotate.clone();
    no_usage["usage"] = Value::Null;
    assert_eq!(
        upload(&f, &token, active.tag(), &no_usage).await.code(),
        "usage_required"
    );
    assert_eq!(
        upload(&f, &token, head.tag(), &rotate).await.code(),
        "revision_conflict"
    );
    let db = rusqlite::Connection::open(f.dir.path().join("sync.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_pq BEFORE INSERT ON pq_operations BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert_eq!(upload(&f, &token, active.tag(), &rotate).await.status, 503);
    assert_eq!(
        f.request("GET", ROOT, Some(&token), &[], vec![])
            .await
            .tag(),
        active.tag()
    );
    db.execute_batch("DROP TRIGGER fail_pq;").unwrap();
    let committed = upload(&f, &token, active.tag(), &rotate).await;
    assert_eq!(committed.status, 200);
    assert_eq!(committed.json["kind"], "key_rotation");
    let lookup = format!(
        "/v2/me/operations/{}",
        rotate["operationId"].as_str().unwrap()
    );
    let f = f.reopen(openless_cloud_sync::config::UsageMode::Enabled);
    assert_eq!(
        f.request("GET", &lookup, Some(&token), &[], vec![])
            .await
            .json,
        committed.json
    );
    assert_eq!(
        f.request("GET", &lookup, Some(&other), &[], vec![])
            .await
            .status,
        404
    );
    assert_eq!(
        f.operation(&token, false, &rotate["operationId"])
            .await
            .status,
        404
    );
    let latest = f.request("GET", ROOT, Some(&token), &[], vec![]).await;
    fresh["kind"] = "snapshot".into();
    fresh["operationId"] = Uuid::new_v4().to_string().into();
    assert_eq!(
        upload(&f, &token, latest.tag(), &fresh).await.code(),
        "key_epoch_changed"
    );
    let delete = json!({"protocolVersion":2,"baseRevision":"2","operationId":Uuid::new_v4().to_string(),"expectedVaultId":rotate["vaultId"]});
    let deletion = f
        .json_mutation(
            "DELETE",
            ROOT,
            &token,
            latest.tag(),
            delete["operationId"].as_str().unwrap(),
            &delete,
        )
        .await;
    assert_eq!(deletion.status, 200);
    let tombstone = f.request("GET", ROOT, Some(&token), &[], vec![]).await;
    assert_eq!(tombstone.json["revision"], "3");
    assert_eq!(
        f.request(
            "GET",
            SNAPSHOT,
            Some(&token),
            &[("if-match", tombstone.tag())],
            vec![]
        )
        .await
        .code(),
        "vault_deleted"
    );
    assert_eq!(f.meta(&token).await.tag(), v1_tag);
    assert_eq!(f.usage_meta(&token).await.tag(), v1_usage_tag);
}

#[tokio::test]
async fn bounds_and_crypto_profiles_fail_closed() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let head = f.request("GET", ROOT, Some(&token), &[], vec![]).await;
    let original = bundle(&sample("11"));
    for (field, value, code) in [
        ("protocolVersion", json!(1), "unsupported_protocol"),
        (
            "cryptoProfile",
            json!(protocol::PROFILE),
            "invalid_crypto_header",
        ),
        ("kemCiphertext", json!("AAA"), "invalid_crypto_header"),
        (
            "rootSecret",
            json!("secret-must-not-be-accepted"),
            "invalid_request",
        ),
    ] {
        let mut invalid = original.clone();
        invalid[field] = value;
        assert_eq!(upload(&f, &token, head.tag(), &invalid).await.code(), code);
    }
    let mut invalid = original.clone();
    invalid["usage"]["nonce"] = invalid["snapshot"]["nonce"].clone();
    assert_eq!(
        upload(&f, &token, head.tag(), &invalid).await.code(),
        "invalid_crypto_header"
    );
    let mut valid = original;
    for (domain, size) in [
        ("snapshot", protocol::MAX_CIPHERTEXT),
        ("usage", usage::MAX_CIPHERTEXT),
    ] {
        let bytes = vec![3; size];
        valid[domain]["ciphertext"] = URL_SAFE_NO_PAD.encode(&bytes).into();
        valid[domain]["ciphertextSha256"] = protocol::hash(&bytes).into();
    }
    let mut invalid = valid.clone();
    invalid["usage"]["ciphertext"] = URL_SAFE_NO_PAD
        .encode(vec![1; usage::MAX_CIPHERTEXT + 1])
        .into();
    assert_eq!(upload(&f, &token, head.tag(), &invalid).await.status, 413);
    assert_eq!(upload(&f, &token, head.tag(), &valid).await.status, 200);
}
