mod common;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::*;
use openless_cloud_sync::{
    config::{AuthConfig, AuthMode, Config},
    protocol::{
        ED25519_SIGNATURE_BYTES, KEM_CIPHERTEXT_BYTES, MAX_CIPHERTEXT, MAX_DELTA_CIPHERTEXT,
        ML_DSA_SIGNATURE_BYTES, hash,
    },
};
use serde_json::{Value, json};
use std::collections::HashMap;

#[tokio::test]
async fn v1_routes_are_removed_and_capabilities_declare_auth_mode() {
    let f = Fixture::new();
    for (method, path) in [
        ("GET", "/v1/capabilities"),
        ("POST", "/v1/auth/github"),
        ("DELETE", "/v1/auth/session"),
        ("GET", "/v1/me/vault"),
        ("DELETE", "/v1/me/vault"),
        ("GET", "/v1/me/vault/snapshot"),
        ("PUT", "/v1/me/vault/snapshot"),
        (
            "GET",
            "/v1/me/operations/00000000-0000-4000-8000-000000000000",
        ),
    ] {
        let reply = f.request(method, path, None, &[], vec![]).await;
        assert_eq!(reply.status, 404, "{method} {path}");
        assert_eq!(reply.code(), "invalid_request", "{method} {path}");
    }
    let caps = f
        .request("GET", "/v2/capabilities", None, &[], vec![])
        .await;
    assert_eq!(caps.status, 200);
    assert_eq!(caps.json["protocolVersion"], 2);
    assert_eq!(caps.json["authMode"], "github");
    assert_eq!(caps.json["cryptoProfile"], "openless-hybrid-v2");
    assert_eq!(caps.json["githubClientId"], "test-app");
    assert_eq!(
        f.request(
            "POST",
            "/v2/auth/token",
            Some(TEST_STATIC_TOKEN),
            &[],
            vec![]
        )
        .await
        .status,
        404
    );
}

#[tokio::test]
async fn authenticated_roundtrip_replay_rotation_delete_and_recreate() {
    let f = Fixture::new();
    let alice = f.login("github-alice").await;
    let bob = f.login("github-bob").await;
    let empty = f.meta(&alice).await;
    assert_eq!(empty.status, 200);
    assert_eq!(empty.json["protocolVersion"], 2);
    assert_eq!(empty.json["state"], "empty");
    assert_eq!(empty.json["revision"], "0");
    let create = sample("11");
    let upload = f.put(&alice, empty.tag(), &create).await;
    assert_eq!(upload.status, 200);
    assert_eq!(upload.headers["idempotency-replayed"], "false");
    let active = f.meta(&alice).await;
    let download = f
        .request(
            "GET",
            "/v2/me/vault/snapshot",
            Some(&alice),
            &[("if-match", active.tag())],
            vec![],
        )
        .await;
    assert_eq!(download.status, 200);
    assert_eq!(download.tag(), active.tag());
    assert_eq!(download.json, create);
    let unchanged = f
        .request(
            "GET",
            "/v2/me/vault",
            Some(&alice),
            &[("if-none-match", active.tag())],
            vec![],
        )
        .await;
    assert_eq!(unchanged.status, 304);
    assert!(unchanged.body.is_empty());
    assert_eq!(f.meta(&bob).await.json["state"], "empty");
    let renamed = f.login("github-alice-renamed").await;
    assert_eq!(f.meta(&renamed).await.json, active.json);
    let operation_path = format!(
        "/v2/me/operations/{}",
        create["operationId"].as_str().unwrap()
    );
    assert_eq!(
        f.request("GET", &operation_path, Some(&bob), &[], vec![])
            .await
            .status,
        404
    );
    assert_eq!(
        f.request("GET", &operation_path, Some(&alice), &[], vec![])
            .await
            .json,
        upload.json
    );
    let mut change = next_full(&create, 3, "password_change");
    change["keyId"] = uuid::Uuid::new_v4().to_string().into();
    change["kdf"]["salt"] = URL_SAFE_NO_PAD.encode([5; 16]).into();
    assert_eq!(f.put(&alice, active.tag(), &change).await.status, 200);
    let replay = f.put(&renamed, empty.tag(), &create).await;
    assert_eq!(replay.status, 200);
    assert_eq!(replay.headers["idempotency-replayed"], "true");
    assert_eq!(replay.json, upload.json);
    let stale = next_full(&create, 4, "snapshot");
    assert_eq!(
        f.put(&alice, active.tag(), &stale).await.code(),
        "key_epoch_changed"
    );
    let current = f.meta(&alice).await;
    let delete = json!({
        "protocolVersion": 2,
        "baseRevision": "2",
        "operationId": uuid::Uuid::new_v4().to_string(),
        "expectedVaultId": create["vaultId"]
    });
    let headers = [
        ("if-match", current.tag()),
        ("idempotency-key", delete["operationId"].as_str().unwrap()),
        ("content-type", "application/json"),
    ];
    let deleted = f
        .request(
            "DELETE",
            "/v2/me/vault",
            Some(&alice),
            &headers,
            serde_json::to_vec(&delete).unwrap(),
        )
        .await;
    assert_eq!(deleted.status, 200);
    assert_eq!(deleted.json["committedRevision"], "3");
    assert!(deleted.json["ciphertextSha256"].is_null());
    let tombstone = f.meta(&alice).await;
    assert_eq!(tombstone.json["state"], "deleted");
    assert!(tombstone.json["keyId"].is_null());
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/snapshot",
            Some(&alice),
            &[("if-match", tombstone.tag())],
            vec![]
        )
        .await
        .code(),
        "vault_deleted"
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/2",
            Some(&alice),
            &[("if-match", tombstone.tag())],
            vec![]
        )
        .await
        .code(),
        "vault_deleted"
    );
    let mut old_device = next_full(&change, 6, "snapshot");
    old_device["baseRevision"] = "3".into();
    old_device["revision"] = "4".into();
    assert_eq!(
        f.put(&alice, tombstone.tag(), &old_device).await.code(),
        "vault_deleted"
    );
    let replay_delete = f
        .request(
            "DELETE",
            "/v2/me/vault",
            Some(&alice),
            &headers,
            serde_json::to_vec(&delete).unwrap(),
        )
        .await;
    assert_eq!(replay_delete.json, deleted.json);
    let mut recreate = sample("11");
    recreate["baseRevision"] = "3".into();
    recreate["revision"] = "4".into();
    assert_eq!(f.put(&alice, tombstone.tag(), &recreate).await.status, 200);
    let recreated = f.meta(&alice).await;
    assert_eq!(recreated.json["revision"], "4");
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/2",
            Some(&alice),
            &[("if-match", recreated.tag())],
            vec![]
        )
        .await
        .code(),
        "revision_not_found"
    );
    let signed_out = f
        .request("DELETE", "/v2/auth/session", Some(&alice), &[], vec![])
        .await;
    assert_eq!(signed_out.status, 204);
    assert!(signed_out.body.is_empty());
    assert_eq!(f.meta(&alice).await.status, 401);
    assert_eq!(
        f.request("DELETE", "/v2/auth/session", Some(&alice), &[], vec![])
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn incremental_delta_chain_checkpoint_pruning_and_revision_reads() {
    let f = Fixture::new();
    let alice = f.login("github-alice").await;
    let bob = f.login("github-bob").await;
    let empty = f.meta(&alice).await;
    let bob_empty = f.meta(&bob).await;

    // Upload rev 1 (create), then deltas 2..=7.
    let mut history: Vec<Value> = Vec::new();
    let rev1 = sample("11");
    assert_eq!(f.put(&alice, empty.tag(), &rev1).await.status, 200);
    history.push(rev1);

    for nonce in 3u8..=8u8 {
        let meta = f.meta(&alice).await;
        let delta = next_delta(history.last().unwrap(), nonce);
        assert_eq!(f.put(&alice, meta.tag(), &delta).await.status, 200);
        history.push(delta);
    }
    let meta7 = f.meta(&alice).await;
    assert_eq!(meta7.json["revision"], "7");

    // Revision 8 is a multiple of 8, so delta must be rejected.
    let bad_rev8 = next_delta(history.last().unwrap(), 9);
    assert_eq!(
        f.put(&alice, meta7.tag(), &bad_rev8).await.code(),
        "invalid_crypto_header"
    );

    // Revision 8 full checkpoint succeeds and prunes revisions 1..=7 while keeping receipts.
    let rev8 = next_full(history.last().unwrap(), 10, "snapshot");
    assert_eq!(f.put(&alice, meta7.tag(), &rev8).await.status, 200);
    let meta8 = f.meta(&alice).await;
    assert_eq!(meta8.json["revision"], "8");
    for old_rev in 1..=7 {
        let reply = f
            .request(
                "GET",
                &format!("/v2/me/vault/revisions/{old_rev}"),
                Some(&alice),
                &[("if-match", meta8.tag())],
                vec![],
            )
            .await;
        assert_eq!(reply.status, 404, "rev {old_rev} should be pruned");
        assert_eq!(reply.code(), "revision_not_found");
    }
    // Receipt from rev 2 delta is still retained after pruning.
    assert_eq!(
        f.request(
            "GET",
            &format!(
                "/v2/me/operations/{}",
                history[1]["operationId"].as_str().unwrap()
            ),
            Some(&alice),
            &[],
            vec![]
        )
        .await
        .status,
        200
    );

    // Chain of 1 full checkpoint (rev 8) + 7 deltas (rev 9..=15) succeeds.
    let mut chain = vec![rev8];
    for nonce in 11u8..=17u8 {
        let meta = f.meta(&alice).await;
        let delta = next_delta(chain.last().unwrap(), nonce);
        assert_eq!(f.put(&alice, meta.tag(), &delta).await.status, 200);
        chain.push(delta);
    }
    let meta15 = f.meta(&alice).await;
    assert_eq!(meta15.json["revision"], "15");

    // Every revision 8..=15 is readable with the latest ETag and returns the same latest ETag.
    for (idx, expected) in chain.iter().enumerate() {
        let rev_num = 8 + idx;
        let reply = f
            .request(
                "GET",
                &format!("/v2/me/vault/revisions/{rev_num}"),
                Some(&alice),
                &[("if-match", meta15.tag())],
                vec![],
            )
            .await;
        assert_eq!(reply.status, 200, "rev {rev_num}");
        assert_eq!(reply.tag(), meta15.tag());
        assert_eq!(reply.json, *expected);
    }

    // Revision fetch rejects missing If-Match, stale ETag, leading zero, zero, and cross-account reads.
    assert_eq!(
        f.request("GET", "/v2/me/vault/revisions/8", Some(&alice), &[], vec![])
            .await
            .status,
        428
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/8",
            Some(&alice),
            &[("if-match", meta8.tag())],
            vec![]
        )
        .await
        .code(),
        "revision_conflict"
    );
    for invalid_rev in ["0", "08", "abc", "8/extra", ""] {
        assert_eq!(
            f.request(
                "GET",
                &format!("/v2/me/vault/revisions/{invalid_rev}"),
                Some(&alice),
                &[("if-match", meta15.tag())],
                vec![]
            )
            .await
            .code(),
            "invalid_request",
            "rev={invalid_rev}"
        );
    }
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/8",
            Some(&bob),
            &[("if-match", bob_empty.tag())],
            vec![]
        )
        .await
        .code(),
        "vault_empty"
    );

    // Revision 16 delta is rejected (multiple of 8 and depth == 7).
    let bad_rev16 = next_delta(chain.last().unwrap(), 18);
    assert_eq!(
        f.put(&alice, meta15.tag(), &bad_rev16).await.code(),
        "invalid_crypto_header"
    );

    // Password change (full checkpoint at rev 16) prunes chain 8..=15.
    let mut rotate = next_full(chain.last().unwrap(), 19, "password_change");
    rotate["keyId"] = uuid::Uuid::new_v4().to_string().into();
    rotate["kdf"]["salt"] = URL_SAFE_NO_PAD.encode([25; 16]).into();
    assert_eq!(f.put(&alice, meta15.tag(), &rotate).await.status, 200);
    let meta16 = f.meta(&alice).await;
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/15",
            Some(&alice),
            &[("if-match", meta16.tag())],
            vec![]
        )
        .await
        .code(),
        "revision_not_found"
    );

    // Full snapshot at non-multiple-of-8 (rev 18) also prunes delta rev 17 while keeping receipt.
    let delta17 = next_delta(&rotate, 20);
    assert_eq!(f.put(&alice, meta16.tag(), &delta17).await.status, 200);
    let meta17 = f.meta(&alice).await;
    let full18 = next_full(&delta17, 21, "snapshot");
    assert_eq!(f.put(&alice, meta17.tag(), &full18).await.status, 200);
    let meta18 = f.meta(&alice).await;
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault/revisions/17",
            Some(&alice),
            &[("if-match", meta18.tag())],
            vec![]
        )
        .await
        .code(),
        "revision_not_found"
    );
    assert_eq!(
        f.request(
            "GET",
            &format!(
                "/v2/me/operations/{}",
                delta17["operationId"].as_str().unwrap()
            ),
            Some(&alice),
            &[],
            vec![]
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn delta_validation_and_size_boundaries_are_enforced() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let empty = f.meta(&token).await;

    // Create with parentSha256 or explicit null must fail.
    let mut create_with_parent = sample("11");
    create_with_parent["parentSha256"] = json!("a".repeat(64));
    assert_eq!(
        f.put(&token, empty.tag(), &create_with_parent).await.code(),
        "invalid_crypto_header"
    );
    let mut create_with_null = sample("11");
    create_with_null["parentSha256"] = Value::Null;
    assert_eq!(
        f.put(&token, empty.tag(), &create_with_null).await.code(),
        "invalid_request"
    );

    let rev1 = sample("11");
    assert_eq!(f.put(&token, empty.tag(), &rev1).await.status, 200);
    let meta1 = f.meta(&token).await;

    // Mismatched or uppercase parentSha256 fails.
    let mut mismatch = next_delta(&rev1, 3);
    mismatch["parentSha256"] = json!("0".repeat(64));
    assert_eq!(
        f.put(&token, meta1.tag(), &mismatch).await.code(),
        "invalid_crypto_header"
    );
    let mut upper = next_delta(&rev1, 4);
    upper["parentSha256"] = json!(
        rev1["ciphertextSha256"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase()
    );
    assert_eq!(
        f.put(&token, meta1.tag(), &upper).await.code(),
        "invalid_crypto_header"
    );

    // password_change cannot carry parentSha256.
    let mut rotate_delta = next_delta(&rev1, 5);
    rotate_delta["kind"] = "password_change".into();
    rotate_delta["keyId"] = uuid::Uuid::new_v4().to_string().into();
    rotate_delta["kdf"]["salt"] = URL_SAFE_NO_PAD.encode([9; 16]).into();
    assert_eq!(
        f.put(&token, meta1.tag(), &rotate_delta).await.code(),
        "invalid_crypto_header"
    );

    // Delta exceeding 524,304 bytes returns 413; exact 524,304 bytes succeeds.
    let mut too_big_delta = next_delta(&rev1, 6);
    let oversized = vec![42u8; MAX_DELTA_CIPHERTEXT + 65_536];
    too_big_delta["ciphertextSha256"] = hash(&oversized).into();
    too_big_delta["ciphertext"] = URL_SAFE_NO_PAD.encode(&oversized).into();
    assert_eq!(
        f.put(&token, meta1.tag(), &too_big_delta).await.code(),
        "payload_too_large"
    );

    let mut exact_delta = next_delta(&rev1, 7);
    let exact = vec![42u8; MAX_DELTA_CIPHERTEXT];
    exact_delta["ciphertextSha256"] = hash(&exact).into();
    exact_delta["ciphertext"] = URL_SAFE_NO_PAD.encode(&exact).into();
    assert_eq!(f.put(&token, meta1.tag(), &exact_delta).await.status, 200);
    assert_eq!(
        f.meta(&token).await.json["ciphertextBytes"],
        MAX_DELTA_CIPHERTEXT
    );
}

#[tokio::test]
async fn invalid_input_and_pq_fields_never_change_vault() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let empty = f.meta(&token).await;
    let sample = sample("11");
    for (field, value, code) in [
        ("ownerGithubId", json!("22"), "owner_mismatch"),
        ("protocolVersion", json!(1), "unsupported_protocol"),
        ("payloadSchemaVersion", json!(2), "unsupported_protocol"),
        ("nonce", json!("AAAA"), "invalid_crypto_header"),
        (
            "cryptoProfile",
            json!("argon2id-xchacha20poly1305-v1"),
            "invalid_crypto_header",
        ),
        ("codec", json!("json-pad64k-v1"), "invalid_crypto_header"),
        (
            "kemCiphertext",
            json!(URL_SAFE_NO_PAD.encode(vec![7u8; KEM_CIPHERTEXT_BYTES - 1])),
            "invalid_crypto_header",
        ),
        (
            "kemCiphertext",
            json!(format!(
                "{}=",
                URL_SAFE_NO_PAD.encode(vec![7u8; KEM_CIPHERTEXT_BYTES])
            )),
            "invalid_crypto_header",
        ),
        (
            "mlDsaSignature",
            json!(URL_SAFE_NO_PAD.encode(vec![8u8; ML_DSA_SIGNATURE_BYTES + 1])),
            "invalid_crypto_header",
        ),
        (
            "ed25519Signature",
            json!(URL_SAFE_NO_PAD.encode(vec![9u8; ED25519_SIGNATURE_BYTES - 1])),
            "invalid_crypto_header",
        ),
        (
            "ciphertextSha256",
            json!("0".repeat(64)),
            "invalid_crypto_header",
        ),
        ("revision", json!("01"), "invalid_request"),
        (
            "baseRevision",
            json!("18446744073709551616"),
            "invalid_request",
        ),
        ("revision", json!(2), "invalid_request"),
        (
            "vaultId",
            json!("A86D53AB-B1E1-4C22-A5D8-1A06AF6CD9FF"),
            "invalid_request",
        ),
        ("password", json!("must-not-be-accepted"), "invalid_request"),
    ] {
        let mut bad = sample.clone();
        bad[field] = value;
        let reply = f.put(&token, empty.tag(), &bad).await;
        assert_eq!(reply.code(), code, "field {field}");
        assert!(
            !String::from_utf8(reply.body)
                .unwrap()
                .contains("must-not-be-accepted")
        );
    }
    // Missing each required PQ field must fail.
    for pq_field in ["kemCiphertext", "mlDsaSignature", "ed25519Signature"] {
        let mut missing = sample.clone();
        missing.as_object_mut().unwrap().remove(pq_field);
        assert_eq!(
            f.put(&token, empty.tag(), &missing).await.code(),
            "invalid_request",
            "missing {pq_field}"
        );
    }
    // Non-canonical trailing bits in ed25519Signature (last base64url char of 64-byte input must have zero low 4 bits).
    let mut non_canonical = sample.clone();
    let mut sig = URL_SAFE_NO_PAD.encode(vec![0u8; ED25519_SIGNATURE_BYTES]);
    sig.replace_range(sig.len() - 1..sig.len(), "B");
    non_canonical["ed25519Signature"] = sig.into();
    assert_eq!(
        f.put(&token, empty.tag(), &non_canonical).await.code(),
        "invalid_crypto_header"
    );

    let mut bad = sample.clone();
    bad["kdf"]["parallelism"] = json!(1);
    assert_eq!(
        f.put(&token, empty.tag(), &bad).await.code(),
        "invalid_crypto_header"
    );
    let body = serde_json::to_string(&sample).unwrap();
    for duplicate in [
        body.replacen("{", "{\"protocolVersion\":2,", 1),
        body.replace("\"iterations\":3", "\"iterations\":3,\"iterations\":3"),
    ] {
        let reply = f
            .request(
                "PUT",
                "/v2/me/vault/snapshot",
                Some(&token),
                &[
                    ("if-match", empty.tag()),
                    ("idempotency-key", sample["operationId"].as_str().unwrap()),
                    ("content-type", "application/json"),
                ],
                duplicate.into_bytes(),
            )
            .await;
        assert_eq!(reply.code(), "invalid_request");
    }
    assert_eq!(f.meta(&token).await.json, empty.json);
}

#[tokio::test]
async fn preconditions_sizes_media_origins_and_https_are_enforced() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let sample = sample("11");
    let bytes = serde_json::to_vec(&sample).unwrap();
    let id = sample["operationId"].as_str().unwrap();
    assert_eq!(
        f.request("GET", "/v2/me/vault/snapshot", Some(&token), &[], vec![])
            .await
            .status,
        428
    );
    for tag in ["*", "W/\"weak\"", "\"a\",\"b\""] {
        assert_eq!(
            f.request(
                "GET",
                "/v2/me/vault/snapshot",
                Some(&token),
                &[("if-match", tag)],
                vec![]
            )
            .await
            .status,
            400
        );
    }
    assert_eq!(
        f.request(
            "PUT",
            "/v2/me/vault/snapshot",
            Some(&token),
            &[("idempotency-key", id)],
            bytes.clone()
        )
        .await
        .status,
        415
    );
    assert_eq!(
        f.request(
            "PUT",
            "/v2/me/vault/snapshot",
            Some(&token),
            &[
                ("idempotency-key", id),
                ("content-length", "25165825"),
                ("content-type", "application/json")
            ],
            vec![]
        )
        .await
        .status,
        413
    );
    assert_eq!(
        f.request(
            "DELETE",
            "/v2/me/vault",
            Some(&token),
            &[
                ("idempotency-key", id),
                ("content-type", "application/json")
            ],
            vec![32; 8193]
        )
        .await
        .status,
        413
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault",
            Some(&token),
            &[("origin", "https://evil.example")],
            vec![]
        )
        .await
        .status,
        400
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault?ownerGithubId=22",
            Some(&token),
            &[],
            vec![]
        )
        .await
        .status,
        400
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/me/vault",
            None,
            &[("x-dev-user", "11"), ("cookie", "session=anything")],
            vec![]
        )
        .await
        .status,
        401
    );
    let cors = f
        .request(
            "OPTIONS",
            "/v2/me/vault",
            None,
            &[
                ("origin", "https://allowed.example"),
                ("access-control-request-method", "PUT"),
                ("access-control-request-headers", "Authorization,If-Match"),
            ],
            vec![],
        )
        .await;
    assert_eq!(cors.status, 204);
    assert_eq!(
        cors.headers["access-control-allow-origin"],
        "https://allowed.example"
    );
    let f = Fixture::https(true);
    assert_eq!(
        f.request("GET", "/v2/capabilities", None, &[], vec![])
            .await
            .status,
        400
    );
    assert_eq!(
        f.request(
            "GET",
            "/v2/capabilities",
            None,
            &[("x-forwarded-proto", "https"), ("x-real-ip", "192.0.2.10")],
            vec![]
        )
        .await
        .status,
        200
    );
    assert_eq!(
        f.request(
            "POST",
            "/v2/auth/github",
            Some("github-alice"),
            &[
                ("x-forwarded-proto", "https,http"),
                ("x-real-ip", "192.0.2.10")
            ],
            vec![]
        )
        .await
        .status,
        400
    );
}

#[tokio::test]
async fn nonce_reuse_and_changed_requests_cannot_commit() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let empty = f.meta(&token).await;
    let create = sample("11");
    assert_eq!(f.put(&token, empty.tag(), &create).await.status, 200);
    let active = f.meta(&token).await;
    let repeat_nonce = next_full(&create, 2, "snapshot");
    assert_eq!(
        f.put(&token, active.tag(), &repeat_nonce).await.code(),
        "invalid_crypto_header"
    );
    let snapshot = next_delta(&create, 3);
    assert_eq!(f.put(&token, active.tag(), &snapshot).await.status, 200);
    let reused = next_delta(&snapshot, 2);
    let latest = f.meta(&token).await;
    assert_eq!(
        f.put(&token, latest.tag(), &reused).await.code(),
        "invalid_crypto_header"
    );
    let mut altered = create.clone();
    altered["nonce"] = URL_SAFE_NO_PAD.encode([8; 24]).into();
    assert_eq!(
        f.put(&token, empty.tag(), &altered).await.code(),
        "idempotency_key_reused"
    );
    assert_eq!(
        f.put(&token, latest.tag(), &create).await.code(),
        "idempotency_key_reused"
    );
    let mut rotate = next_full(&snapshot, 5, "password_change");
    assert_eq!(
        f.put(&token, latest.tag(), &rotate).await.code(),
        "invalid_crypto_header"
    );
    rotate["keyId"] = uuid::Uuid::new_v4().to_string().into();
    assert_eq!(
        f.put(&token, latest.tag(), &rotate).await.code(),
        "invalid_crypto_header"
    );
    assert_eq!(f.meta(&token).await.json["revision"], "2");
}

#[tokio::test]
async fn limits_expiry_and_auth_exchange_are_real() {
    let f = Fixture::new();
    assert_eq!(
        f.request("POST", "/v2/auth/github", Some("wrong-app"), &[], vec![])
            .await
            .code(),
        "wrong_oauth_app"
    );
    assert_eq!(
        f.request("POST", "/v2/auth/github", Some("invalid"), &[], vec![])
            .await
            .status,
        401
    );
    let token = f.login("github-alice").await;
    let db = rusqlite::Connection::open(f.dir.path().join("sync-v2.db")).unwrap();
    db.execute(
        "UPDATE sessions_v2 SET expires_at=?1",
        [time::OffsetDateTime::now_utc().unix_timestamp() - 1],
    )
    .unwrap();
    assert_eq!(f.meta(&token).await.code(), "session_expired");
    let token = f.login("github-alice").await;
    for _ in 0..120 {
        assert_eq!(f.meta(&token).await.status, 200);
    }
    let limited = f.meta(&token).await;
    assert_eq!(limited.status, 429);
    assert!(
        limited.headers["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    for _ in 0..16 {
        assert_eq!(
            f.request("POST", "/v2/auth/github", Some("invalid"), &[], vec![])
                .await
                .status,
            401
        );
    }
    assert_eq!(
        f.request("POST", "/v2/auth/github", Some("github-alice"), &[], vec![])
            .await
            .status,
        429
    );
}

#[tokio::test]
async fn token_mode_exchanges_static_bearer_and_isolates_from_github() {
    let f = Fixture::token_mode(false);
    let caps = f
        .request("GET", "/v2/capabilities", None, &[], vec![])
        .await;
    assert_eq!(caps.status, 200);
    assert_eq!(caps.json["protocolVersion"], 2);
    assert_eq!(caps.json["authMode"], "token");
    assert_eq!(caps.json["githubClientId"], "self-hosted");

    // GitHub exchange endpoint is disabled in token mode.
    assert_eq!(
        f.request("POST", "/v2/auth/github", Some("github-alice"), &[], vec![])
            .await
            .status,
        404
    );

    // Reject wrong token, short token, and non-empty body.
    assert_eq!(
        f.request("POST", "/v2/auth/token", Some("wrong-token"), &[], vec![])
            .await
            .status,
        401
    );
    assert_eq!(
        f.request(
            "POST",
            "/v2/auth/token",
            Some(TEST_STATIC_TOKEN),
            &[],
            b"{}".to_vec()
        )
        .await
        .status,
        400
    );

    let exchanged = f
        .request(
            "POST",
            "/v2/auth/token",
            Some(TEST_STATIC_TOKEN),
            &[],
            vec![],
        )
        .await;
    assert_eq!(exchanged.status, 200);
    assert_eq!(exchanged.json["protocolVersion"], 2);
    assert_eq!(exchanged.json["tokenType"], "Bearer");
    assert_eq!(exchanged.json["expiresIn"], 900);
    assert_eq!(
        exchanged.json["account"]["githubId"],
        TEST_SELF_HOSTED_USER_ID
    );
    assert_eq!(exchanged.json["account"]["login"], TEST_SELF_HOSTED_LOGIN);

    let session = exchanged.json["accessToken"].as_str().unwrap().to_owned();
    let empty = f.meta(&session).await;
    let create = sample(TEST_SELF_HOSTED_USER_ID);
    assert_eq!(f.put(&session, empty.tag(), &create).await.status, 200);
    let meta1 = f.meta(&session).await;
    let delta2 = next_delta(&create, 5);
    assert_eq!(f.put(&session, meta1.tag(), &delta2).await.status, 200);
    let meta2 = f.meta(&session).await;
    let rev1 = f
        .request(
            "GET",
            "/v2/me/vault/revisions/1",
            Some(&session),
            &[("if-match", meta2.tag())],
            vec![],
        )
        .await;
    assert_eq!(rev1.status, 200);
    assert_eq!(rev1.tag(), meta2.tag());
    assert_eq!(rev1.json, create);
    assert_eq!(
        f.request("DELETE", "/v2/auth/session", Some(&session), &[], vec![])
            .await
            .status,
        204
    );
    assert_eq!(f.meta(&session).await.status, 401);

    // HTTPS requirement still applies in token mode.
    let https = Fixture::token_mode(true);
    assert_eq!(
        https
            .request(
                "POST",
                "/v2/auth/token",
                Some(TEST_STATIC_TOKEN),
                &[],
                vec![]
            )
            .await
            .status,
        400
    );
    assert_eq!(
        https
            .request(
                "POST",
                "/v2/auth/token",
                Some(TEST_STATIC_TOKEN),
                &[("x-forwarded-proto", "https"), ("x-real-ip", "192.0.2.9")],
                vec![]
            )
            .await
            .status,
        200
    );
}

#[test]
fn config_validates_auth_modes_and_rejects_mixed_or_weak_values() {
    let valid_digest = hash(TEST_STATIC_TOKEN.as_bytes());
    let from = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(|name| map.get(name).cloned())
    };
    let gh = from(&[
        ("SYNC_GITHUB_CLIENT_ID", "test_app"),
        ("SYNC_GITHUB_CLIENT_SECRET", "synthetic-secret-at-least-20"),
    ])
    .unwrap();
    assert_eq!(gh.auth_mode(), AuthMode::Github);
    assert_eq!(gh.database.to_string_lossy(), "data/sync-v2.db");
    assert!(matches!(gh.auth, AuthConfig::Github { .. }));

    let tk = from(&[
        ("SYNC_AUTH_MODE", "token"),
        ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
        ("SYNC_SELF_HOSTED_USER_ID", "99"),
        ("SYNC_SELF_HOSTED_LOGIN", "my-node"),
    ])
    .unwrap();
    assert_eq!(tk.auth_mode(), AuthMode::Token);
    assert_eq!(tk.capabilities_client_id(), "self-hosted");
    assert!(tk.is_owner_allowed("99"));
    assert!(!tk.is_owner_allowed("100"));

    // Reject mixed modes, public token mode, weak/degenerate digests, invalid user IDs.
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "github"),
            ("SYNC_GITHUB_CLIENT_ID", "test_app"),
            ("SYNC_GITHUB_CLIENT_SECRET", "synthetic-secret-at-least-20"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
            ("SYNC_SELF_HOSTED_USER_ID", "99"),
            ("SYNC_GITHUB_CLIENT_ID", "test_app"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
            ("SYNC_SELF_HOSTED_USER_ID", "99"),
            ("SYNC_ACCESS_MODE", "public"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &hash(b"")),
            ("SYNC_SELF_HOSTED_USER_ID", "99"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &"0".repeat(64)),
            ("SYNC_SELF_HOSTED_USER_ID", "99"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
            ("SYNC_SELF_HOSTED_USER_ID", "0"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "token"),
            ("SYNC_SELF_HOSTED_TOKEN_SHA256", &valid_digest),
            ("SYNC_SELF_HOSTED_USER_ID", "01"),
        ])
        .is_err()
    );
    assert!(
        from(&[
            ("SYNC_AUTH_MODE", "unknown"),
            ("SYNC_GITHUB_CLIENT_ID", "test_app"),
            ("SYNC_GITHUB_CLIENT_SECRET", "synthetic-secret-at-least-20"),
        ])
        .is_err()
    );
}

#[tokio::test]
async fn maximum_padded_snapshot_is_accepted_without_truncation() {
    let f = Fixture::new();
    let token = f.login("github-alice").await;
    let empty = f.meta(&token).await;
    let mut create = sample("11");
    let bytes = vec![42; MAX_CIPHERTEXT];
    create["ciphertextSha256"] = hash(&bytes).into();
    create["ciphertext"] = URL_SAFE_NO_PAD.encode(&bytes).into();
    assert_eq!(f.put(&token, empty.tag(), &create).await.status, 200);
    let metadata = f.meta(&token).await;
    assert_eq!(metadata.json["ciphertextBytes"], bytes.len());
    let downloaded = f
        .request(
            "GET",
            "/v2/me/vault/snapshot",
            Some(&token),
            &[("if-match", metadata.tag())],
            vec![],
        )
        .await;
    assert_eq!(downloaded.json, create);
    let mut oversized = next_full(&create, 3, "snapshot");
    oversized["ciphertext"] = URL_SAFE_NO_PAD.encode(vec![42; bytes.len() + 1]).into();
    assert_eq!(
        f.put(&token, metadata.tag(), &oversized).await.code(),
        "payload_too_large"
    );
}
