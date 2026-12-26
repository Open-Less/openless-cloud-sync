use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openless_cloud_sync::{
    config::AuthMode,
    protocol::{
        AEAD, CODEC, ED25519_SIGNATURE_BYTES, KEM_CIPHERTEXT_BYTES, MIN_CIPHERTEXT,
        ML_DSA_SIGNATURE_BYTES, Metadata, PAYLOAD_SCHEMA_VERSION, PROFILE, PROTOCOL_VERSION,
        Snapshot, hash,
    },
    store::{Mutation, SNAPSHOT_PATH, Store, VAULT_PATH},
};
use serde_json::{Value, json};

fn sample_value(owner: &str) -> Value {
    let ciphertext = vec![42; MIN_CIPHERTEXT];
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
            "salt": URL_SAFE_NO_PAD.encode([1; 16])
        },
        "aead": AEAD,
        "codec": CODEC,
        "nonce": URL_SAFE_NO_PAD.encode([2; 24]),
        "kemCiphertext": URL_SAFE_NO_PAD.encode(vec![7; KEM_CIPHERTEXT_BYTES]),
        "mlDsaSignature": URL_SAFE_NO_PAD.encode(vec![8; ML_DSA_SIGNATURE_BYTES]),
        "ed25519Signature": URL_SAFE_NO_PAD.encode(vec![9; ED25519_SIGNATURE_BYTES]),
        "ciphertextSha256": hash(&ciphertext),
        "ciphertext": URL_SAFE_NO_PAD.encode(ciphertext)
    })
}

fn sample(owner: &str) -> Vec<u8> {
    serde_json::to_vec(&sample_value(owner)).unwrap()
}

fn next_delta_value(previous: &Value, nonce: u8) -> Value {
    let mut value = previous.clone();
    value["baseRevision"] = previous["revision"].clone();
    value["revision"] = (previous["revision"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        + 1)
    .to_string()
    .into();
    value["kind"] = "snapshot".into();
    value["operationId"] = uuid::Uuid::new_v4().to_string().into();
    value["nonce"] = URL_SAFE_NO_PAD.encode([nonce; 24]).into();
    value["parentSha256"] = previous["ciphertextSha256"].clone();
    let ciphertext = vec![nonce.wrapping_add(1); MIN_CIPHERTEXT];
    value["ciphertextSha256"] = hash(&ciphertext).into();
    value["ciphertext"] = URL_SAFE_NO_PAD.encode(ciphertext).into();
    value
}

#[tokio::test]
async fn replay_precedes_cas_and_is_scoped_to_account() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(temp.path().join("test.db"), AuthMode::Github).unwrap();
    let etag = store.metadata("11".into()).await.unwrap().etag();
    let bytes = sample("11");
    let s: Snapshot = serde_json::from_slice(&bytes).unwrap();
    let request = Mutation::new(
        "11".into(),
        "PUT",
        SNAPSHOT_PATH,
        Some(etag.clone()),
        s.operation_id.clone(),
        bytes.clone(),
    );
    let (receipt, replay) = store.mutate(request.clone()).await.unwrap();
    assert!(!replay);
    assert_eq!(receipt.committed_revision, "1");
    assert!(store.mutate(request.clone()).await.unwrap().1);
    assert_eq!(store.metadata("11".into()).await.unwrap().revision, "1");
    assert_eq!(
        store
            .operation("22".into(), s.operation_id.clone())
            .await
            .unwrap_err()
            .code,
        "operation_not_found"
    );
    let mut altered = request;
    altered.body.push(b' ');
    assert_eq!(
        store.mutate(altered).await.unwrap_err().code,
        "idempotency_key_reused"
    );
    assert_eq!(
        store.download("11".into(), etag).await.unwrap_err().code,
        "revision_conflict"
    );
    assert_eq!(store.metadata("22".into()).await.unwrap().state, "empty");
    drop(store);
    let reopened = Store::open(temp.path().join("test.db"), AuthMode::Github).unwrap();
    assert_eq!(
        reopened
            .operation("11".into(), s.operation_id)
            .await
            .unwrap()
            .committed_revision,
        "1"
    );
}

#[tokio::test]
async fn concurrent_creates_have_exactly_one_winner() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.db");
    let a = Store::open(&path, AuthMode::Github).unwrap();
    let b = Store::open(&path, AuthMode::Github).unwrap();
    let tag = a.metadata("11".into()).await.unwrap().etag();
    let request = |body: Vec<u8>| {
        let s: Snapshot = serde_json::from_slice(&body).unwrap();
        Mutation::new(
            "11".into(),
            "PUT",
            SNAPSHOT_PATH,
            Some(tag.clone()),
            s.operation_id,
            body,
        )
    };
    let (a, b) = tokio::join!(
        a.mutate(request(sample("11"))),
        b.mutate(request(sample("11")))
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
}

#[tokio::test]
async fn receipt_failure_rolls_back_snapshot_chain_and_used_values() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.db");
    let store = Store::open(&path, AuthMode::Github).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_receipt BEFORE INSERT ON operations_v2 BEGIN SELECT RAISE(ABORT,'injected write failure'); END;",
    )
    .unwrap();
    let tag = store.metadata("11".into()).await.unwrap().etag();
    let bytes = sample("11");
    let s: Snapshot = serde_json::from_slice(&bytes).unwrap();
    let request = Mutation::new(
        "11".into(),
        "PUT",
        SNAPSHOT_PATH,
        Some(tag),
        s.operation_id.clone(),
        bytes,
    );
    assert!(store.mutate(request.clone()).await.is_err());
    assert_eq!(store.metadata("11".into()).await.unwrap().state, "empty");
    assert_eq!(
        store
            .operation("11".into(), s.operation_id)
            .await
            .unwrap_err()
            .code,
        "operation_not_found"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM vault_revisions_v2", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM used_values_v2", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER fail_receipt;").unwrap();
    assert_eq!(
        store.mutate(request).await.unwrap().0.committed_revision,
        "1"
    );
}

#[tokio::test]
async fn both_auth_modes_reject_legacy_databases_without_modifying_them() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("legacy.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(include_str!("../migrations/001_initial.sql"))
        .unwrap();
    let v1_meta = json!({
        "protocolVersion": 1,
        "state": "active",
        "ownerGithubId": "11",
        "revision": "5",
        "vaultId": "be406ca5-37fa-4b26-9a9a-74c1aad48eae",
        "keyId": "7250d1bd-5a3e-42b0-91dc-df0cb0608221",
        "updatedAt": "2026-09-23T00:00:00Z",
        "payloadSchemaVersion": 1,
        "ciphertextBytes": 65552,
        "ciphertextSha256": "a".repeat(64),
        "lastOperationId": "e1d8c32e-d209-4e56-8735-bc66b8684c71"
    });
    let v1_snapshot = b"legacy-v1-snapshot-bytes".to_vec();
    let v1_op_id = "e1d8c32e-d209-4e56-8735-bc66b8684c71";
    let v1_token_hash = hash(b"legacy-v1-session-token");
    db.execute(
        "INSERT INTO vaults(owner, metadata, snapshot) VALUES(?1,?2,?3)",
        rusqlite::params!["11", v1_meta.to_string(), v1_snapshot.clone()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations(owner, operation_id, fingerprint, receipt, committed_at) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params!["11", v1_op_id, "fp", "{}", time::OffsetDateTime::now_utc().unix_timestamp()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO sessions(token_hash, owner, expires_at) VALUES(?1,?2,?3)",
        rusqlite::params![
            v1_token_hash,
            "11",
            time::OffsetDateTime::now_utc().unix_timestamp() + 900
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO rate_events(bucket, identity, occurred_at) VALUES('read','11',?1)",
        [time::OffsetDateTime::now_utc().unix_timestamp()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO used_values(owner, scope, digest) VALUES('11','nonce:k','d')",
        [],
    )
    .unwrap();
    drop(db);

    let original = std::fs::read(&path).unwrap();
    for mode in [AuthMode::Token, AuthMode::Github] {
        assert!(Store::open(&path, mode).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    let fresh = temp.path().join("sync-v2.db");
    let store = Store::open(&fresh, AuthMode::Github).unwrap();
    let meta = store.metadata("11".into()).await.unwrap();
    assert_eq!(meta.protocol_version, 2);
    assert_eq!(meta.state, "empty");
    assert_eq!(meta.revision, "0");
    assert_eq!(
        store
            .authenticate(v1_token_hash.clone(), AuthMode::Github)
            .await
            .unwrap_err()
            .code,
        "unauthenticated"
    );
    assert_eq!(
        store
            .operation("11".into(), v1_op_id.into())
            .await
            .unwrap_err()
            .code,
        "operation_not_found"
    );
    store.maintain().await.unwrap();

    // Verify every single V1 row is completely untouched.
    let db = rusqlite::Connection::open(&path).unwrap();
    let user_version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(user_version, 1);
    let stored_snapshot: Vec<u8> = db
        .query_row("SELECT snapshot FROM vaults WHERE owner='11'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored_snapshot, v1_snapshot);
    assert_eq!(
        db.query_row("SELECT count(*) FROM operations", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM sessions", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM rate_events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM used_values", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn database_binds_auth_mode_and_migration_failure_rolls_back() {
    let temp = tempfile::tempdir().unwrap();
    let gh_path = temp.path().join("gh.db");
    let tk_path = temp.path().join("tk.db");
    drop(Store::open(&gh_path, AuthMode::Github).unwrap());
    assert!(Store::open(&gh_path, AuthMode::Token).is_err());
    drop(Store::open(&tk_path, AuthMode::Token).unwrap());
    assert!(Store::open(&tk_path, AuthMode::Github).is_err());

    // A nonempty unversioned database does not belong to this service.
    let broken_path = temp.path().join("broken.db");
    let db = rusqlite::Connection::open(&broken_path).unwrap();
    db.execute_batch("CREATE TABLE vaults_v2(id INTEGER PRIMARY KEY);")
        .unwrap();
    drop(db);
    assert!(Store::open(&broken_path, AuthMode::Github).is_err());
    let db = rusqlite::Connection::open(&broken_path).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    let meta_exists: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='service_meta_v2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(meta_exists, 0);
}

#[tokio::test]
async fn delta_depth_limit_is_enforced_even_off_multiple_of_8() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("depth.db");
    let store = Store::open(&path, AuthMode::Github).unwrap();
    let mut prev = sample_value("11");
    let mut meta = Metadata::empty("11");
    meta.state = "active".into();
    meta.revision = "1".into();
    meta.vault_id = Some(prev["vaultId"].as_str().unwrap().into());
    meta.key_id = Some(prev["keyId"].as_str().unwrap().into());
    meta.updated_at = Some("2026-09-23T00:00:00Z".into());
    meta.payload_schema_version = Some(1);
    meta.ciphertext_bytes = MIN_CIPHERTEXT;
    meta.ciphertext_sha256 = Some(prev["ciphertextSha256"].as_str().unwrap().into());
    meta.last_operation_id = Some(prev["operationId"].as_str().unwrap().into());

    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO vaults_v2(owner, metadata, snapshot) VALUES(?1,?2,?3)",
        rusqlite::params![
            "11",
            serde_json::to_string(&meta).unwrap(),
            serde_json::to_vec(&prev).unwrap()
        ],
    )
    .unwrap();
    // Seed 7 delta rows already attached under rev 1 (revs 2..=7 would only be 6, so seed synthetic 1 checkpoint + 7 deltas).
    db.execute(
        "INSERT INTO vault_revisions_v2(owner, revision, parent_sha256, is_delta, snapshot) VALUES('11','1',NULL,0,?1)",
        [serde_json::to_vec(&prev).unwrap()],
    )
    .unwrap();
    for i in 1..=7 {
        let rev = format!("{}", 100 + i);
        db.execute(
            "INSERT INTO vault_revisions_v2(owner, revision, parent_sha256, is_delta, snapshot) VALUES('11',?1,?2,1,X'00')",
            rusqlite::params![rev, "a".repeat(64)],
        )
        .unwrap();
    }
    prev["baseRevision"] = "1".into();
    let delta = next_delta_value(&prev, 9);
    let request = Mutation::new(
        "11".into(),
        "PUT",
        SNAPSHOT_PATH,
        Some(meta.etag()),
        delta["operationId"].as_str().unwrap().into(),
        serde_json::to_vec(&delta).unwrap(),
    );
    assert_eq!(
        store.mutate(request).await.unwrap_err().code,
        "invalid_crypto_header"
    );
}

#[tokio::test]
async fn revisions_use_full_uint64_and_never_wrap() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.db");
    let store = Store::open(&path, AuthMode::Github).unwrap();
    let mut metadata = Metadata::empty("11");
    metadata.state = "deleted".into();
    metadata.revision = (u64::MAX - 1).to_string();
    metadata.vault_id = Some(uuid::Uuid::new_v4().to_string());
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO vaults_v2(owner,metadata) VALUES(?1,?2)",
        rusqlite::params!["11", serde_json::to_string(&metadata).unwrap()],
    )
    .unwrap();
    let mut value = sample_value("11");
    value["baseRevision"] = (u64::MAX - 1).to_string().into();
    value["revision"] = u64::MAX.to_string().into();
    let request = Mutation::new(
        "11".into(),
        "PUT",
        SNAPSHOT_PATH,
        Some(metadata.etag()),
        value["operationId"].as_str().unwrap().into(),
        serde_json::to_vec(&value).unwrap(),
    );
    assert_eq!(
        store.mutate(request).await.unwrap().0.committed_revision,
        u64::MAX.to_string()
    );
    let metadata = store.metadata("11".into()).await.unwrap();
    let fetched = store
        .download_revision("11".into(), u64::MAX.to_string(), metadata.etag())
        .await
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&fetched).unwrap(), value);
    let id = uuid::Uuid::new_v4().to_string();
    let body = serde_json::to_vec(&json!({
        "protocolVersion": 2,
        "baseRevision": u64::MAX.to_string(),
        "operationId": id,
        "expectedVaultId": metadata.vault_id
    }))
    .unwrap();
    let error = store
        .mutate(Mutation::new(
            "11".into(),
            "DELETE",
            VAULT_PATH,
            Some(metadata.etag()),
            id,
            body,
        ))
        .await
        .unwrap_err();
    assert_eq!(error.code, "revision_exhausted");
    assert_eq!(store.metadata("11".into()).await.unwrap().state, "active");
}

#[tokio::test]
async fn rolling_rate_limit_retention_and_op_id_non_reuse_survive_restart() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.db");
    let store = Store::open(&path, AuthMode::Github).unwrap();
    store.rate("test", "11".into(), 2, 100).await.unwrap();
    store.rate("test", "11".into(), 2, 120).await.unwrap();
    let next = Store::open(&path, AuthMode::Github).unwrap();
    assert_eq!(
        next.rate("test", "11".into(), 2, 159)
            .await
            .unwrap_err()
            .retry_after,
        Some(1)
    );
    next.rate("test", "11".into(), 2, 160).await.unwrap();
    assert_eq!(
        next.rate("test", "11".into(), 2, 160)
            .await
            .unwrap_err()
            .retry_after,
        Some(20)
    );
    let value = sample_value("11");
    let bytes = serde_json::to_vec(&value).unwrap();
    let s: Snapshot = serde_json::from_slice(&bytes).unwrap();
    let tag = store.metadata("11".into()).await.unwrap().etag();
    store
        .mutate(Mutation::new(
            "11".into(),
            "PUT",
            SNAPSHOT_PATH,
            Some(tag),
            s.operation_id.clone(),
            bytes,
        ))
        .await
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE operations_v2 SET committed_at=?1",
        [time::OffsetDateTime::now_utc().unix_timestamp() - 604_801],
    )
    .unwrap();
    assert_eq!(
        store
            .operation("11".into(), s.operation_id.clone())
            .await
            .unwrap_err()
            .code,
        "operation_not_found"
    );
    store.maintain().await.unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM operations_v2", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Even after receipt expiration, reusing the old operationId is rejected.
    let meta = store.metadata("11".into()).await.unwrap();
    let mut reuse = next_delta_value(&value, 5);
    reuse["operationId"] = s.operation_id.into();
    assert_eq!(
        store
            .mutate(Mutation::new(
                "11".into(),
                "PUT",
                SNAPSHOT_PATH,
                Some(meta.etag()),
                reuse["operationId"].as_str().unwrap().into(),
                serde_json::to_vec(&reuse).unwrap(),
            ))
            .await
            .unwrap_err()
            .code,
        "idempotency_key_reused"
    );
    assert_eq!(store.metadata("11".into()).await.unwrap().revision, "1");
}
