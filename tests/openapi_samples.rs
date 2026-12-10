mod common;
use common::*;
use serde_json::json;

#[tokio::test]
async fn export_contract_samples() {
    let f = Fixture::new();
    let mut samples = vec![];
    let mut record = |path: &str, method: &str, reply: &Reply| {
        let headers = reply
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), json!(v.to_str().unwrap())))
            .collect::<serde_json::Map<_, _>>();
        samples.push(json!({"path":path,"method":method,"status":reply.status.to_string(),"headers":headers,"body":reply.json}));
    };
    record(
        "/v1/capabilities",
        "get",
        &f.request("GET", "/v1/capabilities", None, &[], vec![])
            .await,
    );
    let auth = f
        .request("POST", "/v1/auth/github", Some("github-alice"), &[], vec![])
        .await;
    record("/v1/auth/github", "post", &auth);
    let token = auth.json["accessToken"].as_str().unwrap();
    let empty = f.meta(token).await;
    record("/v1/me/vault", "get", &empty);
    record(
        "/v1/me/vault/snapshot",
        "get",
        &f.request(
            "GET",
            "/v1/me/vault/snapshot",
            Some(token),
            &[("if-match", empty.tag())],
            vec![],
        )
        .await,
    );
    let create = sample("11");
    record(
        "/v1/me/vault/snapshot",
        "put",
        &f.put(token, empty.tag(), &create).await,
    );
    let meta = f.meta(token).await;
    record("/v1/me/vault", "get", &meta);
    record(
        "/v1/me/vault",
        "get",
        &f.request(
            "GET",
            "/v1/me/vault",
            Some(token),
            &[("if-none-match", meta.tag())],
            vec![],
        )
        .await,
    );
    record(
        "/v1/me/vault/snapshot",
        "get",
        &f.request(
            "GET",
            "/v1/me/vault/snapshot",
            Some(token),
            &[("if-match", meta.tag())],
            vec![],
        )
        .await,
    );
    record(
        "/v1/me/operations/{operationId}",
        "get",
        &f.request(
            "GET",
            &format!(
                "/v1/me/operations/{}",
                create["operationId"].as_str().unwrap()
            ),
            Some(token),
            &[],
            vec![],
        )
        .await,
    );
    record(
        FEATURE,
        "get",
        &f.request("GET", FEATURE, None, &[], vec![]).await,
    );
    let empty_usage = f.usage_meta(token).await;
    record(USAGE, "get", &empty_usage);
    record(
        USAGE_SNAPSHOT,
        "get",
        &f.usage_download(token, empty_usage.tag()).await,
    );
    let usage = usage_upload(&create, 0, 3);
    record(
        USAGE_SNAPSHOT,
        "put",
        &f.usage_put(token, empty_usage.tag(), &usage).await,
    );
    let current_usage = f.usage_meta(token).await;
    record(USAGE, "get", &current_usage);
    record(
        USAGE,
        "get",
        &f.request(
            "GET",
            USAGE,
            Some(token),
            &[("if-none-match", current_usage.tag())],
            vec![],
        )
        .await,
    );
    record(
        USAGE_SNAPSHOT,
        "get",
        &f.usage_download(token, current_usage.tag()).await,
    );
    record(
        "/v1/me/vault/usage/operations/{operationId}",
        "get",
        &f.operation(token, true, &usage["operationId"]).await,
    );
    let new = rekey(&create, 4);
    record(VAULT_SNAPSHOT, "put", &f.put(token, meta.tag(), &new).await);
    let rotate = dual(&new, current_usage.tag(), 1, 5);
    record(ROTATE, "put", &f.rotate(token, meta.tag(), &rotate).await);
    record(ROTATE, "put", &f.rotate(token, meta.tag(), &rotate).await);
    let meta = f.meta(token).await;
    let delete = json!({"protocolVersion":1,"baseRevision":"2","operationId":uuid::Uuid::new_v4().to_string(),"expectedVaultId":create["vaultId"]});
    record(
        "/v1/me/vault",
        "delete",
        &f.request(
            "DELETE",
            "/v1/me/vault",
            Some(token),
            &[
                ("if-match", meta.tag()),
                ("idempotency-key", delete["operationId"].as_str().unwrap()),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&delete).unwrap(),
        )
        .await,
    );
    record("/v1/me/vault", "get", &f.meta(token).await);
    let probe = f
        .request("GET", "/v2/capabilities", None, &[], vec![])
        .await;
    record("/v2/capabilities", "get", &probe);
    let v2_head = "/v2/me/vault";
    let v2_snapshot = "/v2/me/vault/snapshot";
    let old_head = f.request("GET", v2_head, Some(token), &[], vec![]).await;
    record(v2_head, "get", &old_head);
    let (vault, key, op) = (
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
    );
    let frame = [
        &b"OLS2\0"[..],
        &11u64.to_be_bytes(),
        vault.as_bytes(),
        key.as_bytes(),
        &3u64.to_be_bytes(),
        op.as_bytes(),
        &[0; 32],
        b"\0opaque",
    ]
    .concat();
    let result = f
        .request(
            "PUT",
            v2_snapshot,
            Some(token),
            &[
                ("if-match", old_head.tag()),
                ("content-type", "application/octet-stream"),
                ("idempotency-key", &op.to_string()),
            ],
            frame,
        )
        .await;
    assert_eq!(result.status, 200, "{:?}", result.json);
    record(v2_snapshot, "put", &result);
    let opaque = f.request("GET", v2_head, Some(token), &[], vec![]).await;
    record(v2_head, "get", &opaque);
    let download = f
        .request(
            "GET",
            v2_snapshot,
            Some(token),
            &[("if-match", opaque.tag())],
            vec![],
        )
        .await;
    assert_eq!(download.status, 200);
    record(v2_snapshot, "get", &download);
    record(
        "/v2/me/operations/{operationId}",
        "get",
        &f.request(
            "GET",
            &format!("/v2/me/operations/{op}"),
            Some(token),
            &[],
            vec![],
        )
        .await,
    );
    let op = uuid::Uuid::new_v4().to_string();
    let delete = json!({"protocolVersion": 2, "baseRevision": "4", "operationId": op, "expectedVaultId": vault.to_string()});
    record(
        v2_head,
        "delete",
        &f.json_mutation("DELETE", v2_head, token, opaque.tag(), &op, &delete)
            .await,
    );
    record(
        v2_head,
        "get",
        &f.request("GET", v2_head, Some(token), &[], vec![]).await,
    );
    record(
        v2_snapshot,
        "get",
        &f.request(
            "GET",
            v2_snapshot,
            Some(token),
            &[("if-match", opaque.tag())],
            vec![],
        )
        .await,
    );
    record("/v1/me/vault", "get", &f.meta(token).await);
    record(
        "/v1/auth/session",
        "delete",
        &f.request("DELETE", "/v1/auth/session", Some(token), &[], vec![])
            .await,
    );
    record("/v1/me/vault", "get", &f.meta(token).await);
    if let Ok(path) = std::env::var("SYNC_CONTRACT_SAMPLES") {
        std::fs::write(path, serde_json::to_vec(&samples).unwrap()).unwrap();
    }
    assert_eq!(samples.len(), 34);
}
