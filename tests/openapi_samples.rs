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
        samples.push(json!({
            "path": path,
            "method": method,
            "status": reply.status.to_string(),
            "headers": headers,
            "body": reply.json
        }));
    };
    record(
        "/v2/capabilities",
        "get",
        &f.request("GET", "/v2/capabilities", None, &[], vec![])
            .await,
    );
    let auth = f
        .request("POST", "/v2/auth/github", Some("github-alice"), &[], vec![])
        .await;
    record("/v2/auth/github", "post", &auth);
    let token = auth.json["accessToken"].as_str().unwrap();
    let empty = f.meta(token).await;
    record("/v2/me/vault", "get", &empty);
    record(
        "/v2/me/vault/snapshot",
        "get",
        &f.request(
            "GET",
            "/v2/me/vault/snapshot",
            Some(token),
            &[("if-match", empty.tag())],
            vec![],
        )
        .await,
    );
    let create = sample("11");
    record(
        "/v2/me/vault/snapshot",
        "put",
        &f.put(token, empty.tag(), &create).await,
    );
    let meta1 = f.meta(token).await;
    record("/v2/me/vault", "get", &meta1);
    record(
        "/v2/me/vault",
        "get",
        &f.request(
            "GET",
            "/v2/me/vault",
            Some(token),
            &[("if-none-match", meta1.tag())],
            vec![],
        )
        .await,
    );
    let delta2 = next_delta(&create, 3);
    record(
        "/v2/me/vault/snapshot",
        "put",
        &f.put(token, meta1.tag(), &delta2).await,
    );
    let meta2 = f.meta(token).await;
    record(
        "/v2/me/vault/snapshot",
        "get",
        &f.request(
            "GET",
            "/v2/me/vault/snapshot",
            Some(token),
            &[("if-match", meta2.tag())],
            vec![],
        )
        .await,
    );
    record(
        "/v2/me/vault/revisions/{revision}",
        "get",
        &f.request(
            "GET",
            "/v2/me/vault/revisions/1",
            Some(token),
            &[("if-match", meta2.tag())],
            vec![],
        )
        .await,
    );
    record(
        "/v2/me/vault/revisions/{revision}",
        "get",
        &f.request(
            "GET",
            "/v2/me/vault/revisions/99",
            Some(token),
            &[("if-match", meta2.tag())],
            vec![],
        )
        .await,
    );
    record(
        "/v2/me/operations/{operationId}",
        "get",
        &f.request(
            "GET",
            &format!(
                "/v2/me/operations/{}",
                create["operationId"].as_str().unwrap()
            ),
            Some(token),
            &[],
            vec![],
        )
        .await,
    );
    let delete = json!({
        "protocolVersion": 2,
        "baseRevision": "2",
        "operationId": uuid::Uuid::new_v4().to_string(),
        "expectedVaultId": create["vaultId"]
    });
    record(
        "/v2/me/vault",
        "delete",
        &f.request(
            "DELETE",
            "/v2/me/vault",
            Some(token),
            &[
                ("if-match", meta2.tag()),
                ("idempotency-key", delete["operationId"].as_str().unwrap()),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&delete).unwrap(),
        )
        .await,
    );
    record("/v2/me/vault", "get", &f.meta(token).await);
    record(
        "/v2/auth/session",
        "delete",
        &f.request("DELETE", "/v2/auth/session", Some(token), &[], vec![])
            .await,
    );
    record("/v2/me/vault", "get", &f.meta(token).await);

    let tk = Fixture::token_mode(false);
    record(
        "/v2/capabilities",
        "get",
        &tk.request("GET", "/v2/capabilities", None, &[], vec![])
            .await,
    );
    record(
        "/v2/auth/token",
        "post",
        &tk.request(
            "POST",
            "/v2/auth/token",
            Some(TEST_STATIC_TOKEN),
            &[],
            vec![],
        )
        .await,
    );

    if let Ok(path) = std::env::var("SYNC_CONTRACT_SAMPLES") {
        std::fs::write(path, serde_json::to_vec(&samples).unwrap()).unwrap();
    }
    assert_eq!(samples.len(), 18);
}
