use super::*;
use crate::{challenge, http::audit::Audit, now};
use reqwest::Url;
use rusqlite::Connection;
use std::{
    fs,
    io::{self, Write},
    sync::Mutex,
};

#[tokio::test]
async fn github_token_bounds_are_checked_before_contacting_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = application(&dir.path().join("db"), 1024, 100).await;
    let maximum = format!("{}+/=", "x".repeat(4093));
    let ticket = login(&app, &maximum).await;
    assert_eq!(ticket["tenantId"], login(&app, UPSTREAM).await["tenantId"]);
    for invalid in [
        "",
        "a b",
        "a\tb",
        "a\nb",
        "a\0b",
        "a\x7fb",
        "令牌",
        &"x".repeat(4097),
    ] {
        post(&app, "github", json!({"githubAccessToken":invalid}), 401).await;
    }
}

#[tokio::test]
async fn github_identity_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let app = application(&path, 1024, 100).await;
    let caps = call(&app, "GET", "/auth/sync/capabilities", "", &[], "", 200)
        .await
        .json();
    assert_eq!(
        caps,
        json!({"protocol":"openless-webdav-e2ee-v1","davBasePath":"/dav/","githubClientId":"example","maxObjectBytes":1024,"tokenTtlSeconds":900,"authMethods":["github_token","github_pkce"]})
    );
    post(&app, "github", json!({"githubAccessToken":"bad"}), 401).await;
    post(
        &app,
        "github",
        json!({"githubAccessToken":"wrong-app"}),
        403,
    )
    .await;
    let start = now();
    let first = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&first);
    assert!((start + 900..=now() + 900).contains(&first["expiresAt"].as_i64().unwrap()));
    assert_eq!(first["tenantId"].as_str().unwrap().len(), 32);
    assert_eq!(
        first["davRootUrl"],
        format!("https://apic.openless.top{root}")
    );
    assert_eq!(token.len(), 43);
    assert!(!root.contains("87196542"));
    let peer = login(&application(&path, 1024, 100).await, UPSTREAM).await;
    let other = login(&app, OTHER).await;
    assert_eq!(peer["tenantId"], first["tenantId"]);
    assert_ne!(other["tenantId"], first["tenantId"]);
    assert_ne!(peer["accessToken"], first["accessToken"]);
    call(&app, "OPTIONS", &root, credentials(&other).0, &[], "", 403).await;
    call(&app, "OPTIONS", &root, UPSTREAM, &[], "", 401).await;
    let sessions = call(&app, "GET", "/auth/sync/sessions", token, &[], "", 200)
        .await
        .json();
    let sessions = sessions["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    for s in sessions {
        assert_eq!(s.as_object().unwrap().len(), 3);
        assert_eq!(
            s["expires_at"].as_i64().unwrap() - s["created_at"].as_i64().unwrap(),
            900
        );
        assert!(s["session_id"] == first["session_id"] || s["session_id"] == peer["session_id"])
    }
    for (ticket, status) in [(&other, 403), (&peer, 204)] {
        call(
            &app,
            "DELETE",
            &format!(
                "/auth/sync/sessions/{}",
                ticket["session_id"].as_str().unwrap()
            ),
            token,
            &[],
            "",
            status,
        )
        .await;
    }
    call(&app, "OPTIONS", &root, credentials(&peer).0, &[], "", 401).await;
    call(&app, "DELETE", "/auth/sync/session", token, &[], "", 204).await;
    call(&app, "OPTIONS", &root, token, &[], "", 401).await;
    let (foreign, foreign_root) = credentials(&other);
    call(&app, "OPTIONS", &foreign_root, foreign, &[], "", 200).await;
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE sessions SET expires_at=unixepoch()", [])
        .unwrap();
    call(&app, "GET", "/auth/sync/sessions", foreign, &[], "", 401).await;
    call(&app, "OPTIONS", &foreign_root, foreign, &[], "", 401).await;
}

#[tokio::test]
async fn pkce_state_and_exchange_are_one_use() {
    let dir = tempfile::tempdir().unwrap();
    let app = application(&dir.path().join("db"), 1024, 100).await;
    let first = login(&app, UPSTREAM).await;
    let verifier = "z".repeat(43);
    let hash = challenge(&verifier);
    post(
        &app,
        "pkce/start",
        json!({"codeChallenge":hash,"codeChallengeMethod":"plain"}),
        400,
    )
    .await;
    for valid in [false, true] {
        let start = post(&app, "pkce/start", json!({"codeChallenge":hash}), 200)
            .await
            .json();
        let url = Url::parse(start["authorizationUrl"].as_str().unwrap()).unwrap();
        assert_eq!(url.host_str(), Some("github.com"));
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_ne!(query["code_challenge"], hash);
        let callback = format!(
            "/auth/sync/pkce/callback?code=mock-github-code&state={}",
            query["state"]
        );
        call(&app, "GET", &format!("{callback}x"), "", &[], "", 401).await;
        let result = call(&app, "GET", &callback, "", &[], "", 303).await;
        call(&app, "GET", &callback, "", &[], "", 401).await;
        let redirect = Url::parse(result.headers["location"].to_str().unwrap()).unwrap();
        assert_eq!(redirect.scheme(), "openless");
        let code = redirect.query_pairs().find(|(k, _)| k == "code").unwrap().1;
        let input = json!({"code":code,"verifier":verifier});
        if valid {
            let ticket = post(&app, "exchange", input.clone(), 200).await.json();
            assert_eq!(ticket["tenantId"], first["tenantId"])
        } else {
            post(
                &app,
                "exchange",
                json!({"code":code,"verifier":"a".repeat(43)}),
                401,
            )
            .await;
        }
        post(&app, "exchange", input, 401).await;
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);
impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[tokio::test]
async fn logs_and_database_contain_no_cleartext_secrets() {
    let log = Log::default();
    tracing::subscriber::set_global_default(Audit(Mutex::new(log.clone()))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let app = application(&path, 1024, 100).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    let name = format!("{root}{NAME}");
    call(
        &app,
        "PUT",
        &name,
        token,
        &[("if-none-match", "*"), ("x-secret", "private_header_value")],
        DATA,
        201,
    )
    .await;
    call(
        &app,
        "GET",
        &format!("{name}?private_query"),
        token,
        &[],
        "",
        400,
    )
    .await;
    let db = Connection::open(&path).unwrap();
    let hash: Vec<u8> = db
        .query_row("SELECT token_hash FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(hash, crate::digest(token));
    let wal = fs::read(dir.path().join("db-wal")).unwrap();
    assert!(wal.len() > 32);
    db.execute_batch("PRAGMA wal_checkpoint(FULL)").unwrap();
    let main = fs::read(&path).unwrap();
    let log = log.0.lock().unwrap().clone();
    let lines = std::str::from_utf8(&log).unwrap();
    assert!(
        lines.contains("201 dav ") && lines.contains("200 auth ") && lines.contains("400 dav ")
    );
    for line in lines.lines() {
        assert_eq!(line.split_whitespace().count(), 3)
    }
    for blob in [log, main, wal] {
        for marker in [
            NAME,
            DATA,
            UPSTREAM,
            token,
            "private_header_value",
            "private_query",
            "unrecorded_device",
            "private_name",
            "appsecret",
        ] {
            assert!(
                !blob
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes())
            )
        }
    }
    assert!(Sqlite::open(&path, &[77; 32], 1024).is_err());
}
#[tokio::test]
async fn limits_and_pruning_preserve_documents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let app = application(&path, 1024, 1).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    let file = format!("{root}{NAME}");
    call(
        &app,
        "PUT",
        &file,
        token,
        &[("if-none-match", "*")],
        DATA,
        201,
    )
    .await;
    call(&app, "GET", &file, token, &[], "", 429).await;
    let db = Connection::open(&path).unwrap();
    db.execute_batch("UPDATE rate_events SET minute=0; UPDATE sessions SET expires_at=0;")
        .unwrap();
    Sqlite::open(&path, &[55; 32], 1024)
        .unwrap()
        .prune()
        .unwrap();
    assert_eq!(
        db.query_row(
            "SELECT (SELECT count(*) FROM sessions)+(SELECT count(*) FROM rate_events)",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let second = login(&app, UPSTREAM).await;
    assert_eq!(
        call(&app, "GET", &file, credentials(&second).0, &[], "", 200)
            .await
            .body,
        DATA
    );
}

#[tokio::test]
async fn revoked_upload_cannot_commit_after_authentication() {
    use crate::auth::Accounts;
    use crate::webdav::{Action, Conditions, Documents, Path as DavPath};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let app = application(&path, 1024, 100).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    let store = Sqlite::open(&path, &[55; 32], 1024).unwrap();
    let grant = store.authenticate(crate::digest(token)).unwrap();
    call(&app, "DELETE", "/auth/sync/session", token, &[], "", 204).await;
    let write = store.apply(
        grant,
        DavPath {
            relative: "interrupted".into(),
            trailing: false,
        },
        Conditions {
            matches: None,
            absent: Some("*".into()),
        },
        Action::Put(vec![1, 2, 3]),
    );
    assert!(matches!(write, Err(crate::UNAUTHORIZED)));
    let again = login(&app, UPSTREAM).await;
    call(
        &app,
        "GET",
        &format!("{root}interrupted"),
        credentials(&again).0,
        &[],
        "",
        404,
    )
    .await;
}

#[test]
fn unrelated_database_is_not_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE other(value TEXT); INSERT INTO other VALUES('keep');")
        .unwrap();
    assert!(Sqlite::open(&path, &[55; 32], 1024).is_err());
    assert_eq!(
        connection
            .query_row("SELECT value FROM other", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "keep"
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}
