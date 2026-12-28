use super::*;
const CREATE: &[(&str, &str)] = &[("if-none-match", "*")];

#[tokio::test]
async fn dav_contract() {
    let dir = tempfile::tempdir().unwrap();
    let app = application(&dir.path().join("store"), 8, 100).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    let collection = format!("{root}work/");
    let file = format!("{collection}A%20%26%20B");
    let options = call(&app, "OPTIONS", &root, token, &[], "", 200).await;
    assert!(!options.headers.contains_key("dav"));
    assert_eq!(
        options.headers["allow"],
        "OPTIONS, HEAD, GET, PUT, DELETE, MKCOL, PROPFIND"
    );
    for method in ["PROPPATCH", "COPY", "MOVE"] {
        let unsupported = call(&app, method, &root, token, &[], "", 405).await;
        assert_eq!(unsupported.headers["allow"], options.headers["allow"]);
        assert!(!unsupported.headers.contains_key("dav"));
    }
    call(
        &app,
        "MKCOL",
        &format!("{collection}sub"),
        token,
        &[],
        "",
        409,
    )
    .await;
    call(&app, "PUT", &file, token, CREATE, "abc", 409).await;
    call(&app, "MKCOL", &collection, token, &[], "", 201).await;
    call(&app, "MKCOL", &collection, token, &[], "", 405).await;
    call(&app, "PUT", &file, token, &[], "abc", 428).await;
    let created = call(&app, "PUT", &file, token, CREATE, "abc", 201).await;
    assert_eq!(
        created.etag(),
        "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
    );
    call(&app, "PUT", &file, token, CREATE, "abc", 412).await;
    let head = call(&app, "HEAD", &file, token, &[], "", 200).await;
    assert_eq!(head.headers["content-length"], "3");
    assert_eq!(head.etag(), created.etag());
    assert!(head.body.is_empty());
    assert_eq!(
        call(&app, "GET", &file, token, &[], "", 200).await.body,
        "abc"
    );
    let cached = call(
        &app,
        "GET",
        &file,
        token,
        &[("if-none-match", created.etag())],
        "",
        304,
    )
    .await;
    assert!(cached.body.is_empty());
    assert_eq!(cached.etag(), created.etag());
    for (depth, count) in [("0", 1), ("1", 2)] {
        let reply = call(
            &app,
            "PROPFIND",
            &collection,
            token,
            &[("depth", depth)],
            "",
            207,
        )
        .await;
        let doc = roxmltree::Document::parse(&reply.body).unwrap();
        assert!(doc.root_element().has_tag_name(("DAV:", "multistatus")));
        for key in ["response", "resourcetype", "getetag", "getcontentlength"] {
            assert_eq!(
                doc.descendants()
                    .filter(|n| n.has_tag_name(("DAV:", key)))
                    .count(),
                count
            )
        }
        assert!(
            doc.descendants()
                .any(|n| n.has_tag_name(("DAV:", "collection")))
        );
        if count == 2 {
            assert!(reply.body.contains(&file));
            assert!(reply.body.contains(created.etag()))
        }
    }
    let custom = call(
        &app,
        "PROPFIND",
        &file,
        token,
        &[("depth", "0")],
        r#"<propfind xmlns="DAV:"><prop><getetag/><other xmlns="urn:test"/></prop></propfind>"#,
        207,
    )
    .await;
    assert!(custom.body.contains("404 Not Found") && custom.body.contains(created.etag()));
    call(
        &app,
        "PROPFIND",
        &root,
        token,
        &[("depth", "infinity")],
        "",
        403,
    )
    .await;
    call(
        &app,
        "PROPFIND",
        &root,
        token,
        &[("depth", "1")],
        "<broken>",
        400,
    )
    .await;
    call(&app, "DELETE", &collection, token, &[], "", 403).await;
    call(
        &app,
        "PUT",
        &file,
        token,
        &[("if-match", &format!("W/{}", created.etag()))],
        "abcd",
        412,
    )
    .await;
    for invalid in ["*".to_owned(), format!("{}, \"other\"", created.etag())] {
        call(
            &app,
            "PUT",
            &file,
            token,
            &[("if-match", &invalid)],
            "abc",
            412,
        )
        .await;
        call(
            &app,
            "DELETE",
            &file,
            token,
            &[("if-match", &invalid)],
            "",
            412,
        )
        .await;
    }
    let old = [("if-match", created.etag())];
    let updated = call(&app, "PUT", &file, token, &old, "abcdefgh", 204).await;
    assert_ne!(created.etag(), updated.etag());
    call(&app, "PUT", &file, token, &old, "abcd", 412).await;
    call(
        &app,
        "PUT",
        &format!("{root}extra"),
        token,
        CREATE,
        "9",
        507,
    )
    .await;
    call(
        &app,
        "PUT",
        &file,
        token,
        &[("if-match", updated.etag())],
        &"x".repeat(1025),
        413,
    )
    .await;
    call(&app, "DELETE", &file, token, &[], "", 428).await;
    call(&app, "DELETE", &file, token, &old, "", 412).await;
    call(
        &app,
        "DELETE",
        &file,
        token,
        &[("if-match", updated.etag())],
        "",
        204,
    )
    .await;
    call(&app, "GET", &file, token, &[], "", 404).await;
    call(&app, "DELETE", &collection, token, &[], "", 204).await;
    call(&app, "DELETE", &root, token, &[], "", 403).await;
}
#[tokio::test]
async fn reject_unsafe_names_before_storage() {
    let dir = tempfile::tempdir().unwrap();
    let app = application(&dir.path().join("store"), 100, 100).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    for suffix in [
        "..", ".", "/abc", "abc//b", "a/./b", "a/%2E%2e", "a%2fb", "a%5Cb", "x%00", "x%7F", "a?b",
        "x%252Fy", "%", "a%0d", "a%ff", "a\\b",
    ] {
        call(&app, "GET", &format!("{root}{suffix}"), token, &[], "", 400).await;
    }
    call(&app, "GET", &root, "", &[], "", 401).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_independent_http_writers_share_one_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let app = application(&path, 100, 100).await;
    let ticket = login(&app, UPSTREAM).await;
    let (token, root) = credentials(&ticket);
    let file = format!("{root}race");
    let tag = call(&app, "PUT", &file, token, CREATE, "initial", 201).await;
    let first = listen(app).await;
    let second = listen(application(&path, 100, 100).await).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let write = |origin: String, value: &'static str| {
        client
            .put(format!("{origin}{file}"))
            .bearer_auth(token)
            .header("if-match", tag.etag())
            .body(value)
            .send()
    };
    let (a, b) = tokio::join!(write(first.clone(), "left"), write(second, "right"));
    let mut codes = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    codes.sort();
    assert_eq!(codes, [204, 412]);
    let text = client
        .get(format!("{first}{file}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(matches!(text.as_str(), "left" | "right"));
}
