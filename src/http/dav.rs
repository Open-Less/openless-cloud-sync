use super::{Service, read, single};
use crate::{
    BAD, DENIED, Failure, INTERNAL, Result, blocking,
    webdav::{Action, Conditions, Outcome, Path, properties},
};
use axum::{
    body::Body,
    http::{HeaderValue, Request, StatusCode as S, header},
    response::{IntoResponse, Response},
};

pub(super) const ALLOW: &str = "OPTIONS, HEAD, GET, PUT, DELETE, MKCOL, PROPFIND";
fn tagged(mut response: Response, tag: &str) -> Result<Response> {
    response
        .headers_mut()
        .insert(header::ETAG, tag.parse().map_err(|_| INTERNAL)?);
    Ok(response)
}
fn xml(status: S, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        body,
    )
        .into_response()
}
pub async fn dispatch(service: &Service, request: Request<Body>) -> Result<Response> {
    let (head, body) = request.into_parts();
    let grant = service.authenticate(&head.headers).await?;
    if head.uri.query().is_some() || head.headers.contains_key(header::CONTENT_RANGE) {
        return Err(BAD);
    }
    let tenant = grant.tenant.clone();
    let path = Path::parse(head.uri.path().strip_prefix("/dav/").ok_or(BAD)?, &tenant)?;
    let conditions = Conditions {
        matches: single(&head.headers, "if-match")?.map(str::to_owned),
        absent: single(&head.headers, "if-none-match")?.map(str::to_owned),
    };
    let mut props = Vec::new();
    let action = match head.method.as_str() {
        "OPTIONS" => return Ok((S::OK, [(header::ALLOW, ALLOW)]).into_response()),
        "GET" | "HEAD" => Action::Read {
            head: head.method == "HEAD",
        },
        "PUT" => Action::Put(read(body, service.max_object).await?),
        "DELETE" => Action::Delete,
        "MKCOL" => {
            if !read(body, 8192).await?.is_empty() {
                return Err(Failure(S::UNSUPPORTED_MEDIA_TYPE));
            }
            Action::Mkcol
        }
        "PROPFIND" => {
            let children = match single(&head.headers, "depth")?.unwrap_or("infinity") {
                "0" => false,
                "1" => true,
                "infinity" => {
                    return Ok(xml(
                        DENIED.0,
                        r#"<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#.into(),
                    ));
                }
                _ => return Err(BAD),
            };
            props = read(body, 32768).await?;
            Action::List { children }
        }
        _ => return Err(Failure(S::METHOD_NOT_ALLOWED)),
    };
    let documents = service.documents.clone();
    blocking(
        move || match documents.apply(grant, path, conditions, action)? {
            Outcome::Written { tag, created } => tagged(
                if created { S::CREATED } else { S::NO_CONTENT }.into_response(),
                &tag,
            ),
            Outcome::Deleted => Ok(S::NO_CONTENT.into_response()),
            Outcome::Unchanged(tag) => tagged(S::NOT_MODIFIED.into_response(), &tag),
            Outcome::Object { tag, size, body } => {
                let mut response =
                    ([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response();
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(size));
                tagged(response, &tag)
            }
            Outcome::Entries(items) => Ok(xml(
                S::MULTI_STATUS,
                properties::render(&tenant, items, &props)?,
            )),
        },
    )
    .await
}
