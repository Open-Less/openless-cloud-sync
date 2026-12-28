use super::Meta;
use crate::{BAD, FULL, Result};
use roxmltree::{Document, ParsingOptions};

use std::time::{Duration, UNIX_EPOCH};

const LIVE: &[&str] = &[
    "displayname",
    "resourcetype",
    "getetag",
    "getcontentlength",
    "getcontenttype",
    "getlastmodified",
    "creationdate",
];
type Props = Vec<(String, String)>;

fn wanted(body: &[u8]) -> Result<(bool, Props)> {
    let all = || {
        LIVE.iter()
            .map(|s| ("DAV:".to_owned(), s.to_string()))
            .collect::<Props>()
    };
    if body.is_empty() {
        return Ok((false, all()));
    }
    let text = std::str::from_utf8(body).map_err(|_| BAD)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            nodes_limit: 256,
            ..Default::default()
        },
    )
    .map_err(|_| BAD)?;
    let root = doc.root_element();
    if !root.has_tag_name(("DAV:", "propfind")) {
        return Err(BAD);
    }
    let op = root.first_element_child().ok_or(BAD)?;
    if op.has_tag_name(("DAV:", "propname")) {
        return Ok((true, all()));
    }
    let (mut values, parent) = if op.has_tag_name(("DAV:", "allprop")) {
        (
            all(),
            op.next_sibling_element()
                .filter(|n| n.has_tag_name(("DAV:", "include"))),
        )
    } else {
        if !op.has_tag_name(("DAV:", "prop")) {
            return Err(BAD);
        }
        (Vec::new(), Some(op))
    };
    if let Some(container) = parent {
        for item in container.children().filter(|c| c.is_element()) {
            let tag = item.tag_name();
            values.push((
                tag.namespace().unwrap_or_default().into(),
                tag.name().into(),
            ));
        }
    }
    if values.is_empty()
        || values
            .iter()
            .map(|(ns, p)| ns.len() + p.len())
            .sum::<usize>()
            > 32768
    {
        return Err(BAD);
    }
    Ok((false, values))
}

fn escaped(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render(tenant: &str, items: Vec<Meta>, body: &[u8]) -> Result<String> {
    let (names, props) = wanted(body)?;
    let mut out =
        String::from(r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#);
    for meta in items {
        let dir = meta.directory;
        let mut href = format!("/dav/{tenant}/");
        if !meta.path.is_empty() {
            const ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
                .remove(b'-')
                .remove(b'.')
                .remove(b'_')
                .remove(b'~')
                .remove(b'/');
            href.push_str(&percent_encoding::utf8_percent_encode(&meta.path, ESCAPE).to_string());
            if dir {
                href.push('/')
            }
        }
        out.push_str(&format!("<D:response><D:href>{href}</D:href>"));
        let mut found = String::new();
        let mut missing = String::new();
        for (ns, prop) in &props {
            if ns != "DAV:" || !LIVE.contains(&prop.as_str()) {
                missing.push_str(&format!(r#"<{prop} xmlns="{}"/>"#, escaped(ns)));
                continue;
            }
            let value = if names {
                String::new()
            } else {
                match prop.as_str() {
                    "displayname" => escaped(meta.path.rsplit('/').next().unwrap_or_default()),
                    "resourcetype" if dir => "<D:collection/>".into(),
                    "getetag" => meta.tag.clone(),
                    "getcontentlength" => meta.size.to_string(),
                    "getcontenttype" => if dir {
                        "httpd/unix-directory"
                    } else {
                        "application/octet-stream"
                    }
                    .into(),
                    "getlastmodified" => {
                        httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(meta.modified))
                    }
                    "creationdate" => meta.created.clone(),
                    _ => String::new(),
                }
            };
            found.push_str(&format!("<D:{prop}>{value}</D:{prop}>"));
        }
        for (status, part) in [("200 OK", found), ("404 Not Found", missing)] {
            if !part.is_empty() {
                out.push_str(&format!("<D:propstat><D:prop>{part}</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"));
            }
        }
        out.push_str("</D:response>");
        if out.len() > 16 * 1024 * 1024 {
            return Err(FULL);
        }
    }
    out.push_str("</D:multistatus>");
    Ok(out)
}
