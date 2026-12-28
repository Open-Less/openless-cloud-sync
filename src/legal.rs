use crate::{MISSING, Result};
use axum::{
    body::Bytes,
    http::{Method, header},
    response::{IntoResponse, Response},
};

pub struct Legal {
    pub revision: String,
    pub source: Bytes,
}
impl Legal {
    pub fn respond(&self, method: &Method, path: &str) -> Result<Response> {
        if *method != Method::GET && *method != Method::HEAD {
            return Err(MISSING);
        }
        let name = path.strip_prefix("/sync-meta").unwrap_or(path);
        let content = match name {
            "/revision" => self.revision.clone(),
            "/license" => include_str!("../LICENSE").into(),
            "/third-party-notices" => include_str!("../THIRD_PARTY_NOTICES.md").into(),
            "/source.tar.gz" if path.starts_with("/sync-meta/") => {
                return Ok((
                    [(header::CONTENT_TYPE, "application/gzip")],
                    self.source.clone(),
                )
                    .into_response());
            }
            _ => return Err(MISSING),
        };
        Ok(content.into_response())
    }
}
