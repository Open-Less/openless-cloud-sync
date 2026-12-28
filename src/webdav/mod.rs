pub(crate) mod properties;
use crate::{BAD, DENIED, Failure, Result, auth::Grant};
use axum::http::StatusCode;
use percent_encoding::percent_decode_str;

pub struct Path {
    pub relative: String,
    pub trailing: bool,
}
impl Path {
    pub fn parse(raw: &str, tenant: &str) -> Result<Self> {
        if raw.len() > 4096 {
            return Err(BAD);
        }
        let trailing = raw.ends_with('/');
        let mut parts = raw.strip_suffix('/').unwrap_or(raw).split('/');
        let owner = parts.next().filter(|s| !s.is_empty()).ok_or(BAD)?;
        if owner != tenant {
            return Err(DENIED);
        }
        let mut relative = String::new();
        for part in parts {
            if part.as_bytes().iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && !part
                        .as_bytes()
                        .get(i + 1..i + 3)
                        .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
            }) {
                return Err(BAD);
            }
            let value = percent_decode_str(part).decode_utf8().map_err(|_| BAD)?;
            if matches!(value.as_ref(), "" | "." | "..")
                || value.len() > 255
                || value.chars().any(|c| {
                    c.is_control()
                        || matches!(c, '/' | '\\' | '%' | '?' | '#' | '\u{fffe}' | '\u{ffff}')
                })
            {
                return Err(BAD);
            }
            if !relative.is_empty() {
                relative.push('/')
            }
            relative.push_str(&value)
        }
        if relative.len() > 1024 {
            return Err(BAD);
        }
        Ok(Self { relative, trailing })
    }
}
pub struct Conditions {
    pub matches: Option<String>,
    pub absent: Option<String>,
}
impl Conditions {
    pub(crate) fn check(&self, action: &Action, current: Option<&Meta>) -> Result<bool> {
        let tag = current.map(|m| m.tag.as_str());
        let failed = Failure(StatusCode::PRECONDITION_FAILED);
        if self.matches.is_some() && self.absent.is_some() {
            return Err(BAD);
        }
        let put = matches!(action, Action::Put(_));
        let delete = matches!(action, Action::Delete);
        if put || (delete && current.is_some_and(|m| !m.directory)) {
            if self.matches.is_none() && (!put || self.absent.is_none()) {
                return Err(Failure(StatusCode::PRECONDITION_REQUIRED));
            }
            if self.absent.as_deref().is_some_and(|s| s != "*") {
                return Err(BAD);
            }
        }
        if let Some(value) = &self.matches {
            let valid = if put || delete {
                Some(value.as_str()) == tag
            } else if value == "*" {
                tag.is_some()
            } else {
                value.split(',').map(str::trim).any(|s| Some(s) == tag)
            };
            if !valid {
                return Err(failed);
            }
        }
        if let (Some(value), Some(tag)) = (&self.absent, tag)
            && (value == "*"
                || value
                    .split(',')
                    .map(str::trim)
                    .any(|s| s.strip_prefix("W/").unwrap_or(s) == tag))
        {
            if matches!(action, Action::Read { .. }) {
                return Ok(false);
            }
            return Err(failed);
        }
        Ok(true)
    }
}
pub struct Meta {
    pub path: String,
    pub directory: bool,
    pub tag: String,
    pub size: u64,
    pub created: String,
    pub modified: u64,
}
pub enum Action {
    Mkcol,
    Put(Vec<u8>),
    Delete,
    Read { head: bool },
    List { children: bool },
}
pub enum Outcome {
    Written {
        created: bool,
        tag: String,
    },
    Deleted,
    Unchanged(String),
    Object {
        tag: String,
        size: u64,
        body: Vec<u8>,
    },
    Entries(Vec<Meta>),
}
pub trait Documents: Send + Sync {
    fn apply(
        &self,
        grant: Grant,
        path: Path,
        conditions: Conditions,
        action: Action,
    ) -> Result<Outcome>;
}
