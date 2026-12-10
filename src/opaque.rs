use crate::{
    error::{ApiError, Result},
    protocol,
};
use axum::http::StatusCode;
use uuid::{Uuid, Variant};

pub(crate) const FEATURE: &str = "/v2/capabilities";
pub(crate) const VAULT: &str = "/v2/me/vault";
pub(crate) const SNAPSHOT: &str = "/v2/me/vault/snapshot";
pub(crate) const OPERATIONS: &str = "/v2/me/operations/";
pub const HEADER_BYTES: usize = 101;
pub const MAX_BODY: usize = HEADER_BYTES + protocol::MAX_CIPHERTEXT;

#[derive(PartialEq, Eq)]
pub(crate) enum Kind {
    Create,
    Snapshot,
    Rekey,
    Upgrade,
}

impl Kind {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Snapshot => "snapshot",
            Self::Rekey => "password_change",
            Self::Upgrade => "upgrade",
        }
    }
}

pub(crate) struct Upload<'a> {
    pub kind: Kind,
    pub vault: String,
    pub key: String,
    pub base: String,
    pub revision: String,
    pub legacy_usage_digest: &'a [u8; 32],
    pub blob: &'a [u8],
}

impl<'a> Upload<'a> {
    pub(crate) fn read(body: &'a [u8], owner: &str, operation: &str) -> Result<Self> {
        if body.len() > MAX_BODY {
            return Err(ApiError::too_large());
        }
        let (header, blob) = body
            .split_first_chunk::<HEADER_BYTES>()
            .ok_or_else(ApiError::invalid)?;
        if &header[..4] != b"OLS2" {
            return Err(protocol::unsupported());
        }
        let kind = match header[4] {
            0 => Kind::Create,
            1 => Kind::Snapshot,
            2 => Kind::Rekey,
            3 => Kind::Upgrade,
            _ => return Err(ApiError::invalid()),
        };
        let claimed_owner = u64::from_be_bytes(header[5..13].try_into().unwrap());
        if claimed_owner == 0 || blob.is_empty() {
            return Err(ApiError::invalid());
        }
        if protocol::revision(owner)? != claimed_owner {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_mismatch"));
        }
        let parse_id = |bytes| {
            let id = Uuid::from_slice(bytes).map_err(|_| ApiError::invalid())?;
            if id.get_version_num() != 4 || id.get_variant() != Variant::RFC4122 {
                return Err(ApiError::invalid());
            }
            Ok(id.to_string())
        };
        let vault = parse_id(&header[13..29])?;
        let key = parse_id(&header[29..45])?;
        let base = u64::from_be_bytes(header[45..53].try_into().unwrap());
        if parse_id(&header[53..69])? != operation {
            return Err(ApiError::invalid());
        }
        let legacy_usage_digest = header[69..101].try_into().unwrap();
        if kind != Kind::Upgrade && legacy_usage_digest != &[0; 32] {
            return Err(ApiError::invalid());
        }
        let base_string = base.to_string();
        let revision = base
            .checked_add(1)
            .ok_or_else(|| ApiError::conflict("revision_exhausted", &base_string))?
            .to_string();
        Ok(Self {
            kind,
            vault,
            key,
            base: base_string,
            revision,
            legacy_usage_digest,
            blob,
        })
    }
}
