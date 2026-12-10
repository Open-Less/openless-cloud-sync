use crate::{
    error::{ApiError, Result},
    protocol::{self, Metadata, Receipt, Snapshot, WireCiphertext},
};
use serde::{Deserialize, Serialize};

pub(crate) const FEATURE: &str = "/v1/features/service-usage";
pub(crate) const RESOURCE: &str = "/v1/me/vault/usage";
pub(crate) const SNAPSHOT: &str = "/v1/me/vault/usage/snapshot";
pub(crate) const ROTATE: &str = "/v1/me/vault/usage/password-change";
pub(crate) const OPERATIONS: &str = "/v1/me/vault/usage/operations/";
pub const MAX_CIPHERTEXT: usize = 1_048_592;
pub const MAX_BODY: usize = 1_572_864;
const ETAG_PREFIX: &str = "usage-v1-";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageMetadata {
    pub protocol_version: u32,
    pub state: UsageState,
    pub owner_github_id: String,
    pub vault_id: String,
    pub key_id: String,
    pub revision: String,
    pub updated_at: Option<String>,
    pub last_operation_id: Option<String>,
    pub ciphertext_sha256: Option<String>,
    pub ciphertext_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageState {
    Empty,
    Active,
}

impl UsageMetadata {
    pub(crate) fn empty(vault: &Metadata) -> Result<Self> {
        Ok(Self {
            protocol_version: 1,
            state: UsageState::Empty,
            owner_github_id: vault.owner_github_id.clone(),
            vault_id: vault.vault_id.clone().ok_or_else(ApiError::unavailable)?,
            key_id: vault.key_id.clone().ok_or_else(ApiError::unavailable)?,
            revision: "0".into(),
            updated_at: None,
            last_operation_id: None,
            ciphertext_sha256: None,
            ciphertext_bytes: 0,
        })
    }

    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("usage metadata serialization");
        format!("\"{ETAG_PREFIX}{}\"", protocol::hash(&bytes))
    }
}

pub(crate) fn etag(value: Option<&str>) -> Result<&str> {
    let value = protocol::etag(value)?;
    let digest = value[1..value.len() - 1]
        .strip_prefix(ETAG_PREFIX)
        .ok_or_else(ApiError::invalid)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ApiError::invalid());
    }
    Ok(value)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageSnapshot<C = String> {
    pub protocol_version: u32,
    pub payload_schema_version: u32,
    pub owner_github_id: String,
    pub vault_id: String,
    pub key_id: String,
    pub base_revision: String,
    pub revision: String,
    pub operation_id: String,
    pub aead: String,
    pub codec: String,
    pub nonce: String,
    pub ciphertext_sha256: String,
    pub ciphertext: C,
}

impl<C: AsRef<str>> UsageSnapshot<C> {
    pub fn validate(&self, owner: &str) -> Result<usize> {
        protocol::validate_legacy_header(
            (self.protocol_version, self.payload_schema_version),
            owner,
            &self.owner_github_id,
            [&self.vault_id, &self.key_id, &self.operation_id],
            &self.base_revision,
            &self.revision,
        )?;
        if self.aead != "xchacha20poly1305-ietf" || self.codec != "json-pad64k-v1" {
            return Err(protocol::crypto_error());
        }
        protocol::validate_base64::<24>(&self.nonce)?;
        protocol::validate_ciphertext(
            self.ciphertext.as_ref(),
            &self.ciphertext_sha256,
            MAX_CIPHERTEXT,
        )
    }

    /// The server never decrypts. This is used by client interop fixtures.
    pub fn aad(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([
            "openless-cloud-sync",
            1,
            "service-usage",
            self.owner_github_id,
            self.vault_id,
            self.key_id,
            self.base_revision,
            self.revision,
            self.operation_id,
            self.payload_schema_version,
            self.aead,
            self.codec
        ]))
        .expect("AAD serialization")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Rotation<'a> {
    #[serde(borrow)]
    pub vault_snapshot: Snapshot<WireCiphertext<'a>>,
    pub usage_if_match: String,
    #[serde(borrow)]
    pub usage_snapshot: UsageSnapshot<WireCiphertext<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RotationReceipt {
    pub vault_receipt: Receipt,
    pub usage_receipt: Receipt,
}
