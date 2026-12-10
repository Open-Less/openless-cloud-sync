//! V2 wire envelope. KEM and AEAD operations belong to the client.
use crate::{error::Result, protocol, usage};
use serde::{Deserialize, Serialize};

pub(crate) const CAPABILITIES: &str = "/v2/capabilities";
pub(crate) const RESOURCE: &str = "/v2/me/vault";
pub(crate) const SNAPSHOT: &str = "/v2/me/vault/snapshot";
pub(crate) const OPERATIONS: &str = "/v2/me/operations/";
pub const PROFILE: &str = "ml-kem-1024-hkdf-sha512-xchacha20poly1305-v2";
pub const KEM_CIPHERTEXT_BYTES: usize = 1568;
const AEAD: &str = "xchacha20poly1305-ietf";
const CODEC: &str = "json-pad64k-v1";

pub(crate) fn etag(value: Option<&str>) -> Result<&str> {
    protocol::namespaced_etag(value, "pq-v2-")
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Create,
    Snapshot,
    KeyRotation,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Snapshot => "snapshot",
            Self::KeyRotation => "key_rotation",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payload<C> {
    pub nonce: String,
    pub ciphertext_sha256: String,
    pub ciphertext: C,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bundle<C = String> {
    pub protocol_version: u32,
    pub payload_schema_version: u32,
    pub owner_github_id: String,
    pub vault_id: String,
    pub key_id: String,
    pub base_revision: String,
    pub revision: String,
    pub operation_id: String,
    pub kind: Kind,
    pub crypto_profile: String,
    pub aead: String,
    pub codec: String,
    pub kem_ciphertext: String,
    pub snapshot: Payload<C>,
    pub usage: Option<Payload<C>>,
}

#[derive(Clone, Copy)]
pub enum Domain {
    Snapshot,
    Usage,
}

impl<C: AsRef<str>> Bundle<C> {
    pub fn validate(&self, owner: &str) -> Result<usize> {
        protocol::validate_header(
            (self.protocol_version, self.payload_schema_version),
            2,
            owner,
            &self.owner_github_id,
            [&self.vault_id, &self.key_id, &self.operation_id],
            &self.base_revision,
            &self.revision,
        )?;
        if self.crypto_profile != PROFILE || self.aead != AEAD || self.codec != CODEC {
            return Err(protocol::crypto_error());
        }
        protocol::fixed_base64::<KEM_CIPHERTEXT_BYTES>(&self.kem_ciphertext)?;
        protocol::fixed_base64::<24>(&self.snapshot.nonce)?;
        let size = protocol::validate_ciphertext(
            self.snapshot.ciphertext.as_ref(),
            &self.snapshot.ciphertext_sha256,
            protocol::MAX_CIPHERTEXT,
        )?;
        if let Some(usage) = &self.usage {
            protocol::fixed_base64::<24>(&usage.nonce)?;
            if usage.nonce == self.snapshot.nonce {
                return Err(protocol::crypto_error());
            }
            protocol::validate_ciphertext(
                usage.ciphertext.as_ref(),
                &usage.ciphertext_sha256,
                usage::MAX_CIPHERTEXT,
            )?;
        }
        Ok(size)
    }

    /// Transcript for both HKDF-Expand and AEAD. The client supplies its pinned origin.
    pub fn aad(&self, origin: &str, domain: Domain) -> Option<Vec<u8>> {
        let usage_nonce = self.usage.as_ref().map(|payload| &payload.nonce);
        let domain = match domain {
            Domain::Snapshot => "snapshot",
            Domain::Usage => {
                usage_nonce?;
                "service-usage"
            }
        };
        Some(
            serde_json::to_vec(&serde_json::json!([
                "openless-cloud-sync",
                self.protocol_version,
                domain,
                origin,
                self.owner_github_id,
                self.vault_id,
                self.key_id,
                self.base_revision,
                self.revision,
                self.operation_id,
                self.kind,
                self.payload_schema_version,
                self.crypto_profile,
                self.aead,
                self.codec,
                self.kem_ciphertext,
                self.snapshot.nonce,
                usage_nonce
            ]))
            .expect("AAD serialization"),
        )
    }
}
