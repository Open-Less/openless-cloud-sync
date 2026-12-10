use crate::error::{ApiError, Result};
use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use base64_simd::{AsOut, URL_SAFE_NO_PAD as SIMD_BASE64};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const MAX_BODY: usize = 25_165_824;
pub const MAX_CONTROL: usize = 8192;
pub const MAX_CIPHERTEXT: usize = 16_777_232;
pub const MAX_JSON: usize = 15_728_640;
pub const PROFILE: &str = "argon2id-xchacha20poly1305-v1";
pub const RETENTION: i64 = 604800;

pub(crate) fn unsupported() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "unsupported_protocol")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kdf {
    pub name: String,
    pub version: u32,
    #[serde(rename = "memoryKiB")]
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot<C = String> {
    pub protocol_version: u32,
    pub payload_schema_version: u32,
    pub owner_github_id: String,
    pub vault_id: String,
    pub key_id: String,
    pub base_revision: String,
    pub revision: String,
    pub operation_id: String,
    pub kind: UploadKind,
    pub crypto_profile: String,
    pub kdf: Kdf,
    pub aead: String,
    pub codec: String,
    pub nonce: String,
    pub ciphertext_sha256: String,
    pub ciphertext: C,
}

#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct WireCiphertext<'a>(#[serde(borrow)] Cow<'a, str>);

impl AsRef<str> for WireCiphertext<'_> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadKind {
    Create,
    Snapshot,
    PasswordChange,
}

impl UploadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Snapshot => "snapshot",
            Self::PasswordChange => "password_change",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteRequest {
    pub protocol_version: u32,
    pub base_revision: String,
    pub operation_id: String,
    pub expected_vault_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    pub protocol_version: u32,
    pub state: String,
    pub owner_github_id: String,
    pub revision: String,
    pub vault_id: Option<String>,
    pub key_id: Option<String>,
    pub updated_at: Option<String>,
    pub payload_schema_version: Option<u32>,
    pub ciphertext_bytes: usize,
    pub ciphertext_sha256: Option<String>,
    pub last_operation_id: Option<String>,
}

impl Metadata {
    pub fn empty(owner: &str) -> Self {
        Self {
            protocol_version: 1,
            state: "empty".into(),
            owner_github_id: owner.into(),
            revision: "0".into(),
            vault_id: None,
            key_id: None,
            updated_at: None,
            payload_schema_version: None,
            ciphertext_bytes: 0,
            ciphertext_sha256: None,
            last_operation_id: None,
        }
    }
    pub fn etag(&self) -> String {
        // Binds the account, state and immutable operation, even for empty vaults.
        let bytes = serde_json::to_vec(self).expect("metadata serialization");
        format!("\"{}\"", hash(&bytes))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub operation_id: String,
    pub status: String,
    pub kind: String,
    pub committed_revision: String,
    pub committed_at: String,
    pub vault_id: String,
    pub ciphertext_sha256: Option<String>,
}

pub fn hash(bytes: &[u8]) -> String {
    hex_digest(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

pub(crate) fn hex_digest(digest: aws_lc_rs::digest::Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0; 64];
    for (&byte, pair) in digest.as_ref().iter().zip(hex.as_chunks_mut::<2>().0) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    std::str::from_utf8(&hex).expect("ASCII digest").into()
}

pub fn revision(value: &str) -> Result<u64> {
    if value.is_empty()
        || value.len() > 20
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(ApiError::invalid());
    }
    value.parse::<u64>().map_err(|_| ApiError::invalid())
}

pub fn uuid(value: &str) -> Result<()> {
    let id = uuid::Uuid::parse_str(value).map_err(|_| ApiError::invalid())?;
    if id.get_version_num() != 4
        || id.get_variant() != uuid::Variant::RFC4122
        || id
            .hyphenated()
            .encode_lower(&mut uuid::Uuid::encode_buffer())
            != value
    {
        return Err(ApiError::invalid());
    }
    Ok(())
}

pub fn etag(value: Option<&str>) -> Result<&str> {
    let value = value
        .ok_or_else(|| ApiError::new(StatusCode::PRECONDITION_REQUIRED, "precondition_required"))?;
    if value.len() < 3
        || value.len() > 130
        || !value.starts_with('"')
        || !value.ends_with('"')
        || !value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|b| *b == b'!' || (b'#'..=b'~').contains(b))
    {
        return Err(ApiError::invalid());
    }
    Ok(value)
}

pub fn decode(value: &str, bytes: Option<usize>) -> Result<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|_| crypto_error())?;
    if bytes.is_some_and(|expected| decoded.len() != expected) {
        return Err(crypto_error());
    }
    Ok(decoded)
}

pub(crate) fn crypto_error() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_crypto_header")
}

pub(crate) fn validate_legacy_header(
    versions: (u32, u32),
    owner: &str,
    claimed_owner: &str,
    ids: [&str; 3],
    base: &str,
    next: &str,
) -> Result<()> {
    if versions != (1, 1) {
        return Err(unsupported());
    }
    if revision(claimed_owner)? == 0 {
        return Err(ApiError::invalid());
    }
    if claimed_owner != owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_mismatch"));
    }
    for id in ids {
        uuid(id)?;
    }
    let expected = revision(base)?
        .checked_add(1)
        .ok_or_else(|| ApiError::conflict("revision_exhausted", base))?;
    if revision(next)? != expected {
        return Err(ApiError::invalid());
    }
    Ok(())
}

pub(crate) fn validate_base64<const N: usize>(value: &str) -> Result<()> {
    if value.len() != SIMD_BASE64.encoded_length(N) {
        return Err(crypto_error());
    }
    let mut decoded = [0; N];
    SIMD_BASE64
        .decode(value.as_bytes(), decoded.as_mut_slice().as_out())
        .map_err(|_| crypto_error())?;
    Ok(())
}

pub(crate) fn validate_ciphertext(value: &str, expected: &str, max: usize) -> Result<usize> {
    let input = value.as_bytes();
    if input.len() > SIMD_BASE64.encoded_length(max) {
        return Err(ApiError::too_large());
    }
    let len = SIMD_BASE64
        .decoded_length(input)
        .map_err(|_| crypto_error())?;
    if len > max {
        return Err(ApiError::too_large());
    }
    if len < 65_552 || !(len - 16).is_multiple_of(65_536) {
        return Err(crypto_error());
    }
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    // Align chunks to Base64 quanta. The strict decoder checks the final unused bits.
    let mut scratch = [0; 12 * 1024];
    for chunk in input.chunks(16 * 1024) {
        let decoded = SIMD_BASE64
            .decode(chunk, scratch.as_mut_slice().as_out())
            .map_err(|_| crypto_error())?;
        digest.update(decoded);
    }
    if hex_digest(digest.finish()) != expected {
        return Err(crypto_error());
    }
    Ok(len)
}

impl<C: AsRef<str>> Snapshot<C> {
    pub fn validate(&self, owner: &str) -> Result<usize> {
        validate_legacy_header(
            (self.protocol_version, self.payload_schema_version),
            owner,
            &self.owner_github_id,
            [&self.vault_id, &self.key_id, &self.operation_id],
            &self.base_revision,
            &self.revision,
        )?;
        if self.crypto_profile != PROFILE
            || self.aead != "xchacha20poly1305-ietf"
            || self.codec != "json-pad64k-v1"
            || self.kdf.name != "argon2id"
            || self.kdf.version != 19
            || self.kdf.memory_kib != 65536
            || self.kdf.iterations != 3
            || self.kdf.parallelism != 4
        {
            return Err(crypto_error());
        }
        validate_base64::<16>(&self.kdf.salt)?;
        validate_base64::<24>(&self.nonce)?;
        validate_ciphertext(
            self.ciphertext.as_ref(),
            &self.ciphertext_sha256,
            MAX_CIPHERTEXT,
        )
    }

    /// Canonical AAD for client interoperability fixtures; the service never decrypts.
    pub fn aad(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([
            "openless-cloud-sync",
            1,
            "snapshot",
            self.owner_github_id,
            self.vault_id,
            self.key_id,
            self.base_revision,
            self.revision,
            self.operation_id,
            self.kind,
            self.payload_schema_version,
            self.crypto_profile,
            self.kdf.name,
            self.kdf.version,
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism,
            self.kdf.salt,
            self.aead,
            self.codec
        ]))
        .expect("AAD serialization")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_base64_checks_final_bits_and_accepts_escaped_json() {
        let bytes = vec![0; 65_552];
        let canonical = URL_SAFE_NO_PAD.encode(&bytes);
        assert_eq!(
            validate_ciphertext(&canonical, &hash(&bytes), MAX_CIPHERTEXT).unwrap(),
            bytes.len()
        );
        let noncanonical = format!("{}B", &canonical[..canonical.len() - 1]);
        assert_eq!(
            validate_ciphertext(&noncanonical, &hash(&bytes), MAX_CIPHERTEXT)
                .unwrap_err()
                .code,
            "invalid_crypto_header"
        );
        let plain: WireCiphertext<'_> = serde_json::from_str("\"AA\"").unwrap();
        let escaped: WireCiphertext<'_> = serde_json::from_str("\"\\u0041A\"").unwrap();
        assert!(matches!(plain.0, Cow::Borrowed("AA")));
        assert_eq!(escaped.as_ref(), plain.as_ref());
    }
}
