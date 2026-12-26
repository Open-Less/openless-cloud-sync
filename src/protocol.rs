use crate::error::{ApiError, Result};
use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 2;
pub const PAYLOAD_SCHEMA_VERSION: u32 = 1;
pub const PROFILE: &str = "openless-hybrid-v2";
pub const AEAD: &str = "xchacha20poly1305-ietf";
pub const CODEC: &str = "ol-json-pad64k-v2";

pub const MAX_BODY: usize = 25_165_824;
pub const MAX_CONTROL: usize = 8_192;
pub const MAX_CIPHERTEXT: usize = 16_777_232;
pub const MAX_DELTA_CIPHERTEXT: usize = 524_304;
pub const MIN_CIPHERTEXT: usize = 65_552;
pub const PADDING_BLOCK: usize = 65_536;
pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_JSON: usize = 15_728_640;
pub const MAX_DELTA_DEPTH: u64 = 7;
pub const CHECKPOINT_INTERVAL: u64 = 8;
pub const RETENTION: i64 = 604_800;

pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 24;
pub const KEM_CIPHERTEXT_BYTES: usize = 1_120;
pub const ML_DSA_SIGNATURE_BYTES: usize = 3_309;
pub const ED25519_SIGNATURE_BYTES: usize = 64;

const fn b64_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

pub const MAX_CIPHERTEXT_B64: usize = b64_len(MAX_CIPHERTEXT);
pub const MAX_DELTA_CIPHERTEXT_B64: usize = b64_len(MAX_DELTA_CIPHERTEXT);
pub const SALT_B64_LEN: usize = b64_len(SALT_BYTES);
pub const NONCE_B64_LEN: usize = b64_len(NONCE_BYTES);
pub const KEM_CIPHERTEXT_B64_LEN: usize = b64_len(KEM_CIPHERTEXT_BYTES);
pub const ML_DSA_SIGNATURE_B64_LEN: usize = b64_len(ML_DSA_SIGNATURE_BYTES);
pub const ED25519_SIGNATURE_B64_LEN: usize = b64_len(ED25519_SIGNATURE_BYTES);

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
pub struct Snapshot {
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
    pub kem_ciphertext: String,
    pub ml_dsa_signature: String,
    pub ed25519_signature: String,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_sha256: Option<String>,
    pub ciphertext_sha256: String,
    pub ciphertext: String,
}

fn deserialize_optional_non_null_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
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
            protocol_version: PROTOCOL_VERSION,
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
        // Binds protocol version, account, state, and immutable operation, even for empty vaults.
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
    format!("{:x}", Sha256::digest(bytes))
}

pub fn sha256_hex(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(crypto_error());
    }
    Ok(())
}

pub fn decode_hex_32(value: &str) -> Result<[u8; 32]> {
    sha256_hex(value)?;
    let mut out = [0u8; 32];
    let (chunks, _) = value.as_bytes().as_chunks::<2>();
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let high = hex_nibble(chunk[0])?;
        let low = hex_nibble(chunk[1])?;
        *slot = (high << 4) | low;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(crypto_error()),
    }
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

pub fn positive_revision(value: &str) -> Result<u64> {
    let parsed = revision(value)?;
    if parsed == 0 {
        return Err(ApiError::invalid());
    }
    Ok(parsed)
}

pub fn uuid(value: &str) -> Result<()> {
    let id = uuid::Uuid::parse_str(value).map_err(|_| ApiError::invalid())?;
    if id.get_version_num() != 4
        || id.get_variant() != uuid::Variant::RFC4122
        || id.to_string() != value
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
    if bytes.is_some_and(|expected| decoded.len() != expected)
        || URL_SAFE_NO_PAD.encode(&decoded) != value
    {
        return Err(crypto_error());
    }
    Ok(decoded)
}

fn decode_fixed(value: &str, expected_bytes: usize, expected_b64_len: usize) -> Result<()> {
    if value.len() != expected_b64_len {
        return Err(crypto_error());
    }
    decode(value, Some(expected_bytes))?;
    Ok(())
}

fn crypto_error() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_crypto_header")
}

impl Snapshot {
    pub fn is_delta(&self) -> bool {
        self.parent_sha256.is_some()
    }

    pub fn validate(&self, owner: &str) -> Result<usize> {
        if self.protocol_version != PROTOCOL_VERSION
            || self.payload_schema_version != PAYLOAD_SCHEMA_VERSION
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "unsupported_protocol",
            ));
        }
        positive_revision(&self.owner_github_id)?;
        if self.owner_github_id != owner {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_mismatch"));
        }
        for id in [&self.vault_id, &self.key_id, &self.operation_id] {
            uuid(id)?;
        }
        let base = revision(&self.base_revision)?;
        let next = base
            .checked_add(1)
            .ok_or_else(|| ApiError::conflict("revision_exhausted", &self.base_revision))?;
        if revision(&self.revision)? != next {
            return Err(ApiError::invalid());
        }
        if self.crypto_profile != PROFILE
            || self.aead != AEAD
            || self.codec != CODEC
            || self.kdf.name != "argon2id"
            || self.kdf.version != 19
            || self.kdf.memory_kib != 65_536
            || self.kdf.iterations != 3
            || self.kdf.parallelism != 4
        {
            return Err(crypto_error());
        }
        decode_fixed(&self.kdf.salt, SALT_BYTES, SALT_B64_LEN)?;
        decode_fixed(&self.nonce, NONCE_BYTES, NONCE_B64_LEN)?;
        decode_fixed(
            &self.kem_ciphertext,
            KEM_CIPHERTEXT_BYTES,
            KEM_CIPHERTEXT_B64_LEN,
        )?;
        decode_fixed(
            &self.ml_dsa_signature,
            ML_DSA_SIGNATURE_BYTES,
            ML_DSA_SIGNATURE_B64_LEN,
        )?;
        decode_fixed(
            &self.ed25519_signature,
            ED25519_SIGNATURE_BYTES,
            ED25519_SIGNATURE_B64_LEN,
        )?;
        let (max_b64_len, max_bytes) = if let Some(parent) = &self.parent_sha256 {
            sha256_hex(parent)?;
            if self.kind != UploadKind::Snapshot
                || base == 0
                || next.is_multiple_of(CHECKPOINT_INTERVAL)
            {
                return Err(crypto_error());
            }
            (MAX_DELTA_CIPHERTEXT_B64, MAX_DELTA_CIPHERTEXT)
        } else {
            (MAX_CIPHERTEXT_B64, MAX_CIPHERTEXT)
        };
        if self.ciphertext.len() > max_b64_len {
            return Err(ApiError::too_large());
        }
        let ciphertext = decode(&self.ciphertext, None)?;
        if ciphertext.len() > max_bytes {
            return Err(ApiError::too_large());
        }
        if ciphertext.len() < MIN_CIPHERTEXT
            || !(ciphertext.len() - AEAD_TAG_BYTES).is_multiple_of(PADDING_BLOCK)
            || hash(&ciphertext) != self.ciphertext_sha256
        {
            return Err(crypto_error());
        }
        Ok(ciphertext.len())
    }
}
