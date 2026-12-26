use crate::protocol;
use std::{collections::HashSet, env, net::SocketAddr, path::PathBuf};
use zeroize::Zeroizing;

pub const SELF_HOSTED_CLIENT_ID: &str = "self-hosted";
pub const DEFAULT_SELF_HOSTED_LOGIN: &str = "self-hosted";
pub const DEFAULT_DATABASE_PATH: &str = "data/sync-v2.db";

const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Github,
    Token,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Token => "token",
        }
    }
}

// Deliberately no Debug: variants carry credentials or secret digests.
pub enum AuthConfig {
    Github {
        client_id: String,
        client_secret: Zeroizing<String>,
        allowed_github_ids: HashSet<String>,
        public_access: bool,
    },
    Token {
        token_sha256: Zeroizing<[u8; 32]>,
        user_id: String,
        login: String,
    },
}

// Deliberately no Debug: configuration contains credentials or secret digests.
pub struct Config {
    pub bind: SocketAddr,
    pub database: PathBuf,
    pub auth: AuthConfig,
    pub allowed_origins: HashSet<String>,
    pub require_https_proxy: bool,
}

impl Config {
    pub fn auth_mode(&self) -> AuthMode {
        match &self.auth {
            AuthConfig::Github { .. } => AuthMode::Github,
            AuthConfig::Token { .. } => AuthMode::Token,
        }
    }

    pub fn capabilities_client_id(&self) -> &str {
        match &self.auth {
            AuthConfig::Github { client_id, .. } => client_id,
            AuthConfig::Token { .. } => SELF_HOSTED_CLIENT_ID,
        }
    }

    pub fn is_owner_allowed(&self, owner: &str) -> bool {
        match &self.auth {
            AuthConfig::Github {
                public_access,
                allowed_github_ids,
                ..
            } => *public_access || allowed_github_ids.contains(owner),
            AuthConfig::Token { user_id, .. } => owner == user_id,
        }
    }

    pub fn from_env() -> Result<Self, &'static str> {
        Self::from_lookup(|name| env::var(name).ok())
    }

    pub fn from_lookup<F>(get: F) -> Result<Self, &'static str>
    where
        F: Fn(&str) -> Option<String>,
    {
        let bind: SocketAddr = get("SYNC_BIND")
            .unwrap_or_else(|| "127.0.0.1:8787".into())
            .parse()
            .map_err(|_| "invalid SYNC_BIND")?;
        if !bind.ip().is_loopback() {
            return Err("SYNC_BIND must be loopback; expose only the HTTPS proxy");
        }
        let auth_mode = match get("SYNC_AUTH_MODE")
            .unwrap_or_else(|| "github".into())
            .as_str()
        {
            "github" => AuthMode::Github,
            "token" => AuthMode::Token,
            _ => return Err("invalid SYNC_AUTH_MODE"),
        };
        let auth = match auth_mode {
            AuthMode::Github => {
                for forbidden in [
                    "SYNC_SELF_HOSTED_TOKEN_SHA256",
                    "SYNC_SELF_HOSTED_USER_ID",
                    "SYNC_SELF_HOSTED_LOGIN",
                ] {
                    if has_non_empty(&get, forbidden) {
                        return Err("self-hosted token variables are forbidden in github mode");
                    }
                }
                let client_id =
                    get("SYNC_GITHUB_CLIENT_ID").ok_or("SYNC_GITHUB_CLIENT_ID is required")?;
                if client_id.is_empty()
                    || client_id == SELF_HOSTED_CLIENT_ID
                    || client_id.contains("REPLACE_WITH")
                    || client_id.len() > 128
                    || !client_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
                {
                    return Err("invalid SYNC_GITHUB_CLIENT_ID");
                }
                let secret = Zeroizing::new(
                    get("SYNC_GITHUB_CLIENT_SECRET")
                        .ok_or("SYNC_GITHUB_CLIENT_SECRET is required")?,
                );
                if secret.len() < 20
                    || secret.contains("REPLACE_WITH")
                    || secret.chars().any(char::is_whitespace)
                {
                    return Err("invalid SYNC_GITHUB_CLIENT_SECRET");
                }
                let allowed_github_ids = list(&get, "SYNC_ALLOWED_GITHUB_IDS");
                for id in &allowed_github_ids {
                    protocol::positive_revision(id).map_err(|_| "invalid allowed GitHub ID")?;
                }
                let access_mode = get("SYNC_ACCESS_MODE").unwrap_or_else(|| "restricted".into());
                if access_mode != "restricted" && access_mode != "public" {
                    return Err("invalid SYNC_ACCESS_MODE");
                }
                AuthConfig::Github {
                    client_id,
                    client_secret: secret,
                    allowed_github_ids,
                    public_access: access_mode == "public",
                }
            }
            AuthMode::Token => {
                for forbidden in ["SYNC_GITHUB_CLIENT_ID", "SYNC_GITHUB_CLIENT_SECRET"] {
                    if has_non_empty(&get, forbidden) {
                        return Err("GitHub OAuth variables are forbidden in token mode");
                    }
                }
                if has_non_empty(&get, "SYNC_ALLOWED_GITHUB_IDS") {
                    return Err("SYNC_ALLOWED_GITHUB_IDS is forbidden in token mode");
                }
                let access_mode = get("SYNC_ACCESS_MODE").unwrap_or_else(|| "restricted".into());
                if access_mode != "restricted" {
                    return Err("token mode requires SYNC_ACCESS_MODE=restricted");
                }
                let digest_hex = Zeroizing::new(
                    get("SYNC_SELF_HOSTED_TOKEN_SHA256")
                        .ok_or("SYNC_SELF_HOSTED_TOKEN_SHA256 is required in token mode")?,
                );
                if digest_hex.contains("REPLACE_WITH") {
                    return Err("invalid SYNC_SELF_HOSTED_TOKEN_SHA256");
                }
                let digest = Zeroizing::new(
                    protocol::decode_hex_32(digest_hex.as_str())
                        .map_err(|_| "invalid SYNC_SELF_HOSTED_TOKEN_SHA256")?,
                );
                if *digest == [0u8; 32] || *digest == EMPTY_SHA256 {
                    return Err("invalid SYNC_SELF_HOSTED_TOKEN_SHA256");
                }
                let user_id = get("SYNC_SELF_HOSTED_USER_ID")
                    .ok_or("SYNC_SELF_HOSTED_USER_ID is required in token mode")?;
                protocol::positive_revision(&user_id)
                    .map_err(|_| "invalid SYNC_SELF_HOSTED_USER_ID")?;
                let login = get("SYNC_SELF_HOSTED_LOGIN")
                    .unwrap_or_else(|| DEFAULT_SELF_HOSTED_LOGIN.into());
                if login.is_empty()
                    || login.len() > 100
                    || login.contains("REPLACE_WITH")
                    || !login.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err("invalid SYNC_SELF_HOSTED_LOGIN");
                }
                AuthConfig::Token {
                    token_sha256: digest,
                    user_id,
                    login,
                }
            }
        };
        let development = get("SYNC_ALLOW_LOCAL_HTTP").unwrap_or_else(|| "false".into());
        if development != "true" && development != "false" {
            return Err("invalid SYNC_ALLOW_LOCAL_HTTP");
        }
        let allowed_origins = list(&get, "SYNC_ALLOWED_ORIGINS");
        for origin in &allowed_origins {
            let url = reqwest::Url::parse(origin).map_err(|_| "invalid allowed Origin")?;
            if url.scheme() != "https" || url.origin().ascii_serialization() != *origin {
                return Err("Origin must be an exact HTTPS origin");
            }
        }
        Ok(Self {
            bind,
            database: get("SYNC_DATABASE")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_DATABASE_PATH.into())
                .into(),
            auth,
            allowed_origins,
            require_https_proxy: development != "true",
        })
    }
}

fn has_non_empty<F>(get: &F, name: &str) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    get(name).is_some_and(|v| !v.trim().is_empty())
}

fn list<F>(get: &F, name: &str) -> HashSet<String>
where
    F: Fn(&str) -> Option<String>,
{
    get(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
