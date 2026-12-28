use crate::{BAD, Result};
use std::{env, net::SocketAddr, path::PathBuf};
use zeroize::Zeroizing;

pub enum Mode {
    Github {
        id: String,
        secret: Zeroizing<String>,
    },
    Static {
        tenant: String,
        token: Zeroizing<String>,
    },
}
pub struct Config {
    pub bind: SocketAddr,
    pub origin: String,
    pub key: Zeroizing<[u8; 32]>,
    pub db: PathBuf,
    pub mode: Mode,
    pub max_object: usize,
    pub quota: u64,
    pub ttl: i64,
    pub limit: u32,
    pub auth_limit: u32,
    pub source: PathBuf,
    pub revision: String,
}
fn required(name: &str) -> Result<String> {
    env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or(BAD)
}
fn number(name: &str, default: u32, max: u32) -> Result<u32> {
    let value = env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .parse()
        .map_err(|_| BAD)?;
    if !(1..=max).contains(&value) {
        return Err(BAD);
    }
    Ok(value)
}
impl Config {
    pub fn load() -> Result<Self> {
        let bind: SocketAddr = env::var("BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8790".into())
            .parse()
            .map_err(|_| BAD)?;
        if !bind.ip().is_loopback() {
            return Err(BAD);
        }
        let origin =
            env::var("PUBLIC_ORIGIN").unwrap_or_else(|_| "https://apic.openless.top".into());
        let url = reqwest::Url::parse(&origin).map_err(|_| BAD)?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
            return Err(BAD);
        }
        let mode = match env::var("AUTH_MODE").as_deref().unwrap_or("github") {
            "github" => Mode::Github {
                id: required("GITHUB_CLIENT_ID")?,
                secret: Zeroizing::new(required("GITHUB_CLIENT_SECRET")?),
            },
            "static" => Mode::Static {
                tenant: required("STATIC_TENANT_ID")?,
                token: Zeroizing::new(required("STATIC_TOKEN")?),
            },
            _ => return Err(BAD),
        };
        let mut key = Zeroizing::new([0; 32]);
        hex::decode_to_slice(
            Zeroizing::new(required("STORAGE_KEY_HEX")?).as_bytes(),
            &mut *key,
        )
        .map_err(|_| BAD)?;
        if key.iter().all(|&v| v == 0) {
            return Err(BAD);
        }
        Ok(Self {
            bind,
            origin,
            key,
            mode,
            db: required("DATABASE_PATH")?.into(),
            max_object: number("MAX_OBJECT_BYTES", 16 << 20, 128 << 20)? as usize,
            quota: required("TENANT_QUOTA_BYTES")
                .unwrap_or_else(|_| (256u64 << 20).to_string())
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && *n <= i64::MAX as u64)
                .ok_or(BAD)?,
            ttl: number("TOKEN_TTL_SECONDS", 900, 3600)?.into(),
            limit: number("DAV_REQUESTS_PER_MINUTE", 600, 100000)?,
            auth_limit: number("AUTH_REQUESTS_PER_MINUTE", 300, 100000)?,
            source: required("SOURCE_ARCHIVE")?.into(),
            revision: required("SOURCE_REVISION")?,
        })
    }
}
