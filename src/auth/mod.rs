mod github;
mod pkce;
pub use github::Github;
pub use pkce::Pending;

use crate::{BAD, Result, UNAUTHORIZED, blocking, digest, now, random, secret};
use serde::Serialize;
use std::{future::Future, pin::Pin, sync::Arc};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Grant {
    pub tenant: String,
    pub session: Option<String>,
}
#[derive(Serialize)]
pub struct Session {
    pub session_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}
#[derive(Serialize, zeroize::ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    #[serde(rename = "session_id")]
    pub session_id: String,
    pub access_token: String,
    pub expires_at: i64,
    pub dav_root_url: String,
    pub tenant_id: String,
}

pub trait Accounts: Send + Sync {
    fn issue(&self, github_id: i64, session: &Session, hash: [u8; 32]) -> Result<String>;
    fn authenticate(&self, hash: [u8; 32]) -> Result<Grant>;
    fn sessions(&self, grant: &Grant) -> Result<Vec<Session>>;
    fn revoke(&self, grant: &Grant, id: &str) -> Result<()>;
    fn rate(&self, bucket: &str, limit: u32) -> Result<()>;
    fn provision_static(&self, tenant: &str) -> Result<()>;
}

pub trait AuthVerifier: Send + Sync {
    fn bearer(&self, hash: [u8; 32]) -> Result<Grant>;
    fn provider(&self) -> Option<&dyn Identity> {
        None
    }
}
pub type Verified<'a> = Pin<Box<dyn Future<Output = Result<i64>> + Send + 'a>>;
pub trait Identity: Send + Sync {
    fn client_id(&self) -> &str;
    fn verify(&self, token: Zeroizing<String>) -> Verified<'_>;
    fn callback(&self, code: String, redirect: String, verifier: Zeroizing<String>)
    -> Verified<'_>;
}
pub struct Official {
    pub provider: Box<dyn Identity>,
    pub accounts: Arc<dyn Accounts>,
}
impl AuthVerifier for Official {
    fn bearer(&self, hash: [u8; 32]) -> Result<Grant> {
        self.accounts.authenticate(hash)
    }
    fn provider(&self) -> Option<&dyn Identity> {
        Some(self.provider.as_ref())
    }
}

pub struct Static {
    hash: [u8; 32],
    tenant: String,
}
impl Static {
    pub fn new(token: &str, tenant: String, accounts: &dyn Accounts) -> Result<Self> {
        if token.len() < 32 || !opaque(token) || tenant.len() != 32 || !opaque(&tenant) {
            return Err(BAD);
        }
        accounts.provision_static(&tenant)?;
        Ok(Self {
            hash: digest(token),
            tenant,
        })
    }
}
impl AuthVerifier for Static {
    fn bearer(&self, hash: [u8; 32]) -> Result<Grant> {
        if !bool::from(self.hash.ct_eq(&hash)) {
            return Err(UNAUTHORIZED);
        }
        Ok(Grant {
            tenant: self.tenant.clone(),
            session: None,
        })
    }
}
pub(crate) fn opaque(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

pub struct Broker {
    pub accounts: Arc<dyn Accounts>,
    pub verifier: Arc<dyn AuthVerifier>,
    pub origin: String,
    pub ttl: i64,
    pub pending: Pending,
}
impl Broker {
    pub async fn issue(&self, id: i64) -> Result<Ticket> {
        let token = secret()?;
        let hash = digest(&token);
        let created_at = now();
        let session = Session {
            session_id: hex::encode(random::<16>()?),
            created_at,
            expires_at: created_at + self.ttl,
        };
        let accounts = self.accounts.clone();
        let (tenant, session) =
            blocking(move || Ok((accounts.issue(id, &session, hash)?, session))).await?;
        Ok(Ticket {
            session_id: session.session_id,
            access_token: token,
            expires_at: session.expires_at,
            dav_root_url: format!("{}/dav/{tenant}/", self.origin),
            tenant_id: tenant,
        })
    }
}
