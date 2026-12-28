use crate::{INTERNAL, Result, random};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub(super) struct Keys {
    cipher: XChaCha20Poly1305,
    lookup: Hmac<Sha256>,
}
impl Keys {
    pub fn new(master: &[u8; 32]) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(None, master);
        let mut key = Zeroizing::new([0; 32]);
        hk.expand(b"dav/encryption", &mut *key)
            .map_err(|_| INTERNAL)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        hk.expand(b"dav/index", &mut *key).map_err(|_| INTERNAL)?;
        Ok(Self {
            cipher,
            lookup: <Hmac<Sha256> as Mac>::new_from_slice(&*key).map_err(|_| INTERNAL)?,
        })
    }
    pub fn index(&self, tenant: &str, path: &str) -> [u8; 32] {
        let mut mac = self.lookup.clone();
        mac.update(tenant.as_bytes());
        mac.update(&[0]);
        mac.update(path.as_bytes());
        mac.finalize().into_bytes().into()
    }
    pub fn seal(&self, index: &[u8; 32], kind: u8, msg: &[u8]) -> Result<Vec<u8>> {
        let nonce = XNonce::from(random::<24>()?);
        let aad = [index.as_slice(), &[kind]].concat();
        let mut sealed = nonce.to_vec();
        sealed.extend(
            self.cipher
                .encrypt(&nonce, Payload { msg, aad: &aad })
                .map_err(|_| INTERNAL)?,
        );
        Ok(sealed)
    }
    pub fn open(&self, index: &[u8; 32], kind: u8, sealed: &[u8]) -> Result<Vec<u8>> {
        let (prefix, msg) = sealed.split_at_checked(24).ok_or(INTERNAL)?;
        let nonce = XNonce::try_from(prefix).map_err(|_| INTERNAL)?;
        let aad = [index.as_slice(), &[kind]].concat();
        self.cipher
            .decrypt(&nonce, Payload { msg, aad: &aad })
            .map_err(|_| INTERNAL)
    }
}
