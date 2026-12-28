use super::opaque;
use crate::{BAD, Result, UNAUTHORIZED, UNAVAILABLE, challenge, digest, secret};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub struct Login {
    pub client_challenge: String,
    pub github_verifier: Zeroizing<String>,
}
struct Code {
    id: i64,
    client_challenge: String,
}
struct Tickets<T>(Mutex<HashMap<[u8; 32], (Instant, T)>>);
impl<T> Tickets<T> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
    fn put(&self, item: T, ttl: u64) -> Result<String> {
        let mut tickets = self.0.lock().map_err(|_| UNAVAILABLE)?;
        let now = Instant::now();
        tickets.retain(|_, (until, _)| *until > now);
        if tickets.len() >= 4096 {
            return Err(UNAVAILABLE);
        }
        let key = secret()?;
        tickets.insert(digest(&key), (now + Duration::from_secs(ttl), item));
        Ok(key)
    }
    fn take(&self, key: &str) -> Result<T> {
        self.0
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .remove(&digest(key))
            .filter(|(until, _)| *until > Instant::now())
            .map(|(_, item)| item)
            .ok_or(UNAUTHORIZED)
    }
}
pub struct Pending {
    states: Tickets<Login>,
    codes: Tickets<Code>,
}
impl Default for Pending {
    fn default() -> Self {
        Self {
            states: Tickets::new(),
            codes: Tickets::new(),
        }
    }
}
impl Pending {
    pub fn start(&self, client_challenge: String) -> Result<(String, String)> {
        if !matches!(URL_SAFE_NO_PAD.decode(&client_challenge),Ok(v) if v.len()==32) {
            return Err(BAD);
        }
        let github_verifier = Zeroizing::new(secret()?);
        let upstream = challenge(&github_verifier);
        let state = self.states.put(
            Login {
                client_challenge,
                github_verifier,
            },
            600,
        )?;
        Ok((state, upstream))
    }
    pub fn callback(&self, state: &str) -> Result<Login> {
        self.states.take(state)
    }
    pub fn confirmed(&self, id: i64, client_challenge: String) -> Result<String> {
        self.codes.put(
            Code {
                id,
                client_challenge,
            },
            60,
        )
    }
    pub fn exchange(&self, code: &str, verifier: &str) -> Result<i64> {
        let ticket = self.codes.take(code)?;
        if !(43..=128).contains(&verifier.len())
            || !opaque(verifier)
            || !bool::from(
                challenge(verifier)
                    .as_bytes()
                    .ct_eq(ticket.client_challenge.as_bytes()),
            )
        {
            return Err(UNAUTHORIZED);
        }
        Ok(ticket.id)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_codes_fail() {
        let tickets = Tickets::new();
        let expired = tickets.put(1, 0).unwrap();
        assert_eq!(tickets.take(&expired), Err(UNAUTHORIZED));
    }
}
