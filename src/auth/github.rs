use super::{Identity, Verified, opaque};
use crate::{BAD, DENIED, Result, UNAUTHORIZED, UNAVAILABLE, now};
use axum::body::Bytes;
use reqwest::{Client, RequestBuilder};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;
use zeroize::Zeroizing;

pub struct Github {
    client: Client,
    id: String,
    secret: Zeroizing<String>,
    check_url: String,
    exchange_url: String,
}
#[derive(Deserialize)]
struct Checked {
    app: App,
    user: User,
    expires_at: Option<String>,
}
#[derive(Deserialize)]
struct App {
    client_id: String,
}
#[derive(Deserialize)]
struct User {
    id: i64,
}
#[derive(Deserialize)]
struct OAuthResponse {
    access_token: Option<String>,
}
#[derive(Serialize)]
struct Check<'a> {
    access_token: &'a str,
}

async fn send<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    let mut response = request.send().await.map_err(|_| UNAVAILABLE)?;
    match response.status().as_u16() {
        200 => (),
        400 | 404 | 422 => return Err(UNAUTHORIZED),
        _ => return Err(UNAVAILABLE),
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(UNAVAILABLE);
        }
        bytes.extend_from_slice(&chunk)
    }
    serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)
}
impl Github {
    pub fn new(id: String, secret: Zeroizing<String>) -> Result<Self> {
        if !opaque(&id) || secret.is_empty() {
            return Err(BAD);
        }
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(5))
            .user_agent("openless-cloud-sync")
            .build()
            .map_err(|_| UNAVAILABLE)?;
        Ok(Self {
            client,
            check_url: format!("https://api.github.com/applications/{id}/token"),
            exchange_url: "https://github.com/login/oauth/access_token".into(),
            id,
            secret,
        })
    }
    async fn check(&self, token: Zeroizing<String>) -> Result<i64> {
        if !(1..=4096).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(UNAUTHORIZED);
        }
        let encoded = Zeroizing::new(
            serde_json::to_vec(&Check {
                access_token: &token,
            })
            .map_err(|_| UNAVAILABLE)?,
        );
        drop(token);
        let request = self
            .client
            .post(&self.check_url)
            .basic_auth(&self.id, Some(self.secret.as_str()))
            .header("accept", "application/vnd.github+json")
            .header("content-type", "application/json")
            .body(Bytes::from_owner(encoded));
        let checked: Checked = send(request).await?;
        if checked.app.client_id != self.id || checked.user.id <= 0 {
            return Err(DENIED);
        }
        if let Some(expires) = checked.expires_at
            && time::OffsetDateTime::parse(&expires, &time::format_description::well_known::Rfc3339)
                .map_err(|_| UNAVAILABLE)?
                .unix_timestamp()
                <= now()
        {
            return Err(UNAUTHORIZED);
        }
        Ok(checked.user.id)
    }
    #[cfg(test)]
    pub(crate) fn mock(origin: &str) -> Self {
        let mut github = Self::new("example".into(), Zeroizing::new("appsecret".into())).unwrap();
        github.client = Client::builder().no_proxy().build().unwrap();
        github.check_url = format!("{origin}/applications/example/token");
        github.exchange_url = format!("{origin}/login/oauth/access_token");
        github
    }
}
impl Identity for Github {
    fn client_id(&self) -> &str {
        &self.id
    }
    fn verify(&self, token: Zeroizing<String>) -> Verified<'_> {
        Box::pin(self.check(token))
    }
    fn callback(
        &self,
        code: String,
        redirect: String,
        verifier: Zeroizing<String>,
    ) -> Verified<'_> {
        Box::pin(async move {
            let form = Zeroizing::new(
                serde_urlencoded::to_string([
                    ("client_id", self.id.as_str()),
                    ("client_secret", self.secret.as_str()),
                    ("code", &code),
                    ("redirect_uri", &redirect),
                    ("code_verifier", verifier.as_str()),
                ])
                .map_err(|_| UNAVAILABLE)?
                .into_bytes(),
            );
            drop(verifier);
            let response: OAuthResponse = send(
                self.client
                    .post(&self.exchange_url)
                    .header("accept", "application/json")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Bytes::from_owner(form)),
            )
            .await?;
            self.check(Zeroizing::new(response.access_token.ok_or(UNAUTHORIZED)?))
                .await
        })
    }
}
