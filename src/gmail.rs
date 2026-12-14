//! Gmail's existing user-OAuth grants, with read-only HTTP access.
use crate::{
    google::{self, Leaf},
    login::{CliSource, Login},
    policy::{Policy, Route},
    server::{Broker, Reply, Req, body, deny, header_one},
    source::{Secret, SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use hyper::{Method, Response, Uri, header};
use serde::Deserialize;
use std::{collections::BTreeMap, future::Future, pin::Pin};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "gmail.googleapis.com";
pub(crate) const PROFILE: &str = "/gmail/v1/users/me/profile";
pub(crate) const MESSAGES: &str = "/gmail/v1/users/me/messages";
const OAUTH: &str = "https://oauth2.googleapis.com/token";
const READ: &str = "https://www.googleapis.com/auth/gmail.readonly";
const COMPOSE: &str = "https://www.googleapis.com/auth/gmail.compose";
const IDENTITY: &str = "https://gmail.googleapis.com/gmail/v1/users/me/profile?fields=emailAddress";

pub(crate) fn valid_account(value: &str) -> bool {
    let Some((user, domain)) = value.split_once('@') else {
        return false;
    };
    (1..=128).contains(&user.len())
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&c))
        && domain.contains('.')
        && domain.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn date(s: &str) -> bool {
    let segments: Vec<_> = s.split('/').collect();
    let [year, month, day] = segments.as_slice() else {
        return false;
    };
    year.len() == 4
        && month.len() == 2
        && day.len() == 2
        && [*year, *month, *day]
            .iter()
            .all(|field| field.bytes().all(|c| c.is_ascii_digit()))
}

fn identifier(s: &str) -> bool {
    (1..=2048).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !matches!(s, "." | "..")
}

fn target(uri: &Uri, messages: bool) -> Result<String> {
    let path = uri.path();
    let query = uri.query().unwrap_or_default();
    ensure!(query.len() <= 4096);
    let mut fields = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        ensure!(fields.insert(name, value).is_none());
    }
    if let Some(alt) = fields.remove("alt") {
        ensure!(alt == "json");
    }
    if path == PROFILE {
        ensure!(fields.len() == 1 && fields.get("fields").is_some_and(|v| v == "emailAddress"));
    } else if path == MESSAGES && messages {
        ensure!(
            fields
                .keys()
                .all(|k| matches!(k.as_ref(), "q" | "maxResults" | "pageToken"))
        );
        let q = fields.get("q").context("missing Gmail query")?;
        let (after, before) = q
            .strip_prefix("has:attachment after:")
            .and_then(|v| v.split_once(" before:"))
            .context("unreviewed Gmail query")?;
        ensure!(date(after) && date(before));
        let size = fields
            .get("maxResults")
            .context("missing Gmail page limit")?;
        ensure!(
            size.len() <= 3
                && !size.starts_with('0')
                && size.bytes().all(|c| c.is_ascii_digit())
                && !size.is_empty()
        );
        ensure!(fields.get("pageToken").is_none_or(|s| {
            (1..=2048).contains(&s.len())
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._~+/=-".contains(&c))
        }));
    } else {
        ensure!(messages && fields.is_empty());
        let suffix = path
            .strip_prefix("/gmail/v1/users/me/messages/")
            .context("unreviewed Gmail path")?;
        ensure!(match suffix.split('/').collect::<Vec<_>>().as_slice() {
            [id] => identifier(id),
            [id, "attachments", attachment] => identifier(id) && identifier(attachment),
            _ => false,
        });
    }
    Ok(format!(
        "https://{HOST}{}",
        uri.path_and_query().context("missing Gmail target")?
    ))
}

#[derive(Deserialize)]
struct Client<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    token_uri: &'a str,
}

#[derive(Deserialize)]
struct ClientFile<'a> {
    #[serde(borrow)]
    installed: Option<Client<'a>>,
    #[serde(borrow)]
    web: Option<Client<'a>>,
}

#[derive(Deserialize)]
struct Saved<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    token_uri: &'a str,
    refresh_token: &'a str,
    scopes: Vec<&'a str>,
}

#[derive(Deserialize)]
struct TokenResponse<'a> {
    access_token: &'a str,
    token_type: &'a str,
    expires_in: u64,
    scope: &'a str,
    refresh_token: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    email_address: String,
}

pub(crate) struct Tokens {
    client_source: CliSource,
    token_source: CliSource,
    client: reqwest::Client,
    account: String,
    client_id: String,
    scope: &'static str,
    max_lifetime: u64,
    cache: Mutex<Option<Leaf>>,
}

impl Tokens {
    pub(crate) fn new(policy: &Policy, login: Login, client: reqwest::Client) -> Result<Self> {
        let Route::GmailRead {
            account,
            client_id,
            client_key,
            messages,
            max_token_lifetime_seconds,
            ..
        } = &policy.route
        else {
            anyhow::bail!("wrong Gmail route");
        };
        let source = policy.reference()?.clone();
        let mut client_ref = source.clone();
        client_ref.key = client_key.clone();
        Ok(Self {
            client_source: CliSource::new(login.clone(), client_ref, policy.issuer_uid)?,
            token_source: CliSource::new(login, source, policy.issuer_uid)?,
            client,
            account: account.clone(),
            client_id: client_id.clone(),
            scope: if *messages { READ } else { COMPOSE },
            max_lifetime: *max_token_lifetime_seconds,
            cache: Mutex::new(None),
        })
    }

    async fn refresh(&self) -> Result<Leaf> {
        let (client_record, saved_record) = tokio::try_join!(
            self.client_source.read_record(),
            self.token_source.read_record()
        )?;
        let file: ClientFile =
            serde_json::from_slice(&client_record).context("invalid Gmail client record")?;
        let client = match (file.installed, file.web) {
            (Some(client), None) | (None, Some(client)) => client,
            _ => anyhow::bail!("ambiguous Gmail client record"),
        };
        let saved: Saved =
            serde_json::from_slice(&saved_record).context("invalid Gmail token record")?;
        ensure!(client.client_id == self.client_id && saved.client_id == self.client_id);
        ensure!(
            client.token_uri == OAUTH && saved.token_uri == OAUTH && saved.scopes == [self.scope]
        );
        ensure!(
            client.client_secret == saved.client_secret
                && google::valid_token(client.client_secret)
                && google::valid_token(saved.refresh_token)
        );
        let started = OffsetDateTime::now_utc();
        let reply = self
            .client
            .post(OAUTH)
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", client.client_id),
                ("client_secret", client.client_secret),
                ("refresh_token", saved.refresh_token),
                ("scope", self.scope),
            ])
            .send()
            .await
            .context("Gmail OAuth unavailable")?;
        ensure!(
            reply.status().is_success(),
            "Gmail OAuth rejected the source"
        );
        let raw = Zeroizing::new(limited(reply, 32_768).await?);
        let minted: TokenResponse =
            serde_json::from_slice(&raw).context("invalid Gmail OAuth response")?;
        ensure!(
            google::valid_token(minted.access_token)
                && minted.token_type.eq_ignore_ascii_case("bearer")
        );
        ensure!(
            (600..=self.max_lifetime).contains(&minted.expires_in)
                && minted.scope.split_whitespace().eq([self.scope])
        );
        ensure!(
            minted
                .refresh_token
                .is_none_or(|token| token == saved.refresh_token),
            "Gmail source refresh credential rotated"
        );
        let profile = self
            .client
            .get(IDENTITY)
            .bearer_auth(minted.access_token)
            .send()
            .await
            .context("Gmail identity unavailable")?;
        ensure!(profile.status().is_success(), "Gmail identity check failed");
        let identity: Identity = serde_json::from_slice(&limited(profile, 8192).await?)?;
        ensure!(
            identity.email_address.eq_ignore_ascii_case(&self.account),
            "Gmail OAuth account changed"
        );
        Leaf::from_expiry(
            minted.access_token,
            started + time::Duration::seconds(minted.expires_in as i64),
        )
    }
}

impl SecretSource for Tokens {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self.cache.lock().await;
            if let Some(leaf) = &*slot
                && leaf.fresh()
            {
                return Ok(leaf.value.clone());
            }
            *slot = None;
            let leaf = self.refresh().await?;
            let token = leaf.value.clone();
            *slot = Some(leaf);
            Ok(token)
        })
    }
}

pub(crate) async fn forward(
    b: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GmailRead {
        account,
        messages,
        placeholder,
        ..
    } = &b.policy.route
    else {
        anyhow::bail!("wrong Gmail route");
    };
    ensure!(host == HOST && req.method() == Method::GET);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let upstream = target(req.uri(), *messages)?;
    let profile = req.uri().path() == PROFILE;
    ensure!(body(req).await?.is_empty());
    let Ok(value) = b.source.resolve().await else {
        eprintln!("event=source_failed provider=gmail");
        return Ok(deny(502));
    };
    ensure!(b.auth(token)? == lease);
    let Ok(result) = b
        .client
        .get(upstream)
        .bearer_auth(value.as_str())
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=gmail_read profile={profile} status={}",
        status.as_u16()
    );
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let content = limited(result, if profile { 8192 } else { 64 * 1024 * 1024 }).await?;
    ensure!(
        !content
            .windows(value.len())
            .any(|window| window == value.as_bytes())
    );
    if profile {
        let identity: Identity = serde_json::from_slice(&content)?;
        ensure!(
            identity.email_address.eq_ignore_ascii_case(account),
            "Gmail account changed"
        );
    }
    Ok(Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(crate::server::full(Bytes::from(content)))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_attachment_routes_preserve_the_existing_request_scope() {
        let check = |uri: &str, messages| target(&uri.parse().unwrap(), messages).is_ok();
        assert!(check(
            "/gmail/v1/users/me/profile?fields=emailAddress&alt=json",
            false
        ));
        assert!(!check(
            "/gmail/v1/users/me/profile?fields=emailAddress&fields=messagesTotal",
            false
        ));
        assert!(!check("/gmail/v1/users/me/messages/a?alt=json", false));
        assert!(!check(
            "/gmail/v1/users/me/messages/a/attachments/b%3D?alt=json",
            true
        ));
        assert!(check(
            "/gmail/v1/users/me/messages/a/attachments/b?alt=json",
            true
        ));
        assert!(check(
            "/gmail/v1/users/me/messages?q=has%3Aattachment+after%3A2026%2F11%2F01+before%3A2026%2F12%2F01&maxResults=25",
            true
        ));
        assert!(!check(
            "/gmail/v1/users/me/messages?q=in%3Aanywhere&maxResults=25",
            true
        ));
        assert!(!check(
            "/gmail/v1/users/me/messages/a/modify?alt=json",
            true
        ));
        assert!(!check("/gmail/v1/users/me/drafts?alt=json", true));
    }
}
