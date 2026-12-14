//! OAuth broker for GradLab's existing one-replay sidecar.
use crate::{
    google::valid_token,
    login::{CliSource, Login},
    policy::{Policy, Route},
    server::{Broker, Reply, Req, deny, full, header_one},
    source::{Secret, limited},
    transport::{connect_private_socket, private_socket_parent},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, Uri, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::{sync::Mutex, time::timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

const OAUTH: &str = "https://oauth2.googleapis.com/token";
pub(crate) const CHANNEL: &str = "/youtube/v3/channels";
pub(crate) const UPLOAD: &str = "/upload/youtube/v3/videos";
pub(crate) const CHUNK: &str = "/gradlab-upload/";
const SCOPES: [&str; 2] = [
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "https://www.googleapis.com/auth/youtube.upload",
];
const MIN_TTL: u64 = 1920;
const MAX_CHUNK: usize = 8 * 1024 * 1024;
const IDENTITY: &str = "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true";

#[derive(Deserialize)]
struct Clients<'a> {
    #[serde(borrow)]
    installed: Option<Client<'a>>,
    #[serde(borrow)]
    web: Option<Client<'a>>,
}

#[derive(Deserialize)]
struct Client<'a> {
    client_id: &'a str,
    client_secret: &'a str,
    token_uri: &'a str,
}

#[derive(Deserialize)]
struct Source<'a> {
    client_id: &'a str,
    client_secret: Option<&'a str>,
    token_uri: &'a str,
    refresh_token: &'a str,
    scopes: Vec<&'a str>,
}

#[derive(Deserialize)]
struct Refresh<'a> {
    access_token: &'a str,
    expires_in: u64,
    token_type: &'a str,
    scope: &'a str,
    refresh_token: Option<&'a str>,
}

struct Grant {
    lease: Uuid,
    token: Secret,
    deadline: Instant,
    expires: OffsetDateTime,
}

pub struct Replay {
    client_source: CliSource,
    token_source: CliSource,
    client: reqwest::Client,
    grant: Mutex<Option<Grant>>,
}

impl Replay {
    pub(crate) fn new(policy: &Policy, login: Login, client: reqwest::Client) -> Result<Self> {
        let Route::YouTubeReplay { socket, .. } = &policy.route else {
            anyhow::bail!("wrong YouTube route");
        };
        private_socket_parent(socket, policy.issuer_uid)?;
        let token = policy.reference()?.clone();
        let mut metadata = token.clone();
        metadata.key = "GRADLAB_YOUTUBE_CLIENT_JSON".into();
        Ok(Self {
            client_source: CliSource::new(login.clone(), metadata, policy.issuer_uid)?,
            token_source: CliSource::new(login, token, policy.issuer_uid)?,
            client,
            grant: Mutex::new(None),
        })
    }

    async fn refresh(&self, client_id: &str, channel: &str, lease: Uuid) -> Result<Grant> {
        let (client_json, token_json) = tokio::try_join!(
            self.client_source.read_record(),
            self.token_source.read_record()
        )?;
        eprintln!("event=youtube_refresh stage=source_loaded");
        let clients: Clients = serde_json::from_slice(&client_json)?;
        let oauth = match (clients.installed, clients.web) {
            (Some(client), None) | (None, Some(client)) => client,
            _ => anyhow::bail!("invalid YouTube client record"),
        };
        let mut source: Source = serde_json::from_slice(&token_json)?;
        source.scopes.sort_unstable();
        ensure!(
            oauth.client_id == client_id
                && source.client_id == client_id
                && oauth.token_uri == OAUTH
                && source.token_uri == OAUTH
                && source.scopes == SCOPES
                && source
                    .client_secret
                    .is_none_or(|value| value == oauth.client_secret)
                && valid_token(oauth.client_secret)
                && valid_token(source.refresh_token),
            "unexpected YouTube OAuth source identity or scope"
        );
        eprintln!("event=youtube_refresh stage=source_verified");
        let started = Instant::now();
        let wall = OffsetDateTime::now_utc();
        let result = self
            .client
            .post(OAUTH)
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", oauth.client_id),
                ("client_secret", oauth.client_secret),
                ("refresh_token", source.refresh_token),
                ("scope", &SCOPES.join(" ")),
            ])
            .send()
            .await?;
        eprintln!(
            "event=youtube_refresh stage=oauth status={}",
            result.status().as_u16()
        );
        if !result.status().is_success() {
            let raw = Zeroizing::new(limited(result, 32_768).await?);
            let code: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
            let reason = match code["error"].as_str() {
                Some("invalid_grant") => "invalid_grant",
                Some("invalid_client") => "invalid_client",
                Some("invalid_scope") => "invalid_scope",
                _ => "rejected",
            };
            eprintln!("event=youtube_refresh stage=oauth_failure reason={reason}");
            anyhow::bail!("YouTube OAuth refresh failed");
        }
        let raw = Zeroizing::new(limited(result, 32_768).await?);
        let token: Refresh = serde_json::from_slice(&raw)?;
        let mut scopes = token.scope.split_ascii_whitespace().collect::<Vec<_>>();
        scopes.sort_unstable();
        ensure!(
            (MIN_TTL..=3600).contains(&token.expires_in)
                && token.token_type.eq_ignore_ascii_case("bearer")
                && scopes == SCOPES
                && token
                    .refresh_token
                    .is_none_or(|value| value == source.refresh_token)
                && (20..=4096).contains(&token.access_token.len())
                && valid_token(token.access_token),
            "unexpected YouTube OAuth response"
        );
        let identity = self
            .client
            .get(IDENTITY)
            .bearer_auth(token.access_token)
            .send()
            .await?;
        eprintln!(
            "event=youtube_refresh stage=channel status={}",
            identity.status().as_u16()
        );
        ensure!(
            identity.status().is_success(),
            "YouTube channel identity failed"
        );
        verify_channel(&limited(identity, 262_144).await?, channel)?;
        let deadline = started + Duration::from_secs(token.expires_in);
        ensure!(deadline.saturating_duration_since(Instant::now()) >= Duration::from_secs(MIN_TTL));
        Ok(Grant {
            lease,
            token: Secret::new(token.access_token.to_owned()),
            deadline,
            expires: wall + time::Duration::seconds(token.expires_in as i64),
        })
    }

    pub(crate) fn forget(&self, lease: Uuid) {
        if let Ok(mut slot) = self.grant.try_lock()
            && slot.as_ref().is_some_and(|grant| grant.lease == lease)
        {
            *slot = None;
        }
    }

    async fn token(
        &self,
        broker: &Broker,
        client_id: &str,
        channel: &str,
        lease: Uuid,
    ) -> Result<Secret> {
        let mut slot = self.grant.lock().await;
        if let Some(grant) = &*slot {
            if grant.lease == lease {
                ensure!(
                    Instant::now() < grant.deadline && OffsetDateTime::now_utc() < grant.expires,
                    "YouTube OAuth leaf expired during the replay"
                );
                return Ok(grant.token.clone());
            }
            ensure!(
                !broker.sessions.lock().unwrap().contains(grant.lease),
                "a replay lease is already bound"
            );
        }
        *slot = None;
        let grant = self.refresh(client_id, channel, lease).await?;
        ensure!(broker.sessions.lock().unwrap().contains(lease));
        let token = grant.token.clone();
        *slot = Some(grant);
        Ok(token)
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        token: &str,
        lease: Uuid,
    ) -> Result<Reply> {
        let Route::YouTubeReplay {
            channel,
            client_id,
            endpoint,
            socket,
            placeholder,
            ..
        } = &broker.policy.route
        else {
            anyhow::bail!("wrong YouTube route");
        };
        let host = endpoint.to_string();
        ensure!(
            req.uri().scheme_str() == Some("http")
                && req
                    .uri()
                    .authority()
                    .is_some_and(|authority| authority.as_str() == host)
                && header_one(&req, header::HOST)? == host
                && header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}")
        );
        let target = req
            .uri()
            .path_and_query()
            .context("missing YouTube target")?;
        let limit = allowed(req.method(), target.as_str()).context("unreviewed YouTube request")?;
        let identity = *req.method() == Method::GET;
        let mut outbound = Request::builder()
            .method(req.method())
            .uri(Uri::builder().path_and_query(target.clone()).build()?)
            .header(header::HOST, &host)
            .header(header::CONNECTION, "close");
        for name in [
            "content-type",
            "content-encoding",
            "content-range",
            "x-upload-content-length",
            "x-upload-content-type",
        ] {
            let name = header::HeaderName::from_static(name);
            if req.headers().contains_key(&name) {
                outbound = outbound.header(&name, header_one(&req, name.clone())?);
            }
        }
        for name in ["cookie", "x-api-key", "transfer-encoding"] {
            ensure!(!req.headers().contains_key(name));
        }
        let data = timeout(
            Duration::from_secs(30),
            Limited::new(req.into_body(), limit).collect(),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("YouTube payload exceeds its limit"))?
        .to_bytes();
        ensure!(broker.auth(token)? == lease);
        let Ok(value) = self.token(broker, client_id, channel, lease).await else {
            eprintln!("event=source_failed provider=youtube_replay");
            return Ok(deny(502));
        };
        ensure!(broker.auth(token)? == lease);
        let stream = connect_private_socket(socket, broker.policy.issuer_uid).await?;
        let mut auth = header::HeaderValue::from_str(&format!("Bearer {}", value.as_str()))?;
        auth.set_sensitive(true);
        let request = outbound
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_LENGTH, data.len())
            .body(Full::new(data))?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = timeout(Duration::from_secs(45), client.send_request(request)).await??;
        let status = result.status();
        let mut reply = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(location) = result.headers().get(header::LOCATION) {
            let expected = format!("http://{host}{CHUNK}");
            ensure!(
                location
                    .to_str()?
                    .strip_prefix(&expected)
                    .is_some_and(handle)
            );
            reply = reply.header(header::LOCATION, location);
        }
        if let Some(range) = result.headers().get(header::RANGE) {
            ensure!(
                status.as_u16() == 308
                    && range
                        .to_str()?
                        .strip_prefix("bytes=0-")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
            );
            reply = reply.header(header::RANGE, range);
        }
        let data = timeout(
            Duration::from_secs(5),
            Limited::new(result.into_body(), 262_144).collect(),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("YouTube response exceeds its limit"))?
        .to_bytes();
        ensure!(
            !data
                .windows(value.len())
                .any(|part| part == value.as_bytes())
        );
        if identity && status.is_success() {
            verify_channel(&data, channel)?;
        }
        eprintln!("event=youtube_replay status={}", status.as_u16());
        Ok(reply.body(full(data))?)
    }
}

fn verify_channel(bytes: &[u8], channel: &str) -> Result<()> {
    let response: serde_json::Value = serde_json::from_slice(bytes)?;
    ensure!(
        response["items"]
            .as_array()
            .is_some_and(|items| { items.len() == 1 && items[0]["id"] == channel })
            && response.get("nextPageToken").is_none()
    );
    Ok(())
}

fn handle(value: &str) -> bool {
    value.len() == 48
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn allowed(method: &Method, target: &str) -> Option<usize> {
    match (method, target) {
        (&Method::GET, "/youtube/v3/channels?part=snippet&mine=true") => Some(0),
        (&Method::POST, "/upload/youtube/v3/videos?uploadType=resumable&part=snippet%2Cstatus") => {
            Some(262_144)
        }
        (&Method::PUT, path) if path.strip_prefix(CHUNK).is_some_and(handle) => Some(MAX_CHUNK),
        _ => None,
    }
}
