//! Local Development storage relays. Signed browser transfers stay on the relay.
use crate::{
    policy::Reference,
    server::{Broker, Reply, Req, body, deny, header_one, response},
    source::{SecretSource, checked_stream, limited},
};
use anyhow::{Result, ensure};
use http_body_util::Limited;
use hyper::{Method, Response, header};
use serde::Deserialize;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddrV4};
use uuid::Uuid;

const PAPERCLEAN_PATHS: [&str; 4] = [
    "/v1/storage/check",
    "/v1/storage/sign-upload",
    "/v1/storage/sign-read",
    "/v1/storage/head",
];
const RESHOOT_PATHS: [&str; 7] = [
    PAPERCLEAN_PATHS[0],
    PAPERCLEAN_PATHS[1],
    PAPERCLEAN_PATHS[2],
    PAPERCLEAN_PATHS[3],
    "/v1/storage/get",
    "/v1/storage/put",
    "/v1/storage/delete",
];
const RESHOOT_METADATA: &str = "reshoot-storage-metadata";
const MAX_OBJECT: usize = 512 * 1024 * 1024;
const RESHOOT_MEDIA: [&str; 4] = ["image/jpeg", "image/png", "image/webp", "application/zip"];

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum App {
    #[default]
    PaperClean,
    Reshoot,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    endpoint: SocketAddrV4,
    pub(crate) source: Reference,
    #[serde(default)]
    app: App,
}

impl Scope {
    pub(crate) fn validate(&self, database: &Reference, ports: [u16; 2]) -> Result<()> {
        ensure!(
            *self.endpoint.ip() == Ipv4Addr::LOCALHOST
                && self.endpoint.port() >= 1024
                && !ports.contains(&self.endpoint.port())
                && self.source.project == database.project
                && self.source.environment == "dev"
                && self.source.folder == "/agents/storage"
                && self.source.key == "LOCAL_STORAGE_RELAY_TOKEN"
        );
        Ok(())
    }

    pub(crate) fn authority(&self) -> String {
        self.endpoint.to_string()
    }

    pub(crate) fn port(&self) -> u16 {
        self.endpoint.port()
    }

    pub(crate) fn paths(&self) -> &'static [&'static str] {
        match self.app {
            App::PaperClean => &PAPERCLEAN_PATHS,
            App::Reshoot => &RESHOOT_PATHS,
        }
    }

    pub(crate) fn credential(&self) -> &'static str {
        match self.app {
            App::PaperClean => "paperclean-storage-token",
            App::Reshoot => "reshoot-storage-token",
        }
    }

    fn placeholder(&self) -> &'static str {
        match self.app {
            App::PaperClean => "paperclean_storage_public_placeholder",
            App::Reshoot => "reshoot_storage_public_placeholder",
        }
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        token: &str,
        lease: Uuid,
        source: &dyn SecretSource,
    ) -> Result<Reply> {
        let authority = self.authority();
        let uri = req.uri();
        ensure!(
            req.method() == Method::POST
                && uri.scheme_str() == Some("http")
                && uri
                    .authority()
                    .is_some_and(|host| host.as_str() == authority)
                && uri.query().is_none()
                && self.paths().contains(&uri.path())
                && header_one(&req, header::HOST)? == authority
                && header_one(&req, header::HeaderName::from_static(self.credential()))?
                    == self.placeholder()
        );
        for denied in [
            header::ORIGIN,
            header::COOKIE,
            header::AUTHORIZATION,
            header::TRANSFER_ENCODING,
        ] {
            ensure!(!req.headers().contains_key(denied));
        }
        let direct_get = uri.path() == "/v1/storage/get";
        let direct_put = uri.path() == "/v1/storage/put";
        let mut outbound = broker
            .client
            .post(format!("http://{authority}{}", uri.path()))
            .header(header::CONNECTION, "close");
        if direct_put {
            let length = header_one(&req, header::CONTENT_LENGTH)?.parse::<usize>()?;
            let metadata = header_one(&req, header::HeaderName::from_static(RESHOOT_METADATA))?;
            ensure!(!req.headers().contains_key(header::CONTENT_ENCODING));
            ensure!(length <= MAX_OBJECT && metadata.len() <= 8192);
            ensure!(serde_json::from_str::<Value>(metadata)?.is_object());
            outbound = outbound
                .header(header::CONTENT_LENGTH, length)
                .header(RESHOOT_METADATA, metadata)
                .body(reqwest::Body::wrap(Limited::new(req.into_body(), length)));
        } else {
            ensure!(!req.headers().contains_key(RESHOOT_METADATA));
            ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
            let payload = body(req).await?;
            ensure!(serde_json::from_slice::<Value>(&payload)?.is_object());
            outbound = outbound
                .header(header::CONTENT_TYPE, "application/json")
                .body(payload);
        }
        let Ok(value) = source.resolve().await else {
            eprintln!("event=source_failed provider=local_storage");
            return Ok(deny(502));
        };
        ensure!(
            (32..=128).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        );
        ensure!(broker.auth(token)? == lease);
        let mut credential = header::HeaderValue::from_str(value.as_str())?;
        credential.set_sensitive(true);
        let upstream = match outbound.header(self.credential(), credential).send().await {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!(
                    "event=local_storage_transport_failed timeout={} body={} connect={}",
                    error.is_timeout(),
                    error.is_body(),
                    error.is_connect()
                );
                return Ok(deny(502));
            }
        };
        let status = upstream.status().as_u16();
        eprintln!("event=local_storage status={status}");
        if status != 200 {
            return Ok(deny(if matches!(status, 400 | 403 | 404) {
                status
            } else {
                502
            }));
        }
        if direct_get {
            let Some(length) = upstream.content_length() else {
                return Ok(deny(502));
            };
            ensure!(length <= MAX_OBJECT as u64);
            ensure!(!upstream.headers().contains_key(header::CONTENT_ENCODING));
            let media = upstream
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            let Some(media) = media.filter(|kind| RESHOOT_MEDIA.contains(kind)) else {
                return Ok(deny(502));
            };
            return Ok(Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, media)
                .header(header::CONTENT_LENGTH, length)
                .header(header::CACHE_CONTROL, "no-store")
                .body(checked_stream(upstream, value))?);
        }
        let raw = limited(upstream, 8192).await?;
        let data: Value = serde_json::from_slice(&raw)?;
        ensure!(data.is_object() && !data.to_string().contains(value.as_str()));
        Ok(response(200, data))
    }
}
