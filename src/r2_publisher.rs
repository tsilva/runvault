//! Connect reviewed S3 clients to the scoped signer over owner-only sockets.
use crate::{
    login::{CliSource, Login},
    policy::{Policy, Reference, word},
    server::{Broker, Reply, Req, deny, header_one},
    source::SecretSource,
    transport::{connect_private_socket, private_socket_parent},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, Uri, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{net::SocketAddrV4, path::PathBuf, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub endpoint: SocketAddrV4,
    pub bucket: String,
    pub socket: PathBuf,
    pub placeholder: String,
    pub access: Reference,
    pub secret: Reference,
}

pub(crate) fn validate(policy: &Policy, buckets: &[Scope]) -> Result<()> {
    ensure!((1..=2).contains(&buckets.len()));
    let source = policy.reference()?;
    ensure!(
        source.project == buckets[0].access.project
            && source.environment == buckets[0].access.environment
            && source.folder == buckets[0].access.folder
            && source.key == "ACCESS_KEY_ID"
    );
    for (index, scope) in buckets.iter().enumerate() {
        ensure!(
            scope.endpoint.ip().is_loopback()
                && scope.endpoint.port() >= 1024
                && scope.endpoint != policy.proxy
                && (2..=63).contains(&scope.bucket.len())
                && scope
                    .bucket
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !scope.bucket.starts_with('-')
                && word(&scope.placeholder)
                && scope.placeholder.ends_with("_placeholder")
                && scope.socket.is_absolute()
                && scope.socket.extension().is_some_and(|ext| ext == "sock")
        );
        ensure!(
            scope.access.key == "ACCESS_KEY_ID"
                && scope.secret.key == "SECRET_ACCESS_KEY"
                && scope.access.project == scope.secret.project
                && scope.access.environment == scope.secret.environment
                && word(&scope.access.environment)
                && scope.access.folder == scope.secret.folder
                && (scope.access.folder == "/"
                    || scope
                        .access
                        .folder
                        .strip_prefix('/')
                        .is_some_and(|path| path.split('/').all(word)))
        );
        ensure!(buckets[..index].iter().all(|previous| {
            previous.endpoint != scope.endpoint
                && previous.bucket != scope.bucket
                && previous.socket != scope.socket
                && previous.placeholder != scope.placeholder
        }));
    }
    Ok(())
}

struct Gateway {
    scope: Scope,
    access: Box<dyn SecretSource>,
    secret: Box<dyn SecretSource>,
    slots: Semaphore,
}

pub struct Publisher {
    gateways: Vec<Gateway>,
    uid: u32,
}

impl Publisher {
    pub(crate) fn new(scopes: &[Scope], login: &Login, uid: u32) -> Result<Self> {
        let gateways = scopes
            .iter()
            .map(|scope| {
                private_socket_parent(&scope.socket, uid)?;
                Ok(Gateway {
                    scope: scope.clone(),
                    access: Box::new(CliSource::new(login.clone(), scope.access.clone(), uid)?),
                    secret: Box::new(CliSource::new(login.clone(), scope.secret.clone(), uid)?),
                    slots: Semaphore::new(2),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { gateways, uid })
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        token: &str,
        lease: Uuid,
    ) -> Result<Reply> {
        let uri = req.uri();
        let authority = header_one(&req, header::HOST)?;
        let gateway = self
            .gateways
            .iter()
            .find(|gateway| gateway.scope.endpoint.to_string() == authority)
            .context("unreviewed signing endpoint")?;
        let scope = &gateway.scope;
        ensure!(
            uri.scheme_str() == Some("http")
                && uri
                    .authority()
                    .is_some_and(|target| target.as_str() == authority)
                && broker
                    .policy
                    .route
                    .methods()
                    .contains(&req.method().as_str())
        );
        let target = uri.path_and_query().context("missing S3 target")?;
        ensure!(
            target.as_str().len() <= 8192
                && uri
                    .path()
                    .strip_prefix('/')
                    .and_then(|path| path.split('/').next())
                    == Some(scope.bucket.as_str())
                && header_one(&req, header::AUTHORIZATION)?
                    .strip_prefix("AWS4-HMAC-SHA256 Credential=")
                    .and_then(|auth| auth.split_once('/'))
                    .is_some_and(|(key, _)| key == scope.placeholder)
        );
        for name in [
            "cookie",
            "api-key",
            "x-api-key",
            "x-amz-security-token",
            "transfer-encoding",
        ] {
            ensure!(!req.headers().contains_key(name));
        }
        let length = if req.headers().contains_key(header::CONTENT_LENGTH) {
            header_one(&req, header::CONTENT_LENGTH)?.parse::<usize>()?
        } else {
            0
        };
        ensure!(length <= MAX_BODY);
        ensure!(
            !matches!(*req.method(), Method::GET | Method::HEAD | Method::DELETE) || length == 0
        );
        let Ok(_slot) = gateway.slots.try_acquire() else {
            return Ok(deny(503));
        };
        let mut request = Request::builder()
            .method(req.method())
            .uri(Uri::builder().path_and_query(target.clone()).build()?)
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close")
            .header(header::CONTENT_LENGTH, length);
        for (name, value) in req.headers() {
            if signer_header(name.as_str()) {
                request = request.header(name, value);
            }
        }
        let raw = timeout(
            Duration::from_secs(35),
            Limited::new(req.into_body(), length).collect(),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("S3 request exceeds its declared length"))?
        .to_bytes();
        ensure!(raw.len() == length && broker.auth(token)? == lease);
        // Check the signer before fetching credentials. The Unix connection and real
        // Basic header stay between the two trusted brokers.
        let Ok(connection) = connect_private_socket(&scope.socket, self.uid).await else {
            eprintln!("event=s3_signer_unavailable");
            return Ok(deny(502));
        };
        let Ok((access, secret)) =
            tokio::try_join!(gateway.access.resolve(), gateway.secret.resolve())
        else {
            eprintln!("event=source_failed provider=r2_publisher");
            return Ok(deny(502));
        };
        ensure!(
            (8..=128).contains(&access.len())
                && access.bytes().all(|c| c.is_ascii_alphanumeric())
                && (16..=256).contains(&secret.len())
                && secret
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/+=".contains(&c))
                && broker.auth(token)? == lease
        );
        let pair = Zeroizing::new(format!(
            "{access}:{secret}",
            access = access.as_str(),
            secret = secret.as_str()
        ));
        let mut basic =
            header::HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(pair.as_bytes())))?;
        basic.set_sensitive(true);
        let request = request
            .header(header::AUTHORIZATION, basic)
            .body(Full::new(raw))?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(connection)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = timeout(Duration::from_secs(35), client.send_request(request)).await??;
        eprintln!("event=r2_publisher status={}", result.status().as_u16());
        let mut reply = Response::builder()
            .status(result.status())
            .header(header::CONNECTION, "close");
        for (name, value) in result.headers() {
            if response_header(name.as_str()) {
                reply = reply.header(name, value);
            }
        }
        Ok(reply.body(result.into_body().map_err(std::io::Error::other).boxed_unsync())?)
    }
}

fn signer_header(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "cache-control"
            | "content-disposition"
            | "content-encoding"
            | "content-language"
            | "content-md5"
            | "content-type"
            | "expires"
            | "if-match"
            | "if-modified-since"
            | "if-none-match"
            | "if-unmodified-since"
            | "range"
    ) || name.starts_with("x-amz-")
}

fn response_header(name: &str) -> bool {
    matches!(
        name,
        "accept-ranges"
            | "cache-control"
            | "content-length"
            | "content-range"
            | "content-type"
            | "etag"
            | "last-modified"
    ) || name.starts_with("x-amz-meta-")
}
