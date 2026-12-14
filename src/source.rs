use crate::policy::Reference;
use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

pub type Secret = Zeroizing<String>;

struct CheckedBody(mpsc::Receiver<io::Result<Frame<Bytes>>>);

impl Body for CheckedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        self.0.poll_recv(context)
    }
}

pub(crate) fn checked_stream(
    mut upstream: reqwest::Response,
    key: Secret,
) -> UnsyncBoxBody<Bytes, io::Error> {
    let (send, receive) = mpsc::channel(1);
    tokio::spawn(async move {
        let needle = key.as_str().as_bytes();
        if needle.is_empty() {
            let _ = send
                .send(Err(io::Error::other("Missing transfer credential")))
                .await;
            return;
        }
        // Hold back any possible credential match that crosses a chunk boundary.
        let overlap = needle.len() - 1;
        let mut pending = Vec::new();
        loop {
            let chunk = tokio::select! {
                _ = send.closed() => return,
                chunk = upstream.chunk() => chunk,
            };
            match chunk {
                Ok(Some(chunk)) => {
                    pending.extend_from_slice(&chunk);
                    if pending.windows(needle.len()).any(|sample| sample == needle) {
                        let _ = send
                            .send(Err(io::Error::other("Upstream response rejected")))
                            .await;
                        return;
                    }
                    let length = pending.len().saturating_sub(overlap);
                    if length > 0 {
                        let frame = Frame::data(Bytes::copy_from_slice(&pending[..length]));
                        if send.send(Ok(frame)).await.is_err() {
                            return;
                        }
                        pending.drain(..length);
                    }
                }
                Ok(None) => {
                    if !pending.is_empty() {
                        let _ = send.send(Ok(Frame::data(Bytes::from(pending)))).await;
                    }
                    return;
                }
                Err(_) => {
                    let _ = send
                        .send(Err(io::Error::other("Upstream transfer failed")))
                        .await;
                    return;
                }
            }
        }
    });
    CheckedBody(receive).boxed_unsync()
}

type Resolution<'a> = Pin<Box<dyn Future<Output = Result<Secret>> + Send + 'a>>;
pub trait SecretSource: Send + Sync {
    // The operator binds a single reference at startup. Callers cannot select a key.
    fn resolve(&self) -> Resolution<'_>;
}
pub(crate) struct Provisioned(Secret);

impl Provisioned {
    pub(crate) fn new(value: Secret) -> Result<Self> {
        ensure!(
            (8..=2048).contains(&value.len()) && value.bytes().all(|byte| matches!(byte, 33..=126))
        );
        Ok(Self(value))
    }
}

impl SecretSource for Provisioned {
    fn resolve(&self) -> Resolution<'_> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

pub struct Infisical {
    client: reqwest::Client,
    reference: Reference,
    auth: Auth,
    cache: Mutex<Option<(Instant, Secret)>>,
    #[cfg(test)]
    origin: String,
}

enum Auth {
    Access(Secret, Instant),
    Machine {
        credentials: MachineAuth,
        session: Mutex<Option<(Secret, Instant)>>,
    },
}
enum MachineAuth {
    Universal {
        client_id: String,
        client_secret: Secret,
    },
    Oidc {
        identity_id: uuid::Uuid,
        assertion: Secret,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    access_token: String,
    expires_in: u64,
    token_type: Option<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OidcLogin<'a> {
    identity_id: uuid::Uuid,
    jwt: &'a str,
}
impl Infisical {
    pub fn machine(
        client: reqwest::Client,
        reference: Reference,
        id: String,
        secret: Secret,
    ) -> Result<Self> {
        ensure!(!id.is_empty() && !secret.is_empty());
        Ok(Self::with_machine(
            client,
            reference,
            MachineAuth::Universal {
                client_id: id,
                client_secret: secret,
            },
        ))
    }

    pub(crate) fn oidc(
        client: reqwest::Client,
        reference: Reference,
        identity_id: uuid::Uuid,
        assertion: Secret,
    ) -> Result<Self> {
        ensure!(
            !identity_id.is_nil()
                && assertion.len() <= 16_384
                && assertion.split('.').count() == 3
                && assertion.split('.').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                })
        );
        Ok(Self::with_machine(
            client,
            reference,
            MachineAuth::Oidc {
                identity_id,
                assertion,
            },
        ))
    }

    fn with_machine(
        client: reqwest::Client,
        reference: Reference,
        credentials: MachineAuth,
    ) -> Self {
        Self {
            client,
            reference,
            auth: Auth::Machine {
                credentials,
                session: Mutex::new(None),
            },
            cache: Mutex::new(None),
            #[cfg(test)]
            origin: crate::server::DOMAIN.to_owned(),
        }
    }
    fn origin(&self) -> &str {
        #[cfg(test)]
        {
            &self.origin
        }
        #[cfg(not(test))]
        {
            crate::server::DOMAIN
        }
    }
    async fn access(&self) -> Result<(Secret, Instant)> {
        match &self.auth {
            Auth::Access(token, until) => {
                ensure!(Instant::now() < *until);
                Ok((token.clone(), *until))
            }
            Auth::Machine {
                credentials,
                session,
            } => {
                let mut slot = session.lock().await;
                if let Some((token, end)) = &*slot
                    && *end > Instant::now()
                {
                    return Ok((token.clone(), *end));
                }
                *slot = None;
                let start = Instant::now();
                let request = match credentials {
                    MachineAuth::Universal {
                        client_id,
                        client_secret,
                    } => self
                        .client
                        .post(format!(
                            "{}/api/v1/auth/universal-auth/login",
                            self.origin()
                        ))
                        .json(&std::collections::BTreeMap::from([
                            ("clientId", client_id.as_str()),
                            ("clientSecret", client_secret.as_str()),
                        ])),
                    MachineAuth::Oidc {
                        identity_id,
                        assertion,
                    } => self
                        .client
                        .post(format!("{}/api/v1/auth/oidc-auth/login", self.origin()))
                        .json(&OidcLogin {
                            identity_id: *identity_id,
                            jwt: assertion.as_str(),
                        }),
                };
                let response = request.timeout(Duration::from_secs(12)).send().await?;
                ensure!(response.status().is_success());
                let raw = Zeroizing::new(limited(response, 65536).await?);
                let login: Login = serde_json::from_slice(&raw)?;
                if matches!(credentials, MachineAuth::Oidc { .. }) {
                    ensure!(login.token_type.as_deref() == Some("Bearer"));
                }
                let token = Zeroizing::new(login.access_token);
                let end = start + Duration::from_secs(login.expires_in.min(3600).saturating_sub(5));
                ensure!(end > Instant::now() && !token.is_empty());
                *slot = Some((token.clone(), end));
                Ok((token, end))
            }
        }
    }
}
impl Infisical {
    pub fn new(
        client: reqwest::Client,
        reference: Reference,
        token: Secret,
        seconds: u64,
    ) -> Result<Self> {
        ensure!((1..=3600).contains(&seconds) && !token.is_empty());
        Ok(Self {
            client,
            reference,
            auth: Auth::Access(token, Instant::now() + Duration::from_secs(seconds)),
            #[cfg(test)]
            origin: crate::server::DOMAIN.to_owned(),
            cache: Mutex::new(None),
        })
    }
}
#[derive(Deserialize)]
struct Envelope {
    secret: Record,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    secret_key: String,
    secret_value: String,
    environment: String,
    secret_path: String,
    #[serde(rename = "type")]
    kind: String,
}
impl SecretSource for Infisical {
    fn resolve(&self) -> Resolution<'_> {
        Box::pin(async move {
            let mut slot = self.cache.lock().await;
            if let Some((end, value)) = &*slot
                && *end > Instant::now()
            {
                return Ok(value.clone());
            }
            *slot = None;
            let (token, until) = self.access().await?;
            let r = &self.reference;
            let response = self
                .client
                .get(format!("{}/api/v4/secrets/{}", self.origin(), r.key))
                .bearer_auth(token.as_str())
                .query(&[
                    ("projectId", r.project.to_string().as_str()),
                    ("environment", &r.environment),
                    ("secretPath", &r.folder),
                    ("type", "shared"),
                    ("includeImports", "false"),
                    ("expandSecretReferences", "false"),
                    ("viewSecretValue", "true"),
                ])
                .timeout(Duration::from_secs(12))
                .send()
                .await?;
            ensure!(response.status() == 200);
            let bytes = Zeroizing::new(limited(response, 131072).await?);
            let record = serde_json::from_slice::<Envelope>(&bytes)?.secret;
            let value = Zeroizing::new(record.secret_value);
            ensure!(
                record.secret_key == r.key
                    && record.environment == r.environment
                    && record.secret_path == r.folder
                    && record.kind == "shared"
            );
            ensure!(
                !value.is_empty()
                    && value.len() <= 8192
                    && value.bytes().all(|b| b.is_ascii_graphic())
                    && Instant::now() < until
            );
            *slot = Some((
                until.min(Instant::now() + Duration::from_secs(30)),
                value.clone(),
            ));
            Ok(value)
        })
    }
}
pub async fn limited(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(buffer.len() + chunk.len() <= max);
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Response, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use std::{
        convert::Infallible,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn workload_oidc_reads_only_the_registered_secret() {
        let project = Uuid::new_v4();
        let identity_id = Uuid::new_v4();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            http1::Builder::new().serve_connection(TokioIo::new(io),
                service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    async move {
                        let (parts, body) = request.into_parts();
                        let reply = match parts.uri.path() {
                            "/api/v1/auth/oidc-auth/login" => {
                                assert_eq!(parts.method, "POST");
                                assert_eq!(parts.headers["content-type"], "application/json");
                                assert!(!parts.headers.contains_key("authorization"));
                                let raw=body.collect().await.unwrap().to_bytes();
                                let login: Value = serde_json::from_slice(&raw).unwrap();
                                assert_eq!(login,json!({"identityId":identity_id,"jwt":"fixture.header.signature"}));
                                json!({"accessToken":"scoped-fixture-token","expiresIn":300,"tokenType":"Bearer"})
                            }
                            "/api/v4/secrets/APIFY_TOKEN" => {
                                assert_eq!(parts.method, "GET");
                                assert_eq!(parts.headers["authorization"], "Bearer scoped-fixture-token");
                                assert_eq!(parts.uri.query().unwrap(),format!("projectId={project}&environment=prod&secretPath=%2Fapify&type=shared&includeImports=false&expandSecretReferences=false&viewSecretValue=true"));
                                json!({"secret":{"secretKey":"APIFY_TOKEN","secretValue":"fixture-provider-token",
                                    "type":"shared","secretPath":"/apify","environment":"prod"}})
                            }
                            _ => panic!("unexpected credential lookup"),
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(bytes::Bytes::from(reply.to_string()))))
                    }
                })).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let reference = Reference {
            project,
            environment: "prod".into(),
            folder: "/apify".into(),
            key: "APIFY_TOKEN".into(),
        };
        assert!(
            Infisical::oidc(
                client.clone(),
                reference.clone(),
                identity_id,
                Secret::new("invalid".into())
            )
            .is_err()
        );
        let mut provider = Infisical::oidc(
            client,
            reference,
            identity_id,
            Secret::new("fixture.header.signature".into()),
        )
        .unwrap();
        provider.origin = format!("http://{addr}");
        assert_eq!(
            provider.resolve().await.unwrap().as_str(),
            "fixture-provider-token"
        );
        drop(provider);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn secret_manager_login_scope_cache_and_fail_closed() {
        let project = Uuid::new_v4();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let task = tokio::spawn(async move {
            for _ in 0..3 {
                let (io, _) = listener.accept().await.unwrap();
                http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(io),
                    service_fn(|request:hyper::Request<hyper::body::Incoming>| {
                        let index=seen.fetch_add(1,Ordering::SeqCst);
                        async move {
                            let body=if index==0 {
                                assert_eq!(request.method(),"POST");
                                assert_eq!(request.uri(),"/api/v1/auth/universal-auth/login");
                                let raw=request.into_body().collect().await.unwrap().to_bytes();
                                assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(),
                                    json!({"clientId":"id","clientSecret":"fixture"}));
                                json!({"accessToken":"temporary-fixture","expiresIn":300})
                            }else{
                                assert_eq!(request.method(),"GET");
                                assert_eq!(request.headers()["authorization"],"Bearer temporary-fixture");
                                assert_eq!(request.uri().path(),"/api/v4/secrets/EXAMPLE");
                                assert_eq!(request.uri().query().unwrap(),format!("projectId={project}&environment=dev&secretPath=%2Ftests&type=shared&includeImports=false&expandSecretReferences=false&viewSecretValue=true"));
                                json!({"secret":{"secretKey":"EXAMPLE","secretValue":"fixture-result",
                                    "type":"shared","secretPath":"/tests","environment":if index==1{"dev"}else{"wrong"}}})
                            };
                            Ok::<_,Infallible>(Response::new(Full::new(bytes::Bytes::from(body.to_string()))))
                        }
                    })).await.unwrap();
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let reference = Reference {
            project,
            environment: "dev".into(),
            folder: "/tests".into(),
            key: "EXAMPLE".into(),
        };
        let mut provider = Infisical::machine(
            client,
            reference,
            "id".into(),
            Secret::new("fixture".into()),
        )
        .unwrap();
        provider.origin = format!("http://{addr}");
        let (a, b) = tokio::join!(provider.resolve(), provider.resolve());
        assert_eq!(a.unwrap().as_str(), "fixture-result");
        assert_eq!(b.unwrap().as_str(), "fixture-result");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        *provider.cache.lock().await = None;
        assert!(provider.resolve().await.is_err());
        assert!(provider.cache.lock().await.is_none());
        task.await.unwrap();
    }
}
