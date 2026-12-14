use crate::policy::Reference;
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

pub type Secret = Zeroizing<String>;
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
        id: String,
        secret: Secret,
        session: Mutex<Option<(Secret, Instant)>>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    access_token: String,
    expires_in: u64,
}
impl Infisical {
    pub fn machine(
        client: reqwest::Client,
        reference: Reference,
        id: String,
        secret: Secret,
    ) -> Result<Self> {
        ensure!(!id.is_empty() && !secret.is_empty());
        Ok(Self {
            client,
            reference,
            auth: Auth::Machine {
                id,
                secret,
                session: Mutex::new(None),
            },
            cache: Mutex::new(None),
            #[cfg(test)]
            origin: crate::server::DOMAIN.to_owned(),
        })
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
                id,
                secret,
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
                let response = self
                    .client
                    .post(format!(
                        "{}/api/v1/auth/universal-auth/login",
                        self.origin()
                    ))
                    .json(
                        &[("clientId", id.as_str()), ("clientSecret", secret.as_str())]
                            .into_iter()
                            .collect::<std::collections::BTreeMap<_, _>>(),
                    )
                    .send()
                    .await?;
                ensure!(response.status().is_success());
                let raw = Zeroizing::new(limited(response, 65536).await?);
                let login: Login = serde_json::from_slice(&raw)?;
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
