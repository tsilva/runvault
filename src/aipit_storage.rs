//! Development-only storage operations for AIPit's share snapshot client.
use crate::{
    policy::Reference,
    r2::Signing,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::{SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) const PATHS: [&str; 3] = ["/v1/r2/check", "/v1/r2/get", "/v1/r2/put"];
pub(crate) const HEADER: &str = "aipit-r2-credential";
const MARKER: &str = "aipit_storage_public_placeholder";
const BUCKET: &str = "aipit-development";
const MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub port: u16,
    pub account: String,
    pub prefix: String,
    pub access: Reference,
    pub secret: Reference,
}

impl Scope {
    pub(crate) fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub(crate) fn validate(&self, gateway_port: u16, proxy_port: u16) -> Result<()> {
        ensure!(self.port >= 1024 && self.port != gateway_port && self.port != proxy_port);
        ensure!(crate::r2::account(&self.account));
        ensure!(
            self.prefix.len() <= 128
                && self
                    .prefix
                    .strip_suffix('/')
                    .is_some_and(|prefix| { prefix.split('/').all(crate::policy::word) })
        );
        ensure!(
            self.access.project == self.secret.project
                && self.access.environment == "dev"
                && self.secret.environment == "dev"
                && self.access.folder == "/"
                && self.secret.folder == "/"
                && self.access.key == "R2_ACCESS_KEY_ID"
                && self.secret.key == "R2_SECRET_ACCESS_KEY"
        );
        Ok(())
    }
}

pub struct Storage {
    access: Box<dyn SecretSource>,
    secret: Box<dyn SecretSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Get {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    key: String,
    body: String,
    #[serde(rename = "contentType")]
    content_type: String,
}

fn object(key: &str, prefix: &str) -> Result<String> {
    let id = key
        .strip_prefix(prefix)
        .and_then(|key| key.strip_suffix(".json"))
        .context("unreviewed share key")?;
    ensure!(id.len() >= 6 && crate::policy::word(id));
    Ok(format!("/{BUCKET}/{key}"))
}

struct Operation {
    method: Method,
    path: String,
    query: &'static str,
    headers: header::HeaderMap,
    body: Vec<u8>,
}

fn operation(path: &str, raw: &[u8], prefix: &str) -> Result<Operation> {
    let mut headers = header::HeaderMap::new();
    let (method, path, query, body) = match path {
        "/v1/r2/check" => {
            ensure!(serde_json::from_slice::<Value>(raw)? == json!({}));
            (
                Method::GET,
                format!("/{BUCKET}"),
                "list-type=2&max-keys=0",
                Vec::new(),
            )
        }
        "/v1/r2/get" => {
            let request: Get = serde_json::from_slice(raw)?;
            (Method::GET, object(&request.key, prefix)?, "", Vec::new())
        }
        "/v1/r2/put" => {
            let request: Put = serde_json::from_slice(raw)?;
            ensure!(
                matches!(
                    request.content_type.as_str(),
                    "application/json" | "application/json; charset=utf-8"
                ) && request.body.len() <= MAX_BODY
            );
            serde_json::from_str::<Value>(&request.body)?;
            headers.insert(header::CONTENT_TYPE, request.content_type.parse()?);
            headers.insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
            (
                Method::PUT,
                object(&request.key, prefix)?,
                "",
                request.body.into_bytes(),
            )
        }
        _ => anyhow::bail!("unreviewed storage operation"),
    };
    Ok(Operation {
        method,
        path,
        query,
        headers,
        body,
    })
}

impl Storage {
    pub(crate) fn new(access: Box<dyn SecretSource>, secret: Box<dyn SecretSource>) -> Self {
        Self { access, secret }
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        scope: &Scope,
        req: Req,
        lease: &str,
        id: Uuid,
    ) -> Result<Reply> {
        ensure!(
            req.method() == Method::POST
                && req.uri().scheme_str() == Some("http")
                && req.uri().query().is_none()
                && header_one(&req, header::HOST)? == scope.authority()
        );
        ensure!(header_one(&req, HEADER.parse()?)? == MARKER);
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        ensure!(
            [
                header::AUTHORIZATION,
                header::COOKIE,
                header::ORIGIN,
                header::TRANSFER_ENCODING
            ]
            .iter()
            .all(|name| !req.headers().contains_key(name))
        );
        let endpoint = req.uri().path().to_owned();
        let raw = Limited::new(req.into_body(), MAX_BODY * 2)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("storage request too large"))?
            .to_bytes();
        let operation = operation(&endpoint, &raw, &scope.prefix)?;
        let Ok((access, secret)) = tokio::try_join!(self.access.resolve(), self.secret.resolve())
        else {
            eprintln!("event=aipit_storage_source_failed");
            return Ok(deny(502));
        };
        ensure!(
            (16..=128).contains(&access.as_str().len())
                && crate::policy::word(access.as_str())
                && (20..=128).contains(&secret.as_str().len())
                && !secret.as_str().chars().any(char::is_whitespace)
        );
        let host = format!("{}.r2.cloudflarestorage.com", scope.account);
        let signature = Signing {
            host: &host,
            access: access.as_str(),
            secret: secret.as_str(),
            now: OffsetDateTime::now_utc(),
        }
        .sign(
            &operation.method,
            &operation.path,
            operation.query,
            &operation.headers,
            &operation.body,
        )?;
        let mut url = format!("https://{host}{}", operation.path);
        if !operation.query.is_empty() {
            url.push('?');
            url.push_str(operation.query);
        }
        ensure!(broker.auth(lease)? == id);
        let mut outbound = broker
            .client
            .request(operation.method, url)
            .body(operation.body);
        for (name, value) in signature {
            outbound = outbound.header(name, value);
        }
        let Ok(result) = outbound.send().await else {
            return Ok(deny(502));
        };
        let status = result.status();
        eprintln!("event=aipit_storage status={}", status.as_u16());
        if endpoint == PATHS[1] && status.as_u16() == 404 {
            return Ok(response(200, json!({"ok":true,"value":null})));
        }
        if !status.is_success() {
            return Ok(deny(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            }));
        }
        if endpoint == PATHS[1] {
            let raw = limited(result, MAX_BODY).await?;
            let value = std::str::from_utf8(&raw)?;
            ensure!(!value.contains(access.as_str()) && !value.contains(secret.as_str()));
            return Ok(response(200, json!({"ok":true,"value":value})));
        }
        // Consume a bounded response without exposing bucket-list XML or headers.
        limited(result, MAX_BODY).await?;
        Ok(response(
            200,
            json!({"ok":true,"read_only":endpoint == PATHS[0],"credential_mode":"public-placeholder"}),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_operations_preserve_the_bucket_prefix_and_create_only_writes() {
        let prefix = "prod/debates/";
        let check = operation(PATHS[0], b"{}", prefix).unwrap();
        assert_eq!(check.method, Method::GET);
        assert_eq!(check.path, "/aipit-development");
        assert_eq!(check.query, "list-type=2&max-keys=0");
        assert!(operation(PATHS[0], br#"{"maxKeys":100}"#, prefix).is_err());
        let put = operation(
            PATHS[2],
            br#"{"key":"prod/debates/fake-snapshot.json","body":"{\"fixture\":true}","contentType":"application/json"}"#,
            prefix,
        )
        .unwrap();
        assert_eq!(put.method, Method::PUT);
        assert_eq!(
            put.path,
            "/aipit-development/prod/debates/fake-snapshot.json"
        );
        assert_eq!(put.headers[header::IF_NONE_MATCH], "*");
        assert_eq!(put.body, br#"{"fixture":true}"#);
        for key in [
            "prod/other/fake-snapshot.json",
            "prod/debates/../fake-snapshot.json",
            "prod/debates/fake%2Fobject.json",
        ] {
            assert!(object(key, prefix).is_err());
        }
        assert!(operation("/v1/r2/delete", b"{}", prefix).is_err());
    }

    #[tokio::test]
    async fn actual_storage_client_uses_the_development_bucket() -> Result<()> {
        use crate::{
            policy::Policy,
            server::{Upstream, serve},
            source::Secret,
            tls::Trust,
        };
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::{Response, body::Incoming, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::{
            convert::Infallible,
            fs,
            os::unix::fs::DirBuilderExt,
            path::PathBuf,
            sync::{Arc, Mutex},
            time::Duration,
        };
        use tokio::{net::TcpListener, process::Command};

        let Ok(node) = std::env::var("AIPIT_FIXTURE_NODE") else {
            return Ok(());
        };
        let source_root = PathBuf::from(std::env::var("AIPIT_FIXTURE_REPO")?);
        const ACCESS: &str = "synthetic_access_012345";
        const SECRET: &str = "synthetic_secret_for_tls_fixture_only";
        const ACCOUNT: &str = "00000000000000000000000000000000";
        struct Fake(&'static str);
        impl SecretSource for Fake {
            fn resolve(
                &self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>>
            {
                Box::pin(async { Ok(Secret::new(self.0.to_owned())) })
            }
        }
        let scratch = std::env::temp_dir().canonicalize()?.join(format!(
            "rv-ap-{}",
            &Uuid::new_v4().simple().to_string()[..10]
        ));
        fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(scratch.clone());
        let host = format!("{ACCOUNT}.r2.cloudflarestorage.com");
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let tls = Trust::new(vec![host.clone()], None)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(&host, upstream.local_addr()?)
            .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes())?)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let acceptor = tls.acceptor(&host)?;
        let stored = Arc::new(Mutex::new(None::<Bytes>));
        let fixture_store = stored.clone();
        let fixture = tokio::spawn(async move {
            loop {
                let (stream, _) = upstream.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let stored = fixture_store.clone();
                tokio::spawn(async move {
                    let stream = acceptor.accept(stream).await.unwrap();
                    let svc = service_fn(move |request: hyper::Request<Incoming>| {
                        let stored = stored.clone();
                        async move {
                            assert!(!request.headers().contains_key(HEADER));
                            let signed = request.headers()[header::AUTHORIZATION]
                                .to_str()
                                .unwrap()
                                .to_owned();
                            assert!(signed.starts_with(
                                "AWS4-HMAC-SHA256 Credential=synthetic_access_012345/"
                            ));
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let (status, result) = match (parts.method, parts.uri.path()) {
                                (Method::GET, "/aipit-development") => {
                                    assert_eq!(parts.uri.query(), Some("list-type=2&max-keys=0"));
                                    (200, Bytes::from_static(b"<ListBucketResult/>"))
                                }
                                (
                                    Method::GET,
                                    "/aipit-development/prod/debates/unseen.json"
                                    | "/aipit-development/prod/debates/synthetic.json",
                                ) => {
                                    let record = stored.lock().unwrap();
                                    match record
                                        .as_ref()
                                        .filter(|_| parts.uri.path().ends_with("/synthetic.json"))
                                    {
                                        Some(value) => (200, value.clone()),
                                        None => (404, Bytes::new()),
                                    }
                                }
                                (Method::PUT, "/aipit-development/prod/debates/synthetic.json") => {
                                    assert_eq!(parts.headers[header::IF_NONE_MATCH], "*");
                                    assert!(signed.contains("if-none-match"));
                                    let mut record = stored.lock().unwrap();
                                    if record.is_some() {
                                        (412, Bytes::new())
                                    } else {
                                        *record = Some(body);
                                        (200, Bytes::new())
                                    }
                                }
                                _ => panic!("request escaped storage policy"),
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(result))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = reserved.local_addr()?;
        let project = Uuid::new_v4();
        let policy: Policy = serde_json::from_value(json!({
            "project":project,"bundle":"aipit-storage-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"fixture","issuer_uid":unsafe { libc::geteuid() },"proxy":addr,"max_seconds":1800,
            "route":{"kind":"agentbridge-local","port":8082,"placeholder":"agentbridge_public_placeholder",
                "operations":[{"method":"GET","path":"/api/v1/models"}],
                "storage":{"port":60763,"account":ACCOUNT,"prefix":"prod/debates/",
                    "access":{"project":project,"environment":"dev","folder":"/","key":"R2_ACCESS_KEY_ID"},
                    "secret":{"project":project,"environment":"dev","folder":"/","key":"R2_SECRET_ACCESS_KEY"}}}
        }))?;
        policy.validate()?;
        let mut sessions = crate::sessions::Sessions::default();
        let lease = sessions.mint(
            &policy,
            serde_json::from_value(json!({"projectId":project,
            "accessBundle":policy.bundle,"ttl":"5m"}))?,
        )?;
        let proxy = format!(
            "http://x-agent-vault:{}@{addr}",
            lease["session"]["token"].as_str().unwrap()
        );
        let broker = Arc::new(Broker {
            policy,
            source: Upstream::AipitStorage(Storage::new(
                Box::new(Fake(ACCESS)),
                Box::new(Fake(SECRET)),
            )),
            client,
            sessions: Mutex::new(sessions),
            trust: Trust::new(vec!["app.infisical.com".into()], None)?,
            transport: None,
            scheduling: None,
        });
        let issuer = scratch.join("issuer.sock");
        let ready = issuer.clone();
        drop(reserved);
        let proxy_server = tokio::spawn(async move { serve(broker, &issuer).await });
        for _ in 0..100 {
            if ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let result=Command::new(node).arg("--use-env-proxy").arg("--input-type=module")
            .args(["-e",r#"
import assert from 'node:assert/strict';
import {createVaultR2} from './src/lib/vault-r2.mjs';
const client=createVaultR2();
assert.equal((await client.check()).read_only,true);
assert.equal(await client.get(client.key('unseen')),null);
const original='{"fixture":true}';
const request={key:client.key('synthetic'),body:original,contentType:'application/json'};
await client.put(request);
assert.equal(await client.get(request.key),original);
await assert.rejects(client.put({...request,body:'{"changed":true}'}));
assert.equal(await client.get(request.key),original);
await assert.rejects(client.get('prod/other/synthetic.json'));
console.log('AIPit adapter verified metadata, missing object, immutable writes, and prefix isolation through Runvault.');
"#])
            .current_dir(source_root).env_clear().env("PATH","/usr/bin:/bin")
            .env("HTTP_PROXY",&proxy).env("HTTPS_PROXY",&proxy).env("NODE_ENV","development")
            .env("NODE_USE_ENV_PROXY","1").env("AIPIT_STORAGE_TRANSPORT","runvault")
            .env("AIPIT_STORAGE_PROXY",format!("http://{addr}"))
            .env("AIPIT_STORAGE_TOKEN",MARKER).env("AIPIT_STORAGE_BASE_URL","http://127.0.0.1:60763/")
            .env("AIPIT_STORAGE_PREFIX","prod/debates/").kill_on_drop(true).output().await?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        print!("{}", String::from_utf8_lossy(&result.stdout));
        assert_eq!(
            stored.lock().unwrap().as_deref(),
            Some(br#"{"fixture":true}"#.as_slice())
        );
        proxy_server.abort();
        fixture.abort();
        Ok(())
    }
}
