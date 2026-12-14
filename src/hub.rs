//! Host-side credential transport for guarded Hugging Face clients.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
#[cfg(test)]
use http_body_util::Full;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, header};
use serde_json::Value;

pub(crate) const HOST: &str = "huggingface.co";
pub(crate) const IDENTITY: &str = "/api/whoami-v2";
const MAX_UPLOAD: usize = 64 * 1024 * 1024;
const MAX_RESULT: usize = 16 * 1024 * 1024;

pub(crate) fn name(value: &str) -> bool {
    (1..=96).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub(crate) fn revision(value: &str) -> bool {
    (1..=256).contains(&value.len()) && value.split("%2F").all(name)
}

fn route(method: &Method, path: &str, owner: &str) -> bool {
    match (method, path.split('/').collect::<Vec<_>>().as_slice()) {
        (&Method::GET, ["", "api", "whoami-v2"])
        | (&Method::POST, ["", "api", "repos", "create"]) => true,
        (&Method::GET, ["", "api", "models" | "datasets", org, repo]) => {
            *org == owner && name(repo)
        }
        (
            &Method::GET,
            [
                "",
                "api",
                "models" | "datasets",
                org,
                repo,
                "tree" | "revision",
                reference,
            ],
        )
        | (
            &Method::POST,
            [
                "",
                "api",
                "models" | "datasets",
                org,
                repo,
                "preupload" | "commit" | "branch" | "paths-info",
                reference,
            ],
        ) => *org == owner && name(repo) && revision(reference),
        _ => false,
    }
}

fn query(value: &str) -> bool {
    let mut keys = std::collections::BTreeSet::new();
    value.len() <= 4096
        && url::form_urlencoded::parse(value.as_bytes()).all(|(key, value)| {
            matches!(
                key.as_ref(),
                "recursive" | "expand" | "cursor" | "limit" | "create_pr"
            ) && keys.insert(key)
                && !value.is_empty()
                && !value.chars().any(char::is_control)
        })
}

fn next_page(value: &str, path: &str) -> bool {
    let Some((address, rel)) = value.strip_prefix('<').and_then(|v| v.split_once('>')) else {
        return false;
    };
    if rel.trim() != "; rel=\"next\"" {
        return false;
    }
    url::Url::parse(address).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some(HOST)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.path() == path
            && url.query().is_some_and(query)
    })
}

fn creation(body: &[u8], owner: &str) -> Result<()> {
    let data: Value = serde_json::from_slice(body)?;
    ensure!(
        data["organization"] == owner
            && (data["type"].is_null()
                || matches!(data["type"].as_str(), Some("model" | "dataset")))
            && data["name"].as_str().is_some_and(name)
    );
    Ok(())
}

pub(crate) async fn forward(broker: &Broker, req: Req, lease: &str, host: &str) -> Result<Reply> {
    let session = broker.auth(lease)?;
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    ensure!(host == HOST);
    let destination = format!(
        "https://{HOST}{}",
        req.uri()
            .path_and_query()
            .context("missing Hub request path")?
    );
    let mut issued = None;
    let (owner, placeholder, identity_only, publication) = match &broker.policy.route {
        Route::GradlabHub {
            owner,
            placeholder,
            publication,
        } => {
            if let Some(plan) = publication {
                if method == Method::POST {
                    issued = broker
                        .sessions
                        .lock()
                        .unwrap()
                        .hub_grant(lease, &destination)?;
                }
                ensure!(
                    issued.is_some()
                        || (plan.admits(&path, &method, owner)
                            && req.uri().query().is_none_or(query))
                );
                if method == Method::PATCH {
                    ensure!(
                        broker
                            .sessions
                            .lock()
                            .unwrap()
                            .hub_grant(lease, &destination)?
                            == Some(crate::hub_lfs::Grant::CollectionFirst)
                    );
                }
            } else {
                ensure!(route(&method, &path, owner) && req.uri().query().is_none_or(query));
            }
            (owner, placeholder, false, publication.as_ref())
        }
        Route::HuggingFaceIdentity { owner, placeholder } => {
            ensure!(method == Method::GET && path == IDENTITY && req.uri().query().is_none());
            (owner, placeholder, true, None)
        }
        _ => anyhow::bail!("route"),
    };
    let event = if identity_only {
        "hugging_face_identity"
    } else {
        "gradlab_hub"
    };
    if issued.is_none() || req.headers().contains_key(header::AUTHORIZATION) {
        ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    }
    let batch = publication.filter(|plan| plan.is_batch(&path, owner));
    let content_type = if matches!(method, Method::POST | Method::PATCH) {
        let value = header_one(&req, header::CONTENT_TYPE)?;
        ensure!(
            matches!(value, "application/json" | "application/x-ndjson")
                || (batch.is_some() || issued.is_some()) && value == "application/vnd.git-lfs+json"
        );
        Some(value.to_owned())
    } else {
        None
    };
    let limit = if content_type.as_deref() == Some("application/x-ndjson") {
        MAX_UPLOAD
    } else {
        4 * 1024 * 1024
    };
    let has_query = req.uri().query().is_some();
    let mut body = Limited::new(req.into_body(), limit)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("Hub body exceeds limit"))?
        .to_bytes();
    if method == Method::GET {
        ensure!(body.is_empty());
    }
    if path == "/api/repos/create" {
        if let Some(plan) = publication {
            plan.validate_create(owner, &serde_json::from_slice(&body)?)?;
        } else {
            creation(&body, owner)?;
        }
    }
    if let Some(plan) = batch {
        plan.check_batch(&body)?;
    }
    if let Some(grant) = issued {
        grant.check_post(&body)?;
    }
    if let Some(plan) = publication
        && let Some(normalized) = plan.validate_write(&path, &method, owner, &body)?
    {
        ensure!(!has_query);
        let expected = if path.ends_with("/commit/main") {
            "application/x-ndjson"
        } else {
            "application/json"
        };
        ensure!(content_type.as_deref() == Some(expected));
        body = normalized.into();
    }
    let Ok(secret) = broker.source.resolve().await else {
        eprintln!("event={event}_source_failed");
        return Ok(deny(502));
    };
    ensure!(secret.starts_with("hf_") && broker.auth(lease)? == session);
    let mut outbound = broker
        .client
        .request(method.clone(), &destination)
        .bearer_auth(secret.as_str());
    if let Some(content_type) = content_type {
        outbound = outbound
            .header(header::CONTENT_TYPE, content_type)
            .body(body.clone());
    }
    let request = outbound.build()?;
    ensure!(request.url().as_str() == destination);
    let Ok(result) = broker.client.execute(request).await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event={event} status={}", status.as_u16());
    if status.is_redirection() {
        return Ok(deny(502));
    }
    let mut response = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(hint) = result.headers().get("x-error-code").filter(|value| {
        value
            .to_str()
            .is_ok_and(|value| name(value) && !value.contains(secret.as_str()))
    }) {
        response = response.header("x-error-code", hint);
    }
    if !status.is_success() {
        return Ok(response
            .header(header::CONTENT_TYPE, "application/json")
            .body(crate::server::full(Bytes::from_static(
                b"{\"error\":\"Hub request rejected\"}",
            )))?);
    }
    if let Some(link) = result
        .headers()
        .get(header::LINK)
        .filter(|_| !identity_only)
    {
        ensure!(
            link.to_str()
                .is_ok_and(|link| !link.contains(secret.as_str()) && next_page(link, &path))
        );
        response = response.header(header::LINK, link);
    }
    let bytes = limited(
        result,
        if identity_only {
            256 * 1024
        } else {
            MAX_RESULT
        },
    )
    .await?;
    ensure!(
        !bytes
            .windows(secret.len())
            .any(|sample| sample == secret.as_bytes())
    );
    if path == IDENTITY {
        ensure!(serde_json::from_slice::<Value>(&bytes)?["name"] == owner.as_str());
    }
    if identity_only {
        return Ok(crate::server::response(
            status.as_u16(),
            serde_json::json!({"name": owner}),
        ));
    }
    if let Some(plan) = batch {
        let grants = plan.grants(owner, &body, &bytes)?;
        broker
            .sessions
            .lock()
            .unwrap()
            .add_hub_grants(lease, grants)?;
    }
    if let Some(plan) = publication {
        let grants = plan.collection_grants(&path, &method, owner, &bytes)?;
        if !grants.is_empty() {
            broker
                .sessions
                .lock()
                .unwrap()
                .add_hub_grants(lease, grants)?;
        }
    }
    Ok(response
        .header(header::CONTENT_TYPE, "application/json")
        .body(crate::server::full(Bytes::from(bytes)))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn actual_hub_sdk_lists_and_uploads_only_to_a_synthetic_upstream() {
        use crate::{
            policy::Policy,
            server::{Upstream, serve},
            sessions::Sessions,
            source::{Secret, SecretSource},
            tls::Trust,
        };
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use std::{
            convert::Infallible,
            fs,
            os::unix::fs::DirBuilderExt,
            sync::{Arc, Mutex},
            time::Duration,
        };
        use tokio::{io::AsyncWriteExt, net::TcpListener};
        use uuid::Uuid;

        let Some(python) = std::env::var_os("GRADLAB_FIXTURE_PYTHON") else {
            return;
        };
        struct Fixture;
        impl SecretSource for Fixture {
            fn resolve(
                &self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>>
            {
                Box::pin(async { Ok(Secret::new("hf_synthetic_fixture".into())) })
            }
        }
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let socket = dir.join("issuer.sock");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream_tls = Trust::new(vec![HOST.into()], None).unwrap();
        let acceptor = upstream_tls.acceptor(HOST).unwrap();
        let upstream = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let stream = acceptor.accept(stream).await.unwrap();
                    let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(|request: Req| async move {
                        assert_eq!(request.headers()[header::AUTHORIZATION],"Bearer hf_synthetic_fixture");
                        let method = request.method().clone();
                        let path = request.uri().path().to_owned();
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        let (status,result) = match (method,path.as_str()) {
                            (Method::GET,"/api/whoami-v2") => (200,json!({"name":"fixture","type":"user"})),
                            (Method::GET,"/api/models/fixture/demo/tree/main") => (200,json!([])),
                            (Method::POST,"/api/repos/create") => (200,json!({"url":"https://huggingface.co/fixture/demo"})),
                            (Method::POST,"/api/models/fixture/demo/preupload/main") => (200,json!({"files":[{"path":"fixture.txt","uploadMode":"regular","shouldIgnore":false}]})),
                            (Method::POST,"/api/models/fixture/demo/commit/main") => {
                                assert!(std::str::from_utf8(&body).unwrap().contains("fixture.txt"));
                                (200,json!({"commitUrl":"https://huggingface.co/fixture/demo/commit/fixture","commitOid":"fixture"}))
                            }
                            _ => (404,json!({"error":"fixture route missing"})),
                        };
                        Ok::<_,Infallible>(Response::builder().status(status).header(header::CONTENT_TYPE,"application/json").body(Full::new(Bytes::from(result.to_string()))).unwrap())
                    })).await;
                });
            }
        });
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let project = Uuid::new_v4();
        let policy: Policy = serde_json::from_value(json!({
            "project":project,"bundle":"hub-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"hub-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":900,
            "source":{"project":project,"environment":"dev","folder":"/","key":"HF_TOKEN"},
            "route":{"kind":"gradlab-hub","owner":"fixture","placeholder":"hf_test_placeholder"}
        })).unwrap();
        policy.validate().unwrap();
        let trust = Trust::new(vec![HOST.into()], None).unwrap();
        let ca = dir.join("ca.pem");
        fs::write(&ca, &trust.pem).unwrap();
        let mut sessions = Sessions::default();
        let lease = sessions
            .mint(
                &policy,
                serde_json::from_value(
                    json!({"projectId":project,"accessBundle":policy.bundle,"ttl":"5m"}),
                )
                .unwrap(),
            )
            .unwrap();
        let capability = lease["session"]["token"].as_str().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(HOST, addr)
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(
                reqwest::Certificate::from_pem(upstream_tls.pem.as_bytes()).unwrap(),
            )
            .build()
            .unwrap();
        let broker = Arc::new(Broker {
            policy,
            source: Upstream::Credential(Box::new(Fixture)),
            client,
            sessions: Mutex::new(sessions),
            scheduling: None,
            transport: None,
            trust,
        });
        let issuer = socket.clone();
        let server = tokio::spawn(async move { serve(broker, &issuer).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(socket.exists());
        let mut child = tokio::process::Command::new(python).args(["-I","-B","-c",r#"
import ssl,sys,httpx2
from huggingface_hub import HfApi,set_client_factory
proxy = f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}'
set_client_factory(lambda: httpx2.Client(transport=httpx2.HTTPTransport(proxy=proxy,verify=ssl.create_default_context(cafile=sys.argv[2])),follow_redirects=False))
api=HfApi(endpoint='https://huggingface.co',token='hf_test_placeholder')
assert api.whoami()['name']=='fixture'
assert api.list_repo_files('fixture/demo')==[]
api.create_repo('fixture/demo',exist_ok=True)
assert api.upload_file(path_or_fileobj=b'synthetic text only',path_in_repo='fixture.txt',repo_id='fixture/demo').oid=='fixture'
"#]).arg(address.to_string()).arg(&ca).env("HF_HUB_DISABLE_XET","1").env("HF_HUB_DISABLE_TELEMETRY","1")
            .stdin(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{capability}\n").as_bytes())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(20), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        server.abort();
        upstream.abort();
    }

    #[test]
    fn limits_transport_to_the_owned_basic_hub_api() {
        let owner = "fixture";
        assert!(route(&Method::GET, "/api/whoami-v2", owner));
        assert!(route(
            &Method::GET,
            "/api/models/fixture/example/tree/release%2Fone",
            owner
        ));
        assert!(route(
            &Method::POST,
            "/api/models/fixture/example/commit/main",
            owner
        ));
        assert!(
            creation(
                br#"{"organization":"fixture","name":"demo","type":"model"}"#,
                owner
            )
            .is_ok()
        );
        assert!(
            creation(
                br#"{"organization":"other","name":"demo","type":"model"}"#,
                owner
            )
            .is_err()
        );
        assert!(creation(br#"{"name":"demo","type":"model"}"#, owner).is_err());
        assert!(!route(
            &Method::POST,
            "/api/models/other/example/commit/main",
            owner
        ));
        assert!(!route(
            &Method::POST,
            "/api/models/fixture/example/commit/%2e%2e",
            owner
        ));
        assert!(!route(
            &Method::POST,
            "/fixture/example.git/info/lfs/objects/batch",
            owner
        ));
        assert!(!route(&Method::DELETE, "/api/repos/delete", owner));
        assert!(!next_page(
            "<https://other.invalid/api/models/fixture/example/tree/main?cursor=abc>; rel=\"next\"",
            "/api/models/fixture/example/tree/main"
        ));
    }
}
