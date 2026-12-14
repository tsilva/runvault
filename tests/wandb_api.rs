use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, header, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use runvault::{
    policy::Policy,
    server::{Broker, Upstream, serve},
    sessions::Sessions,
    source::{Secret, SecretSource},
    tls::Trust,
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    os::unix::fs::DirBuilderExt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use uuid::Uuid;

const HOST: &str = "api.wandb.ai";
const MARKER: &str = "wandb_proxy_placeholder";
const KEY: &str = "synthetic_wandb_fixture_key";

struct FakeSource;
impl SecretSource for FakeSource {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(KEY.to_owned())) })
    }
}

async fn provider(request: Request<Incoming>) -> Response<Full<Bytes>> {
    let encoded = STANDARD.encode(format!("api:{KEY}"));
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        format!("Basic {encoded}")
    );
    assert!(!request.headers().contains_key(header::PROXY_AUTHORIZATION));
    let (meta, data) = request.into_parts();
    let data = data.collect().await.unwrap().to_bytes();
    let reply = match meta.uri.path() {
        "/graphql" => {
            assert_eq!(meta.method, "POST");
            let body: Value = serde_json::from_slice(&data).unwrap();
            let query = body["query"].as_str().unwrap();
            if query.contains("query Viewer") {
                json!({"viewer":{"id":"fixture-user","entity":"fixture","username":"fixture"}})
            } else if query.contains("query ProjectDetails") {
                assert_eq!(body["variables"]["project"], "fixture-project");
                json!({"model":{"id":"fixture-project-id","name":"fixture-project"}})
            } else if query.contains("query ProbeServerSettings") {
                json!({"ServerSettingsType":{"fields":[]}})
            } else if query.contains("mutation UpsertBucket") {
                assert_eq!(body["variables"]["name"], "fixture-run");
                json!({"upsertBucket":{"bucket":{"id":"fake-only","name":"fixture-run"},"inserted":true}})
            } else {
                panic!("unexpected synthetic GraphQL operation");
            }
        }
        "/files/fixture/fixture-project/fixture-run/file_stream" => {
            let body: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(body["files"]["wandb-history.jsonl"]["offset"], 0);
            return Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap();
        }
        "/fixture-redirect" => {
            return Response::builder()
                .status(302)
                .header(header::LOCATION, "https://outside.example.invalid/api")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        "/fixture-credential-reflection" => return Response::new(Full::new(Bytes::from(encoded))),
        _ => panic!("unapproved test request"),
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(json!({"data":reply}).to_string())))
        .unwrap()
}

#[tokio::test]
async fn sdk_queries_run_updates_and_file_stream_share_the_existing_origin() -> Result<()> {
    let dir = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-wb-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _scratch = Scratch(dir.clone());
    let upstream_tls = Trust::new(vec![HOST.into()], None)?;
    let acceptor = upstream_tls.acceptor(HOST)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider_addr = listener.local_addr()?;
    let upstream = tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let stream = acceptor.accept(connection).await.unwrap();
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|request| async {
                            Ok::<_, Infallible>(provider(request).await)
                        }),
                    )
                    .await;
            });
        }
    });
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let project = Uuid::new_v4();
    let policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"wandb-api-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":28800,
        "source":{"project":project,"environment":"dev","folder":"/","key":"WANDB_API_KEY"},
        "route":{"kind":"wandb-api","placeholder":MARKER}
    }))?;
    policy.validate()?;
    let trust = Trust::new(vec![HOST.into()], None)?;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &trust.pem)?;
    let mut sessions = Sessions::default();
    let lease = sessions.mint(
        &policy,
        serde_json::from_value(json!({
            "projectId":project,"accessBundle":policy.bundle,"ttl":"5m"
        }))?,
    )?;
    let bearer = lease["session"]["token"].as_str().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(HOST, provider_addr)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .add_root_certificate(reqwest::Certificate::from_pem(upstream_tls.pem.as_bytes())?)
        .build()?;
    let downstream = reqwest::Client::builder()
        .no_proxy()
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))?.basic_auth("x-agent-vault", bearer),
        )
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
        .build()?;
    let issuer = dir.join("issuer.sock");
    let sock = issuer.clone();
    let server = tokio::spawn(async move {
        serve(
            Arc::new(Broker {
                policy,
                client,
                trust,
                source: Upstream::Credential(Box::new(FakeSource)),
                sessions: Mutex::new(sessions),
                scheduling: None,
                transport: None,
            }),
            &sock,
        )
        .await
    });
    for _ in 0..100 {
        if issuer.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ensure!(issuer.exists());
    for (method, path, auth) in [
        ("TRACE", "/graphql", MARKER),
        ("GET", "/graphql", "wrong_fixture_placeholder"),
        ("GET", "/fixture-redirect", MARKER),
        ("GET", "/fixture-credential-reflection", MARKER),
    ] {
        let response = downstream
            .request(method.parse()?, format!("https://{HOST}{path}"))
            .basic_auth("api", Some(auth))
            .send()
            .await?;
        assert_eq!(response.status(), 403);
    }
    let payload =
        json!({"files":{"wandb-history.jsonl":{"offset":0,"content":["{\"loss\":0.1}"]}}});
    assert_eq!(
        downstream
            .post(format!(
                "https://{HOST}/files/fixture/fixture-project/fixture-run/file_stream"
            ))
            .basic_auth("api", Some(MARKER))
            .json(&payload)
            .send()
            .await?
            .status(),
        200
    );

    if let (Some(python), Some(imports)) = (
        std::env::var_os("RUNVAULT_WANDB_PYTHON"),
        std::env::var_os("RUNVAULT_WANDB_IMPORTS"),
    ) {
        let mut child = tokio::process::Command::new(python)
            .args([
                "-I",
                "-S",
                "-B",
                "-c",
                r#"
import os, sys
from datetime import timedelta
from unittest.mock import patch
sys.path.extend(os.environ["RUNVAULT_WANDB_IMPORTS"].split(os.pathsep))
import requests
from wandb.sdk.internal.internal_api import Api
proxy = f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}'
marker = 'wandb_proxy_placeholder'
original = requests.Session.send
def through_fixture(session, request, **kwargs):
    assert request.url == 'https://api.wandb.ai/graphql'
    kwargs.update(proxies={'https':proxy},verify=sys.argv[2],allow_redirects=False)
    return original(session, request, **kwargs)
with patch.object(requests.Session, "send", through_fixture):
    api=Api(default_settings={"base_url":"https://api.wandb.ai"},load_settings=False,
            retry_timedelta=timedelta(0),api_key=marker)
    assert api.viewer()['id'] == 'fixture-user'
    assert api.project('fixture-project','fixture')['id'] == 'fixture-project-id'
    run, inserted, _ = api.upsert_run(project='fixture-project',entity='fixture',name='fixture-run')
    assert inserted and run['id'] == 'fake-only'
"#,
            ])
            .arg(address.to_string())
            .arg(&ca)
            .env("RUNVAULT_WANDB_IMPORTS", imports)
            .env("HOME", &dir)
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{bearer}\n").as_bytes())
            .await?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(25), child.wait())
                .await??
                .success()
        );
    }
    server.abort();
    upstream.abort();
    Ok(())
}
