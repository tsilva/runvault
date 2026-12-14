use anyhow::{Result, ensure};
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

const HOST: &str = "openrouter.ai";
const PLACEHOLDER: &str = "agentbridge_proxy_public_placeholder";
const UPSTREAM_KEY: &str = "sk-or-v1-synthetic-gateway-key";

struct FixtureSource;
impl SecretSource for FixtureSource {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(UPSTREAM_KEY.into())) })
    }
}

async fn provider(req: Request<Incoming>) -> Response<Full<Bytes>> {
    let (meta, data) = req.into_parts();
    assert_eq!(
        meta.headers[header::AUTHORIZATION],
        format!("Bearer {UPSTREAM_KEY}")
    );
    let raw = data.collect().await.unwrap().to_bytes();
    if meta.uri.path() == "/api/v1/chat/completions" {
        let body: Value = serde_json::from_slice(&raw).unwrap();
        if body["stream"] == true {
            assert_eq!(meta.headers[header::ACCEPT], "text/event-stream");
            return Response::builder().header(header::CONTENT_TYPE, "text/event-stream")
                .body(Full::new(Bytes::from_static(b"data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n"))).unwrap();
        }
    }
    let response = match meta.uri.path() {
        "/api/v1/embeddings" => json!({"data":[{"embedding":[0.25]}]}),
        "/api/v1/images" => json!({"data":[{"b64_json":"fixture"}]}),
        "/api/v1/key" => json!({"data":{"is_management_key":false,"is_provisioning_key":false}}),
        "/api/v1/models" => {
            assert_eq!(meta.uri.query(), Some("output_modalities=embeddings"));
            json!({"data":[{"id":"fixture/model"}]})
        }
        _ => panic!("unexpected mock OpenRouter request"),
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(response.to_string())))
        .unwrap()
}

struct Directory(std::path::PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn agentbridge_gateway_forwards_only_reviewed_operations() -> Result<()> {
    let scratch = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-openrouter-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
    let _scratch = Directory(scratch.clone());
    let upstream_tls = Trust::new(vec![HOST.into()], None)?;
    let acceptor = upstream_tls.acceptor(HOST)?;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_client = reqwest::Client::builder()
        .no_proxy()
        .resolve(HOST, upstream.local_addr()?)
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(upstream_tls.pem.as_bytes())?)
        .timeout(Duration::from_secs(8))
        .build()?;
    let fixture = tokio::spawn(async move {
        while let Ok((conn, _)) = upstream.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(conn).await {
                    let _ = http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|request| async {
                                Ok::<_, Infallible>(provider(request).await)
                            }),
                        )
                        .await;
                }
            });
        }
    });
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let project = Uuid::new_v4();
    let policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"gateway-test","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"openrouter-gateway","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":1800,
        "source":{"project":project,"environment":"dev","folder":"/","key":"OPENROUTER_API_KEY"},
        "route":{"kind":"open-router-json","placeholder":PLACEHOLDER,"chat":true,"agentbridge":true}
    }))?;
    policy.validate()?;
    let trust = Trust::new(vec![runvault::server::HOST.into(), HOST.into()], None)?;
    let ca = scratch.join("ca.pem");
    std::fs::write(&ca, &trust.pem)?;
    let mut sessions = Sessions::default();
    let lease = sessions.mint(
        &policy,
        serde_json::from_value(
            json!({"projectId":project,"accessBundle":policy.bundle,"ttl":"5m"}),
        )?,
    )?;
    let token = lease["session"]["token"].as_str().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://{address}"))?.basic_auth("x-agent-vault", token))
        .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
        .timeout(Duration::from_secs(8))
        .build()?;
    let issuer = scratch.join("issuer.sock");
    let socket = issuer.clone();
    let server = tokio::spawn(async move {
        serve(
            Arc::new(Broker {
                policy,
                client: upstream_client,
                trust,
                source: Upstream::Credential(Box::new(FixtureSource)),
                sessions: Mutex::new(sessions),
                scheduling: None,
                transport: None,
            }),
            &socket,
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
    let target = |path| format!("https://{HOST}{path}");
    for path in [
        "/api/v1/keys",
        "/api/v1/models?unreviewed=true",
        "/api/v1/credits?output_modalities=image",
    ] {
        assert_eq!(
            client
                .get(target(path))
                .bearer_auth(PLACEHOLDER)
                .send()
                .await?
                .status(),
            403
        );
    }
    let fixture_key = client
        .get(target("/api/v1/key"))
        .bearer_auth(PLACEHOLDER)
        .send()
        .await?;
    assert_eq!(fixture_key.status(), 200);
    let stream = client
        .post(target("/api/v1/chat/completions"))
        .bearer_auth(PLACEHOLDER)
        .json(&json!({"messages":[],"stream":true}))
        .send()
        .await?;
    assert_eq!(stream.headers()[header::CONTENT_TYPE], "text/event-stream");
    let body = stream.text().await?;
    ensure!(body.contains("hello") && body.contains("[DONE]") && !body.contains(UPSTREAM_KEY));

    if let Some(python) = std::env::var_os("AGENTBRIDGE_FIXTURE_PYTHON") {
        let mut child = tokio::process::Command::new(python).args(["-I", "-B", "-c", r#"
import asyncio, os, sys
os.environ.update(OPENROUTER_API_KEY='agentbridge_proxy_public_placeholder',
                  OPENROUTER_PROXY_URL=f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}',
                  OPENROUTER_CA_FILE=sys.argv[2])
from agentbridge.server import _openrouter_http_request, _openrouter_stream_chunks

async def check():
    assert (await _openrouter_http_request('GET','key'))['data']['is_management_key'] is False
    assert (await _openrouter_http_request('GET','models',params={'output_modalities':'embeddings'}))['data'][0]['id'] == 'fixture/model'
    assert (await _openrouter_http_request('POST','embeddings',{'input':'synthetic','model':'fixture/model'}))['data'][0]['embedding'] == [0.25]
    assert (await _openrouter_http_request('POST','images',{'prompt':'synthetic','model':'fixture/model'}))['data'][0]['b64_json'] == 'fixture'
    events = [event async for event in _openrouter_stream_chunks({'messages':[],'model':'fixture/model','stream':True,'session_id':'fixture'})]
    assert events[0]['choices'][0]['delta']['content'] == 'hello'

asyncio.run(check())
"#]).arg(address.to_string()).arg(&ca).env_clear().env("HOME",&scratch).current_dir(&scratch)
            .stdin(std::process::Stdio::piped()).kill_on_drop(true).spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{token}\n").as_bytes())
            .await?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(22), child.wait())
                .await??
                .success()
        );
    }
    server.abort();
    fixture.abort();
    Ok(())
}
