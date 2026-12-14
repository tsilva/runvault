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
use serde_json::json;
use std::{
    convert::Infallible,
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, process::Command};
use uuid::Uuid;

const HOST: &str = "api.cloudflare.com";
const TOKEN: &str = "synthetic_relay_credential";
const MARKER: &str = "cf_deployment_relay_proxy_placeholder";
const ACCOUNT: &str = "cf5590f315e37c7e95bf4dc9bf886cfe";
const WORKER: &str = "production-deployment-relay";

struct Fixture;

impl SecretSource for Fixture {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(TOKEN.to_owned())) })
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn relay_deployer_uses_only_the_pinned_worker_and_inherits_existing_bindings() -> Result<()> {
    let Some(deployer) = std::env::var_os("CLOUDFLARE_RELAY_FIXTURE_CLIENT") else {
        return Ok(());
    };
    let short = Uuid::new_v4().simple().to_string();
    let scratch = Scratch(
        std::env::temp_dir()
            .canonicalize()?
            .join(format!("cr-{}", &short[..8])),
    );
    fs::DirBuilder::new().mode(0o700).create(&scratch.0)?;
    let cert = Trust::new(vec![HOST.into()], None)?;
    let upstream_tls = cert.acceptor(HOST)?;
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_address = upstream_listener.local_addr()?;
    let verified = Arc::new(Mutex::new(Vec::new()));
    let events = verified.clone();
    let network = tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let upstream_tls = upstream_tls.clone();
            let events = events.clone();
            tokio::spawn(async move {
                let io = upstream_tls.accept(socket).await.unwrap();
                let service = service_fn(|request: Request<Incoming>| {
                    let events = events.clone();
                    async move {
                        assert_eq!(
                            request.headers()[header::AUTHORIZATION],
                            format!("Bearer {TOKEN}")
                        );
                        let method = request.method().to_string();
                        let path = request.uri().path().to_owned();
                        let query = request.uri().query().map(str::to_owned);
                        let raw = request.into_body().collect().await.unwrap().to_bytes();
                        let result = match (method.as_str(), path.rsplit('/').next().unwrap()) {
                            ("GET", "verify") => json!({"status":"active","withheld":TOKEN}),
                            ("GET", "subscriptions") => {
                                json!([{"state":"Active","price":0,"rate_plan":{"id":"free"}}])
                            }
                            ("GET", "secrets") => json!([
                                {"name":"GITHUB_APP_ID","type":"secret_text"},
                                {"name":"GITHUB_INSTALLATION_ID","type":"secret_text"},
                                {"name":"GITHUB_APP_PRIVATE_KEY","type":"secret_text","withheld":TOKEN},
                                {"name":"INFISICAL_WEBHOOK_SIGNING_KEYS","type":"secret_text"}
                            ]),
                            ("PUT", WORKER) => {
                                assert_eq!(query.as_deref(), Some("bindings_inherit=strict"));
                                let text = std::str::from_utf8(&raw).unwrap();
                                assert!(text.contains("\"type\":\"inherit\""));
                                assert!(text.contains("export const synthetic"));
                                json!({"withheld":TOKEN})
                            }
                            ("POST", "subdomain") => {
                                assert_eq!(
                                    serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
                                    json!({"enabled":true,"previews_enabled":false})
                                );
                                json!({})
                            }
                            _ => panic!("unreviewed fixture operation"),
                        };
                        events.lock().unwrap().push(method);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            json!({"success":true,"result":result}).to_string(),
                        ))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(io), service)
                    .await;
            });
        }
    });

    let python =
        std::env::var_os("CLOUDFLARE_RELAY_FIXTURE_PYTHON").unwrap_or_else(|| "python3".into());
    for (bundle, deploy) in [
        ("local-deployment-relay-cloudflare-read", false),
        ("local-deployment-relay-cloudflare", true),
    ] {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = reserved.local_addr()?;
        let project = Uuid::new_v4();
        let policy: Policy = serde_json::from_value(json!({
            "project":project,"bundle":bundle,"bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"relay-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":600,
            "source":{"project":project,"environment":"dev","folder":"/","key":"CLOUDFLARE_API_TOKEN"},
            "route":{"kind":"cloudflare-relay","account":ACCOUNT,"worker":WORKER,"placeholder":MARKER,"deploy":deploy}
        }))?;
        policy.validate()?;
        let mut sessions = Sessions::default();
        let lease = sessions.mint(
            &policy,
            serde_json::from_value(json!({"projectId":project,"accessBundle":bundle,"ttl":"5m"}))?,
        )?;
        let lease = lease["session"]["token"].as_str().unwrap();
        let trust = Trust::new(vec![HOST.into()], None)?;
        let ca = scratch.0.join("ca.pem");
        fs::write(&ca, trust.pem.as_bytes())?;
        let session_proxy = format!("http://x-agent-vault:{lease}@{address}");
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(HOST, upstream_address)
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(cert.pem.as_bytes())?)
            .build()?;
        let invalid = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(&session_proxy)?)
            .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
            .build()?;
        let broker = Arc::new(Broker {
            policy,
            client,
            source: Upstream::Credential(Box::new(Fixture)),
            sessions: Mutex::new(sessions),
            scheduling: None,
            transport: None,
            trust,
        });
        let issuer = scratch
            .0
            .join(if deploy { "deploy.sock" } else { "read.sock" });
        let issuer_path = issuer.clone();
        drop(reserved);
        let server = tokio::spawn(async move { serve(broker, &issuer_path).await });
        for _ in 0..100 {
            if issuer.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ensure!(issuer.exists());
        let script =
            format!("https://{HOST}/client/v4/accounts/{ACCOUNT}/workers/scripts/{WORKER}");
        for denied in [
            invalid.get(format!("{script}/secrets?limit=1")),
            invalid.put(format!("{script}?bindings_inherit=none")),
            invalid.post(format!("{script}/secrets")),
            invalid
                .post(format!("{script}/subdomain"))
                .json(&json!({"enabled":false,"previews_enabled":true})),
        ] {
            assert_eq!(denied.bearer_auth(MARKER).send().await?.status(), 403);
        }
        let client_fixture = r#"
import runpy, sys
from unittest.mock import patch
source, account, mode = sys.argv[1:]
app = runpy.run_path(source)['main']
namespace = app.__globals__
with patch.dict(namespace, {'committed': lambda _: b'export const synthetic = true;',
                            'require_clean_checkout': lambda: None}), \
     patch.object(namespace['subprocess'], 'check_output', return_value='0123456789abcdef'):
    app(['--account-id', account] + (['--check'] if mode == 'read' else []))
"#;
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new(&python)
                .args(["-I", "-S", "-B", "-c", client_fixture])
                .arg(&deployer)
                .arg(ACCOUNT)
                .arg(if deploy { "deploy" } else { "read" })
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("CLOUDFLARE_API_TOKEN", MARKER)
                .env("HTTPS_PROXY", &session_proxy)
                .env("HTTP_PROXY", &session_proxy)
                .env("SSL_CERT_FILE", &ca)
                .env("CLOUDFLARE_RUNVAULT_PROXY_ADDRESS", address.to_string())
                .env("CLOUDFLARE_RUNVAULT_CA_FILE", &ca)
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        server.abort();
        let _ = server.await;
        ensure!(
            result.status.success(),
            "relay client failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let text = String::from_utf8(result.stdout)?;
        assert!(text.contains(if deploy {
            "Committed relay uploaded"
        } else {
            "binding checks passed"
        }));
        assert!(!text.contains(TOKEN));
    }
    assert_eq!(
        *verified.lock().unwrap(),
        ["GET", "GET", "GET", "GET", "GET", "GET", "PUT", "POST"]
    );
    network.abort();
    let _ = network.await;
    Ok(())
}
