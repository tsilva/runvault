use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, body::Incoming, header, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use runvault::{
    policy::Policy,
    server::{Broker, Upstream, serve},
    sessions::Sessions,
    source::{Secret, SecretSource},
    tls::Trust,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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

const HOST: &str = "script.google.com";
const RESPONSE: &str = "script.googleusercontent.com";
const PATH: &str = "/macros/s/synthetic-deployment/exec";
const MARKER: &str = "gmail2obsidian_proxy_placeholder";

struct Fixture;

impl SecretSource for Fixture {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new("f".repeat(64))) })
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn actual_webhook_preserves_the_single_trigger_and_credential_free_response() -> Result<()> {
    let Some(client) = std::env::var_os("GMAIL_OBSIDIAN_FIXTURE_CLIENT") else {
        return Ok(());
    };
    let short = Uuid::new_v4().simple().to_string();
    let scratch = Scratch(
        std::env::temp_dir()
            .canonicalize()?
            .join(format!("go-{}", &short[..8])),
    );
    fs::DirBuilder::new().mode(0o700).create(&scratch.0)?;
    let receipts = scratch.0.join("receipts");
    let config_file = scratch.0.join("config.json");
    let destination = format!("https://{HOST}{PATH}");
    fs::write(
        &config_file,
        json!({"version":1,"webhook_url":destination,"receipt_directory":receipts}).to_string(),
    )?;
    let ca = Trust::new(vec![HOST.into(), RESPONSE.into()], None)?;
    let names = [
        (HOST, ca.acceptor(HOST)?),
        (RESPONSE, ca.acceptor(RESPONSE)?),
    ];
    let history = Arc::new(Mutex::new(Vec::new()));
    let mut listeners = Vec::new();
    for (host, acceptor) in names {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let events = history.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    let stream = acceptor.accept(socket).await.unwrap();
                    let router = service_fn(|request: Request<Incoming>| {
                        let events = events.clone();
                        async move {
                            assert!(!request.headers().contains_key(header::AUTHORIZATION));
                            assert!(!request.headers().contains_key(header::COOKIE));
                            let method = request.method().clone();
                            let uri = request.uri().clone();
                            let raw = request.into_body().collect().await.unwrap().to_bytes();
                            let reply = if host == HOST {
                                assert_eq!(method, Method::POST);
                                assert_eq!(uri.path_and_query().unwrap(), PATH);
                                let body: Value = serde_json::from_slice(&raw).unwrap();
                                assert_eq!(body["token"], "f".repeat(64));
                                let action = body["action"].as_str().unwrap();
                                assert!(matches!(action, "check" | "flush"));
                                events.lock().unwrap().push(format!("post:{action}"));
                                let target = if body["requestId"] == "c".repeat(32) {
                                    "https://unreviewed.invalid/macros/echo?fixture=check"
                                        .to_owned()
                                } else {
                                    format!("https://{RESPONSE}/macros/echo?fixture={action}")
                                };
                                Response::builder()
                                    .status(302)
                                    .header(header::LOCATION, target)
                                    .header(header::SET_COOKIE, "never-forward=this")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            } else {
                                assert_eq!(method, Method::GET);
                                assert_eq!(uri.path(), "/macros/echo");
                                assert!(raw.is_empty());
                                assert!(!uri.query().unwrap().contains(&"f".repeat(64)));
                                let mode = uri.query().unwrap().strip_prefix("fixture=").unwrap();
                                events.lock().unwrap().push(format!("get:{mode}"));
                                let reply = if mode == "check" {
                                    json!({"ok":true,"status":"authenticated","ignored":"f".repeat(64)})
                                } else {
                                    json!({"ok":true,"status":"complete","imported":2,"errors":0,"warnings":0})
                                };
                                Response::new(Full::new(Bytes::from(reply.to_string())))
                            };
                            Ok::<_, Infallible>(reply)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), router)
                        .await;
                });
            }
        });
        listeners.push((host, address, task));
    }
    let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reserved.local_addr()?;
    let project = Uuid::new_v4();
    let policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"gmail-obsidian-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"gmail-obsidian-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":900,
        "source":{"project":project,"environment":"dev","folder":"/","key":"WEBHOOK_PROXY_TOKEN"},
        "route":{"kind":"gmail-obsidian-webhook","deployment_path_sha256":format!("{:x}", Sha256::digest(PATH.as_bytes())),"placeholder":MARKER}
    }))?;
    policy.validate()?;
    let mut sessions = Sessions::default();
    let lease = sessions.mint(
        &policy,
        serde_json::from_value(
            json!({"projectId":project,"accessBundle":policy.bundle,"ttl":"15m"}),
        )?,
    )?;
    let lease = lease["session"]["token"].as_str().unwrap();
    let trust = Trust::new(vec![HOST.into()], None)?;
    let local_ca = scratch.0.join("ca.pem");
    fs::write(&local_ca, trust.pem.as_bytes())?;
    let proxy = format!("http://x-agent-vault:{lease}@{address}");
    let mut upstream = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .add_root_certificate(reqwest::Certificate::from_pem(ca.pem.as_bytes())?);
    for (host, address, _) in &listeners {
        upstream = upstream.resolve(host, *address);
    }
    let probe = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(&proxy)?)
        .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
        .build()?;
    let broker = Arc::new(Broker {
        policy,
        client: upstream.build()?,
        source: Upstream::Credential(Box::new(Fixture)),
        sessions: Mutex::new(sessions),
        scheduling: None,
        transport: None,
        trust,
    });
    let issuer = scratch.0.join("issuer.sock");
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
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let web = json!({"action":"check","timestamp":now,"requestId":"a".repeat(32),"token":MARKER});
    for request in [
        probe.get(&destination),
        probe.post(format!("{destination}?unreviewed=1")).json(&web),
        probe.post(&destination).json(
            &json!({"action":"modify","timestamp":now,"requestId":"b".repeat(32),"token":MARKER}),
        ),
    ] {
        assert_eq!(request.send().await?.status(), 403);
    }
    let python =
        std::env::var_os("GMAIL_OBSIDIAN_FIXTURE_PYTHON").unwrap_or_else(|| "python3".into());
    for (action, expected) in [("check", "authenticated"), ("flush", "complete")] {
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new(&python)
                .args(["-I", "-S", "-B"])
                .arg(&client)
                .arg(action)
                .arg("--config")
                .arg(&config_file)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HTTP_PROXY", &proxy)
                .env("HTTPS_PROXY", &proxy)
                .env("SSL_CERT_FILE", &local_ca)
                .env("WEBHOOK_PROXY_TOKEN", MARKER)
                .env("GMAIL2OBSIDIAN_RUNVAULT_PROXY_ADDRESS", address.to_string())
                .env("GMAIL2OBSIDIAN_RUNVAULT_CA_FILE", &local_ca)
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        let receipt: Value = serde_json::from_slice(&output.stdout)?;
        ensure!(output.status.success() && receipt["status"] == expected);
        assert!(receipt.get("ignored").is_none());
        let local: Value = serde_json::from_slice(&fs::read(PathBuf::from(
            receipt["receipt"].as_str().unwrap(),
        ))?)?;
        assert_eq!(local["action"], action);
        assert_eq!(local["outcome"], "returned");
        if action == "flush" {
            assert_eq!(local["result"]["imported"], 2);
        }
    }
    assert_eq!(
        probe
            .post(destination)
            .json(
                &json!({"action":"check","timestamp":now,"requestId":"c".repeat(32),"token":MARKER})
            )
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        *history.lock().unwrap(),
        [
            "post:check",
            "get:check",
            "post:flush",
            "get:flush",
            "post:check"
        ]
    );
    server.abort();
    let _ = server.await;
    for (_, _, task) in listeners {
        task.abort();
        let _ = task.await;
    }
    Ok(())
}
