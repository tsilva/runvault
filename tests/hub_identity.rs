use anyhow::Result;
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
use std::{
    convert::Infallible,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpListener;
use uuid::Uuid;

const HOST: &str = "huggingface.co";
const IDENTITY: &str = "https://huggingface.co/api/whoami-v2";
const PLACEHOLDER: &str = "hf_identity_placeholder";
const TOKEN: &str = "hf_synthetic_identity_fixture";

struct Fixture;

impl SecretSource for Fixture {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(TOKEN.to_owned())) })
    }
}

#[tokio::test]
async fn identity_route_only_returns_the_expected_account() -> Result<()> {
    let scratch = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-hf-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(scratch.clone());

    let tls = Trust::new(vec![HOST.into()], None)?;
    let acceptor = tls.acceptor(HOST)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_address = listener.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream_calls = calls.clone();
    let upstream = tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let calls = upstream_calls.clone();
            tokio::spawn(async move {
                let stream = acceptor.accept(connection).await.unwrap();
                let service = service_fn(|request: Request<Incoming>| {
                    let calls = calls.clone();
                    async move {
                        assert_eq!(request.method(), Method::GET);
                        assert_eq!(request.uri().path_and_query().unwrap(), "/api/whoami-v2");
                        assert_eq!(
                            request.headers()[header::AUTHORIZATION],
                            format!("Bearer {TOKEN}")
                        );
                        assert!(!request.headers().contains_key(header::COOKIE));
                        assert!(
                            request
                                .into_body()
                                .collect()
                                .await
                                .unwrap()
                                .to_bytes()
                                .is_empty()
                        );
                        let name = match calls.fetch_add(1, Ordering::SeqCst) {
                            0 => "tsilva",
                            _ => "wrong-fixture-account",
                        };
                        let data = json!({"name":name,"email":"withheld@example.test","auth":{"type":"access_token"}});
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(data.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reserved.local_addr()?;
    drop(reserved);
    let project = Uuid::new_v4();
    let policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"hub-identity-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"hub-identity-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":1800,
        "source":{"project":project,"environment":"dev","folder":"/","key":"HF_TOKEN"},
        "route":{"kind":"hugging-face-identity","owner":"tsilva","placeholder":PLACEHOLDER}
    }))?;
    policy.validate()?;
    let mut sessions = Sessions::default();
    let lease = sessions.mint(
        &policy,
        serde_json::from_value(json!({
            "projectId":project,"accessBundle":policy.bundle,"ttl":"5m"
        }))?,
    )?;
    let proxy = reqwest::Proxy::all(format!("http://{address}"))?
        .basic_auth("x-agent-vault", lease["session"]["token"].as_str().unwrap());
    let trust = Trust::new(vec![HOST.into()], None)?;
    let downstream = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .timeout(Duration::from_secs(8))
        .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
        .build()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(HOST, upstream_address)
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes())?)
        .build()?;
    let socket = scratch.join("issuer.sock");
    let issuer = socket.clone();
    let broker = Arc::new(Broker {
        policy,
        client,
        source: Upstream::Credential(Box::new(Fixture)),
        sessions: Mutex::new(sessions),
        scheduling: None,
        transport: None,
        trust,
    });
    let server = tokio::spawn(async move { serve(broker, &issuer).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.exists());

    for (method, target, marker) in [
        (Method::HEAD, IDENTITY.to_owned(), PLACEHOLDER),
        (
            Method::POST,
            "https://huggingface.co/api/repos/create".to_owned(),
            PLACEHOLDER,
        ),
        (Method::GET, format!("{IDENTITY}?scope=all"), PLACEHOLDER),
        (Method::GET, IDENTITY.to_owned(), "wrong_marker"),
        (
            Method::GET,
            "https://huggingface.co/api/datasets/tsilva/scummhd-queen".to_owned(),
            PLACEHOLDER,
        ),
    ] {
        assert_eq!(
            downstream
                .request(method, target)
                .bearer_auth(marker)
                .send()
                .await?
                .status(),
            403
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let response: Value = downstream
        .get(IDENTITY)
        .bearer_auth(PLACEHOLDER)
        .header(header::COOKIE, "fixture=ignored")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(response, json!({"name":"tsilva"}));
    assert_eq!(
        downstream
            .get(IDENTITY)
            .bearer_auth(PLACEHOLDER)
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    server.abort();
    upstream.abort();
    Ok(())
}
