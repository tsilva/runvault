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
use serde_json::json;
use std::{
    convert::Infallible,
    os::unix::fs::DirBuilderExt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use uuid::Uuid;

const STORAGE: &str = "us.aws.cdn.hf.co";
const HOST: &str = "huggingface.co";
const SOURCE_TOKEN: &str = "hf_synthetic_repository_token";
const REVISION: &str = "0123456789012345678901234567890123456789";
const FILE: &str = "{\"fixture\":true}";

struct FakeSource;
impl SecretSource for FakeSource {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(SOURCE_TOKEN.to_owned())) })
    }
}

async fn provider(request: Request<Incoming>, write_identity: bool) -> Response<Full<Bytes>> {
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        format!("Bearer {SOURCE_TOKEN}")
    );
    let response = Response::builder();
    let path = request.uri().path().to_owned();
    let digest = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(FILE.as_bytes())
    );
    let (response, body) = match path.as_str() {
        p if p == format!("/api/datasets/fixture/demo/revision/{REVISION}") => (
            response, json!({"id":"fixture/demo","sha":REVISION,"siblings":[
                {"rfilename":"archive.tar.zst","size":FILE.len(),"lfs":{"sha256":digest,"size":FILE.len()}}
            ]}).to_string()),
        p if p == format!("/datasets/fixture/demo/resolve/{REVISION}/untrusted") => (
            response.status(302).header("x-repo-commit",REVISION).header("x-linked-size",FILE.len())
                .header("x-linked-etag",digest)
                .header(header::LOCATION, format!("https://{STORAGE}.invalid/xet-bridge-us/{}/{}?Signature=fake&Key-Pair-Id=fixture&Policy=signed","1".repeat(24),"2".repeat(64))),
            String::new()),
        p if p == format!("/datasets/fixture/demo/resolve/{REVISION}/wrong-revision") => (
            response.status(302).header("x-repo-commit","f".repeat(40)).header("x-linked-size",FILE.len())
                .header("x-linked-etag",digest)
                .header(header::LOCATION, format!("https://{STORAGE}/xet-bridge-us/{}/{}?Signature=fake&Key-Pair-Id=fixture&Policy=signed","1".repeat(24),"2".repeat(64))),
            String::new()),
        p if p == format!("/datasets/fixture/demo/resolve/{REVISION}/archive.tar.zst") => (
            response.status(302).header("x-repo-commit",REVISION).header("x-linked-size",FILE.len())
                .header("x-linked-etag",digest)
                .header(header::LOCATION, format!("https://{STORAGE}/xet-bridge-us/{}/{}?Signature=fake&Key-Pair-Id=fixture&Policy=signed","1".repeat(24),"2".repeat(64))),
            String::new()),
        "/api/whoami-v2" => (response.header(header::CONTENT_TYPE, "application/json"), json!({
            "name":"fixture","auth":{"accessToken":{"displayName":"fixture-token","role":"fineGrained",
            "fineGrained":{"global":[],"scoped":[{"entity":{"name":"fixture","type":"user"},
            "permissions":if write_identity {json!(["repo.content.read","repo.access.read","repo.contribute.write","repo.write"])} else {json!(["repo.content.read"])}}]}}}
        }).to_string()),
        "/api/models/fixture/demo" => (response.header(header::CONTENT_TYPE, "application/json"), json!({
            "id":"fixture/demo","sha":REVISION
        }).to_string()),
        "/fixture/demo/resolve/main/config.json" => (
            response.status(307).header(header::LOCATION, format!("/fixture/demo/resolve/{REVISION}/config.json")),
            String::new(),
        ),
        "/fixture/demo/foreign" => (
            response.status(307).header(header::LOCATION, "https://cdn.example.invalid/model"),
            String::new(),
        ),
        "/fixture/demo/reflection" => (response, format!("must not expose {SOURCE_TOKEN}")),
        "/api/repos/create" => {
            assert!(write_identity);
            assert_eq!(request.method(), Method::POST);
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(data["name"], "demo");
            (response.header(header::CONTENT_TYPE, "application/json"),
                json!({"url":"https://huggingface.co/fixture/demo"}).to_string())
        }
        "/api/models/fixture/demo/preupload/main" => {
            assert!(write_identity);
            (response.header(header::CONTENT_TYPE, "application/json"),
                json!({"files":[{"path":"fixture.txt","uploadMode":"regular","shouldIgnore":false}]}).to_string())
        }
        "/api/models/fixture/demo/commit/main" => {
            assert!(write_identity);
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.headers()[header::CONTENT_TYPE], "application/x-ndjson");
            let body = request.into_body().collect().await.unwrap().to_bytes();
            assert!(std::str::from_utf8(&body).unwrap().contains("fixture.txt"));
            (response.header(header::CONTENT_TYPE, "application/json"),
                json!({"commitUrl":"https://huggingface.co/fixture/demo/commit/fixture","commitOid":"fixture"}).to_string())
        }
        path if path == format!("/fixture/demo/resolve/{REVISION}/config.json") => {
            let response = response.header("x-repo-commit", REVISION).header(header::ETAG,"fixtureetag");
            if request.method() == Method::HEAD {
                (response.header(header::CONTENT_LENGTH, FILE.len()), String::new())
            } else if request.headers().get(header::RANGE).is_some_and(|value| value == "bytes=0-2") {
                (response.status(206).header(header::CONTENT_RANGE,format!("bytes 0-2/{}",FILE.len())), FILE[..3].into())
            } else {
                (response, FILE.into())
            }
        }
        _ => (response.status(404),String::new())
    };
    response.body(Full::new(Bytes::from(body))).unwrap()
}

#[tokio::test]
async fn reads_only_from_hugging_face_and_keeps_the_source_token_private() -> Result<()> {
    verify(false, false).await
}

#[tokio::test]
async fn writes_to_hugging_face_with_the_exact_existing_permissions() -> Result<()> {
    verify(true, false).await
}

#[tokio::test]
async fn pinned_download_never_sends_hub_auth_to_storage() -> Result<()> {
    verify(false, true).await
}

async fn verify(write: bool, pinned: bool) -> Result<()> {
    let mode = if write { "write" } else { "read" };
    let marker = format!("huggingface_{mode}_proxy_placeholder");
    let dir = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-hfr-{}",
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
    let upstream_tls = Trust::new(vec![HOST.into(), STORAGE.into()], None)?;
    let storage_tls = upstream_tls.acceptor(STORAGE)?;
    let storage_listener = TcpListener::bind("127.0.0.1:0").await?;
    let storage_addr = storage_listener.local_addr()?;
    let storage = tokio::spawn(async move {
        while let Ok((conn, _)) = storage_listener.accept().await {
            let stream = storage_tls.accept(conn).await.unwrap();
            let _ = http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|r: Request<Incoming>| async move {
                        assert_eq!(r.method(), Method::GET);
                        assert!(!r.headers().contains_key(header::AUTHORIZATION));
                        assert!(!r.headers().contains_key(header::COOKIE));
                        assert!(r.uri().query().unwrap().contains("Signature=fake"));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            FILE.as_bytes(),
                        ))))
                    }),
                )
                .await;
        }
    });
    let acceptor = upstream_tls.acceptor(HOST)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider_addr = listener.local_addr()?;
    let identity = Arc::new(AtomicBool::new(write));
    let upstream_identity = identity.clone();
    let upstream = tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let identity = upstream_identity.clone();
            tokio::spawn(async move {
                let stream = acceptor.accept(connection).await.unwrap();
                let _ =
                    http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|request| {
                                let write_identity = identity.load(Ordering::SeqCst);
                                async move {
                                    Ok::<_, Infallible>(provider(request, write_identity).await)
                                }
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
    let mut policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"hub-read-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":28800,
        "source":{"project":project,"environment":"dev","folder":"/","key":"HF_TOKEN"},
        "route":{"kind":format!("hugging-face-{mode}"),"owner":"fixture","token_name":"fixture-token","placeholder":marker}
    }))?;
    if let runvault::policy::Route::HuggingFaceRead {
        pinned_downloads, ..
    } = &mut policy.route
    {
        *pinned_downloads = pinned;
    }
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
        .resolve(STORAGE, storage_addr)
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
    let socket = issuer.clone();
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
    if pinned {
        let path =
            format!("https://{HOST}/datasets/fixture/demo/resolve/{REVISION}/archive.tar.zst");
        let blob = downstream.get(&path).bearer_auth(&marker).send().await?;
        assert_eq!(blob.status(), 200);
        assert!(blob.headers().get(header::LOCATION).is_none());
        assert_eq!(blob.text().await?, FILE);
        for bad in [
            path.replace("archive.tar.zst", "untrusted"),
            path.replace("archive.tar.zst", "wrong-revision"),
            path.replace(REVISION, "main"),
            path.replace("fixture", "other"),
            format!("{path}?other=1"),
        ] {
            assert_eq!(
                downstream
                    .get(bad)
                    .bearer_auth(&marker)
                    .send()
                    .await?
                    .status(),
                403
            );
        }
        assert_eq!(
            downstream
                .post(&path)
                .bearer_auth(&marker)
                .send()
                .await?
                .status(),
            403
        );
        if let Some(script) = std::env::var_os("RUNVAULT_HF_DOWNLOAD_CLIENT") {
            let mut child = tokio::process::Command::new("python3")
                .args([
                    "-I",
                    "-B",
                    "-c",
                    r#"
import os,runpy,sys
os.environ["HTTPS_PROXY"]="http://x-agent-vault:"+sys.stdin.readline().strip()+"@"+sys.argv[1]
sys.argv=sys.argv[2:]
runpy.run_path(sys.argv[0],run_name="__main__")
"#,
                ])
                .arg(address.to_string())
                .arg(script)
                .args([
                    "download",
                    "fixture/demo",
                    "archive.tar.zst",
                    "--repo-type",
                    "dataset",
                    "--revision",
                    REVISION,
                ])
                .current_dir(&dir)
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
                .env("HF_DOWNLOAD_OWNER", "fixture")
                .env("HF_TOKEN", &marker)
                .env("SSL_CERT_FILE", &ca)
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
                tokio::time::timeout(Duration::from_secs(20), child.wait())
                    .await??
                    .success()
            );
            let name = format!(
                "{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(FILE.as_bytes())
            );
            assert_eq!(std::fs::read_to_string(dir.join(name))?, FILE);
        }
        server.abort();
        upstream.abort();
        storage.abort();
        return Ok(());
    }
    let range = downstream
        .get(format!(
            "https://{HOST}/fixture/demo/resolve/{REVISION}/config.json"
        ))
        .bearer_auth(&marker)
        .header(header::RANGE, "bytes=0-2")
        .send()
        .await?;
    assert_eq!(range.status(), 206);
    assert_eq!(range.text().await?, &FILE[..3]);
    for (method, path, auth) in [
        (
            "TRACE".parse()?,
            "/api/models/fixture/demo",
            marker.as_str(),
        ),
        (
            Method::GET,
            "/api/models/fixture/demo",
            "unexpected_credential",
        ),
        (Method::GET, "/fixture/demo/foreign", marker.as_str()),
    ] {
        assert!(
            downstream
                .request(method, format!("https://{HOST}{path}"))
                .bearer_auth(auth)
                .send()
                .await?
                .status()
                .is_client_error()
        );
    }
    let attempted_echo = downstream
        .get(format!("https://{HOST}/fixture/demo/reflection"))
        .bearer_auth(&marker)
        .send()
        .await;
    if let Ok(response) = attempted_echo {
        assert!(response.bytes().await.is_err());
    }

    if let (Some(python), Some(imports)) = (
        std::env::var_os("RUNVAULT_HF_PYTHON"),
        std::env::var_os("RUNVAULT_HF_IMPORTS"),
    ) {
        let mut child = tokio::process::Command::new(python)
            .args(["-I","-B","-c", r#"
import os, ssl, sys
from pathlib import Path
sys.path.extend(os.environ["RUNVAULT_HF_IMPORTS"].split(os.pathsep))
import httpx2
from huggingface_hub import HfApi, hf_hub_download, set_client_factory
proxy = f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}'
set_client_factory(lambda: httpx2.Client(proxy=proxy,verify=ssl.create_default_context(cafile=sys.argv[2]),
                                        trust_env=False,follow_redirects=False))
mode = sys.argv[4]
marker = f'huggingface_{mode}_proxy_placeholder'
api = HfApi(endpoint='https://huggingface.co', token=marker)
assert api.whoami(cache=False)['name'] == 'fixture'
assert api.model_info('fixture/demo').id == 'fixture/demo'
name = hf_hub_download(repo_id='fixture/demo', filename='config.json', token=marker, cache_dir=sys.argv[3])
assert Path(name).read_text() == '{"fixture":true}'
if mode == 'write':
    api.create_repo('fixture/demo', exist_ok=True)
    assert api.upload_file(path_or_fileobj=b'synthetic text only',path_in_repo='fixture.txt',repo_id='fixture/demo').oid=='fixture'
"#]).arg(address.to_string()).arg(&ca).arg(dir.join("cache")).arg(mode)
            .env("RUNVAULT_HF_IMPORTS", imports)
            .env("HF_HUB_DISABLE_XET","1").env("HF_HUB_DISABLE_TELEMETRY","1")
            .stdin(std::process::Stdio::piped()).kill_on_drop(true).spawn()?;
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
    // Both the read profile and a write profile with a mismatched source deny the same mutation.
    identity.store(false, Ordering::SeqCst);
    let response = downstream
        .post(format!("https://{HOST}/api/repos/create"))
        .bearer_auth(&marker)
        .json(&json!({"name":"demo"}))
        .send()
        .await?;
    assert_eq!(response.status(), 403);
    storage.abort();
    server.abort();
    upstream.abort();
    Ok(())
}
