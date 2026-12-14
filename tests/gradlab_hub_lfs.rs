use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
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
use sha2::{Digest, Sha256};
use std::{
    convert::Infallible,
    os::unix::fs::DirBuilderExt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use uuid::Uuid;

const HUB: &str = "huggingface.co";
const BLOB: &str = "hf-hub-lfs-us-east-1.s3-accelerate.amazonaws.com";
const MARKER: &str = "hf_gradlab_proxy_placeholder";
const SOURCE_TOKEN: &str = "hf_synthetic_gradlab";
const PAYLOAD: &[u8] = b"four data objects!";
const BATCH: &str = "/fixture/demo.git/info/lfs/objects/batch";
const VERIFY: &str = "/fixture/demo.git/info/lfs/objects/verify";
const COMPLETE: &str = "/api/complete-upload";
const PART: usize = PAYLOAD.len() / 2;
const SPACE: &str = "/api/spaces/fixture/dashboard";
const COLLECTION: &str = "/api/collections/fixture/dashboard-111111111111111111111111";
const COLLECTION_SLUG: &str = "fixture/dashboard-111111111111111111111111";
const ITEMS: &str = "/api/collections/fixture/dashboard-111111111111111111111111/items";
const ITEM: &str =
    "/api/collections/fixture/dashboard-111111111111111111111111/items/222222222222222222222222";
const PARENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REVISION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn oid() -> String {
    format!("{:x}", Sha256::digest(PAYLOAD))
}

fn signed(part: usize) -> String {
    format!(
        "https://{BLOB}/repos/ab/cd/{}/{}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={}&partNumber={part}",
        "a".repeat(64),
        oid(),
        "b".repeat(64),
    )
}

struct FakeSource;
impl SecretSource for FakeSource {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(SOURCE_TOKEN.into())) })
    }
}

async fn provider(
    request: Request<Incoming>,
    blob: bool,
    parts: Arc<Mutex<Vec<usize>>>,
) -> Response<Full<Bytes>> {
    let (meta, data) = request.into_parts();
    let data = data.collect().await.unwrap().to_bytes();
    if blob {
        assert_eq!(meta.method, "PUT");
        assert!(!meta.headers.contains_key(header::AUTHORIZATION));
        assert!(!meta.headers.contains_key(header::PROXY_AUTHORIZATION));
        assert!(!meta.headers.contains_key(header::COOKIE));
        let part = usize::from(meta.uri.query().unwrap().ends_with("partNumber=2"));
        assert_eq!(data.as_ref(), &PAYLOAD[part * PART..(part + 1) * PART]);
        parts.lock().unwrap().push(part);
        return Response::builder()
            .header(header::ETAG, format!("\"{}\"", "a".repeat(32)))
            .body(Full::new(Bytes::new()))
            .unwrap();
    }
    assert_eq!(
        meta.headers[header::AUTHORIZATION],
        format!("Bearer {SOURCE_TOKEN}")
    );
    let response = match meta.uri.path() {
        "/api/whoami-v2" => json!({"name":"fixture"}),
        "/api/models/fixture/demo" => json!({"id":"fixture/demo","sha":"old-test-parent"}),
        "/api/models/fixture/demo/preupload/main" => {
            json!({"files":[{"path":"fixture.bin","uploadMode":"lfs","shouldIgnore":false}]})
        }
        BATCH => {
            let request: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(
                request["objects"],
                json!([{"oid":oid(),"size":PAYLOAD.len()}])
            );
            json!({"objects":[{"oid":oid(),"size":PAYLOAD.len(),"actions":{
                "upload":{"href":format!("https://{HUB}{COMPLETE}"),
                          "header":{"chunk_size":PART.to_string(),"1":signed(1),"2":signed(2)}},
                "verify":{"href":format!("https://{HUB}{VERIFY}")}
            }}]})
        }
        COMPLETE => {
            let request: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(request["oid"], oid());
            assert_eq!(request["parts"].as_array().unwrap().len(), 2);
            assert_eq!(parts.lock().unwrap().len(), 2);
            json!({})
        }
        VERIFY => {
            assert_eq!(
                serde_json::from_slice::<Value>(&data).unwrap(),
                json!({"oid":oid(),"size":PAYLOAD.len()})
            );
            json!({})
        }
        "/api/models/fixture/demo/commit/main" => {
            let text = std::str::from_utf8(&data).unwrap();
            assert!(text.contains("fixture.bin") && text.contains(&oid()));
            json!({"commitUrl":"https://huggingface.co/fixture/demo/commit/fixture","commitOid":"fixture"})
        }
        SPACE => json!({"id":"fixture/dashboard","sdk":"static","private":false,"sha":PARENT}),
        "/api/spaces/fixture/dashboard/preupload/main" => {
            assert_eq!(
                serde_json::from_slice::<Value>(&data).unwrap(),
                json!({"files":[{
                    "path":"index.html","sample":STANDARD.encode(PAYLOAD),"size":PAYLOAD.len()
                }]})
            );
            json!({"files":[{"path":"index.html","uploadMode":"regular","shouldIgnore":false}]})
        }
        "/api/spaces/fixture/dashboard/commit/main" => {
            let rows: Vec<Value> = std::str::from_utf8(&data)
                .unwrap()
                .lines()
                .map(|row| serde_json::from_str(row).unwrap())
                .collect();
            assert_eq!(
                rows,
                vec![
                    json!({"key":"header","value":{
                        "summary":"Refresh dashboard","description":"","parentCommit":PARENT
                    }}),
                    json!({"key":"file","value":{
                        "path":"index.html","encoding":"base64","content":STANDARD.encode(PAYLOAD)
                    }})
                ]
            );
            json!({"commitUrl":format!("https://{HUB}/spaces/fixture/dashboard/commit/{REVISION}"),"commitOid":REVISION})
        }
        COLLECTION | ITEMS => {
            if meta.uri.path() == ITEMS {
                assert_eq!(meta.method, "POST");
                assert_eq!(
                    serde_json::from_slice::<Value>(&data).unwrap(),
                    json!({
                        "item":{"id":"fixture/dashboard","type":"space"}
                    })
                );
            }
            json!({"slug":COLLECTION_SLUG,"owner":{"name":"fixture"},"title":"Dashboard","private":false,
                   "position":0,"theme":"green","upvotes":0,"lastUpdated":"2026-12-13T00:00:00.000Z",
                   "items":[{"_id":"222222222222222222222222","id":"fixture/dashboard","type":"space","position":1}]})
        }
        ITEM => {
            assert_eq!(meta.method, "PATCH");
            assert_eq!(
                serde_json::from_slice::<Value>(&data).unwrap(),
                json!({"position":0})
            );
            json!({})
        }
        _ => panic!("unexpected synthetic request"),
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(response.to_string())))
        .unwrap()
}

struct Fixture {
    dir: std::path::PathBuf,
    address: std::net::SocketAddr,
    ca: std::path::PathBuf,
    bearer: String,
    downstream: reqwest::Client,
    other: reqwest::Client,
    parts: Arc<Mutex<Vec<usize>>>,
    server: tokio::task::JoinHandle<Result<()>>,
    listeners: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        self.listeners.iter().for_each(|listener| listener.abort());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    async fn python(&self, script: &str, file: &std::path::Path) -> Result<()> {
        let Some(python) = std::env::var_os("GRADLAB_FIXTURE_PYTHON") else {
            return Ok(());
        };
        let script = format!(
            "{}\n{script}",
            r#"
import ssl,sys,httpx2
from huggingface_hub import HfApi,set_client_factory
proxy = f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}'
set_client_factory(lambda: httpx2.Client(proxy=proxy,verify=ssl.create_default_context(cafile=sys.argv[2]),
                                        trust_env=False,follow_redirects=False))
api = HfApi(endpoint='https://huggingface.co',token='hf_gradlab_proxy_placeholder')
assert api.whoami(cache=False)['name'] == 'fixture'
"#
        );
        let mut child = tokio::process::Command::new(python)
            .args(["-I", "-B", "-c", &script])
            .arg(self.address.to_string())
            .arg(&self.ca)
            .arg(file)
            .env("HOME", &self.dir)
            .env("HF_HUB_DISABLE_XET", "1")
            .env("HF_HUB_DISABLE_TELEMETRY", "1")
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{}\n", self.bearer).as_bytes())
            .await?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(25), child.wait())
                .await??
                .success()
        );
        Ok(())
    }
}

async fn fixture(publication: Value) -> Result<Fixture> {
    let dir = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-lfs-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let tls = Trust::new(vec![HUB.into(), BLOB.into()], None)?;
    let parts = Arc::new(Mutex::new(Vec::new()));
    let mut listeners = Vec::new();
    let mut client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes())?);
    for (host, blob) in [(HUB, false), (BLOB, true)] {
        let acceptor = tls.acceptor(host)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        client = client.resolve(host, listener.local_addr()?);
        let parts = parts.clone();
        listeners.push(tokio::spawn(async move {
            while let Ok((connection, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let parts = parts.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(connection).await {
                        let service = service_fn(|request| {
                            let parts = parts.clone();
                            async move { Ok::<_, Infallible>(provider(request, blob, parts).await) }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                });
            }
        }));
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let project = Uuid::new_v4();
    let policy: Policy = serde_json::from_value(json!({
        "project":project,"bundle":"gradlab-lfs-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":1800,
        "source":{"project":project,"environment":"dev","folder":"/","key":"HF_TOKEN"},
        "route":{"kind":"gradlab-hub","owner":"fixture","placeholder":MARKER,
                 "publication":publication}
    }))?;
    policy.validate()?;
    let trust = Trust::new(
        vec![runvault::server::HOST.into(), HUB.into(), BLOB.into()],
        None,
    )?;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &trust.pem)?;
    let mut sessions = Sessions::default();
    let mint = || {
        serde_json::from_value(json!({"projectId":project,"accessBundle":policy.bundle,"ttl":"5m"}))
    };
    let lease = sessions.mint(&policy, mint()?)?;
    let other = sessions.mint(&policy, mint()?)?;
    let bearer = lease["session"]["token"].as_str().unwrap();
    let client_for = |token| {
        reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::all(format!("http://{address}"))?
                    .basic_auth("x-agent-vault", token),
            )
            .timeout(Duration::from_secs(8))
            .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes())?)
            .build()
    };
    let downstream = client_for(bearer)?;
    let other = client_for(other["session"]["token"].as_str().unwrap())?;
    let issuer = dir.join("issuer.sock");
    let socket = issuer.clone();
    let upstream_client = client.build()?;
    let server = tokio::spawn(async move {
        serve(
            Arc::new(Broker {
                policy,
                client: upstream_client,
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
    Ok(Fixture {
        dir,
        address,
        ca,
        bearer: bearer.into(),
        downstream,
        other,
        parts,
        server,
        listeners,
    })
}

#[tokio::test]
async fn staged_gradlab_sdk_can_use_only_the_hub_issued_lfs_uploads() -> Result<()> {
    let fixture = fixture(json!({"repo_type":"model","repository":"demo",
        "objects":[{"oid":oid(),"size":PAYLOAD.len()}]}))
    .await?;
    let Fixture {
        dir,
        downstream,
        other,
        parts,
        ..
    } = &fixture;
    assert_eq!(
        downstream
            .put(signed(1))
            .body(PAYLOAD[..PART].to_vec())
            .send()
            .await?
            .status(),
        403
    );
    let invalid = downstream
        .post(format!("https://{HUB}{BATCH}"))
        .bearer_auth(MARKER)
        .json(
            &json!({"operation":"upload","objects":[{"oid":"e".repeat(64),"size":PAYLOAD.len()}]}),
        )
        .send()
        .await?;
    assert_eq!(invalid.status(), 403);
    let denied = downstream
        .get(format!("https://{HUB}/api/models/fixture/unreviewed"))
        .bearer_auth(MARKER)
        .send()
        .await?;
    assert_eq!(denied.status(), 403);
    let services: Value = downstream
        .get(format!(
            "https://{}/api/v1/agent-vault/session/services",
            runvault::server::HOST
        ))
        .send()
        .await?
        .json()
        .await?;
    assert!(
        services["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| {
                entry["hosts"] == json!([BLOB]) && entry["allowedMethods"] == json!(["PUT"])
            })
    );

    if std::env::var_os("GRADLAB_FIXTURE_PYTHON").is_some() {
        let file = dir.join("fixture.bin");
        std::fs::write(&file, PAYLOAD)?;
        fixture.python(r#"
assert api.model_info('fixture/demo').id == 'fixture/demo'
assert api.upload_file(path_or_fileobj=sys.argv[3],path_in_repo='fixture.bin',repo_id='fixture/demo').oid=='fixture'
"#, &file).await?;
        assert_eq!(parts.lock().unwrap().len(), 2);
        assert_eq!(
            other
                .put(signed(1))
                .body(PAYLOAD[..PART].to_vec())
                .send()
                .await?
                .status(),
            403
        );
        assert_eq!(
            downstream
                .put(signed(1))
                .bearer_auth(MARKER)
                .body(PAYLOAD[..PART].to_vec())
                .send()
                .await?
                .status(),
            403
        );
    }
    Ok(())
}

#[tokio::test]
async fn gradlab_space_accepts_exact_dashboard_and_collection_item() -> Result<()> {
    let fixture = fixture(json!({"repo_type":"space","repository":"dashboard",
    "collection":COLLECTION_SLUG,"collection_change":{"first":true},
    "regular_files":{"expected_parent":PARENT,"summary":"Refresh dashboard","files":{
        "index.html":{"size":PAYLOAD.len(),"sha256":oid(),"sample_sha256":oid()}
    }}}))
    .await?;
    let client = &fixture.downstream;
    let url = |path: &str| format!("https://{HUB}{path}");
    let view = client
        .get(url(COLLECTION))
        .bearer_auth(MARKER)
        .send()
        .await?;
    assert_eq!(view.status(), 200);
    let try_patch = |client: &reqwest::Client, path, body| {
        client
            .patch(url(path))
            .bearer_auth(MARKER)
            .json(&body)
            .send()
    };
    for (client, path, body) in [
        (&fixture.other, ITEM, json!({"position":0})),
        (client, ITEM, json!({"position":1})),
        (client, ITEM, json!({"position":0,"note":"unreviewed"})),
        (
            client,
            "/api/collections/fixture/dashboard-111111111111111111111111/items/333333333333333333333333",
            json!({"position":0}),
        ),
    ] {
        assert_eq!(try_patch(client, path, body).await?.status(), 403);
    }
    assert_eq!(
        try_patch(client, ITEM, json!({"position":0}))
            .await?
            .status(),
        200
    );
    let remove = client.delete(url(ITEM)).bearer_auth(MARKER).send().await?;
    assert_eq!(remove.status(), 403);
    let append = client
        .post(url(ITEMS))
        .bearer_auth(MARKER)
        .json(&json!({"item":{"type":"space","id":"fixture/other"}}))
        .send()
        .await?;
    assert_eq!(append.status(), 403);
    let bad_preupload = client
        .post(url(&format!("{SPACE}/preupload/main")))
        .bearer_auth(MARKER)
        .json(&json!({"files":[{"path":"index.html","sample":"Yg==","size":PAYLOAD.len()}]}))
        .send()
        .await?;
    assert_eq!(bad_preupload.status(), 403);
    for (parent, content) in [
        ("unreviewed", STANDARD.encode(PAYLOAD)),
        (PARENT, "Yg==".into()),
    ] {
        let header = json!({"key":"header","value":{
            "summary":"Refresh dashboard","description":"","parentCommit":parent
        }});
        let file = json!({"key":"file","value":{"path":"index.html","encoding":"base64","content":content}});
        let response = client
            .post(url(&format!("{SPACE}/commit/main")))
            .bearer_auth(MARKER)
            .header(header::CONTENT_TYPE, "application/x-ndjson")
            .body(format!("{header}\n{file}\n"))
            .send()
            .await?;
        assert_eq!(response.status(), 403);
    }
    let file = fixture.dir.join("index.html");
    std::fs::write(&file, PAYLOAD)?;
    fixture.python(r#"
from huggingface_hub import CommitOperationAdd
assert api.space_info('fixture/dashboard').id == 'fixture/dashboard'
assert api.create_commit('fixture/dashboard',repo_type='space',revision='main',
    parent_commit='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',commit_message='Refresh dashboard',
    operations=[CommitOperationAdd(path_in_repo='index.html',path_or_fileobj=sys.argv[3])]).oid == 'b' * 40
collection = api.add_collection_item('fixture/dashboard-111111111111111111111111','fixture/dashboard','space')
assert collection.items[0].item_id == 'fixture/dashboard'
api.update_collection_item(collection.slug, collection.items[0].item_object_id, position=0)
"#,&file).await?;
    Ok(())
}
