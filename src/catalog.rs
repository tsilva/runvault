//! Read-only access to the private objects used by GradLab playback.
use crate::{
    login::Login,
    policy::Policy,
    r2::{self, Bucket, Role, Signing, Store},
    server::{Broker, Reply, Req, body, deny, header_one},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
#[cfg(test)]
use http_body_util::Full;
use hyper::{Method, Response, header};
use time::OffsetDateTime;
use tokio::sync::Semaphore;

pub(crate) const AUTHORITY: &str = "127.0.0.1:19401";

pub struct Catalog {
    upstream: String,
    store: Store,
    slots: Semaphore,
}

fn digest(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn document(value: &str) -> bool {
    value.strip_suffix(".json").is_some_and(|id| digest(id, 64))
}

fn object(path: &str) -> bool {
    let segments: Vec<_> = path.split('/').collect();
    match segments.as_slice() {
        [
            "",
            "control-private",
            "goal-catalog",
            "v2",
            "goals",
            goal,
            "current.json",
        ] => digest(goal, 64),
        [
            "",
            "control-private",
            "goal-catalog",
            "v2",
            "goals",
            goal,
            "generations" | "pages",
            name,
        ] => digest(goal, 64) && document(name),
        ["", "control-private", "runs", run, "manifest.json"] => r2::run(run),
        [
            "",
            "control-private",
            "runs",
            run,
            "monitoring",
            checkpoint,
            evaluation,
            "state.json",
        ] => r2::run(run) && digest(checkpoint, 64) && digest(evaluation, 64),
        [
            "",
            "control-private",
            "recipes",
            "v2",
            "sha256",
            shard,
            name,
        ] => digest(shard, 2) && document(name),
        _ => false,
    }
}

impl Catalog {
    pub(crate) fn new(
        policy: &Policy,
        login: &Login,
        account: &str,
        bucket: &Bucket,
    ) -> Result<Self> {
        ensure!(r2::account(account));
        Ok(Self {
            upstream: format!("{account}.r2.cloudflarestorage.com"),
            store: Store::new(
                Role::Control,
                bucket.clone(),
                login,
                policy.issuer_uid,
                policy.reference()?,
            )?,
            slots: Semaphore::new(4),
        })
    }

    pub(crate) async fn read(&self, broker: &Broker, req: Req, token: &str) -> Result<Reply> {
        let session = broker.auth(token)?;
        let uri = req.uri();
        let head = req.method() == Method::HEAD;
        ensure!(head || req.method() == Method::GET);
        ensure!(
            uri.scheme_str() == Some("http")
                && uri
                    .authority()
                    .is_some_and(|authority| authority.as_str() == AUTHORITY)
                && header_one(&req, header::HOST)? == AUTHORITY
                && object(uri.path())
        );
        let query = uri.query().unwrap_or_default();
        ensure!(
            query.is_empty()
                || query
                    == if head {
                        "x-id=HeadObject"
                    } else {
                        "x-id=GetObject"
                    }
        );
        r2::target(
            req.method(),
            uri.path(),
            query,
            req.headers(),
            &self.store.bucket.name,
        )?;
        let method = req.method().clone();
        let path = uri.path().to_owned();
        let query = query.to_owned();
        let url = format!(
            "https://{}{}",
            self.upstream,
            uri.path_and_query().context("missing object")?
        );
        ensure!(body(req).await?.is_empty());
        let _slot = self.slots.acquire().await?;
        let Ok((access, secret)) = self.store.pair().await else {
            eprintln!("event=gradlab_catalog_source_failed");
            return Ok(deny(502));
        };
        let signed = Signing {
            host: &self.upstream,
            access: &access,
            secret: &secret,
            now: OffsetDateTime::now_utc(),
        }
        .sign(&method, &path, &query, &header::HeaderMap::new(), &[])?;
        let mut request = broker.client.request(method, &url);
        for (name, value) in signed {
            request = request.header(name, value);
        }
        let request = request.build()?;
        ensure!(request.url().as_str() == url && broker.auth(token)? == session);
        let Ok(upstream) = broker.client.execute(request).await else {
            return Ok(deny(502));
        };
        let status = upstream.status();
        eprintln!(
            "event=gradlab_catalog method={} status={}",
            if head { "HEAD" } else { "GET" },
            status.as_u16()
        );
        if status != 200 {
            return Ok(deny(
                if status.is_client_error() || status.is_server_error() {
                    status.as_u16()
                } else {
                    502
                },
            ));
        }
        let mut response = Response::builder().status(status);
        for name in [
            header::ETAG,
            header::LAST_MODIFIED,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
        ] {
            if let Some(value) = upstream.headers().get(&name) {
                response = response.header(name, value);
            }
        }
        let data = if head {
            Bytes::new()
        } else {
            Bytes::from(limited(upstream, 8 * 1024 * 1024).await?)
        };
        Ok(response.body(crate::server::full(data))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scoped_client_reads_synthetic_manifest_through_the_proxy() {
        use crate::{
            server::{Upstream, serve},
            sessions::Sessions,
            tls::Trust,
        };
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use sha2::{Digest, Sha256};
        use std::{
            convert::Infallible,
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
            sync::{Arc, Mutex},
            time::Duration,
        };
        use tokio::net::TcpListener;
        use uuid::Uuid;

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
        let access = "a".repeat(32);
        let fake = dir.join("infisical-fixture");
        let script = format!(
            "#!/bin/sh\ncase \"$3\" in\nGRADLAB_CONTROL_R2_ACCESS_KEY_ID) echo {access} ;;\nGRADLAB_CONTROL_R2_SECRET_ACCESS_KEY) echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;\n*) exit 1 ;;\nesac\n"
        );
        fs::write(&fake, &script).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let login = Login {
            executable: fake,
            home: dir.clone(),
            sha256: format!("{:x}", Sha256::digest(script)),
            profile: None,
        };
        let project = Uuid::new_v4();
        let reference =
            |key| json!({"project":project,"environment":"prod","folder":"/","key":key});
        let socket = dir.join("issuer.sock");
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_address = reserved.local_addr().unwrap();
        drop(reserved);
        let policy: Policy = serde_json::from_value(json!({
            "project":project,"bundle":"playback-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"catalog-fixture","issuer_uid":unsafe {libc::geteuid()},"proxy":proxy_address,"max_seconds":900,
            "source":reference("GRADLAB_CONTROL_R2_ACCESS_KEY_ID"),"route":{
                "kind":"gradlab-catalog","account_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "bucket":{"name":"control-private","key_prefix":"","parent_access_key_id":access,
                    "access":reference("GRADLAB_CONTROL_R2_ACCESS_KEY_ID"),"secret":reference("GRADLAB_CONTROL_R2_SECRET_ACCESS_KEY")}}
        })).unwrap();
        policy.validate().unwrap();
        let crate::policy::Route::GradlabCatalog { account_id, bucket } = &policy.route else {
            panic!("route")
        };
        let catalog = Catalog::new(&policy, &login, account_id, bucket).unwrap();
        let tls = Trust::new(vec![catalog.upstream.clone()], None).unwrap();
        let acceptor = tls.acceptor(&catalog.upstream).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(stream).await.unwrap();
            http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |request: Req| {
                        let expected = format!("Credential={access}/");
                        async move {
                            assert_eq!(request.method(), Method::GET);
                            assert!(request.uri().path().ends_with("/manifest.json"));
                            assert!(
                                request.headers()[header::AUTHORIZATION]
                                    .to_str()
                                    .unwrap()
                                    .contains(&expected)
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                b"{\"fixture\":true}",
                            ))))
                        }
                    }),
                )
                .await
                .unwrap();
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(&catalog.upstream, upstream_address)
            .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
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
        let broker = Arc::new(Broker {
            policy,
            source: Upstream::Catalog(catalog),
            client,
            transport: None,
            sessions: Mutex::new(sessions),
            scheduling: None,
            trust: Trust::new(vec![crate::server::HOST.into()], None).unwrap(),
        });
        let issuer = socket.clone();
        let server = tokio::spawn(async move { serve(broker, &issuer).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if server.is_finished() {
            server.await.unwrap().unwrap();
            panic!("fixture broker exited before serving requests");
        }
        let url =
            "http://127.0.0.1:19401/control-private/runs/gradlab-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let workload = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::http(format!("http://{proxy_address}"))
                    .unwrap()
                    .basic_auth("x-agent-vault", capability),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert_eq!(
            workload
                .get(format!("{url}/writer-lease.json"))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            workload
                .put(format!("{url}/manifest.json"))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        if let Some(python) = std::env::var_os("GRADLAB_FIXTURE_PYTHON") {
            let result = tokio::process::Command::new(python).args(["-I", "-B", "-c", r#"
import sys, boto3
from botocore import UNSIGNED
from botocore.config import Config
proxy = f'http://x-agent-vault:{sys.stdin.readline().strip()}@{sys.argv[1]}'
client = boto3.client('s3', endpoint_url='http://127.0.0.1:19401', region_name='auto',
    config=Config(signature_version=UNSIGNED, s3={'addressing_style':'path'}, proxies={'http':proxy}))
assert client.get_object(Bucket='control-private',Key='runs/gradlab-'+'a'*32+'/manifest.json')['Body'].read() == b'{"fixture":true}'
"#]).arg(proxy_address.to_string()).stdin(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
            use tokio::io::AsyncWriteExt;
            let mut result = result;
            result
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{capability}\n").as_bytes())
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(15), result.wait())
                    .await
                    .unwrap()
                    .unwrap()
                    .success()
            );
        } else {
            assert_eq!(
                workload
                    .get(format!("{url}/manifest.json"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap(),
                "{\"fixture\":true}"
            );
        }
        server.abort();
        upstream.abort();
    }

    #[test]
    fn playback_scope_excludes_worker_leases_and_bucket_inventory() {
        let hash = "a".repeat(64);
        let run = format!("gradlab-{}", "b".repeat(32));
        assert!(object(&format!(
            "/control-private/goal-catalog/v2/goals/{hash}/pages/{hash}.json"
        )));
        assert!(object(&format!(
            "/control-private/runs/{run}/monitoring/{hash}/{hash}/state.json"
        )));
        assert!(object(&format!(
            "/control-private/runs/{run}/manifest.json"
        )));
        for path in [
            "/control-private".into(),
            format!("/control-private/runs/{run}/writer-lease.json"),
            format!("/eval-private/runs/{run}/manifest.json"),
            format!("/control-private/runs/{run}/../manifest.json"),
            format!("/control-private/runs/{run}/%6danifest.json"),
        ] {
            assert!(!object(&path), "{path}");
        }
    }
}
