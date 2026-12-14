use anyhow::{Context, Result, ensure};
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
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;
use uuid::Uuid;

const HOST: &str = "ep-audit-fixture-pooler.aws.neon.tech";
const HEADER: &str = "neon-connection-string";
const DATABASE: &str = "fixture_db";
const MIGRATION: &[u8] = b"-- synthetic migration ledger fixture\n";

struct FixtureSource(String);
impl SecretSource for FixtureSource {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(self.0.clone())) })
    }
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn provider(
    request: Request<Incoming>,
    dsn: &str,
    role: &str,
    digest: &str,
) -> Response<Full<Bytes>> {
    let (meta, data) = request.into_parts();
    assert_eq!(meta.method, "POST");
    assert_eq!(meta.uri.path(), "/sql");
    assert!(meta.uri.query().is_none());
    assert_eq!(meta.headers[HEADER], dsn);
    assert!(!meta.headers.contains_key(header::AUTHORIZATION));
    let raw = data.collect().await.unwrap().to_bytes();
    let query: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(query["query"].as_str().unwrap())),
        digest
    );
    assert_eq!(query["params"], json!([]));
    let receipt = json!({"rows":[{"role":role,"db":DATABASE,"read_only":"on",
        "application_access":false,"ledger_write":false,"privileged_role":false,"role_membership":false,
        "database_create":false,"schema_create":false,"callable_security_definer":false,
        "ledger":[["1234",format!("{:x}",Sha256::digest(MIGRATION))]]}]});
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(receipt.to_string())))
        .unwrap()
}

async fn actual_auditor(
    root: &Path,
    python: &Path,
    role: &str,
    placeholder: &str,
    digest: &str,
    ledger: &str,
) -> Result<()> {
    let scratch = std::env::temp_dir().canonicalize()?.join(format!(
        "rv-neon-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
    let _scratch = Scratch(scratch.clone());
    let scripts = scratch.join("scripts");
    let ledger = scratch.join(ledger);
    std::fs::create_dir(&scripts)?;
    std::fs::create_dir_all(ledger.join("meta"))?;
    std::fs::write(
        ledger.join("meta/_journal.json"),
        br#"{"entries":[{"tag":"0000_fixture","when":1234}]}"#,
    )?;
    std::fs::write(ledger.join("0000_fixture.sql"), MIGRATION)?;

    let dsn = format!("postgresql://{role}:synthetic@{HOST}/{DATABASE}?sslmode=require");
    let tls = Trust::new(vec![HOST.into()], None)?;
    let acceptor = tls.acceptor(HOST)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider_client = reqwest::Client::builder()
        .no_proxy()
        .resolve(HOST, listener.local_addr()?)
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes())?)
        .timeout(Duration::from_secs(8))
        .build()?;
    let info = Arc::new((dsn.clone(), role.to_owned(), digest.to_owned()));
    let fixture = tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let info = info.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(conn).await {
                    let _ = http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|request| {
                                let info = info.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        provider(request, &info.0, &info.1, &info.2).await,
                                    )
                                }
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
    let mut policy_record = json!({
        "project":project,"bundle":"neon-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
        "service":"neon-audit-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":address,"max_seconds":600,
        "source":{"project":project,"environment":"prod","folder":"/agents/migration-audit","key":"DATABASE_URL"},
        "route":{"kind":"neon-migration-audit","host":HOST,"database":DATABASE,"auditor":role,
                 "placeholder":placeholder,"query_sha256":digest}
    });
    let policy: Policy = serde_json::from_value(policy_record.clone())?;
    policy.validate()?;
    policy_record["source"]["folder"] = json!("/");
    let unscoped: Policy = serde_json::from_value(policy_record)?;
    ensure!(unscoped.validate().is_err());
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
                client: provider_client,
                trust,
                source: Upstream::Credential(Box::new(FixtureSource(dsn))),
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
    let denied = client
        .post(format!("https://{HOST}/sql"))
        .header(HEADER, placeholder)
        .json(&json!({"query":"SELECT * FROM application_table","params":[]}))
        .send()
        .await?;
    assert_eq!(denied.status(), 403);
    let denied = client
        .get(format!("https://{HOST}/sql"))
        .header(HEADER, placeholder)
        .send()
        .await?;
    assert_eq!(denied.status(), 403);

    let source = std::fs::read_to_string(root.join("scripts/check_migrations.py"))?;
    ensure!(source.matches("127.0.0.1:8283").count() == 1);
    let script = scripts.join("check_migrations.py");
    std::fs::write(
        &script,
        source.replace("127.0.0.1:8283", &address.to_string()),
    )?;
    let child = tokio::process::Command::new(python)
        .args(["-I", "-S", "-B"])
        .arg(script)
        .env_clear()
        .env("HOME", &scratch)
        .current_dir(&scratch)
        .env(
            "HTTPS_PROXY",
            format!("http://x-agent-vault:{token}@{address}"),
        )
        .env("SSL_CERT_FILE", &ca)
        .env("NEON_AUDIT_HOST", HOST)
        .env("NEON_AUDIT_DATABASE", DATABASE)
        .env("NEON_AUDIT_ROLE", role)
        .env("NEON_MIGRATION_AUDIT_DSN", placeholder)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let result = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await??;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let status: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        status,
        json!({"ok":true,"read_only":true,"credential_mode":"public-placeholder","item_count":1})
    );
    server.abort();
    fixture.abort();
    Ok(())
}

#[tokio::test]
async fn neon_route_works_with_the_three_actual_audit_clients() -> Result<()> {
    let Some(root) = std::env::var_os("NEON_AUDIT_FIXTURE_REPOS") else {
        return Ok(());
    };
    let python = std::env::var_os("NEON_AUDIT_FIXTURE_PYTHON")
        .context("set the audit fixture Python path")?;
    let root = PathBuf::from(root);
    for (repository, role, marker, digest, ledger) in [
        (
            "reshoot",
            "reshoot_migration_auditor",
            "reshoot_neon_migration_placeholder",
            "a09bae66f6a62f670068823a6662b95de5d2edfb3e20d1e97f194729cc61107b",
            "drizzle",
        ),
        (
            "paperclean-web",
            "paperclean_migration_auditor",
            "paperclean_neon_migration_placeholder",
            "e138f34572d8639aa3471b9d1fa0b69b431533be504313aa2007a20c566d7cfe",
            "drizzle",
        ),
        (
            "waxon",
            "waxon_migration_auditor",
            "waxon_neon_migration_placeholder",
            "a09bae66f6a62f670068823a6662b95de5d2edfb3e20d1e97f194729cc61107b",
            "drizzle-v2",
        ),
    ] {
        actual_auditor(
            &root.join(repository),
            Path::new(&python),
            role,
            marker,
            digest,
            ledger,
        )
        .await?;
    }
    Ok(())
}
