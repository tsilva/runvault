use runvault::{
    login::{CliSource, Login},
    policy::{Policy, duration},
    server::{Broker, serve},
    sessions::Sessions,
    tls::Trust,
};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

use sha2::{Digest, Sha256};
fn policy() -> Policy {
    serde_json::from_value(json!({
        "project":Uuid::new_v4(),"bundle":"fixture-read","bundle_id":Uuid::new_v4(),
        "service_id":Uuid::new_v4(),"service":"allocation","issuer_uid":0,
        "max_seconds":300,"proxy":"127.0.0.1:19000",
        "source":{"project":Uuid::new_v4(),"environment":"dev","folder":"/","key":"EXAMPLE"},
        "route":{"kind":"dstack-status","endpoint":"127.0.0.1:19001","project":"main"}
    }))
    .unwrap()
}
#[test]
fn validate_and_revoke() {
    let mut p = policy();
    p.validate().unwrap();
    for ttl in ["0m", "1d", "1m30s", "999m", "9h", "never", "-1m"] {
        assert!(duration(ttl).is_err());
    }
    let mut s = Sessions::default();
    let mint = |ttl: &str, bundle: &str| {
        serde_json::from_value(json!({"projectId":p.project,"ttl":ttl,"accessBundle":bundle}))
            .unwrap()
    };
    assert!(s.mint(&p, mint("6m", &p.bundle)).is_err());
    assert!(s.mint(&p, mint("5m", "other")).is_err());
    let j = s.mint(&p, mint("5m", &p.bundle)).unwrap();
    let token = j["session"]["token"].as_str().unwrap();
    assert!(!serde_json::to_string(&s.list()).unwrap().contains(token));
    assert!(s.lookup("invalid").is_none());
    let id = s.lookup(token).unwrap();
    s.revoke(id).unwrap();
    assert!(s.lookup(token).is_none());
    p.max_seconds = 301;
    assert!(p.validate().is_err());
}
#[test]
fn reject_ambiguous_request_bodies() {
    let p = policy();
    for body in [
        r#"{}"#,
        r#"{"run_name":"x"}"#,
        r#"{"run_name":"gradlab-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","extra":true}"#,
        r#"{"run_name":"bad","run_name":"gradlab-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
    ] {
        assert!(p.route.allocation(body.as_bytes()).is_err())
    }
}
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actual_cli_proxy_and_tls() {
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut p = policy();
    p.issuer_uid = dir.metadata().unwrap().uid();
    p.proxy.set_port(free_port());
    let endpoint = loop {
        let n = free_port();
        if n != p.proxy.port() {
            break n;
        }
    };
    p.route = serde_json::from_value(
        json!({"kind":"dstack-status","endpoint":format!("127.0.0.1:{endpoint}"),"project":"main"}),
    )
    .unwrap();
    p.validate().unwrap();
    let socket = dir.join("issuer");
    let trust = Trust::new(vec!["app.infisical.com".into()], None).unwrap();
    fs::write(dir.join("ca.pem"), &trust.pem).unwrap();
    let mut command = tokio::process::Command::new("python3");
    command
        .arg("-B")
        .arg("tests/contract.py")
        .arg(env!("CARGO_BIN_EXE_runvault"))
        .arg(&dir)
        .arg(p.project.to_string())
        .arg(p.proxy.to_string())
        .arg(endpoint.to_string())
        .arg(&trust.fingerprint);
    let executable = dir.join("fake-cli");
    let script = r#"#!/bin/sh
set -eu
[ "$1" = secrets ] && [ "$2" = get ] && [ "$3" = EXAMPLE ] || exit 1
echo refresh >> "$HOME/reads"
echo synthetic-service-value
"#;
    fs::write(&executable, script).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let config = Login {
        home: dir.clone(),
        executable,
        sha256: format!("{:x}", Sha256::digest(script.as_bytes())),
        profile: None,
    };
    let source = CliSource::new(config, p.source.clone().unwrap(), p.issuer_uid).unwrap();
    let broker = Arc::new(Broker {
        policy: p,
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        source: runvault::server::Upstream::Credential(Box::new(source)),
        transport: None,
        scheduling: None,
        trust,
        sessions: Default::default(),
    });
    let handle = tokio::spawn(async move { serve(broker, &socket).await });
    for _ in 0..100 {
        if dir.join("issuer").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let status = command.status().await;
    handle.abort();
    let _ = handle.await;
    let reads = fs::read_to_string(dir.join("reads"));
    fs::remove_dir_all(&dir).unwrap();
    assert!(status.unwrap().success());
    assert_eq!(reads.unwrap(), "refresh\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parsefood_reporting_uses_a_private_relay() {
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut p = policy();
    p.issuer_uid = dir.metadata().unwrap().uid();
    p.proxy.set_port(free_port());
    p.max_seconds = 600;
    p.source.as_mut().unwrap().key = "DATABASE_URL".into();
    p.route = serde_json::from_value(json!({
        "kind":"parsefood-reporting", "endpoint":"127.0.0.1:63841",
        "relay_socket":dir.join("relay.sock"), "placeholder":"parsefood_reporting_public_placeholder"
    })).unwrap();
    p.validate().unwrap();
    let socket = dir.join("issuer");
    let trust = Trust::new(vec!["app.infisical.com".into()], None).unwrap();
    fs::write(dir.join("ca.pem"), &trust.pem).unwrap();
    let mut command = tokio::process::Command::new("python3");
    command.args(["-B", "tests/reporting.py", env!("CARGO_BIN_EXE_runvault")]);
    command
        .arg(&dir)
        .arg(p.project.to_string())
        .arg(p.proxy.to_string())
        .arg(&trust.fingerprint);
    let executable = dir.join("fake-cli");
    let script = "#!/bin/sh\n[ \"$3\" = DATABASE_URL ] || exit 1\necho synthetic-neon-value\n";
    fs::write(&executable, script).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let source = CliSource::new(
        Login {
            home: dir.clone(),
            executable,
            sha256: format!("{:x}", Sha256::digest(script.as_bytes())),
            profile: None,
        },
        p.source.clone().unwrap(),
        p.issuer_uid,
    )
    .unwrap();
    let broker = Arc::new(Broker {
        policy: p,
        client: reqwest::Client::new(),
        source: runvault::server::Upstream::Credential(Box::new(source)),
        transport: None,
        scheduling: None,
        trust,
        sessions: Default::default(),
    });
    let handle = tokio::spawn(async move { serve(broker, &socket).await });
    for _ in 0..100 {
        if dir.join("issuer").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let status = command.status().await;
    handle.abort();
    let _ = handle.await;
    fs::remove_dir_all(&dir).unwrap();
    assert!(status.unwrap().success());
}
