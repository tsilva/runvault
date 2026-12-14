use runvault::{
    admission::{Config, Scheduling},
    login::{CliSource, Login},
    policy::Policy,
    server::{Broker, serve},
    tls::Trust,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_cli_scopes_signatures_and_separate_bundles() {
    check_scheduling(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_lease_excludes_admission_and_storage_writes() {
    check_scheduling(true).await;
}

async fn check_scheduling(follow_only: bool) {
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = dir.metadata().unwrap().uid();
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let project = Uuid::new_v4();
    let reference =
        |key: String| json!({"project":project,"environment":"test","folder":"/","key":key});
    let (bundle, kind, expiry, test) = if follow_only {
        ("follow", "dstack-follow", 28800, "tests/follow.py")
    } else {
        ("operator", "dstack-admission", 2700, "tests/issuance.py")
    };
    let policy:Policy=serde_json::from_value(json!({"project":project,"bundle":bundle,"bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),"service":"dstack","issuer_uid":uid,"max_seconds":expiry,"proxy":address,
 "source":reference("DSTACK_B3_TOKEN".into()),"route":{"kind":kind,"endpoint":"127.0.0.1:3000","project":"main"}})).unwrap();
    policy.validate().unwrap();
    let bucket = |name: &str, role: &str, key: &str| {
        json!({"name":name,"parent_access_key_id":key.repeat(32),"key_prefix":"",
 "access":reference(format!("GRADLAB_{role}_R2_ACCESS_KEY_ID")),"secret":reference(format!("GRADLAB_{role}_R2_SECRET_ACCESS_KEY"))})
    };
    let cfg:Config=serde_json::from_value(json!({"account_id":"b".repeat(32),"repository":"example/research","fleet":"fixture",
 "issuer_bundle":"worker","issuer_id":Uuid::new_v4(),"observer_bundle":"observer","observer_id":Uuid::new_v4(),
 "mlflow_sha256":{},"buckets":{"control":bucket("control-private","CONTROL","1"),"evaluation":bucket("eval-private","EVAL","2"),"models":bucket("models-public","MODELS","3")}})).unwrap();
    let executable = dir.join("fake");
    let script = format!(
        "#!/bin/sh\ncase \"$3\" in\n*_SECRET_ACCESS_KEY) echo {};;\n*_CONTROL_*) echo {};;\n*_EVAL_*) echo {};;\n*_MODELS_*) echo {};;\n*) exit 1;;\nesac\n",
        "s".repeat(64),
        "1".repeat(32),
        "2".repeat(32),
        "3".repeat(32)
    );
    fs::write(&executable, &script).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let login = Login {
        home: dir.clone(),
        executable,
        sha256: format!("{:x}", Sha256::digest(script.as_bytes())),
        profile: None,
    };
    let scheduling = Scheduling::new(&policy, &login, cfg).unwrap();
    let source = CliSource::new(login, policy.source.clone().unwrap(), uid).unwrap();
    let trust = Trust::new(
        vec!["app.infisical.com".into(), "api.cloudflare.com".into()],
        None,
    )
    .unwrap();
    fs::write(dir.join("ca.pem"), &trust.pem).unwrap();
    let fingerprint = trust.fingerprint.clone();
    let broker = Arc::new(Broker {
        policy,
        trust,
        source: runvault::server::Upstream::Credential(Box::new(source)),
        scheduling: Some(scheduling),
        transport: None,
        sessions: Default::default(),
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
    });
    let runner = broker.clone();
    let socket = dir.join("issuer");
    let handle = tokio::spawn(async move { serve(runner, &socket).await });
    for _ in 0..100 {
        if dir.join("issuer").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let outcome = tokio::process::Command::new("python3")
        .args(["-B", test, env!("CARGO_BIN_EXE_runvault")])
        .arg(&dir)
        .arg(project.to_string())
        .arg(address.to_string())
        .arg(fingerprint)
        .status()
        .await;
    handle.abort();
    let _ = handle.await;
    fs::remove_dir_all(&dir).unwrap();
    assert!(outcome.unwrap().success());
    assert!(broker.sessions.lock().unwrap().list().is_empty());
}
