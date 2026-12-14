use anyhow::{Result, ensure};
use runvault::{
    policy::Policy,
    server::{Broker, Upstream, serve},
    sessions::Sessions,
    source::{Secret, SecretSource},
    tls::Trust,
};
use serde_json::json;
use std::{
    fs,
    net::TcpListener,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};
use uuid::Uuid;

const PLACEHOLDER: &str = "hf_dataset_fixture_placeholder";

struct Fixture;

impl SecretSource for Fixture {
    fn resolve(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async { Ok(Secret::new(format!("hf_{}", "f".repeat(32)))) })
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn actual_dataset_publishers_keep_the_scoped_gateway_and_lfs_transport() -> Result<()> {
    let Some(python) = std::env::var_os("HUB_PUBLISHER_FIXTURE_PYTHON") else {
        // The real SDK fixture uses the consumer repositories' installed lockfile environments.
        return Ok(());
    };
    let cases = [
        ("DATAMIXXER", "publish"),
        ("YOUTUBE2DATASETS", "replace"),
        ("MARIO_BENCHMARK", "benchmark"),
    ];
    for (app, variant) in cases {
        let Some(checkout) = std::env::var_os(format!("HUB_PUBLISHER_FIXTURE_{app}")) else {
            continue;
        };
        let broker_source = std::env::var(format!("HUB_PUBLISHER_FIXTURE_{app}_BROKER"))
            .or_else(|_| std::env::var("HUB_PUBLISHER_FIXTURE_BROKER"))?;
        let sdk = std::env::var(format!("HUB_PUBLISHER_FIXTURE_{app}_SDK"))?;
        let short_id = Uuid::new_v4().simple().to_string();
        let scratch = Scratch(
            std::env::temp_dir()
                .canonicalize()?
                .join(format!("hf-{}", &short_id[..8])),
        );
        fs::DirBuilder::new().mode(0o700).create(&scratch.0)?;
        let issuer = scratch.0.join("issuer.sock");
        let relay = scratch.0.join("relay.sock");
        let reserved = TcpListener::bind("127.0.0.1:0")?;
        let proxy = reserved.local_addr()?;
        let sdk_origin = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = sdk_origin.local_addr()?.to_string();
        let stage = scratch.0.join("dataset");
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hub_publisher.py");
        let mut gateway = Command::new(&python)
            .args(["-I", "-S", "-B", fixture, "gateway", &endpoint])
            .arg(&relay)
            .args([&broker_source, variant])
            .arg(&stage)
            .arg(&checkout)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .spawn()?;
        let mut ready = String::new();
        tokio::time::timeout(
            Duration::from_secs(8),
            BufReader::new(gateway.stdout.take().unwrap()).read_line(&mut ready),
        )
        .await??;
        ensure!(
            ready.trim_end() == "ready",
            "synthetic sidecar failed to start"
        );

        let project = Uuid::new_v4();
        let policy: Policy = serde_json::from_value(json!({
            "project":project,"bundle":"hub-publisher-fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"hub-publisher-fixture","issuer_uid":unsafe{libc::geteuid()},"proxy":proxy,"max_seconds":1800,
            "source":{"project":project,"environment":"dev","folder":"/","key":"HF_TOKEN"},
            "route":{"kind":"hugging-face-publisher","owner":"fixture","endpoint":endpoint,"socket":relay,
                "placeholder":PLACEHOLDER,"replace_dataset_shards":variant == "replace",
                "benchmark_dataset":(variant == "benchmark").then_some("demo")}
        }))?;
        policy.validate()?;
        let mut sessions = Sessions::default();
        let lease = sessions.mint(
            &policy,
            serde_json::from_value(
                json!({"projectId":project,"accessBundle":policy.bundle,"ttl":"5m"}),
            )?,
        )?;
        let token = lease["session"]["token"].as_str().unwrap();
        let broker = Arc::new(Broker {
            policy,
            client: reqwest::Client::builder().no_proxy().build()?,
            source: Upstream::Credential(Box::new(Fixture)),
            sessions: Mutex::new(sessions),
            scheduling: None,
            transport: None,
            trust: Trust::new(vec!["app.infisical.com".into()], None)?,
        });
        drop(reserved);
        let issuer_path = issuer.clone();
        let server = tokio::spawn(async move { serve(broker, &issuer_path).await });
        for _ in 0..100 {
            if issuer.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ensure!(issuer.exists(), "synthetic Runvault proxy failed to start");
        let downstream = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::http(format!("http://{proxy}"))?.basic_auth("x-agent-vault", token),
            )
            .timeout(Duration::from_secs(4))
            .build()?;
        for path in [
            "/api/datasets/other/demo",
            "/api/whoami-v2?unexpected=1",
            "/api/datasets/fixture/../demo",
        ] {
            let result = downstream
                .get(format!("http://{endpoint}{path}"))
                .bearer_auth(PLACEHOLDER)
                .send()
                .await?;
            assert_eq!(result.status(), 403);
        }
        if variant == "benchmark" {
            for path in [
                "/api/datasets/fixture/another",
                "/api/datasets/fixture/demo/revision/v1.2.3?override=1",
                "/api/datasets/fixture/demo/revision/test",
            ] {
                let result = downstream
                    .get(format!("http://{endpoint}{path}"))
                    .bearer_auth(PLACEHOLDER)
                    .send()
                    .await?;
                assert_eq!(result.status(), 403);
            }
        }
        let result = tokio::time::timeout(
            Duration::from_secs(45),
            Command::new(&python)
                .args(["-I", "-S", "-B", fixture, "client"])
                .arg(&checkout)
                .arg(&sdk)
                .arg(&stage)
                .arg(variant)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &scratch.0)
                .env("HF_HOME", scratch.0.join("hf"))
                .env("HF_ENDPOINT", format!("http://{endpoint}"))
                .env("HF_TOKEN", PLACEHOLDER)
                .env("HF_HUB_DISABLE_IMPLICIT_TOKEN", "1")
                .env("HF_HUB_DISABLE_XET", "1")
                .env("HF_HUB_DISABLE_TELEMETRY", "1")
                .env("HF_HUB_DISABLE_PROGRESS_BARS", "1")
                .env("HF_DATASETS_DISABLE_PROGRESS_BARS", "1")
                .env(
                    "HTTP_PROXY",
                    format!("http://x-agent-vault:{token}@{proxy}"),
                )
                .env(
                    "HTTPS_PROXY",
                    format!("http://x-agent-vault:{token}@{proxy}"),
                )
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        gateway.kill().await?;
        server.abort();
        let _ = server.await;
        ensure!(
            result.status.success(),
            "{app} fixture failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    Ok(())
}
