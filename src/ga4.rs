//! Bounded read-only Analytics Data API routes.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Uri, header};
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) const HOST: &str = "analyticsdata.googleapis.com";

pub(crate) fn paths(property_ids: &[String], realtime: bool) -> impl Iterator<Item = String> + '_ {
    let method = if realtime {
        "runRealtimeReport"
    } else {
        "runReport"
    };
    property_ids
        .iter()
        .map(move |id| format!("/v1beta/properties/{id}:{method}"))
}

fn report_body(raw: &[u8], realtime: bool) -> Result<Value> {
    let mut value: Value = serde_json::from_slice(raw)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("expected report object"))?;
    ensure!(!fields.contains_key("property"));
    ensure!(
        fields
            .get("metrics")
            .and_then(Value::as_array)
            .is_some_and(|metrics| !metrics.is_empty())
    );
    if realtime {
        validate_realtime(&value)?;
    } else {
        let limit = fields.entry("limit").or_insert(json!(1000));
        let limit = limit.as_u64().or_else(|| {
            let text = limit.as_str()?;
            if !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
                return None;
            }
            text.parse().ok()
        });
        ensure!(limit.is_some_and(|n| (1..=10000).contains(&n)));
    }
    Ok(value)
}

fn validate_realtime(value: &Value) -> Result<()> {
    let expression = &value["dimensionFilter"];
    let stream = if expression.get("andGroup").is_some() {
        &expression["andGroup"]["expressions"][0]
    } else {
        expression
    };
    let ids = stream["filter"]["inListFilter"]["values"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("expected stream filter"))?;
    ensure!(
        (1..=16).contains(&ids.len())
            && ids.iter().all(|id| {
                id.as_str().is_some_and(|id| {
                    (1..=20).contains(&id.len())
                        && !id.starts_with('0')
                        && id.bytes().all(|b| b.is_ascii_digit())
                })
            })
    );
    let filter = json!({"filter":{"fieldName":"streamId","inListFilter":{"values":ids,"caseSensitive":true}}});
    let filter = if expression.get("andGroup").is_some() {
        let exclusion = json!({"notExpression":{"filter":{"fieldName":"countryId","stringFilter":{
            "matchType":"EXACT","value":"PT","caseSensitive":false
        }}}});
        json!({"andGroup":{"expressions":[filter, exclusion]}})
    } else {
        filter
    };
    ensure!(
        *value == json!({"metrics":[{"name":"activeUsers"}],"limit":1,"dimensionFilter":filter})
    );
    Ok(())
}

fn target(property_ids: &[String], realtime: bool, uri: &Uri) -> Result<String> {
    ensure!(uri.query().is_none() && paths(property_ids, realtime).any(|p| p == uri.path()));
    Ok(format!("https://{HOST}{}", uri.path()))
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GoogleAnalyticsRead {
        property_ids,
        realtime,
        placeholder,
        ..
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong route");
    };
    ensure!(host == HOST && req.method() == Method::POST);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
    let target = target(property_ids, *realtime, req.uri())?;
    let raw = Limited::new(req.into_body(), 131_072)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("request body exceeds 128 KiB"))?
        .to_bytes();
    let data = report_body(&raw, *realtime)?;
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=google_analytics");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == id);
    let Ok(result) = broker
        .client
        .post(target)
        .bearer_auth(value.as_str())
        .json(&data)
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=ga4_read session={id} realtime={realtime} status={}",
        status.as_u16()
    );
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, 4 * 1024 * 1024).await?;
    ensure!(
        !raw.windows(value.len())
            .any(|bytes| bytes == value.as_bytes())
    );
    let data: Value = serde_json::from_slice(&raw)?;
    let kind = if *realtime {
        "analyticsData#runRealtimeReport"
    } else {
        "analyticsData#runReport"
    };
    ensure!(data["kind"] == kind);
    Ok(response(200, data))
}

#[cfg(target_os = "macos")]
pub(crate) mod local {
    use crate::{
        google::{self, Leaf},
        login::verify_binary,
        source::{Secret, SecretSource},
    };
    use anyhow::{Context, Result, ensure};
    use serde::Deserialize;
    use std::{
        future::Future, os::unix::fs::MetadataExt, path::PathBuf, pin::Pin, process::Stdio,
        time::Duration,
    };
    use tokio::{io::AsyncReadExt, process::Command, sync::Mutex, time::timeout};
    use zeroize::Zeroizing;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Login {
        executable: PathBuf,
        sha256: String,
        home: PathBuf,
        account: String,
        project: String,
    }

    pub(crate) struct GoogleTokens {
        login: Login,
        uid: u32,
        mint_url: String,
        client: reqwest::Client,
        cache: Mutex<Option<Leaf>>,
    }

    impl GoogleTokens {
        pub(crate) fn new(
            login: Login,
            uid: u32,
            service_account: &str,
            client: reqwest::Client,
        ) -> Result<Self> {
            ensure!(
                login.home.is_absolute()
                    && login.home.canonicalize()? == login.home
                    && login.home.metadata()?.uid() == uid
            );
            ensure!(
                login.account.len() <= 254
                    && login.account.contains('@')
                    && login
                        .account
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._%+-@".contains(&b))
            );
            ensure!(crate::policy::word(&login.project) && !login.project.starts_with('-'));
            ensure!(service_account.split_once('@').is_some_and(|(_, domain)| {
                domain.strip_suffix(".iam.gserviceaccount.com") == Some(login.project.as_str())
            }));
            verify_binary(&login.executable, &login.sha256, uid)?;
            let mint_url = format!(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{service_account}:generateAccessToken"
            );
            Ok(Self {
                login,
                uid,
                mint_url,
                client,
                cache: Mutex::new(None),
            })
        }

        async fn login_token(&self) -> Result<Secret> {
            verify_binary(&self.login.executable, &self.login.sha256, self.uid)?;
            let mut child = Command::new(&self.login.executable)
                .env_clear()
                .env("HOME", &self.login.home)
                .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
                .env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")
                .current_dir(&self.login.home)
                .args(["auth", "print-access-token"])
                .arg(format!("--account={}", self.login.account))
                .arg(format!("--project={}", self.login.project))
                .arg("--quiet")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            let mut pipe = child
                .stdout
                .take()
                .context("missing gcloud output pipe")?
                .take(16_389);
            let mut output = Zeroizing::new(Vec::new());
            timeout(Duration::from_secs(35), async {
                pipe.read_to_end(&mut output).await?;
                ensure!(
                    output.len() < 16_389 && child.wait().await?.success(),
                    "Google Cloud login unavailable"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await??;
            let source = std::str::from_utf8(&output)?.trim();
            ensure!(
                google::valid_token(source),
                "invalid Google Cloud login response"
            );
            Ok(Secret::new(source.to_owned()))
        }
    }

    impl SecretSource for GoogleTokens {
        fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
            Box::pin(async move {
                let mut cache = self.cache.lock().await;
                if let Some(leaf) = cache.as_ref().filter(|leaf| leaf.fresh()) {
                    return Ok(leaf.value.clone());
                }
                *cache = None;
                let source = self.login_token().await?;
                let leaf = google::mint(
                    &self.client,
                    source.as_str(),
                    &self.mint_url,
                    "https://www.googleapis.com/auth/analytics.readonly",
                )
                .await?;
                let value = leaf.value.clone();
                *cache = Some(leaf);
                Ok(value)
            })
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::{policy::Policy, server::serve, tls::Trust};
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};
    use std::{
        convert::Infallible,
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::PathBuf,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    use tokio::net::TcpListener;

    #[test]
    fn exact_path_and_report_boundaries() {
        let ids = ["123456789".to_owned()];
        let path = "/v1beta/properties/123456789:runReport";
        assert!(target(&ids, false, &path.parse().unwrap()).is_ok());
        assert!(target(&ids, true, &path.parse().unwrap()).is_err());
        assert!(target(&ids, false, &format!("{path}?key=another").parse().unwrap()).is_err());
        assert!(
            target(
                &ids,
                false,
                &path.replace("123456789", "999999999").parse().unwrap()
            )
            .is_err()
        );
        assert_eq!(
            report_body(br#"{"metrics":[{"name":"activeUsers"}]}"#, false).unwrap()["limit"],
            1000
        );
        for body in [
            br#"{"metrics":[]}"#.as_slice(),
            br#"{"metrics":[{}],"limit":10001}"#,
            br#"{"metrics":[{}],"property":"properties/999999999"}"#,
        ] {
            assert!(report_body(body, false).is_err());
        }
        let realtime = json!({"metrics":[{"name":"activeUsers"}],"limit":1,"dimensionFilter":{"filter":{
            "fieldName":"streamId","inListFilter":{"values":["123"],"caseSensitive":true}
        }}});
        assert!(validate_realtime(&realtime).is_ok());
        let mut bad = realtime.clone();
        bad["dimensionFilter"]["filter"]["inListFilter"]["values"] = json!(["0", "abc"]);
        assert!(validate_realtime(&bad).is_err());
        let mut excluded = realtime.clone();
        excluded["dimensionFilter"] = json!({"andGroup":{"expressions":[realtime["dimensionFilter"],{"notExpression":{
            "filter":{"fieldName":"countryId","stringFilter":{"matchType":"EXACT","value":"PT","caseSensitive":false}}
        }}]}});
        assert!(validate_realtime(&excluded).is_ok());
        excluded["dimensionFilter"]["andGroup"]["expressions"][1]["notExpression"]["filter"]["stringFilter"]
            ["value"] = json!("DE");
        assert!(validate_realtime(&excluded).is_err());
    }

    #[tokio::test]
    async fn tls_report_proxy_mints_only_after_validation_and_reuses_grant() {
        const IAM: &str = "iamcredentials.googleapis.com";
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let tls = Trust::new(vec![HOST.into(), IAM.into()], None).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(HOST, address)
            .resolve(IAM, address)
            .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let origin = tokio::spawn(async move {
            loop {
                let (stream, _) = upstream.accept().await.unwrap();
                let hello = tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream)
                    .await
                    .unwrap();
                let host = hello.client_hello().server_name().unwrap().to_owned();
                let stream = hello
                    .into_stream(tls.acceptor(&host).unwrap().config().clone())
                    .await
                    .unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |request: Req| {
                        let host = host.clone();
                        seen.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let (parts, body) = request.into_parts();
                            assert_eq!(parts.method, Method::POST);
                            let data: Value = serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
                            let payload = if host == IAM {
                                assert_eq!(parts.headers["authorization"], "Bearer synthetic-login-token");
                                assert_eq!(parts.uri, "/v1/projects/-/serviceAccounts/reader@fixture.iam.gserviceaccount.com:generateAccessToken");
                                assert_eq!(data, json!({"scope":["https://www.googleapis.com/auth/analytics.readonly"],"lifetime":"900s"}));
                                let expiry = OffsetDateTime::now_utc() + time::Duration::seconds(899);
                                json!({"accessToken":"synthetic-ga4-leaf","expireTime":expiry.format(&Rfc3339).unwrap()})
                            } else {
                                assert_eq!(parts.headers["authorization"], "Bearer synthetic-ga4-leaf");
                                assert_eq!(parts.uri, "/v1beta/properties/123456789:runReport");
                                assert_eq!(data["limit"], 1000);
                                json!({"kind":"analyticsData#runReport","metricHeaders":[{"name":"activeUsers"}]})
                            };
                            Ok::<_, Infallible>(response(200, payload))
                        }
                    })).await;
                });
            }
        });

        let proxy_address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let account = "reader@fixture.iam.gserviceaccount.com";
        let policy: Policy = serde_json::from_value(json!({
            "project":Uuid::new_v4(),"bundle":"fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"analytics","proxy":proxy_address,"issuer_uid":dir.metadata().unwrap().uid(),
            "max_seconds":600,"route":{"kind":"google-analytics-read","property_ids":["123456789"],
            "service_account":account,"realtime":false,"placeholder":"fixture_placeholder"}
        })).unwrap();
        policy.validate().unwrap();
        let binary = dir.join("gcloud");
        let script = b"#!/bin/sh\n[ \"$*\" = 'auth print-access-token --account=owner@example.com --project=fixture --quiet' ] || exit 1\necho called >> \"$HOME/runs\"\necho synthetic-login-token\n";
        fs::write(&binary, script).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let login = serde_json::from_value(
            json!({"executable":binary,"sha256":format!("{:x}", Sha256::digest(script)),
            "home":dir,"account":"owner@example.com","project":"fixture"}),
        )
        .unwrap();
        let source =
            local::GoogleTokens::new(login, policy.issuer_uid, account, client.clone()).unwrap();
        let mut sessions = crate::sessions::Sessions::default();
        let lease = sessions
            .mint(
                &policy,
                serde_json::from_value(json!({
                    "projectId":policy.project,"accessBundle":policy.bundle,"ttl":"5m"
                }))
                .unwrap(),
            )
            .unwrap();
        let token = lease["session"]["token"].as_str().unwrap();
        let trust = Trust::new(vec![HOST.into()], None).unwrap();
        let workload = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::https(format!("http://{proxy_address}"))
                    .unwrap()
                    .basic_auth("x-agent-vault", token),
            )
            .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        let socket = dir.join("issuer");
        let broker = Arc::new(Broker {
            policy,
            source: crate::server::Upstream::Credential(Box::new(source)),
            client,
            sessions: Mutex::new(sessions),
            trust,
            transport: None,
            scheduling: None,
        });
        let path = socket.clone();
        let server = tokio::spawn(async move { serve(broker, &path).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let endpoint = format!("https://{HOST}/v1beta/properties/123456789:runReport");
        let request = |url: &str, data: Value| {
            workload
                .post(url)
                .bearer_auth("fixture_placeholder")
                .json(&data)
        };
        assert_eq!(
            request(&endpoint, json!({"metrics":[{}],"limit":10001}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            request(
                &endpoint.replace("runReport", "runRealtimeReport"),
                json!({"metrics":[{}]})
            )
            .send()
            .await
            .unwrap()
            .status(),
            403
        );
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        assert!(!dir.join("runs").exists());
        for _ in 0..2 {
            let reply = request(&endpoint, json!({"metrics":[{"name":"activeUsers"}]}))
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200);
            assert_eq!(
                reply.json::<Value>().await.unwrap()["kind"],
                "analyticsData#runReport"
            );
        }
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        assert_eq!(fs::read_to_string(dir.join("runs")).unwrap(), "called\n");
        server.abort();
        origin.abort();
    }
}
