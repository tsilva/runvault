//! Read-only Google Sheets access through a fixed impersonation grant.
use crate::{
    login::CliSource,
    policy::Route,
    source::{Secret, SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use hyper::Uri;
use serde::Deserialize;
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "sheets.googleapis.com";
const OAUTH: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/spreadsheets.readonly";
const LIFETIME: i64 = 900;
const METADATA_FIELDS: &str = "spreadsheetId,sheets(properties(title,gridProperties))";

pub(crate) fn target(route: &Route, uri: &Uri) -> Result<Url> {
    let base = route.path();
    let metadata = uri.path() == base;
    ensure!(metadata || uri.path() == format!("{base}/values:batchGet"));
    let query = uri.query().context("missing Sheets query")?;
    ensure!(query.len() <= 16_384);
    let mut keys = std::collections::HashSet::new();
    let mut ranges = 0;
    let mut url = Url::parse(&format!("https://{HOST}{}", uri.path()))?;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        ensure!(name == "ranges" || keys.insert(name.to_string()));
        let valid = match (metadata, name.as_ref()) {
            (true, "fields") => matches!(value.as_ref(), "spreadsheetId" | METADATA_FIELDS),
            (true, "includeGridData") => value == "false",
            (false, "ranges") => {
                ranges += 1;
                value.len() <= 256 && sheet_range(&value)
            }
            (false, "majorDimension") => matches!(value.as_ref(), "ROWS" | "COLUMNS"),
            (false, "valueRenderOption") => matches!(
                value.as_ref(),
                "FORMATTED_VALUE" | "UNFORMATTED_VALUE" | "FORMULA"
            ),
            (false, "dateTimeRenderOption") => {
                matches!(value.as_ref(), "SERIAL_NUMBER" | "FORMATTED_STRING")
            }
            _ => false,
        };
        ensure!(valid);
        url.query_pairs_mut().append_pair(&name, &value);
    }
    ensure!((metadata && keys.contains("fields")) || (1..=100).contains(&ranges));
    Ok(url)
}

fn sheet_range(range: &str) -> bool {
    let Some((tab, cells)) = range.rsplit_once('!') else {
        return false;
    };
    if tab.trim_matches('\'').is_empty() || tab.contains(['\n', '\r', '\0']) {
        return false;
    }
    let cell = |value: &str, allow_open_end| {
        let value = value.strip_prefix('$').unwrap_or(value);
        let first = value.bytes().take_while(u8::is_ascii_alphabetic).count();
        let row = value[first..].strip_prefix('$').unwrap_or(&value[first..]);
        (1..=3).contains(&first)
            && ((allow_open_end && row.is_empty())
                || (row.bytes().all(|b| b.is_ascii_digit())
                    && row.parse::<u32>().is_ok_and(|n| n > 0)))
    };
    match cells.split_once(':') {
        Some((start, end)) => cell(start, false) && cell(end, true),
        None => cell(cells, false),
    }
}

#[derive(Deserialize)]
struct Impersonation<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    service_account_impersonation_url: &'a str,
    #[serde(default)]
    delegates: Vec<&'a str>,
    #[serde(borrow)]
    source_credentials: OAuthSource<'a>,
}

#[derive(Deserialize)]
struct OAuthSource<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
    refresh_token: &'a str,
}

#[derive(Deserialize)]
struct OAuthReply<'a> {
    access_token: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MintReply<'a> {
    access_token: &'a str,
    expire_time: &'a str,
}

struct Leaf {
    value: Secret,
    refresh_after: Instant,
    wall_expiry: OffsetDateTime,
}

pub(crate) struct GoogleTokens {
    source: CliSource,
    client: reqwest::Client,
    mint_url: String,
    cache: Mutex<Option<Leaf>>,
}

impl GoogleTokens {
    pub(crate) fn new(source: CliSource, client: reqwest::Client, account: &str) -> Self {
        Self {
            source,
            client,
            mint_url: format!(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{account}:generateAccessToken"
            ),
            cache: Mutex::new(None),
        }
    }
}

impl SecretSource for GoogleTokens {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self.cache.lock().await;
            if let Some(leaf) = &*slot
                && Instant::now() < leaf.refresh_after
                && OffsetDateTime::now_utc() < leaf.wall_expiry
            {
                return Ok(leaf.value.clone());
            }
            *slot = None;
            let record = self
                .source
                .read_json()
                .await
                .map_err(|_| anyhow::anyhow!("Google source lookup failed"))?;
            let leaf = refresh(&self.client, &record, &self.mint_url).await?;
            let value = leaf.value.clone();
            *slot = Some(leaf);
            Ok(value)
        })
    }
}

fn valid_token(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    (1..=16_384).contains(&body.len())
        && value.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
}

async fn refresh(client: &reqwest::Client, record: &[u8], mint_url: &str) -> Result<Leaf> {
    let grant: Impersonation =
        serde_json::from_slice(record).context("invalid Google source record")?;
    let source = grant.source_credentials;
    ensure!(
        grant.kind == "impersonated_service_account"
            && grant.service_account_impersonation_url == mint_url
            && grant.delegates.is_empty()
            && source.kind == "authorized_user",
        "unexpected Google source binding"
    );
    ensure!(
        [source.client_id, source.client_secret, source.refresh_token]
            .iter()
            .all(|v| (1..=16_384).contains(&v.len())),
        "incomplete Google source record"
    );
    let oauth = client
        .post(OAUTH)
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", source.client_id),
            ("client_secret", source.client_secret),
            ("refresh_token", source.refresh_token),
        ])
        .send()
        .await
        .context("Google OAuth unavailable")?;
    ensure!(
        oauth.status().is_success(),
        "Google OAuth rejected the source"
    );
    let raw = Zeroizing::new(limited(oauth, 32_768).await?);
    let oauth: OAuthReply =
        serde_json::from_slice(&raw).context("invalid Google OAuth response")?;
    ensure!(
        valid_token(oauth.access_token),
        "invalid Google OAuth token"
    );
    let started = OffsetDateTime::now_utc();
    let minted = client
        .post(mint_url)
        .bearer_auth(oauth.access_token)
        .json(&json!({"scope":[SCOPE],"lifetime":format!("{LIFETIME}s")}))
        .send()
        .await
        .context("Google IAM unavailable")?;
    ensure!(
        minted.status().is_success(),
        "Google IAM rejected impersonation"
    );
    let raw = Zeroizing::new(limited(minted, 32_768).await?);
    let minted: MintReply = serde_json::from_slice(&raw).context("invalid Google IAM response")?;
    let expiry =
        OffsetDateTime::parse(minted.expire_time, &Rfc3339).context("invalid Google IAM expiry")?;
    let remaining = (expiry - OffsetDateTime::now_utc()).whole_seconds();
    ensure!(
        valid_token(minted.access_token)
            && expiry <= started + time::Duration::seconds(LIFETIME + 5)
            && remaining >= 360,
        "invalid Google IAM grant"
    );
    Ok(Leaf {
        value: Secret::new(minted.access_token.to_owned()),
        refresh_after: Instant::now() + Duration::from_secs((remaining - 300) as u64),
        wall_expiry: expiry - time::Duration::seconds(300),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        login::Login,
        policy::Policy,
        server::{Broker, Req, response, serve},
        tls::Trust,
    };
    use http_body_util::BodyExt;
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};
    use std::{
        convert::Infallible,
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[tokio::test]
    async fn workbook_proxy_renews_and_forwards_only_read_only_requests() {
        const GOOGLE: [&str; 3] = [
            "oauth2.googleapis.com",
            "iamcredentials.googleapis.com",
            HOST,
        ];
        const ACCOUNT: &str = "fixture@fixture.iam.gserviceaccount.com";
        const IAM: &str = "/v1/projects/-/serviceAccounts/fixture@fixture.iam.gserviceaccount.com:generateAccessToken";
        const BASE: &str = "https://sheets.googleapis.com/v4/spreadsheets/fixture";
        const MARKER: &str = "Bearer fixture_placeholder";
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
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let tls = Trust::new(GOOGLE.map(str::to_owned).into(), None).unwrap();
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(tls.pem.as_bytes()).unwrap());
        for host in GOOGLE {
            client = client.resolve(host, address);
        }
        let client = client.build().unwrap();
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let seen = upstream_calls.clone();
        let origin = tokio::spawn(async move {
            use tokio_rustls::LazyConfigAcceptor;
            loop {
                let (stream, _) = upstream.accept().await.unwrap();
                let hello = LazyConfigAcceptor::new(Default::default(), stream)
                    .await
                    .unwrap();
                let host = hello.client_hello().server_name().unwrap().to_owned();
                let acceptor = tls.acceptor(&host).unwrap();
                let stream = hello.into_stream(acceptor.config().clone()).await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |request: Req| {
                        let host = host.clone();
                        seen.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let (parts, body) = request.into_parts();
                            let data = body.collect().await.unwrap().to_bytes();
                            let payload = match host.as_str() {
                                "oauth2.googleapis.com" => {
                                    assert_eq!(parts.method, "POST");
                                    assert_eq!(parts.uri, "/token");
                                    let form: std::collections::BTreeMap<_, _> = url::form_urlencoded::parse(&data).collect();
                                    assert_eq!(form["grant_type"], "refresh_token");
                                    assert_eq!(form["client_id"], "fixture-client");
                                    assert_eq!(form["client_secret"], "fixture-secret");
                                    assert_eq!(form["refresh_token"], "fixture-refresh");
                                    json!({"access_token":"synthetic-user-token"})
                                }
                                "iamcredentials.googleapis.com" => {
                                    assert_eq!(parts.method, "POST");
                                    assert_eq!(parts.uri, IAM);
                                    assert_eq!(parts.headers["authorization"], "Bearer synthetic-user-token");
                                    assert_eq!(serde_json::from_slice::<serde_json::Value>(&data).unwrap(), json!({"scope":[SCOPE],"lifetime":"900s"}));
                                    let expiry = OffsetDateTime::now_utc() + time::Duration::seconds(899);
                                    json!({"accessToken":"synthetic-leaf-token","expireTime":expiry.format(&Rfc3339).unwrap()})
                                }
                                HOST => {
                                    assert_eq!(parts.method, "GET");
                                    assert_eq!(parts.headers["authorization"], "Bearer synthetic-leaf-token");
                                    assert!(!parts.headers.contains_key("cookie"));
                                    assert!(data.is_empty());
                                    json!({"spreadsheetId":"fixture","valueRanges":[{"values":[[42]]}]})
                                }
                                _ => unreachable!(),
                            };
                            Ok::<_, Infallible>(response(200, payload))
                        }
                    })).await.unwrap();
                });
            }
        });

        let proxy_address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let policy: Policy = serde_json::from_value(json!({
            "project":Uuid::new_v4(),"bundle":"fixture-read","bundle_id":Uuid::new_v4(),
            "service_id":Uuid::new_v4(),"service":"sheets","issuer_uid":dir.metadata().unwrap().uid(),
            "max_seconds":1800,"proxy":proxy_address,
            "source":{"project":Uuid::new_v4(),"environment":"dev","folder":"/","key":"EXAMPLE"},
            "route":{"kind":"google-sheets-read","spreadsheet_id":"fixture","service_account":ACCOUNT,"placeholder":"fixture_placeholder"}
        })).unwrap();
        policy.validate().unwrap();
        let credentials = json!({"type":"impersonated_service_account", "delegates":[],
            "service_account_impersonation_url":format!("https://iamcredentials.googleapis.com{IAM}"),
            "source_credentials":{"type":"authorized_user","client_id":"fixture-client","client_secret":"fixture-secret","refresh_token":"fixture-refresh"}});
        let script = format!(
            "#!/bin/sh\n[ \"$1 $2 $3\" = 'secrets get EXAMPLE' ] || exit 1\necho refresh >> \"$HOME/reads\"\n/usr/bin/printf '%s\\n' '{}'\n",
            serde_json::to_string_pretty(&credentials).unwrap()
        );
        let executable = dir.join("infisical");
        fs::write(&executable, &script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let source = CliSource::new(
            Login {
                home: dir.clone(),
                executable,
                sha256: format!("{:x}", Sha256::digest(script.as_bytes())),
                profile: None,
            },
            policy.source.clone(),
            policy.issuer_uid,
        )
        .unwrap();
        let source = GoogleTokens::new(source, client.clone(), ACCOUNT);
        let mut sessions = crate::sessions::Sessions::default();
        let lease = sessions
            .mint(
                &policy,
                serde_json::from_value(
                    json!({"projectId":policy.project,"accessBundle":policy.bundle,"ttl":"5m"}),
                )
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
            source: Box::new(source),
            client,
            sessions: std::sync::Mutex::new(sessions),
            trust,
            transport: None,
            scheduling: None,
        });
        let path = socket.clone();
        let handle = tokio::spawn(async move { serve(broker, &path).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for (method, url, authorization) in [
            (
                hyper::Method::POST,
                format!("{BASE}?fields=spreadsheetId"),
                MARKER,
            ),
            (
                hyper::Method::GET,
                format!("{BASE}-other?fields=spreadsheetId"),
                MARKER,
            ),
            (
                hyper::Method::GET,
                format!("{BASE}?fields=spreadsheetId&includeGridData=true"),
                MARKER,
            ),
            (
                hyper::Method::GET,
                format!("{BASE}/values:batchGet?ranges=Purchases"),
                MARKER,
            ),
            (
                hyper::Method::GET,
                format!("{BASE}?fields=spreadsheetId&access_token=other"),
                MARKER,
            ),
            (
                hyper::Method::GET,
                format!("{BASE}?fields=spreadsheetId"),
                "Bearer wrong",
            ),
        ] {
            assert_eq!(
                workload
                    .request(method, url)
                    .header("Authorization", authorization)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403
            );
        }
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);
        for path in [
            "?fields=spreadsheetId&includeGridData=false",
            "/values:batchGet?ranges=Purchases%21A1%3ACA&ranges=Accounts%21A1&valueRenderOption=FORMULA",
        ] {
            let reply = workload
                .get(format!("{BASE}{path}"))
                .header("Authorization", MARKER)
                .header("Cookie", "ignored")
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200);
            assert_eq!(
                reply.json::<serde_json::Value>().await.unwrap()["spreadsheetId"],
                "fixture"
            );
        }
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 4);
        assert_eq!(fs::read_to_string(dir.join("reads")).unwrap(), "refresh\n");
        origin.abort();
        handle.abort();
        let _ = origin.await;
        let _ = handle.await;
    }
}
