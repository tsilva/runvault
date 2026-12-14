//! Bounded Google Sheets access through fixed impersonation grants.
use crate::{
    google::{self, Leaf},
    login::CliSource,
    policy::Route,
    server::{Broker, Reply, Req, body, deny, header_one, response},
    source::{Secret, SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Uri, header};
use serde::Deserialize;
use serde_json::Value;
use std::{future::Future, pin::Pin};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "sheets.googleapis.com";
const OAUTH: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/spreadsheets.readonly";
const WRITE_SCOPE: &str = "https://www.googleapis.com/auth/spreadsheets";
const METADATA_FIELDS: &str = "spreadsheetId,sheets(properties(title,gridProperties))";
const PRICE_METADATA: &str = "sheets.properties(sheetId,title)";
const WATCHLIST_METADATA: &str = "spreadsheetId,properties(title,locale,timeZone,autoRecalc),sheets(properties(sheetId,title,index,hidden,gridProperties)),namedRanges";
const WATCHLIST_RANGES: [&str; 5] = [
    "'Watchlist'!A1:AL200",
    "'Rotation Queue'!A1:P100",
    "'Config'!A1:G100",
    "'Sources'!A1:J200",
    "'Finances Export'!A1:L100",
];

enum PriceRequest {
    Identity,
    Tabs,
    Batch,
}

fn price_target(route: &Route, method: &Method, uri: &Uri) -> Result<(Url, PriceRequest)> {
    let Route::PriceSheets { write, .. } = route else {
        anyhow::bail!("wrong workbook route");
    };
    let path = route.path();
    let mut url = Url::parse(&format!("https://{HOST}{}", uri.path()))?;
    if *method == Method::GET && uri.path() == path {
        let query = uri.query().context("missing workbook fields")?;
        ensure!(query.len() <= 128);
        let pairs = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
        let [(field, value)] = pairs.as_slice() else {
            anyhow::bail!("expected a single workbook field selector");
        };
        ensure!(field == "fields");
        let request = match value.as_ref() {
            "spreadsheetId" => PriceRequest::Identity,
            PRICE_METADATA => PriceRequest::Tabs,
            _ => anyhow::bail!("unreviewed workbook fields"),
        };
        url.query_pairs_mut().append_pair(field, value);
        return Ok((url, request));
    }
    ensure!(
        *write
            && *method == Method::POST
            && uri.path() == format!("{path}:batchUpdate")
            && uri.query().is_none()
    );
    Ok((url, PriceRequest::Batch))
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct SheetBatch {
    requests: Vec<std::collections::BTreeMap<String, Value>>,
}

fn price_batch(raw: &[u8]) -> Result<SheetBatch> {
    let batch: SheetBatch = serde_json::from_slice(raw)?;
    ensure!(
        (1..=256).contains(&batch.requests.len())
            && batch.requests.iter().all(|request| {
                request.len() == 1
                    && request.iter().all(|(kind, fields)| {
                        fields.is_object()
                            && matches!(
                                kind.as_str(),
                                "addSheet"
                                    | "updateCells"
                                    | "repeatCell"
                                    | "updateSheetProperties"
                                    | "updateDimensionProperties"
                                    | "setBasicFilter"
                                    | "autoResizeDimensions"
                            )
                    })
            })
    );
    Ok(batch)
}

pub(crate) async fn forward_price(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let route = &broker.policy.route;
    let Route::PriceSheets {
        spreadsheet_id,
        placeholder,
        ..
    } = route
    else {
        anyhow::bail!("wrong workbook route");
    };
    ensure!(host == HOST);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let (url, request) = price_target(route, req.method(), req.uri())?;
    let mut outbound = broker.client.request(req.method().clone(), url);
    if matches!(request, PriceRequest::Batch) {
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        let data = Limited::new(req.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("workbook request exceeds size limit"))?
            .to_bytes();
        outbound = outbound.json(&price_batch(&data)?);
    } else {
        ensure!(body(req).await?.is_empty());
    }
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=price_sheets");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == lease);
    let Ok(result) = outbound.bearer_auth(value.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=price_sheets status={}", status.as_u16());
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, 16 * 1024 * 1024).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    match request {
        PriceRequest::Identity | PriceRequest::Batch => {
            ensure!(data["spreadsheetId"] == *spreadsheet_id)
        }
        PriceRequest::Tabs => {
            ensure!(data["sheets"].is_array());
            ensure!(
                data.get("spreadsheetId")
                    .is_none_or(|id| id == spreadsheet_id)
            );
        }
    }
    ensure!(!data.to_string().contains(value.as_str()));
    Ok(response(200, data))
}

pub(crate) fn target(route: &Route, uri: &Uri) -> Result<Url> {
    let base = route.path();
    let metadata = uri.path() == base;
    let watchlist = matches!(route, Route::WatchlistSheets { .. });
    ensure!(metadata || uri.path() == format!("{base}/values:batchGet"));
    let query = uri.query().context("missing Sheets query")?;
    ensure!(query.len() <= 16_384);
    let mut keys = std::collections::HashSet::new();
    let mut ranges = 0;
    let mut url = Url::parse(&format!("https://{HOST}{}", uri.path()))?;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        ensure!(name == "ranges" || keys.insert(name.to_string()));
        let valid = match (metadata, name.as_ref()) {
            (true, "fields") => {
                value == "spreadsheetId"
                    || value
                        == if watchlist {
                            WATCHLIST_METADATA
                        } else {
                            METADATA_FIELDS
                        }
            }
            (true, "includeGridData") => value == "false",
            (false, "ranges") => {
                ranges += 1;
                if watchlist {
                    WATCHLIST_RANGES.contains(&value.as_ref())
                } else {
                    value.len() <= 256 && sheet_range(&value)
                }
            }
            (false, "majorDimension") => value == "ROWS" || (!watchlist && value == "COLUMNS"),
            (false, "valueRenderOption") => matches!(
                value.as_ref(),
                "FORMATTED_VALUE" | "UNFORMATTED_VALUE" | "FORMULA"
            ),
            (false, "dateTimeRenderOption") => {
                value == "FORMATTED_STRING" || (!watchlist && value == "SERIAL_NUMBER")
            }
            _ => false,
        };
        ensure!(valid);
        url.query_pairs_mut().append_pair(&name, &value);
    }
    let range_limit = if watchlist {
        WATCHLIST_RANGES.len()
    } else {
        100
    };
    ensure!((metadata && keys.contains("fields")) || (1..=range_limit).contains(&ranges));
    Ok(url)
}

pub(crate) fn watchlist_paths(base: &str, write: bool) -> Vec<String> {
    let mut paths = vec![base.to_owned(), format!("{base}/values:batchGet")];
    if write {
        paths.extend([
            format!("{base}:batchUpdate"),
            format!("{base}/values:batchClear"),
            format!("{base}/values:batchUpdate"),
        ]);
    }
    paths
}

fn watchlist_write(route: &Route, uri: &Uri, raw: &[u8]) -> Result<Value> {
    let base = route.path();
    ensure!(uri.query().is_none());
    let suffix = uri
        .path()
        .strip_prefix(&base)
        .context("invalid Watchlist path")?;
    let value: Value = serde_json::from_slice(raw)?;
    let object = value
        .as_object()
        .context("expected a Watchlist request object")?;
    let scoped_range = |range: &str| {
        sheet_range(range)
            && range.rsplit_once('!').is_some_and(|(tab, _)| {
                WATCHLIST_RANGES.iter().any(|reviewed| {
                    reviewed
                        .split_once('!')
                        .is_some_and(|(sheet, _)| tab == sheet)
                })
            })
    };
    // The pinned Runbox Watchlist validator checks each write against the planner.
    // The broker also limits Sheets transport to the operations used by that planner.
    match suffix {
        ":batchUpdate" => {
            let requests = object
                .get("requests")
                .and_then(Value::as_array)
                .context("missing Watchlist batch")?;
            ensure!(object.len() == 1 && !requests.is_empty());
            for request in requests {
                let operation = request.as_object().context("invalid Watchlist operation")?;
                ensure!(operation.len() == 1);
                ensure!(operation.iter().all(|(kind, fields)| {
                    fields.is_object()
                        && matches!(
                            kind.as_str(),
                            "addSheet"
                                | "updateSpreadsheetProperties"
                                | "addNamedRange"
                                | "updateNamedRange"
                                | "updateSheetProperties"
                                | "updateDimensionProperties"
                                | "repeatCell"
                                | "setDataValidation"
                        )
                }));
            }
        }
        "/values:batchClear" => {
            let ranges = object
                .get("ranges")
                .and_then(Value::as_array)
                .context("missing Watchlist clear ranges")?;
            ensure!(object.len() == 1 && !ranges.is_empty());
            ensure!(
                ranges
                    .iter()
                    .all(|range| range.as_str().is_some_and(scoped_range))
            );
        }
        "/values:batchUpdate" => {
            let updates = object
                .get("data")
                .and_then(Value::as_array)
                .context("missing Watchlist updates")?;
            ensure!(
                object.len() == 2
                    && value["valueInputOption"] == "USER_ENTERED"
                    && !updates.is_empty()
            );
            ensure!(updates.iter().all(|update| {
                update["range"].as_str().is_some_and(scoped_range)
                    && update["values"].is_array()
                    && update.as_object().is_some_and(|fields| {
                        fields.keys().all(|key| {
                            matches!(key.as_str(), "range" | "values" | "majorDimension")
                        })
                    })
                    && update
                        .get("majorDimension")
                        .is_none_or(|dimension| dimension == "ROWS")
            }));
        }
        _ => anyhow::bail!("unreviewed Watchlist path"),
    }
    Ok(value)
}

pub(crate) async fn forward_watchlist(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let route = &broker.policy.route;
    let Route::WatchlistSheets {
        spreadsheet_id,
        placeholder,
        write,
        ..
    } = route
    else {
        anyhow::bail!("wrong workbook route");
    };
    ensure!(host == HOST);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let outbound = if req.method() == Method::GET {
        let url = target(route, req.uri())?;
        ensure!(body(req).await?.is_empty());
        broker.client.get(url)
    } else {
        ensure!(*write && req.method() == Method::POST);
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        let uri = req.uri().clone();
        let data = Limited::new(req.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("Watchlist request exceeds size limit"))?
            .to_bytes();
        let payload = watchlist_write(route, &uri, &data)?;
        broker
            .client
            .post(format!("https://{HOST}{}", uri.path()))
            .json(&payload)
    };
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=watchlist_sheets");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == lease);
    let Ok(result) = outbound.bearer_auth(value.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=watchlist_sheets status={}", status.as_u16());
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, 16 * 1024 * 1024).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    ensure!(data["spreadsheetId"] == *spreadsheet_id);
    ensure!(!data.to_string().contains(value.as_str()));
    Ok(response(200, data))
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

pub(crate) struct GoogleTokens {
    source: CliSource,
    client: reqwest::Client,
    mint_url: String,
    scope: &'static str,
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
            scope: SCOPE,
            cache: Mutex::new(None),
        }
    }

    pub(crate) fn with_write(mut self, write: bool) -> Self {
        if write {
            self.scope = WRITE_SCOPE;
        }
        self
    }
}

impl SecretSource for GoogleTokens {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self.cache.lock().await;
            if let Some(leaf) = &*slot
                && leaf.fresh()
            {
                return Ok(leaf.value.clone());
            }
            *slot = None;
            let record = self
                .source
                .read_record()
                .await
                .map_err(|_| anyhow::anyhow!("Google source lookup failed"))?;
            let leaf = refresh(&self.client, &record, &self.mint_url, self.scope).await?;
            let value = leaf.value.clone();
            *slot = Some(leaf);
            Ok(value)
        })
    }
}

async fn refresh(
    client: &reqwest::Client,
    record: &[u8],
    mint_url: &str,
    scope: &str,
) -> Result<Leaf> {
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
        google::valid_token(oauth.access_token),
        "invalid Google OAuth token"
    );
    google::mint(client, oauth.access_token, mint_url, scope).await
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
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use std::{
        convert::Infallible,
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[test]
    fn watchlist_targets_limit_workbook_and_operations() {
        let route = Route::WatchlistSheets {
            spreadsheet_id: "fixture".into(),
            service_account: "fixture@fixture.iam.gserviceaccount.com".into(),
            placeholder: "fixture_placeholder".into(),
            write: false,
        };
        let base = route.path();
        let metadata = format!("{base}?fields=spreadsheetId&includeGridData=false");
        assert!(target(&route, &metadata.parse().unwrap()).is_ok());
        assert!(
            target(
                &route,
                &format!("{metadata}&fields=spreadsheetId").parse().unwrap()
            )
            .is_err()
        );
        assert!(
            target(
                &route,
                &"/v4/spreadsheets/other?fields=spreadsheetId"
                    .parse()
                    .unwrap()
            )
            .is_err()
        );
        let range = "ranges=%27Watchlist%27%21A1%3AAL200";
        let batches = format!("{base}/values:batchGet?{range}");
        assert!(target(&route, &batches.parse().unwrap()).is_ok());
        assert!(
            target(
                &route,
                &format!("{batches}&majorDimension=COLUMNS").parse().unwrap()
            )
            .is_err()
        );
        assert!(
            target(
                &route,
                &format!("{base}/values:batchGet?{}", [range; 6].join("&"))
                    .parse()
                    .unwrap()
            )
            .is_err()
        );
        assert!(target(&route, &batches.replace("AL200", "AL201").parse().unwrap()).is_err());
        assert_eq!(route.methods(), &["GET"]);
        assert_eq!(watchlist_paths(&base, false).len(), 2);
        assert_eq!(watchlist_paths(&base, true).len(), 5);
        let update = format!("{base}/values:batchUpdate").parse().unwrap();
        let body = br#"{"valueInputOption":"USER_ENTERED","data":[{"range":"'Watchlist'!A4","values":[["fixture"]]}]}"#;
        assert!(watchlist_write(&route, &update, body).is_ok());
        let body = br#"{"valueInputOption":"USER_ENTERED","data":[{"range":"'Other'!A4","values":[["fixture"]]}]}"#;
        assert!(watchlist_write(&route, &update, body).is_err());
        let update = format!("{base}:batchUpdate").parse().unwrap();
        assert!(
            watchlist_write(
                &route,
                &update,
                br#"{"requests":[{"deleteSheet":{"sheetId":0}}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn price_sheet_routes_bind_metadata_and_batch_updates_to_one_workbook() {
        let policy: Policy = serde_json::from_value(json!({
            "project": Uuid::new_v4(), "bundle":"fixture", "bundle_id":Uuid::new_v4(),
            "service_id":Uuid::new_v4(), "service":"fixture", "issuer_uid":0,
            "max_seconds":600, "proxy":"127.0.0.1:19000",
            "source":{"project":Uuid::new_v4(),"environment":"prod","folder":"/","key":"GOOGLE_SHEETS_CREDENTIALS_JSON"},
            "route":{"kind":"price-sheets","spreadsheet_id":"fixture","service_account":"fixture@fixture.iam.gserviceaccount.com","placeholder":"fixture_placeholder","write":false}
        })).unwrap();
        policy.validate().unwrap();
        let route = &policy.route;
        let check =
            |route, method, uri: &str| price_target(route, &method, &uri.parse().unwrap()).is_ok();
        let metadata = "/v4/spreadsheets/fixture?fields=sheets.properties%28sheetId%2Ctitle%29";
        assert!(check(route, Method::GET, metadata));
        assert!(!check(
            route,
            Method::GET,
            "/v4/spreadsheets/fixture?fields=spreadsheetId&fields=spreadsheetId"
        ));
        assert!(!check(
            route,
            Method::GET,
            "/v4/spreadsheets/other?fields=spreadsheetId"
        ));
        let batch = "/v4/spreadsheets/fixture:batchUpdate";
        assert!(!check(route, Method::POST, batch));
        let mut writer = route.clone();
        if let Route::PriceSheets { write, .. } = &mut writer {
            *write = true;
        }
        assert!(check(&writer, Method::POST, batch));
        assert!(
            price_batch(br#"{"requests":[{"updateCells":{"fields":"userEnteredValue"}}]}"#).is_ok()
        );
        assert!(price_batch(br#"{"requests":[{"deleteSheet": {"sheetId":0}}]}"#).is_err());
    }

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
            policy.source.clone().unwrap(),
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
            source: crate::server::Upstream::Credential(Box::new(source)),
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
