//! Read-only Google Health for a pinned existing OAuth authorization.
use crate::{
    google::{self, Leaf},
    login::{CliSource, Login},
    policy::{Policy, Route},
    server::{Broker, Reply, Req, body, deny, header_one, response},
    source::{Secret, SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use hyper::{Method, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, future::Future, pin::Pin};
use time::{Date, Month, OffsetDateTime};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "health.googleapis.com";
pub(crate) const IDENTITY: &str = "/v4/users/me/identity";
pub(crate) const PLACEHOLDER: &str = "private_health_google_health_proxy_placeholder";
const BASE: &str = "/v4/users/me/dataTypes/";
const FAMILY: &str = "users/me/dataSourceFamilies/all-sources";
const OAUTH: &str = "https://oauth2.googleapis.com/token";
const USERINFO: &str = "https://openidconnect.googleapis.com/v1/userinfo";
const APPLICATION_KEY: &str = "HEALTHPILOT_GOOGLE_HEALTH_APPLICATION_JSON";
const SCOPES: [&str; 3] = [
    "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly",
    "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.readonly",
    "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
];
const RECONCILE: [(&str, &str, i64, &str); 6] = [
    (
        "daily-heart-rate-variability",
        "daily_heart_rate_variability.date",
        31,
        "10000",
    ),
    (
        "daily-resting-heart-rate",
        "daily_resting_heart_rate.date",
        31,
        "10000",
    ),
    (
        "heart-rate",
        "heart_rate.sample_time.civil_time",
        1,
        "10000",
    ),
    ("body-fat", "body_fat.sample_time.civil_time", 31, "10000"),
    ("weight", "weight.sample_time.civil_time", 31, "10000"),
    ("sleep", "sleep.interval.civil_end_time", 7, "25"),
];
const ROLLUP: [(&str, i64); 2] = [("steps", 31), ("total-calories", 14)];

pub(crate) fn paths() -> Vec<String> {
    std::iter::once(IDENTITY.to_owned())
        .chain(RECONCILE.map(|(metric, ..)| format!("{BASE}{metric}/dataPoints:reconcile")))
        .chain(ROLLUP.map(|(metric, _)| format!("{BASE}{metric}/dataPoints:dailyRollUp")))
        .collect()
}

fn date(value: &str) -> Option<Date> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
    {
        return None;
    }
    civil_date(
        value[..4].parse().ok()?,
        value[5..7].parse().ok()?,
        value[8..].parse().ok()?,
    )
}

fn civil_date(year: i32, month: u8, day: u8) -> Option<Date> {
    (1..=9999).contains(&year).then_some(())?;
    Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()
}

fn date_window(start: Option<Date>, end: Option<Date>, max_days: i64) -> bool {
    start
        .zip(end)
        .is_some_and(|(start, end)| (1..=max_days).contains(&(end - start).whole_days()))
}

fn filter(value: &str, field: &str, max_days: i64) -> bool {
    let Some((start, end)) = value.split_once(" AND ") else {
        return false;
    };
    let bound = |text: &str, operator| {
        text.strip_prefix(&format!("{field} {operator} \""))
            .and_then(|bound| bound.strip_suffix('"'))
            .and_then(date)
    };
    date_window(bound(start, ">="), bound(end, "<"), max_days)
}

fn page_token(value: &str) -> bool {
    (1..=4096).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Day {
    year: i32,
    month: u8,
    day: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    date: Day,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DayRange {
    start: Boundary,
    end: Boundary,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rollup {
    range: DayRange,
    window_size_days: u8,
    data_source_family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
}

fn checked_rollup(raw: &[u8], max_days: i64) -> Result<Rollup> {
    let rollup: Rollup = serde_json::from_slice(raw)?;
    let to_date = |boundary: &Boundary| {
        let day = &boundary.date;
        civil_date(day.year, day.month, day.day)
    };
    ensure!(date_window(
        to_date(&rollup.range.start),
        to_date(&rollup.range.end),
        max_days
    ));
    ensure!(rollup.window_size_days == 1 && rollup.data_source_family == FAMILY);
    ensure!(rollup.page_token.as_deref().is_none_or(page_token));
    Ok(rollup)
}

enum Request {
    Identity,
    Reconcile,
    Rollup(i64),
}

fn target(method: &Method, uri: &Uri) -> Result<(Url, Request)> {
    let path = uri.path();
    if path == IDENTITY {
        ensure!(method == Method::GET && uri.query().is_none());
        return Ok((
            Url::parse(&format!("https://{HOST}{IDENTITY}"))?,
            Request::Identity,
        ));
    }
    let suffix = path
        .strip_prefix(BASE)
        .context("unreviewed Google Health path")?;
    let (metric, action) = suffix
        .split_once('/')
        .context("missing Google Health operation")?;
    let mut url = Url::parse(&format!("https://{HOST}{path}"))?;
    match (method, action) {
        (&Method::GET, "dataPoints:reconcile") => {
            let (_, field, days, size) = RECONCILE
                .iter()
                .find(|(kind, ..)| metric == *kind)
                .context("unreviewed Google Health metric")?;
            let raw = uri.query().context("missing reconcile query")?;
            ensure!((1..=8192).contains(&raw.len()));
            let mut query = BTreeMap::new();
            for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
                ensure!(query.insert(key, value).is_none());
            }
            ensure!(query.len() == 3 + usize::from(query.contains_key("pageToken")));
            ensure!(
                query
                    .get("filter")
                    .is_some_and(|value| filter(value, field, *days))
            );
            ensure!(query.get("pageSize").is_some_and(|value| value == *size));
            ensure!(
                query
                    .get("dataSourceFamily")
                    .is_some_and(|value| value == FAMILY)
            );
            ensure!(query.get("pageToken").is_none_or(|value| page_token(value)));
            url.query_pairs_mut().extend_pairs(query);
            Ok((url, Request::Reconcile))
        }
        (&Method::POST, "dataPoints:dailyRollUp") => {
            ensure!(uri.query().is_none());
            let (_, days) = ROLLUP
                .iter()
                .find(|(kind, _)| metric == *kind)
                .context("unreviewed Google Health rollup")?;
            Ok((url, Request::Rollup(*days)))
        }
        _ => anyhow::bail!("unreviewed Google Health method"),
    }
}

#[derive(Deserialize)]
struct Application<'a> {
    client_id: &'a str,
    client_secret: &'a str,
}

#[derive(Deserialize)]
struct Saved<'a> {
    profile_slug: &'a str,
    client_id: &'a str,
    account: &'a str,
    subject: &'a str,
    health_user_id: &'a str,
    refresh_token: &'a str,
    #[serde(borrow)]
    scopes: Vec<&'a str>,
}

#[derive(Deserialize)]
struct Minted<'a> {
    access_token: &'a str,
    token_type: &'a str,
    expires_in: i64,
    scope: Option<&'a str>,
    refresh_token: Option<&'a str>,
}

fn approved_scopes(scopes: &[&str]) -> bool {
    SCOPES.iter().all(|scope| scopes.contains(scope))
        && scopes.iter().all(|scope| {
            SCOPES.contains(scope)
                || matches!(
                    *scope,
                    "openid" | "email" | "https://www.googleapis.com/auth/userinfo.email"
                )
        })
}

pub(crate) struct Tokens {
    application: CliSource,
    authorization: CliSource,
    client: reqwest::Client,
    profile: String,
    client_id: String,
    health_user_id: String,
    cache: Mutex<Option<Leaf>>,
}

impl Tokens {
    pub(crate) fn new(policy: &Policy, login: Login, client: reqwest::Client) -> Result<Self> {
        let Route::GoogleHealthRead {
            profile,
            client_id,
            health_user_id,
            ..
        } = &policy.route
        else {
            anyhow::bail!("wrong Google Health policy");
        };
        let authorization = policy.reference()?.clone();
        let mut application = authorization.clone();
        application.key = APPLICATION_KEY.into();
        Ok(Self {
            application: CliSource::new(login.clone(), application, policy.issuer_uid)?,
            authorization: CliSource::new(login, authorization, policy.issuer_uid)?,
            client,
            profile: profile.clone(),
            client_id: client_id.clone(),
            health_user_id: health_user_id.clone(),
            cache: Mutex::new(None),
        })
    }

    async fn refresh(&self) -> Result<Leaf> {
        let (application_record, authorization_record) = tokio::try_join!(
            self.application.read_record(),
            self.authorization.read_record()
        )?;
        let application: Application<'_> = serde_json::from_slice(&application_record)?;
        let saved: Saved<'_> = serde_json::from_slice(&authorization_record)?;
        ensure!(saved.profile_slug == self.profile && saved.health_user_id == self.health_user_id);
        ensure!(application.client_id == self.client_id && saved.client_id == self.client_id);
        ensure!(!saved.subject.is_empty() && crate::gmail::valid_account(saved.account));
        ensure!(approved_scopes(&saved.scopes));
        ensure!(
            google::valid_token(application.client_secret)
                && google::valid_token(saved.refresh_token)
        );
        let started = OffsetDateTime::now_utc();
        let reply = self
            .client
            .post(OAUTH)
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", application.client_id),
                ("client_secret", application.client_secret),
                ("refresh_token", saved.refresh_token),
            ])
            .send()
            .await?;
        ensure!(
            reply.status() == 200,
            "Google Health OAuth renewal rejected"
        );
        let raw = Zeroizing::new(limited(reply, 32_768).await?);
        let minted: Minted<'_> = serde_json::from_slice(&raw)?;
        ensure!(
            google::valid_token(minted.access_token)
                && minted.token_type.eq_ignore_ascii_case("bearer")
        );
        ensure!((360..=7200).contains(&minted.expires_in));
        ensure!(
            minted
                .refresh_token
                .is_none_or(|token| token == saved.refresh_token),
            "Google Health renewal requires trusted rotation"
        );
        ensure!(
            minted
                .scope
                .is_none_or(|scope| approved_scopes(&scope.split_whitespace().collect::<Vec<_>>()))
        );
        let identity_url = format!("https://{HOST}{IDENTITY}");
        let identity = |url| async move {
            let reply = self
                .client
                .get(url)
                .bearer_auth(minted.access_token)
                .send()
                .await?;
            ensure!(reply.status() == 200, "Google Health identity check failed");
            Ok::<Value, anyhow::Error>(serde_json::from_slice(&limited(reply, 8192).await?)?)
        };
        let (user, health) = tokio::try_join!(identity(USERINFO), identity(identity_url.as_str()))?;
        ensure!(user["sub"] == saved.subject && user["email"] == saved.account);
        ensure!(health["healthUserId"] == self.health_user_id);
        Leaf::from_expiry(
            minted.access_token,
            started + time::Duration::seconds(minted.expires_in),
        )
    }
}

impl SecretSource for Tokens {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut cache = self.cache.lock().await;
            if let Some(leaf) = &*cache
                && leaf.fresh()
            {
                return Ok(leaf.value.clone());
            }
            *cache = None;
            let leaf = self.refresh().await?;
            let value = leaf.value.clone();
            *cache = Some(leaf);
            Ok(value)
        })
    }
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GoogleHealthRead {
        health_user_id,
        placeholder,
        ..
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong Google Health route");
    };
    ensure!(host == HOST);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let (url, operation) = target(req.method(), req.uri())?;
    let mut outbound = broker.client.request(req.method().clone(), url);
    if let Request::Rollup(max_days) = operation {
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        outbound = outbound.json(&checked_rollup(&body(req).await?, max_days)?);
    } else {
        ensure!(body(req).await?.is_empty());
    }
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=google_health");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == lease);
    let Ok(result) = outbound.bearer_auth(value.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let limit = if matches!(operation, Request::Identity) {
        8192
    } else {
        32 * 1024 * 1024
    };
    let raw = limited(result, limit).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    ensure!(data.is_object() && !data.to_string().contains(value.as_str()));
    if matches!(operation, Request::Identity) {
        ensure!(data["healthUserId"] == *health_user_id);
        return Ok(response(
            200,
            serde_json::json!({"healthUserId":health_user_id}),
        ));
    }
    Ok(response(200, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reconcile_uri(metric: &str, expression: &str, size: &str) -> Uri {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filter", expression)
            .append_pair("pageSize", size)
            .append_pair("dataSourceFamily", FAMILY)
            .finish();
        format!("{BASE}{metric}/dataPoints:reconcile?{query}")
            .parse()
            .unwrap()
    }

    #[test]
    fn reconcile_requests_are_read_only_and_bounded() {
        let weight = "weight.sample_time.civil_time";
        let good = format!(r#"{weight} >= "2026-03-01" AND {weight} < "2026-04-01""#);
        assert!(target(&Method::GET, &reconcile_uri("weight", &good, "10000")).is_ok());
        assert!(target(&Method::GET, &reconcile_uri("weight", &good, "10001")).is_err());
        assert!(target(&Method::GET, &reconcile_uri("body-fat", &good, "10000")).is_err());
        for invalid in [
            good.replace("2026-04-01", "2026-04-02"),
            good.replace("2026-03-01", "2026-02-29"),
            good.replace(" AND ", " OR "),
        ] {
            assert!(target(&Method::GET, &reconcile_uri("weight", &invalid, "10000")).is_err());
        }
        let other_user = reconcile_uri("weight", &good, "10000")
            .to_string()
            .replace("/me/", "/123/");
        assert!(target(&Method::GET, &other_user.parse().unwrap()).is_err());
        let duplicate = format!("{}&pageSize=10000", reconcile_uri("weight", &good, "10000"));
        assert!(target(&Method::GET, &duplicate.parse().unwrap()).is_err());
        assert!(
            target(
                &Method::POST,
                &format!("{BASE}weight/dataPoints:batchDelete")
                    .parse()
                    .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn rollups_and_oauth_scope_have_closed_boundaries() {
        let payload = serde_json::json!({
            "range":{
                "start":{"date":{"year":2026,"month":3,"day":1}},
                "end":{"date":{"year":2026,"month":3,"day":15}}
            },
            "windowSizeDays":1,
            "dataSourceFamily": FAMILY,
            "pageToken":"fixture"
        });
        assert!(checked_rollup(&serde_json::to_vec(&payload).unwrap(), 14).is_ok());
        let mut bad = payload.clone();
        bad["windowSizeDays"] = serde_json::json!(2);
        assert!(checked_rollup(&serde_json::to_vec(&bad).unwrap(), 14).is_err());
        bad = payload;
        bad["range"]["end"]["date"]["day"] = serde_json::json!(16);
        assert!(checked_rollup(&serde_json::to_vec(&bad).unwrap(), 14).is_err());
        assert!(approved_scopes(&SCOPES));
        assert!(!approved_scopes(&SCOPES[0..2]));
        assert!(!approved_scopes(&[
            SCOPES[0], SCOPES[1], SCOPES[2], "write"
        ]));
    }
}
