//! Authenticate one Apps Script deployment and collect its count-only receipt.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, body, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use hyper::{Method, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) const HOST: &str = "script.google.com";
const RESPONSE_URL: &str = "https://script.googleusercontent.com/macros/echo?";

pub(crate) fn hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn deployment(uri: &Uri, sha256: &str) -> bool {
    let path = uri.path();
    uri.query().is_none()
        && path
            .strip_prefix("/macros/s/")
            .and_then(|value| value.strip_suffix("/exec"))
            .is_some_and(|id| {
                (1..=256).contains(&id.len())
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        && format!("{:x}", Sha256::digest(path.as_bytes())) == sha256
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Check,
    Flush,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Trigger<'a> {
    action: Action,
    timestamp: i64,
    request_id: &'a str,
    token: &'a str,
}

fn result(action: Action, value: Value) -> Result<Value> {
    let status = value["status"].as_str().context("missing webhook status")?;
    let ok = value["ok"].as_bool().context("missing webhook result")?;
    match (action, status, ok) {
        (_, "unauthorized" | "busy" | "already_used" | "failed_or_unknown", false)
        | (Action::Check, "authenticated", true) => Ok(json!({"ok":ok,"status":status})),
        (Action::Flush, "complete" | "partial_failure" | "more_may_remain", _) => {
            let imported = value["imported"].as_u64().context("invalid import count")?;
            let errors = value["errors"].as_u64().context("invalid error count")?;
            let warnings = value["warnings"]
                .as_u64()
                .context("invalid warning count")?;
            ensure!(
                [imported, errors, warnings]
                    .into_iter()
                    .all(|n| n <= 9_007_199_254_740_991)
            );
            ensure!(ok == (status == "complete") && (!ok || (errors == 0 && warnings == 0)));
            Ok(
                json!({"ok":ok,"status":status,"imported":imported,"errors":errors,"warnings":warnings}),
            )
        }
        _ => anyhow::bail!("unrecognized webhook result"),
    }
}

fn redirect(reply: &reqwest::Response, secret: &str) -> Result<url::Url> {
    ensure!(matches!(reply.status().as_u16(), 302 | 303));
    let mut entries = reply.headers().get_all(header::LOCATION).iter();
    let raw = entries
        .next()
        .context("missing Google redirect")?
        .to_str()?;
    ensure!(entries.next().is_none() && !raw.contains(secret));
    let query = raw
        .strip_prefix(RESPONSE_URL)
        .context("unexpected Google redirect")?;
    ensure!(
        (1..=8192).contains(&query.len())
            && !query.bytes().any(|byte| byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(byte, b'#' | b'\\'))
    );
    let target = url::Url::parse(raw)?;
    ensure!(target.as_str() == raw);
    Ok(target)
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GmailObsidianWebhook {
        deployment_path_sha256,
        placeholder,
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong webhook route");
    };
    ensure!(
        host == HOST
            && req.method() == Method::POST
            && deployment(req.uri(), deployment_path_sha256)
    );
    ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
    for name in [
        "authorization",
        "cookie",
        "content-encoding",
        "transfer-encoding",
        "origin",
    ] {
        ensure!(!req.headers().contains_key(name));
    }
    let destination = format!("https://{HOST}{}", req.uri().path());
    let raw = body(req).await?;
    ensure!(raw.len() <= 1024);
    let trigger: Trigger<'_> = serde_json::from_slice(&raw)?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    ensure!(
        hex(trigger.request_id, 32)
            && trigger.token == placeholder
            && (now - 120..=now + 30).contains(&trigger.timestamp)
    );
    let timeout = Duration::from_secs(if trigger.action == Action::Check {
        27
    } else {
        410
    });
    let exchange = async {
        let Ok(value) = broker.source.resolve().await else {
            eprintln!("event=source_failed provider=gmail_obsidian");
            return Ok(deny(502));
        };
        ensure!(hex(value.as_str(), 64) && broker.auth(lease)? == id);
        let trigger = Trigger {
            token: value.as_str(),
            ..trigger
        };
        let request = broker
            .client
            .post(&destination)
            .header(header::ACCEPT, "application/json")
            .json(&trigger)
            .build()?;
        ensure!(request.url().as_str() == destination);
        let Ok(mut reply) = broker.client.execute(request).await else {
            return Ok(deny(502));
        };
        if reply.status().is_redirection() {
            let target = redirect(&reply, value.as_str())?;
            ensure!(broker.auth(lease)? == id);
            let Ok(next) = broker
                .client
                .get(target)
                .header(header::ACCEPT, "application/json")
                .send()
                .await
            else {
                return Ok(deny(502));
            };
            reply = next;
        }
        let status = reply.status();
        eprintln!("event=gmail_obsidian status={}", status.as_u16());
        if !status.is_success() {
            return Ok(deny(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            }));
        }
        let raw = limited(reply, 8192).await?;
        let output = result(trigger.action, serde_json::from_slice(&raw)?)?;
        ensure!(broker.auth(lease)? == id);
        Ok(response(status.as_u16(), output))
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .unwrap_or_else(|_| Ok(deny(502)))
}
