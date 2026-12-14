//! Code updates and preflight checks for one existing Cloudflare relay.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Uri, header};
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) const HOST: &str = "api.cloudflare.com";
pub(crate) const VERIFY: &str = "/client/v4/user/tokens/verify";
const INHERITED: &[&str] = &[
    "GITHUB_APP_ID",
    "GITHUB_INSTALLATION_ID",
    "GITHUB_APP_PRIVATE_KEY",
    "INFISICAL_WEBHOOK_SIGNING_KEYS",
];

fn worker_path(account: &str, worker: &str) -> String {
    format!("/client/v4/accounts/{account}/workers/scripts/{worker}")
}

pub(crate) fn paths(account: &str, worker: &str, deploy: bool) -> Vec<String> {
    let script = worker_path(account, worker);
    let mut paths = vec![
        VERIFY.into(),
        format!("/client/v4/accounts/{account}/subscriptions"),
        format!("{script}/secrets"),
    ];
    if deploy {
        paths.extend([format!("{script}/subdomain"), script]);
    }
    paths
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Verify,
    Subscriptions,
    Bindings,
    Upload,
    Subdomain,
}

fn operation(
    method: &Method,
    uri: &Uri,
    account: &str,
    worker: &str,
    deploy: bool,
) -> Result<Operation> {
    let path = uri.path();
    let script = worker_path(account, worker);
    Ok(match (method, uri.query()) {
        (&Method::GET, None) if path == VERIFY => Operation::Verify,
        (&Method::GET, None) if path == format!("/client/v4/accounts/{account}/subscriptions") => {
            Operation::Subscriptions
        }
        (&Method::GET, None) if path == format!("{script}/secrets") => Operation::Bindings,
        (&Method::PUT, Some("bindings_inherit=strict")) if deploy && path == script => {
            Operation::Upload
        }
        (&Method::POST, None) if deploy && path == format!("{script}/subdomain") => {
            Operation::Subdomain
        }
        _ => anyhow::bail!("unreviewed Cloudflare relay operation"),
    })
}

fn metadata(raw: &str) -> Result<Value> {
    let data: Value = serde_json::from_str(raw)?;
    let date = data["compatibility_date"]
        .as_str()
        .context("missing compatibility date")?;
    let parts: Vec<_> = date.split('-').collect();
    ensure!(
        parts.len() == 3
            && parts.iter().zip([4, 2, 2]).all(|(value, width)| {
                value.len() == width && value.bytes().all(|byte| byte.is_ascii_digit())
            })
    );
    let expected_bindings: Vec<_> = std::iter::once(
        json!({"type":"durable_object_namespace","name":"DISPATCH","class_name":"DispatchState"}),
    )
    .chain(
        INHERITED
            .iter()
            .map(|name| json!({"type":"inherit","name":name})),
    )
    .collect();
    ensure!(
        data == json!({
            "main_module":"worker.mjs", "compatibility_date":date, "bindings":expected_bindings,
            "keep_bindings":["secret_text"],
            "observability":{"enabled":true,"head_sampling_rate":1,
                "logs":{"enabled":true,"invocation_logs":false,"redact_query_string":true}}
        })
    );
    Ok(data)
}

fn multipart(content_type: &str, raw: &[u8]) -> Result<bytes::Bytes> {
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .context("expected relay upload")?;
    let marker = boundary
        .strip_prefix("relay-")
        .context("expected relay boundary")?;
    ensure!(
        marker.len() == 48
            && marker
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let text = std::str::from_utf8(raw)?;
    let parts = text
        .strip_prefix(&format!("--{boundary}\r\n"))
        .and_then(|text| text.strip_suffix(&format!("\r\n--{boundary}--\r\n")))
        .context("invalid upload framing")?;
    let separator = format!("\r\n--{boundary}\r\n");
    let mut parts = parts.split(&separator);
    let mut canonical = String::new();
    for (name, mime) in [
        ("metadata", "application/json"),
        ("worker.mjs", "application/javascript+module"),
        ("targets.mjs", "application/javascript+module"),
    ] {
        let expected = format!(
            "Content-Disposition: form-data; name=\"{name}\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n"
        );
        let part = parts
            .next()
            .and_then(|part| part.strip_prefix(&expected))
            .context("invalid relay upload part")?;
        ensure!(!part.is_empty() && !part.contains(boundary));
        canonical.push_str(&format!("--{boundary}\r\n{expected}"));
        if name == "metadata" {
            canonical.push_str(&metadata(part)?.to_string());
        } else {
            canonical.push_str(part);
        }
        canonical.push_str("\r\n");
    }
    ensure!(parts.next().is_none());
    canonical.push_str(&format!("--{boundary}--\r\n"));
    Ok(canonical.into())
}

fn sanitized(kind: Operation, data: Value) -> Result<Value> {
    ensure!(data.is_object());
    if data["success"] != true {
        return Ok(json!({"success":false}));
    }
    let result = &data["result"];
    let filtered = match kind {
        Operation::Verify => {
            json!({"status":result.get("status").context("missing token status")?})
        }
        Operation::Subscriptions => {
            let plans = result.as_array().context("missing subscription metadata")?;
            Value::Array(plans.iter().map(|plan| json!({
                "state":plan["state"], "price":plan["price"], "rate_plan":{"id":plan["rate_plan"]["id"]}
            })).collect())
        }
        Operation::Bindings => {
            let bindings = result.as_array().context("missing binding metadata")?;
            Value::Array(
                bindings
                    .iter()
                    .map(|binding| json!({"name":binding["name"],"type":binding["type"]}))
                    .collect(),
            )
        }
        Operation::Upload | Operation::Subdomain => Value::Null,
    };
    Ok(json!({"success":true,"result":filtered}))
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::CloudflareRelay {
        account,
        worker,
        placeholder,
        deploy,
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong Cloudflare route");
    };
    ensure!(
        host == HOST && header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}")
    );
    for name in ["origin", "cookie", "content-encoding", "transfer-encoding"] {
        ensure!(!req.headers().contains_key(name));
    }
    let method = req.method().clone();
    let kind = operation(&method, req.uri(), account, worker, *deploy)?;
    let target = format!(
        "https://{HOST}{}",
        req.uri()
            .path_and_query()
            .context("missing Cloudflare path")?
    );
    let mut outbound = broker.client.request(method.clone(), &target);
    if method == Method::GET {
        ensure!(crate::server::body(req).await?.is_empty());
    } else {
        let content_type = header_one(&req, header::CONTENT_TYPE)?.to_owned();
        let bound = if kind == Operation::Upload {
            8 * 1024 * 1024
        } else {
            128
        };
        let raw = Limited::new(req.into_body(), bound)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("Cloudflare request exceeds its size limit"))?
            .to_bytes();
        if kind == Operation::Upload {
            outbound = outbound
                .header(header::CONTENT_TYPE, &content_type)
                .body(multipart(&content_type, &raw)?);
        } else {
            let expected = json!({"enabled":true,"previews_enabled":false});
            ensure!(
                content_type == "application/json"
                    && serde_json::from_slice::<Value>(&raw)? == expected
            );
            outbound = outbound.json(&expected);
        }
    }
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=cloudflare_relay");
        return Ok(deny(502));
    };
    ensure!(
        !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
            && broker.auth(lease)? == id
    );
    let request = outbound.bearer_auth(value.as_str()).build()?;
    ensure!(request.url().as_str() == target);
    let Ok(result) = broker.client.execute(request).await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=cloudflare_relay method={method} status={}",
        status.as_u16()
    );
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let data = serde_json::from_slice(&limited(result, 1024 * 1024).await?)?;
    let output = sanitized(kind, data)?;
    ensure!(!output.to_string().contains(value.as_str()));
    Ok(response(status.as_u16(), output))
}
