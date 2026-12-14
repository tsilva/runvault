use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, full, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, StatusCode, header};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

pub(crate) const HOST: &str = "api.wandb.ai";
pub(crate) const API_METHODS: &[&str] =
    &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const API_BYTES: usize = 64 * 1024 * 1024;
const API_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "content-type",
    "content-encoding",
    "content-range",
    "content-md5",
    "range",
    "if-range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "user-agent",
    "x-wandb-username",
    "x-wandb-user-email",
];
const API_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-range",
    "content-disposition",
    "accept-ranges",
    "etag",
    "last-modified",
    "retry-after",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
];
const MAX_BYTES: usize = 1024 * 1024;
const IDENTITY: &str = "query ScummBenchIdentityCheck { viewer { id } }";
const UPSERT: &str = r#"mutation ScummBenchRun($name: String!, $project: String!, $entity: String!, $config: JSONString!) {
  upsertBucket(input: {name: $name, modelName: $project, entityName: $entity, config: $config, state: "running"}) {
    bucket { name }
  }
}"#;
const METADATA: &[&str] = &[
    "run_id",
    "official_eligible",
    "scummvm_game_id",
    "kind",
    "suite",
    "task_id",
    "task_sha256",
    "game",
    "track",
    "category",
    "agent_label",
    "agent_config_sha256",
    "scummbench_commit",
    "backend_commit",
    "scummbench_dirty",
    "backend_dirty",
];
const METRICS: &[&str] = &[
    "_step",
    "_timestamp",
    "_runtime",
    "elapsed_ms",
    "success",
    "usage/decisions",
    "usage/submitted_actions",
    "usage/action_sequences",
    "usage/observations",
    "usage/requested_wait_ticks",
    "usage/requested_wait_ms",
    "usage/tool_calls",
    "usage/tool_errors",
];
const STATUSES: &[&str] = &[
    "in_progress",
    "success",
    "failure",
    "budget_exhausted",
    "invalid_agent",
    "infrastructure_error",
    "stopped",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upsert {
    query: String,
    variables: Run,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    entity: String,
    project: String,
    name: String,
    config: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileStream {
    files: Files,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Files {
    #[serde(rename = "wandb-history.jsonl")]
    history: Chunk,
    #[serde(rename = "wandb-summary.json")]
    summary: Chunk,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    offset: u64,
    content: Vec<String>,
}

fn run_id(s: &str) -> bool {
    Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s)
}

fn valid_row(line: &str) -> bool {
    let Ok(Value::Object(row)) = serde_json::from_str(line) else {
        return false;
    };
    row.iter().all(|(key, value)| match key.as_str() {
        "status" => value.as_str().is_some_and(|s| STATUSES.contains(&s)),
        "reason" => value.as_str().is_some_and(|s| {
            (1..=80).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
        }),
        key => {
            METRICS.contains(&key)
                && (value.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
                    || key == "success" && value.is_null())
        }
    })
}

fn validate_request(path: &str, data: &Value, projects: &[String]) -> Result<bool> {
    let object = data.as_object().context("missing W&B request object")?;
    if path == "/graphql" {
        if object.len() == 1 && data["query"] == IDENTITY {
            return Ok(true);
        }
        let Upsert {
            query,
            variables: run,
        } = serde_json::from_value(data.clone())?;
        ensure!(query == UPSERT && run.entity == "tsilva" && projects.contains(&run.project));
        ensure!(run_id(&run.name));
        let metadata: serde_json::Map<String, Value> = serde_json::from_str(&run.config)?;
        ensure!(
            metadata.get("run_id").and_then(|v| v["value"].as_str()) == Some(run.name.as_str())
        );
        ensure!(
            metadata
                .get("official_eligible")
                .and_then(|v| v["value"].as_bool())
                == Some(false)
        );
        ensure!(
            metadata
                .get("scummvm_game_id")
                .and_then(|v| v["value"].as_str())
                == run.project.strip_prefix("scummbench-")
        );
        ensure!(metadata.iter().all(|(key, entry)| {
            METADATA.contains(&key.as_str())
                && entry.as_object().is_some_and(|v| v.len() == 1)
                && (entry["value"].is_boolean()
                    || entry["value"]
                        .as_str()
                        .is_some_and(|s| s.encode_utf16().count() <= 200))
        }));
        return Ok(false);
    }
    let (project, run) = path
        .strip_prefix("/files/tsilva/")
        .and_then(|p| p.strip_suffix("/file_stream"))
        .and_then(|p| p.split_once('/'))
        .context("unreviewed W&B target")?;
    ensure!(projects.iter().any(|allowed| allowed == project) && run_id(run));
    if data["complete"] == true {
        ensure!(object.len() == 2 && matches!(data["exitcode"].as_u64(), Some(0 | 1)));
    } else {
        let stream: FileStream = serde_json::from_value(data.clone())?;
        ensure!(stream.files.summary.offset == 0 && stream.files.summary.content.len() == 1);
        for chunk in [stream.files.history, stream.files.summary] {
            ensure!(
                chunk.offset <= 9_007_199_254_740_991 && (1..=64).contains(&chunk.content.len())
            );
            ensure!(chunk.content.iter().all(|line| valid_row(line)));
        }
    }
    Ok(false)
}

pub(crate) async fn forward(
    b: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::ScummbenchWandb {
        placeholder,
        projects,
    } = &b.policy.route
    else {
        anyhow::bail!("wrong W&B route");
    };
    ensure!(host == HOST && req.method() == Method::POST && req.uri().query().is_none());
    ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
    let expected = STANDARD.encode(format!("api:{placeholder}"));
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Basic {expected}"));
    let path = req.uri().path().to_owned();
    let body = Limited::new(req.into_body(), MAX_BYTES)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("W&B request exceeds its size limit"))?
        .to_bytes();
    let data: Value = serde_json::from_slice(&body)?;
    let check = validate_request(&path, &data, projects)?;
    let Ok(secret) = b.source.resolve().await else {
        eprintln!("event=source_failed provider=scummbench_wandb");
        return Ok(deny(502));
    };
    let key = secret.as_str();
    ensure!(
        !key.is_empty()
            && key.len() <= 4096
            && !key.chars().any(|c| c.is_whitespace() || c.is_control())
    );
    ensure!(b.auth(token)? == lease);
    let Ok(result) = b
        .client
        .post(format!("https://{HOST}{path}"))
        .basic_auth("api", Some(key))
        .json(&data)
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=scummbench_wandb status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, MAX_BYTES).await?;
    let text = std::str::from_utf8(&raw)?;
    let basic = zeroize::Zeroizing::new(
        STANDARD.encode(zeroize::Zeroizing::new(format!("api:{key}")).as_bytes()),
    );
    ensure!(!text.contains(key) && !text.contains(basic.as_str()));
    let value: Value = serde_json::from_str(text)?;
    if check {
        ensure!(
            value["data"]["viewer"]["id"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        );
    }
    Ok(response(status.as_u16(), value))
}

fn api_target(url: &url::Url) -> bool {
    url.scheme() == "https"
        && url.host_str() == Some(HOST)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

pub(crate) async fn forward_api(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::WandbApi { placeholder } = &broker.policy.route else {
        anyhow::bail!("wrong W&B route");
    };
    let method = req.method().clone();
    ensure!(host == HOST && API_METHODS.contains(&method.as_str()));
    let basic = STANDARD.encode(format!("api:{placeholder}"));
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Basic {basic}"));
    for name in ["cookie", "x-api-key", "api-key"] {
        ensure!(!req.headers().contains_key(name));
    }
    let target = format!(
        "https://{HOST}{}",
        req.uri().path_and_query().context("missing W&B target")?
    );
    let parsed = url::Url::parse(&target)?;
    ensure!(target.len() <= 16_384 && api_target(&parsed) && parsed.as_str() == target);
    let mut outbound = broker
        .client
        .request(method.clone(), parsed.clone())
        .header(header::ACCEPT_ENCODING, "identity");
    for name in API_REQUEST_HEADERS {
        let name = header::HeaderName::from_static(name);
        if req.headers().contains_key(&name) {
            outbound = outbound.header(name.clone(), header_one(&req, name)?);
        }
    }
    let body = Limited::new(req.into_body(), API_BYTES)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("W&B request exceeds its size limit"))?
        .to_bytes();
    if matches!(method, Method::GET | Method::HEAD) {
        ensure!(body.is_empty());
    }
    if !body.is_empty() {
        outbound = outbound.body(body);
    }
    let Ok(secret) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=wandb_api");
        return Ok(deny(502));
    };
    let key = secret.as_str();
    ensure!(
        !key.is_empty() && key.len() <= 4096 && key.bytes().all(|byte| byte.is_ascii_graphic())
    );
    ensure!(broker.auth(token)? == lease);
    let Ok(upstream) = outbound.basic_auth("api", Some(key)).send().await else {
        return Ok(deny(502));
    };
    let status = upstream.status();
    eprintln!("event=wandb_api status={}", status.as_u16());
    let encoded = zeroize::Zeroizing::new(
        STANDARD.encode(zeroize::Zeroizing::new(format!("api:{key}")).as_bytes()),
    );
    let safe = |data: &[u8]| {
        [key.as_bytes(), encoded.as_bytes()]
            .iter()
            .all(|part| !data.windows(part.len()).any(|sample| sample == *part))
    };
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    for name in API_RESPONSE_HEADERS {
        if let Some(value) = upstream.headers().get(*name) {
            ensure!(safe(value.as_bytes()));
            reply = reply.header(*name, value);
        }
    }
    if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
        let location = upstream
            .headers()
            .get(header::LOCATION)
            .context("missing W&B redirect")?;
        ensure!(safe(location.as_bytes()) && api_target(&parsed.join(location.to_str()?)?));
        return Ok(reply
            .header(header::LOCATION, location)
            .body(full(Bytes::new()))?);
    }
    if method == Method::HEAD {
        if let Some(length) = upstream.headers().get(header::CONTENT_LENGTH) {
            ensure!(length.to_str()?.parse::<u64>().is_ok());
            reply = reply.header(header::CONTENT_LENGTH, length);
        }
        return Ok(reply.body(full(Bytes::new()))?);
    }
    ensure!(
        upstream
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .all(|value| value == "identity")
    );
    let raw = limited(upstream, API_BYTES).await?;
    ensure!(safe(&raw));
    Ok(reply.body(full(Bytes::from(raw)))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn limits_scummbench_to_its_viewer_run_and_scalar_operations() {
        let projects = ["scummbench-queen".to_owned()];
        assert!(validate_request("/graphql", &json!({"query": IDENTITY}), &projects).unwrap());
        assert!(
            validate_request(
                "/graphql",
                &json!({"query": "mutation { deleteRun }"}),
                &projects
            )
            .is_err()
        );
        let run = "c20bb8ab-5214-407d-b1ef-a0232a3c3724";
        let metadata = json!({"run_id":{"value":run},"scummvm_game_id":{"value":"queen"}, "official_eligible":{"value":false}});
        let upsert = json!({"query":UPSERT,"variables":{"name":run,"entity":"tsilva","project":projects[0],"config":metadata.to_string()}});
        assert!(!validate_request("/graphql", &upsert, &projects).unwrap());
        let path = format!("/files/tsilva/scummbench-queen/{run}/file_stream");
        let mut files = json!({"files":{"wandb-history.jsonl":{"content":["{\"_step\":0}"],"offset":0},"wandb-summary.json":{"content":["{\"status\":\"in_progress\"}"],"offset":0}}});
        assert!(!validate_request(&path, &files, &projects).unwrap());
        assert!(validate_request(&path.replace("queen", "sky"), &files, &projects).is_err());
        files["files"]["wandb-history.jsonl"]["content"][0] = json!("{\"media\":\"image\"}");
        assert!(validate_request(&path, &files, &projects).is_err());
        assert!(
            !validate_request(&path, &json!({"complete":true,"exitcode":0}), &projects).unwrap()
        );
    }
}
