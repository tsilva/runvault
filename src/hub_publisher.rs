//! Authenticate the private dataset gateway without exposing the Hub token to its SDK.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, full, header_one},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, Uri, header};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    time::Duration,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

const CONTROL_LIMIT: usize = 8 * 1024 * 1024;
const UPLOAD_LIMIT: usize = 64 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
static REQUESTS: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Identity,
    Control,
    DatasetCard,
    Transfer,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn repository(value: &str) -> bool {
    (1..=96).contains(&value.len())
        && (value.as_bytes()[0].is_ascii_alphanumeric() || value.as_bytes()[0] == b'_')
        && !value.contains("..")
        && !value.ends_with(".git")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn benchmark_version(value: &str) -> bool {
    let Some(value) = value.strip_prefix('v') else {
        return false;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let (version, post) = value.split_once(".post").unwrap_or((value, ""));
    value.len() <= 64
        && (version == value || digits(post))
        && version.split('.').count() == 3
        && version.split('.').all(digits)
}

fn benchmark_operation(
    method: &Method,
    uri: &Uri,
    owner: &str,
    dataset: &str,
) -> Option<Operation> {
    use Operation::*;

    if uri.query().is_some() {
        return None;
    }
    if let Some(tail) = uri
        .path()
        .strip_prefix(&format!("/api/datasets/{owner}/{dataset}"))
    {
        let allowed = match (method, tail) {
            (&Method::GET, "" | "/revision/main")
            | (&Method::POST, "/preupload/main" | "/commit/main") => true,
            (&Method::GET, tail) => tail
                .strip_prefix("/revision/")
                .is_some_and(benchmark_version),
            (&Method::POST, tail) => tail
                .strip_prefix("/tag/")
                .is_some_and(|commit| hex(commit, 40)),
            _ => false,
        };
        return allowed.then_some(Control);
    }
    if method == Method::POST
        && uri.path() == format!("/datasets/{owner}/{dataset}.git/info/lfs/objects/batch")
    {
        return Some(Control);
    }
    match (method, uri.path()) {
        (&Method::GET, crate::hub::IDENTITY) => Some(Identity),
        (&Method::POST, "/api/repos/create" | "/api/validate-yaml") => Some(Control),
        (&Method::POST | &Method::PUT, path)
            if path
                .strip_prefix("/runbox-lfs/")
                .is_some_and(|handle| hex(handle, 48)) =>
        {
            Some(Transfer)
        }
        _ => None,
    }
}

fn operation(method: &Method, uri: &Uri, owner: &str, replace_shards: bool) -> Option<Operation> {
    use Operation::*;

    let path: Vec<_> = uri.path().split('/').collect();
    let query = uri.query();
    match (method, path.as_slice()) {
        (&Method::GET, ["", "api", "whoami-v2"]) if query.is_none() => Some(Identity),
        (&Method::POST, ["", "api", "repos", "create"] | ["", "api", "validate-yaml"])
            if query.is_none() =>
        {
            Some(Control)
        }
        (&Method::POST | &Method::PUT, ["", "runbox-lfs", handle])
            if query.is_none() && hex(handle, 48) =>
        {
            Some(Transfer)
        }
        (
            &Method::POST,
            [
                "",
                "datasets",
                account,
                git,
                "info",
                "lfs",
                "objects",
                "batch",
            ],
        ) if query.is_none()
            && *account == owner
            && git.strip_suffix(".git").is_some_and(repository) =>
        {
            Some(Control)
        }
        (
            &Method::GET,
            ["", "api", "datasets", account, repo]
            | ["", "api", "datasets", account, repo, "revision", "main"],
        )
        | (
            &Method::POST,
            [
                "",
                "api",
                "datasets",
                account,
                repo,
                "preupload" | "commit",
                "main",
            ],
        ) if query.is_none() && *account == owner && repository(repo) => Some(Control),
        (&Method::GET, ["", "api", "datasets", account, repo, "revision", commit])
        | (&Method::POST, ["", "api", "datasets", account, repo, "paths-info", commit])
            if replace_shards
                && query.is_none()
                && *account == owner
                && repository(repo)
                && hex(commit, 40) =>
        {
            Some(Control)
        }
        (&Method::GET, ["", "api", "datasets", account, repo, "tree", commit])
            if replace_shards
                && query == Some("recursive=false&expand=false")
                && *account == owner
                && repository(repo)
                && hex(commit, 40) =>
        {
            Some(Control)
        }
        (&Method::GET, ["", "api", "datasets", account, repo, "tree", commit, "data"])
            if replace_shards
                && query == Some("recursive=true&expand=false")
                && *account == owner
                && repository(repo)
                && hex(commit, 40) =>
        {
            Some(Control)
        }
        (
            &Method::GET,
            [
                "",
                "datasets",
                account,
                repo,
                "resolve",
                commit,
                "README.md" | "dataset_infos.json",
            ],
        ) if replace_shards
            && query.is_none()
            && *account == owner
            && repository(repo)
            && hex(commit, 40) =>
        {
            Some(DatasetCard)
        }
        _ => None,
    }
}

fn interval(range: &str) -> bool {
    let Some((start, end)) = range.split_once('-') else {
        return false;
    };
    [start, end].into_iter().all(|value| {
        (1..=8).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
    }) && start.parse::<u32>().ok() <= end.parse::<u32>().ok()
}

pub(crate) async fn forward(broker: &Broker, req: Req, lease: &str, id: Uuid) -> Result<Reply> {
    let Route::HuggingFacePublisher {
        endpoint,
        socket,
        owner,
        placeholder,
        replace_dataset_shards,
        benchmark_dataset,
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong Hub route");
    };
    let uri = req.uri();
    let authority = endpoint.to_string();
    ensure!(
        uri.scheme_str() == Some("http")
            && uri
                .authority()
                .is_some_and(|value| value.as_str() == authority)
    );
    ensure!(header_one(&req, header::HOST)? == authority);
    for name in [
        "origin",
        "cookie",
        "x-api-key",
        "api-key",
        "transfer-encoding",
    ] {
        ensure!(!req.headers().contains_key(name));
    }
    if req.headers().contains_key(header::CONTENT_ENCODING) {
        ensure!(header_one(&req, header::CONTENT_ENCODING)? == "identity");
    }
    let method = req.method().clone();
    let operation = match benchmark_dataset {
        Some(dataset) => benchmark_operation(&method, uri, owner, dataset),
        None => operation(&method, uri, owner, *replace_dataset_shards),
    }
    .context("unreviewed Hub operation")?;
    // Signed storage operations omit the SDK bearer. Rewritten handles still
    // need the same proxy lease and gateway checks.
    if operation != Operation::Transfer || req.headers().contains_key(header::AUTHORIZATION) {
        ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    }
    let range = if req.headers().contains_key(header::RANGE) {
        let range = header_one(&req, header::RANGE)?;
        ensure!(
            operation == Operation::DatasetCard
                && range.strip_prefix("bytes=").is_some_and(interval)
        );
        Some(range.to_owned())
    } else {
        None
    };
    let path = uri.path_and_query().context("missing Hub request path")?;
    let destination = format!("http://{authority}{path}");
    let bound = match method {
        Method::GET => 0,
        Method::PUT => UPLOAD_LIMIT,
        _ => CONTROL_LIMIT,
    };
    let _slot = REQUESTS.try_acquire().context("Hub gateway is busy")?;
    let body = Limited::new(req.into_body(), bound)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("Hub body exceeds limit"))?
        .to_bytes();
    let uid = broker.policy.issuer_uid;
    if crate::reporting::validate_directory(socket, uid).is_err()
        || !socket.symlink_metadata().is_ok_and(|info| {
            info.file_type().is_socket() && info.uid() == uid && info.mode() & 0o077 == 0
        })
    {
        return Ok(deny(502));
    }
    let Ok(secret) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=hugging_face_publisher");
        return Ok(deny(502));
    };
    ensure!(
        secret.strip_prefix("hf_").is_some_and(|key| {
            (20..=256).contains(&key.len()) && key.bytes().all(|byte| byte.is_ascii_alphanumeric())
        }) && broker.auth(lease)? == id
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .unix_socket(socket.as_path())
        .build()?;
    let mut request = client
        .request(method.clone(), &destination)
        .bearer_auth(secret.as_str());
    if method != Method::GET {
        request = request.body(body);
    }
    if let Some(range) = &range {
        request = request.header(header::RANGE, range);
    }
    let request = request.build()?;
    ensure!(request.url().as_str() == destination);
    let Ok(result) = client.execute(request).await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=hugging_face_publisher status={}", status.as_u16());
    if status.is_redirection() {
        return Ok(deny(502));
    }
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json");
    for name in ["x-error-code", "x-repo-commit", "etag", "content-range"] {
        let mut values = result.headers().get_all(name).iter();
        if let Some(value) = values.next() {
            let value = value.to_str()?;
            let valid = match name {
                "x-error-code" => {
                    status == 404
                        && matches!(value, "RepoNotFound" | "EntryNotFound" | "RevisionNotFound")
                }
                "x-repo-commit" => status.is_success() && hex(value, 40),
                "etag" => {
                    status.is_success()
                        && method == Method::PUT
                        && operation == Operation::Transfer
                        && (1..=128).contains(&value.len())
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"\"_.-".contains(&byte))
                }
                _ => {
                    status == 206
                        && operation == Operation::DatasetCard
                        && range.is_some()
                        && value
                            .strip_prefix("bytes ")
                            .and_then(|value| value.split_once('/'))
                            .is_some_and(|(span, size)| {
                                interval(span)
                                    && (1..=8).contains(&size.len())
                                    && size.bytes().all(|byte| byte.is_ascii_digit())
                            })
                }
            };
            ensure!(values.next().is_none() && valid && !value.contains(secret.as_str()));
            reply = reply.header(name, value);
        }
    }
    let raw = limited(result, RESPONSE_LIMIT).await?;
    ensure!(
        broker.auth(lease)? == id
            && !raw
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
    );
    if operation == Operation::Identity && status.is_success() {
        let identity: serde_json::Value = serde_json::from_slice(&raw)?;
        ensure!(identity["name"] == *owner && identity["type"] == "user");
        return Ok(reply.body(full(Bytes::from(
            serde_json::json!({"name": owner, "type": "user"}).to_string(),
        )))?);
    }
    Ok(reply.body(full(Bytes::from(raw)))?)
}
