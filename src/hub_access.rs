//! Repository access and optionally brokered, revision-pinned Hub downloads.
use crate::{
    hub::{HOST, IDENTITY},
    policy::Route,
    server::{Broker, Reply, Req, deny, full, header_one},
    source::{Secret, checked_stream, limited},
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, StatusCode, body::Frame, header};
use serde_json::Value;
use std::collections::BTreeSet;
use uuid::Uuid;

const IDENTITY_LIMIT: usize = 256 * 1024;
const RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-range",
    "content-disposition",
    "accept-ranges",
    "etag",
    "last-modified",
    "x-error-code",
    "x-error-message",
    "retry-after",
    "x-repo-commit",
    "x-linked-etag",
    "x-linked-size",
    "link",
];

fn contains_key(bytes: &[u8], key: &Secret) -> bool {
    let key = key.as_str().as_bytes();
    bytes.windows(key.len()).any(|sample| sample == key)
}

fn checked_destination(destination: &str) -> Result<url::Url> {
    let url = url::Url::parse(destination)?;
    ensure!(
        destination.len() <= 16_384
            && url.scheme() == "https"
            && url.host_str() == Some(HOST)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.as_str() == destination,
    );
    Ok(url)
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn pinned_request(url: &url::Url, owner: &str) -> bool {
    let parts: Vec<_> = url.path().split('/').skip(1).collect();
    if !parts.iter().all(|s| {
        !s.is_empty()
            && s.len() <= 255
            && !matches!(*s, "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }) {
        return false;
    }
    match parts.as_slice() {
        ["api", "models" | "datasets", user, _, "revision", rev] => {
            *user == owner && hex(rev, 40) && url.query() == Some("blobs=true")
        }
        [user, _, "raw" | "resolve", rev, _, ..]
        | ["datasets", user, _, "raw" | "resolve", rev, _, ..] => {
            *user == owner && hex(rev, 40) && url.query().is_none()
        }
        _ => url.path() == IDENTITY && url.query().is_none(),
    }
}

// Only a Hub-issued redirect is eligible. The workload never receives a signed URL.
fn storage_url(location: &str) -> Result<url::Url> {
    let url = url::Url::parse(location)?;
    let fields = url.path().split('/').collect::<Vec<_>>();
    ensure!(
        location.len() <= 16384
            && url.as_str() == location
            && url.scheme() == "https"
            && url.host_str() == Some("us.aws.cdn.hf.co")
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.fragment().is_none()
            && matches!(fields.as_slice(),
            ["", "xet-bridge-us", repo, object] if hex(repo,24) && hex(object,64))
            && ["Signature", "Key-Pair-Id", "Policy"]
                .iter()
                .all(|key| url.query_pairs().any(|(k, v)| k == *key && !v.is_empty()))
    );
    Ok(url)
}

fn identity_matches(raw: &[u8], owner: &str, token_name: &str, write: bool) -> Result<()> {
    let identity: Value = serde_json::from_slice(raw)?;
    let token = &identity["auth"]["accessToken"];
    let fine = &token["fineGrained"];
    let scopes = fine["scoped"].as_array().context("missing Hub scopes")?;
    let [scope] = scopes.as_slice() else {
        anyhow::bail!("unexpected Hub scopes");
    };
    ensure!(
        identity["name"] == owner
            && token["displayName"] == token_name
            && token["role"] == "fineGrained"
            && fine
                .get("global")
                .is_none_or(|value| value == &serde_json::json!([]))
            && fine
                .get("canReadGatedRepos")
                .is_none_or(|value| value == false)
            && scope["entity"]["type"] == "user"
            && scope["entity"]["name"] == owner,
    );
    let permissions = scope["permissions"]
        .as_array()
        .context("missing Hub permissions")?;
    let mut expected = BTreeSet::from(["repo.content.read"]);
    if write {
        expected.extend(["repo.access.read", "repo.contribute.write", "repo.write"]);
    }
    let actual = permissions
        .iter()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    ensure!(actual.len() == permissions.len() && actual == expected);
    Ok(())
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    session: Uuid,
    host: &str,
) -> Result<Reply> {
    let route = &broker.policy.route;
    let (owner, token_name, placeholder, write) = match route {
        Route::HuggingFaceRead {
            owner,
            token_name,
            placeholder,
            ..
        } => (owner, token_name, placeholder, false),
        Route::HuggingFaceWrite {
            owner,
            token_name,
            placeholder,
        } => (owner, token_name, placeholder, true),
        _ => anyhow::bail!("wrong Hub route"),
    };
    let method = req.method().clone();
    let read_method = matches!(method, Method::GET | Method::HEAD);
    ensure!(
        host == HOST
            && route.methods().contains(&method.as_str())
            && header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}")
            && !["cookie", "x-api-key", "api-key"]
                .iter()
                .any(|name| req.headers().contains_key(*name)),
    );
    let path = req.uri().path_and_query().context("missing Hub target")?;
    let target = checked_destination(&format!("https://{HOST}{path}"))?;
    let pinned = matches!(
        route,
        Route::HuggingFaceRead {
            pinned_downloads: true,
            ..
        }
    );
    if pinned {
        ensure!(
            method == Method::GET
                && pinned_request(&target, owner)
                && !req.headers().contains_key(header::RANGE)
        );
    }
    let key = match broker.source.resolve().await {
        Ok(key) => key,
        Err(_) => {
            eprintln!("event=hugging_face_source_failed write={write}");
            return Ok(deny(502));
        }
    };
    ensure!(key.as_str().starts_with("hf_"));
    let mut outbound = broker
        .client
        .request(method.clone(), target.clone())
        .bearer_auth(key.as_str())
        .header(header::ACCEPT_ENCODING, "identity");
    for name in [
        header::ACCEPT,
        header::RANGE,
        header::IF_RANGE,
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::CONTENT_RANGE,
        header::USER_AGENT,
    ] {
        if req.headers().contains_key(&name) {
            outbound = outbound.header(name.clone(), header_one(&req, name)?);
        }
    }
    if read_method {
        ensure!(Limited::new(req.into_body(), 0).collect().await.is_ok());
    } else {
        ensure!(write);
        ensure!(broker.auth(token)? == session);
        let identity = broker
            .client
            .get(format!("https://{HOST}{IDENTITY}"))
            .bearer_auth(key.as_str())
            .send()
            .await?;
        ensure!(identity.status() == StatusCode::OK);
        identity_matches(
            &limited(identity, IDENTITY_LIMIT).await?,
            owner,
            token_name,
            true,
        )?;
        if req.headers().contains_key(header::CONTENT_LENGTH) {
            let length = header_one(&req, header::CONTENT_LENGTH)?;
            ensure!(length.parse::<u64>().is_ok());
            outbound = outbound.header(header::CONTENT_LENGTH, length);
        }
        let body = req
            .into_body()
            .map_frame(|frame| Frame::data(frame.into_data().unwrap_or_default()));
        outbound = outbound.body(reqwest::Body::wrap(body));
    }
    ensure!(broker.auth(token)? == session);
    let Ok(result) = outbound.send().await else {
        return Ok(deny(502));
    };
    let result = if pinned && result.status().is_redirection() {
        ensure!(matches!(result.status().as_u16(), 302 | 307));
        let rev = target
            .path()
            .split_once("/resolve/")
            .context("not a file")?
            .1
            .split('/')
            .next()
            .context("missing revision")?;
        let get = |name| {
            result
                .headers()
                .get(name)
                .context("missing download header")?
                .to_str()
                .context("invalid download header")
        };
        ensure!(get("x-repo-commit")? == rev && hex(get("x-linked-etag")?.trim_matches('"'), 64));
        let size = get("x-linked-size")?.parse::<u64>()?;
        let location = get("location")?;
        ensure!(!contains_key(location.as_bytes(), &key));
        let signed = storage_url(location)?;
        ensure!(broker.auth(token)? == session);
        // Construct a clean request. No Hub headers, ambient auth or further redirects.
        let Ok(blob) = broker
            .client
            .get(signed)
            .header(header::ACCEPT_ENCODING, "identity")
            .send()
            .await
        else {
            return Ok(deny(502));
        };
        ensure!(blob.status() == StatusCode::OK && blob.content_length() == Some(size));
        blob
    } else {
        result
    };
    let status = result.status();
    eprintln!(
        "event=hugging_face_access write={write} status={}",
        status.as_u16()
    );
    let mut response = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if status == StatusCode::NOT_MODIFIED {
        return Ok(response.body(full(Bytes::new()))?);
    }
    if status.is_redirection() {
        let location = result
            .headers()
            .get(header::LOCATION)
            .context("missing Hub redirect")?;
        let url = target.join(location.to_str()?)?;
        ensure!(
            checked_destination(url.as_str()).is_ok()
                && !contains_key(url.as_str().as_bytes(), &key)
        );
        return Ok(response
            .header(header::LOCATION, location)
            .body(full(Bytes::new()))?);
    }
    if !status.is_success() {
        for name in ["x-error-code", "x-error-message", "retry-after"] {
            if let Some(value) = result
                .headers()
                .get(name)
                .filter(|value| !contains_key(value.as_bytes(), &key))
            {
                response = response.header(name, value);
            }
        }
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from_static(b"{\"error\":\"Hub request rejected\"}")
        };
        return Ok(response
            .header(header::CONTENT_TYPE, "application/json")
            .body(full(body))?);
    }
    ensure!(
        result
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .all(|encoding| encoding == "identity")
    );
    for name in RESPONSE_HEADERS {
        if pinned && !matches!(*name, "content-length" | "content-type") {
            continue;
        }
        if let Some(value) = result.headers().get(*name) {
            ensure!(!contains_key(value.as_bytes(), &key));
            response = response.header(*name, value);
        }
    }
    if method == Method::HEAD {
        return Ok(response.body(full(Bytes::new()))?);
    }
    if target.path() == IDENTITY {
        let raw = limited(result, IDENTITY_LIMIT).await?;
        ensure!(!contains_key(&raw, &key));
        identity_matches(&raw, owner, token_name, write)?;
        return Ok(response.body(full(Bytes::from(raw)))?);
    }
    Ok(response.body(checked_stream(result, key))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pins_repository_access_to_the_registered_origin() {
        assert!(
            checked_destination("https://huggingface.co/example/model/resolve/main/config.json")
                .is_ok()
        );
        for invalid in [
            "https://huggingface.co@elsewhere.example/api/models",
            "http://huggingface.co/api/models",
            "https://huggingface.co:443/api/models",
            "https://huggingface.co/one/%2e%2e/two",
            "https://huggingface.co/one#two",
        ] {
            assert!(checked_destination(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn requires_the_exact_read_identity_and_permissions() {
        let mut data = json!({"name":"owner","auth":{"accessToken":{"displayName":"read",
            "role":"fineGrained","fineGrained":{"global":[],"canReadGatedRepos":false,
            "scoped":[{"entity":{"type":"user","name":"owner"},"permissions":["repo.content.read"]}]}}}});
        assert!(identity_matches(data.to_string().as_bytes(), "owner", "read", false).is_ok());
        assert!(identity_matches(data.to_string().as_bytes(), "owner", "write", false).is_err());
        assert!(identity_matches(data.to_string().as_bytes(), "owner", "read", true).is_err());
        data["auth"]["accessToken"]["fineGrained"]["scoped"][0]["permissions"] =
            json!(["repo.write"]);
        assert!(identity_matches(data.to_string().as_bytes(), "owner", "read", false).is_err());
        data["auth"]["accessToken"]["fineGrained"]["scoped"][0]["permissions"] = json!([
            "repo.write",
            "repo.access.read",
            "repo.contribute.write",
            "repo.content.read"
        ]);
        assert!(identity_matches(data.to_string().as_bytes(), "owner", "read", true).is_ok());
    }
}
