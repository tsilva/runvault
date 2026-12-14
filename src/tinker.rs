//! Reviewed Tinker SDK endpoints and credential injection.
use crate::{
    server::{Broker, Reply, Req, body, deny, header_one},
    source::checked_stream,
};
use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, header};
use uuid::Uuid;

pub(crate) const HOST: &str = "tinker.thinkingmachines.dev";
const BASE: &str = "/services/tinker-prod/api/v1/";
pub(crate) const CAPABILITIES: &str = "/services/tinker-prod/api/v1/get_server_capabilities";
pub(crate) const CREDENTIAL: &str = "x-api-key";
const PLACEHOLDER: &str = "tml-sandbox_tinker_proxy_placeholder";
const MAX_BODY: usize = 64 * 1024 * 1024;
const OPERATIONS: [&str; 14] = [
    "create_session",
    "session_heartbeat",
    "create_sampling_session",
    "create_model",
    "get_info",
    "unload_model",
    "forward",
    "forward_backward",
    "optim_step",
    "load_weights",
    "save_weights",
    "save_weights_for_sampler",
    "asample",
    "retrieve_future",
];

pub(crate) fn paths() -> Vec<String> {
    std::iter::once(CAPABILITIES.to_owned())
        .chain(OPERATIONS.map(|operation| format!("{BASE}{operation}")))
        .collect()
}

fn allows(method: &Method, path: &str) -> bool {
    match *method {
        Method::GET => path == CAPABILITIES,
        Method::POST => path
            .strip_prefix(BASE)
            .is_some_and(|op| OPERATIONS.contains(&op)),
        _ => false,
    }
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let path = req.uri().path();
    ensure!(host == HOST && req.uri().query().is_none() && allows(req.method(), path));
    ensure!(header_one(&req, header::HeaderName::from_static(CREDENTIAL))? == PLACEHOLDER);
    for denied in [header::AUTHORIZATION, header::COOKIE, header::ORIGIN] {
        ensure!(!req.headers().contains_key(denied));
    }
    let mut outbound = broker
        .client
        .request(req.method().clone(), format!("https://{HOST}{path}"))
        .header(header::ACCEPT_ENCODING, "identity");
    for name in [
        header::ACCEPT,
        header::USER_AGENT,
        header::HeaderName::from_static("x-idempotency-key"),
        header::HeaderName::from_static("x-sdk-version"),
        header::HeaderName::from_static("x-sdk-method"),
        header::HeaderName::from_static("x-tinker-create-promise-roundtrip-time"),
    ] {
        if req.headers().contains_key(&name) {
            let value = header_one(&req, name.clone())?;
            ensure!(value.len() <= 256);
            outbound = outbound.header(name, value);
        }
    }
    if req.method() == Method::POST {
        let media = header_one(&req, header::CONTENT_TYPE)?;
        ensure!(matches!(
            media,
            "application/json" | "application/x-protobuf"
        ));
        outbound = outbound.header(header::CONTENT_TYPE, media);
        if req.headers().contains_key(header::CONTENT_ENCODING) {
            let encoding = header_one(&req, header::CONTENT_ENCODING)?;
            ensure!(media == "application/x-protobuf" && matches!(encoding, "zstd" | "identity"));
            outbound = outbound.header(header::CONTENT_ENCODING, encoding);
        }
        if req.headers().contains_key(header::CONTENT_LENGTH) {
            let length = header_one(&req, header::CONTENT_LENGTH)?.parse::<usize>()?;
            ensure!((1..=MAX_BODY).contains(&length));
            outbound = outbound.header(header::CONTENT_LENGTH, length);
        }
        outbound = outbound.body(reqwest::Body::wrap(Limited::new(req.into_body(), MAX_BODY)));
    } else {
        ensure!(body(req).await?.is_empty());
    }
    let Ok(key) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=tinker");
        return Ok(deny(502));
    };
    ensure!(key.strip_prefix("tml-").is_some_and(|leaf| {
        (1..=512).contains(&leaf.len())
            && leaf
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }));
    ensure!(broker.auth(token)? == lease);
    let mut credential = header::HeaderValue::from_str(key.as_str())?;
    credential.set_sensitive(true);
    let Ok(upstream) = outbound.header(CREDENTIAL, credential).send().await else {
        return Ok(deny(502));
    };
    let status = upstream.status();
    eprintln!("event=tinker status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    ensure!(!upstream.headers().contains_key(header::CONTENT_ENCODING));
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    for name in [header::CONTENT_TYPE, header::CONTENT_LENGTH] {
        if let Some(value) = upstream.headers().get(&name) {
            ensure!(
                !value
                    .as_bytes()
                    .windows(key.len())
                    .any(|chunk| chunk == key.as_bytes())
            );
            reply = reply.header(name, value);
        }
    }
    Ok(reply.body(
        Limited::new(checked_stream(upstream, key), MAX_BODY)
            .map_err(std::io::Error::other)
            .boxed_unsync(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tinker_allows_reviewed_endpoints_without_auth_exchange() {
        assert!(allows(&Method::GET, CAPABILITIES));
        assert!(!allows(&Method::POST, CAPABILITIES));
        for operation in OPERATIONS {
            assert!(allows(&Method::POST, &format!("{BASE}{operation}")));
        }
        for operation in [
            "auth/token",
            "client/config",
            "retrieve_futures",
            "create_custom_loss",
            "billing",
            "create_session/extra",
        ] {
            assert!(!allows(&Method::POST, &format!("{BASE}{operation}")));
        }
    }
}
