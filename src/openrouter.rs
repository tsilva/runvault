//! Fixed OpenRouter operations for reviewed clients.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::{checked_stream, limited},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, Uri, header};
use serde_json::Value;
use uuid::Uuid;

pub(crate) const HOST: &str = "openrouter.ai";
pub(crate) const KEY: &str = "/api/v1/key";
pub(crate) const CHAT: &str = "/api/v1/chat/completions";
pub(crate) const GATEWAY_TIMEOUT: u64 = 120;
const EMBEDDINGS: &str = "/api/v1/embeddings";
const IMAGES: &str = "/api/v1/images";
const MODELS: &str = "/api/v1/models";
const CREDITS: &str = "/api/v1/credits";
const ZDR: &str = "/api/v1/endpoints/zdr";
const IMAGE_MODELS: &str = "/api/v1/images/models";
const DECISIONS: &str = "/api/alpha/decisions";
const WALDOFINDER_MODEL_QUERY: &str = "output_modalities=decisions&input_modalities=image";

pub(crate) fn paths() -> Vec<String> {
    [
        KEY, CHAT, EMBEDDINGS, IMAGES, MODELS, CREDITS, ZDR, DECISIONS,
    ]
    .map(str::to_owned)
    .into()
}

pub(crate) fn waldofinder_paths() -> Vec<String> {
    [KEY, MODELS, CHAT, DECISIONS].map(str::to_owned).into()
}

fn endpoint_path(path: &str) -> bool {
    ["/api/v1/models/", "/api/v1/images/models/"]
        .iter()
        .any(|prefix| {
            path.strip_prefix(*prefix)
                .and_then(|path| path.strip_suffix("/endpoints"))
                .and_then(|model| model.split_once('/'))
                .is_some_and(|(owner, model)| {
                    [owner, model].iter().all(|segment| {
                        !segment.is_empty()
                            && !matches!(*segment, "." | "..")
                            && segment
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"~_.:+-".contains(&b))
                    })
                })
        })
}

fn route(
    method: &Method,
    uri: &Uri,
    chat: bool,
    agentbridge: bool,
    waldofinder: bool,
) -> Result<bool> {
    let query = uri.query();
    ensure!(
        query.is_none()
            || agentbridge
                && *method == Method::GET
                && uri.path() == MODELS
                && matches!(
                    query,
                    Some("output_modalities=image" | "output_modalities=embeddings")
                )
            || waldofinder
                && *method == Method::GET
                && uri.path() == MODELS
                && query == Some(WALDOFINDER_MODEL_QUERY)
    );
    match (method, uri.path()) {
        (&Method::GET, KEY) => Ok(false),
        (&Method::POST, CHAT) if chat => Ok(true),
        (&Method::GET, MODELS | CREDITS | ZDR | IMAGE_MODELS) if agentbridge => Ok(false),
        (&Method::GET, path) if agentbridge && endpoint_path(path) => Ok(false),
        (&Method::POST, EMBEDDINGS | IMAGES | DECISIONS) if agentbridge => Ok(true),
        (&Method::GET, MODELS) if waldofinder => Ok(false),
        (&Method::POST, DECISIONS) if waldofinder => Ok(true),
        _ => anyhow::bail!("unreviewed OpenRouter operation"),
    }
}

fn json_request(raw: &[u8], path: &str, agentbridge: bool) -> Result<(Value, bool)> {
    let data: Value = serde_json::from_slice(raw)?;
    ensure!(data.is_object());
    if path == CHAT {
        ensure!(data["messages"].is_array());
    }
    let allow_stream = agentbridge && path == CHAT;
    ensure!(
        data.get("stream")
            .is_none_or(|value| value == false || allow_stream && value == true)
    );
    let streaming = data["stream"] == true;
    Ok((data, streaming))
}

pub(crate) async fn forward(
    b: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::OpenRouterJson {
        placeholder,
        chat,
        agentbridge,
        waldofinder,
    } = &b.policy.route
    else {
        anyhow::bail!("wrong OpenRouter route");
    };
    ensure!(host == HOST);
    let infer = route(req.method(), req.uri(), *chat, *agentbridge, *waldofinder)?;
    if *waldofinder && req.uri().path() == MODELS {
        ensure!(!req.headers().contains_key(header::AUTHORIZATION));
        let url = format!(
            "https://{HOST}{}",
            req.uri().path_and_query().context("missing model path")?
        );
        ensure!(crate::server::body(req).await?.is_empty());
        ensure!(b.auth(token)? == lease);
        let Ok(result) = b.client.get(url).send().await else {
            return Ok(deny(502));
        };
        if result.status() != 200 {
            return Ok(deny(502));
        }
        let raw = limited(result, 8 * 1024 * 1024).await?;
        let data: Value = serde_json::from_slice(&raw)?;
        ensure!(data["data"].is_array());
        return Ok(response(200, data));
    }
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let path = req.uri().path().to_owned();
    let target = req
        .uri()
        .path_and_query()
        .context("missing OpenRouter request target")?;
    let url = format!("https://{HOST}{target}");
    let metadata_header = header::HeaderName::from_static("x-openrouter-metadata");
    let metadata = if req.headers().contains_key(&metadata_header) {
        let value = header_one(&req, metadata_header.clone())?;
        ensure!(infer && !waldofinder && matches!(value, "enabled" | "disabled"));
        Some(value.to_owned())
    } else {
        None
    };
    let mut upstream = b.client.request(req.method().clone(), url);
    if *agentbridge {
        for field in ["x-title", "http-referer"] {
            let name = header::HeaderName::from_static(field);
            if req.headers().contains_key(&name) {
                let value = header_one(&req, name.clone())?;
                ensure!(value.len() <= 1024);
                upstream = upstream.header(name, value);
            }
        }
    }
    if *waldofinder && infer {
        ensure!(header_one(&req, header::HeaderName::from_static("x-title"))? == "waldofinder");
        upstream = upstream.header("x-title", "waldofinder");
    }
    let mut streaming = false;
    if infer {
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        let raw = Limited::new(req.into_body(), 32 * 1024 * 1024)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("OpenRouter request exceeds its size limit"))?
            .to_bytes();
        let (json, stream) = json_request(&raw, &path, *agentbridge)?;
        if *waldofinder && path == DECISIONS {
            ensure!(
                json["model"] == "google/gemini-decision-1"
                    && json["state"].is_array()
                    && json["questions"]["waldo"]["type"] == "choice"
            );
        }
        streaming = stream;
        upstream = upstream.json(&json);
        if streaming {
            upstream = upstream.header(header::ACCEPT, "text/event-stream");
        }
    } else {
        ensure!(crate::server::body(req).await?.is_empty());
    }
    if let Some(value) = metadata {
        upstream = upstream.header(metadata_header, value);
    }
    let Ok(key) = b.source.resolve().await else {
        eprintln!("event=source_failed provider=openrouter");
        return Ok(deny(502));
    };
    ensure!(!key.is_empty() && !key.chars().any(|c| c.is_whitespace() || c.is_control()));
    ensure!(b.auth(token)? == lease);
    let outbound = upstream.bearer_auth(key.as_str()).build()?;
    ensure!(outbound.url().host_str() == Some(HOST));
    let Ok(result) = b.client.execute(outbound).await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=openrouter infer={infer} status={}", status.as_u16());
    if status.is_redirection() {
        return Ok(deny(502));
    }
    if streaming && status.is_success() {
        ensure!(
            result
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.split(';').next() == Some("text/event-stream"))
        );
        ensure!(
            result
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .all(|value| value == "identity")
        );
        return Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .body(checked_stream(result, key))?);
    }
    let raw = limited(
        result,
        if infer || *agentbridge {
            8 * 1024 * 1024
        } else {
            64 * 1024
        },
    )
    .await?;
    let text = std::str::from_utf8(&raw)?;
    ensure!(!text.contains(key.as_str()));
    let data: Value = serde_json::from_str(text)?;
    ensure!(!data.to_string().contains(key.as_str()));
    if path == KEY && status.is_success() {
        ensure!(
            data["data"]["is_management_key"] == false
                && data["data"]["is_provisioning_key"] == false
        );
    }
    Ok(response(status.as_u16(), data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permits_only_the_existing_metadata_and_json_actions() {
        let allowed = |method, path: &str, chat| {
            route(method, &path.parse().unwrap(), chat, false, false).is_ok()
        };
        assert!(allowed(&Method::GET, KEY, false));
        assert!(!allowed(&Method::POST, CHAT, false));
        assert!(allowed(&Method::POST, CHAT, true));
        assert!(!allowed(&Method::POST, "/api/v1/keys", true));
        assert!(!allowed(&Method::GET, "/api/v1/key?extra=1", true));
        assert!(
            json_request(
                br#"{"model":"fixture","messages":[],"stream":false}"#,
                CHAT,
                false
            )
            .is_ok()
        );
        assert!(
            json_request(
                br#"{"model":"fixture","messages":[],"stream":true}"#,
                CHAT,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn agentbridge_scope_matches_the_existing_gateway_operations() {
        for path in [
            KEY,
            CREDITS,
            ZDR,
            IMAGE_MODELS,
            "/api/v1/models?output_modalities=image",
            "/api/v1/models/openai/model-1/endpoints",
            "/api/v1/images/models/google/model:+/endpoints",
        ] {
            assert!(route(&Method::GET, &path.parse().unwrap(), true, true, false).is_ok());
        }
        for path in [CHAT, EMBEDDINGS, IMAGES, DECISIONS] {
            assert!(route(&Method::POST, &path.parse().unwrap(), true, true, false).is_ok());
        }
        for path in [
            "/api/v1/credentials",
            "/api/v1/models/openai/%2fother/endpoints",
            "/api/v1/models/openai/../endpoints",
            "/api/v1/credits?output_modalities=image",
            "/api/v1/models?unreviewed=1",
        ] {
            assert!(route(&Method::GET, &path.parse().unwrap(), true, true, false).is_err());
        }
        assert!(
            json_request(br#"{"messages":[],"stream":true}"#, CHAT, true)
                .unwrap()
                .1
        );
        assert!(json_request(br#"{"stream":true}"#, EMBEDDINGS, true).is_err());
    }

    #[test]
    fn waldofinder_limits_model_discovery_and_inference_to_its_reviewed_paths() {
        let allowed =
            |method, path: &str| route(method, &path.parse().unwrap(), true, false, true).is_ok();
        assert!(allowed(&Method::GET, KEY));
        assert!(allowed(&Method::GET, MODELS));
        assert!(allowed(
            &Method::GET,
            &format!("{MODELS}?{WALDOFINDER_MODEL_QUERY}")
        ));
        assert!(allowed(&Method::POST, CHAT));
        assert!(allowed(&Method::POST, DECISIONS));
        assert!(!allowed(
            &Method::GET,
            &format!("{MODELS}?output_modalities=embeddings")
        ));
        assert!(!allowed(&Method::GET, CREDITS));
        assert!(!allowed(&Method::POST, EMBEDDINGS));
        assert!(!allowed(&Method::POST, IMAGES));
    }
}
