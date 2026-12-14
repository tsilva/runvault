//! Scoped Streamable HTTP transport for the shared MCP servers.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, header};
use serde_json::Value;
use uuid::Uuid;

pub(crate) const WAXON_HOST: &str = "waxon.tsilva.eu";
pub(crate) const WAXON_PATH: &str = "/api/mcp";
const MAX_BYTES: usize = 8 * 1024 * 1024;
const PROTOCOLS: &[&str] = &["2025-03-26", "2025-06-18", "2025-11-25"];

fn validate_waxon_tool(params: &Value) -> Result<()> {
    let params = params
        .as_object()
        .context("missing Waxon tool parameters")?;
    ensure!(
        params
            .keys()
            .all(|key| matches!(key.as_str(), "name" | "arguments" | "_meta"))
    );
    let (allowed, required): (&[&str], &[&str]) = match params.get("name").and_then(Value::as_str) {
        Some("search_questions") => (&["limit", "query"], &[]),
        Some("check_questions") => (&["items", "limitPerItem"], &["items"]),
        Some("add_questions") => (&["items", "idempotencyKey"], &["items", "idempotencyKey"]),
        _ => anyhow::bail!("unreviewed Waxon tool"),
    };
    if let Some(arguments) = params.get("arguments") {
        let arguments = arguments
            .as_object()
            .context("invalid Waxon tool arguments")?;
        ensure!(arguments.keys().all(|key| allowed.contains(&key.as_str())));
        ensure!(required.iter().all(|key| arguments.contains_key(*key)));
    } else {
        ensure!(required.is_empty());
    }
    Ok(())
}

pub(crate) fn parse_message(body: &[u8], validate_tool: fn(&Value) -> Result<()>) -> Result<Value> {
    let message: Value = serde_json::from_slice(body)?;
    let fields = message.as_object().context("expected one MCP message")?;
    ensure!(
        fields
            .keys()
            .all(|key| matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params"))
    );
    ensure!(message["jsonrpc"] == "2.0");
    let method = message["method"].as_str().context("missing MCP method")?;
    let id = message.get("id");
    match method {
        "notifications/initialized" | "notifications/cancelled" => ensure!(id.is_none()),
        "initialize" | "ping" | "tools/list" | "tools/call" => ensure!(id.is_some_and(|id| {
            id.is_i64()
                || id
                    .as_str()
                    .is_some_and(|value| !value.is_empty() && value.len() <= 128)
        })),
        _ => anyhow::bail!("unreviewed MCP method"),
    }
    if method == "tools/call" {
        validate_tool(&message["params"])?;
    }
    Ok(message)
}

pub(crate) fn checked_response(data: &[u8], id: &Value, credential: &str) -> Result<Value> {
    let text = std::str::from_utf8(data)?;
    ensure!(!text.contains(credential));
    let value: Value = serde_json::from_str(text)?;
    ensure!(!value.to_string().contains(credential));
    ensure!(value["id"] == *id && value["jsonrpc"] == "2.0");
    ensure!(value.get("result").is_some() != value.get("error").is_some());
    Ok(value)
}

async fn reply_body(
    mut upstream: reqwest::Response,
    id: &Value,
    credential: &str,
) -> Result<Value> {
    let stream = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(';').next() == Some("text/event-stream"));
    let mut buffer = Vec::new();
    let mut event = Vec::new();
    let mut consumed = 0;
    while let Some(chunk) = upstream.chunk().await? {
        consumed += chunk.len();
        ensure!(consumed <= MAX_BYTES);
        buffer.extend_from_slice(&chunk);
        if !stream {
            continue;
        }
        let mut start = 0;
        for (end, _) in buffer
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
        {
            let line = &buffer[start..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            start = end + 1;
            if line.is_empty() && !event.is_empty() {
                let msg: Value = serde_json::from_slice(&event)?;
                if msg.get("id") == Some(id) {
                    return checked_response(&event, id, credential);
                }
                event.clear();
            } else if let Some(data) = line.strip_prefix(b"data:") {
                if !event.is_empty() {
                    event.push(b'\n');
                }
                event.extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
            }
        }
        buffer.drain(..start);
    }
    ensure!(!stream, "MCP stream ended before a response");
    checked_response(&buffer, id, credential)
}

fn session_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let route = &broker.policy.route;
    let (placeholder, scheme, validate_tool, stateless): (&str, _, fn(&Value) -> Result<()>, _) =
        match route {
            Route::SentryMcp { placeholder } => (
                placeholder,
                "Sentry-Bearer",
                crate::sentry::validate_tool,
                false,
            ),
            Route::WaxonMcp { placeholder } => (placeholder, "Bearer", validate_waxon_tool, true),
            _ => anyhow::bail!("wrong MCP route"),
        };
    ensure!(
        host == route.authority()
            && req.method() == Method::POST
            && req.uri().path() == route.path()
            && req.uri().query().is_none()
    );
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
    let protocol_header = "mcp-protocol-version".parse::<header::HeaderName>()?;
    let supplied_protocol = if req.headers().contains_key(&protocol_header) {
        Some(header_one(&req, protocol_header)?.to_owned())
    } else {
        None
    };
    let session_header = "mcp-session-id".parse::<header::HeaderName>()?;
    let supplied_session = if req.headers().contains_key(&session_header) {
        Some(header_one(&req, session_header.clone())?.to_owned())
    } else {
        None
    };
    ensure!(
        broker.sessions.lock().unwrap().mcp_session(token)? == supplied_session.as_deref()
            && (!stateless || supplied_session.is_none())
    );
    let raw = Limited::new(req.into_body(), MAX_BYTES)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("MCP request exceeds its size limit"))?
        .to_bytes();
    let message = parse_message(&raw, validate_tool)?;
    let protocol = match supplied_protocol.as_deref() {
        Some(protocol) => protocol,
        None if stateless && message["method"] == "initialize" => {
            message["params"]["protocolVersion"]
                .as_str()
                .context("missing initial MCP version")?
        }
        None => anyhow::bail!("missing MCP version header"),
    };
    ensure!(PROTOCOLS.contains(&protocol));
    let Ok(credential) = broker.source.resolve().await else {
        eprintln!("event=mcp_source_failed authority={host}");
        return Ok(deny(502));
    };
    let credential = credential.as_str();
    ensure!(!credential.is_empty() && !credential.chars().any(char::is_whitespace));
    if stateless {
        let identifier = credential
            .strip_prefix("waxon_mcp_")
            .context("invalid Waxon token format")?;
        ensure!(
            identifier.len() == 43
                && identifier
                    .bytes()
                    .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_'))
        );
    }
    ensure!(broker.auth(token)? == lease);
    let mut request = broker
        .client
        .post(route.url())
        .header(header::AUTHORIZATION, format!("{scheme} {credential}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", protocol)
        .body(raw);
    if let Some(session) = supplied_session {
        request = request.header(&session_header, session);
    }
    let Ok(upstream) = request.send().await else {
        return Ok(deny(502));
    };
    let status = upstream.status();
    eprintln!("event=mcp authority={host} status={}", status.as_u16());
    if !matches!(status.as_u16(), 200 | 202 | 204) {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let mut remote_session = upstream.headers().get_all(&session_header).iter();
    let established = remote_session
        .next()
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    ensure!(remote_session.next().is_none() && (!stateless || established.is_none()));
    if let Some(session) = &established {
        ensure!(session_id(session) && !session.contains(credential));
        broker
            .sessions
            .lock()
            .unwrap()
            .bind_mcp_session(token, session)?;
    }
    let mut reply = if let Some(id) = message.get("id") {
        ensure!(status.as_u16() == 200);
        response(200, reply_body(upstream, id, credential).await?)
    } else {
        Response::builder()
            .status(202)
            .body(crate::server::full(Bytes::new()))?
    };
    if let Some(session) = established {
        reply.headers_mut().insert(session_header, session.parse()?);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn waxon_admits_only_the_reviewed_tool_operations() {
        let call = |name, arguments| {
            parse_message(
                &serde_json::to_vec(&json!({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}
                }))
                .unwrap(),
                validate_waxon_tool,
            )
        };
        assert!(call("search_questions", json!({"limit": 1})).is_ok());
        assert!(call("check_questions", json!({"items": []})).is_ok());
        assert!(
            call(
                "add_questions",
                json!({"idempotencyKey": "test", "items": []})
            )
            .is_ok()
        );
        assert!(call("add_questions", json!({"items": []})).is_err());
        assert!(call("search_questions", json!({"userId": "other"})).is_err());
        assert!(call("delete_questions", json!({})).is_err());
        assert!(call("search_issues", json!({})).is_err());
    }
}
