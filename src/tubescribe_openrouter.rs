//! Reviewed TubeScribe transcription, text, and provider identity transport.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use serde_json::{Value, json};
use uuid::Uuid;

const TRANSCRIBE: &str = "/api/v1/audio/transcriptions";
const MAI: &str = "microsoft/mai-transcribe-2";
const LEGACY: &str = "nvidia/nemotron-3.5-transcribe";
const TEXT: &str = "openai/gpt-6.1-sol";
const MAX_REQUEST: usize = 23 * 1024 * 1024;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
pub(crate) const TIMEOUT: u64 = 600;
pub(crate) const PATHS: [&str; 3] = [crate::openrouter::KEY, crate::openrouter::CHAT, TRANSCRIBE];

fn audio_signature(data: &[u8], format: &str) -> bool {
    match format {
        "flac" => data.starts_with(b"fLaC") && data.len() > 4,
        "wav" => data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WAVE") && data.len() > 12,
        _ => false,
    }
}

fn json_body(path: &str, body: &[u8]) -> Result<()> {
    let data: Value = serde_json::from_slice(body)?;
    if path == crate::openrouter::CHAT {
        ensure!(data["model"] == TEXT && data["stream"] == false && data["messages"].is_array());
        return Ok(());
    }
    let fields = data.as_object().context("missing transcription body")?;
    let input = data["input_audio"]
        .as_object()
        .context("missing transcription audio")?;
    ensure!(
        fields.len() == 5
            && input.len() == 2
            && data["model"] == MAI
            && data["response_format"] == "verbose_json"
            && data["timestamp_granularities"] == json!(["word", "segment"])
            && data["provider"] == json!({"options":{"azure":{"diarization":{"enabled":true}}}})
    );
    let audio = STANDARD.decode(
        data["input_audio"]["data"]
            .as_str()
            .context("missing audio bytes")?,
    )?;
    let format = data["input_audio"]["format"]
        .as_str()
        .context("missing audio format")?;
    ensure!(audio_signature(&audio, format));
    Ok(())
}

fn split_at_delimiter<'a>(data: &'a [u8], delimiter: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let first = *delimiter.first()?;
    for (offset, _) in data.iter().enumerate().filter(|(_, byte)| **byte == first) {
        if let Some(after) = data[offset..].strip_prefix(delimiter) {
            return Some((&data[..offset], after));
        }
    }
    None
}

fn multipart(content_type: &str, body: &[u8]) -> Result<()> {
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .context("missing multipart boundary")?;
    ensure!(
        (16..=70).contains(&boundary.len())
            && boundary
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );
    let initial = format!("--{boundary}\r\n");
    let delimiter = format!("\r\n--{boundary}");
    let mut remaining = body
        .strip_prefix(initial.as_bytes())
        .context("invalid multipart opening")?;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let (part, after) = split_at_delimiter(remaining, delimiter.as_bytes())
            .context("missing multipart delimiter")?;
        let (head, data) =
            split_at_delimiter(part, b"\r\n\r\n").context("missing multipart headers")?;
        ensure!(head.len() <= 256);
        let head = std::str::from_utf8(head)?;
        let key = match head {
            "Content-Disposition: form-data; name=\"model\"" if data == LEGACY.as_bytes() => {
                "model"
            }
            "Content-Disposition: form-data; name=\"response_format\""
                if data == b"verbose_json" =>
            {
                "response_format"
            }
            "Content-Disposition: form-data; name=\"timestamp_granularities[]\""
                if data == b"word" =>
            {
                "timestamps"
            }
            "Content-Disposition: form-data; name=\"file\"; filename=\"speech.flac\"\r\nContent-Type: audio/flac"
                if audio_signature(data, "flac") =>
            {
                "file"
            }
            "Content-Disposition: form-data; name=\"file\"; filename=\"speech.wav\"\r\nContent-Type: audio/wav"
                if audio_signature(data, "wav") =>
            {
                "file"
            }
            _ => anyhow::bail!("unreviewed multipart part"),
        };
        ensure!(seen.insert(key));
        if after == b"--\r\n" {
            ensure!(seen.len() == 4);
            return Ok(());
        }
        remaining = after
            .strip_prefix(b"\r\n")
            .context("invalid multipart continuation")?;
    }
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::TubeScribeOpenRouter { placeholder } = &broker.policy.route else {
        anyhow::bail!("wrong TubeScribe route");
    };
    ensure!(host == crate::openrouter::HOST && req.uri().query().is_none());
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let path = req.uri().path().to_owned();
    let infer = match (req.method(), path.as_str()) {
        (&Method::GET, crate::openrouter::KEY) => false,
        (&Method::POST, crate::openrouter::CHAT | TRANSCRIBE) => true,
        _ => anyhow::bail!("unreviewed TubeScribe operation"),
    };
    let mut outbound = broker
        .client
        .request(req.method().clone(), format!("https://{host}{path}"));
    if infer {
        let content_type = header_one(&req, header::CONTENT_TYPE)?.to_owned();
        let raw = Limited::new(req.into_body(), MAX_REQUEST)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("TubeScribe request too large"))?
            .to_bytes();
        if content_type == "application/json" {
            json_body(&path, &raw)?;
        } else {
            ensure!(path == TRANSCRIBE);
            multipart(&content_type, &raw)?;
        }
        outbound = outbound
            .header(header::CONTENT_TYPE, content_type)
            .body(raw);
    } else {
        ensure!(crate::server::body(req).await?.is_empty());
    }
    let Ok(key) = broker.source.resolve().await else {
        eprintln!("event=tubescribe_openrouter_source_failed");
        return Ok(deny(502));
    };
    ensure!(!key.is_empty() && !key.chars().any(|c| c.is_whitespace() || c.is_control()));
    ensure!(broker.auth(lease)? == id);
    let Ok(result) = outbound.bearer_auth(key.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=tubescribe_openrouter infer={infer} status={}",
        status.as_u16()
    );
    if status.as_u16() != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let name = header::HeaderName::from_static("x-generation-id");
    let generation = result.headers().get(&name).cloned();
    let raw = limited(result, if infer { MAX_RESPONSE } else { 64 * 1024 }).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    ensure!(!data.to_string().contains(key.as_str()));
    if !infer {
        ensure!(
            data["data"]["is_management_key"] == false
                && data["data"]["is_provisioning_key"] == false
        );
    }
    let mut answer = response(200, data);
    if infer && let Some(value) = generation {
        let value_str = value.to_str()?;
        ensure!(
            (1..=200).contains(&value_str.len())
                && value_str.bytes().all(
                    |v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.' | b':')
                )
                && !value_str.contains(key.as_str())
        );
        answer.headers_mut().insert(name, value);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mai() -> Value {
        json!({
            "model": MAI, "input_audio":{"data": STANDARD.encode(b"fLaCfixture"),"format":"flac"},
            "response_format":"verbose_json", "timestamp_granularities":["word","segment"],
            "provider":{"options":{"azure":{"diarization":{"enabled":true}}}}
        })
    }

    #[test]
    fn fixes_models_diarization_and_the_text_response_mode() {
        let current = mai();
        assert!(json_body(TRANSCRIBE, &serde_json::to_vec(&current).unwrap()).is_ok());
        let mut bad = current;
        bad["provider"]["options"]["azure"]["diarization"]["enabled"] = false.into();
        assert!(json_body(TRANSCRIBE, &serde_json::to_vec(&bad).unwrap()).is_err());
        let chat = |model, stream| {
            serde_json::to_vec(&json!({"model":model,"messages":[],"stream":stream})).unwrap()
        };
        assert!(json_body(crate::openrouter::CHAT, &chat(TEXT, false)).is_ok());
        assert!(json_body(crate::openrouter::CHAT, &chat(TEXT, true)).is_err());
        assert!(json_body(crate::openrouter::CHAT, &chat(LEGACY, false)).is_err());
    }
}
