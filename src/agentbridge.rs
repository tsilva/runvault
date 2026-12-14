//! Preserve the reviewed HTTP surface of the local AgentBridge client routes.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Request, Response, Uri, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{collections::BTreeSet, net::Ipv4Addr, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use uuid::Uuid;

const REQUEST_LIMIT: usize = 64 * 1024 * 1024;
const MODEL_ENDPOINTS: &str = "/api/v1/openrouter/models/{segment}/{segment}/endpoints";
const IMAGE_ENDPOINTS: &str = "/api/v1/openrouter/images/models/{segment}/{segment}/endpoints";

fn model_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !matches!(segment, "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn matches_path(scope: &str, path: &str) -> bool {
    let prefix = match scope {
        MODEL_ENDPOINTS => "/api/v1/openrouter/models/",
        IMAGE_ENDPOINTS => "/api/v1/openrouter/images/models/",
        _ => return scope == path,
    };
    path.strip_prefix(prefix)
        .and_then(|path| path.strip_suffix("/endpoints"))
        .and_then(|model| model.split_once('/'))
        .is_some_and(|(owner, model)| model_segment(owner) && model_segment(model))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    #[serde(with = "method")]
    method: Method,
    pub path: String,
    #[serde(default)]
    localhost: bool,
    #[serde(default)]
    queries: Vec<String>,
}

mod method {
    use hyper::Method;
    use serde::{Deserialize, Deserializer, de::Error};

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Method, D::Error> {
        let name = String::deserialize(input)?;
        Method::from_bytes(name.as_bytes()).map_err(D::Error::custom)
    }
}

impl Operation {
    pub(crate) fn is_keyless(&self) -> bool {
        !self.localhost
            && self.queries.is_empty()
            && matches!(
                (&self.method, self.path.as_str()),
                (&Method::GET, "/api/v1/models") | (&Method::POST, "/api/v1/chat/completions")
            )
    }

    pub(crate) fn authority(&self, port: u16) -> String {
        if self.localhost {
            format!("localhost:{port}")
        } else {
            format!("127.0.0.1:{port}")
        }
    }

    fn accepts(&self, port: u16, method: &Method, uri: &Uri) -> bool {
        let query = uri.query().unwrap_or_default();
        self.method == *method
            && matches_path(&self.path, uri.path())
            && uri
                .authority()
                .is_some_and(|authority| authority.as_str() == self.authority(port))
            && if self.queries.is_empty() {
                query.is_empty()
            } else {
                self.queries.iter().any(|q| q == query)
            }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reshoot {
    port: u16,
    operations: Vec<Operation>,
}

impl Reshoot {
    pub(crate) fn validate(&self, reserved: &[u16]) -> Result<()> {
        ensure!(self.port >= 1024 && !reserved.contains(&self.port));
        validate(&self.operations)?;
        ensure!(
            self.operations.len() == 4
                && self.operations.iter().all(|op| {
                    op.queries.is_empty()
                        && matches!(
                            (op.localhost, &op.method, op.path.as_str()),
                            (false, &Method::GET, "/api/v1/models")
                                | (
                                    false,
                                    &Method::POST,
                                    "/api/v1/chat/completions" | "/api/v1/images"
                                )
                                | (true, &Method::GET, "/api/v1/openrouter/key")
                        )
                })
        );
        Ok(())
    }

    pub(crate) fn authorities(&self) -> [String; 2] {
        [
            format!("127.0.0.1:{}", self.port),
            format!("localhost:{}", self.port),
        ]
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        token: &str,
        lease: Uuid,
    ) -> Result<Reply> {
        forward_scoped(
            broker,
            req,
            token,
            lease,
            self.port,
            Some("agentbridge_public_placeholder"),
            &self.operations,
        )
        .await
    }
}

pub(crate) fn methods(operations: &[Operation]) -> &'static [&'static str] {
    match (
        operations.iter().any(|op| op.method == Method::GET),
        operations.iter().any(|op| op.method == Method::POST),
    ) {
        (true, true) => &["GET", "POST"],
        (true, false) => &["GET"],
        (false, true) => &["POST"],
        _ => &[],
    }
}

pub(crate) fn validate(operations: &[Operation]) -> Result<()> {
    ensure!((1..=16).contains(&operations.len()));
    let mut keys = BTreeSet::new();
    for op in operations {
        let allowed = match (op.localhost, &op.method, op.path.as_str()) {
            (false, &Method::GET, "/api/v1/models" | "/api/v1/capabilities")
            | (
                false,
                &Method::POST,
                "/api/v1/chat/completions" | "/api/v1/embeddings" | "/api/v1/images",
            )
            | (
                true,
                &Method::GET,
                "/api/v1/openrouter/credits"
                | "/api/v1/openrouter/key"
                | "/api/v1/openrouter/endpoints/zdr"
                | "/api/v1/openrouter/images/models"
                | MODEL_ENDPOINTS
                | IMAGE_ENDPOINTS,
            ) => op.queries.iter().all(String::is_empty),
            (true, &Method::GET, "/api/v1/openrouter/models") => op.queries.iter().all(|q| {
                matches!(
                    q.as_str(),
                    "" | "output_modalities=image" | "output_modalities=embeddings"
                )
            }),
            _ => false,
        };
        ensure!(
            allowed
                && op.queries.len() <= 3
                && keys.insert((op.localhost, op.method.as_str(), op.path.as_str()))
        );
    }
    Ok(())
}

pub(crate) async fn forward(broker: &Broker, req: Req, token: &str, lease: Uuid) -> Result<Reply> {
    let Route::AgentBridgeLocal {
        port,
        placeholder,
        operations,
        ..
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong AgentBridge route");
    };
    forward_scoped(
        broker,
        req,
        token,
        lease,
        *port,
        placeholder.as_deref(),
        operations,
    )
    .await
}

async fn forward_scoped(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    port: u16,
    placeholder: Option<&str>,
    operations: &[Operation],
) -> Result<Reply> {
    let uri = req.uri();
    ensure!(uri.scheme_str() == Some("http"));
    let operation = operations
        .iter()
        .find(|op| op.accepts(port, req.method(), uri))
        .context("unreviewed AgentBridge request")?;
    let host = operation.authority(port);
    ensure!(header_one(&req, header::HOST)? == host);
    let auth = if let Some(marker) = placeholder {
        let value = header_one(&req, header::AUTHORIZATION)?;
        ensure!(value == format!("Bearer {marker}"));
        Some(value)
    } else {
        ensure!(!req.headers().contains_key(header::AUTHORIZATION));
        None
    };
    for name in ["cookie", "x-api-key", "api-key"] {
        ensure!(!req.headers().contains_key(name));
    }
    let post = req.method() == Method::POST;
    let limit = if post { REQUEST_LIMIT } else { 0 };
    if let Some(length) = req.headers().get(header::CONTENT_LENGTH) {
        ensure!(length.to_str()?.parse::<usize>()? <= limit);
    }
    let target = Uri::builder()
        .path_and_query(uri.path_and_query().context("missing target")?.clone())
        .build()?;
    let mut forwarded = Request::builder()
        .method(req.method())
        .uri(target)
        .header(header::HOST, &host)
        .header(header::CONNECTION, "close")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = auth {
        forwarded = forwarded.header(header::AUTHORIZATION, auth);
    }
    for name in [header::ACCEPT, header::CONTENT_TYPE, header::CONTENT_LENGTH] {
        if req.headers().contains_key(&name) {
            forwarded = forwarded.header(&name, header_one(&req, name.clone())?);
        }
    }
    if post {
        ensure!(
            header_one(&req, header::CONTENT_TYPE)?.split(';').next() == Some("application/json")
        );
    }
    let stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await??;
    ensure!(broker.auth(token)? == lease);
    let (mut client, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let upstream = client
        .send_request(forwarded.body(Limited::new(req.into_body(), limit))?)
        .await?;
    let status = upstream.status();
    eprintln!("event=agentbridge_local status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    for name in [
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
    ] {
        if let Some(value) = upstream.headers().get(&name) {
            reply = reply.header(name, value);
        }
    }
    Ok(reply.body(
        upstream
            .into_body()
            .map_err(std::io::Error::other)
            .boxed_unsync(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keyless_routes_require_explicit_selection_and_limit_operations() {
        let valid = json!({
            "project":Uuid::nil(),"bundle":"fixture","bundle_id":Uuid::nil(),
            "service":"bridge","service_id":Uuid::nil(),"issuer_uid":501,
            "proxy":"127.0.0.1:18333","max_seconds":1800,
            "route":{"kind":"agentbridge-local","port":8082,"keyless":true,
                     "operations":[{"method":"GET","path":"/api/v1/models"}]}
        });
        let policy: crate::policy::Policy = serde_json::from_value(valid.clone()).unwrap();
        assert!(policy.validate().is_ok());

        let mut missing_auth = valid.clone();
        missing_auth["route"]
            .as_object_mut()
            .unwrap()
            .remove("keyless");
        let mut both_modes = valid.clone();
        both_modes["route"]["placeholder"] = json!("synthetic_placeholder");
        let mut metadata = valid;
        metadata["route"]["operations"] = json!([
            {"method":"GET","path":"/api/v1/openrouter/models","localhost":true}
        ]);
        for invalid in [missing_auth, both_modes, metadata] {
            let policy: crate::policy::Policy = serde_json::from_value(invalid).unwrap();
            assert!(policy.validate().is_err());
        }
    }

    #[test]
    fn limits_methods_paths_and_metadata_queries_to_the_reviewed_authority() {
        let scopes: Vec<Operation> = serde_json::from_value(json!([
            {"method":"GET","path":"/api/v1/models"},
            {"method":"GET","path":"/api/v1/openrouter/models","localhost":true,
             "queries":["","output_modalities=embeddings"]}
        ]))
        .unwrap();
        validate(&scopes).unwrap();
        let check = |method, url: &str| {
            scopes
                .iter()
                .any(|op| op.accepts(8082, &method, &url.parse().unwrap()))
        };
        assert!(check(Method::GET, "http://127.0.0.1:8082/api/v1/models"));
        assert!(check(
            Method::GET,
            "http://localhost:8082/api/v1/openrouter/models?output_modalities=embeddings"
        ));
        assert!(!check(
            Method::POST,
            "http://127.0.0.1:8082/api/v1/chat/completions"
        ));
        assert!(!check(
            Method::GET,
            "http://localhost:8082/api/v1/openrouter/models?output_modalities=image"
        ));
        assert!(!check(Method::GET, "http://127.0.0.1:8083/api/v1/models"));
    }

    #[test]
    fn limits_openrouter_endpoint_discovery_to_two_model_segments() {
        let scopes: Vec<Operation> = serde_json::from_value(json!([
            {"method":"GET","path":MODEL_ENDPOINTS,"localhost":true},
            {"method":"GET","path":IMAGE_ENDPOINTS,"localhost":true}
        ]))
        .unwrap();
        validate(&scopes).unwrap();
        let check = |method, url: &str| {
            scopes
                .iter()
                .any(|op| op.accepts(8082, &method, &url.parse().unwrap()))
        };
        assert!(check(
            Method::GET,
            "http://localhost:8082/api/v1/openrouter/models/org/model-1.0/endpoints"
        ));
        let image = "http://localhost:8082/api/v1/openrouter/images/models/org/model/endpoints";
        assert!(check(Method::GET, image));
        assert!(!check(Method::POST, image));
        for rejected in [
            "http://localhost:8082/api/v1/openrouter/models/org/endpoints",
            "http://localhost:8082/api/v1/openrouter/models/org/model/extra/endpoints",
            "http://localhost:8082/api/v1/openrouter/models/org/../endpoints",
            "http://localhost:8082/api/v1/openrouter/models/org/model%2Fextra/endpoints",
            "http://localhost:8082/api/v1/openrouter/models/org/model/endpoints?limit=1",
            "http://127.0.0.1:8082/api/v1/openrouter/models/org/model/endpoints",
        ] {
            assert!(!check(Method::GET, rejected), "{rejected}");
        }
    }
}
