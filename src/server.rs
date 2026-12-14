use crate::{
    policy::{Policy, Route},
    sessions::Sessions,
    source::{SecretSource, limited},
    tls::Trust,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, header, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::Semaphore,
    time::timeout,
};
use uuid::Uuid;

pub const API: &str = "/api/v1/agent-vault";
pub const HOST: &str = "app.infisical.com";
pub const DOMAIN: &str = "https://app.infisical.com";
pub(crate) type Reply = Response<Full<Bytes>>;
pub(crate) type Req = Request<Incoming>;
pub struct Broker {
    pub policy: Policy,
    pub source: Box<dyn SecretSource>,
    pub client: reqwest::Client,
    pub sessions: Mutex<Sessions>,
    pub trust: Trust,
}
pub(crate) fn response(status: u16, body: Value) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}
pub(crate) fn deny(status: u16) -> Reply {
    response(
        status,
        match status {
            501 => json!({"error":"not_implemented","message":"not implemented"}),
            404 => json!({"error":"not_found"}),
            502 => json!({"error":"upstream_unavailable"}),
            _ => json!({"error":"access_denied"}),
        },
    )
}
fn known(method: &str, path: &str) -> bool {
    static SPEC: OnceLock<Value> = OnceLock::new();
    let spec =
        SPEC.get_or_init(|| serde_json::from_str(include_str!("../compatibility.json")).unwrap());
    spec["operations"].as_array().unwrap().iter().any(|op| {
        let mut parts = path.split('/');
        op[0] == method
            && op[1].as_str().unwrap().split('/').all(|segment| {
                parts.next().is_some_and(|p| {
                    if segment.starts_with(':') {
                        !p.is_empty()
                    } else {
                        p == segment
                    }
                })
            })
            && parts.next().is_none()
    })
}
pub(crate) fn header_one(req: &Req, name: header::HeaderName) -> Result<&str> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next().context("missing header")?.to_str()?;
    ensure!(values.next().is_none());
    Ok(value)
}
fn proxy_token(req: &Req) -> Result<String> {
    let raw = header_one(req, header::PROXY_AUTHORIZATION)?;
    let basic = STANDARD.decode(raw.strip_prefix("Basic ").context("auth")?)?;
    Ok(std::str::from_utf8(&basic)?
        .strip_prefix("x-agent-vault:")
        .context("auth")?
        .to_owned())
}
pub(crate) async fn body(req: Req) -> Result<Bytes> {
    Limited::new(req.into_body(), 8192)
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|_| anyhow::anyhow!("body"))
}
fn service(b: &Broker) -> Value {
    let p = &b.policy;
    let paths = match p.route {
        Route::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::PATHS
            .map(str::to_owned)
            .into(),
        Route::TubeScribeApify { .. } => crate::tubescribe_apify::PATHS.map(str::to_owned).into(),
        _ => vec![p.route.path()],
    };
    json!({"id":p.service_id,"name":p.service,"type":"http","status":"ready",
        "hosts":[p.route.authority()],"hostPattern":p.route.authority(),"allowedMethods":p.route.methods(),
        "allowedPathPrefixes":paths,"customHeaders":[],
        "credential":{"addedByProxy":true,"header":"Authorization"} })
}
impl Broker {
    pub(crate) fn auth(&self, token: &str) -> Result<Uuid> {
        self.sessions
            .lock()
            .unwrap()
            .lookup(token)
            .context("expired")
    }
    fn public(&self) -> Value {
        json!({"certificate":self.trust.pem,"fingerprint":self.trust.fingerprint,
            "name":"Runvault","proxyId":self.policy.bundle_id,"proxy":self.policy.proxy.to_string()})
    }
    async fn control(&self, req: Req) -> Result<Reply> {
        // Only the owner-only Unix socket can reach these management operations.
        let p = &self.policy;
        if req.uri().path() == "/_agent-vault/ca" && req.method() == "GET" {
            return Ok(response(200, self.public()));
        }
        let Some(path) = req.uri().path().strip_prefix(API) else {
            return Ok(deny(404));
        };
        let method = req.method().as_str();
        let data = match (method, path) {
            ("POST", "/sessions") => {
                let input = serde_json::from_slice(&body(req).await?)?;
                self.sessions.lock().unwrap().mint(p, input)?
            }
            ("POST", "/session/revoke") => {
                let token = header_one(&req, header::AUTHORIZATION)?
                    .strip_prefix("Bearer ")
                    .context("auth")?;
                let id = self.auth(token)?;
                self.sessions.lock().unwrap().revoke(id)?
            }
            ("POST", s) if s.starts_with("/sessions/") && s.ends_with("/revoke") => {
                let id = Uuid::parse_str(
                    s.strip_prefix("/sessions/")
                        .and_then(|v| v.strip_suffix("/revoke"))
                        .context("session id")?,
                )?;
                self.sessions.lock().unwrap().revoke(id)?
            }
            ("GET", "/sessions") => {
                let sessions = self.sessions.lock().unwrap();
                let entries = sessions.list();
                json!({"sessions":entries,"totalCount":entries.len()})
            }
            ("GET", "/access-bundles") => {
                json!({"accessBundles":[{"name":p.bundle,"id":p.bundle_id,"projectId":p.project}],"totalCount":1})
            }
            ("GET", s) if s == format!("/access-bundles/{}", p.bundle_id) => {
                json!({"accessBundle":{"name":p.bundle,"id":p.bundle_id,"projectId":p.project,"services":[service(self)]}})
            }
            ("GET", s) if s == format!("/services/{}", p.service_id) => {
                json!({"service":service(self)})
            }
            _ => return Ok(deny(if known(method, path) { 501 } else { 404 })),
        };
        Ok(response(200, data))
    }
    async fn request(&self, req: Req, token: &str, host: Option<&str>) -> Result<Reply> {
        let id = self.auth(token)?;
        let route = &self.policy.route;
        let method = req.method().clone();
        let uri = req.uri();
        let authority = header_one(&req, header::HOST)?;
        if let Some(host) = host {
            ensure!(
                uri.scheme().is_none()
                    && uri.authority().is_none()
                    && (authority == host || authority == format!("{host}:443"))
            );
            if host == HOST {
                ensure!(uri.query().is_none());
                let Some(path) = uri.path().strip_prefix(API) else {
                    return Ok(deny(404));
                };
                match (method.as_str(), path) {
                    ("GET" | "HEAD", "/session/services") => {
                        let mut reply = response(
                            200,
                            json!({"agentVault":{"proxy":"Runvault"},
                            "session":{"id":id,"accessBundle":self.policy.bundle},"services":[service(self)]}),
                        );
                        reply
                            .headers_mut()
                            .insert("x-agent-vault-decision", "discovery".parse()?);
                        reply.headers_mut().insert(
                            "x-agent-vault-api-url",
                            "https://app.infisical.com/api".parse()?,
                        );
                        return Ok(reply);
                    }
                    ("POST", "/session/revoke") => {
                        ensure!(
                            header_one(&req, header::AUTHORIZATION)? == format!("Bearer {token}")
                        );
                        return Ok(response(200, self.sessions.lock().unwrap().revoke(id)?));
                    }
                    _ => {
                        return Ok(deny(if known(method.as_str(), path) {
                            501
                        } else {
                            404
                        }));
                    }
                }
            }
            if matches!(route, Route::TubeScribeOpenRouter { .. }) {
                return crate::tubescribe_openrouter::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::TubeScribeApify { .. }) {
                return crate::tubescribe_apify::forward(self, req, token, id, host).await;
            }
            ensure!(matches!(route, Route::HttpsRead { .. }) && host == route.authority());
        } else {
            ensure!(
                matches!(route, Route::DstackStatus { .. })
                    && uri.to_string() == route.url()
                    && authority == route.authority()
            );
        }
        ensure!(
            uri.path() == route.path()
                && uri.query().is_none()
                && route.methods().contains(&method.as_str())
        );
        let mut upstream = self.client.request(method.clone(), route.url());
        if matches!(route, Route::DstackStatus { .. }) {
            ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
            let version = header_one(&req, header::HeaderName::from_static("x-api-version"))?;
            ensure!(
                version.len() <= 64
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
            );
            upstream = upstream.header("x-api-version", version);
        }
        let allocation = route.allocation(&body(req).await?)?;
        if let Some(name) = &allocation {
            upstream = upstream.json(&json!({"run_name":name}));
        }
        let Ok(value) = self.source.resolve().await else {
            return Ok(deny(502));
        };
        // Check the lease again after waiting for a source refresh.
        ensure!(self.auth(token)? == id);
        let Ok(result) = upstream.bearer_auth(value.as_str()).send().await else {
            return Ok(deny(502));
        };
        let status = result.status();
        eprintln!(
            "event=forward session={id} method={method} status={}",
            status.as_u16()
        );
        if !status.is_success() {
            return Ok(deny(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            }));
        }
        let raw = limited(result, 4 * 1024 * 1024).await?;
        ensure!(!raw.windows(value.len()).any(|w| w == value.as_bytes()));
        if method == "HEAD" {
            return Ok(response(status.as_u16(), Value::Null));
        }
        let data: Value = serde_json::from_slice(&raw)?;
        if let Route::DstackStatus { project, .. } = route {
            let name = allocation.context("allocation")?;
            ensure!(data["project_name"] == *project && data["run_spec"]["run_name"] == name);
            let state = data["status"].as_str().context("status")?;
            ensure!(
                !state.is_empty()
                    && state.len() <= 32
                    && state
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || b"_-".contains(&b))
            );
            return Ok(response(
                200,
                json!({"project_name":project,"run_spec":{"run_name":name},"status":state}),
            ));
        }
        ensure!(!data.to_string().contains(value.as_str()));
        Ok(response(status.as_u16(), data))
    }
    async fn proxy(self: Arc<Self>, mut req: Req) -> Result<Reply> {
        if req.uri().authority().is_none()
            && req.method() == "GET"
            && req.uri().path() == "/_agent-vault/ca"
        {
            return Ok(response(200, self.public()));
        }
        let Ok(token) = proxy_token(&req) else {
            return Ok(deny(407));
        };
        if self.auth(&token).is_err() {
            return Ok(deny(407));
        }
        if req.uri().path() == "/_agent-vault/native-services" {
            return Ok(deny(501));
        }
        if req.method() != "CONNECT" {
            return self.request(req, &token, None).await;
        }
        let authority = req.uri().authority().context("authority")?;
        if authority.as_str().ends_with(".svc.agent-vault:1") {
            return Ok(deny(501));
        }
        let host = authority.host().to_string();
        ensure!(authority.as_str() == format!("{host}:443"));
        if req.version() != hyper::Version::HTTP_10 || req.headers().contains_key(header::HOST) {
            ensure!(header_one(&req, header::HOST)? == authority.as_str());
        }
        let tls = self
            .trust
            .acceptors
            .get(&host)
            .context("unapproved host")?
            .clone();
        let upgrade = hyper::upgrade::on(&mut req);
        let tunnel_seconds = match self.policy.route {
            Route::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::TIMEOUT + 10,
            _ => 60,
        };
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(tunnel_seconds), async move {
                let stream = tls.accept(TokioIo::new(upgrade.await?)).await?;
                ensure!(stream.get_ref().1.server_name() == Some(host.as_str()));
                http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req| {
                            let future = self.request(req, &token, Some(&host));
                            finish(future)
                        }),
                    )
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        });
        Ok(Response::new(Full::new(Bytes::new())))
    }
}
async fn finish(f: impl std::future::Future<Output = Result<Reply>>) -> Result<Reply, Infallible> {
    let reply = f.await.unwrap_or_else(|_| deny(403));
    if reply.status().is_client_error() || reply.status().is_server_error() {
        eprintln!("event=denied status={}", reply.status().as_u16());
    }
    Ok(reply)
}
pub async fn serve(b: Arc<Broker>, socket: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = socket.parent().context("socket")?;
    let info = parent.metadata()?;
    ensure!(
        parent.is_absolute()
            && parent.canonicalize()? == parent
            && info.mode() & 0o077 == 0
            && info.uid() == b.policy.issuer_uid
    );
    let net = TcpListener::bind(b.policy.proxy).await?;
    let control = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    let slots = Arc::new(Semaphore::new(64));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _=terminate.recv()=>break,
            _=tokio::signal::ctrl_c()=>break,
            Ok((io,_))=control.accept()=>{
                if io.peer_cred()?.uid()!=b.policy.issuer_uid {continue}
                let Ok(permit)=slots.clone().try_acquire_owned() else {continue};
                let broker=b.clone();
                tokio::spawn(async move{
                    let _permit=permit;
                    let _=timeout(Duration::from_secs(10),http1::Builder::new().keep_alive(false).serve_connection(
                        TokioIo::new(io),service_fn(|req|finish(broker.control(req))))).await;
                });
            }
            Ok((io,_))=net.accept()=>{
                let Ok(permit)=slots.clone().try_acquire_owned() else {continue};
                let broker=b.clone();
                tokio::spawn(async move{
                    let _permit=permit;
                    let _=timeout(Duration::from_secs(40),http1::Builder::new().serve_connection(
                        TokioIo::new(io),service_fn(|req|finish(broker.clone().proxy(req)))).with_upgrades()).await;
                });
            }
        }
    }
    std::fs::remove_file(socket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognize_reserved_methods_without_catching_unknown_operations() {
        let spec: Value = serde_json::from_str(include_str!("../compatibility.json")).unwrap();
        let mut seen = std::collections::HashSet::new();
        for op in spec["operations"].as_array().unwrap() {
            let method = op[0].as_str().unwrap();
            let template = op[1].as_str().unwrap();
            let path = template
                .split('/')
                .map(|s| if s.starts_with(':') { "id" } else { s })
                .collect::<Vec<_>>()
                .join("/");
            assert!(known(method, &path));
            assert!(seen.insert((method, template)));
        }
        assert_eq!(seen.len(), 89);
        assert!(!known("DELETE", "/unregistered"));
        assert!(!known("POST", "/sessions//revoke"));
    }
}
