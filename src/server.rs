use crate::{
    policy::{Policy, Route},
    sessions::Sessions,
    source::{Secret, SecretSource, limited},
    tls::Trust,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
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
pub(crate) type Reply = Response<UnsyncBoxBody<Bytes, std::io::Error>>;
pub(crate) type Req = Request<Incoming>;
pub struct Broker {
    pub policy: Policy,
    pub scheduling: Option<crate::admission::Scheduling>,
    pub source: Upstream,
    pub transport: Option<crate::transport::ManagedSsh>,
    pub client: reqwest::Client,
    pub sessions: Mutex<Sessions>,
    pub trust: Trust,
}
pub enum Upstream {
    Public,
    Credential(Box<dyn SecretSource>),
    LocalDatabase {
        database: Box<dyn SecretSource>,
        clerk: Option<Box<dyn SecretSource>>,
        storage: Option<Box<dyn SecretSource>>,
    },
    Vercel(crate::vercel::Inventory),
    Catalog(crate::catalog::Catalog),
    R2Publisher(crate::r2_publisher::Publisher),
    AipitStorage(crate::aipit_storage::Storage),
    ScummwebPublisher(crate::scummweb::Publisher),
    YouTubeReplay(crate::youtube::Replay),
}
impl Upstream {
    pub(crate) async fn resolve(&self) -> Result<Secret> {
        match self {
            Self::Public => anyhow::bail!("public route has no credential"),
            Self::Credential(source) => source.resolve().await,
            Self::LocalDatabase { database, .. } => database.resolve().await,
            Self::Vercel(_) => {
                anyhow::bail!("native Vercel inventory does not expose a credential")
            }
            Self::Catalog(_) => anyhow::bail!("catalog does not expose its signing credentials"),
            Self::R2Publisher(_) | Self::ScummwebPublisher(_) | Self::AipitStorage(_) => anyhow::bail!("storage route does not expose its signing credentials"),
            Self::YouTubeReplay(_) => anyhow::bail!("replay route does not expose its credential"),
        }
    }
}
pub(crate) fn full(bytes: Bytes) -> UnsyncBoxBody<Bytes, std::io::Error> {
    Full::new(bytes).map_err(|never| match never {}).boxed_unsync()
}
pub(crate) fn response(status: u16, body: Value) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(Bytes::from(body.to_string())))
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
    let paths = match &p.route {
        Route::GoogleAnalyticsRead {
            property_ids,
            realtime,
            ..
        } => crate::ga4::paths(property_ids, *realtime).collect(),
        Route::GitHubInventory { .. } => {
            vec!["/graphql".into(), "/repos/".into(), "/advisories/".into()]
        }
        Route::VercelInventory { .. } => crate::vercel::PATHS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
        Route::ScummbenchWandb { projects, .. } => std::iter::once(p.route.path())
            .chain(projects.iter().map(|project| format!("/files/tsilva/{project}/")))
            .collect(),
        Route::GmailRead { messages: true, .. } => vec![crate::gmail::PROFILE.into(), crate::gmail::MESSAGES.into()],
        Route::OpenRouterJson { agentbridge: true, .. } => crate::openrouter::paths(),
        Route::OpenRouterJson { waldofinder: true, .. } => crate::openrouter::waldofinder_paths(),
        Route::OpenRouterJson { chat: true, .. } => vec![crate::openrouter::KEY.into(), crate::openrouter::CHAT.into()],
        Route::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::PATHS.map(str::to_owned).into(),
        Route::TubeScribeApify { .. } => crate::tubescribe_apify::PATHS.map(str::to_owned).into(),
        Route::CloudflareRelay { account, worker, deploy, .. } => crate::cloudflare_relay::paths(account, worker, *deploy),
        Route::AgentBridgeLocal { operations, .. } => operations.iter().map(|op| op.path.clone()).collect(),
        Route::LocalDatabase { .. } => crate::local_database::PATHS.map(str::to_owned).into(),
        Route::Tinker => crate::tinker::paths(),
        Route::PriceSheets { write: true, .. } => vec![p.route.path(), format!("{}:batchUpdate", p.route.path())],
        Route::WatchlistSheets { write, .. } => crate::sheets::watchlist_paths(&p.route.path(), *write),
        Route::GoogleHealthRead { .. } => crate::google_health::paths(),
        Route::R2Publisher { buckets } => buckets.iter().map(|b| format!("/{}", b.bucket)).collect(),
        Route::ScummwebPublisher { publisher, .. } => publisher.paths().iter().map(|path| (*path).to_owned()).collect(),
        Route::YouTubeReplay { .. } => [crate::youtube::CHANNEL, crate::youtube::UPLOAD, crate::youtube::CHUNK].map(str::to_owned).into(),
        Route::HuggingFacePublisher { owner, benchmark_dataset: Some(dataset), .. } => vec![
            crate::hub::IDENTITY.into(), "/api/repos/create".into(), "/api/validate-yaml".into(),
            format!("/api/datasets/{owner}/{dataset}"),
            format!("/datasets/{owner}/{dataset}.git/info/lfs/objects/batch"), "/runbox-lfs/".into(),
        ],
        Route::HuggingFacePublisher { owner, .. } => vec![
            crate::hub::IDENTITY.into(), "/api/repos/create".into(), "/api/validate-yaml".into(),
            format!("/api/datasets/{owner}/"), format!("/datasets/{owner}/"), "/runbox-lfs/".into(),
        ],
        _ => vec![p.route.path()],
    };
    let credential = if matches!(p.route, Route::GitHubPublicRepos { .. } | Route::AgentBridgeLocal { .. }) {
        json!({"type":"passthrough","addedByProxy":false})
    } else if matches!(p.route, Route::GmailObsidianWebhook { .. }) {
        json!({"addedByProxy":true,"bodyField":"token"})
    } else if matches!(p.route, Route::ScummwebPublisher { .. }) {
        json!({"addedByProxy":true,"header":crate::scummweb::CREDENTIAL})
    } else if matches!(p.route, Route::NeonMigrationAudit { .. }) {
        json!({"addedByProxy":true,"header":crate::neon_audit::CONNECTION_HEADER})
    } else if matches!(p.route, Route::LocalDatabase { .. }) {
        json!({"addedByProxy":true,"header":crate::local_database::CONNECTION})
    } else if matches!(p.route, Route::Tinker) {
        json!({"addedByProxy":true,"header":crate::tinker::CREDENTIAL})
    } else {
        json!({"addedByProxy":true,"header":"Authorization"})
    };
    let hosts = match &p.route {
        Route::R2Publisher { buckets } => buckets.iter().map(|b| b.endpoint.to_string()).collect(),
        Route::AgentBridgeLocal { port, operations, .. } => operations.iter()
            .map(|op| op.authority(*port))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter().collect(),
        _ => vec![p.route.authority()],
    };
    json!({"id":p.service_id,"name":p.service,"type":"http","status":"ready",
        "hosts":hosts,"hostPattern":p.route.authority(),"allowedMethods":p.route.methods(),
        "allowedPathPrefixes":paths,"customHeaders":[],
        "credential":credential })
}
impl Broker {
    fn services(&self) -> Vec<Value> {
        let mut services = vec![service(self)];
        if let Route::LocalDatabase { clerk: Some(clerk), .. } = &self.policy.route {
            let authority = clerk.authority();
            services.push(json!({
                "name":"local-development-clerk","type":"http","status":"ready",
                "hosts":[authority],"hostPattern":authority,
                "allowedMethods":["GET"],"allowedPathPrefixes":clerk.paths(),
                "credential":{"addedByProxy":true,"header":clerk.relay_header()}
            }));
        }
        if let Route::LocalDatabase { storage: Some(storage), .. } = &self.policy.route {
            let authority = storage.authority();
            services.push(json!({
                "name":"local-development-storage","type":"http","status":"ready",
                "hosts":[authority],"hostPattern":authority,
                "allowedMethods":["POST"],"allowedPathPrefixes":storage.paths(),
                "credential":{"addedByProxy":true,"header":storage.credential()}
            }));
        }
        if let Route::LocalDatabase { reshoot_agentbridge: Some(agentbridge), .. } = &self.policy.route {
            let [api, meta] = agentbridge.authorities();
            services.extend([
                json!({"name":"reshoot-development-agentbridge","type":"http","status":"ready",
                    "hosts":[api],"hostPattern":api,"allowedMethods":["GET","POST"],
                    "allowedPathPrefixes":["/api/v1/models","/api/v1/chat/completions","/api/v1/images"],
                    "credential":{"type":"passthrough","addedByProxy":false}}),
                json!({"name":"reshoot-development-agentbridge-key","type":"http","status":"ready",
                    "hosts":[meta],"hostPattern":meta,"allowedMethods":["GET"],
                    "allowedPathPrefixes":["/api/v1/openrouter/key"],
                    "credential":{"type":"passthrough","addedByProxy":false}}),
            ]);
        }
        if let Route::AgentBridgeLocal { storage: Some(storage), .. } = &self.policy.route {
            let authority = storage.authority();
            services.push(json!({
                "name":"aipit-storage","type":"http","status":"ready",
                "hosts":[authority],"hostPattern":authority,
                "allowedMethods":["POST"],"allowedPathPrefixes":crate::aipit_storage::PATHS,
                "credential":{"type":"passthrough","addedByProxy":false}
            }));
        }
        if matches!(&self.policy.route, Route::GradlabHub { publication: Some(plan), .. } if plan.has_lfs()) {
            services.push(json!({
                "name":"gradlab-hub-signed-lfs","type":"http","status":"ready",
                "hosts":[crate::hub_lfs::BLOB_HOST],"hostPattern":crate::hub_lfs::BLOB_HOST,
                "allowedMethods":["PUT"],"allowedPathPrefixes":["/repos"],
                "credential":{"type":"passthrough","addedByProxy":false}
            }));
        }
        services
    }

    fn revoke(&self, lease: Uuid) -> Result<Value> {
        let result = self.sessions.lock().unwrap().revoke(lease)?;
        if let Upstream::YouTubeReplay(replay) = &self.source {
            replay.forget(lease);
        }
        Ok(result)
    }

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
                let input: crate::sessions::Mint = serde_json::from_slice(&body(req).await?)?;
                let policy = if let Some(s) = &self.scheduling {
                    s.policy(p, &input.access_bundle)?
                } else {
                    p
                };
                self.sessions.lock().unwrap().mint(policy, input)?
            }
            ("POST", "/session/revoke") => {
                let token = header_one(&req, header::AUTHORIZATION)?
                    .strip_prefix("Bearer ")
                    .context("auth")?;
                let id = self.auth(token)?;
                self.revoke(id)?
            }
            ("POST", s) if s.starts_with("/sessions/") && s.ends_with("/revoke") => {
                let id = Uuid::parse_str(
                    s.strip_prefix("/sessions/")
                        .and_then(|v| v.strip_suffix("/revoke"))
                        .context("session id")?,
                )?;
                self.revoke(id)?
            }
            ("GET", "/sessions") => {
                let sessions = self.sessions.lock().unwrap();
                let entries = sessions.list();
                json!({"sessions":entries,"totalCount":entries.len()})
            }
            ("GET", "/access-bundles") => {
                let rows = if let Some(s) = &self.scheduling {
                    s.bundles(p)
                } else {
                    vec![json!({"name":p.bundle,"id":p.bundle_id,"projectId":p.project})]
                };
                json!({"accessBundles":rows,"totalCount":rows.len()})
            }
            ("GET", s) if s.starts_with("/access-bundles/") || s.starts_with("/services/") => {
                let rows = if let Some(s) = &self.scheduling {
                    s.bundles(p)
                } else {
                    vec![json!({"name":p.bundle,"id":p.bundle_id,"projectId":p.project})]
                };
                for mut row in rows {
                    let entries = if let Some(s) = &self.scheduling {
                        s.catalog(p, row["name"].as_str().context("grant")?)?
                    } else {
                        vec![service(self)]
                    };
                    if row["id"] == s.strip_prefix("/access-bundles/").unwrap_or("") {
                        row["services"] = Value::Array(entries);
                        return Ok(response(200, json!({"accessBundle":row})));
                    }
                    if let Some(item) = entries
                        .into_iter()
                        .find(|e| e["id"] == s.strip_prefix("/services/").unwrap_or(""))
                    {
                        return Ok(response(200, json!({"service":item})));
                    }
                }
                return Ok(deny(404));
            }
            _ => return Ok(deny(if known(method, path) { 501 } else { 404 })),
        };
        Ok(response(200, data))
    }
    async fn request(&self, req: Req, token: &str, host: Option<&str>) -> Result<Reply> {
        let id = self.auth(token)?;
        let route = &self.policy.route;
        let bundle = self.sessions.lock().unwrap().bundle(token)?.to_owned();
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
                            "session":{"id":id,"accessBundle":bundle},"services":if let Some(s)=&self.scheduling {s.catalog(&self.policy,&bundle)?}else{self.services()}}),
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
                        return Ok(response(200, self.revoke(id)?));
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
            if let Some(s) = &self.scheduling {
                return s.https(self, req, token, &bundle, host).await;
            }
            if matches!(route, Route::Tinker) {
                return crate::tinker::forward(self, req, token, id, host).await;
            }
            if let Route::GoogleSheetsRead {
                spreadsheet_id,
                placeholder,
                ..
            } = route
            {
                ensure!(host == crate::sheets::HOST && method == hyper::Method::GET);
                ensure!(
                    header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}")
                );
                let target = crate::sheets::target(route, uri)?;
                ensure!(body(req).await?.is_empty());
                let Ok(value) = self.source.resolve().await else {
                    eprintln!("event=source_failed provider=google_sheets");
                    return Ok(deny(502));
                };
                ensure!(self.auth(token)? == id);
                let Ok(result) = self
                    .client
                    .get(target)
                    .bearer_auth(value.as_str())
                    .send()
                    .await
                else {
                    return Ok(deny(502));
                };
                let status = result.status();
                eprintln!("event=sheets_read session={id} status={}", status.as_u16());
                if status != 200 {
                    return Ok(deny(if status.is_redirection() {
                        502
                    } else {
                        status.as_u16()
                    }));
                }
                let raw = limited(result, 32 * 1024 * 1024).await?;
                let data: Value = serde_json::from_slice(&raw)?;
                ensure!(data["spreadsheetId"] == *spreadsheet_id);
                ensure!(!data.to_string().contains(value.as_str()));
                return Ok(response(200, data));
            }
            if matches!(route, Route::GoogleAnalyticsRead { .. }) {
                return crate::ga4::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::PriceSheets { .. }) {
                return crate::sheets::forward_price(self, req, token, id, host).await;
            }
            if matches!(route, Route::WatchlistSheets { .. }) {
                return crate::sheets::forward_watchlist(self, req, token, id, host).await;
            }
            if matches!(route, Route::GoogleHealthRead { .. }) {
                return crate::google_health::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::GitHubInventory { .. }) {
                return crate::github::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::GitHubPublicRepos { .. }) {
                return crate::github::forward_public(self, req, token, id, host).await;
            }
            if matches!(route, Route::VercelInventory { .. }) {
                return crate::vercel::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::SentryMcp { .. } | Route::WaxonMcp { .. }) {
                return crate::mcp::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::SentryIssuesRead { .. }) {
                return crate::sentry::read_issues(self, req, token, id, host).await;
            }
            if matches!(route, Route::ScummbenchWandb { .. }) {
                return crate::wandb::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::WandbApi { .. }) {
                return crate::wandb::forward_api(self, req, token, id, host).await;
            }
            if matches!(route, Route::GmailRead { .. }) {
                return crate::gmail::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::GmailObsidianWebhook { .. }) {
                return crate::gmail_obsidian::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::OpenRouterJson { .. }) {
                return crate::openrouter::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::TubeScribeOpenRouter { .. }) {
                return crate::tubescribe_openrouter::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::TubeScribeApify { .. }) {
                return crate::tubescribe_apify::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::NeonMigrationAudit { .. }) {
                return crate::neon_audit::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::CloudflareRelay { .. }) {
                return crate::cloudflare_relay::forward(self, req, token, id, host).await;
            }
            if matches!(route, Route::GradlabHub { .. } | Route::HuggingFaceIdentity { .. }) {
                if matches!(route, Route::GradlabHub { publication: Some(plan), .. } if plan.has_lfs())
                    && host == crate::hub_lfs::BLOB_HOST
                {
                    return crate::hub_lfs::upload(self, req, token).await;
                }
                return crate::hub::forward(self, req, token, host).await;
            }
            if matches!(route, Route::HuggingFaceRead { .. } | Route::HuggingFaceWrite { .. }) {
                return crate::hub_access::forward(self, req, token, id, host).await;
            }
            ensure!(matches!(route, Route::HttpsRead { .. }) && host == route.authority());
        } else {
            if let Some(s) = &self.scheduling {
                return s.http(self, req, token, &bundle).await;
            }
            if let Upstream::Catalog(catalog) = &self.source {
                return catalog.read(self, req, token).await;
            }
            if let Upstream::R2Publisher(publisher) = &self.source {
                return publisher.forward(self, req, token, id).await;
            }
            if let Upstream::ScummwebPublisher(publisher) = &self.source {
                return publisher.forward(self, req, token, id).await;
            }
            if let Upstream::YouTubeReplay(replay) = &self.source {
                return replay.forward(self, req, token, id).await;
            }
            if let Route::AgentBridgeLocal { storage, .. } = route {
                if let Some(scope) = storage
                    && req.uri().authority().is_some_and(|host| host.as_str() == scope.authority())
                {
                    let Upstream::AipitStorage(storage) = &self.source else {
                        anyhow::bail!("missing storage signer");
                    };
                    return storage.forward(self, scope, req, token, id).await;
                }
                return crate::agentbridge::forward(self, req, token, id).await;
            }
            if matches!(route, Route::ParsefoodReporting { .. }) {
                return crate::reporting::forward(self, req, token, id).await;
            }
            if let Route::LocalDatabase { clerk, storage, reshoot_agentbridge, .. } = route {
                if let Some(scope) = clerk
                    && uri.authority().is_some_and(|target| target.as_str() == scope.authority())
                {
                    let Upstream::LocalDatabase { clerk: Some(clerk), .. } = &self.source else {
                        anyhow::bail!("missing Clerk Development source");
                    };
                    return scope.forward(self, req, token, id, clerk.as_ref()).await;
                }
                if let Some(scope) = storage
                    && uri.authority().is_some_and(|target| target.as_str() == scope.authority())
                {
                    let Upstream::LocalDatabase { storage: Some(storage), .. } = &self.source else {
                        anyhow::bail!("missing local storage source");
                    };
                    return scope.forward(self, req, token, id, storage.as_ref()).await;
                }
                if let Some(scope) = reshoot_agentbridge
                    && uri.authority().is_some_and(|target| {
                        scope.authorities().iter().any(|authority| authority == target.as_str())
                    })
                {
                    return scope.forward(self, req, token, id).await;
                }
                return crate::local_database::forward(self, req, token, id).await;
            }
            if matches!(route, Route::HuggingFacePublisher { .. }) {
                return crate::hub_publisher::forward(self, req, token, id).await;
            }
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
        let request = upstream.bearer_auth(value.as_str()).build()?;
        let (status, raw) = if let Some(transport) = &self.transport {
            let Ok(response) = transport.forward(route, request).await else {
                eprintln!("event=transport_failed transport=managed_ssh");
                return Ok(deny(502));
            };
            response
        } else {
            let Ok(result) = self.client.execute(request).await else {
                return Ok(deny(502));
            };
            (result.status(), limited(result, 4 * 1024 * 1024).await?)
        };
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
        let target = authority.as_str().to_owned();
        let local_tunnel = match &self.policy.route {
            Route::AgentBridgeLocal { port, operations, storage, .. } => Some(
                operations.iter().any(|op| op.authority(*port) == target)
                    || storage.as_ref().is_some_and(|scope| scope.authority() == target)),
            Route::LocalDatabase { endpoint, clerk, storage, reshoot_agentbridge, .. } => Some(
                endpoint.to_string() == target
                    || clerk.as_ref().is_some_and(|scope| scope.authority() == target)
                    || storage.as_ref().is_some_and(|scope| scope.authority() == target)
                    || reshoot_agentbridge.as_ref().is_some_and(|scope| scope.authorities().contains(&target)),
            ),
            _ => None,
        };
        if let Some(reviewed) = local_tunnel {
            ensure!(reviewed && header_one(&req, header::HOST)? == target);
            let upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let serve = async {
                    let stream = upgrade.await?;
                    http1::Builder::new()
                        .serve_connection(
                            stream,
                            service_fn(|mut inner: Req| {
                                let broker = self.clone();
                                let token = token.clone();
                                let target = target.clone();
                                finish(async move {
                                    ensure!(
                                        inner.uri().scheme().is_none()
                                            && inner.uri().authority().is_none()
                                    );
                                    let path = inner
                                        .uri()
                                        .path_and_query()
                                        .context("missing local request path")?;
                                    *inner.uri_mut() = format!("http://{target}{path}").parse()?;
                                    broker.request(inner, &token, None).await
                                })
                            }),
                        )
                        .await?;
                    Ok::<_, anyhow::Error>(())
                };
                let _ = timeout(Duration::from_secs(self.policy.max_seconds), serve).await;
            });
            return Ok(Response::new(full(Bytes::new())));
        }
        if authority.as_str().ends_with(".svc.agent-vault:1") {
            return Ok(deny(501));
        }
        let host = authority.host().to_string();
        ensure!(authority.as_str() == format!("{host}:443"));
        if req.version() != hyper::Version::HTTP_10 || req.headers().contains_key(header::HOST) {
            let header = header_one(&req, header::HOST)?;
            // These Node clients omit the default port from the CONNECT Host header.
            let node_host = match &self.policy.route {
                Route::GitHubPublicRepos { .. } => Some(crate::github::HOST),
                Route::SentryIssuesRead { .. } => Some(crate::sentry::REST_HOST),
                _ => None,
            };
            ensure!(
                header == authority.as_str()
                    || (node_host == Some(host.as_str()) && header == host)
            );
        }
        let tls = if let Some(s) = &self.scheduling {
            let bundle = self.sessions.lock().unwrap().bundle(&token)?.to_owned();
            s.acceptor(self.as_ref(), &bundle, &host)?
        } else {
            self.trust.acceptor(&host)?
        };
        let upgrade = hyper::upgrade::on(&mut req);
        let long_request = self.scheduling.is_some() || matches!(self.policy.route, Route::OpenRouterJson { chat: true, .. } | Route::CloudflareRelay { deploy: true, .. });
        let response_timeout = if matches!(self.policy.route, Route::GradlabHub { publication: Some(_), .. }) {
            self.policy.max_seconds
        } else if matches!(self.policy.route, Route::GmailObsidianWebhook { .. }) {
            420
        } else if matches!(self.policy.route, Route::OpenRouterJson { agentbridge: true, .. }) {
            crate::openrouter::GATEWAY_TIMEOUT + 10
        } else if matches!(self.policy.route, Route::TubeScribeOpenRouter { .. }) {
            crate::tubescribe_openrouter::TIMEOUT + 10
        } else if long_request {
            120
        } else {
            60
        };
        tokio::spawn(async move {
            let _ = timeout(
                Duration::from_secs(response_timeout),
                async move {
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
                },
            )
            .await;
        });
        Ok(Response::new(full(Bytes::new())))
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
                let Ok(peer) = io.peer_cred() else {continue};
                if peer.uid()!=b.policy.issuer_uid {continue}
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
                    let mut http = http1::Builder::new();
                    let seconds = if matches!(broker.policy.route, Route::R2Publisher { .. } | Route::ScummwebPublisher { .. } | Route::YouTubeReplay { .. } | Route::AgentBridgeLocal { .. } | Route::HuggingFacePublisher { .. }) {
                        http.keep_alive(false)
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10));
                        broker.policy.max_seconds
                    } else if broker.scheduling.is_some() {
                        120
                    } else {
                        40
                    };
                    let _=timeout(Duration::from_secs(seconds),http.serve_connection(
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
