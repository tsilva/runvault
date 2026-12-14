//! Trusted direct-R2 scheduling adapter. Scope is selected at session mint,
//! then enforced independently on each request, including reused CONNECTs.
use crate::{
    login::Login,
    policy::{Policy, Route, word},
    r2::{self, Grant, Role, Signing, Store},
    server::{Broker, HOST, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Response, header};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dedicated: bool,
    pub account_id: String,
    pub mlflow_sha256: BTreeMap<String, String>,
    pub buckets: BTreeMap<Role, r2::Bucket>,
    pub repository: String,
    pub fleet: String,
    pub issuer_bundle: String,
    pub issuer_id: Uuid,
    pub observer_bundle: String,
    pub observer_id: Uuid,
}
pub struct Scheduling {
    dedicated: bool,
    follow_only: bool,
    issuer: Policy,
    observer: Policy,
    repo: String,
    account: String,
    stores: Vec<Store>,
    mlflow: BTreeMap<String, String>,
    slots: Semaphore,
    fleet: String,
}
fn artifact(host: &str) -> bool {
    host.strip_suffix(".blob.core.windows.net")
        .is_some_and(|s| word(s) && !s.contains('_'))
}
fn is_ref(s: &str) -> bool {
    s.strip_prefix("GRADLAB_DIRECT_R2_").is_some_and(|v| {
        v.len() == 16
            && v.bytes()
                .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
    })
}
async fn read_body(req: Req, limit: usize) -> Result<Bytes> {
    Limited::new(req.into_body(), limit)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|_| anyhow::anyhow!("body bounds"))
}
fn clean_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['\\', '%', '#'])
        && !path.contains("//")
        && !path.split('/').any(|s| s == "." || s == "..")
}
fn allowed_github(host: &str, path: &str, method: &Method, repo: &str) -> bool {
    if !clean_path(path) {
        return false;
    }
    match host {
        "api.github.com" => {
            let base = format!("/repos/{repo}");
            (method == Method::GET && (path == base || path.starts_with(&(base.clone() + "/"))))
                || (method == Method::POST && path == "/graphql")
        }
        "github.com" => {
            (method == Method::GET && path == format!("/{repo}.git/info/refs"))
                || (method == Method::POST && path == format!("/{repo}.git/git-upload-pack"))
        }
        _ => artifact(host) && method == Method::GET,
    }
}
impl Scheduling {
    pub fn new(p: &Policy, login: &Login, c: Config) -> Result<Self> {
        ensure!(
            matches!(
                p.route,
                Route::DstackAdmission { .. } | Route::DstackFollow { .. }
            ) && p.reference()?.key == "DSTACK_B3_TOKEN"
        );
        ensure!(!c.dedicated || matches!(p.route, Route::DstackAdmission { .. }));
        ensure!(r2::account(&c.account_id) && c.buckets.len() == 3 && word(&c.fleet));
        ensure!(c.repository.split('/').count() == 2 && c.repository.split('/').all(word));
        ensure!(
            word(&c.issuer_bundle)
                && word(&c.observer_bundle)
                && c.issuer_bundle != c.observer_bundle
                && c.issuer_bundle != p.bundle
                && c.observer_bundle != p.bundle
                && c.issuer_id != c.observer_id
                && c.issuer_id != p.bundle_id
                && c.observer_id != p.bundle_id
        );
        let make = |bundle: String, id: Uuid| Policy {
            bundle,
            bundle_id: id,
            max_seconds: 600,
            ..p.clone()
        };
        ensure!(c.mlflow_sha256.iter().all(|(name, hash)| mlflow_name(name)
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())));
        let mut stores = Vec::new();
        for (role, bucket) in c.buckets {
            stores.push(Store::new(
                role,
                bucket,
                login,
                p.issuer_uid,
                p.reference()?,
            )?);
        }
        let ids = stores
            .iter()
            .map(|s| &s.bucket.parent_access_key_id)
            .collect::<std::collections::HashSet<_>>();
        ensure!(ids.len() == 3);
        Ok(Self {
            dedicated: c.dedicated,
            follow_only: matches!(p.route, Route::DstackFollow { .. }),
            issuer: make(c.issuer_bundle, c.issuer_id),
            observer: make(c.observer_bundle, c.observer_id),
            account: c.account_id,
            mlflow: c.mlflow_sha256,
            stores,
            repo: c.repository,
            slots: Semaphore::new(2),
            fleet: c.fleet,
        })
    }
    pub fn policy<'a>(&'a self, p: &'a Policy, name: &str) -> Result<&'a Policy> {
        self.policies(p)
            .into_iter()
            .flatten()
            .find(|q| q.bundle == name)
            .context("unknown grant")
    }
    fn policies<'a>(&'a self, p: &'a Policy) -> [Option<&'a Policy>; 3] {
        // The follow broker exposes its primary read lease through its own socket.
        [
            Some(p),
            (!self.follow_only).then_some(&self.issuer),
            (!self.follow_only).then_some(&self.observer),
        ]
    }
    pub fn bundles(&self, p: &Policy) -> Vec<Value> {
        self.policies(p)
            .into_iter()
            .flatten()
            .map(|q| json!({"name":q.bundle,"id":q.bundle_id,"projectId":p.project}))
            .collect()
    }
    fn mint_path(&self) -> String {
        format!(
            "/client/v4/accounts/{}/r2/temp-access-credentials",
            self.account
        )
    }
    pub fn catalog(&self, p: &Policy, bundle: &str) -> Result<Vec<Value>> {
        let selected = self.policy(p, bundle)?;
        if bundle != p.bundle {
            return Ok(vec![
                json!({"id":selected.bundle_id,"name":bundle,"type":"http","status":"ready",
                "hosts":["api.cloudflare.com"],"allowedMethods":["POST"],"allowedPathPrefixes":[self.mint_path()],
                "customHeaders":[],"credential":{"addedByProxy":true,"header":"Authorization"},"localSigning":true,
                "observerOnly":bundle==self.observer.bundle}),
            ]);
        }
        let paths = if self.follow_only {
            vec![p.route.path()]
        } else {
            vec![p.route.path(), "/api/runs/list".to_owned()]
        };
        let storage_methods: &[&str] = if self.follow_only {
            &["HEAD", "GET"]
        } else {
            &["HEAD", "GET", "PUT", "DELETE"]
        };
        let mut entries = vec![
            json!({"id":p.service_id,"name":p.service,"type":"http","status":"ready",
            "hosts":[p.route.authority()],"allowedMethods":["POST"],"allowedPathPrefixes":paths,
            "customHeaders":[],"credential":{"addedByProxy":true,"header":"Authorization"}}),
        ];
        for s in &self.stores {
            entries.push(json!({"name":s.bucket.name,"type":"http","status":"ready",
            "hosts":[format!("127.0.0.1:{}",s.role.port())],
            "allowedMethods":storage_methods,
            "allowedPathPrefixes":[format!("/{}",s.bucket.name)],"customHeaders":[],
            "credential":{"addedByProxy":true,"header":"Authorization"}}));
        }
        Ok(entries)
    }
    pub fn acceptor(&self, b: &Broker, bundle: &str, host: &str) -> Result<TlsAcceptor> {
        self.policy(&b.policy, bundle)?;
        if host == HOST {
            return b.trust.acceptor(host);
        }
        ensure!(!self.follow_only);
        if bundle == b.policy.bundle {
            if artifact(host) {
                return b.trust.artifact_acceptor(host);
            }
            ensure!(matches!(host, "api.github.com" | "github.com"));
        } else {
            ensure!(host == "api.cloudflare.com");
        }
        b.trust.acceptor(host)
    }
    pub(crate) async fn https(
        &self,
        b: &Broker,
        req: Req,
        token: &str,
        bundle: &str,
        host: &str,
    ) -> Result<Reply> {
        ensure!(!self.follow_only);
        let id = b.auth(token)?;
        if bundle == b.policy.bundle {
            ensure!(allowed_github(
                host,
                req.uri().path(),
                req.method(),
                &self.repo
            ));
            let (parts, body) = req.into_parts();
            let url = format!("https://{host}{}", parts.uri);
            let mut up = b.client.request(parts.method, &url);
            for (name, value) in &parts.headers {
                if matches!(
                    name.as_str(),
                    "user-agent"
                        | "accept"
                        | "content-type"
                        | "git-protocol"
                        | "x-github-api-version"
                ) || (name == header::AUTHORIZATION && !artifact(host))
                {
                    up = up.header(name, value);
                }
            }
            let bytes = Limited::new(body, 4 * 1024 * 1024)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("oversized git request"))?
                .to_bytes();
            ensure!(b.auth(token)? == id);
            let result = up.body(bytes).send().await?;
            let status = result.status();
            eprintln!("event=github session={id} status={}", status.as_u16());
            if status.is_redirection() {
                let value = result
                    .headers()
                    .get(header::LOCATION)
                    .context("no location")?;
                let dest = url::Url::parse(value.to_str()?)?;
                ensure!(
                    dest.scheme() == "https"
                        && dest.host_str().is_some_and(artifact)
                        && dest.port().is_none()
                        && dest.username().is_empty()
                        && dest.password().is_none()
                );
                return Ok(Response::builder()
                    .status(status)
                    .header(header::LOCATION, value)
                    .body(crate::server::full(Bytes::new()))?);
            }
            return relay_response(result, false).await;
        }
        ensure!(
            host == "api.cloudflare.com"
                && req.method() == Method::POST
                && req.uri().path() == self.mint_path()
                && req.uri().query().is_none()
        );
        ensure!(
            header_one(&req, header::AUTHORIZATION)?
                == "Bearer gradlab_direct_r2_issuer_placeholder"
                && header_one(&req, header::CONTENT_TYPE)? == "application/json"
        );
        let grant: Grant = serde_json::from_slice(&read_body(req, 16384).await?)?;
        let store = self
            .stores
            .iter()
            .find(|s| s.bucket.name == grant.bucket)
            .context("unknown bucket")?;
        let observe = bundle == self.observer.bundle;
        ensure!(observe || bundle == self.issuer.bundle);
        grant.validate(store.role, &store.bucket, observe)?;
        let Ok((access, secret)) = store.pair().await else {
            eprintln!("event=storage_source_failed role={:?}", store.role);
            return Ok(deny(502));
        };
        ensure!(b.auth(token)? == id);
        let payload = grant.issue(
            &self.account,
            &access,
            &secret,
            OffsetDateTime::now_utc().unix_timestamp(),
        );
        eprintln!(
            "event=r2_grant session={id} role={:?} observer={observe}",
            store.role
        );
        Ok(response(200, payload))
    }
    pub(crate) async fn http(
        &self,
        b: &Broker,
        req: Req,
        token: &str,
        bundle: &str,
    ) -> Result<Reply> {
        ensure!(bundle == b.policy.bundle);
        let host = header_one(&req, header::HOST)?;
        let uri = req.uri();
        ensure!(
            uri.scheme_str() == Some("http") && uri.authority().is_some_and(|a| a.as_str() == host)
        );
        if host == b.policy.route.authority() {
            return self.dstack(b, req, token).await;
        }
        let store = self
            .stores
            .iter()
            .find(|s| host == format!("127.0.0.1:{}", s.role.port()))
            .context("unapproved storage")?;
        let id = b.auth(token)?;
        let method = req.method().clone();
        ensure!(!self.follow_only || matches!(method, Method::GET | Method::HEAD));
        let path = uri.path().to_owned();
        let query = uri.query().unwrap_or("").to_owned();
        let upstream = format!("{}.r2.cloudflarestorage.com", self.account);
        let url = format!(
            "https://{upstream}{}",
            uri.path_and_query().context("missing target")?
        );
        r2::target(&method, &path, &query, req.headers(), &store.bucket.name)?;
        let headers = req.headers().clone();
        let _permit = self.slots.acquire().await?;
        let data = read_body(req, 256 * 1024 * 1024).await?;
        ensure!(method == Method::PUT || data.is_empty());
        let Ok((access, secret)) = store.pair().await else {
            eprintln!("event=storage_source_failed role={:?}", store.role);
            return Ok(deny(502));
        };
        let signed = Signing {
            host: &upstream,
            access: &access,
            secret: &secret,
            now: OffsetDateTime::now_utc(),
        }
        .sign(&method, &path, &query, &headers, &data)?;
        let mut up = b.client.request(method.clone(), &url);
        for (k, v) in signed {
            up = up.header(k, v);
        }
        let request = up.body(data).build()?;
        ensure!(request.url().as_str() == url && b.auth(token)? == id);
        let Ok(result) = b.client.execute(request).await else {
            eprintln!("event=storage_unreachable");
            return Ok(deny(502));
        };
        eprintln!(
            "event=r2 session={id} role={:?} method={method} status={}",
            store.role,
            result.status().as_u16()
        );
        relay_response(result, method == Method::HEAD).await
    }
    async fn dstack(&self, b: &Broker, req: Req, token: &str) -> Result<Reply> {
        let id = b.auth(token)?;
        let route = &b.policy.route;
        let (Route::DstackAdmission { project, .. } | Route::DstackFollow { project, .. }) = route
        else {
            bail!("wrong mode")
        };
        let path = req.uri().path().to_owned();
        ensure!(req.method() == Method::POST && req.uri().query().is_none() && clean_path(&path));
        ensure!(!self.follow_only || path == route.path());
        ensure!(
            header_one(&req, header::AUTHORIZATION)? == "Bearer gradlab_dstack_vault_placeholder"
        );
        let version =
            header_one(&req, header::HeaderName::from_static("x-api-version"))?.to_owned();
        ensure!(version == "0.20.28");
        let content = req
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str())
            .transpose()?
            .unwrap_or("application/json")
            .to_owned();
        let data = read_body(req, 4 * 1024 * 1024).await?;
        let data = if data.is_empty() {
            Bytes::from_static(b"{}")
        } else {
            data
        };
        let operation = if path == "/api/runs/list" {
            "runs/list"
        } else if path == format!("/api/projects/{project}/get") {
            "projects/get"
        } else {
            path.strip_prefix(&route.path())
                .context("outside project")?
        };
        ensure!(content == "application/json");
        let payload = serde_json::from_slice::<Value>(&data)?;
        let pinned_metadata = operation == "secrets/create_or_update"
            && payload.as_object().is_some_and(|o| o.len() == 2)
            && payload["name"]
                .as_str()
                .and_then(|k| self.mlflow.get(k))
                .is_some_and(|hash| {
                    payload["value"].as_str().is_some_and(|v| {
                        use sha2::{Digest, Sha256};
                        *hash == format!("{:x}", Sha256::digest(v.as_bytes()))
                    })
                });
        if !pinned_metadata
            && !allowed_dstack(
                operation,
                &payload,
                project,
                &self.fleet,
                &self.repo,
                self.dedicated,
            )
        {
            eprintln!("event=dstack_scope_denied");
            return Ok(deny(403));
        }
        let Ok(secret) = b.source.resolve().await else {
            return Ok(deny(502));
        };
        let request = b
            .client
            .post(format!("http://{}{path}", route.authority()))
            .header("x-api-version", version)
            .header(header::CONTENT_TYPE, content)
            .bearer_auth(secret.as_str())
            .body(serde_json::to_vec(&payload)?)
            .build()?;
        ensure!(b.auth(token)? == id);
        let Ok((status, raw)) = b
            .transport
            .as_ref()
            .context("no SSH")?
            .forward(route, request)
            .await
        else {
            eprintln!("event=transport_failed transport=managed_ssh");
            return Ok(deny(502));
        };
        eprintln!(
            "event=dstack session={id} operation={operation} status={}",
            status.as_u16()
        );
        if !status.is_success() {
            return Ok(deny(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            }));
        }
        if matches!(
            operation,
            "secrets/create_or_update" | "secrets/delete" | "repos/upload_code"
        ) {
            return Ok(response(status.as_u16(), Value::Null));
        }
        let result = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice::<Value>(&raw)?
        };
        if operation == "secrets/list" {
            let names: Vec<_> = result
                .as_array()
                .context("secret response")?
                .iter()
                .filter_map(|row| {
                    row["name"]
                        .as_str()
                        .filter(|n| is_ref(n))
                        .map(|n| json!({"name":n}))
                })
                .collect();
            return Ok(response(200, Value::Array(names)));
        }
        ensure!(!result.to_string().contains(secret.as_str()));
        Ok(response(status.as_u16(), result))
    }
}

fn mlflow_name(s: &str) -> bool {
    matches!(
        s,
        "MLFLOW_TRACKING_URI"
            | "MLFLOW_OPERATOR_PROFILE"
            | "MLFLOW_ALLOWED_FLEETS"
            | "MLFLOW_AUTH_MODE"
            | "GRADLAB_MLFLOW_TLS_CA_B64"
    )
}
fn valid_members(config: &Value) -> bool {
    let Some(env) = config["env"].as_object() else {
        return false;
    };
    if env.get("GRADLAB_ORCHESTRATOR") != Some(&json!("dstack")) {
        return false;
    }
    let Some(raw) = env.get("GRADLAB_SHARED_TRAINING").and_then(Value::as_str) else {
        return false;
    };
    if raw.contains("${{") {
        return false;
    }
    let Ok(group) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    let Some(members) = group["members"].as_array() else {
        return false;
    };
    let mut metadata = std::collections::BTreeSet::new();
    for member in members {
        let Some(names) = member["service_environment"].as_array() else {
            return false;
        };
        for name in names {
            let Some(name) = name.as_str() else {
                return false;
            };
            if !mlflow_name(name)
                || env.get(name) != Some(&json!(format!("${{{{ secrets.{name} }}}}")))
            {
                return false;
            }
            metadata.insert(name);
        }
    }
    let optional = env.contains_key("GRADLAB_ROM_CACHE_READ_ONLY");
    if (optional && env["GRADLAB_ROM_CACHE_READ_ONLY"] != "1")
        || env.len() != members.len() + 2 + usize::from(optional) + metadata.len()
        || members.is_empty()
        || group["task"] != config["name"]
    {
        return false;
    }
    let mut refs = std::collections::HashSet::new();
    for (i, member) in members.iter().enumerate() {
        let Some(reference) = member["session_ref"].as_str() else {
            return false;
        };
        let Some(run) = member["run_id"].as_str() else {
            return false;
        };
        let binding = format!("${{{{ secrets.{reference} }}}}");
        if !r2::run(run)
            || !is_ref(reference)
            || !refs.insert(reference)
            || member["environment"]["GRADLAB_TRAINING_TRANSPORT"] != "direct-r2"
            || !member["manifest_uri"]
                .as_str()
                .is_some_and(|s| s.starts_with(&format!("s3://control-private/runs/{run}/")))
            || env.get(&format!("GRADLAB_SHARED_TRAINING_CAPABILITY_{i}")) != Some(&json!(binding))
        {
            return false;
        }
    }
    true
}

fn valid_dedicated(config: &Value) -> bool {
    use sha2::{Digest, Sha256};

    let Some(env) = config["env"].as_object() else {
        return false;
    };
    let Some(run) = env
        .get("GRADLAB_DIRECT_R2_RUN_ID")
        .and_then(Value::as_str)
        .filter(|s| r2::run(s))
    else {
        return false;
    };
    let Some(attempt) = env
        .get("GRADLAB_DIRECT_R2_ATTEMPT_ID")
        .and_then(Value::as_str)
        .filter(|s| r2::attempt(s))
    else {
        return false;
    };
    let reference = format!("GRADLAB_DIRECT_R2_{}", attempt[8..].to_ascii_uppercase());
    let initial = config["name"] == run;
    let prefix = format!("s3://control-private/runs/{run}");
    let uri = if initial {
        format!("{prefix}/manifest.json")
    } else {
        let hash = format!(
            "{:x}",
            Sha256::digest(format!("dstack-attempt-v1:{run}:{attempt}"))
        );
        if config["name"] != format!("gradlab-{}", &hash[..32]) {
            return false;
        }
        format!("{prefix}/attempts/{attempt}/manifest.json")
    };
    let required = [
        ("GRADLAB_TRAINING_TRANSPORT", json!("direct-r2")),
        ("GRADLAB_ORCHESTRATOR", json!("dstack")),
        ("GRADLAB_RUN_MANIFEST_URI", json!(uri)),
        (
            "GRADLAB_DIRECT_R2_CAPABILITY",
            json!(format!("${{{{ secrets.{reference} }}}}")),
        ),
        ("GRADLAB_CONTROL_R2_URI", json!("s3://control-private")),
        ("GRADLAB_EVAL_R2_URI", json!("s3://eval-private")),
        ("GRADLAB_MODELS_R2_URI", json!("s3://models-public")),
    ];
    config["tags"]["gradlab-run-id"] == run
        && config["commands"]
            == json!([
                r#"python -m gradlab.run_supervisor --manifest-uri "$GRADLAB_RUN_MANIFEST_URI""#
            ])
        && config["retry"] == json!({"on_events":["no-capacity"],"duration":300})
        && config["resources"]["gpu"]["count"] == json!({"min":1,"max":1})
        && config["max_duration"]
            .as_u64()
            .is_some_and(|s| (1..85800).contains(&s))
        && required
            .iter()
            .all(|(name, value)| env.get(*name) == Some(value))
        && env.iter().all(|(name, value)| match name.as_str() {
            "GRADLAB_DIRECT_R2_RUN_ID" | "GRADLAB_DIRECT_R2_ATTEMPT_ID" => true,
            "GRADLAB_CONTROL_R2_REGION" | "GRADLAB_EVAL_R2_REGION" | "GRADLAB_MODELS_R2_REGION" => {
                value.as_str().is_some_and(word)
            }
            "GRADLAB_MODELS_R2_PUBLIC_BASE_URL" => value.as_str().is_some_and(|v| {
                !v.contains("${{")
                    && url::Url::parse(v).is_ok_and(|url| {
                        url.scheme() == "https"
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none()
                    })
            }),
            "GRADLAB_ROM_CACHE_READ_ONLY" => value == "1",
            name if mlflow_name(name) => value == &json!(format!("${{{{ secrets.{name} }}}}")),
            name => required
                .iter()
                .any(|(required_name, _)| *required_name == name),
        })
}

fn allowed_dstack(
    op: &str,
    data: &Value,
    project: &str,
    fleet: &str,
    repo: &str,
    dedicated: bool,
) -> bool {
    match op {
        "runs/list" => data["project_name"] == project,
        "runs/get_plan" => {
            let config = &data["run_spec"]["configuration"];
            config["fleets"] == json!([fleet]) && config["creation_policy"] == "reuse"
        }
        "runs/get" => data["run_name"].as_str().is_some_and(r2::run),
        "secrets/list" => data == &json!({}),
        "secrets/delete" => {
            data["secrets_names"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0].as_str().is_some_and(is_ref))
                && data.as_object().is_some_and(|o| o.len() == 1)
        }
        "secrets/create_or_update" => {
            data["name"].as_str().is_some_and(is_ref)
                && data.as_object().is_some_and(|o| o.len() == 2)
                && data["value"]
                    .as_str()
                    .and_then(|v| serde_json::from_str::<Value>(v).ok())
                    .is_some_and(|g| {
                        g["run_id"].as_str().is_some_and(r2::run)
                            && g["attempt_id"]
                                .as_str()
                                .and_then(|a| a.strip_prefix("attempt-"))
                                .is_some_and(|a| {
                                    data["name"]
                                        == format!("GRADLAB_DIRECT_R2_{}", a.to_ascii_uppercase())
                                })
                            && ["control", "evaluation", "models"]
                                .iter()
                                .all(|r| g["credentials"][r]["session_token"].is_string())
                    })
        }
        "runs/apply" => {
            let spec = &data["plan"]["run_spec"];
            let config = &spec["configuration"];
            let tracked = format!("ghcr.io/{repo}/gradlab-train@sha256:");
            config["name"].as_str().is_some_and(r2::run)
                && config["tags"]["managed-by"] == "gradlab"
                && (if dedicated {
                    valid_dedicated(config)
                } else {
                    config["tags"]["gradlab-allocation-id"] == config["name"]
                        && config["commands"] == json!(["python -m gradlab.shared_training_runner"])
                        && valid_members(config)
                })
                && config["image"]
                    .as_str()
                    .and_then(|v| v.strip_prefix(&tracked))
                    .is_some_and(|d| d.len() == 64 && d.bytes().all(|c| c.is_ascii_hexdigit()))
                && config["fleets"] == json!([fleet])
                && config["creation_policy"] == "reuse"
                && spec["run_name"] == config["name"]
                && spec["repo_data"]["repo_type"] == "virtual"
                && spec["repo_code_hash"].is_null()
                && config["working_dir"] == "/opt/gradlab-source"
                && config["max_duration"]
                    .as_u64()
                    .is_some_and(|s| (1..86100).contains(&s))
                && config["type"] == "task"
                && config["privileged"] != true
                && [
                    "entrypoint",
                    "registry_auth",
                    "docker",
                    "shell",
                    "schedule",
                    "user",
                ]
                .iter()
                .all(|k| config[k].is_null())
                && ["repos", "ports", "files", "setup"]
                    .iter()
                    .all(|k| config[k].is_null() || config[k] == json!([]))
                && (config["volumes"].is_null()
                    || config["volumes"] == json!([])
                    || config["volumes"]
                        == json!([{"instance_path":"/var/lib/gradlab/rom-cache","path":"/rom-cache","optional":false}]))
                && data["plan"]["current_resource"].is_null()
                && data["force"] != true
        }
        _ => false,
    }
}
async fn relay_response(result: reqwest::Response, head: bool) -> Result<Reply> {
    let status = result.status();
    if !status.is_success() {
        let code = match status.as_u16() {
            400 => "InvalidRequest",
            403 => "AccessDenied",
            404 => "NoSuchKey",
            409 => "OperationAborted",
            412 => "PreconditionFailed",
            429 => "SlowDown",
            _ => "UpstreamError",
        };
        let body = if head {
            Bytes::new()
        } else {
            Bytes::from(format!("<Error><Code>{code}</Code></Error>"))
        };
        return Ok(Response::builder()
            .status(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            })
            .header("content-type", "application/xml")
            .body(crate::server::full(body))?);
    }
    let mut reply = Response::builder().status(status);
    for (name, value) in result.headers() {
        if matches!(
            name.as_str(),
            "etag"
                | "content-type"
                | "last-modified"
                | "cache-control"
                | "content-range"
                | "accept-ranges"
                | "content-encoding"
                | "link"
        ) || name.as_str().starts_with("x-amz-meta-")
            || (head && *name == header::CONTENT_LENGTH)
        {
            reply = reply.header(name, value);
        }
    }
    let data = if head {
        Bytes::new()
    } else {
        Bytes::from(limited(result, 256 * 1024 * 1024).await?)
    };
    Ok(reply.body(crate::server::full(data))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serialized by the dstack client against a synthetic two-worker coordinator.
    const APPLY: &str = include_str!("../tests/fixtures/shared-apply.json");

    fn accepts(plan: &Value) -> bool {
        allowed_dstack("runs/apply", plan, "main", "b3", "fixture/gradlab", false)
    }

    #[test]
    fn bounded_shared_task_only() {
        let plan: Value = serde_json::from_str(APPLY).unwrap();
        assert!(accepts(&plan));
        for (key, bad) in [
            ("privileged", json!(true)),
            ("fleets", json!(["other"])),
            ("creation_policy", json!("reuse-or-create")),
            ("max_duration", json!(86400)),
            ("commands", json!(["other"])),
            ("volumes", json!([{"instance_path":"/"}])),
            ("ports", json!([3000])),
            ("image", json!("example.org/other:latest")),
        ] {
            let mut changed = plan.clone();
            changed["plan"]["run_spec"]["configuration"][key] = bad;
            assert!(!accepts(&changed), "{key}");
        }
        let mut changed = plan.clone();
        changed["force"] = json!(true);
        assert!(!accepts(&changed));
        assert!(!allowed_dstack(
            "runs/apply",
            &plan,
            "main",
            "b3",
            "other/repo",
            false
        ));
        assert!(!allowed_dstack(
            "runs/list",
            &json!({"project_name":"other"}),
            "main",
            "b3",
            "fixture/gradlab",
            false
        ));
        assert!(!allowed_dstack(
            "runs/stop",
            &plan,
            "main",
            "b3",
            "fixture/gradlab",
            false
        ));
    }

    #[test]
    fn dedicated_apply_binds_attempt_and_requires_its_own_policy() {
        let run = "gradlab-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let attempt = "attempt-1234567890abcdef";
        let mut plan: Value = serde_json::from_str(APPLY).unwrap();
        let config = &mut plan["plan"]["run_spec"]["configuration"];
        config["tags"] = json!({"managed-by":"gradlab","gradlab-run-id":run});
        config["commands"] = json!([
            r#"python -m gradlab.run_supervisor --manifest-uri "$GRADLAB_RUN_MANIFEST_URI""#
        ]);
        config["env"] = json!({
            "GRADLAB_ORCHESTRATOR": "dstack",
            "GRADLAB_TRAINING_TRANSPORT": "direct-r2",
            "GRADLAB_DIRECT_R2_RUN_ID": run,
            "GRADLAB_DIRECT_R2_ATTEMPT_ID": attempt,
            "GRADLAB_DIRECT_R2_CAPABILITY": "${{ secrets.GRADLAB_DIRECT_R2_1234567890ABCDEF }}",
            "GRADLAB_RUN_MANIFEST_URI": format!("s3://control-private/runs/{run}/manifest.json"),
            "GRADLAB_CONTROL_R2_URI": "s3://control-private",
            "GRADLAB_EVAL_R2_URI": "s3://eval-private",
            "GRADLAB_MODELS_R2_URI": "s3://models-public",
        });
        let dedicated = |plan: &Value| {
            allowed_dstack("runs/apply", plan, "main", "b3", "fixture/gradlab", true)
        };
        assert!(dedicated(&plan));
        assert!(!accepts(&plan));
        assert!(!dedicated(&serde_json::from_str(APPLY).unwrap()));
        for (key, bad) in [
            (
                "GRADLAB_DIRECT_R2_CAPABILITY",
                json!("${{ secrets.DSTACK_TOKEN }}"),
            ),
            ("GRADLAB_DIRECT_R2_RUN_ID", json!(null)),
            (
                "GRADLAB_RUN_MANIFEST_URI",
                json!("s3://control-private/runs/other/manifest.json"),
            ),
            ("HTTP_PROXY", json!("http://example.test")),
        ] {
            let mut changed = plan.clone();
            changed["plan"]["run_spec"]["configuration"]["env"][key] = bad;
            assert!(!dedicated(&changed), "{key}");
        }
        let spec = &mut plan["plan"]["run_spec"];
        let mut digest = "gradlab-".to_owned();
        use sha2::{Digest, Sha256};
        digest.push_str(
            &format!(
                "{:x}",
                Sha256::digest(format!("dstack-attempt-v1:{run}:{attempt}"))
            )[..32],
        );
        spec["run_name"] = json!(&digest);
        let config = &mut spec["configuration"];
        config["name"] = json!(&digest);
        assert!(!dedicated(&plan));
        plan["plan"]["run_spec"]["configuration"]["env"]["GRADLAB_RUN_MANIFEST_URI"] = json!(
            format!("s3://control-private/runs/{run}/attempts/{attempt}/manifest.json")
        );
        assert!(dedicated(&plan));
    }

    #[test]
    fn disallow_mixed_grants_and_unbound_secret_references() {
        for (from, to) in [
            ("direct-r2", "agent-vault"),
            ("GRADLAB_DIRECT_R2_1111111111111111", "OTHER"),
            (
                "GRADLAB_DIRECT_R2_2222222222222222",
                "GRADLAB_DIRECT_R2_1111111111111111",
            ),
        ] {
            let changed: Value = serde_json::from_str(&APPLY.replace(from, to)).unwrap();
            assert!(!accepts(&changed));
        }
        let mut changed: Value = serde_json::from_str(APPLY).unwrap();
        changed["plan"]["run_spec"]["configuration"]["env"]["EXTRA"] = json!("unexpected");
        assert!(!accepts(&changed));
        let deletion = |names: Value| {
            allowed_dstack(
                "secrets/delete",
                &json!({"secrets_names":names}),
                "main",
                "b3",
                "fixture/gradlab",
                false,
            )
        };
        assert!(deletion(json!(["GRADLAB_DIRECT_R2_1111111111111111"])));
        assert!(!deletion(json!(["OTHER"])));
        assert!(!deletion(json!([
            "GRADLAB_DIRECT_R2_1111111111111111",
            "OTHER"
        ])));
    }
}
