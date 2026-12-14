//! Read-only GitHub routes and short-lived GitHub App grants.
use crate::{
    login::CliSource,
    policy::Route,
    server::{Broker, Reply, Req, body, deny, header_one, response},
    source::{Secret, SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "api.github.com";
const ACCEPT: &str = "application/vnd.github+json";
const PUBLIC_VERSION: &str = "2026-03-10";
const PERMISSIONS: &[&str] = &[
    "actions",
    "administration",
    "checks",
    "contents",
    "metadata",
    "statuses",
    "vulnerability_alerts",
];
type Permissions = BTreeMap<String, String>;

fn public_target(owner: &str, uri: &hyper::Uri) -> Result<String> {
    let path = format!("/users/{owner}/repos");
    ensure!(uri.path() == path);
    let pairs = url::form_urlencoded::parse(uri.query().context("missing query")?.as_bytes());
    let mut query = BTreeMap::new();
    for (name, value) in pairs {
        ensure!(query.insert(name, value).is_none());
    }
    ensure!(query.len() == 5);
    for (key, value) in [
        ("type", "owner"),
        ("sort", "pushed"),
        ("direction", "desc"),
        ("per_page", "100"),
    ] {
        ensure!(query.get(key).is_some_and(|v| v == value));
    }
    let page = query.get("page").context("missing page")?;
    let number: u16 = page.parse()?;
    ensure!((1..=100).contains(&number) && page == &number.to_string());
    Ok(format!(
        "https://{HOST}{path}?type=owner&sort=pushed&direction=desc&per_page=100&page={number}"
    ))
}

pub(crate) async fn forward_public(
    broker: &Broker,
    req: Req,
    token: &str,
    lease: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GitHubPublicRepos { owner } = &broker.policy.route else {
        anyhow::bail!("wrong GitHub route");
    };
    ensure!(host == HOST && req.method() == Method::GET);
    for name in [
        header::AUTHORIZATION,
        header::COOKIE,
        header::PROXY_AUTHORIZATION,
    ] {
        ensure!(!req.headers().contains_key(name));
    }
    let target = public_target(owner, req.uri())?;
    ensure!(body(req).await?.is_empty() && broker.auth(token)? == lease);
    let Ok(result) = broker
        .client
        .get(target)
        .header(header::ACCEPT, ACCEPT)
        .header(header::USER_AGENT, "runvault")
        .header("X-GitHub-Api-Version", PUBLIC_VERSION)
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=github_public status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let rows: Vec<Value> = serde_json::from_slice(&limited(result, 2 * 1024 * 1024).await?)?;
    ensure!(
        rows.len() <= 100
            && rows.iter().all(|row| {
                row["private"] == false
                    && row["owner"]["login"]
                        .as_str()
                        .is_some_and(|login| login.eq_ignore_ascii_case(owner))
            })
    );
    Ok(response(status.as_u16(), Value::Array(rows)))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    sha256: String,
    required: Vec<String>,
    optional: Vec<String>,
}

pub(crate) fn digest_format(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn owner_name(value: &str) -> bool {
    (1..=39).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn repository_name(value: &str) -> bool {
    (1..=100).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn numbered(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.len() <= 2 && suffix.bytes().all(|b| b.is_ascii_digit()))
}
fn variable(key: &str) -> bool {
    numbered(key, "owner") || numbered(key, "name") || matches!(key, "ref" | "path" | "cursor")
}
pub(crate) fn verify_policy(permissions: &Permissions, queries: &[Query]) -> Result<()> {
    ensure!(
        permissions.len() == PERMISSIONS.len()
            && PERMISSIONS.iter().all(|name| permissions
                .get(*name)
                .is_some_and(|access| access == "read"))
    );
    ensure!((1..=128).contains(&queries.len()));
    let mut hashes = HashSet::new();
    for q in queries {
        ensure!(digest_format(&q.sha256) && hashes.insert(&q.sha256));
        let mut keys = HashSet::new();
        ensure!(
            q.required.iter().any(|key| numbered(key, "owner"))
                && q.required.len() + q.optional.len() <= 100
                && q.required
                    .iter()
                    .chain(&q.optional)
                    .all(|key| variable(key) && keys.insert(key))
        );
    }
    Ok(())
}

fn read_route(path: &str, owner: &str) -> bool {
    fn number(value: &str, limit: usize) -> bool {
        (1..=limit).contains(&value.len())
            && !value.starts_with('0')
            && value.bytes().all(|b| b.is_ascii_digit())
    }
    let parts: Vec<_> = path.split('/').collect();
    if let ["", "advisories", id] = parts.as_slice() {
        return id.strip_prefix("GHSA-").is_some_and(|s| {
            (1..=60).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    }
    let ["", "repos", actual, repo, suffix @ ..] = parts.as_slice() else {
        return false;
    };
    if !actual.eq_ignore_ascii_case(owner) || !repository_name(repo) {
        return false;
    }
    match suffix {
        [] | ["actions", "permissions"] | ["actions", "permissions", "selected-actions"] => true,
        ["actions", "runs", run] => number(run, 18),
        ["actions", "runs", run, "attempts", attempt, "jobs"] => {
            number(run, 18) && number(attempt, 3)
        }
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Graphql {
    query: String,
    variables: BTreeMap<String, String>,
}

fn graphql(raw: &[u8], owner: &str, queries: &[Query]) -> Result<Value> {
    let request: Graphql = serde_json::from_slice(raw)
        .map_err(|_| anyhow::anyhow!("invalid GitHub GraphQL request"))?;
    let hash = format!("{:x}", Sha256::digest(request.query.as_bytes()));
    let matched = queries
        .iter()
        .find(|approved| approved.sha256 == hash)
        .context("unknown query")?;
    ensure!(
        matched
            .required
            .iter()
            .all(|key| request.variables.contains_key(key))
    );
    for (name, value) in &request.variables {
        ensure!(matched.required.contains(name) || matched.optional.contains(name));
        let valid = if numbered(name, "owner") {
            value.eq_ignore_ascii_case(owner)
        } else if numbered(name, "name") {
            repository_name(value)
        } else {
            match name.as_str() {
                "path" => matches!(
                    value.to_ascii_lowercase().as_str(),
                    "readme"
                        | "readme.md"
                        | "readme.markdown"
                        | "readme.rst"
                        | "readme.txt"
                        | "readme.adoc"
                ),
                "ref" => {
                    let branch = value.strip_prefix("refs/heads/").is_some_and(|name| {
                        (1..=512).contains(&name.len()) && !name.chars().any(char::is_control)
                    });
                    let blob = value.strip_suffix(":.repoman.json").is_some_and(|hash| {
                        hash.len() == 40
                            && hash
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    });
                    branch || blob
                }
                "cursor" => {
                    (1..=2048).contains(&value.len()) && !value.chars().any(char::is_control)
                }
                _ => false,
            }
        };
        ensure!(valid);
    }
    Ok(json!({"query":request.query,"variables":request.variables}))
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::GitHubInventory {
        owner,
        placeholder,
        queries,
        ..
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong GitHub route");
    };
    ensure!(host == HOST && req.uri().query().is_none());
    let auth = header_one(&req, header::AUTHORIZATION)?;
    ensure!(
        auth.strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("token "))
            == Some(placeholder.as_str())
    );
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let version = if req.headers().contains_key("x-github-api-version") {
        let version = header_one(
            &req,
            header::HeaderName::from_static("x-github-api-version"),
        )?;
        ensure!(matches!(version, "2022-11-28" | "2026-03-10"));
        Some(version.to_owned())
    } else {
        None
    };
    let is_graphql = path == "/graphql";
    let mut upstream = broker
        .client
        .request(method.clone(), format!("https://{HOST}{path}"))
        .header(header::ACCEPT, ACCEPT)
        .header(header::USER_AGENT, "Runvault");
    if let Some(version) = version {
        upstream = upstream.header("x-github-api-version", version);
    }
    if is_graphql {
        ensure!(
            method == Method::POST
                && matches!(
                    header_one(&req, header::CONTENT_TYPE)?,
                    "application/json" | "application/json; charset=utf-8"
                )
        );
        let raw = Limited::new(req.into_body(), 65_536)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("GitHub request exceeds 64 KiB"))?
            .to_bytes();
        upstream = upstream.json(&graphql(&raw, owner, queries)?);
    } else {
        ensure!(method == Method::GET && read_route(&path, owner) && body(req).await?.is_empty());
    }
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=github_app");
        return Ok(deny(502));
    };
    ensure!(broker.auth(lease)? == id);
    let Ok(result) = upstream.bearer_auth(value.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=github_inventory_read graphql={is_graphql} status={}",
        status.as_u16()
    );
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, 2 * 1024 * 1024).await?;
    ensure!(
        !raw.windows(value.len())
            .any(|bytes| bytes == value.as_bytes())
    );
    let mut data: Value = serde_json::from_slice(&raw)?;
    ensure!(data.is_object());
    if is_graphql && let Some(errors) = data.get("errors") {
        let errors = errors.as_array().context("unexpected GraphQL errors")?;
        let errors = if errors.is_empty() {
            json!([])
        } else {
            json!([{"message":"GitHub request failed; provider details withheld."}])
        };
        data = json!({"data":data["data"],"errors":errors});
    }
    Ok(response(200, data))
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else {
        let length = value.len().to_be_bytes();
        let first = length.iter().position(|byte| *byte != 0).unwrap();
        out.push(0x80 | (length.len() - first) as u8);
        out.extend_from_slice(&length[first..]);
    }
    out.extend_from_slice(value);
    out
}

fn public_fingerprint(kp: &RsaKeyPair) -> String {
    // ASN.1 rsaEncryption AlgorithmIdentifier followed by a BIT STRING containing RSAPublicKey.
    let mut info = vec![
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bits = vec![0];
    bits.extend_from_slice(kp.public().as_ref());
    info.extend_from_slice(&der(0x03, &bits));
    format!("{:x}", Sha256::digest(der(0x30, &info)))
}

fn jwt(pem: &[u8], fingerprint: &str, app: u64, now: i64) -> Result<Secret> {
    ensure!(pem.len() <= 16_384);
    let pem = std::str::from_utf8(pem)?.trim_end();
    let (begin, end, pkcs8) = if pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\n") {
        (
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "-----END RSA PRIVATE KEY-----",
            false,
        )
    } else {
        (
            "-----BEGIN PRIVATE KEY-----\n",
            "-----END PRIVATE KEY-----",
            true,
        )
    };
    let payload = pem
        .strip_prefix(begin)
        .and_then(|s| s.strip_suffix(end))
        .context("invalid GitHub key envelope")?;
    let encoded = Zeroizing::new(payload.lines().collect::<String>());
    let raw = Zeroizing::new(
        STANDARD
            .decode(&*encoded)
            .map_err(|_| anyhow::anyhow!("invalid GitHub key encoding"))?,
    );
    let key = if pkcs8 {
        RsaKeyPair::from_pkcs8(&raw)
    } else {
        RsaKeyPair::from_der(&raw)
    }
    .map_err(|_| anyhow::anyhow!("invalid GitHub RSA key"))?;
    ensure!(
        public_fingerprint(&key) == fingerprint,
        "GitHub signing key differs from approval"
    );
    let size = key.public().modulus_len();
    ensure!((256..=1024).contains(&size));
    let payload = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD
            .encode(json!({"iat":now-60,"exp":now+300,"iss":app.to_string()}).to_string())
    );
    let mut signature = vec![0; size];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        payload.as_bytes(),
        &mut signature,
    )
    .map_err(|_| anyhow::anyhow!("GitHub signing failed"))?;
    Ok(Secret::new(format!(
        "{payload}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    )))
}

pub(crate) struct AppToken {
    source: CliSource,
    client: reqwest::Client,
    app: u64,
    installation: u64,
    owner: String,
    fingerprint: String,
    permissions: Permissions,
    cache: Mutex<Option<Leaf>>,
}

struct Leaf {
    secret: Secret,
    end: OffsetDateTime,
    refresh: Instant,
}

impl AppToken {
    pub(crate) fn new(source: CliSource, client: reqwest::Client, route: &Route) -> Result<Self> {
        let Route::GitHubInventory {
            app_id,
            installation_id,
            owner,
            public_key_sha256,
            permissions,
            ..
        } = route
        else {
            anyhow::bail!("missing GitHub App policy");
        };
        Ok(Self {
            source,
            client,
            app: *app_id,
            installation: *installation_id,
            owner: owner.clone(),
            fingerprint: public_key_sha256.clone(),
            permissions: permissions.clone(),
            cache: Mutex::new(None),
        })
    }

    async fn installation_info(&self, url: &str, app_jwt: &str) -> Result<()> {
        let response = self
            .client
            .get(url)
            .header(header::ACCEPT, ACCEPT)
            .header(header::USER_AGENT, "Runvault")
            .bearer_auth(app_jwt)
            .send()
            .await?;
        ensure!(response.status() == 200);
        let document: Value = serde_json::from_slice(&limited(response, 256 * 1024).await?)?;
        ensure!(
            document["id"] == self.installation
                && document["app_id"] == self.app
                && matches!(
                    document["target_type"].as_str(),
                    Some("User" | "Organization")
                )
                && document["account"]["login"] == self.owner
                && document["repository_selection"] == "all"
                && document.get("suspended_at").is_some_and(Value::is_null)
                && document["permissions"] == json!(self.permissions)
        );
        Ok(())
    }

    async fn mint(&self) -> Result<Leaf> {
        let source = self
            .source
            .read_record()
            .await
            .inspect_err(|_| eprintln!("event=github_grant_failed stage=source"))?;
        let app_jwt = jwt(
            &source,
            &self.fingerprint,
            self.app,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
        .inspect_err(|_| eprintln!("event=github_grant_failed stage=signing"))?;
        drop(source);
        let installation = format!("https://{HOST}/app/installations/{}", self.installation);
        self.installation_info(&installation, app_jwt.as_str())
            .await
            .inspect_err(|_| eprintln!("event=github_grant_failed stage=installation"))?;
        let started = OffsetDateTime::now_utc();
        let response = self
            .client
            .post(format!("{installation}/access_tokens"))
            .header(header::ACCEPT, ACCEPT)
            .header(header::USER_AGENT, "Runvault")
            .bearer_auth(app_jwt.as_str())
            .json(&json!({"permissions":self.permissions}))
            .send()
            .await?;
        if response.status() != 201 {
            eprintln!(
                "event=github_grant_failed stage=mint status={}",
                response.status().as_u16()
            );
            anyhow::bail!("GitHub App grant request failed");
        }
        let raw = Zeroizing::new(limited(response, 512 * 1024).await?);
        #[derive(Deserialize)]
        struct Access<'a> {
            token: &'a str,
            expires_at: &'a str,
            permissions: Permissions,
            repository_selection: &'a str,
            repositories: Option<Vec<Repository<'a>>>,
        }
        #[derive(Deserialize)]
        struct Repository<'a> {
            id: u64,
            #[serde(borrow)]
            owner: Account<'a>,
        }
        #[derive(Deserialize)]
        struct Account<'a> {
            login: &'a str,
        }
        let access: Access<'_> =
            serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("invalid GitHub grant"))?;
        ensure!(access.permissions == self.permissions && access.repository_selection == "all");
        if let Some(rows) = access.repositories {
            let mut ids = HashSet::new();
            ensure!(
                rows.iter().all(|repo| repo.id > 0
                    && ids.insert(repo.id)
                    && repo.owner.login == self.owner)
            );
        }
        ensure!(
            (1..=8192).contains(&access.token.len())
                && access.token.bytes().all(|b| b.is_ascii_graphic())
        );
        let expires = OffsetDateTime::parse(access.expires_at, &Rfc3339)?;
        ensure!((3540..=3605).contains(&(expires - started).whole_seconds()));
        self.installation_info(&installation, app_jwt.as_str())
            .await
            .inspect_err(|_| eprintln!("event=github_grant_failed stage=installation"))?;
        let remaining = (expires - OffsetDateTime::now_utc()).whole_seconds();
        ensure!(remaining >= 360);
        Ok(Leaf {
            secret: Secret::new(access.token.to_owned()),
            end: expires - time::Duration::seconds(300),
            refresh: Instant::now() + Duration::from_secs((remaining - 300) as u64),
        })
    }
}

impl SecretSource for AppToken {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut cache = self.cache.lock().await;
            if let Some(leaf) = cache.as_ref()
                && Instant::now() < leaf.refresh
                && OffsetDateTime::now_utc() < leaf.end
            {
                return Ok(leaf.secret.clone());
            }
            *cache = None;
            let leaf = self.mint().await?;
            let value = leaf.secret.clone();
            *cache = Some(leaf);
            Ok(value)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    use std::{io::Write, process::Command};

    #[test]
    fn public_inventory_limits_account_and_pagination() {
        let query = "type=owner&sort=pushed&direction=desc&per_page=100&page=";
        let check = |path, tail| {
            let uri = format!("{path}?{query}{tail}").parse().unwrap();
            public_target("fixture", &uri).is_ok()
        };
        assert!(check("/users/fixture/repos", "1"));
        assert!(check("/users/fixture/repos", "100"));
        assert!(!check("/users/other/repos", "1"));
        for tail in ["0", "01", "101", "1&page=2", "1&extra=1"] {
            assert!(!check("/users/fixture/repos", tail));
        }
    }

    #[test]
    fn exact_read_paths_and_query_manifest() {
        let q = "query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { name } }";
        let queries = vec![Query {
            sha256: format!("{:x}", Sha256::digest(q)),
            required: vec!["owner".into(), "name".into()],
            optional: Vec::new(),
        }];
        let permissions = PERMISSIONS
            .iter()
            .map(|name| (name.to_string(), "read".into()))
            .collect();
        verify_policy(&permissions, &queries).unwrap();
        assert!(matches!(
            serde_json::from_value::<Route>(json!({
                "kind":"github-inventory","app_id":1,"installation_id":2,"owner":"fixture",
                "public_key_sha256":"0".repeat(64),"placeholder":"fixture_placeholder",
                "permissions":permissions,"queries":[{
                    "sha256":queries[0].sha256,"required":queries[0].required,"optional":[]
                }]
            }))
            .unwrap(),
            Route::GitHubInventory { .. }
        ));

        let data = |query, variables| {
            serde_json::to_vec(&json!({"query":query,"variables":variables})).unwrap()
        };
        assert!(
            graphql(
                &data(q, json!({"name":"example","owner":"fixture"})),
                "fixture",
                &queries
            )
            .is_ok()
        );
        assert!(
            graphql(
                &data(q, json!({"name":"example","owner":"other"})),
                "fixture",
                &queries
            )
            .is_err()
        );
        assert!(graphql(&data(q, json!({"owner":"fixture"})), "fixture", &queries).is_err());
        assert!(
            graphql(
                &data(
                    "mutation { fixture }",
                    json!({"name":"example","owner":"fixture"})
                ),
                "fixture",
                &queries
            )
            .is_err()
        );
        assert!(
            graphql(
                &data(
                    q,
                    json!({"name":"example","owner":"fixture","path":"other"})
                ),
                "fixture",
                &queries
            )
            .is_err()
        );
        for path in [
            "/repos/Fixture/example",
            "/repos/fixture/example/actions/runs/123",
            "/repos/fixture/example/actions/runs/123/attempts/2/jobs",
            "/advisories/GHSA-abcd-efgh-ijkl",
        ] {
            assert!(read_route(path, "fixture"));
        }
        for path in [
            "/repos/other/example",
            "/repos/fixture/example/actions/secrets",
            "/repos/fixture/../actions/runs/123",
            "/repos/fixture/example/actions/runs/123/attempts/2/jobs/1",
        ] {
            assert!(!read_route(path, "fixture"));
        }
    }

    #[test]
    fn signing_matches_openssl_and_rejects_a_different_identity() {
        let result = Command::new("/usr/bin/openssl")
            .args(["genrsa", "2048"])
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(result.status.success());
        let pem = Zeroizing::new(result.stdout);
        let mut public = Command::new("/usr/bin/openssl")
            .args(["pkey", "-pubout", "-outform", "DER"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        public.stdin.take().unwrap().write_all(&pem).unwrap();
        let public = public.wait_with_output().unwrap();
        assert!(public.status.success());
        let fingerprint = format!("{:x}", Sha256::digest(&public.stdout));
        let jwt = jwt(&pem, &fingerprint, 42, 10_000).unwrap();
        let (payload, signature) = jwt.rsplit_once('.').unwrap();
        // OpenSSL generated a standard SPKI wrapping a PKCS#1 public key.
        let key = RsaKeyPair::from_der(
            &STANDARD
                .decode(
                    pem.split(|byte| *byte == b'\n')
                        .filter(|line| !line.starts_with(b"-----"))
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>(),
                )
                .unwrap(),
        );
        // The fingerprint comparison above covers both PKCS#1 and PKCS#8 private inputs.
        let header_len = if public.stdout[1] & 0x80 == 0 {
            2
        } else {
            2 + (public.stdout[1] & 0x7f) as usize
        };
        let bit_string = header_len + 15;
        assert_eq!(public.stdout[bit_string], 0x03);
        let key_start = bit_string
            + if public.stdout[bit_string + 1] & 0x80 == 0 {
                2
            } else {
                2 + (public.stdout[bit_string + 1] & 0x7f) as usize
            }
            + 1;
        if let Ok(key) = key {
            assert_eq!(key.public().as_ref(), &public.stdout[key_start..]);
        }
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public.stdout[key_start..])
            .verify(
                payload.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .unwrap();
        let (_, claims) = payload.split_once('.').unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap(),
            json!({"iat":9940,"exp":10300,"iss":"42"})
        );
        assert!(super::jwt(&pem, &"0".repeat(64), 42, 10_000).is_err());
    }
}
