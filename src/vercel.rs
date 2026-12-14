//! RepoMan's read-only inventory through the pinned native Vercel CLI.
use crate::{
    login::verify_binary,
    policy::{Route, word},
    server::{Broker, Reply, Req, Upstream, body, deny, header_one, response},
};
use anyhow::{Context, Result, ensure};
use hyper::{Method, Uri, header};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex, time::timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "api.vercel.com";
pub(crate) const PATHS: &[&str] = &[
    "/v2/user",
    "/v2/teams",
    "/teams/",
    "/v9/projects",
    "/v13/deployments/",
];
const MAX_RESPONSE: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Login {
    executable: PathBuf,
    sha256: String,
    auth_directory: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
}

pub struct Inventory {
    login: Login,
    uid: u32,
    access: Mutex<HashMap<Uuid, Observations>>,
}

#[derive(Default)]
struct Observations {
    teams: HashSet<String>,
    deployments: HashMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind<'a> {
    User,
    Teams,
    Team(&'a str),
    Projects,
    Domains,
    Deployment(&'a str),
}

struct Request<'a> {
    kind: Kind<'a>,
    target: String,
    team: Option<String>,
}

fn request(uri: &Uri) -> Result<Request<'_>> {
    let path = uri.path();
    let kind = match path {
        "/v2/user" => Kind::User,
        "/v2/teams" => Kind::Teams,
        "/v9/projects" => Kind::Projects,
        _ => match path.split('/').collect::<Vec<_>>().as_slice() {
            ["", "teams", slug] if word(slug) => Kind::Team(slug),
            ["", "v9", "projects", project, "domains"] if word(project) => Kind::Domains,
            ["", "v13", "deployments", deployment] if typed_id(deployment, "dpl_") => {
                Kind::Deployment(deployment)
            }
            _ => anyhow::bail!("unsupported Vercel inventory path"),
        },
    };
    let mut team = None;
    let mut seen = HashSet::new();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Some(raw) = uri.query() {
        ensure!(!raw.is_empty() && raw.len() <= 256);
        for pair in raw.split('&') {
            let (name, value) = pair.split_once('=').context("malformed Vercel query")?;
            ensure!(seen.insert(name));
            match (&kind, name) {
                (Kind::Teams | Kind::Projects | Kind::Domains, "limit") => {
                    ensure!(
                        decimal(value)
                            && value.parse::<u16>().is_ok_and(|n| (1..=100).contains(&n))
                    );
                }
                (Kind::Teams | Kind::Domains, "until") | (Kind::Projects, "from") => {
                    ensure!(decimal(value))
                }
                (Kind::Domains, "production") => ensure!(value == "true"),
                (Kind::Projects | Kind::Domains | Kind::Deployment(_), "teamId") => {
                    ensure!(word(value) && value.starts_with("team_"));
                    team = Some(value.to_owned());
                }
                _ => anyhow::bail!("unsupported Vercel query"),
            }
            query.append_pair(name, value);
        }
    }
    ensure!(
        !matches!(kind, Kind::Projects | Kind::Domains | Kind::Deployment(_)) || team.is_some()
    );
    let query = query.finish();
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    Ok(Request { kind, target, team })
}

fn decimal(value: &str) -> bool {
    (1..=20).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}
fn typed_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        (1..=124).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn select(value: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|&key| value.get(key).map(|v| (key.to_owned(), v.clone())))
            .collect(),
    )
}

fn production(value: &Value) -> Value {
    let mut target = select(
        value,
        &[
            "id",
            "projectId",
            "readyState",
            "aliasAssigned",
            "prebuilt",
            "createdAt",
            "created",
        ],
    );
    if value.get("aliasError").is_some_and(|v| !v.is_null()) {
        target["aliasAssigned"] = json!(false);
    }
    if value["meta"].is_object() {
        target["meta"] = select(
            &value["meta"],
            &["prebuiltCommit", "prebuiltRun", "prebuiltRunAttempt"],
        );
    }
    target
}

fn assigned(value: &Value) -> bool {
    value["readyState"] == "READY"
        && value["aliasError"].is_null()
        && (value["aliasAssigned"] == true
            || value["aliasAssigned"]
                .as_u64()
                .is_some_and(|timestamp| (1..100_000_000_000_000).contains(&timestamp)))
}

fn sanitized(data: &Value, kind: &Kind<'_>) -> Result<Value> {
    ensure!(data.is_object() && data.get("error").is_none());
    match kind {
        Kind::User => Ok(json!({"user":select(&data["user"], &["id", "username"])})),
        Kind::Team(_) => Ok(select(data, &["id", "slug"])),
        Kind::Deployment(_) => {
            let mut selected = production(data);
            for key in ["target", "ownerId"] {
                if let Some(value) = data.get(key) {
                    selected[key] = value.clone();
                }
            }
            Ok(selected)
        }
        Kind::Projects | Kind::Domains | Kind::Teams => {
            let key = match kind {
                Kind::Projects => "projects",
                Kind::Domains => "domains",
                _ => "teams",
            };
            let rows = data[key].as_array().context("missing Vercel inventory")?;
            ensure!(rows.len() <= 4096 && data["pagination"].get("next").is_some());
            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                ensure!(row.is_object());
                let item = match kind {
                    Kind::Projects => {
                        let mut item = select(row, &["id", "name", "accountId", "rootDirectory"]);
                        if let Some(link) = row.get("link") {
                            item["link"] = if link.is_null() {
                                Value::Null
                            } else {
                                select(link, &["type", "org", "repo"])
                            };
                        }
                        if let Some(env) = row["env"].as_array().filter(|env| env.len() <= 1024) {
                            item["env"] = Value::Array(
                                env.iter()
                                    .map(|variable| {
                                        select(
                                            variable,
                                            &[
                                                "key",
                                                "target",
                                                "type",
                                                "visibility",
                                                "gitBranch",
                                                "customEnvironmentIds",
                                            ],
                                        )
                                    })
                                    .collect(),
                            );
                        }
                        if row["targets"]["production"].is_object() {
                            item["targets"] =
                                json!({"production": production(&row["targets"]["production"])});
                        }
                        item
                    }
                    Kind::Domains => select(
                        row,
                        &["name", "gitBranch", "customEnvironmentId", "verified"],
                    ),
                    _ => select(row, &["id", "slug"]),
                };
                entries.push(item);
            }
            let mut result = json!({"pagination":select(&data["pagination"], &["next"])});
            result[key] = Value::Array(entries);
            Ok(result)
        }
    }
}

#[derive(Deserialize)]
struct Identity<'a> {
    id: &'a str,
    username: &'a str,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredAccount<'a> {
    user_id: &'a str,
    #[serde(borrow)]
    cached_user: Identity<'a>,
    expires_at: i64,
}

fn trusted_directory(path: &Path, uid: u32, private: bool) -> Result<()> {
    ensure!(path.is_absolute() && path.canonicalize()? == path);
    let meta = path.metadata()?;
    ensure!(
        meta.is_dir()
            && meta.uid() == uid
            && meta.mode() & if private { 0o077 } else { 0o022 } == 0
    );
    Ok(())
}

impl Inventory {
    pub(crate) fn new(login: Login, uid: u32) -> Result<Self> {
        verify_binary(&login.executable, &login.sha256, uid)?;
        trusted_directory(&login.auth_directory, uid, false)?;
        trusted_directory(&login.workspace, uid, true)?;
        trusted_directory(&login.home, uid, false)?;
        ensure!(login.workspace.read_dir()?.next().is_none());
        Ok(Self {
            login,
            uid,
            access: Mutex::new(HashMap::new()),
        })
    }

    fn account(&self, user: &str, username: &str) -> Result<i64> {
        trusted_directory(&self.login.auth_directory, self.uid, false)?;
        let path = self.login.auth_directory.join("auth.json");
        // Read only identity/expiry into the broker. The CLI alone uses the OAuth grants.
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let before = file.metadata()?;
        ensure!(
            before.is_file()
                && before.uid() == self.uid
                && before.mode() & 0o077 == 0
                && before.len() <= 65536
        );
        let mut raw = Zeroizing::new(Vec::new());
        (&mut file).take(65537).read_to_end(&mut raw)?;
        let after = path.symlink_metadata()?;
        ensure!(
            after.is_file()
                && before.ino() == after.ino()
                && before.len() == after.len()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && raw.len() <= 65536
        );
        let account: StoredAccount<'_> = serde_json::from_slice(&raw)
            .map_err(|_| anyhow::anyhow!("Vercel login metadata unavailable"))?;
        ensure!(
            account.user_id == user
                && account.cached_user.id == user
                && account.cached_user.username == username
        );
        Ok(account.expires_at)
    }

    async fn read(
        &self,
        target: &str,
        user: &str,
        username: &str,
        lifetime_limit: i64,
    ) -> Result<Value> {
        verify_binary(&self.login.executable, &self.login.sha256, self.uid)?;
        trusted_directory(&self.login.workspace, self.uid, true)?;
        ensure!(self.login.workspace.read_dir()?.next().is_none());
        self.account(user, username)?;
        let mut child = Command::new(&self.login.executable)
            .env_clear()
            .env("HOME", &self.login.home)
            .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin")
            .env("CI", "1")
            .env("DO_NOT_TRACK", "1")
            .env("VERCEL_TELEMETRY_DISABLED", "1")
            .env("BROWSER", "/usr/bin/false")
            .env("NO_COLOR", "1")
            .current_dir(&self.login.workspace)
            .args([
                "api",
                target,
                "--method",
                "GET",
                "--raw",
                "--non-interactive",
                "--global-config",
            ])
            .arg(&self.login.auth_directory)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut pipe = child
            .stdout
            .take()
            .context("missing Vercel CLI output pipe")?
            .take(MAX_RESPONSE + 1);
        let mut raw = Zeroizing::new(Vec::new());
        timeout(Duration::from_secs(12), async {
            pipe.read_to_end(&mut raw).await?;
            ensure!(
                raw.len() as u64 <= MAX_RESPONSE && child.wait().await?.success(),
                "Vercel inventory response unavailable"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let remaining = self
            .account(user, username)?
            .checked_sub(OffsetDateTime::now_utc().unix_timestamp());
        ensure!(
            remaining.is_some_and(|n| (1..=lifetime_limit + 5).contains(&n)),
            "Vercel login is expired or unbounded"
        );
        serde_json::from_slice(&raw)
            .map_err(|_| anyhow::anyhow!("invalid Vercel inventory response"))
    }
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    token: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::VercelInventory {
        user_id,
        username,
        production_team_id,
        placeholder,
        max_token_lifetime_seconds,
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong Vercel route");
    };
    let Upstream::Vercel(inventory) = &broker.source else {
        anyhow::bail!("wrong Vercel source");
    };
    ensure!(host == HOST && req.method() == Method::GET);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let uri = req.uri().clone();
    let request = request(&uri)?;
    ensure!(body(req).await?.is_empty());
    let mut guard = inventory.access.lock().await;
    ensure!(broker.auth(token)? == id);
    {
        let sessions = broker.sessions.lock().unwrap();
        guard.retain(|id, _| sessions.contains(*id));
    }
    ensure!(guard.contains_key(&id) || guard.len() < 256);
    let scope = guard.entry(id).or_default();
    if let Some(team) = &request.team {
        ensure!(scope.teams.contains(team));
    }
    if let Kind::Deployment(deployment) = request.kind {
        ensure!(
            request.team.as_deref() == Some(production_team_id)
                && scope.deployments.contains_key(deployment)
        );
    }
    let Ok(result) = inventory
        .read(
            &request.target,
            user_id,
            username,
            *max_token_lifetime_seconds,
        )
        .await
    else {
        eprintln!("event=vercel_inventory_failed");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == id);
    match request.kind {
        Kind::User => {
            ensure!(result["user"]["id"] == *user_id && result["user"]["username"] == *username)
        }
        Kind::Team(slug) => {
            ensure!(result["slug"] == slug);
            let team = result["id"].as_str().context("missing Vercel team ID")?;
            ensure!(
                word(team)
                    && team.starts_with("team_")
                    && (scope.teams.contains(team) || scope.teams.len() < 32)
            );
            scope.teams.insert(team.to_owned());
        }
        Kind::Projects if request.team.as_deref() == Some(production_team_id) => {
            for row in result["projects"]
                .as_array()
                .context("missing Vercel projects")?
            {
                let production = &row["targets"]["production"];
                let (Some(project), Some(deployment)) =
                    (row["id"].as_str(), production["id"].as_str())
                else {
                    continue;
                };
                if typed_id(project, "prj_")
                    && typed_id(deployment, "dpl_")
                    && assigned(production)
                    && row
                        .get("accountId")
                        .is_none_or(|id| id == production_team_id)
                    && production.get("projectId").is_none_or(|id| id == project)
                {
                    ensure!(
                        scope.deployments.contains_key(deployment)
                            || scope.deployments.len() < 4096
                    );
                    scope
                        .deployments
                        .insert(deployment.to_owned(), project.to_owned());
                }
            }
        }
        Kind::Deployment(deployment) => {
            ensure!(
                result["id"] == deployment
                    && result["target"] == "production"
                    && assigned(&result)
                    && result["projectId"] == scope.deployments[deployment]
                    && result
                        .get("ownerId")
                        .is_none_or(|id| id == production_team_id)
            );
        }
        _ => {}
    }
    let result = sanitized(&result, &request.kind)?;
    eprintln!("event=vercel_inventory_read status=200");
    Ok(response(200, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::Policy, tls::Trust};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        sync::Arc,
    };

    #[test]
    fn only_inventory_paths_and_reviewed_queries() {
        for endpoint in [
            "/v2/user",
            "/v2/teams?limit=100&until=123",
            "/teams/work",
            "/v9/projects?teamId=team_fixture&limit=2&from=1",
            "/v9/projects/prj_fixture/domains?production=true&teamId=team_fixture&until=1",
            "/v13/deployments/dpl_fixture?teamId=team_fixture",
        ] {
            assert!(request(&endpoint.parse().unwrap()).is_ok(), "{endpoint}");
        }
        for endpoint in [
            "/v2/user?token=value",
            "/v9/projects?limit=100",
            "/v9/projects?teamId=team_fixture&teamId=team_other",
            "/v9/projects?teamId=team_fixture&limit=101",
            "/v9/projects?teamId=team_fixture&decrypt=true",
            "/v9/projects/prj_fixture/env?teamId=team_fixture",
            "/v9/projects/prj_fixture%2Fenv/domains?teamId=team_fixture",
            "/v9/projects/prj_fixture/domains?teamId=team_fixture&production=false",
            "/v13/deployments/dpl_fixture",
            "/v13/deployments/dpl_fixture?teamId=team_fixture&limit=2",
        ] {
            assert!(request(&endpoint.parse().unwrap()).is_err(), "{endpoint}");
        }
    }

    #[tokio::test]
    async fn tls_inventory_pins_native_cli_and_scopes_production() {
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(path.clone());
        let workspace = path.join("empty");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&workspace)
            .unwrap();
        let executable = path.join("vercel");
        let script = br#"#!/bin/sh
[ "$1 $3 $4 $5 $6 $7" = 'api --method GET --raw --non-interactive --global-config' ] || exit 1
[ "$8" = "$HOME" ] && [ -z "$VERCEL_TOKEN" ] || exit 1
/usr/bin/printf '%s\n' "$2" >> "$HOME/calls"
case "$2" in
  /v2/user) echo '{"user":{"id":"fixture","username":"owner","email":"private@example.com"}}';;
  /teams/work) echo '{"id":"team_fixture","slug":"work"}';;
  '/v9/projects?teamId=team_fixture') echo '{"projects":[{"id":"prj_fixture","name":"fixture.site","accountId":"team_fixture","env":[{"key":"DEMO","target":["production"],"value":"synthetic-private-value"}],"targets":{"production":{"id":"dpl_live","readyState":"READY","aliasAssigned":true}}}],"pagination":{"next":null}}';;
  '/v13/deployments/dpl_live?teamId=team_fixture') echo '{"id":"dpl_live","projectId":"prj_fixture","ownerId":"team_fixture","target":"production","readyState":"READY","aliasAssigned":true,"env":{"DEMO":"synthetic-private-value"}}';;
  *) exit 1;;
esac
"#;
        fs::write(&executable, script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let login_file = path.join("auth.json");
        let account = |id| {
            json!({"userId":id,"cachedUser":{"id":id,"username":"owner"},
            "expiresAt":OffsetDateTime::now_utc().unix_timestamp()+900})
            .to_string()
        };
        fs::write(&login_file, account("fixture")).unwrap();
        fs::set_permissions(&login_file, fs::Permissions::from_mode(0o600)).unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let uid = path.metadata().unwrap().uid();
        let policy: Policy = serde_json::from_value(json!({
            "project":Uuid::new_v4(),"bundle":"fixture","bundle_id":Uuid::new_v4(),"service_id":Uuid::new_v4(),
            "service":"inventory","proxy":address,"issuer_uid":uid,"max_seconds":1800,
            "route":{"kind":"vercel-inventory","username":"owner","user_id":"fixture","production_team_id":"team_fixture",
            "placeholder":"fixture_placeholder","max_token_lifetime_seconds":28800}
        })).unwrap();
        policy.validate().unwrap();
        let mut sessions = crate::sessions::Sessions::default();
        let session = sessions
            .mint(
                &policy,
                serde_json::from_value(json!({
                    "projectId":policy.project,"accessBundle":policy.bundle,"ttl":"5m"
                }))
                .unwrap(),
            )
            .unwrap();
        let lease = session["session"]["token"].as_str().unwrap();
        let trust = Trust::new(vec![HOST.into()], None).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::https(format!("http://{address}"))
                    .unwrap()
                    .basic_auth("x-agent-vault", lease),
            )
            .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let inventory = Inventory::new(
            Login {
                executable,
                sha256: format!("{:x}", Sha256::digest(script)),
                auth_directory: path.clone(),
                home: path.clone(),
                workspace,
            },
            uid,
        )
        .unwrap();
        let broker = Arc::new(Broker {
            policy,
            source: Upstream::Vercel(inventory),
            client: reqwest::Client::new(),
            sessions: std::sync::Mutex::new(sessions),
            trust,
            transport: None,
            scheduling: None,
        });
        let socket = path.join("issuer");
        let socket_path = socket.clone();
        let task = tokio::spawn(async move { crate::server::serve(broker, &socket_path).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let get = |path| {
            client
                .get(format!("https://{HOST}{path}"))
                .bearer_auth("fixture_placeholder")
        };
        for endpoint in [
            "/v9/projects?teamId=team_other",
            "/v9/projects?teamId=team_fixture",
            "/v13/deployments/dpl_live?teamId=team_fixture",
            "/v9/projects/prj_fixture/env?teamId=team_fixture",
        ] {
            assert_eq!(get(endpoint).send().await.unwrap().status(), 403);
        }
        assert!(!path.join("calls").exists());
        for endpoint in [
            "/v2/user",
            "/teams/work",
            "/v9/projects?teamId=team_fixture",
            "/v13/deployments/dpl_live?teamId=team_fixture",
        ] {
            let response = get(endpoint).send().await.unwrap();
            assert_eq!(response.status(), 200);
            let text = response.text().await.unwrap();
            assert!(
                !text.contains("synthetic-private-value") && !text.contains("private@example.com")
            );
        }
        fs::write(&login_file, account("another")).unwrap();
        assert_eq!(get("/v2/user").send().await.unwrap().status(), 502);
        assert_eq!(
            fs::read_to_string(path.join("calls"))
                .unwrap()
                .lines()
                .count(),
            4
        );
        task.abort();
    }
}
