use crate::{
    policy::{Policy, Route},
    server::{self, API, Broker, DOMAIN},
    source::{Infisical, Provisioned, SecretSource, limited},
    tls::{Trust, fingerprint},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, fs, io::Read, path::Path, sync::Arc, time::Duration};
use tokio::process::Command;
use uuid::Uuid;
use zeroize::Zeroizing;

const SESSION: &str = "INFISICAL_AGENT_VAULT_SESSION_TOKEN";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    policy: Policy,
    authentication: Authentication,
    ca_certificate: Option<String>,
    ca_key: Option<String>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Authentication {
    AccessToken {
        access_token: String,
        valid_seconds: u64,
    },
    Provisioned {
        credential: String,
    },
    UniversalAuth {
        client_id: String,
        client_secret: String,
    },
    Oidc {
        identity_id: Uuid,
        assertion: String,
    },
}
struct Args {
    words: Vec<String>,
    flags: BTreeMap<String, String>,
    child: Vec<String>,
}
impl Args {
    fn parse(iter: impl Iterator<Item = String>) -> Result<Self> {
        let mut words = vec![];
        let mut flags = BTreeMap::new();
        let mut child = vec![];
        let mut iter = iter.peekable();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                child.extend(iter);
                break;
            }
            if !arg.starts_with('-') {
                words.push(arg);
                continue;
            }
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
            let flag = if flag == "-o" { "--output" } else { flag };
            let value = match flag {
                "--no-ca-trust" | "--no-skills" | "--silent" | "--no-mcp-servers" | "--help" => {
                    ensure!(inline.is_none());
                    String::new()
                }
                "--registration"
                | "--registration-sha256"
                | "--socket"
                | "--domain"
                | "--project-id"
                | "--access-bundle"
                | "--ttl"
                | "--proxy"
                | "--ca-file"
                | "--ca-fingerprint"
                | "--output"
                | "--telemetry"
                | "--log-level"
                | "--data-dir"
                | "--port"
                | "--listen-host"
                | "--ca-cert" => {
                    let value = inline.or_else(|| iter.next()).context("flag")?;
                    ensure!(!value.is_empty() && !value.starts_with('-'));
                    value
                }
                _ => bail!("not implemented"),
            };
            ensure!(flags.insert(flag.to_string(), value).is_none());
        }
        Ok(Self {
            words,
            flags,
            child,
        })
    }
    fn get(&self, key: &str) -> Result<&str> {
        self.flags
            .get(key)
            .map(|s| s.as_str())
            .context("missing option")
    }
    fn allow(&self, options: &[&str]) -> Result<()> {
        for key in self.flags.keys() {
            if ![
                "--socket",
                "--domain",
                "--telemetry",
                "--silent",
                "--log-level",
            ]
            .contains(&key.as_str())
                && !options.contains(&key.as_str())
            {
                bail!("not implemented")
            }
        }
        for (key, value) in [
            ("--domain", DOMAIN),
            ("--telemetry", "false"),
            ("--log-level", "error"),
        ] {
            ensure!(self.flags.get(key).is_none_or(|v| v == value))
        }
        Ok(())
    }
}
async fn start(a: &Args) -> Result<i32> {
    a.allow(&["--data-dir", "--port", "--listen-host", "--ca-cert"])?;
    ensure!(a.child.is_empty());
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin().take(262145).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 262144);
    let b: Bootstrap = serde_json::from_slice(&raw)?;
    drop(raw);
    let p = b.policy;
    p.validate()?;
    ensure!(!matches!(
        p.route,
        crate::policy::Route::GoogleSheetsRead { .. }
            | crate::policy::Route::WatchlistSheets { .. }
            | crate::policy::Route::GoogleHealthRead { .. }
            | crate::policy::Route::GoogleAnalyticsRead { .. }
            | crate::policy::Route::GmailRead { .. }
            | crate::policy::Route::VercelInventory { .. }
            | crate::policy::Route::GitHubInventory { .. }
            | crate::policy::Route::LocalDatabase { clerk: Some(_), .. }
            | crate::policy::Route::LocalDatabase { storage: Some(_), .. }
    ));
    let socket = Path::new(a.get("--socket")?);
    if let Ok(dir) = a.get("--data-dir") {
        ensure!(socket.parent() == Some(Path::new(dir)))
    }
    if let Ok(port) = a.get("--port") {
        ensure!(p.proxy.port() == port.parse::<u16>()?)
    }
    if let Ok(host) = a.get("--listen-host") {
        ensure!(p.proxy.ip().to_string() == host)
    }
    let mut hosts = vec![server::HOST.to_owned()];
    match &p.route {
        crate::policy::Route::HttpsRead { host, .. } => hosts.push(host.clone()),
        crate::policy::Route::OpenRouterJson { .. } | crate::policy::Route::TubeScribeOpenRouter { .. } => hosts.push(crate::openrouter::HOST.into()),
        crate::policy::Route::TubeScribeApify { .. } => hosts.push(crate::tubescribe_apify::HOST.into()),
        crate::policy::Route::Tinker => hosts.push(crate::tinker::HOST.into()),
        _ => {}
    }
    let key = b.ca_key.map(Zeroizing::new);
    ensure!(b.ca_certificate.is_some() == key.is_some());
    let trust = Trust::new(
        hosts,
        b.ca_certificate
            .as_deref()
            .zip(key.as_ref().map(|k| k.as_str())),
    )?;
    drop(key);
    if let Ok(file) = a.get("--ca-cert") {
        ensure!(trust.fingerprint == fingerprint(&fs::read_to_string(file)?)?)
    }
    let provider_route = matches!(
        p.route,
        Route::TubeScribeOpenRouter { .. } | Route::TubeScribeApify { .. }
    );
    let timeout = match p.route {
        Route::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::TIMEOUT,
        Route::TubeScribeApify { .. } => 20,
        _ => 12,
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout));
    let client = if matches!(
        p.route,
        Route::LocalDatabase { .. } | Route::Tinker
            | Route::TubeScribeOpenRouter { .. } | Route::TubeScribeApify { .. }
    ) {
        client.retry(reqwest::retry::never())
    } else {
        client
    }.build()?;
    let source: Box<dyn SecretSource> = match b.authentication {
        Authentication::Provisioned { credential } => {
            let credential = Zeroizing::new(credential);
            ensure!(
                provider_route,
                "provisioned credentials require a fixed TubeScribe route"
            );
            Box::new(Provisioned::new(credential)?)
        }
        Authentication::AccessToken {
            access_token,
            valid_seconds,
        } => {
            let access_token = Zeroizing::new(access_token);
            ensure!(!provider_route);
            Box::new(Infisical::new(
                client.clone(),
                p.reference()?.clone(),
                access_token,
                valid_seconds,
            )?)
        }
        Authentication::UniversalAuth {
            client_id,
            client_secret,
        } => {
            let client_secret = Zeroizing::new(client_secret);
            ensure!(!provider_route);
            Box::new(Infisical::machine(
                client.clone(),
                p.reference()?.clone(),
                client_id,
                client_secret,
            )?)
        }
        Authentication::Oidc { identity_id, assertion } => {
            let assertion = Zeroizing::new(assertion);
            ensure!(provider_route);
            Box::new(Infisical::oidc(
                client.clone(),
                p.reference()?.clone(),
                identity_id,
                assertion,
            )?)
        }
    };
    let broker = Arc::new(Broker {
        policy: p,
        client,
        source: crate::server::Upstream::Credential(source),
        transport: None,
        scheduling: None,
        sessions: Default::default(),
        trust,
    });
    server::serve(broker, socket).await?;
    Ok(0)
}
struct Control(reqwest::Client);
impl Control {
    async fn call(&self, path: &str, data: Option<Value>, token: Option<&str>) -> Result<Value> {
        let url = format!("http://localhost{path}");
        let mut request = if let Some(value) = data {
            self.0.post(url).json(&value)
        } else {
            self.0.get(url)
        };
        if let Some(t) = token {
            request = request.bearer_auth(t)
        }
        let response = request.send().await?;
        ensure!(response.status().is_success());
        Ok(serde_json::from_slice(&limited(response, 65536).await?)?)
    }
    async fn mint(&self, a: &Args) -> Result<Value> {
        let result = self
            .call(
                &format!("{API}/sessions"),
                Some(json!({"projectId":a.get("--project-id")?,
            "accessBundle":a.get("--access-bundle")?,"ttl":a.get("--ttl")?})),
                None,
            )
            .await?;
        ensure!(result["session"]["token"].as_str().is_some_and(valid_token));
        Ok(result["session"].clone())
    }
    async fn revoke(&self, id: &str) -> Result<()> {
        let id = Uuid::parse_str(id)?;
        self.call(
            &format!("{API}/sessions/{id}/revoke"),
            Some(json!({})),
            None,
        )
        .await?;
        Ok(())
    }
    async fn run(&self, a: &Args) -> Result<i32> {
        a.allow(&[
            "--access-bundle",
            "--project-id",
            "--ttl",
            "--proxy",
            "--ca-file",
            "--ca-fingerprint",
            "--no-ca-trust",
            "--no-skills",
            "--no-mcp-servers",
        ])?;
        let program = a.child.first().context("missing command")?;
        let file = a.get("--ca-file")?;
        let pin = a.get("--ca-fingerprint")?;
        ensure!(fingerprint(&fs::read_to_string(file)?)? == pin);
        let desc = self.call("/_agent-vault/ca", None, None).await?;
        let address = a.get("--proxy")?;
        ensure!(
            desc["fingerprint"] == pin
                && desc["proxy"] == address
                && address
                    .parse::<std::net::SocketAddrV4>()?
                    .ip()
                    .is_loopback()
        );
        let minted = if a.flags.contains_key("--access-bundle") {
            Some(self.mint(a).await?)
        } else {
            ensure!(!a.flags.contains_key("--ttl") && !a.flags.contains_key("--project-id"));
            None
        };
        let outcome = async {
            let token = match &minted {
                Some(v) => v["token"].as_str().context("lease")?.to_owned(),
                None => env::var(SESSION)?,
            };
            ensure!(valid_token(&token));
            let proxy = format!("http://x-agent-vault:{token}@{address}");
            let mut command = Command::new(program);
            command.args(&a.child[1..]).kill_on_drop(true);
            for k in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
            ] {
                command.env(k, &proxy);
            }
            for k in ["NO_PROXY", "no_proxy"] {
                command.env(k, "");
            }
            for k in [
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "NODE_EXTRA_CA_CERTS",
            ] {
                command.env(k, file);
            }
            command
                .env(SESSION, token)
                .env("INFISICAL_AGENT_VAULT_URL", DOMAIN);
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let mut child = command.spawn()?;
            let status = tokio::select! {
                status=child.wait()=>status?,
                _=term.recv()=>{child.kill().await?;return Ok(143)},
                _=tokio::signal::ctrl_c()=>{child.kill().await?;return Ok(130)},
            };
            Ok::<_, anyhow::Error>(status.code().unwrap_or(1))
        }
        .await;
        if let Some(session) = minted {
            self.revoke(session["id"].as_str().context("lease")?)
                .await?;
        }
        outcome
    }
}
fn valid_token(t: &str) -> bool {
    t.strip_prefix("agv_").is_some_and(|s| {
        (32..=512).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    })
}
pub async fn entry() -> Result<i32> {
    let a = Args::parse(env::args().skip(1))?;
    let words = a.words.iter().map(|s| s.as_str()).collect::<Vec<_>>();
    if a.flags.contains_key("--help") {
        println!(
            "runvault agent-vault <proxy|run|sessions create|sessions revoke> --socket PATH\nrunvault agent-vault <init-ca|verify-registration|proxy> --registration PATH --registration-sha256 HEX (macOS)\nSee docs/usage.md for trusted bootstrap and policy requirements."
        );
        return Ok(0);
    }
    match words.as_slice() {
        [
            "agent-vault",
            action @ ("proxy" | "init-ca" | "verify-registration"),
        ] if a.flags.contains_key("--registration") => {
            a.allow(&["--registration", "--registration-sha256"])?;
            ensure!(a.child.is_empty());
            return crate::local::run(
                action,
                Path::new(a.get("--registration")?),
                a.get("--registration-sha256")?,
            )
            .await;
        }
        ["agent-vault", "proxy"] => return start(&a).await,
        ["agent-vault", "run"]
        | ["agent-vault", "sessions", "create"]
        | ["agent-vault", "sessions", "revoke"]
        | ["agent-vault", "sessions", "revoke", _] => {}
        _ => bail!("not implemented"),
    }
    if words[1] != "run" {
        ensure!(a.child.is_empty())
    }
    let socket = Path::new(a.get("--socket")?);
    ensure!(socket.is_absolute());
    let c = Control(
        reqwest::Client::builder()
            .unix_socket(socket.to_owned())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()?,
    );
    match words.as_slice() {
        ["agent-vault", "run"] => return c.run(&a).await,
        ["agent-vault", "sessions", "create"] => {
            a.allow(&["--project-id", "--access-bundle", "--ttl", "--output"])?;
            if a.get("--output")? != "json" {
                bail!("not implemented")
            }
            println!("{}", c.mint(&a).await?);
        }
        ["agent-vault", "sessions", "revoke", id] => {
            a.allow(&[])?;
            c.revoke(id).await?
        }
        ["agent-vault", "sessions", "revoke"] => {
            a.allow(&[])?;
            c.call(
                &format!("{API}/session/revoke"),
                Some(json!({})),
                Some(&env::var(SESSION)?),
            )
            .await?;
        }
        _ => bail!("not implemented"),
    }
    Ok(0)
}
