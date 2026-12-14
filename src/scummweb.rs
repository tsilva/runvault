//! Send reviewed ScummWEB requests to their plan-bound private signers.
use crate::{
    login::{CliSource, Login},
    policy::{Policy, word},
    server::{Broker, Reply, Req, deny, header_one, response},
    source::SecretSource,
    transport::{connect_private_socket, private_socket_parent},
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const CREDENTIAL: &str = "x-scummweb-r2-credential";
const ARTWORK_LIMIT: usize = 2 * 1024 * 1024 * 4 / 3 + 8192;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Artwork,
    Games,
}

impl Kind {
    pub(crate) fn authority(self) -> &'static str {
        match self {
            Self::Artwork => "127.0.0.1:61787",
            Self::Games => "127.0.0.1:61788",
        }
    }

    pub(crate) fn paths(self) -> &'static [&'static str] {
        match self {
            Self::Artwork => &["/artwork/check", "/artwork/get", "/artwork/put"],
            Self::Games => &["/games/check", "/games/publish", "/games/status"],
        }
    }

    fn request_limit(self) -> usize {
        match self {
            Self::Artwork => ARTWORK_LIMIT,
            Self::Games => 2048,
        }
    }

    fn response_limit(self) -> usize {
        match self {
            Self::Artwork => 3 * 1024 * 1024,
            Self::Games => 4096,
        }
    }
}

pub(crate) fn validate(
    policy: &Policy,
    kind: Kind,
    socket: &Path,
    placeholder: &str,
    credential_sha256: &str,
) -> Result<()> {
    ensure!(policy.reference()?.key == "AWS_ACCESS_KEY_ID" && policy.max_seconds <= 600);
    ensure!(policy.proxy.to_string() != kind.authority());
    ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
    ensure!(lower_hex(credential_sha256, 64));
    ensure!(socket.is_absolute() && socket.extension().is_some_and(|ext| ext == "sock"));
    Ok(())
}

pub struct Publisher {
    uid: u32,
    kind: Kind,
    socket: PathBuf,
    placeholder: String,
    credential_sha256: String,
    access: CliSource,
    secret: CliSource,
    slots: Semaphore,
}

impl Publisher {
    pub(crate) fn new(
        policy: &Policy,
        kind: Kind,
        socket: &Path,
        placeholder: &str,
        credential_sha256: &str,
        login: Login,
    ) -> Result<Self> {
        let uid = policy.issuer_uid;
        private_socket_parent(socket, uid)?;
        let access_ref = policy.reference()?.clone();
        let mut secret_ref = access_ref.clone();
        secret_ref.key = "AWS_SECRET_ACCESS_KEY".into();
        Ok(Self {
            uid,
            kind,
            socket: socket.to_owned(),
            placeholder: placeholder.to_owned(),
            credential_sha256: credential_sha256.to_owned(),
            access: CliSource::new(login.clone(), access_ref, uid)?,
            secret: CliSource::new(login, secret_ref, uid)?,
            slots: Semaphore::new(2),
        })
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        lease: &str,
        session: Uuid,
    ) -> Result<Reply> {
        let uri = req.uri();
        let host = self.kind.authority();
        ensure!(
            req.method() == Method::POST
                && uri.scheme_str() == Some("http")
                && uri.authority().is_some_and(|value| value.as_str() == host)
                && header_one(&req, header::HOST)? == host
                && uri.query().is_none()
                && self.kind.paths().contains(&uri.path())
        );
        ensure!(header_one(&req, header::HeaderName::from_static(CREDENTIAL))? == self.placeholder);
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
        ensure!(!req.headers().contains_key(header::TRANSFER_ENCODING));
        let length = header_one(&req, header::CONTENT_LENGTH)?.parse::<usize>()?;
        ensure!((1..=self.kind.request_limit()).contains(&length));
        let path = uri.path().to_owned();
        let Ok(_slot) = self.slots.try_acquire() else {
            return Ok(deny(503));
        };
        let body = timeout(
            Duration::from_secs(15),
            Limited::new(req.into_body(), length).collect(),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("publisher body limit"))?
        .to_bytes();
        ensure!(body.len() == length && broker.auth(lease)? == session);
        let Ok(stream) = connect_private_socket(&self.socket, self.uid).await else {
            eprintln!("event=scummweb_signer_unavailable");
            return Ok(deny(502));
        };
        let Ok((access, secret)) = tokio::try_join!(self.access.resolve(), self.secret.resolve())
        else {
            eprintln!("event=scummweb_publisher_source_failed");
            return Ok(deny(502));
        };
        ensure!(lower_hex(access.as_str(), 32) && lower_hex(secret.as_str(), 64));
        ensure!(broker.auth(lease)? == session);
        let Some(pair) = matching_pair(access.as_str(), secret.as_str(), &self.credential_sha256)
        else {
            eprintln!("event=scummweb_publisher_credential_mismatch");
            return Ok(deny(502));
        };
        let mut credential = header::HeaderValue::from_str(pair.as_str())?;
        credential.set_sensitive(true);
        let request = Request::post(path)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, length)
            .header(header::CONNECTION, "close")
            .header(CREDENTIAL, credential)
            .body(Full::new(body))?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = timeout(Duration::from_secs(35), client.send_request(request)).await??;
        let status = result.status();
        eprintln!("event=scummweb_publisher status={}", status.as_u16());
        if !status.is_success() {
            return Ok(deny(if status.is_redirection() {
                502
            } else {
                status.as_u16()
            }));
        }
        let raw = timeout(
            Duration::from_secs(30),
            Limited::new(result.into_body(), self.kind.response_limit()).collect(),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("publisher response limit"))?
        .to_bytes();
        let value: Value = serde_json::from_slice(&raw).context("invalid publisher response")?;
        let safe = value.to_string();
        ensure!(
            value.is_object() && !safe.contains(access.as_str()) && !safe.contains(secret.as_str())
        );
        Ok(response(status.as_u16(), value))
    }
}

fn matching_pair(access: &str, secret: &str, expected: &str) -> Option<Zeroizing<String>> {
    // Both old provisioning formats represent the same pinned key pair.
    for space in [" ", ""] {
        let pair = Zeroizing::new(format!(
            r#"{{"access_key_id":{space}"{access}",{space}"secret_access_key":{space}"{secret}"}}"#
        ));
        if format!("{:x}", Sha256::digest(pair.as_bytes())) == expected {
            return Some(pair);
        }
    }
    None
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn actual_signer_clients_use_private_sockets() -> Result<()> {
        use crate::{
            server::{Upstream, serve},
            sessions::Sessions,
            tls::Trust,
        };
        use serde_json::json;
        use std::{
            os::unix::fs::{DirBuilderExt, PermissionsExt},
            sync::{Arc, Mutex},
        };

        let Some(fixture) = std::env::var_os("SCUMMWEB_SIGNER_FIXTURE") else {
            return Ok(());
        };
        let scratch = std::env::temp_dir().canonicalize()?.join(format!(
            "rv-sw-{}",
            &Uuid::new_v4().simple().to_string()[..10]
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(scratch.clone());
        let login_path = scratch.join("fake-cli");
        let access = "a".repeat(32);
        let secret = "b".repeat(64);
        let cli = format!(
            "#!/bin/sh\ncase \"$3\" in\nAWS_ACCESS_KEY_ID) echo {access} ;;\nAWS_SECRET_ACCESS_KEY) echo {secret} ;;\n*) exit 1 ;;\nesac\n"
        );
        std::fs::write(&login_path, &cli)?;
        std::fs::set_permissions(&login_path, std::fs::Permissions::from_mode(0o700))?;
        let login = Login {
            executable: login_path,
            home: scratch.clone(),
            sha256: format!("{:x}", Sha256::digest(cli.as_bytes())),
            profile: None,
        };
        let raw = format!(r#"{{"access_key_id": "{access}", "secret_access_key": "{secret}"}}"#);
        let fingerprint = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let uid = unsafe { libc::geteuid() };
        for (kind, name, placeholder) in [
            (
                Kind::Artwork,
                "artwork",
                "scummweb_artwork_proxy_placeholder",
            ),
            (Kind::Games, "games", "scummweb_game_proxy_placeholder"),
        ] {
            let dir = scratch.join(name);
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let signer = dir.join("signer.sock");
            let issuer = dir.join("issuer.sock");
            let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
            let proxy = reserved.local_addr()?;
            drop(reserved);
            let project = Uuid::new_v4();
            let policy: Policy = serde_json::from_value(json!({
                "project":project,"bundle":"scummweb-fixture","bundle_id":Uuid::new_v4(),
                "service":"scummweb-fixture","service_id":Uuid::new_v4(),"issuer_uid":uid,
                "proxy":proxy,"max_seconds":600,
                "source":{"project":project,"environment":"dev","folder":"/","key":"AWS_ACCESS_KEY_ID"},
                "route":{"kind":"scummweb-publisher","publisher":name,"socket":signer,"placeholder":placeholder,
                         "credential_sha256":fingerprint}
            }))?;
            policy.validate()?;
            let mut sessions = Sessions::default();
            let lease = sessions.mint(
                &policy,
                serde_json::from_value(json!({
                    "projectId":project,"accessBundle":policy.bundle,"ttl":"5m"
                }))?,
            )?;
            let private_proxy = format!(
                "http://x-agent-vault:{}@{proxy}",
                lease["session"]["token"].as_str().unwrap()
            );
            let trust = Trust::new(vec!["app.infisical.com".into()], None)?;
            std::fs::write(dir.join("ca.pem"), &trust.pem)?;
            let publisher = Publisher::new(
                &policy,
                kind,
                &signer,
                placeholder,
                &fingerprint,
                login.clone(),
            )?;
            let broker = Arc::new(Broker {
                policy,
                trust,
                source: Upstream::ScummwebPublisher(publisher),
                sessions: Mutex::new(sessions),
                client: reqwest::Client::new(),
                transport: None,
                scheduling: None,
            });
            let socket = issuer.clone();
            let worker = tokio::spawn(async move { serve(broker, &socket).await });
            for _ in 0..100 {
                if issuer.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(issuer.exists());
            let client = reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(&private_proxy)?)
                .timeout(Duration::from_secs(5))
                .build()?;
            let valid_path = kind.paths()[0];
            for (method, path, marker) in [
                (Method::GET, valid_path, placeholder),
                (Method::POST, "/other/check", placeholder),
                (Method::POST, valid_path, "wrong_placeholder"),
            ] {
                let result = client
                    .request(method.clone(), format!("http://{}{path}", kind.authority()))
                    .header(CREDENTIAL, marker)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body("{}")
                    .send()
                    .await?;
                assert_eq!(result.status(), 403, "{method} {path}");
            }
            let output = tokio::process::Command::new(
                "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3",
            )
            .args(["-I", "-S", "-B"])
            .arg(&fixture)
            .arg(name)
            .arg(&dir)
            .arg(proxy.to_string())
            .env("HTTP_PROXY", &private_proxy)
            .kill_on_drop(true)
            .output()
            .await?;
            worker.abort();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            print!("{}", String::from_utf8_lossy(&output.stdout));
        }
        Ok(())
    }

    #[test]
    fn preserves_legacy_fingerprint_for_only_the_pinned_credentials() {
        let access = "a".repeat(32);
        let secret = "b".repeat(64);
        for space in ["", " "] {
            let previous = format!(
                r#"{{"access_key_id":{space}"{access}",{space}"secret_access_key":{space}"{secret}"}}"#
            );
            let fingerprint = format!("{:x}", Sha256::digest(previous.as_bytes()));
            assert_eq!(
                matching_pair(&access, &secret, &fingerprint)
                    .unwrap()
                    .as_str(),
                previous
            );
            assert!(matching_pair(&access, &"c".repeat(64), &fingerprint).is_none());
        }
    }
}
