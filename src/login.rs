//! Trusted local CLI adapter. No workload-controlled command, environment or source.
use crate::{
    policy::Reference,
    source::{Secret, SecretSource},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    time::{Duration, Instant, SystemTime},
};
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex, time::timeout};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub executable: PathBuf,
    pub sha256: String,
    pub home: PathBuf,
    #[serde(default)]
    pub profile: Option<String>,
}
pub fn verify_binary(path: &Path, expected: &str, uid: u32) -> Result<()> {
    ensure!(path.is_absolute() && path.canonicalize()? == path);
    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && (meta.uid() == uid || meta.uid() == 0)
            && meta.mode() & 0o022 == 0
            && meta.mode() & 0o111 != 0
    );
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    ensure!(format!("{:x}", hash.finalize()) == expected);
    Ok(())
}
pub struct CliSource {
    config: Login,
    uid: u32,
    reference: Reference,
    cache: Mutex<Option<(Instant, SystemTime, Secret)>>,
}
impl CliSource {
    pub fn new(config: Login, reference: Reference, uid: u32) -> Result<Self> {
        ensure!(
            config.home.is_absolute()
                && config.home.canonicalize()? == config.home
                && config.home.metadata()?.uid() == uid
        );
        ensure!(config.profile.as_ref().is_none_or(|s| {
            !s.is_empty()
                && s.len() <= 128
                && !s.starts_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@+".contains(&b))
        }));
        ensure!(crate::policy::word(&reference.key) && !reference.key.starts_with('-'));
        verify_binary(&config.executable, &config.sha256, uid)?;
        Ok(Self {
            config,
            uid,
            reference,
            cache: Mutex::new(None),
        })
    }
    pub(crate) async fn read_record(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.read_bytes(65_536).await
    }
    async fn read_bytes(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
        let c = self.config.clone();
        let uid = self.uid;
        tokio::task::spawn_blocking(move || verify_binary(&c.executable, &c.sha256, uid)).await??;
        let r = &self.reference;
        let mut cmd = Command::new(&self.config.executable);
        cmd.env_clear()
            .env("HOME", &self.config.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .args(["secrets", "get", &r.key, "--plain"])
            .arg(format!("--projectId={}", r.project))
            .arg(format!("--env={}", r.environment))
            .arg(format!("--path={}", r.folder))
            .args([
                "--domain=https://app.infisical.com",
                "--expand=false",
                "--include-imports=false",
                "--secret-overriding=false",
                "--recursive=false",
                "--silent",
                "--telemetry=false",
                "--log-level=error",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some(profile) = &self.config.profile {
            cmd.arg(format!("--profile={profile}"));
        }
        let mut child = cmd.spawn()?;
        let mut pipe = child.stdout.take().context("missing pipe")?.take(limit + 1);
        let mut buffer = Zeroizing::new(Vec::new());
        let result = timeout(Duration::from_secs(10), async {
            pipe.read_to_end(&mut buffer).await?;
            ensure!(buffer.len() as u64 <= limit);
            ensure!(child.wait().await?.success());
            Ok::<_, anyhow::Error>(())
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            let _ = child.kill().await;
            anyhow::bail!("CLI lookup unavailable")
        }
        Ok(buffer)
    }
    async fn read(&self) -> Result<Secret> {
        let buffer = self.read_bytes(8194).await?;
        let raw = std::str::from_utf8(&buffer)?;
        let value = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        ensure!((1..=8192).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()));
        Ok(Zeroizing::new(value.to_owned()))
    }
}
impl SecretSource for CliSource {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = Result<Secret>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self.cache.lock().await;
            if let Some((deadline, wall, value)) = &*slot
                && Instant::now() < *deadline
                && SystemTime::now() < *wall
            {
                return Ok(value.clone());
            }
            *slot = None;
            let guard = self
                .read()
                .await
                .inspect_err(|_| eprintln!("event=source_failed provider=infisical_cli"))?;
            let ttl = Duration::from_secs(30);
            *slot = Some((Instant::now() + ttl, SystemTime::now() + ttl, guard.clone()));
            eprintln!("event=source_refreshed provider=infisical_cli");
            Ok(guard)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    use uuid::Uuid;
    #[tokio::test]
    async fn verify_scope_cache_and_drift() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rv-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let uid = dir.metadata().unwrap().uid();
        let project = Uuid::new_v4();
        let executable = dir.join("fake");
        let script = format!(
            r#"#!/bin/sh
set -eu
[ "$PWD" = "/" ]
[ "$PATH" = "/usr/bin:/bin" ]
[ -z "${{INFISICAL_TOKEN:-}}" ] && [ -z "${{HTTP_PROXY:-}}" ]
[ "$*" = "secrets get TEST_KEY --plain --projectId={project} --env=dev --path=/test --domain=https://app.infisical.com --expand=false --include-imports=false --secret-overriding=false --recursive=false --silent --telemetry=false --log-level=error --profile=sample" ]
echo call >> "$HOME/calls"
echo fixture-only
"#
        );
        fs::write(&executable, &script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let login = Login {
            home: dir.clone(),
            executable: executable.clone(),
            sha256: format!("{:x}", Sha256::digest(script.as_bytes())),
            profile: Some("sample".into()),
        };
        let r = Reference {
            project,
            environment: "dev".into(),
            folder: "/test".into(),
            key: "TEST_KEY".into(),
        };
        let provider = CliSource::new(login, r, uid).unwrap();
        let (a, b) = tokio::join!(provider.resolve(), provider.resolve());
        assert_eq!(a.unwrap().as_str(), "fixture-only");
        assert_eq!(b.unwrap().as_str(), "fixture-only");
        assert_eq!(fs::read_to_string(dir.join("calls")).unwrap(), "call\n");
        fs::write(executable, "unexpected").unwrap();
        *provider.cache.lock().await = None;
        assert!(provider.resolve().await.is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
