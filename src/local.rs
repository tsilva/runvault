//! Host registration for a protected, login-backed broker on macOS.
#[cfg(not(target_os = "macos"))]
pub async fn run(_: &str, _: &std::path::Path, _: &str) -> anyhow::Result<i32> {
    anyhow::bail!("not implemented")
}

#[cfg(target_os = "macos")]
pub use mac::run;
#[cfg(target_os = "macos")]
mod mac {
    use crate::{
        login::{CliSource, Login, verify_binary},
        policy::{Policy, Route},
        server::{Broker, HOST, serve},
        tls::Trust,
        transport::ManagedSsh,
    };
    use anyhow::{Context, Result, bail, ensure};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use security_framework::passwords::{get_generic_password, set_generic_password};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };
    use zeroize::Zeroizing;

    const KEYCHAIN_SERVICE: &str = "Runvault local CA";
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Registration {
        broker: PathBuf,
        broker_sha256: String,
        policy_sha256: String,
        login: Login,
        ssh: Option<ManagedSsh>,
        scheduling: Option<crate::admission::Config>,
    }
    fn private_file(path: &Path, uid: u32) -> Result<Vec<u8>> {
        let metadata = path.symlink_metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == uid
                && metadata.mode() & 0o077 == 0
                && metadata.len() <= 65536
        );
        Ok(fs::read(path)?)
    }
    fn create_ca(path: &Path, account: &str) -> Result<()> {
        ensure!(!path.try_exists()?);
        match get_generic_password(KEYCHAIN_SERVICE, account) {
            Err(e) if e.code() == -25300 => {}
            _ => bail!("Keychain entry unavailable or already present"),
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Runvault private proxy");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let key = KeyPair::generate()?;
        let public = params.self_signed(&key)?.pem();
        let private = Zeroizing::new(key.serialize_pem());
        Trust::new(vec![HOST.into()], Some((&public, &private)))?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        if let Err(e) = set_generic_password(KEYCHAIN_SERVICE, account, private.as_bytes()) {
            fs::remove_file(path)?;
            return Err(e.into());
        }
        output.write_all(public.as_bytes())?;
        output.sync_all()?;
        Ok(())
    }
    pub async fn run(action: &str, file: &Path, pin: &str) -> Result<i32> {
        let dir = file.parent().context("registration parent")?;
        ensure!(
            dir.is_absolute() && dir.canonicalize()? == dir && dir.metadata()?.mode() & 0o077 == 0
        );
        let uid = dir.metadata()?.uid();
        let raw = private_file(file, uid)?;
        ensure!(format!("{:x}", Sha256::digest(&raw)) == pin);
        let reg: Registration = serde_json::from_slice(&raw)?;
        ensure!(std::env::current_exe()?.canonicalize()? == reg.broker);
        verify_binary(&reg.broker, &reg.broker_sha256, uid)?;
        let policy_data = private_file(&dir.join("policy.json"), uid)?;
        ensure!(format!("{:x}", Sha256::digest(&policy_data)) == reg.policy_sha256);
        let policy: Policy = serde_json::from_slice(&policy_data)?;
        policy.validate()?;
        ensure!(policy.issuer_uid == uid);
        let scheduling = match (&policy.route, reg.scheduling) {
            (Route::DstackStatus { .. }, None) | (Route::GoogleSheetsRead { .. }, None) => None,
            (Route::DstackAdmission { .. }, Some(config)) => Some(
                crate::admission::Scheduling::new(&policy, &reg.login, config)?,
            ),
            _ => bail!("mismatched registration"),
        };
        let sheets = matches!(policy.route, Route::GoogleSheetsRead { .. });
        ensure!(sheets == reg.ssh.is_none());
        if let Some(ssh) = &reg.ssh {
            ssh.validate()?;
        }
        let source = CliSource::new(reg.login, policy.source.clone(), uid)?;
        let ca = dir.join("ca.pem");
        let account = policy.bundle_id.to_string();
        let lock = fs::File::open(file)?;
        if action == "verify-registration" {
            println!("Registration, source policy and executable pins verified.");
            return Ok(0);
        }
        lock.try_lock()?;
        if action == "init-ca" {
            create_ca(&ca, &account)?;
            println!(
                "Created a private proxy CA in the login Keychain. System trust is unchanged."
            );
            return Ok(0);
        }
        ensure!(action == "proxy");
        let public = String::from_utf8(private_file(&ca, uid)?)?;
        let key = Zeroizing::new(get_generic_password(KEYCHAIN_SERVICE, &account)?);
        let mut hosts = vec![HOST.into()];
        if scheduling.is_some() {
            hosts.extend(["api.cloudflare.com", "api.github.com", "github.com"].map(str::to_owned));
        }
        if sheets {
            hosts.push(crate::sheets::HOST.into());
        }
        let trust = Trust::new(hosts, Some((&public, std::str::from_utf8(&key)?)))?;
        let socket = dir.join("issuer.sock");
        if let Ok(metadata) = socket.symlink_metadata() {
            ensure!(
                metadata.file_type().is_socket()
                    && metadata.uid() == uid
                    && metadata.mode() & 0o077 == 0
            );
            let result = std::os::unix::net::UnixStream::connect(&socket);
            ensure!(matches!(result,Err(e) if e.kind()==std::io::ErrorKind::ConnectionRefused));
            fs::remove_file(&socket)?;
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(if scheduling.is_some() {
                90
            } else if sheets {
                35
            } else {
                12
            }))
            .build()?;
        let source: Box<dyn crate::source::SecretSource> = match &policy.route {
            Route::GoogleSheetsRead {
                service_account, ..
            } => Box::new(crate::sheets::GoogleTokens::new(
                source,
                client.clone(),
                service_account,
            )),
            _ => Box::new(source),
        };
        let broker = Arc::new(Broker {
            policy,
            source,
            client,
            sessions: Default::default(),
            trust,
            transport: reg.ssh,
            scheduling,
        });
        serve(broker, &socket).await?;
        drop(lock);
        Ok(0)
    }
}
