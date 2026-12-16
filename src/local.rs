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
        server::{Broker, HOST, Upstream, serve},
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
        login: Option<Login>,
        google_login: Option<crate::ga4::local::Login>,
        vercel_login: Option<crate::vercel::Login>,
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
            (Route::DstackStatus { .. }, None)
            | (Route::GradlabCatalog { .. }, None)
            | (Route::R2Publisher { .. }, None)
            | (Route::ScummwebPublisher { .. }, None)
            | (Route::YouTubeReplay { .. }, None)
            | (Route::GradlabHub { .. }, None)
            | (Route::HuggingFaceIdentity { .. }, None)
            | (Route::HuggingFaceRead { .. }, None)
            | (Route::HuggingFaceWrite { .. }, None)
            | (Route::VercelInventory { .. }, None)
            | (Route::GitHubInventory { .. }, None)
            | (Route::GitHubPublicRepos { .. }, None)
            | (Route::GoogleAnalyticsRead { .. }, None)
            | (Route::GoogleSheetsRead { .. }, None)
            | (Route::PriceSheets { .. }, None)
            | (Route::WatchlistSheets { .. }, None)
            | (Route::GoogleHealthRead { .. }, None)
            | (Route::WaxonMcp { .. }, None)
            | (Route::SentryMcp { .. }, None)
            | (Route::SentryIssuesRead { .. }, None)
            | (Route::ScummbenchWandb { .. }, None)
            | (Route::WandbApi { .. }, None)
            | (Route::GmailRead { .. }, None)
            | (Route::GmailObsidianWebhook { .. }, None)
            | (Route::OpenRouterJson { .. }, None)
            | (Route::TubeScribeOpenRouter { .. }, None)
            | (Route::TubeScribeApify { .. }, None)
            | (Route::NeonMigrationAudit { .. }, None)
            | (Route::LocalDatabase { .. }, None)
            | (Route::Tinker, None)
            | (Route::CloudflareRelay { .. }, None)
            | (Route::AgentBridgeLocal { .. }, None)
            | (Route::HuggingFacePublisher { .. }, None)
            | (Route::ParsefoodReporting { .. }, None) => None,
            (Route::DstackAdmission { .. } | Route::DstackFollow { .. }, Some(config)) => {
                Some(crate::admission::Scheduling::new(
                    &policy,
                    reg.login.as_ref().context("missing Infisical login")?,
                    config,
                )?)
            }
            _ => bail!("mismatched registration"),
        };
        let sheets = matches!(
            policy.route,
            Route::GoogleSheetsRead { .. } | Route::PriceSheets { .. } | Route::WatchlistSheets { .. }
        );
        let github = matches!(policy.route, Route::GitHubInventory { .. } | Route::GitHubPublicRepos { .. });
        let vercel = matches!(policy.route, Route::VercelInventory { .. });
        let analytics = matches!(policy.route, Route::GoogleAnalyticsRead { .. });
        let google_health = matches!(policy.route, Route::GoogleHealthRead { .. });
        let sentry_or_mcp_host = match policy.route {
            Route::WaxonMcp { .. } => Some(crate::mcp::WAXON_HOST),
            Route::SentryMcp { .. } => Some(crate::sentry::HOST),
            Route::SentryIssuesRead { .. } => Some(crate::sentry::REST_HOST),
            _ => None,
        };
        let personal_wandb = matches!(policy.route, Route::WandbApi { .. });
        let wandb = personal_wandb || matches!(policy.route, Route::ScummbenchWandb { .. });
        let gmail = matches!(policy.route, Route::GmailRead { .. });
        let gmail_obsidian = matches!(policy.route, Route::GmailObsidianWebhook { .. });
        let openrouter = matches!(policy.route, Route::OpenRouterJson { .. } | Route::TubeScribeOpenRouter { .. });
        let tubescribe_openrouter = matches!(policy.route, Route::TubeScribeOpenRouter { .. });
        let tubescribe_apify = matches!(policy.route, Route::TubeScribeApify { .. });
        let neon_audit = matches!(policy.route, Route::NeonMigrationAudit { .. });
        let local_database = matches!(policy.route, Route::LocalDatabase { .. });
        let tinker = matches!(policy.route, Route::Tinker);
        let openrouter_gateway = matches!(
            policy.route,
            Route::OpenRouterJson { agentbridge: true, .. }
                | Route::OpenRouterJson { waldofinder: true, .. }
        );
        let agentbridge = matches!(policy.route, Route::AgentBridgeLocal { .. });
        let aipit_storage = matches!(policy.route, Route::AgentBridgeLocal { storage: Some(_), .. });
        let cloudflare_relay = matches!(policy.route, Route::CloudflareRelay { .. });
        let catalog = matches!(policy.route, Route::GradlabCatalog { .. });
        let r2_publisher = matches!(policy.route, Route::R2Publisher { .. } | Route::ScummwebPublisher { .. });
        let youtube_replay = matches!(policy.route, Route::YouTubeReplay { .. });
        let hub_write = matches!(policy.route, Route::HuggingFaceWrite { .. });
        let hub_publication = matches!(policy.route, Route::GradlabHub { publication: Some(_), .. });
        let hub_download = matches!(policy.route, Route::HuggingFaceRead { pinned_downloads: true, .. });
        let hub_lfs = matches!(&policy.route, Route::GradlabHub { publication: Some(plan), .. } if plan.has_lfs());
        let hub = hub_write || matches!(policy.route,
            Route::GradlabHub { .. } | Route::HuggingFaceIdentity { .. } | Route::HuggingFaceRead { .. });
        let private_relay = if let Route::ParsefoodReporting { relay_socket, .. }
            | Route::HuggingFacePublisher { socket: relay_socket, .. } = &policy.route {
            crate::reporting::validate_directory(relay_socket, uid)?;
            true
        } else {
            false
        };
        ensure!(
            (sheets
                || private_relay
                || analytics
                || google_health
                || vercel
                || github
                || sentry_or_mcp_host.is_some()
                || catalog
                || r2_publisher
                || youtube_replay
                || hub
                || wandb
                || gmail
                || gmail_obsidian
                || openrouter
                || tubescribe_apify
                || neon_audit
                || local_database
                || tinker
                || agentbridge
                || cloudflare_relay)
                == reg.ssh.is_none()
        );
        if let Some(ssh) = &reg.ssh {
            ssh.validate()?;
        }
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let builder = if gmail_obsidian
            || personal_wandb
            || hub_write
            || hub_publication
            || hub_download
            || openrouter_gateway
            || tubescribe_openrouter
            || tubescribe_apify
            || neon_audit
            || local_database
            || tinker
            || aipit_storage
            || matches!(policy.route, Route::WaxonMcp { .. } | Route::WatchlistSheets { write: true, .. })
        {
            builder.retry(reqwest::retry::never())
        } else {
            builder
        };
        let client = builder
            .timeout(Duration::from_secs(if hub_lfs || hub_download {
                policy.max_seconds
            } else if gmail_obsidian {
                410
            } else if openrouter_gateway {
                crate::openrouter::GATEWAY_TIMEOUT
            } else if tubescribe_openrouter {
                crate::tubescribe_openrouter::TIMEOUT
            } else if hub_write || personal_wandb || scheduling.is_some() || matches!(policy.route, Route::OpenRouterJson { chat: true, .. } | Route::CloudflareRelay { deploy: true, .. }) {
                90
            } else if sheets || analytics || hub || cloudflare_relay || neon_audit || aipit_storage {
                35
            } else if google_health {
                25
            } else if tinker || matches!(policy.route, Route::LocalDatabase { storage: Some(_), .. }) {
                30
            } else if sentry_or_mcp_host.is_some() || tubescribe_apify {
                20
            } else {
                12
            }))
            .build()?;
        let source = match (&policy.route, reg.login, reg.google_login, reg.vercel_login) {
            (Route::GitHubPublicRepos { .. } | Route::AgentBridgeLocal { storage: None, .. }, None, None, None) => Upstream::Public,
            (Route::AgentBridgeLocal { storage: Some(storage), .. }, Some(login), None, None) => {
                let access = CliSource::new(login.clone(), storage.access.clone(), uid)?;
                let secret = CliSource::new(login, storage.secret.clone(), uid)?;
                Upstream::AipitStorage(crate::aipit_storage::Storage::new(Box::new(access), Box::new(secret)))
            }
            (Route::VercelInventory { .. }, None, None, Some(login)) => {
                Upstream::Vercel(crate::vercel::Inventory::new(login, uid)?)
            }
            (Route::GradlabCatalog { account_id, bucket }, Some(login), None, None) => {
                Upstream::Catalog(crate::catalog::Catalog::new(&policy, &login, account_id, bucket)?)
            }
            (Route::R2Publisher { buckets }, Some(login), None, None) => {
                Upstream::R2Publisher(crate::r2_publisher::Publisher::new(buckets, &login, uid)?)
            }
            (Route::ScummwebPublisher { publisher, socket, placeholder, credential_sha256 }, Some(login), None, None) => {
                Upstream::ScummwebPublisher(crate::scummweb::Publisher::new(
                    &policy, *publisher, socket, placeholder, credential_sha256, login,
                )?)
            }
            (Route::YouTubeReplay { .. }, Some(login), None, None) => {
                Upstream::YouTubeReplay(crate::youtube::Replay::new(&policy, login, client.clone())?)
            }
            (
                Route::GoogleAnalyticsRead {
                    service_account, ..
                },
                None,
                Some(login),
                None,
            ) => Upstream::Credential(Box::new(crate::ga4::local::GoogleTokens::new(
                login,
                uid,
                service_account,
                client.clone(),
            )?)),
            (
                Route::GoogleSheetsRead {
                    service_account, ..
                },
                Some(login),
                None,
                None,
            ) => {
                let source = CliSource::new(login, policy.reference()?.clone(), uid)?;
                Upstream::Credential(Box::new(crate::sheets::GoogleTokens::new(
                    source,
                    client.clone(),
                    service_account,
                )))
            }
            (
                Route::PriceSheets { service_account, write, .. }
                | Route::WatchlistSheets { service_account, write, .. },
                Some(login),
                None,
                None,
            ) => {
                let source = CliSource::new(login, policy.reference()?.clone(), uid)?;
                Upstream::Credential(Box::new(crate::sheets::GoogleTokens::new(
                    source, client.clone(), service_account,
                ).with_write(*write)))
            }
            (Route::GitHubInventory { .. }, Some(login), None, None) => {
                let source = CliSource::new(login, policy.reference()?.clone(), uid)?;
                Upstream::Credential(Box::new(crate::github::AppToken::new(
                    source,
                    client.clone(),
                    &policy.route,
                )?))
            }
            (Route::GmailRead { .. }, Some(login), None, None) => {
                Upstream::Credential(Box::new(crate::gmail::Tokens::new(&policy, login, client.clone())?))
            }
            (Route::GoogleHealthRead { .. }, Some(login), None, None) => {
                Upstream::Credential(Box::new(crate::google_health::Tokens::new(
                    &policy, login, client.clone(),
                )?))
            }
            (Route::LocalDatabase { clerk, storage, .. }, Some(login), None, None) => {
                let source = |reference| -> Result<Box<dyn crate::source::SecretSource>> {
                    Ok(Box::new(CliSource::new(login.clone(), reference, uid)?))
                };
                Upstream::LocalDatabase {
                    database: source(policy.reference()?.clone())?,
                    clerk: clerk.as_ref().map(|clerk| source(clerk.source.clone())).transpose()?,
                    storage: storage.as_ref().map(|storage| source(storage.source.clone())).transpose()?,
                }
            }
            (_, Some(login), None, None) => Upstream::Credential(Box::new(CliSource::new(
                login,
                policy.reference()?.clone(),
                uid,
            )?)),
            _ => bail!("mismatched login registration"),
        };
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
        if tinker {
            hosts.push(crate::tinker::HOST.into());
        }
        if matches!(policy.route, Route::DstackAdmission { .. }) {
            hosts.extend(["api.cloudflare.com", "api.github.com", "github.com"].map(str::to_owned));
        }
        if sheets {
            hosts.push(crate::sheets::HOST.into());
        }
        if google_health {
            hosts.push(crate::google_health::HOST.into());
        }
        if analytics {
            hosts.push(crate::ga4::HOST.into());
        }
        if vercel {
            hosts.push(crate::vercel::HOST.into());
        }
        if github {
            hosts.push(crate::github::HOST.into());
        }
        if let Some(host) = sentry_or_mcp_host {
            hosts.push(host.into());
        }
        if wandb {
            hosts.push(crate::wandb::HOST.into());
        }
        if gmail {
            hosts.push(crate::gmail::HOST.into());
        }
        if gmail_obsidian {
            hosts.push(crate::gmail_obsidian::HOST.into());
        }
        if openrouter {
            hosts.push(crate::openrouter::HOST.into());
        }
        if tubescribe_apify {
            hosts.push(crate::tubescribe_apify::HOST.into());
        }
        if neon_audit {
            hosts.push(policy.route.authority());
        }
        if cloudflare_relay {
            hosts.push(crate::cloudflare_relay::HOST.into());
        }
        if hub {
            hosts.push(crate::hub::HOST.into());
        }
        if hub_lfs {
            hosts.push(crate::hub_lfs::BLOB_HOST.into());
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
