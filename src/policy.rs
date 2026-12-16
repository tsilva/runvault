use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{net::SocketAddrV4, path::PathBuf};
use uuid::Uuid;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub project: Uuid,
    pub bundle: String,
    pub bundle_id: Uuid,
    pub service_id: Uuid,
    pub service: String,
    pub issuer_uid: u32,
    pub proxy: SocketAddrV4,
    pub max_seconds: u64,
    pub source: Option<Reference>,
    pub route: Route,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub project: Uuid,
    pub environment: String,
    pub folder: String,
    pub key: String,
}

#[derive(Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Route {
    DstackStatus {
        endpoint: SocketAddrV4,
        project: String,
    },
    DstackAdmission {
        endpoint: SocketAddrV4,
        project: String,
    },
    DstackFollow {
        endpoint: SocketAddrV4,
        project: String,
    },
    GradlabCatalog {
        account_id: String,
        bucket: crate::r2::Bucket,
    },
    R2Publisher {
        buckets: Vec<crate::r2_publisher::Scope>,
    },
    ScummwebPublisher {
        publisher: crate::scummweb::Kind,
        socket: PathBuf,
        placeholder: String,
        credential_sha256: String,
    },
    #[serde(rename = "youtube-replay")]
    YouTubeReplay {
        channel: String,
        client_id: String,
        endpoint: SocketAddrV4,
        socket: PathBuf,
        placeholder: String,
    },
    GradlabHub {
        owner: String,
        placeholder: String,
        #[serde(default)]
        publication: Option<crate::hub_lfs::Publication>,
    },
    HuggingFaceIdentity {
        owner: String,
        placeholder: String,
    },
    HuggingFaceRead {
        #[serde(default)]
        pinned_downloads: bool,
        owner: String,
        token_name: String,
        placeholder: String,
    },
    HuggingFaceWrite {
        owner: String,
        token_name: String,
        placeholder: String,
    },
    HuggingFacePublisher {
        endpoint: SocketAddrV4,
        socket: PathBuf,
        owner: String,
        placeholder: String,
        replace_dataset_shards: bool,
        #[serde(default)]
        benchmark_dataset: Option<String>,
    },
    HttpsRead {
        host: String,
        path: String,
    },
    Tinker,
    LocalDatabase {
        endpoint: SocketAddrV4,
        placeholder: String,
        #[serde(default)]
        clerk: Option<crate::local_clerk::Scope>,
        #[serde(default, alias = "paperclean_storage")]
        storage: Option<crate::local_storage::Scope>,
        #[serde(default)]
        reshoot_agentbridge: Option<crate::agentbridge::Reshoot>,
    },
    CloudflareRelay {
        account: String,
        worker: String,
        placeholder: String,
        deploy: bool,
    },
    GoogleSheetsRead {
        spreadsheet_id: String,
        service_account: String,
        placeholder: String,
    },
    PriceSheets {
        spreadsheet_id: String,
        service_account: String,
        placeholder: String,
        write: bool,
    },
    WatchlistSheets {
        spreadsheet_id: String,
        service_account: String,
        placeholder: String,
        write: bool,
    },
    GoogleHealthRead {
        profile: String,
        client_id: String,
        health_user_id: String,
        placeholder: String,
    },
    #[serde(rename = "github-inventory")]
    GitHubInventory {
        app_id: u64,
        installation_id: u64,
        owner: String,
        public_key_sha256: String,
        permissions: std::collections::BTreeMap<String, String>,
        placeholder: String,
        queries: Vec<crate::github::Query>,
    },
    #[serde(rename = "github-public-repos")]
    GitHubPublicRepos {
        owner: String,
    },
    VercelInventory {
        user_id: String,
        username: String,
        production_team_id: String,
        placeholder: String,
        max_token_lifetime_seconds: i64,
    },
    GoogleAnalyticsRead {
        property_ids: Vec<String>,
        service_account: String,
        realtime: bool,
        placeholder: String,
    },
    WaxonMcp {
        placeholder: String,
    },
    SentryMcp {
        placeholder: String,
    },
    SentryIssuesRead {
        organization: String,
        project_slug: String,
        placeholder: String,
    },
    ScummbenchWandb {
        placeholder: String,
        projects: Vec<String>,
    },
    WandbApi {
        placeholder: String,
    },
    GmailRead {
        account: String,
        client_id: String,
        client_key: String,
        messages: bool,
        max_token_lifetime_seconds: u64,
        placeholder: String,
    },
    GmailObsidianWebhook {
        deployment_path_sha256: String,
        placeholder: String,
    },
    OpenRouterJson {
        placeholder: String,
        chat: bool,
        #[serde(default)]
        agentbridge: bool,
        #[serde(default)]
        waldofinder: bool,
    },
    #[serde(rename = "tubescribe-openrouter")]
    TubeScribeOpenRouter {
        placeholder: String,
    },
    #[serde(rename = "tubescribe-apify")]
    TubeScribeApify {
        placeholder: String,
    },
    NeonMigrationAudit {
        host: String,
        database: String,
        auditor: String,
        placeholder: String,
        query_sha256: String,
    },
    #[serde(rename = "agentbridge-local")]
    AgentBridgeLocal {
        port: u16,
        placeholder: Option<String>,
        #[serde(default)]
        keyless: bool,
        operations: Vec<crate::agentbridge::Operation>,
        storage: Option<crate::aipit_storage::Scope>,
    },
    ParsefoodReporting {
        endpoint: SocketAddrV4,
        relay_socket: PathBuf,
        placeholder: String,
    },
}

pub fn word(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub fn duration(s: &str) -> Result<u64> {
    let (value, factor) = if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600)
    } else {
        anyhow::bail!("unit")
    };
    ensure!(
        value.len() <= 3 && !value.starts_with('0') && value.bytes().all(|x| x.is_ascii_digit())
    );
    let n = value.parse::<u64>()? * factor;
    ensure!((60..=28800).contains(&n));
    Ok(n)
}
impl Policy {
    pub(crate) fn reference(&self) -> Result<&Reference> {
        self.source
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing Infisical source"))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.proxy.ip().is_loopback() && self.proxy.port() >= 1024);
        ensure!(word(&self.bundle) && word(&self.service));
        ensure!(
            self.source.is_none()
                == matches!(
                    self.route,
                    Route::GoogleAnalyticsRead { .. } | Route::VercelInventory { .. }
                        | Route::GitHubPublicRepos { .. }
                        | Route::AgentBridgeLocal { .. }
                )
        );
        if let Some(source) = &self.source {
            ensure!(word(&source.environment) && word(&source.key));
            ensure!(
                source.folder == "/"
                    || source
                        .folder
                        .strip_prefix('/')
                        .is_some_and(|p| p.split('/').all(word))
            );
        }
        ensure!((60..=28800).contains(&self.max_seconds));
        match &self.route {
            Route::Tinker => {
                let source = self.reference()?;
                ensure!(source.environment == "prod" && source.folder == "/" &&
                    source.key == "TINKER_API_KEY" && self.max_seconds <= 600);
            }
            Route::LocalDatabase { endpoint, placeholder, clerk, storage, reshoot_agentbridge } => {
                let source = self.reference()?;
                ensure!(
                    *endpoint.ip() == std::net::Ipv4Addr::LOCALHOST
                        && endpoint.port() >= 1024
                        && endpoint.port() != self.proxy.port()
                        && word(placeholder)
                        && placeholder.ends_with("_placeholder")
                        && self.max_seconds <= 1800
                        && source.environment == "dev"
                        && source.folder == "/agents/database"
                        && source.key == "LOCAL_POSTGRES_DSN"
                );
                if let Some(clerk) = clerk {
                    clerk.validate(source, [endpoint.port(), self.proxy.port()])?;
                }
                if let Some(storage) = storage {
                    storage.validate(source, [endpoint.port(), self.proxy.port()])?;
                }
                if let Some(agentbridge) = reshoot_agentbridge {
                    let mut reserved = vec![endpoint.port(), self.proxy.port()];
                    if let Some(storage) = storage {
                        reserved.push(storage.port());
                    }
                    if let Some(clerk) = clerk {
                        reserved.push(clerk.port());
                    }
                    agentbridge.validate(&reserved)?;
                }
            }
            Route::AgentBridgeLocal { port, placeholder, keyless, operations, storage } => {
                ensure!(*port >= 1024 && *port != self.proxy.port());
                ensure!(self.max_seconds <= 1800);
                ensure!(match (placeholder, keyless) {
                    (Some(value), false) => word(value) && value.ends_with("_placeholder"),
                    (None, true) => true,
                    _ => false,
                });
                crate::agentbridge::validate(operations)?;
                if *keyless {
                    ensure!(storage.is_none() && operations.iter().all(crate::agentbridge::Operation::is_keyless));
                }
                if let Some(storage) = storage {
                    storage.validate(*port, self.proxy.port())?;
                }
            }
            Route::YouTubeReplay { channel, client_id, endpoint, socket, placeholder } => {
                ensure!(
                    channel.len() == 24 && channel.starts_with("UC") && word(channel)
                        && client_id.strip_suffix(".apps.googleusercontent.com").is_some_and(word)
                        && endpoint.ip().is_loopback() && endpoint.port() >= 1024
                        && endpoint != &self.proxy
                        && socket.is_absolute()
                        && socket.extension().is_some_and(|ext| ext == "sock")
                        && word(placeholder) && placeholder.ends_with("_placeholder")
                        && self.reference()?.key == "GRADLAB_YOUTUBE_TOKEN_JSON"
                        && self.max_seconds <= 1800
                );
            }
            Route::R2Publisher { buckets } => {
                ensure!(self.max_seconds <= 1800);
                crate::r2_publisher::validate(self, buckets)?;
            }
            Route::ScummwebPublisher { publisher, socket, placeholder, credential_sha256 } => {
                crate::scummweb::validate(self, *publisher, socket, placeholder, credential_sha256)?;
            }
            Route::DstackStatus { endpoint, project }
            | Route::DstackAdmission { endpoint, project }
            | Route::DstackFollow { endpoint, project } => {
                ensure!(
                    endpoint.ip().is_loopback()
                        && endpoint.port() >= 1024
                        && endpoint != &self.proxy
                );
                ensure!(
                    word(project)
                        && self.max_seconds
                            <= match self.route {
                                Route::DstackAdmission { .. } => 2700,
                                Route::DstackFollow { .. } => 28800,
                                _ => 300,
                            }
                );
            }
            Route::HttpsRead { host, path } => {
                ensure!(
                    host.len() < 254
                        && host.contains('.')
                        && host.split('.').all(|s| word(s) && !s.contains('_'))
                );
                ensure!(
                    host.parse::<std::net::IpAddr>().is_err()
                        && host != "app.infisical.com"
                        && host == &host.to_ascii_lowercase()
                );
                ensure!(
                    path.strip_prefix('/')
                        .is_some_and(|s| s.split('/').all(word))
                );
            }
            Route::CloudflareRelay { account, worker, placeholder, deploy } => {
                ensure!(crate::r2::account(account) && word(worker) && word(placeholder)
                    && placeholder.ends_with("_placeholder") && self.reference()?.key == "CLOUDFLARE_API_TOKEN"
                    && self.max_seconds <= if *deploy { 1800 } else { 600 });
            }
            Route::GradlabCatalog { account_id, bucket } => {
                ensure!(crate::r2::account(account_id)
                    && bucket.name == "control-private"
                    && self.reference()?.key == "GRADLAB_CONTROL_R2_ACCESS_KEY_ID"
                    && self.max_seconds <= 2700);
            }
            Route::GradlabHub { owner, placeholder, .. }
            | Route::HuggingFaceIdentity { owner, placeholder } => {
                ensure!(word(owner) && word(placeholder) && placeholder.ends_with("_placeholder")
                    && self.reference()?.key == "HF_TOKEN" && self.max_seconds <= 1800);
            }
            Route::HuggingFaceRead { owner, token_name, placeholder, .. }
            | Route::HuggingFaceWrite { owner, token_name, placeholder } => {
                ensure!(word(owner) && word(token_name) && word(placeholder)
                    && placeholder.ends_with("_placeholder") && self.reference()?.key == "HF_TOKEN");
            }
            Route::HuggingFacePublisher { endpoint, socket, owner, placeholder, replace_dataset_shards, benchmark_dataset } => {
                ensure!(
                    *endpoint.ip() == std::net::Ipv4Addr::LOCALHOST
                        && endpoint.port() >= 1024 && endpoint != &self.proxy
                        && socket.is_absolute() && socket.extension().is_some_and(|ext| ext == "sock")
                        && word(owner) && word(placeholder) && placeholder.ends_with("_placeholder")
                        && self.reference()?.key == "HF_TOKEN" && self.max_seconds <= 1800
                );
                if let Some(dataset) = benchmark_dataset {
                    ensure!(!replace_dataset_shards && crate::hub_publisher::repository(dataset));
                }
            }
            Route::GoogleSheetsRead {
                spreadsheet_id,
                service_account,
                placeholder,
            }
            | Route::PriceSheets {
                spreadsheet_id,
                service_account,
                placeholder,
                ..
            }
            | Route::WatchlistSheets {
                spreadsheet_id,
                service_account,
                placeholder,
                ..
            } => {
                let (account, project) = service_account
                    .split_once('@')
                    .and_then(|(account, domain)| {
                        domain
                            .strip_suffix(".iam.gserviceaccount.com")
                            .map(|project| (account, project))
                    })
                    .ok_or_else(|| anyhow::anyhow!("invalid Google service account"))?;
                ensure!(word(account) && word(project) && !service_account.contains('_'));
                ensure!(
                    word(spreadsheet_id)
                        && word(placeholder)
                        && placeholder.ends_with("_placeholder")
                );
                ensure!(self.max_seconds <= 1800);
                if matches!(self.route, Route::PriceSheets { .. } | Route::WatchlistSheets { .. }) {
                    ensure!(self.max_seconds <= 600);
                    ensure!(self.reference()?.key == "GOOGLE_SHEETS_CREDENTIALS_JSON");
                }
            }
            Route::GoogleHealthRead { profile, client_id, health_user_id, placeholder } => {
                ensure!(word(profile) && profile.len() <= 64);
                ensure!(client_id.strip_suffix(".apps.googleusercontent.com").is_some_and(word));
                ensure!((1..=32).contains(&health_user_id.len()) && health_user_id.bytes().all(|b| b.is_ascii_digit()));
                let source = self.reference()?;
                let expected_key = format!("HEALTHPILOT_GOOGLE_HEALTH_{}_AUTH_JSON", profile.replace('-', "_").to_ascii_uppercase());
                ensure!(source.environment == "prod" && source.folder == "/" && source.key == expected_key);
                ensure!(placeholder == crate::google_health::PLACEHOLDER && self.max_seconds <= 900);
            }
            Route::GitHubPublicRepos { owner } => {
                ensure!(crate::github::owner_name(owner) && self.max_seconds <= 600);
            }
            Route::GitHubInventory {
                app_id,
                installation_id,
                owner,
                public_key_sha256,
                permissions,
                placeholder,
                queries,
            } => {
                ensure!(*app_id > 0 && *installation_id > 0 && crate::github::owner_name(owner));
                ensure!(
                    crate::github::digest_format(public_key_sha256)
                        && self.reference()?.key == "GITHUB_APP_PRIVATE_KEY"
                );
                ensure!(
                    word(placeholder)
                        && placeholder.ends_with("_placeholder")
                        && self.max_seconds <= 1800
                );
                crate::github::verify_policy(permissions, queries)?;
            }
            Route::VercelInventory {
                user_id,
                username,
                production_team_id,
                placeholder,
                max_token_lifetime_seconds,
            } => {
                ensure!(
                    word(user_id)
                        && word(username)
                        && word(production_team_id)
                        && production_team_id.starts_with("team_")
                );
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!(
                    self.max_seconds <= 1800 && (600..=28800).contains(max_token_lifetime_seconds)
                );
            }
            Route::GoogleAnalyticsRead {
                property_ids,
                service_account,
                placeholder,
                ..
            } => {
                let (account, domain) = service_account
                    .split_once('@')
                    .ok_or_else(|| anyhow::anyhow!("invalid Google service account"))?;
                let project = domain
                    .strip_suffix(".iam.gserviceaccount.com")
                    .ok_or_else(|| anyhow::anyhow!("invalid Google service account"))?;
                ensure!(word(account) && word(project) && !service_account.contains('_'));
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!((1..=64).contains(&property_ids.len()) && self.max_seconds <= 600);
                let mut unique = std::collections::HashSet::new();
                ensure!(property_ids.iter().all(|id| {
                    id.len() == 9 && id.bytes().all(|b| b.is_ascii_digit()) && unique.insert(id)
                }));
            }
            Route::WaxonMcp { placeholder } => {
                let source = self.reference()?;
                ensure!(
                    word(placeholder)
                        && placeholder.starts_with("waxon_mcp_")
                        && placeholder.ends_with("_placeholder")
                        && self.max_seconds <= 3600
                );
                ensure!(
                    source.key == "WAXON_MCP_TOKEN"
                        && source.folder == "/agents/mcp"
                        && source.environment == "dev"
                );
            }
            Route::SentryMcp { placeholder } => {
                ensure!(word(placeholder) && self.max_seconds <= 1800);
            }
            Route::SentryIssuesRead { organization, project_slug, placeholder } => {
                ensure!(crate::sentry::slug(organization) && crate::sentry::slug(project_slug));
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!(matches!(self.reference()?.key.as_str(), "SENTRY_AUTH_TOKEN" | "SENTRY_READ_TOKEN")
                    && self.max_seconds <= 600);
            }
            Route::ScummbenchWandb {
                placeholder,
                projects,
            } => {
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!(self.reference()?.key == "WANDB_API_KEY" && self.max_seconds <= 1800);
                ensure!(!projects.is_empty() && projects.len() <= 32);
                let mut unique = std::collections::HashSet::new();
                ensure!(projects.iter().all(|project| {
                    project.strip_prefix("scummbench-").is_some_and(word)
                        && unique.insert(project)
                }));
            }
            Route::WandbApi { placeholder } => {
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder")
                    && self.reference()?.key == "WANDB_API_KEY");
            }
            Route::GmailRead {
                account,
                client_id,
                client_key,
                max_token_lifetime_seconds,
                placeholder,
                ..
            } => {
                ensure!(crate::gmail::valid_account(account));
                ensure!(client_id.strip_suffix(".apps.googleusercontent.com").is_some_and(word));
                ensure!(word(client_key) && client_key != &self.reference()?.key);
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!((600..=3600).contains(max_token_lifetime_seconds));
                ensure!(self.max_seconds <= 1800);
            }
            Route::OpenRouterJson {
                placeholder,
                chat,
                agentbridge,
                waldofinder,
            } => {
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                let source = self.reference()?;
                ensure!(source.key == "OPENROUTER_API_KEY");
                ensure!(!agentbridge || *chat);
                if *waldofinder {
                    ensure!(*chat && !agentbridge && self.max_seconds <= 1800);
                    ensure!(placeholder == "waldofinder_openrouter_placeholder");
                    ensure!(source.environment == "dev" && source.folder == "/openrouter");
                }
            }
            Route::TubeScribeOpenRouter { placeholder } => {
                let source = self.reference()?;
                ensure!(placeholder == "tubescribe_openrouter_proxy_placeholder" && self.max_seconds <= 900);
                ensure!(
                    source.project == uuid::uuid!("1f9874ad-12bc-44a6-b0aa-59027a494b70")
                        && source.key == "OPENROUTER_API_KEY"
                        && source.environment == "prod"
                        && source.folder == "/openrouter"
                );
            }
            Route::TubeScribeApify { placeholder } => {
                let source = self.reference()?;
                ensure!(placeholder == "tubescribe_apify_proxy_placeholder" && self.max_seconds <= 900);
                ensure!(
                    source.project == uuid::uuid!("1f9874ad-12bc-44a6-b0aa-59027a494b70")
                        && source.key == "APIFY_TOKEN"
                        && source.environment == "prod"
                        && source.folder == "/apify"
                );
            }
            Route::NeonMigrationAudit { host, database, auditor, placeholder, query_sha256 } => {
                crate::neon_audit::validate(host, database, auditor, query_sha256)?;
                let source = self.reference()?;
                let dedicated_source = match source.key.as_str() {
                    "NEON_MIGRATION_AUDIT_DSN" => true,
                    "DATABASE_URL" => source.folder == "/agents/migration-audit",
                    _ => false,
                };
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder")
                    && dedicated_source && source.environment == "prod" && self.max_seconds <= 600);
            }
            Route::GmailObsidianWebhook { deployment_path_sha256, placeholder } => {
                ensure!(crate::gmail_obsidian::hex(deployment_path_sha256, 64)
                    && word(placeholder) && placeholder.ends_with("_placeholder")
                    && self.reference()?.key == "WEBHOOK_PROXY_TOKEN" && self.max_seconds <= 900);
            }
            Route::ParsefoodReporting {
                endpoint,
                relay_socket,
                placeholder,
            } => {
                ensure!(
                    endpoint.ip().is_loopback()
                        && endpoint.port() >= 1024
                        && endpoint != &self.proxy
                );
                ensure!(relay_socket.is_absolute() && relay_socket.file_name().is_some());
                ensure!(word(placeholder) && placeholder.ends_with("_placeholder"));
                ensure!(self.reference()?.key == "DATABASE_URL" && self.max_seconds <= 600);
            }
        }
        if let Route::GradlabHub { owner, publication: Some(plan), .. } = &self.route {
            plan.validate(owner)?;
        }
        Ok(())
    }
}
impl Route {
    pub fn authority(&self) -> String {
        match self {
            Self::DstackStatus { endpoint, .. }
            | Self::DstackAdmission { endpoint, .. }
            | Self::DstackFollow { endpoint, .. }
            | Self::YouTubeReplay { endpoint, .. }
            | Self::HuggingFacePublisher { endpoint, .. }
            | Self::LocalDatabase { endpoint, .. }
            | Self::ParsefoodReporting { endpoint, .. } => endpoint.to_string(),
            Self::HttpsRead { host, .. } => host.clone(),
            Self::Tinker => crate::tinker::HOST.into(),
            Self::NeonMigrationAudit { host, .. } => host.clone(),
            Self::CloudflareRelay { .. } => crate::cloudflare_relay::HOST.into(),
            Self::GradlabCatalog { .. } => crate::catalog::AUTHORITY.into(),
            Self::R2Publisher { buckets } => buckets[0].endpoint.to_string(),
            Self::ScummwebPublisher { publisher, .. } => publisher.authority().into(),
            Self::GradlabHub { .. } | Self::HuggingFaceIdentity { .. } | Self::HuggingFaceRead { .. }
            | Self::HuggingFaceWrite { .. } => crate::hub::HOST.into(),
            Self::GoogleSheetsRead { .. } | Self::PriceSheets { .. } | Self::WatchlistSheets { .. } => {
                crate::sheets::HOST.into()
            }
            Self::GoogleAnalyticsRead { .. } => crate::ga4::HOST.into(),
            Self::GoogleHealthRead { .. } => crate::google_health::HOST.into(),
            Self::VercelInventory { .. } => crate::vercel::HOST.into(),
            Self::GitHubInventory { .. } | Self::GitHubPublicRepos { .. } => crate::github::HOST.into(),
            Self::WaxonMcp { .. } => crate::mcp::WAXON_HOST.into(),
            Self::SentryMcp { .. } => crate::sentry::HOST.into(),
            Self::SentryIssuesRead { .. } => crate::sentry::REST_HOST.into(),
            Self::ScummbenchWandb { .. } | Self::WandbApi { .. } => crate::wandb::HOST.into(),
            Self::GmailRead { .. } => crate::gmail::HOST.into(),
            Self::GmailObsidianWebhook { .. } => crate::gmail_obsidian::HOST.into(),
            Self::OpenRouterJson { .. } | Self::TubeScribeOpenRouter { .. } => crate::openrouter::HOST.into(),
            Self::TubeScribeApify { .. } => crate::tubescribe_apify::HOST.into(),
            Self::AgentBridgeLocal { port, operations, .. } => operations[0].authority(*port),
        }
    }
    pub fn path(&self) -> String {
        match self {
            Self::DstackAdmission { project, .. } => format!("/api/project/{project}/"),
            Self::DstackFollow { .. } => "/api/runs/list".into(),
            Self::DstackStatus { project, .. } => format!("/api/project/{project}/runs/get"),
            Self::HttpsRead { path, .. } => path.clone(),
            Self::Tinker => crate::tinker::CAPABILITIES.into(),
            Self::LocalDatabase { .. } => crate::local_database::PATHS[0].into(),
            Self::NeonMigrationAudit { .. } => crate::neon_audit::PATH.into(),
            Self::CloudflareRelay { .. } => crate::cloudflare_relay::VERIFY.into(),
            Self::GradlabCatalog { .. } => "/control-private/".into(),
            Self::R2Publisher { buckets } => format!("/{}", buckets[0].bucket),
            Self::ScummwebPublisher { publisher, .. } => publisher.paths()[0].into(),
            Self::YouTubeReplay { .. } => crate::youtube::CHANNEL.into(),
            Self::GradlabHub { .. } => "/api/".into(),
            Self::HuggingFaceRead { .. } | Self::HuggingFaceWrite { .. } => "/".into(),
            Self::HuggingFaceIdentity { .. } | Self::HuggingFacePublisher { .. } => {
                crate::hub::IDENTITY.into()
            }
            Self::GoogleSheetsRead { spreadsheet_id, .. }
            | Self::PriceSheets { spreadsheet_id, .. }
            | Self::WatchlistSheets { spreadsheet_id, .. } => {
                format!("/v4/spreadsheets/{spreadsheet_id}")
            }
            Self::ParsefoodReporting { .. } => "/v1/reporting/".into(),
            Self::GoogleAnalyticsRead { .. } => "/v1beta/properties/".into(),
            Self::GoogleHealthRead { .. } => crate::google_health::IDENTITY.into(),
            Self::VercelInventory { .. } => "/v2/user".into(),
            Self::GitHubInventory { .. } => "/graphql".into(),
            Self::GitHubPublicRepos { owner } => format!("/users/{owner}/repos"),
            Self::WaxonMcp { .. } => crate::mcp::WAXON_PATH.into(),
            Self::SentryMcp { .. } => crate::sentry::PATH.into(),
            Self::SentryIssuesRead { organization, project_slug, .. } => {
                crate::sentry::project_path(organization, project_slug)
            }
            Self::ScummbenchWandb { .. } => "/graphql".into(),
            Self::WandbApi { .. } => "/".into(),
            Self::GmailRead { .. } => crate::gmail::PROFILE.into(),
            Self::GmailObsidianWebhook { .. } => "/macros/s/".into(),
            Self::OpenRouterJson { .. } | Self::TubeScribeOpenRouter { .. } => crate::openrouter::KEY.into(),
            Self::TubeScribeApify { .. } => crate::tubescribe_apify::PATHS[0].into(),
            Self::AgentBridgeLocal { operations, .. } => operations[0].path.clone(),
        }
    }
    pub fn methods(&self) -> &'static [&'static str] {
        match self {
            Self::GradlabHub { publication: Some(plan), .. }
                if plan.can_move_collection_item() => &["GET", "POST", "PATCH"],
            Self::GitHubInventory { .. } | Self::GradlabHub { .. } | Self::Tinker => &["GET", "POST"],
            Self::OpenRouterJson { chat: true, .. } | Self::TubeScribeOpenRouter { .. }
            | Self::TubeScribeApify { .. } => &["GET", "POST"],
            Self::OpenRouterJson { chat: false, .. } => &["GET"],
            Self::CloudflareRelay { deploy: false, .. } => &["GET"],
            Self::CloudflareRelay { deploy: true, .. } => &["GET", "PUT", "POST"],
            Self::AgentBridgeLocal { operations, .. } => crate::agentbridge::methods(operations),
            Self::WandbApi { .. } => crate::wandb::API_METHODS,
            Self::DstackStatus { .. }
            | Self::DstackAdmission { .. }
            | Self::DstackFollow { .. }
            | Self::GoogleAnalyticsRead { .. }
            | Self::ScummbenchWandb { .. }
            | Self::LocalDatabase { .. }
            | Self::NeonMigrationAudit { .. }
            | Self::ScummwebPublisher { .. }
            | Self::GmailObsidianWebhook { .. }
            | Self::WaxonMcp { .. }
            | Self::SentryMcp { .. } => &["POST"],
            Self::HttpsRead { .. } | Self::GradlabCatalog { .. } | Self::HuggingFaceRead { .. } => &["GET", "HEAD"],
            Self::HuggingFaceWrite { .. } => &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            Self::R2Publisher { .. } => &["GET", "HEAD", "PUT", "POST", "DELETE"],
            Self::YouTubeReplay { .. } | Self::HuggingFacePublisher { .. } => &["GET", "POST", "PUT"],
            Self::PriceSheets { write: true, .. } | Self::WatchlistSheets { write: true, .. } => {
                &["GET", "POST"]
            }
            Self::GoogleHealthRead { .. } => &["GET", "POST"],
            Self::PriceSheets { write: false, .. } | Self::WatchlistSheets { write: false, .. } => {
                &["GET"]
            }
            Self::GoogleSheetsRead { .. }
            | Self::VercelInventory { .. }
            | Self::GmailRead { .. }
            | Self::HuggingFaceIdentity { .. }
            | Self::SentryIssuesRead { .. }
            | Self::GitHubPublicRepos { .. } => &["GET"],
            Self::ParsefoodReporting { .. } => &["GET", "POST"],
        }
    }
    pub fn url(&self) -> String {
        let scheme = match self {
            Self::DstackStatus { .. }
            | Self::DstackAdmission { .. }
            | Self::DstackFollow { .. }
            | Self::GradlabCatalog { .. }
            | Self::R2Publisher { .. }
            | Self::ScummwebPublisher { .. }
            | Self::AgentBridgeLocal { .. }
            | Self::YouTubeReplay { .. }
            | Self::HuggingFacePublisher { .. }
            | Self::LocalDatabase { .. }
            | Self::ParsefoodReporting { .. } => "http",
            Self::HttpsRead { .. }
            | Self::Tinker
            | Self::NeonMigrationAudit { .. }
            | Self::CloudflareRelay { .. }
            | Self::GoogleSheetsRead { .. }
            | Self::PriceSheets { .. }
            | Self::WatchlistSheets { .. }
            | Self::GoogleAnalyticsRead { .. }
            | Self::GoogleHealthRead { .. }
            | Self::VercelInventory { .. }
            | Self::GitHubInventory { .. }
            | Self::GitHubPublicRepos { .. }
            | Self::GradlabHub { .. }
            | Self::HuggingFaceIdentity { .. }
            | Self::HuggingFaceRead { .. }
            | Self::HuggingFaceWrite { .. }
            | Self::ScummbenchWandb { .. }
            | Self::WandbApi { .. }
            | Self::GmailRead { .. }
            | Self::GmailObsidianWebhook { .. }
            | Self::OpenRouterJson { .. }
            | Self::TubeScribeOpenRouter { .. }
            | Self::TubeScribeApify { .. }
            | Self::WaxonMcp { .. }
            | Self::SentryMcp { .. }
            | Self::SentryIssuesRead { .. } => "https",
        };
        format!("{scheme}://{}{}", self.authority(), self.path())
    }
    pub fn allocation(&self, body: &[u8]) -> Result<Option<String>> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            run_name: String,
        }
        match self {
            Self::DstackAdmission { .. }
            | Self::DstackFollow { .. }
            | Self::GradlabCatalog { .. }
            | Self::R2Publisher { .. }
            | Self::ScummwebPublisher { .. }
            | Self::AgentBridgeLocal { .. }
            | Self::YouTubeReplay { .. }
            | Self::GradlabHub { .. }
            | Self::HuggingFaceIdentity { .. }
            | Self::HuggingFaceRead { .. }
            | Self::HuggingFaceWrite { .. }
            | Self::HuggingFacePublisher { .. }
            | Self::CloudflareRelay { .. }
            | Self::Tinker
            | Self::ParsefoodReporting { .. }
            | Self::GoogleAnalyticsRead { .. }
            | Self::GoogleHealthRead { .. }
            | Self::PriceSheets { .. }
            | Self::WatchlistSheets { .. }
            | Self::VercelInventory { .. }
            | Self::GitHubInventory { .. }
            | Self::GitHubPublicRepos { .. }
            | Self::ScummbenchWandb { .. }
            | Self::WandbApi { .. }
            | Self::GmailRead { .. }
            | Self::GmailObsidianWebhook { .. }
            | Self::OpenRouterJson { .. }
            | Self::TubeScribeOpenRouter { .. }
            | Self::TubeScribeApify { .. }
            | Self::NeonMigrationAudit { .. }
            | Self::LocalDatabase { .. }
            | Self::WaxonMcp { .. }
            | Self::SentryMcp { .. }
            | Self::SentryIssuesRead { .. } => {
                anyhow::bail!("requires route-specific handling")
            }
            Self::DstackStatus { .. } => {
                let q: Query = serde_json::from_slice(body)?;
                ensure!(q.run_name.strip_prefix("gradlab-").is_some_and(|v| {
                    v.len() == 32
                        && v.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }));
                Ok(Some(q.run_name))
            }
            Self::HttpsRead { .. } | Self::GoogleSheetsRead { .. } => {
                ensure!(body.is_empty());
                Ok(None)
            }
        }
    }
}
