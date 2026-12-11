use anyhow::{Result, ensure};
use serde::Deserialize;
use std::net::SocketAddrV4;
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
    pub source: Reference,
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
    HttpsRead {
        host: String,
        path: String,
    },
    GoogleSheetsRead {
        spreadsheet_id: String,
        service_account: String,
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
    pub fn validate(&self) -> Result<()> {
        ensure!(self.proxy.ip().is_loopback() && self.proxy.port() >= 1024);
        ensure!(
            word(&self.bundle)
                && word(&self.service)
                && word(&self.source.environment)
                && word(&self.source.key)
        );
        ensure!(
            self.source.folder == "/"
                || self
                    .source
                    .folder
                    .strip_prefix('/')
                    .is_some_and(|p| p.split('/').all(word))
        );
        ensure!((60..=28800).contains(&self.max_seconds));
        match &self.route {
            Route::DstackStatus { endpoint, project }
            | Route::DstackAdmission { endpoint, project } => {
                ensure!(
                    endpoint.ip().is_loopback()
                        && endpoint.port() >= 1024
                        && endpoint != &self.proxy
                );
                ensure!(
                    word(project)
                        && self.max_seconds
                            <= if matches!(self.route, Route::DstackAdmission { .. }) {
                                2700
                            } else {
                                300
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
            Route::GoogleSheetsRead {
                spreadsheet_id,
                service_account,
                placeholder,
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
            }
        }
        Ok(())
    }
}
impl Route {
    pub fn authority(&self) -> String {
        match self {
            Self::DstackStatus { endpoint, .. } | Self::DstackAdmission { endpoint, .. } => {
                endpoint.to_string()
            }
            Self::HttpsRead { host, .. } => host.clone(),
            Self::GoogleSheetsRead { .. } => crate::sheets::HOST.into(),
        }
    }
    pub fn path(&self) -> String {
        match self {
            Self::DstackAdmission { project, .. } => format!("/api/project/{project}/"),
            Self::DstackStatus { project, .. } => format!("/api/project/{project}/runs/get"),
            Self::HttpsRead { path, .. } => path.clone(),
            Self::GoogleSheetsRead { spreadsheet_id, .. } => {
                format!("/v4/spreadsheets/{spreadsheet_id}")
            }
        }
    }
    pub fn methods(&self) -> &'static [&'static str] {
        match self {
            Self::DstackStatus { .. } | Self::DstackAdmission { .. } => &["POST"],
            Self::HttpsRead { .. } => &["GET", "HEAD"],
            Self::GoogleSheetsRead { .. } => &["GET"],
        }
    }
    pub fn url(&self) -> String {
        let scheme = match self {
            Self::DstackStatus { .. } | Self::DstackAdmission { .. } => "http",
            Self::HttpsRead { .. } | Self::GoogleSheetsRead { .. } => "https",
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
            Self::DstackAdmission { .. } => anyhow::bail!("requires registered scheduling"),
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
