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
    HttpsRead {
        host: String,
        path: String,
    },
    #[serde(rename = "tubescribe-openrouter")]
    TubeScribeOpenRouter {
        placeholder: String,
    },
    #[serde(rename = "tubescribe-apify")]
    TubeScribeApify {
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
            Route::DstackStatus { endpoint, project } => {
                ensure!(
                    endpoint.ip().is_loopback()
                        && endpoint.port() >= 1024
                        && endpoint != &self.proxy
                );
                ensure!(word(project) && self.max_seconds <= 300);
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
            Route::TubeScribeOpenRouter { placeholder } => {
                self.tubescribe_source(
                    "/openrouter",
                    "OPENROUTER_API_KEY",
                    placeholder,
                    "tubescribe_openrouter_proxy_placeholder",
                )?;
            }
            Route::TubeScribeApify { placeholder } => {
                self.tubescribe_source(
                    "/apify",
                    "APIFY_TOKEN",
                    placeholder,
                    "tubescribe_apify_proxy_placeholder",
                )?;
            }
        }
        Ok(())
    }

    fn tubescribe_source(
        &self,
        folder: &str,
        key: &str,
        placeholder: &str,
        expected: &str,
    ) -> Result<()> {
        ensure!(
            self.source.project == uuid::uuid!("1f9874ad-12bc-44a6-b0aa-59027a494b70")
                && self.source.environment == "prod"
                && self.source.folder == folder
                && self.source.key == key
                && placeholder == expected
                && self.max_seconds <= 900
        );
        Ok(())
    }
}
impl Route {
    pub fn authority(&self) -> String {
        match self {
            Self::DstackStatus { endpoint, .. } => endpoint.to_string(),
            Self::HttpsRead { host, .. } => host.clone(),
            Self::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::HOST.into(),
            Self::TubeScribeApify { .. } => crate::tubescribe_apify::HOST.into(),
        }
    }
    pub fn path(&self) -> String {
        match self {
            Self::DstackStatus { project, .. } => format!("/api/project/{project}/runs/get"),
            Self::HttpsRead { path, .. } => path.clone(),
            Self::TubeScribeOpenRouter { .. } => crate::tubescribe_openrouter::KEY.into(),
            Self::TubeScribeApify { .. } => crate::tubescribe_apify::PATHS[0].into(),
        }
    }
    pub fn methods(&self) -> &'static [&'static str] {
        match self {
            Self::DstackStatus { .. } => &["POST"],
            Self::HttpsRead { .. } => &["GET", "HEAD"],
            Self::TubeScribeOpenRouter { .. } | Self::TubeScribeApify { .. } => &["GET", "POST"],
        }
    }
    pub fn url(&self) -> String {
        let scheme = match self {
            Self::DstackStatus { .. } => "http",
            Self::HttpsRead { .. }
            | Self::TubeScribeOpenRouter { .. }
            | Self::TubeScribeApify { .. } => "https",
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
            Self::DstackStatus { .. } => {
                let q: Query = serde_json::from_slice(body)?;
                ensure!(q.run_name.strip_prefix("gradlab-").is_some_and(|v| {
                    v.len() == 32
                        && v.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }));
                Ok(Some(q.run_name))
            }
            Self::TubeScribeOpenRouter { .. } | Self::TubeScribeApify { .. } => {
                anyhow::bail!("requires provider-specific validation")
            }
            Self::HttpsRead { .. } => {
                ensure!(body.is_empty());
                Ok(None)
            }
        }
    }
}
