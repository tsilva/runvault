//! Development Clerk access through the existing loopback relay.
use crate::{
    policy::Reference,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::{SecretSource, limited},
};
use anyhow::{Context, Result, ensure};
use hyper::{Method, Uri, header};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const JWKS: &str = "/v1/jwks";
const HANDSHAKE: &str = "/v1/clients/handshake_payload";
const USER: &str = "/v1/users/";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Application {
    Waxon,
    Reshoot,
    PaperClean,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    app: Application,
    port: u16,
    pub(crate) source: Reference,
}

impl Scope {
    fn client_placeholder(&self) -> &'static str {
        match self.app {
            Application::Waxon => "sk_test_waxon_vault_public_placeholder",
            Application::Reshoot => "sk_test_reshoot_vault_public_placeholder",
            Application::PaperClean => "sk_test_paperclean_vault_public_placeholder",
        }
    }

    pub(crate) fn relay_header(&self) -> &'static str {
        match self.app {
            Application::Waxon => "waxon-clerk-key",
            Application::Reshoot => "reshoot-clerk-key",
            Application::PaperClean => "paperclean-clerk-key",
        }
    }

    pub(crate) fn validate(&self, database: &Reference, ports: [u16; 2]) -> Result<()> {
        let folder = match self.app {
            Application::Reshoot => "/agents/clerk",
            _ => "/",
        };
        ensure!(self.port >= 1024 && !ports.contains(&self.port));
        ensure!(
            self.source.project == database.project
                && self.source.environment == "dev"
                && self.source.folder == folder
                && self.source.key == "CLERK_SECRET_KEY"
        );
        Ok(())
    }

    pub(crate) fn authority(&self) -> String {
        format!("localhost:{}", self.port)
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn paths(&self) -> Vec<&'static str> {
        if matches!(self.app, Application::PaperClean) {
            vec![JWKS, HANDSHAKE]
        } else {
            vec![JWKS, USER, HANDSHAKE]
        }
    }

    fn allows(&self, uri: &Uri) -> bool {
        match (uri.path(), uri.query()) {
            (JWKS, None) => true,
            (HANDSHAKE, Some(query)) => query.strip_prefix("nonce=").is_some_and(|nonce| {
                (1..=2048).contains(&nonce.len())
                    && nonce.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                    })
            }),
            (path, None) if !matches!(self.app, Application::PaperClean) => {
                path.strip_prefix("/v1/users/user_").is_some_and(|id| {
                    !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            }
            _ => false,
        }
    }

    pub(crate) async fn forward(
        &self,
        broker: &Broker,
        req: Req,
        token: &str,
        lease: Uuid,
        source: &dyn SecretSource,
    ) -> Result<Reply> {
        let authority = self.authority();
        let uri = req.uri();
        ensure!(
            req.method() == Method::GET
                && uri.scheme_str() == Some("http")
                && uri
                    .authority()
                    .is_some_and(|host| host.as_str() == authority)
                && header_one(&req, header::HOST)? == authority
                && self.allows(uri)
        );
        ensure!(
            header_one(&req, header::AUTHORIZATION)?
                == format!("Bearer {}", self.client_placeholder())
        );
        for denied in [
            header::ORIGIN,
            header::COOKIE,
            header::TRANSFER_ENCODING,
            header::HeaderName::from_static(self.relay_header()),
        ] {
            ensure!(!req.headers().contains_key(denied));
        }
        let suffix = uri
            .path_and_query()
            .context("missing Clerk path")?
            .as_str()
            .to_owned();
        ensure!(crate::server::body(req).await?.is_empty());
        let Ok(key) = source.resolve().await else {
            eprintln!("event=source_failed provider=local_clerk");
            return Ok(deny(502));
        };
        ensure!(key.strip_prefix("sk_test_").is_some_and(|value| {
            (20..=256).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        }));
        ensure!(broker.auth(token)? == lease);
        let mut credential = header::HeaderValue::from_str(key.as_str())?;
        credential.set_sensitive(true);
        let Ok(upstream) = broker
            .client
            .get(format!("http://127.0.0.1:{}{suffix}", self.port))
            .header(header::HOST, &authority)
            .header(self.relay_header(), credential)
            .send()
            .await
        else {
            return Ok(deny(502));
        };
        let status = upstream.status().as_u16();
        eprintln!("event=local_clerk status={status}");
        let response_body = limited(upstream, 1_048_576).await?;
        if status != 200 {
            if matches!(status, 403 | 502) {
                let error: Value = serde_json::from_slice(&response_body).unwrap_or_default();
                let error = &error["errors"][0];
                if let Some(code @ ("relay_upstream" | "relay_denied" | "relay_internal")) =
                    error["code"].as_str()
                {
                    let mut details =
                        json!({"code":code,"message":"Clerk relay failed; details withheld"});
                    if let Some(upstream) = error["meta"]["status"]
                        .as_u64()
                        .filter(|status| (400..=599).contains(status))
                    {
                        details["meta"] = json!({"status":upstream});
                    }
                    return Ok(response(status, json!({"errors":[details]})));
                }
            }
            return Ok(deny(502));
        }
        let data: Value = serde_json::from_slice(&response_body)?;
        ensure!(data.is_object() && !data.to_string().contains(key.as_str()));
        Ok(response(200, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clerk_relays_only_forward_the_applications_existing_requests() {
        let source = Reference {
            project: Uuid::new_v4(),
            environment: "dev".into(),
            folder: "/".into(),
            key: "CLERK_SECRET_KEY".into(),
        };
        let scope = Scope {
            app: Application::Waxon,
            port: 63353,
            source,
        };
        for path in [
            "/v1/jwks",
            "/v1/users/user_12a",
            "/v1/clients/handshake_payload?nonce=abc_.-",
        ] {
            assert!(scope.allows(&path.parse().unwrap()), "{path}");
        }
        for path in [
            "/v1/users/user_12a/tokens",
            "/v1/jwks?key=b",
            "/v1/users",
            "/v1/users/user_a%2fb",
            "/v1/clients/handshake_payload?nonce=x&nonce=y",
        ] {
            assert!(!scope.allows(&path.parse().unwrap()), "{path}");
        }
        let paper_clean = Scope {
            app: Application::PaperClean,
            ..scope
        };
        assert!(!paper_clean.allows(&"/v1/users/user_12a".parse().unwrap()));
    }
}
