//! Short-lived Google IAM impersonation grants.
use crate::source::{Secret, limited};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::json;
use std::time::{Duration, Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

const LIFETIME: i64 = 900;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MintReply<'a> {
    access_token: &'a str,
    expire_time: &'a str,
}

pub(crate) struct Leaf {
    pub(crate) value: Secret,
    refresh_after: Instant,
    wall_expiry: OffsetDateTime,
}

impl Leaf {
    pub(crate) fn fresh(&self) -> bool {
        Instant::now() < self.refresh_after && OffsetDateTime::now_utc() < self.wall_expiry
    }

    pub(crate) fn from_expiry(token: &str, expiry: OffsetDateTime) -> Result<Self> {
        let remaining = (expiry - OffsetDateTime::now_utc()).whole_seconds();
        ensure!(valid_token(token) && remaining >= 360, "invalid Google grant");
        Ok(Self {
            value: Secret::new(token.to_owned()),
            refresh_after: Instant::now() + Duration::from_secs((remaining - 300) as u64),
            wall_expiry: expiry - time::Duration::seconds(300),
        })
    }
}

pub(crate) fn valid_token(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    (1..=16_384).contains(&body.len())
        && value.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
}

pub(crate) async fn mint(
    client: &reqwest::Client,
    token: &str,
    mint_url: &str,
    scope: &str,
) -> Result<Leaf> {
    let started = OffsetDateTime::now_utc();
    let minted = client
        .post(mint_url)
        .bearer_auth(token)
        .json(&json!({"scope":[scope],"lifetime":format!("{LIFETIME}s")}))
        .send()
        .await
        .context("Google IAM unavailable")?;
    ensure!(
        minted.status().is_success(),
        "Google IAM rejected impersonation"
    );
    let raw = Zeroizing::new(limited(minted, 32_768).await?);
    let minted: MintReply = serde_json::from_slice(&raw).context("invalid Google IAM response")?;
    let expiry =
        OffsetDateTime::parse(minted.expire_time, &Rfc3339).context("invalid Google IAM expiry")?;
    ensure!(
        expiry <= started + time::Duration::seconds(LIFETIME + 5),
        "invalid Google IAM grant"
    );
    Leaf::from_expiry(minted.access_token, expiry)
}
