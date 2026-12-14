use crate::policy::{Policy, duration};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Mint {
    project_id: Uuid,
    access_bundle: String,
    ttl: String,
    label: Option<String>,
}
struct Lease {
    id: Uuid,
    deadline: Instant,
    expires: OffsetDateTime,
    metadata: Value,
    apify: crate::tubescribe_apify::Grants,
}
#[derive(Default)]
pub struct Sessions(HashMap<[u8; 32], Lease>);
fn key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
fn active(l: &Lease) -> bool {
    l.deadline > Instant::now() && l.expires > OffsetDateTime::now_utc()
}
impl Sessions {
    pub fn mint(&mut self, policy: &Policy, request: Mint) -> Result<Value> {
        let seconds = duration(&request.ttl)?;
        ensure!(
            request.project_id == policy.project
                && request.access_bundle == policy.bundle
                && seconds <= policy.max_seconds
        );
        ensure!(
            request
                .label
                .as_ref()
                .is_none_or(|v| v.len() <= 128 && !v.chars().any(char::is_control))
        );
        self.0.retain(|_, l| active(l));
        ensure!(self.0.len() < 256);
        let id = Uuid::new_v4();
        let token = format!("agv_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let now = OffsetDateTime::now_utc();
        let expires = now + Duration::from_secs(seconds);
        let mut metadata = json!({"id":id,"projectId":policy.project,
            "accessBundle":{"id":policy.bundle_id,"name":policy.bundle},"createdAt":now.format(&Rfc3339)?,
            "expiresAt":expires.format(&Rfc3339)?,"label":request.label,"metadata":{}});
        self.0.insert(
            key(&token),
            Lease {
                id,
                deadline: Instant::now() + Duration::from_secs(seconds),
                expires,
                metadata: metadata.clone(),
                apify: Default::default(),
            },
        );
        metadata["token"] = json!(token);
        eprintln!("event=mint session={id} ttl_seconds={seconds}");
        Ok(json!({"session":metadata}))
    }
    pub fn list(&self) -> Vec<&Value> {
        self.0
            .values()
            .filter(|l| active(l))
            .map(|l| &l.metadata)
            .collect()
    }
    pub fn lookup(&self, token: &str) -> Option<Uuid> {
        self.0.get(&key(token)).filter(|l| active(l)).map(|l| l.id)
    }
    pub(crate) fn apify<T>(
        &mut self,
        token: &str,
        apply: impl FnOnce(&mut crate::tubescribe_apify::Grants) -> Result<T>,
    ) -> Result<T> {
        let lease = self
            .0
            .get_mut(&key(token))
            .filter(|lease| active(lease))
            .ok_or_else(|| anyhow::anyhow!("unknown lease"))?;
        apply(&mut lease.apify)
    }
    pub fn revoke(&mut self, id: Uuid) -> Result<Value> {
        let n = self.0.len();
        self.0.retain(|_, l| l.id != id);
        ensure!(self.0.len() < n);
        eprintln!("event=revoke session={id}");
        Ok(json!({"session":{"id":id,"revokedAt":OffsetDateTime::now_utc().format(&Rfc3339)?}}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn either_clock_expires_access() {
        let mut s = Sessions::default();
        for elapsed in [true, false] {
            let ttl = Duration::from_secs(10);
            s.0.insert(
                key("fixture"),
                Lease {
                    id: Uuid::new_v4(),
                    deadline: if elapsed {
                        Instant::now()
                    } else {
                        Instant::now() + ttl
                    },
                    expires: if elapsed {
                        OffsetDateTime::now_utc() + ttl
                    } else {
                        OffsetDateTime::now_utc()
                    },
                    metadata: Value::Null,
                    apify: Default::default(),
                },
            );
            assert_eq!(s.lookup("fixture"), None);
            assert!(s.list().is_empty());
        }
    }
}
