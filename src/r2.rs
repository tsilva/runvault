//! R2 signing. The only possible principals are the three statically enrolled
//! bucket pairs. Temporary credentials are generated locally, never via an
//! unrestricted Cloudflare bearer token or a user-selected signing endpoint.
use crate::{
    login::{CliSource, Login},
    policy::Reference,
    source::{Secret, SecretSource},
};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hyper::{HeaderMap, Method};
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Control,
    Evaluation,
    Models,
}
impl Role {
    pub fn port(self) -> u16 {
        match self {
            Self::Control => 19401,
            Self::Evaluation => 19402,
            Self::Models => 19403,
        }
    }
    fn actions(self) -> &'static [&'static str] {
        match self {
            Self::Control => &[
                "HeadObject",
                "GetObject",
                "ListObjectsV2",
                "PutObject",
                "CopyObject",
                "DeleteObject",
            ],
            Self::Evaluation => &["HeadObject", "GetObject", "ListObjectsV2"],
            Self::Models => &["HeadObject", "GetObject", "ListObjectsV2", "PutObject"],
        }
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    pub name: String,
    pub parent_access_key_id: String,
    pub key_prefix: String,
    pub access: Reference,
    pub secret: Reference,
}
pub struct Store {
    pub bucket: Bucket,
    pub role: Role,
    access: Box<dyn SecretSource>,
    secret: Box<dyn SecretSource>,
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
pub fn run(s: &str) -> bool {
    s.strip_prefix("gradlab-").is_some_and(|s| hex(s, 32))
}
pub(crate) fn attempt(s: &str) -> bool {
    s.strip_prefix("attempt-").is_some_and(|s| hex(s, 16))
}
pub fn account(s: &str) -> bool {
    hex(s, 32)
}
impl Store {
    pub fn new(
        role: Role,
        bucket: Bucket,
        login: &Login,
        uid: u32,
        origin: &Reference,
    ) -> Result<Self> {
        let (prefix, expected) = match role {
            Role::Control => ("CONTROL", "control-private"),
            Role::Evaluation => ("EVAL", "eval-private"),
            Role::Models => ("MODELS", "models-public"),
        };
        ensure!(
            bucket.name == expected
                && bucket.key_prefix.is_empty()
                && hex(&bucket.parent_access_key_id, 32)
        );
        for (reference, field) in [
            (&bucket.access, "ACCESS_KEY_ID"),
            (&bucket.secret, "SECRET_ACCESS_KEY"),
        ] {
            ensure!(
                reference.project == origin.project
                    && reference.environment == origin.environment
                    && reference.folder == origin.folder
                    && reference.key == format!("GRADLAB_{prefix}_R2_{field}")
            );
        }
        let source = |r: &Reference| CliSource::new(login.clone(), r.clone(), uid);
        Ok(Self {
            role,
            access: Box::new(source(&bucket.access)?),
            secret: Box::new(source(&bucket.secret)?),
            bucket,
        })
    }
    pub async fn pair(&self) -> Result<(Secret, Secret)> {
        let (access, secret) = tokio::try_join!(self.access.resolve(), self.secret.resolve())?;
        ensure!(
            *access == self.bucket.parent_access_key_id
                && secret.len() >= 32
                && secret.len() <= 256
                && !secret.contains("placeholder")
        );
        Ok((access, secret))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    pub bucket: String,
    parent_access_key_id: String,
    ttl_seconds: u64,
    actions: Option<Vec<String>>,
    prefixes: Option<Vec<String>>,
    permission: Option<String>,
    objects: Option<Vec<String>>,
}
impl Grant {
    pub fn validate(&self, role: Role, b: &Bucket, observer: bool) -> Result<()> {
        ensure!(self.bucket == b.name && self.parent_access_key_id == b.parent_access_key_id);
        if observer {
            ensure!(
                role == Role::Control
                    && (1..=86400).contains(&self.ttl_seconds)
                    && self.actions.is_none()
                    && self.prefixes.is_none()
                    && self.permission.as_deref() == Some("object-read-only")
            );
            let objects = self.objects.as_ref().context("missing objects")?;
            ensure!(objects.len() == 2);
            let parts: Vec<_> = objects[1].split('/').collect();
            ensure!(
                matches!(parts.as_slice(),["runs",id,"attempts",a,"terminal.json"] if run(id)&&attempt(a)&&objects[0]==format!("runs/{id}/writer-lease.json"))
            );
        } else {
            ensure!(
                self.ttl_seconds == 86400 && self.objects.is_none() && self.permission.is_none()
            );
            ensure!(
                self.actions.as_deref()
                    == Some(
                        &role
                            .actions()
                            .iter()
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()[..]
                    )
            );
            let prefixes = self.prefixes.as_ref().context("missing prefixes")?;
            ensure!(prefixes.len() == if role == Role::Control { 3 } else { 1 });
            let id = prefixes[0]
                .strip_prefix("runs/")
                .and_then(|v| v.strip_suffix('/'))
                .context("run")?;
            ensure!(run(id));
            if role == Role::Control {
                let v: Vec<_> = prefixes[1].split('/').collect();
                ensure!(
                    matches!(v.as_slice(),["run-index-events","v2","goals",digest,r,a,""] if hex(digest,64)&&*r==id&&attempt(a))
                );
                ensure!(prefixes[2] == format!("expiring-metric-journals/{id}/"));
            }
        }
        Ok(())
    }
    pub fn issue(&self, account: &str, access: &str, secret: &str, now: i64) -> Value {
        let actions = match &self.actions {
            Some(a) => json!(a),
            None => json!(["HeadObject", "GetObject"]),
        };
        let claims = json!({"bucket":self.bucket,"sub":account,"iss":access,
            "aud":format!("{account}.r2.cloudflarestorage.com"),"iat":now,"exp":now+self.ttl_seconds as i64,
            "paths":{"prefixPaths":self.prefixes.as_deref().unwrap_or_default(),"objectPaths":self.objects.as_deref().unwrap_or_default()},
            "actions":actions});
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let unsigned = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let jwt = Zeroizing::new(format!(
            "{unsigned}.{}",
            URL_SAFE_NO_PAD.encode(mac(secret.as_bytes(), &unsigned))
        ));
        json!({"success":true,"result":{"accessKeyId":access,"secretAccessKey":hash(jwt.as_bytes()),
            "sessionToken":STANDARD.encode(format!("jwt/{}",jwt.as_str()))}})
    }
}
fn mac(key: &[u8], msg: &str) -> [u8; 32] {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg.as_bytes())
        .as_ref()
        .try_into()
        .unwrap()
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn normalized(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    path.is_ascii()
        && !path.contains(['\\', '#'])
        && !["%2f", "%5c", "%2e", "%00", "%25"]
            .iter()
            .any(|e| low.contains(e))
        && !path.split('/').any(|p| matches!(p, "." | ".."))
        && path.match_indices('%').all(|(i, _)| {
            path.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
        })
}
pub fn target(method: &Method, path: &str, query: &str, h: &HeaderMap, bucket: &str) -> Result<()> {
    let base = format!("/{bucket}");
    ensure!(
        matches!(
            *method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE
        ) && normalized(path)
    );
    ensure!(path == base || path.starts_with(&(base.clone() + "/")));
    if matches!(*method, Method::PUT | Method::DELETE) {
        ensure!(path.trim_end_matches('/') != base);
    }
    if let Some(source) = h.get("x-amz-copy-source") {
        let src = source.to_str()?.trim_start_matches('/');
        ensure!(
            method == Method::PUT
                && src.starts_with(&format!("{bucket}/"))
                && normalized(src)
                && !src.contains('?')
        );
    }
    ensure!(!h.contains_key("x-amz-security-token") && !h.contains_key("authorization"));
    let mut keys = std::collections::HashSet::new();
    for (name, _) in url::form_urlencoded::parse(query.as_bytes()) {
        ensure!(
            keys.insert(name.to_string())
                && matches!(
                    name.as_ref(),
                    "list-type"
                        | "prefix"
                        | "max-keys"
                        | "start-after"
                        | "encoding-type"
                        | "continuation-token"
                        | "delimiter"
                        | "x-id"
                )
        );
    }
    Ok(())
}
pub struct Signing<'a> {
    pub host: &'a str,
    pub access: &'a str,
    pub secret: &'a str,
    pub now: OffsetDateTime,
}
impl Signing<'_> {
    pub fn sign(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<BTreeMap<String, String>> {
        let now = self.now;
        let day = format!("{:04}{:02}{:02}", now.year(), now.month() as u8, now.day());
        let date = format!(
            "{day}T{:02}{:02}{:02}Z",
            now.hour(),
            now.minute(),
            now.second()
        );
        let mut fields = BTreeMap::new();
        for (k, v) in headers {
            let name = k.as_str();
            if matches!(
                name,
                "if-match"
                    | "if-none-match"
                    | "content-type"
                    | "content-md5"
                    | "cache-control"
                    | "range"
                    | "content-encoding"
                    | "content-disposition"
                    | "x-amz-copy-source"
                    | "x-amz-copy-source-if-match"
                    | "x-amz-metadata-directive"
            ) || name.starts_with("x-amz-meta-")
            {
                ensure!(
                    fields
                        .insert(
                            name.to_owned(),
                            v.to_str()?
                                .split_ascii_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                        .is_none()
                );
            }
        }
        let digest = hash(body);
        fields.insert("host".into(), self.host.into());
        fields.insert("x-amz-date".into(), date.clone());
        fields.insert("x-amz-content-sha256".into(), digest.clone());
        let names = fields.keys().cloned().collect::<Vec<_>>().join(";");
        let block: String = fields.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let mut pairs: Vec<_> = query
            .split('&')
            .filter(|v| !v.is_empty())
            .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
            .collect();
        pairs.sort_unstable();
        let canonical_query = pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let canonical = format!("{method}\n{path}\n{canonical_query}\n{block}\n{names}\n{digest}");
        let scope = format!("{day}/auto/s3/aws4_request");
        let input = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
            hash(canonical.as_bytes())
        );
        let seed = Zeroizing::new(format!("AWS4{}", self.secret));
        let mut key = Zeroizing::new(mac(seed.as_bytes(), &day));
        for s in ["auto", "s3", "aws4_request"] {
            *key = mac(key.as_ref(), s);
        }
        let signature = mac(key.as_ref(), &input)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        fields.insert("authorization".into(),format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",self.access));
        Ok(fields)
    }
}
