//! Transport for the existing isolated Development PostgreSQL relay.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) const PATHS: [&str; 3] = ["/v1/db/open", "/v1/db/query", "/v1/db/close"];
pub(crate) const CONNECTION: &str = "reshoot-database-connection";
const OWNER: &str = "x-reshoot-owner";

fn hex_id(input: &str) -> bool {
    input.len() == 48
        && input
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn owner_for_lease(owner: &str, lease: Uuid) -> Result<String> {
    ensure!(hex_id(owner));
    let mut digest = Sha256::new();
    digest.update(lease.as_bytes());
    digest.update(owner.as_bytes());
    Ok(format!("{:x}", digest.finalize())[..48].to_owned())
}

pub(crate) async fn forward(broker: &Broker, req: Req, token: &str, lease: Uuid) -> Result<Reply> {
    let route = &broker.policy.route;
    let Route::LocalDatabase {
        endpoint,
        placeholder,
        ..
    } = route
    else {
        anyhow::bail!("wrong local database route");
    };
    let authority = route.authority();
    let uri = req.uri();
    ensure!(
        req.method() == Method::POST
            && uri.scheme_str() == Some("http")
            && uri
                .authority()
                .is_some_and(|host| host.as_str() == authority)
            && uri.query().is_none()
            && PATHS.contains(&uri.path())
            && header_one(&req, header::HOST)? == authority
            && header_one(&req, header::CONTENT_TYPE)? == "application/json"
    );
    for denied in [
        header::ORIGIN,
        header::COOKIE,
        header::AUTHORIZATION,
        header::TRANSFER_ENCODING,
    ] {
        ensure!(!req.headers().contains_key(denied));
    }
    ensure!(header_one(&req, header::HeaderName::from_static(CONNECTION))? == placeholder);
    let owner = owner_for_lease(
        header_one(&req, header::HeaderName::from_static(OWNER))?,
        lease,
    )?;
    let path = uri.path().to_owned();
    let payload = Limited::new(req.into_body(), 262_144)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("database relay body exceeds limit"))?
        .to_bytes();
    ensure!(serde_json::from_slice::<Value>(&payload)?.is_object());
    let Ok(dsn) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=local_database");
        return Ok(deny(502));
    };
    ensure!(
        dsn.starts_with("postgresql://")
            && dsn.len() <= 4096
            && dsn.bytes().all(|byte| byte.is_ascii_graphic())
    );
    ensure!(broker.auth(token)? == lease);
    let upstream = broker
        .client
        .post(format!("http://{endpoint}{path}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .header(CONNECTION, dsn.as_str())
        .header(OWNER, owner)
        .body(payload)
        .send()
        .await;
    let Ok(upstream) = upstream else {
        return Ok(deny(502));
    };
    let status = upstream.status().as_u16();
    eprintln!("event=local_database status={status}");
    if status != 200 {
        return Ok(deny(if matches!(status, 400 | 403) {
            status
        } else {
            502
        }));
    }
    let raw = limited(upstream, 1_048_576).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    ensure!(data["ok"].is_boolean() && !data.to_string().contains(dsn.as_str()));
    if path == PATHS[0] {
        ensure!(
            data["ok"] == true
                && hex_id(
                    data["connection"]
                        .as_str()
                        .context("missing database connection")?
                )
        );
    }
    Ok(response(200, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_nonce_is_bound_to_the_capability() {
        let nonce = "a".repeat(48);
        let lease = Uuid::new_v4();
        let owner = owner_for_lease(&nonce, lease).unwrap();
        assert!(hex_id(&owner));
        assert_eq!(owner, owner_for_lease(&nonce, lease).unwrap());
        assert_ne!(owner, owner_for_lease(&nonce, Uuid::new_v4()).unwrap());
        assert!(owner_for_lease("bad nonce", lease).is_err());
    }
}
