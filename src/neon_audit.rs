//! Fixed, read-only Neon migration ledger and auditor-permission check.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(crate) const PATH: &str = "/sql";
pub(crate) const CONNECTION_HEADER: &str = "neon-connection-string";
const MAX_REPLY: usize = 1024 * 1024;
// scripts/check_migrations.py in Reshoot and Waxon, and the variant in PaperClean Web.
const AUDIT_QUERIES: &[&str] = &[
    "a09bae66f6a62f670068823a6662b95de5d2edfb3e20d1e97f194729cc61107b",
    "e138f34572d8639aa3471b9d1fa0b69b431533be504313aa2007a20c566d7cfe",
];
const PERMISSIONS: &[&str] = &[
    "application_access",
    "ledger_write",
    "privileged_role",
    "role_membership",
    "database_create",
    "schema_create",
    "callable_security_definer",
];

pub(crate) fn validate(host: &str, database: &str, auditor: &str, digest: &str) -> Result<()> {
    let labels: Vec<_> = host.split('.').collect();
    ensure!(
        host.len() <= 253
            && labels.len() >= 4
            && host.starts_with("ep-")
            && host.ends_with(".neon.tech")
    );
    ensure!(labels.iter().all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }));
    for identifier in [database, auditor] {
        ensure!(
            (1..=63).contains(&identifier.len())
                && identifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        );
    }
    ensure!(auditor.ends_with("_migration_auditor") && AUDIT_QUERIES.contains(&digest));
    Ok(())
}

fn validate_dsn(raw: &str, host: &str, database: &str, auditor: &str) -> Result<()> {
    let url = url::Url::parse(raw).map_err(|_| anyhow::anyhow!("Unreviewed Neon connection"))?;
    ensure!(
        url.as_str() == raw
            && matches!(url.scheme(), "postgres" | "postgresql")
            && url.host_str() == Some(host)
            && url.port().is_none_or(|port| port == 5432)
            && url.username() == auditor
            && url.password().is_some_and(|password| !password.is_empty())
            && url.path() == format!("/{database}")
            && url.fragment().is_none()
    );
    let mut keys = BTreeSet::new();
    ensure!(url.query_pairs().all(|(key, value)| {
        keys.insert(key.clone())
            && matches!(
                (key.as_ref(), value.as_ref()),
                ("sslmode", "require" | "verify-ca" | "verify-full")
                    | ("channel_binding", "require" | "prefer")
            )
    }));
    ensure!(keys.contains("sslmode"));
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    query: String,
    params: Vec<Value>,
}

fn request(raw: &[u8], digest: &str) -> Result<Audit> {
    let audit: Audit = serde_json::from_slice(raw)?;
    ensure!(
        audit.params.is_empty()
            && format!("{:x}", Sha256::digest(audit.query.as_bytes())) == digest
    );
    Ok(audit)
}

fn checked_row(value: Value, database: &str, auditor: &str) -> Result<Value> {
    let rows = value["rows"].as_array().context("missing audit rows")?;
    let [row] = rows.as_slice() else {
        anyhow::bail!("expected one audit row")
    };
    ensure!(row["role"] == auditor && row["db"] == database && row["read_only"] == "on");
    ensure!(
        PERMISSIONS
            .iter()
            .all(|permission| row[permission] == false)
    );
    let ledger = row["ledger"].as_array().context("missing audit ledger")?;
    for row in ledger {
        let fields = row.as_array().context("invalid ledger record")?;
        let [timestamp, hash] = fields.as_slice() else {
            anyhow::bail!("invalid ledger fields")
        };
        ensure!(
            timestamp
                .as_str()
                .is_some_and(|value| value.parse::<i64>().is_ok())
        );
        ensure!(hash.as_str().is_some_and(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }));
    }
    let mut audited = json!({"role":auditor,"db":database,"read_only":"on","ledger":ledger});
    for permission in PERMISSIONS {
        audited[permission] = false.into();
    }
    Ok(json!({"rows":[audited]}))
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    authority: &str,
) -> Result<Reply> {
    let Route::NeonMigrationAudit {
        host,
        database,
        auditor,
        placeholder,
        query_sha256,
    } = &broker.policy.route
    else {
        anyhow::bail!("wrong database route")
    };
    ensure!(
        authority == host
            && req.method() == Method::POST
            && req.uri().path() == PATH
            && req.uri().query().is_none()
    );
    ensure!(
        header_one(&req, CONNECTION_HEADER.parse()?)? == placeholder
            && header_one(&req, header::CONTENT_TYPE)? == "application/json"
    );
    let raw = Limited::new(req.into_body(), 8192)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("Audit request too large"))?
        .to_bytes();
    let audit = request(&raw, query_sha256)?;
    let Ok(dsn) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=neon_migration_audit");
        return Ok(deny(502));
    };
    validate_dsn(dsn.as_str(), host, database, auditor)?;
    ensure!(broker.auth(lease)? == id);
    let Ok(upstream) = broker
        .client
        .post(broker.policy.route.url())
        .header(CONNECTION_HEADER, dsn.as_str())
        .json(&audit)
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    eprintln!(
        "event=neon_migration_audit status={}",
        upstream.status().as_u16()
    );
    if upstream.status() != hyper::StatusCode::OK {
        return Ok(deny(502));
    }
    let raw = limited(upstream, MAX_REPLY).await?;
    let body = checked_row(serde_json::from_slice(&raw)?, database, auditor)?;
    ensure!(!body.to_string().contains(dsn.as_str()));
    Ok(response(200, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_broader_credentials() {
        let host = "ep-fixture.aws.neon.tech";
        let auditor = "demo_migration_auditor";
        let expected = format!("postgresql://{auditor}:synthetic@{host}/db?sslmode=require");
        assert!(validate_dsn(&expected, host, "db", auditor).is_ok());
        for attempt in [
            expected.replace(auditor, "production_owner"),
            expected.replace("ep-fixture", "ep-other"),
            expected.replace("/db?", "/another?"),
            format!("{expected}&options=unsafe"),
            format!("{expected}&sslmode=disable"),
        ] {
            assert!(validate_dsn(&attempt, host, "db", auditor).is_err());
        }
    }

    #[test]
    fn checks_auditor_and_ledger_without_returning_extra_payloads() {
        let mut row = json!({"role":"demo_migration_auditor","db":"db","read_only":"on",
            "ledger":[["1","a".repeat(64)]],"other_data":"discard"});
        for permission in PERMISSIONS {
            row[permission] = false.into();
        }
        let checked = checked_row(json!({"rows":[row]}), "db", "demo_migration_auditor").unwrap();
        assert!(checked["rows"][0].get("other_data").is_none());
        row["application_access"] = true.into();
        assert!(checked_row(json!({"rows":[row]}), "db", "demo_migration_auditor").is_err());
        assert!(
            request(
                br#"{"query":"SELECT * FROM app","params":[]}"#,
                AUDIT_QUERIES[0]
            )
            .is_err()
        );
    }
}
