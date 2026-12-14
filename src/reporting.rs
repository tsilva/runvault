//! Forward only the registered Parsefood read operations to an owner-only relay.

use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::header;
use serde::Deserialize;
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use time::{Date, Month};
use uuid::Uuid;

const CHECK: &str = "/v1/reporting/check";
const REPORT: &str = "/v1/reporting/daily";

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WindowKind {
    Daily,
    Pending,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum TimelineKind {
    Timeline,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum FoodKind {
    Food,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum FoodsKind {
    Foods,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Query<'a> {
    Window {
        start: &'a str,
        end: &'a str,
        #[serde(rename = "dataset")]
        _kind: Option<WindowKind>,
    },
    Timeline {
        #[serde(rename = "dataset")]
        _kind: TimelineKind,
        through: &'a str,
    },
    Food {
        #[serde(rename = "dataset")]
        _kind: FoodKind,
        food_id: i32,
    },
    Foods {
        #[serde(rename = "dataset")]
        _kind: FoodsKind,
    },
}

fn calendar_date(value: &str) -> Result<Date> {
    let bytes = value.as_bytes();
    ensure!(bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-');
    ensure!(
        bytes[..4]
            .iter()
            .chain(&bytes[5..7])
            .chain(&bytes[8..])
            .all(u8::is_ascii_digit)
    );
    let year = value[..4].parse()?;
    ensure!(year > 0);
    Ok(Date::from_calendar_date(
        year,
        Month::try_from(value[5..7].parse::<u8>()?)?,
        value[8..].parse()?,
    )?)
}

fn validate_body(body: &[u8]) -> Result<()> {
    match serde_json::from_slice::<Query>(body)? {
        Query::Window { start, end, .. } => {
            let (start, end) = (calendar_date(start)?, calendar_date(end)?);
            ensure!((0..366).contains(&(end - start).whole_days()));
        }
        Query::Timeline { through, .. } => {
            calendar_date(through)?;
        }
        Query::Food { food_id, .. } => ensure!(food_id > 0),
        Query::Foods { .. } => {}
    }
    Ok(())
}

pub(crate) fn validate_directory(path: &Path, uid: u32) -> Result<()> {
    let parent = path.parent().context("relay socket parent")?;
    let info = parent.metadata()?;
    ensure!(
        parent.is_absolute()
            && parent.canonicalize()? == parent
            && info.uid() == uid
            && info.mode() & 0o077 == 0
    );
    Ok(())
}

pub(crate) async fn forward(broker: &Broker, req: Req, token: &str, id: Uuid) -> Result<Reply> {
    let route = &broker.policy.route;
    let Route::ParsefoodReporting {
        relay_socket,
        placeholder,
        ..
    } = route
    else {
        anyhow::bail!("reporting policy required")
    };
    let authority = route.authority();
    let uri = req.uri();
    ensure!(
        uri.scheme_str() == Some("http")
            && uri
                .authority()
                .is_some_and(|value| value.as_str() == authority)
    );
    ensure!(uri.query().is_none() && header_one(&req, header::HOST)? == authority);
    ensure!(
        !req.headers().contains_key(header::ORIGIN)
            && !req.headers().contains_key(header::TRANSFER_ENCODING)
    );
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let check = match (req.method().as_str(), uri.path()) {
        ("GET", CHECK) => true,
        ("POST", REPORT) => {
            ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
            false
        }
        _ => anyhow::bail!("unregistered reporting operation"),
    };
    let body = Limited::new(req.into_body(), 128)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("report request bound"))?
        .to_bytes();
    if check {
        ensure!(body.is_empty());
    } else {
        validate_body(&body)?;
    }
    let uid = broker.policy.issuer_uid;
    if validate_directory(relay_socket, uid).is_err()
        || !relay_socket.symlink_metadata().is_ok_and(|info| {
            info.file_type().is_socket() && info.uid() == uid && info.mode() & 0o077 == 0
        })
    {
        return Ok(deny(502));
    }
    let Ok(value) = broker.source.resolve().await else {
        eprintln!("event=source_failed provider=parsefood_reporting");
        return Ok(deny(502));
    };
    ensure!(broker.auth(token)? == id);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .unix_socket(relay_socket.clone())
        .build()?;
    let result = if check {
        client.get(format!("http://{authority}{CHECK}"))
    } else {
        client
            .post(format!("http://{authority}{REPORT}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
    }
    .bearer_auth(value.as_str())
    .send()
    .await;
    let Ok(result) = result else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!(
        "event=parsefood_read session={id} status={}",
        status.as_u16()
    );
    if status != 200 {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, 2 * 1024 * 1024).await?;
    ensure!(
        !raw.windows(value.len())
            .any(|window| window == value.as_bytes())
    );
    let data: serde_json::Value = serde_json::from_slice(&raw)?;
    ensure!(data["ok"] == true && data["read_only"] == true);
    ensure!(check || data["profile"] == "cristina");
    ensure!(!data.to_string().contains(value.as_str()));
    Ok(response(200, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_bounded_report_queries() {
        for query in [
            r#"{"start":"2026-01-01","end":"2026-12-31"}"#,
            r#"{"dataset":"pending","start":"2024-02-29","end":"2024-03-01"}"#,
            r#"{"dataset":"timeline","through":"2026-12-11"}"#,
            r#"{"dataset":"food","food_id":12}"#,
            r#"{"dataset":"foods"}"#,
        ] {
            assert!(validate_body(query.as_bytes()).is_ok(), "{query}");
        }
        for query in [
            r#"{"dataset":"timeline","through":"2026-02-29"}"#,
            r#"{"dataset":"timeline","through":"2026-12-11","profile":"other"}"#,
            r#"{"dataset":"timeline","through":"2026-12-11","sql":"SELECT 1"}"#,
            r#"{"start":"2026-01-01","end":"2027-01-02"}"#,
            r#"{"dataset":"food","food_id":-1}"#,
            r#"{"dataset":"food","food_id":2147483648}"#,
            r#"{"dataset":"food","food_id":2,"food_id":1}"#,
            r#"{"dataset":"foods","profile":"other"}"#,
            r#"{"dataset":"foods","food_id":1}"#,
            r#"{"dataset":"foods","sql":"SELECT 1"}"#,
            r#"{"dataset":"foods","dataset":"foods"}"#,
        ] {
            assert!(validate_body(query.as_bytes()).is_err(), "{query}");
        }
    }
}
