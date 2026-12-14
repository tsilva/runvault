use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
};
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use bytes::Bytes;
#[cfg(test)]
use http_body_util::Full;
use http_body_util::{BodyExt, Limited};
#[cfg(test)]
use hyper::Response;
use hyper::{Method, header};
use serde_json::Value;
use uuid::Uuid;

pub(crate) const HOST: &str = "mcp.sentry.dev";
pub(crate) const REST_HOST: &str = "sentry.io";
pub(crate) const PATH: &str = "/mcp";
const MAX_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn slug(value: &str) -> bool {
    value.len() <= 64
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn project_path(organization: &str, project: &str) -> String {
    format!("/api/0/projects/{organization}/{project}/")
}

fn issue_query(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 8192 {
        return false;
    }
    let mut keys = std::collections::BTreeSet::new();
    url::form_urlencoded::parse(raw.as_bytes()).all(|(key, value)| {
        let valid = match key.as_ref() {
            "limit" => {
                value.len() <= 3
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && value.parse::<u16>().is_ok_and(|n| (1..=100).contains(&n))
            }
            "query" | "statsPeriod" | "cursor" | "sort" => !value.chars().any(char::is_control),
            _ => false,
        };
        valid && keys.insert(key)
    })
}

pub(crate) async fn read_issues(
    broker: &Broker,
    req: Req,
    lease: &str,
    session: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::SentryIssuesRead {
        organization,
        project_slug,
        placeholder,
    } = &broker.policy.route
    else {
        anyhow::bail!("route");
    };
    ensure!(host == REST_HOST && req.method() == Method::GET);
    ensure!(header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}"));
    let path = project_path(organization, project_slug);
    let metadata = req.uri().path() == path;
    if metadata {
        ensure!(req.uri().query().is_none());
    } else {
        ensure!(
            req.uri().path() == format!("{path}issues/")
                && req.uri().query().is_none_or(issue_query)
        );
    }
    let destination = format!(
        "https://{REST_HOST}{}",
        req.uri().path_and_query().context("missing path")?
    );
    ensure!(Limited::new(req.into_body(), 0).collect().await.is_ok());
    let Ok(secret) = broker.source.resolve().await else {
        eprintln!("event=sentry_issues_source_failed");
        return Ok(deny(502));
    };
    ensure!(broker.auth(lease)? == session);
    let Ok(result) = broker
        .client
        .get(destination)
        .bearer_auth(secret.as_str())
        .send()
        .await
    else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=sentry_issues status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = crate::source::limited(result, MAX_BYTES).await?;
    let data: Value = serde_json::from_slice(&raw)?;
    if metadata {
        let id = data["id"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| data["id"].as_u64().map(|value| value.to_string()));
        ensure!(
            data["slug"] == project_slug.as_str()
                && id.is_some_and(
                    |value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
                )
        );
    } else {
        ensure!(data.as_array().is_some_and(|issues| {
            issues
                .iter()
                .all(|issue| issue["project"]["slug"] == project_slug.as_str())
        }));
    }
    ensure!(!data.to_string().contains(secret.as_str()));
    Ok(response(status.as_u16(), data))
}
const TOOLS: &[&str] = &[
    "whoami",
    "find_organizations",
    "find_projects",
    "find_releases",
    "get_release_details",
    "get_issue_details",
    "get_event_stacktrace",
    "get_issue_breadcrumbs",
    "get_issue_tag_values",
    "get_trace_details",
    "update_issue",
    "search_errors",
    "search_traces",
    "search_issues",
    "search_issue_events",
    "find_dropped_events",
    "get_sentry_mcp_info",
];

pub(crate) fn validate_tool(params: &Value) -> Result<()> {
    let fields = params.as_object().context("missing tool parameters")?;
    ensure!(
        fields
            .keys()
            .all(|key| matches!(key.as_str(), "name" | "arguments" | "_meta"))
    );
    let name = params["name"].as_str().context("missing tool name")?;
    ensure!(TOOLS.contains(&name));
    let Some(arguments) = params.get("arguments") else {
        ensure!(name != "update_issue");
        return Ok(());
    };
    let arguments = arguments.as_object().context("invalid tool arguments")?;
    if let Some(region) = arguments.get("regionUrl") {
        ensure!(
            region.is_null()
                || matches!(
                    region.as_str(),
                    Some("https://de.sentry.io" | "https://us.sentry.io")
                )
        );
    }
    if let Some(issue) = arguments.get("issueUrl") {
        let url = url::Url::parse(issue.as_str().context("invalid issue URL")?)?;
        ensure!(url.scheme() == "https" && url.username().is_empty() && url.password().is_none());
        ensure!(
            url.host_str()
                .is_some_and(|host| host == "sentry.io" || host.ends_with(".sentry.io"))
        );
    }
    if name == "search_traces" {
        ensure!(arguments.keys().all(|key| matches!(
            key.as_str(),
            "organizationSlug"
                | "query"
                | "fields"
                | "sort"
                | "projectSlug"
                | "period"
                | "regionUrl"
                | "limit"
                | "includeExplanation"
                | "fresh"
        )));
    }
    if name == "update_issue" {
        ensure!(arguments.keys().all(|key| matches!(
            key.as_str(),
            "ignoreCount"
                | "ignoreDurationMinutes"
                | "ignoreMode"
                | "ignoreUserCount"
                | "ignoreUserWindowMinutes"
                | "ignoreWindowMinutes"
                | "inCommit"
                | "inCommitRepository"
                | "inRelease"
                | "issueId"
                | "issueUrl"
                | "organizationSlug"
                | "regionUrl"
                | "status"
        )));
        let status = arguments.get("status").and_then(Value::as_str);
        ensure!(matches!(
            status,
            Some("resolved" | "unresolved" | "ignored")
        ));
        if status == Some("ignored") {
            ensure!(matches!(
                arguments.get("ignoreMode").and_then(Value::as_str),
                Some("untilEscalating" | "forDuration" | "untilOccurrenceCount" | "untilUserCount")
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{checked_response, parse_message};

    #[test]
    fn issue_reader_limits_filters_and_project_paths() {
        assert_eq!(
            project_path("owner", "site-a"),
            "/api/0/projects/owner/site-a/"
        );
        assert!(slug("site-a_2"));
        assert!(!slug("site/../other"));
        assert!(issue_query("limit=1&query=&statsPeriod=14d&sort=freq"));
        assert!(issue_query("cursor=100%3A0%3A1"));
        for rejected in [
            "shortIdLookup=1",
            "project=other",
            "limit=101",
            "limit=0",
            "query=one&query=two",
            "%71uery=first&query=second",
            "query=%0a",
        ] {
            assert!(!issue_query(rejected), "{rejected}");
        }
    }
    use serde_json::json;

    fn call(name: &str, arguments: Value) -> Result<Value> {
        parse_message(
            &serde_json::to_vec(
                &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}}),
            )?,
            validate_tool,
        )
    }

    #[test]
    fn shared_catalog_allows_scummweb_search_and_only_reviewed_issue_updates() {
        assert!(
            call(
                "search_issues",
                json!({"organizationSlug":"tsilva","projectSlugOrId":"scummweb","limit":1})
            )
            .is_ok()
        );
        assert!(
            call(
                "update_issue",
                json!({"issueId":"SCUMMWEB-1","status":"resolved"})
            )
            .is_ok()
        );
        for (tool, arguments) in [
            ("create_project", json!({})),
            (
                "update_issue",
                json!({"status":"resolved","assignee":"other"}),
            ),
            ("update_issue", json!({"status":"ignored"})),
            (
                "get_issue_details",
                json!({"issueUrl":"https://sentry.io.example.com/"}),
            ),
            ("search_issues", json!({"regionUrl":"https://example.com"})),
        ] {
            assert!(call(tool, arguments).is_err());
        }
    }

    #[test]
    fn correct_response_identity_and_no_credentials_are_required() {
        let ok = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        assert!(checked_response(ok, &json!(1), "synthetic-token").is_ok());
        assert!(checked_response(ok, &json!(2), "synthetic-token").is_err());
        let secret = br#"{"jsonrpc":"2.0","id":1,"result":"synthetic-token"}"#;
        assert!(checked_response(secret, &json!(1), "synthetic-token").is_err());
    }

    #[tokio::test]
    async fn tls_route_brokers_a_search_and_rejects_an_unreviewed_tool() {
        use crate::{
            policy::Policy,
            server::{Upstream, serve},
            source::{Secret, SecretSource},
            tls::Trust,
        };
        use hyper::{server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::{
            convert::Infallible,
            fs,
            os::unix::fs::DirBuilderExt,
            sync::{
                Arc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };
        use tokio::net::TcpListener;

        struct Fixture;
        impl SecretSource for Fixture {
            fn resolve(
                &self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Secret>> + Send + '_>>
            {
                Box::pin(async { Ok(Secret::new("synthetic-sentry-token".into())) })
            }
        }
        let directory = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rv-{}", &Uuid::new_v4().simple().to_string()[..10]));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let socket = directory.join("issuer.sock");
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_trust = Trust::new(vec![HOST.into()], None).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(HOST, upstream_address)
            .add_root_certificate(
                reqwest::Certificate::from_pem(upstream_trust.pem.as_bytes()).unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let fixture = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let tls = upstream_trust
                .acceptor(HOST)
                .unwrap()
                .accept(socket)
                .await
                .unwrap();
            let _ = http1::Builder::new().serve_connection(TokioIo::new(tls), service_fn(move |request: Req| {
                seen.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(request.headers()[header::AUTHORIZATION], "Sentry-Bearer synthetic-sentry-token");
                    let request: Value = serde_json::from_slice(&request.into_body().collect().await.unwrap().to_bytes()).unwrap();
                    assert_eq!(request["params"]["arguments"]["projectSlugOrId"], "scummweb");
                    let body = format!("event: message\r\ndata: {}\r\n\r\n", json!({"id":1,"jsonrpc":"2.0","result":{"structuredContent":{"issues":[]}}}));
                    Ok::<_, Infallible>(Response::builder().header(header::CONTENT_TYPE, "text/event-stream").body(Full::new(Bytes::from(body))).unwrap())
                }
            })).await;
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let policy: Policy = serde_json::from_value(json!({
            "project":Uuid::new_v4(),"bundle":"fixture-sentry","bundle_id":Uuid::new_v4(),
            "service":"sentry-mcp","service_id":Uuid::new_v4(),"issuer_uid":unsafe { libc::geteuid() },
            "proxy":address,"max_seconds":300,
            "source":{"project":Uuid::new_v4(),"environment":"dev","folder":"/","key":"SENTRY_MCP_USER_TOKEN"},
            "route":{"kind":"sentry-mcp","placeholder":"fixture-placeholder"}
        })).unwrap();
        policy.validate().unwrap();
        let mut leases = crate::sessions::Sessions::default();
        let sid = leases
            .mint(
                &policy,
                serde_json::from_value(
                    json!({"projectId":policy.project,"accessBundle":policy.bundle,"ttl":"5m"}),
                )
                .unwrap(),
            )
            .unwrap();
        let trust = Trust::new(vec![HOST.into()], None).unwrap();
        let workload = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::https(format!("http://{address}"))
                    .unwrap()
                    .basic_auth("x-agent-vault", sid["session"]["token"].as_str().unwrap()),
            )
            .add_root_certificate(reqwest::Certificate::from_pem(trust.pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let broker = Arc::new(Broker {
            policy,
            source: Upstream::Credential(Box::new(Fixture)),
            client,
            sessions: Mutex::new(leases),
            trust,
            transport: None,
            scheduling: None,
        });
        let issuer = socket.clone();
        let server = tokio::spawn(async move { serve(broker, &issuer).await });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let request = |name| {
            workload.post(format!("https://{HOST}{PATH}")).bearer_auth("fixture-placeholder")
            .header("mcp-protocol-version", "2025-06-18")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{"projectSlugOrId":"scummweb"}}}))
        };
        assert_eq!(
            request("create_project").send().await.unwrap().status(),
            403
        );
        assert_eq!(count.load(Ordering::SeqCst), 0);
        let result: Value = request("search_issues")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(result["result"]["structuredContent"]["issues"], json!([]));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        server.abort();
        fixture.abort();
    }
}
