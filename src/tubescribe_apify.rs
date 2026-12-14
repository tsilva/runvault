//! TubeScribe's pinned media actor and per-lease run resources.
use crate::{
    policy::Route,
    server::{Broker, Reply, Req, deny, header_one, response},
    source::limited,
};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, header};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub(crate) const HOST: &str = "api.apify.com";
const ACTOR: &str = "UUhJDfKJT2SsXdclR";
const RUNS: &str = "/v2/actors/UUhJDfKJT2SsXdclR/runs";
pub(crate) const PATHS: [&str; 4] = [
    RUNS,
    "/v2/actor-runs",
    "/v2/datasets",
    "/v2/key-value-stores",
];
const MAX_REPLY: usize = 2 * 1024 * 1024;
const MAX_RESOURCES: usize = 64;

#[derive(Clone, Default)]
pub(crate) struct Grants {
    inputs: BTreeSet<String>,
    datasets: BTreeSet<String>,
    resumable: BTreeSet<String>,
    resumed: BTreeSet<String>,
}

fn resource(value: &str) -> bool {
    value.len() == 17 && value.bytes().all(|v| v.is_ascii_alphanumeric())
}

fn nonce(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|v| matches!(v, b'0'..=b'9' | b'a'..=b'f'))
}

fn video(value: &str) -> bool {
    value.len() == 11
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
}

fn query_is(raw: Option<&str>, expected: &[(&str, &str)]) -> bool {
    let Some(raw) = raw else {
        return expected.is_empty();
    };
    if raw.is_empty() || raw.len() > 512 {
        return false;
    }
    let decoded: Vec<_> = url::form_urlencoded::parse(raw.as_bytes()).collect();
    decoded.len() == expected.len()
        && expected.iter().all(|(key, value)| {
            decoded
                .iter()
                .any(|(actual_key, actual_value)| actual_key == key && actual_value == value)
        })
}

#[derive(Debug)]
enum Operation<'a> {
    Start,
    Probe,
    List,
    Run(&'a str),
    Resume(&'a str),
    Input(&'a str),
    Dataset(&'a str),
}

fn operation<'a>(method: &Method, uri: &'a hyper::Uri) -> Result<Operation<'a>> {
    let path = uri.path();
    let query = uri.query();
    if path == RUNS {
        if *method == Method::GET {
            if query_is(query, &[("desc", "true"), ("limit", "1")]) {
                return Ok(Operation::Probe);
            }
            ensure!(query_is(query, &[("desc", "true"), ("limit", "20")]));
            return Ok(Operation::List);
        }
        ensure!(
            *method == Method::POST
                && query_is(
                    query,
                    &[
                        ("build", "0.0.119"),
                        ("memory", "4096"),
                        ("timeout", "180"),
                        ("maxTotalChargeUsd", "0.5"),
                        ("restartOnError", "false"),
                        ("forcePermissionLevel", "LIMITED_PERMISSIONS"),
                    ]
                )
        );
        return Ok(Operation::Start);
    }
    if let Some(run) = path.strip_prefix("/v2/actor-runs/") {
        if *method == Method::GET {
            ensure!(resource(run) && query.is_none());
            return Ok(Operation::Run(run));
        }
        let run = run
            .strip_suffix("/resurrect")
            .context("unreviewed run action")?;
        ensure!(
            *method == Method::POST
                && resource(run)
                && query_is(
                    query,
                    &[
                        ("timeout", "360"),
                        ("memory", "4096"),
                        ("maxTotalChargeUsd", "0.5")
                    ]
                )
        );
        return Ok(Operation::Resume(run));
    }
    ensure!(*method == Method::GET);
    if let Some(store) = path
        .strip_prefix("/v2/key-value-stores/")
        .and_then(|path| path.strip_suffix("/records/INPUT"))
    {
        ensure!(resource(store) && query.is_none());
        return Ok(Operation::Input(store));
    }
    if let Some(dataset) = path
        .strip_prefix("/v2/datasets/")
        .and_then(|path| path.strip_suffix("/items"))
    {
        ensure!(resource(dataset) && query_is(query, &[("clean", "true"), ("limit", "2")]));
        return Ok(Operation::Dataset(dataset));
    }
    anyhow::bail!("unreviewed Apify operation")
}

fn started_input(raw: &[u8]) -> Result<Value> {
    let data: Value = serde_json::from_slice(raw)?;
    let videos = data["videos"]
        .as_array()
        .context("missing selected video")?;
    let [item] = videos.as_slice() else {
        anyhow::bail!("expected one selected video")
    };
    let url = item["url"].as_str().context("missing selected video URL")?;
    let id = url
        .strip_prefix("https://www.youtube.com/watch?v=")
        .context("unreviewed media source")?;
    let nonce_value = data["tubescribeRequestId"]
        .as_str()
        .context("missing request identity")?;
    ensure!(video(id) && nonce(nonce_value));
    ensure!(
        data == json!({
            "videos":[{"url":url}],"storeInKVStore":true,"preferredFormat":"mp4",
            "preferredQuality":"360p","filenameTemplateParts":["title"],
            "transcriptionAndSubtitle":"NONE","tubescribeRequestId":nonce_value,
        })
    );
    Ok(data)
}

fn dataset_row(item: &Value) -> Value {
    let id = item["id"].as_str().filter(|id| video(id));
    let input = item["input"].as_str().filter(|raw| {
        url::Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && matches!(url.host_str(), Some("youtube.com" | "www.youtube.com"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
                && id.is_some_and(|id| url.query() == Some(format!("v={id}").as_str()))
        })
    });
    let file = item["downloadedFileUrl"].as_str().filter(|raw| {
        url::Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str() == Some(HOST)
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url
                    .path()
                    .strip_prefix("/v2/key-value-stores/")
                    .and_then(|path| path.split_once("/records/"))
                    .is_some_and(|(store, key)| {
                        resource(store) && !key.is_empty() && !key.contains('/')
                    })
        })
    });
    json!({"id":id,"input":input.unwrap_or(""),"downloadedFileUrl":file})
}

impl Grants {
    fn admit(&mut self, operation: &Operation<'_>) -> Result<()> {
        match operation {
            Operation::Input(id) => ensure!(self.inputs.contains(*id)),
            Operation::Dataset(id) => ensure!(self.datasets.contains(*id)),
            Operation::Resume(id) => {
                ensure!(self.resumable.contains(*id) && !self.resumed.contains(*id));
                self.resumable.remove(*id);
                self.resumed.insert((*id).to_owned());
            }
            _ => {}
        }
        Ok(())
    }

    fn run(&mut self, run: &Value, requested: Option<&str>, allow_resume: bool) -> Result<Value> {
        let id = run["id"].as_str().context("missing run identity")?;
        ensure!(
            run["actId"] == ACTOR
                && resource(id)
                && requested.is_none_or(|expected| id == expected)
        );
        if let Some(input) = run["defaultKeyValueStoreId"].as_str() {
            ensure!(resource(input));
            self.inputs.insert(input.to_owned());
        }
        if let Some(dataset) = run["defaultDatasetId"].as_str() {
            ensure!(resource(dataset));
            self.datasets.insert(dataset.to_owned());
        }
        if allow_resume {
            self.resumable.remove(id);
            let count = run["stats"]["resurrectCount"].as_u64().unwrap_or(0);
            if run["status"] == "TIMED-OUT"
                && run["finishedAt"].is_string()
                && count < 2
                && !self.resumed.contains(id)
            {
                self.resumable.insert(id.to_owned());
            }
        }
        ensure!(
            self.inputs.len() <= MAX_RESOURCES
                && self.datasets.len() <= MAX_RESOURCES
                && self.resumable.len() + self.resumed.len() <= MAX_RESOURCES
        );
        let fields = [
            "id",
            "actId",
            "status",
            "startedAt",
            "finishedAt",
            "defaultDatasetId",
            "defaultKeyValueStoreId",
            "usageTotalUsd",
            "stats",
            "options",
            "eventUsage",
        ];
        let result: BTreeMap<_, _> = fields.into_iter().map(|name| (name, &run[name])).collect();
        Ok(serde_json::to_value(result)?)
    }

    fn filter(&mut self, operation: Operation<'_>, value: Value) -> Result<Value> {
        match operation {
            Operation::Start => Ok(json!({"data":self.run(&value["data"],None,false)?})),
            Operation::Run(id) => Ok(json!({"data":self.run(&value["data"],Some(id),true)?})),
            Operation::Resume(id) => Ok(json!({"data":self.run(&value["data"],Some(id),false)?})),
            Operation::Probe => {
                let items = value["data"]["items"]
                    .as_array()
                    .context("missing run list")?;
                ensure!(items.len() <= 1 && items.iter().all(|run| run["actId"] == ACTOR));
                Ok(json!({"data":{"items":[]}}))
            }
            Operation::List => {
                let items = value["data"]["items"]
                    .as_array()
                    .context("missing run list")?;
                ensure!(items.len() <= 20);
                let filtered: Result<Vec<_>> =
                    items.iter().map(|run| self.run(run, None, false)).collect();
                Ok(json!({"data":{"items":filtered?}}))
            }
            Operation::Input(_) => Ok(
                match value["tubescribeRequestId"].as_str().filter(|v| nonce(v)) {
                    Some(id) => json!({"tubescribeRequestId":id}),
                    None => json!({}),
                },
            ),
            Operation::Dataset(_) => {
                let items = value.as_array().context("invalid dataset payload")?;
                ensure!(items.len() <= 2);
                let rows: Vec<_> = items.iter().map(dataset_row).collect();
                Ok(json!(rows))
            }
        }
    }
}

pub(crate) async fn forward(
    broker: &Broker,
    req: Req,
    lease: &str,
    id: Uuid,
    host: &str,
) -> Result<Reply> {
    let Route::TubeScribeApify { placeholder } = &broker.policy.route else {
        anyhow::bail!("wrong Apify route");
    };
    ensure!(
        host == HOST && header_one(&req, header::AUTHORIZATION)? == format!("Bearer {placeholder}")
    );
    let started = req.method() == Method::POST && req.uri().path() == RUNS;
    if started {
        ensure!(header_one(&req, header::CONTENT_TYPE)? == "application/json");
    }
    let (parts, body) = req.into_parts();
    let operation = operation(&parts.method, &parts.uri)?;
    let raw = Limited::new(body, 16 * 1024)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("Apify request too large"))?
        .to_bytes();
    let target = parts.uri.path_and_query().context("missing Apify path")?;
    let mut outbound = broker
        .client
        .request(parts.method, format!("https://{HOST}{target}"));
    if started {
        outbound = outbound.json(&started_input(&raw)?);
    } else {
        ensure!(raw.is_empty());
    }
    broker
        .sessions
        .lock()
        .unwrap()
        .apify(lease, |grants| grants.admit(&operation))?;
    let Ok(key) = broker.source.resolve().await else {
        eprintln!("event=tubescribe_apify_source_failed");
        return Ok(deny(502));
    };
    ensure!(!key.is_empty() && !key.chars().any(|c| c.is_whitespace() || c.is_control()));
    ensure!(broker.auth(lease)? == id);
    let Ok(result) = outbound.bearer_auth(key.as_str()).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=tubescribe_apify status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let raw = limited(result, MAX_REPLY).await?;
    let value: Value = serde_json::from_slice(&raw)?;
    ensure!(!value.to_string().contains(key.as_str()));
    let value = broker.sessions.lock().unwrap().apify(lease, |grants| {
        let mut next = grants.clone();
        let result = next.filter(operation, value)?;
        *grants = next;
        Ok(result)
    })?;
    Ok(response(status.as_u16(), value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_checks_one_actor_without_exposing_or_authorizing_recent_runs() {
        let target = format!("{RUNS}?desc=true&limit=1").parse().unwrap();
        let mut grants = Grants::default();
        let probe = || operation(&Method::GET, &target).unwrap();
        assert!(matches!(probe(), Operation::Probe));
        let runs = json!({"data":{"items":[{
            "actId":ACTOR, "id":"AAAAAAAAAAAAAAAAA", "defaultKeyValueStoreId":"BBBBBBBBBBBBBBBBB",
            "defaultDatasetId":"CCCCCCCCCCCCCCCCC"
        }]}});
        assert_eq!(
            grants.filter(probe(), runs.clone()).unwrap(),
            json!({"data":{"items":[]}})
        );
        assert!(
            grants
                .admit(&Operation::Input("BBBBBBBBBBBBBBBBB"))
                .is_err()
        );
        assert!(
            grants
                .admit(&Operation::Dataset("CCCCCCCCCCCCCCCCC"))
                .is_err()
        );
        let mut wrong_actor = runs;
        wrong_actor["data"]["items"][0]["actId"] = json!("wrong-actor");
        assert!(grants.filter(probe(), wrong_actor).is_err());
        let extra = format!("{RUNS}?desc=true&limit=1&offset=1")
            .parse()
            .unwrap();
        assert!(operation(&Method::GET, &extra).is_err());
    }

    #[test]
    fn fixes_actor_route_parameters_and_operation_bounds() {
        let valid = format!(
            "{RUNS}?build=0.0.119&memory=4096&timeout=180&maxTotalChargeUsd=0.5&restartOnError=false&forcePermissionLevel=LIMITED_PERMISSIONS"
        );
        assert!(matches!(
            operation(&Method::POST, &valid.parse().unwrap()),
            Ok(Operation::Start)
        ));
        for changed in [
            valid.replace("0.5", "50"),
            valid.replace(ACTOR, "unreviewed_actor"),
            valid.replace("LIMITED_PERMISSIONS", "FULL_PERMISSIONS"),
            format!("{valid}&token=extra"),
        ] {
            assert!(operation(&Method::POST, &changed.parse().unwrap()).is_err());
        }
        assert!(
            operation(
                &Method::GET,
                &"/v2/key-value-stores/ZZZZZZZZZZZZZZZZZ/records/unrelated"
                    .parse()
                    .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn correlates_access_and_resume_to_an_observed_actor_run() {
        let mut grants = Grants::default();
        let run = "ZZZZZZZZZZZZZZZZZ";
        let input = "AAAAAAAAAAAAAAAAA";
        let dataset = "BBBBBBBBBBBBBBBBB";
        let data = json!({"data":{"id":run,"actId":ACTOR,"status":"TIMED-OUT","finishedAt":"2026-01-01","stats":{"resurrectCount":1},
            "defaultKeyValueStoreId":input,"defaultDatasetId":dataset}});
        assert!(grants.admit(&Operation::Input(input)).is_err());
        assert!(grants.admit(&Operation::Dataset(dataset)).is_err());
        assert!(grants.admit(&Operation::Resume(run)).is_err());
        let mut foreign = data.clone();
        foreign["data"]["actId"] = "foreign".into();
        assert!(grants.filter(Operation::Run(run), foreign).is_err());
        assert!(grants.filter(Operation::Run(run), data.clone()).is_ok());
        assert!(grants.admit(&Operation::Input(input)).is_ok());
        assert!(grants.admit(&Operation::Dataset(dataset)).is_ok());
        assert!(grants.admit(&Operation::Resume(run)).is_ok());
        assert!(grants.filter(Operation::Run(run), data).is_ok());
        assert!(grants.admit(&Operation::Resume(run)).is_err());
        let item = json!({"id":"synthetic12","input":"https://youtube.com/watch?v=synthetic12",
                          "downloadedFileUrl":"https://elsewhere.test/stream?private=value","private":"withheld"});
        let row = dataset_row(&item);
        assert!(row["downloadedFileUrl"].is_null());
        assert!(row.get("private").is_none());
    }
}
