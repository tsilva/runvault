//! Signed Hugging Face LFS transfers for a pre-reviewed GradLab publication.
use crate::{
    hub::HOST,
    hub_publication::{CollectionChange, RegularFiles, hex},
    server::{Broker, Reply, Req, deny, full, header_one},
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Method, Response, body::Frame, header};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const BLOB_HOST: &str = "hf-hub-lfs-us-east-1.s3-accelerate.amazonaws.com";
const MAX_OBJECTS: usize = 32;
const MAX_PARTS: usize = 128;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    repository: String,
    repo_type: RepoType,
    #[serde(default)]
    objects: Vec<Object>,
    #[serde(default)]
    collection: Option<String>,
    #[serde(default)]
    regular_files: Option<RegularFiles>,
    #[serde(default)]
    collection_change: Option<CollectionChange>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RepoType {
    Model,
    Dataset,
    Space,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Object {
    oid: String,
    size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Grant {
    Upload(u64),
    Complete { oid: String, parts: usize },
    Verify { oid: String, size: u64 },
    CollectionFirst,
}

fn url(value: &str, host: &str) -> Result<url::Url> {
    let url = url::Url::parse(value)?;
    ensure!(
        value.len() <= 16_384
            && url.as_str() == value
            && url.scheme() == "https"
            && url.host_str() == Some(host)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    );
    Ok(url)
}

impl Publication {
    pub(crate) fn validate(&self, owner: &str) -> Result<()> {
        ensure!(crate::hub::name(&self.repository));
        if let Some(collection) = &self.collection {
            let (namespace, slug) = collection
                .split_once('/')
                .context("missing collection namespace")?;
            ensure!(namespace == owner && crate::hub::name(slug));
        }
        ensure!(self.objects.len() <= MAX_OBJECTS);
        ensure!(!self.objects.is_empty() || self.regular_files.is_some());
        if let Some(files) = &self.regular_files {
            ensure!(self.objects.is_empty());
            files.validate()?;
        }
        if let Some(change) = &self.collection_change {
            ensure!(
                self.collection.is_some()
                    && (!change.first || matches!(self.repo_type, RepoType::Space))
            );
        }
        ensure!(
            self.objects
                .iter()
                .all(|object| hex(&object.oid, 64) && object.size > 0)
        );
        ensure!(
            self.objects
                .iter()
                .map(|object| &object.oid)
                .collect::<BTreeSet<_>>()
                .len()
                == self.objects.len()
        );
        Ok(())
    }

    fn kind(&self) -> (&'static str, &'static str) {
        match self.repo_type {
            RepoType::Model => ("model", "models"),
            RepoType::Dataset => ("dataset", "datasets"),
            RepoType::Space => ("space", "spaces"),
        }
    }

    fn prefix(&self, owner: &str) -> String {
        let (_, kind) = self.kind();
        format!("/api/{kind}/{owner}/{}", self.repository)
    }

    fn git_lfs(&self, owner: &str) -> String {
        let prefix = match self.repo_type {
            RepoType::Model => "",
            RepoType::Dataset => "/datasets",
            RepoType::Space => "/spaces",
        };
        format!("{prefix}/{owner}/{}.git/info/lfs/objects/", self.repository)
    }

    pub(crate) fn is_batch(&self, path: &str, owner: &str) -> bool {
        !self.objects.is_empty() && path == format!("{}batch", self.git_lfs(owner))
    }

    fn collection_path(&self) -> Option<String> {
        self.collection
            .as_ref()
            .map(|slug| format!("/api/collections/{slug}"))
    }

    fn collection_items(&self) -> Option<String> {
        self.collection_path().map(|path| format!("{path}/items"))
    }

    fn append_item(&self, path: &str) -> bool {
        self.collection_change.is_some() && self.collection_items().as_deref() == Some(path)
    }

    fn move_item(&self, path: &str) -> bool {
        self.collection_change
            .as_ref()
            .is_some_and(|change| change.first)
            && self.collection_items().is_some_and(|items| {
                path.strip_prefix(&items)
                    .and_then(|item| item.strip_prefix('/'))
                    .is_some_and(|id| hex(id, 24))
            })
    }

    pub(crate) fn has_lfs(&self) -> bool {
        !self.objects.is_empty()
    }

    pub(crate) fn can_move_collection_item(&self) -> bool {
        self.collection_change
            .as_ref()
            .is_some_and(|change| change.first)
    }

    pub(crate) fn validate_write(
        &self,
        path: &str,
        method: &Method,
        owner: &str,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if *method == Method::PATCH && self.move_item(path) {
            let expected = serde_json::json!({"position":0});
            ensure!(serde_json::from_slice::<Value>(body)? == expected);
            return Ok(Some(serde_json::to_vec(&expected)?));
        }
        if *method == Method::POST && self.append_item(path) {
            let repo = format!("{owner}/{}", self.repository);
            return Ok(Some(self.collection_change.as_ref().unwrap().append(
                body,
                &repo,
                self.kind().0,
            )?));
        }
        if let Some(files) = &self.regular_files {
            let root = self.prefix(owner);
            match path.strip_prefix(&root) {
                Some("/preupload/main") => return Ok(Some(files.preupload(body)?)),
                Some("/commit/main") => return Ok(Some(files.commit(body)?)),
                _ => {}
            }
        }
        Ok(None)
    }

    pub(crate) fn collection_grants(
        &self,
        path: &str,
        method: &Method,
        owner: &str,
        reply: &[u8],
    ) -> Result<BTreeMap<String, Grant>> {
        let mut grants = BTreeMap::new();
        let Some(change) = &self.collection_change else {
            return Ok(grants);
        };
        let append = *method == Method::POST && self.append_item(path);
        let read = *method == Method::GET && self.collection_path().as_deref() == Some(path);
        if append || (read && change.first) {
            let repo = format!("{owner}/{}", self.repository);
            let item = change.find_item(
                reply,
                self.collection.as_ref().unwrap(),
                owner,
                &repo,
                self.kind().0,
            )?;
            ensure!(!append || item.is_some());
            if let Some(item) = item.filter(|_| change.first) {
                let items = self.collection_items().unwrap();
                grants.insert(
                    format!("https://{HOST}{items}/{item}"),
                    Grant::CollectionFirst,
                );
            }
        }
        Ok(grants)
    }

    pub(crate) fn admits(&self, path: &str, method: &Method, owner: &str) -> bool {
        let root = self.prefix(owner);
        match *method {
            Method::GET => {
                path == crate::hub::IDENTITY
                    || path == root
                    || self.collection_path().as_deref() == Some(path)
                    || path.strip_prefix(root.as_str()).is_some_and(|suffix| {
                        ["/tree/", "/revision/"].iter().any(|prefix| {
                            suffix
                                .strip_prefix(prefix)
                                .is_some_and(crate::hub::revision)
                        })
                    })
            }
            Method::POST => {
                if self.append_item(path) {
                    return true;
                }
                if self.regular_files.is_some() {
                    return matches!(
                        path.strip_prefix(&root),
                        Some("/preupload/main" | "/commit/main")
                    );
                }
                self.is_batch(path, owner)
                    || matches!(path, "/api/repos/create" | "/api/validate-yaml")
                    || path.strip_prefix(root.as_str()).is_some_and(|suffix| {
                        ["/preupload/", "/commit/", "/paths-info/"]
                            .iter()
                            .any(|prefix| {
                                suffix
                                    .strip_prefix(prefix)
                                    .is_some_and(crate::hub::revision)
                            })
                    })
            }
            Method::PATCH => self.move_item(path),
            _ => false,
        }
    }

    pub(crate) fn validate_create(&self, owner: &str, data: &Value) -> Result<()> {
        let (kind, _) = self.kind();
        let declared_kind = data["type"].as_str().unwrap_or("model");
        ensure!(
            data["organization"] == owner
                && data["name"] == self.repository
                && declared_kind == kind
        );
        Ok(())
    }

    fn batch_objects(&self, body: &[u8]) -> Result<BTreeSet<Object>> {
        let parsed: Value = serde_json::from_slice(body)?;
        ensure!(parsed["operation"] == "upload");
        let list: Vec<Object> = serde_json::from_value(parsed["objects"].clone())?;
        ensure!((1..=MAX_OBJECTS).contains(&list.len()));
        ensure!(list.iter().all(|object| self.objects.contains(object)));
        let size = list.len();
        let unique: BTreeSet<_> = list.into_iter().collect();
        ensure!(unique.len() == size);
        Ok(unique)
    }

    fn signed_put(&self, href: &str, oid: &str) -> Result<()> {
        let target = url(href, BLOB_HOST)?;
        let parts: Vec<_> = target.path().split('/').collect();
        let ["", "repos", prefix, sub_prefix, bucket, object] = parts.as_slice() else {
            anyhow::bail!("unexpected LFS payload path");
        };
        ensure!(hex(prefix, 2) && hex(sub_prefix, 2) && hex(bucket, 64) && *object == oid);
        let mut queries = BTreeMap::new();
        for (key, value) in target.query_pairs() {
            ensure!(
                queries
                    .insert(key.into_owned(), value.into_owned())
                    .is_none()
            );
        }
        ensure!(
            queries
                .get("X-Amz-Algorithm")
                .is_some_and(|value| value == "AWS4-HMAC-SHA256")
        );
        ensure!(
            queries
                .get("X-Amz-Signature")
                .is_some_and(|value| hex(value, 64))
        );
        Ok(())
    }

    pub(crate) fn grants(
        &self,
        owner: &str,
        request: &[u8],
        reply: &[u8],
    ) -> Result<BTreeMap<String, Grant>> {
        let expected = self.batch_objects(request)?;
        let decoded: Value = serde_json::from_slice(reply)?;
        let entries = decoded["objects"]
            .as_array()
            .context("missing LFS result objects")?;
        ensure!(entries.len() == expected.len());
        let mut seen = BTreeSet::new();
        let mut grants = BTreeMap::new();
        for entry in entries {
            let oid = entry["oid"]
                .as_str()
                .context("missing LFS object ID")?
                .to_owned();
            let size = entry["size"].as_u64().context("missing LFS size")?;
            let object = Object { oid, size };
            ensure!(expected.contains(&object) && seen.insert(object.clone()));
            let Some(actions) = entry.get("actions").filter(|value| !value.is_null()) else {
                continue;
            };
            let actions = actions.as_object().context("invalid LFS actions")?;
            let action = actions.get("upload").context("missing LFS upload action")?;
            let href = action["href"]
                .as_str()
                .context("missing LFS upload target")?;
            let headers = action.get("header").and_then(Value::as_object);
            if let Some(chunk) = headers.and_then(|headers| headers.get("chunk_size")) {
                let chunk = chunk
                    .as_u64()
                    .or_else(|| chunk.as_str()?.parse().ok())
                    .context("invalid LFS chunk")?;
                ensure!(chunk > 0);
                let parts = usize::try_from(size.div_ceil(chunk))?;
                ensure!((1..=MAX_PARTS).contains(&parts));
                let headers = headers.unwrap();
                let part_count = headers
                    .keys()
                    .filter(|key| key.bytes().all(|byte| byte.is_ascii_digit()))
                    .count();
                ensure!(part_count == parts);
                for part in 1..=parts {
                    let part_url = headers
                        .get(&part.to_string())
                        .and_then(Value::as_str)
                        .context("missing LFS part URL")?;
                    self.signed_put(part_url, &object.oid)?;
                    let count = chunk.min(size - (part as u64 - 1) * chunk);
                    ensure!(
                        grants
                            .insert(part_url.into(), Grant::Upload(count))
                            .is_none()
                    );
                }
                let completion = url(href, HOST)?;
                ensure!(completion.path().starts_with("/api/"));
                ensure!(
                    grants
                        .insert(
                            href.into(),
                            Grant::Complete {
                                oid: object.oid.clone(),
                                parts
                            }
                        )
                        .is_none()
                );
            } else {
                self.signed_put(href, &object.oid)?;
                ensure!(grants.insert(href.into(), Grant::Upload(size)).is_none());
            }
            if let Some(verify) = actions.get("verify") {
                let href = verify["href"]
                    .as_str()
                    .context("missing LFS verify endpoint")?;
                let target = url(href, HOST)?;
                ensure!(target.path() == format!("{}verify", self.git_lfs(owner)));
                ensure!(
                    grants
                        .insert(
                            href.into(),
                            Grant::Verify {
                                oid: object.oid,
                                size
                            }
                        )
                        .is_none()
                );
            }
        }
        Ok(grants)
    }

    pub(crate) fn check_batch(&self, body: &[u8]) -> Result<()> {
        self.batch_objects(body).map(|_| ())
    }
}

impl Grant {
    pub(crate) fn check_post(&self, body: &[u8]) -> Result<()> {
        let data: Value = serde_json::from_slice(body)?;
        match self {
            Self::Verify { oid, size } => {
                ensure!(data == serde_json::json!({"oid":oid,"size":size}))
            }
            Self::Complete { oid, parts } => {
                let records = data["parts"]
                    .as_array()
                    .context("missing LFS part results")?;
                ensure!(
                    data["oid"] == *oid
                        && records.len() == *parts
                        && data.as_object().is_some_and(|body| body.len() == 2)
                );
                for (index, record) in records.iter().enumerate() {
                    ensure!(
                        record["partNumber"] == index + 1
                            && record["etag"].as_str().is_some_and(|tag| {
                                let tag = tag.trim_matches('"');
                                hex(tag, 32) || hex(tag, 64)
                            })
                    );
                }
            }
            Self::Upload(_) | Self::CollectionFirst => anyhow::bail!("invalid Hub POST grant"),
        }
        Ok(())
    }
}

pub(crate) async fn upload(broker: &Broker, req: Req, lease: &str) -> Result<Reply> {
    ensure!(req.method() == Method::PUT);
    for name in [
        header::AUTHORIZATION,
        header::COOKIE,
        header::PROXY_AUTHORIZATION,
        header::CONTENT_ENCODING,
    ] {
        ensure!(!req.headers().contains_key(name));
    }
    let path = req
        .uri()
        .path_and_query()
        .context("missing LFS upload path")?;
    let target = format!("https://{BLOB_HOST}{path}");
    let target = url(&target, BLOB_HOST)?;
    let grant = broker
        .sessions
        .lock()
        .unwrap()
        .hub_grant(lease, target.as_str())?;
    let Grant::Upload(size) = grant.context("unissued LFS upload target")? else {
        anyhow::bail!("LFS upload grant requires a size");
    };
    ensure!(header_one(&req, header::CONTENT_LENGTH)?.parse::<u64>()? == size);
    let mut outbound = broker
        .client
        .put(target)
        .header(header::CONTENT_LENGTH, size);
    if req.headers().contains_key(header::CONTENT_TYPE) {
        outbound = outbound.header(
            header::CONTENT_TYPE,
            header_one(&req, header::CONTENT_TYPE)?,
        );
    }
    let body = req
        .into_body()
        .map_frame(|frame| Frame::data(frame.into_data().unwrap_or_default()));
    broker.auth(lease)?;
    let Ok(result) = outbound.body(reqwest::Body::wrap(body)).send().await else {
        return Ok(deny(502));
    };
    let status = result.status();
    eprintln!("event=gradlab_hub_lfs status={}", status.as_u16());
    if !status.is_success() {
        return Ok(deny(if status.is_redirection() {
            502
        } else {
            status.as_u16()
        }));
    }
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(etag) = result.headers().get(header::ETAG) {
        let tag = etag.to_str()?.trim_matches('"');
        ensure!(hex(tag, 32) || hex(tag, 64));
        reply = reply.header(header::ETAG, etag);
    }
    Ok(reply.body(full(Bytes::new()))?)
}
