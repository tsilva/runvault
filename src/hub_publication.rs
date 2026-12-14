//! Reviewed regular-file commits and changes to an exact Hub collection item.
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegularFiles {
    expected_parent: String,
    summary: String,
    files: BTreeMap<String, File>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    size: u64,
    sha256: String,
    sample_sha256: String,
}

pub(crate) fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl RegularFiles {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(hex(&self.expected_parent, 40));
        ensure!(!self.summary.is_empty() && !self.summary.chars().any(char::is_control));
        ensure!((1..=32).contains(&self.files.len()));
        for (path, file) in &self.files {
            ensure!(path.split('/').all(crate::hub::name));
            ensure!(hex(&file.sha256, 64) && hex(&file.sample_sha256, 64));
        }
        Ok(())
    }

    fn file(&self, value: &Value, seen: &mut BTreeSet<String>) -> Result<&File> {
        let path = value["path"].as_str().context("missing Hub file path")?;
        ensure!(seen.insert(path.to_owned()));
        self.files.get(path).context("unreviewed Hub file")
    }

    pub(crate) fn preupload(&self, body: &[u8]) -> Result<Vec<u8>> {
        let data: Value = serde_json::from_slice(body)?;
        ensure!(data.as_object().is_some_and(|object| object.len() == 1));
        let files = data["files"]
            .as_array()
            .context("missing preupload files")?;
        ensure!(files.len() == self.files.len());
        let mut seen = BTreeSet::new();
        for row in files {
            let file = self.file(row, &mut seen)?;
            ensure!(row.as_object().is_some_and(|object| object.len() == 3));
            ensure!(row["size"].as_u64() == Some(file.size));
            let sample = STANDARD.decode(row["sample"].as_str().context("missing file sample")?)?;
            ensure!(format!("{:x}", Sha256::digest(sample)) == file.sample_sha256);
        }
        Ok(serde_json::to_vec(&data)?)
    }

    pub(crate) fn commit(&self, body: &[u8]) -> Result<Vec<u8>> {
        let mut rows = std::str::from_utf8(body)?.lines();
        let header: Value = serde_json::from_str(rows.next().context("missing commit header")?)?;
        ensure!(
            header
                == json!({"key":"header","value":{
                    "summary":self.summary,"description":"","parentCommit":self.expected_parent
                }})
        );
        let mut body = serde_json::to_vec(&header)?;
        body.push(b'\n');
        let mut seen = BTreeSet::new();
        for row in rows {
            let row: Value = serde_json::from_str(row)?;
            ensure!(
                row.as_object().is_some_and(|object| object.len() == 2) && row["key"] == "file"
            );
            let value = &row["value"];
            ensure!(value.as_object().is_some_and(|object| object.len() == 3));
            let file = self.file(value, &mut seen)?;
            ensure!(value["encoding"] == "base64");
            let content =
                STANDARD.decode(value["content"].as_str().context("missing file content")?)?;
            ensure!(
                content.len() as u64 == file.size
                    && format!("{:x}", Sha256::digest(content)) == file.sha256
            );
            serde_json::to_writer(&mut body, &row)?;
            body.push(b'\n');
        }
        ensure!(seen.len() == self.files.len());
        Ok(body)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CollectionChange {
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    pub(crate) first: bool,
}

impl CollectionChange {
    pub(crate) fn append(&self, body: &[u8], repo: &str, kind: &str) -> Result<Vec<u8>> {
        let mut expected = json!({"item":{"id":repo,"type":kind}});
        if let Some(note) = &self.note {
            expected["note"] = json!(note);
        }
        ensure!(serde_json::from_slice::<Value>(body)? == expected);
        Ok(serde_json::to_vec(&expected)?)
    }

    pub(crate) fn find_item(
        &self,
        reply: &[u8],
        collection: &str,
        owner: &str,
        repo: &str,
        kind: &str,
    ) -> Result<Option<String>> {
        let data: Value = serde_json::from_slice(reply)?;
        let account = data["owner"]
            .as_str()
            .or_else(|| data["owner"]["name"].as_str());
        ensure!(data["slug"] == collection && account == Some(owner) && data["private"] == false);
        let items = data["items"]
            .as_array()
            .context("missing collection items")?;
        let mut found = items
            .iter()
            .filter(|item| item["id"] == repo && item["type"] == kind);
        let Some(item) = found.next() else {
            return Ok(None);
        };
        ensure!(found.next().is_none());
        let id = item["_id"].as_str().context("missing collection item ID")?;
        ensure!(hex(id, 24));
        Ok(Some(id.into()))
    }
}
