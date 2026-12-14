//! A single HTTP request over an existing OpenSSH master. No local TCP forward.
use crate::policy::{Route, word};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{net::UnixStream, process::Command, time::timeout};

pub(crate) fn private_socket_parent(socket: &Path, uid: u32) -> Result<()> {
    let dir = socket.parent().context("missing signing socket parent")?;
    let info = dir.symlink_metadata()?;
    ensure!(
        dir.canonicalize()? == dir
            && info.is_dir()
            && info.uid() == uid
            && info.mode() & 0o077 == 0
    );
    Ok(())
}

pub(crate) async fn connect_private_socket(socket: &Path, uid: u32) -> Result<UnixStream> {
    private_socket_parent(socket, uid)?;
    let info = socket.symlink_metadata()?;
    ensure!(info.file_type().is_socket() && info.uid() == uid && info.mode() & 0o077 == 0);
    let stream = timeout(Duration::from_secs(2), UnixStream::connect(socket)).await??;
    ensure!(stream.peer_cred()?.uid() == uid);
    Ok(stream)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedSsh {
    pub alias: String,
    pub control: PathBuf,
}
impl ManagedSsh {
    pub fn validate(&self) -> Result<()> {
        ensure!(word(&self.alias) && !self.alias.starts_with('-'));
        ensure!(
            self.control.is_absolute()
                && self
                    .control
                    .parent()
                    .is_some_and(|p| p.canonicalize().is_ok_and(|v| v == p))
        );
        Ok(())
    }
    pub async fn forward(
        &self,
        route: &Route,
        request: reqwest::Request,
    ) -> Result<(StatusCode, Vec<u8>)> {
        self.validate()?;
        let (Route::DstackStatus { endpoint, .. }
        | Route::DstackAdmission { endpoint, .. }
        | Route::DstackFollow { endpoint, .. }) = route
        else {
            anyhow::bail!("unsupported transport")
        };
        let meta = self.control.symlink_metadata()?;
        ensure!(
            meta.file_type().is_socket()
                && meta.uid() == self.control.parent().unwrap().metadata()?.uid()
        );
        let mut process = Command::new("/usr/bin/ssh");
        process
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .args(["-o", "BatchMode=yes", "-o", "ControlMaster=no", "-S"])
            .arg(&self.control)
            .arg("-W")
            .arg(endpoint.to_string())
            .arg(&self.alias);
        exchange(process, route, request).await
    }
}
async fn exchange(
    mut process: Command,
    route: &Route,
    request: reqwest::Request,
) -> Result<(StatusCode, Vec<u8>)> {
    ensure!(request.method() == hyper::Method::POST && request.url().query().is_none());
    ensure!(
        request.url().as_str() == route.url()
            || (matches!(route, Route::DstackAdmission { .. })
                && request.url().as_str()
                    == format!("http://{}{}", route.authority(), request.url().path()))
    );
    let path = request.url().path();
    let mut outbound = Request::post(path)
        .header(header::HOST, route.authority())
        .header(header::CONNECTION, "close");
    for name in [
        header::AUTHORIZATION,
        header::CONTENT_TYPE,
        header::HeaderName::from_static("x-api-version"),
    ] {
        outbound = outbound.header(
            &name,
            request.headers().get(&name).context("missing header")?,
        );
    }
    let body = request
        .body()
        .and_then(|b| b.as_bytes())
        .context("missing body")?;
    let outbound = outbound.body(Full::new(Bytes::copy_from_slice(body)))?;
    let mut child = process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let io = tokio::io::join(
        child.stdout.take().context("stdout")?,
        child.stdin.take().context("stdin")?,
    );
    let response = timeout(
        Duration::from_secs(if matches!(route, Route::DstackStatus { .. }) {
            10
        } else {
            28
        }),
        async {
            let (mut client, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
            let send = async {
                let response = client.send_request(outbound).await?;
                let status = response.status();
                let raw = Limited::new(
                    response.into_body(),
                    if matches!(route, Route::DstackStatus { .. }) {
                        4 * 1024 * 1024
                    } else {
                        32 * 1024 * 1024
                    },
                )
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("response bound"))?
                .to_bytes();
                Ok::<_, anyhow::Error>((status, raw.to_vec()))
            };
            let worker = tokio::spawn(connection);
            let result = send.await;
            worker.abort();
            let _ = worker.await;
            result
        },
    )
    .await;
    let _ = child.kill().await;
    response?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn single_status_over_private_stdio() {
        let route = Route::DstackStatus {
            endpoint: "127.0.0.1:19091".parse().unwrap(),
            project: "dev".into(),
        };
        let upstream = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(route.url())
            .bearer_auth("synthetic-value")
            .header("x-api-version", "0.20.28")
            .header("cookie", "never")
            .json(&serde_json::json!({"run_name":"fixture"}))
            .build()
            .unwrap();
        let mut cmd = Command::new("python3");
        cmd.args([
            "-I",
            "-S",
            "-c",
            r#"
import sys,json
assert all("synthetic-value" not in a for a in sys.argv)
i=sys.stdin.buffer
assert i.readline()==b"POST /api/project/dev/runs/get HTTP/1.1\r\n"
headers=dict(line.decode().strip().lower().split(": ",1) for line in iter(i.readline,b"\r\n"))
assert headers['authorization']=='bearer synthetic-value'
assert 'cookie' not in headers and 'proxy-authorization' not in headers
assert json.loads(i.read(int(headers['content-length'])))==dict(run_name='fixture')
sys.stdout.buffer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
"#,
        ]);
        let (status, response) = exchange(cmd, &route, upstream).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(response, b"{}");
    }
}
