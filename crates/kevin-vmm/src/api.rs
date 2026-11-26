//! Async HTTP/1.1-over-Unix-socket client for the Firecracker management API.

use std::path::{Path, PathBuf};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::net::UnixStream;
use tokio::time::{Instant, sleep, timeout};

use crate::error::VmmError;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Thin async client targeting one Firecracker `--api-sock` Unix socket.
#[derive(Debug, Clone)]
pub struct FirecrackerApiClient {
    socket_path: PathBuf,
}

impl FirecrackerApiClient {
    /// Creates a client bound to `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Waits until the Firecracker API Unix socket exists and accepts connections.
    pub async fn wait_ready(&self, max_wait: Duration) -> Result<(), VmmError> {
        let deadline = Instant::now() + max_wait;
        while Instant::now() < deadline {
            if self.socket_path.exists() && UnixStream::connect(&self.socket_path).await.is_ok() {
                return Ok(());
            }
            sleep(Duration::from_millis(15)).await;
        }
        Err(VmmError::TimedOut(max_wait.as_millis() as u64))
    }

    /// Sends a `GET` request to `endpoint` and returns the raw response body.
    pub async fn get(&self, endpoint: &str) -> Result<Bytes, VmmError> {
        self.request(Method::GET, endpoint, None).await
    }

    /// Sends a JSON `PUT` request to `endpoint`.
    pub async fn put_json<T: Serialize>(&self, endpoint: &str, body: &T) -> Result<(), VmmError> {
        let encoded = serde_json::to_vec(body).map_err(|err| VmmError::Api {
            endpoint: endpoint.to_owned(),
            message: format!("serialize body failed: {err}"),
        })?;
        let _ = self
            .request(Method::PUT, endpoint, Some(Bytes::from(encoded)))
            .await?;
        Ok(())
    }

    /// Sends a JSON `PATCH` request to `endpoint`.
    pub async fn patch_json<T: Serialize>(&self, endpoint: &str, body: &T) -> Result<(), VmmError> {
        let encoded = serde_json::to_vec(body).map_err(|err| VmmError::Api {
            endpoint: endpoint.to_owned(),
            message: format!("serialize body failed: {err}"),
        })?;
        let _ = self
            .request(Method::PATCH, endpoint, Some(Bytes::from(encoded)))
            .await?;
        Ok(())
    }

    async fn request(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Bytes>,
    ) -> Result<Bytes, VmmError> {
        timeout(
            API_REQUEST_TIMEOUT,
            self.request_inner(method, endpoint, body),
        )
        .await
        .map_err(|_| VmmError::TimedOut(API_REQUEST_TIMEOUT.as_millis() as u64))?
    }

    async fn request_inner(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Bytes>,
    ) -> Result<Bytes, VmmError> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| VmmError::io(&self.socket_path, err))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|err| VmmError::Api {
                    endpoint: endpoint.to_owned(),
                    message: format!("http1 handshake failed: {err}"),
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = body.unwrap_or_default();
        let req = Request::builder()
            .method(method)
            .uri(format!("http://localhost{endpoint}"))
            .header("host", "localhost")
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(Full::new(payload))
            .map_err(|err| VmmError::Api {
                endpoint: endpoint.to_owned(),
                message: format!("request build failed: {err}"),
            })?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| VmmError::Api {
                endpoint: endpoint.to_owned(),
                message: format!("request failed: {err}"),
            })?;
        let status = resp.status();
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|err| VmmError::Api {
                endpoint: endpoint.to_owned(),
                message: format!("read response failed: {err}"),
            })?
            .to_bytes();
        if collected.len() > MAX_RESPONSE_BYTES {
            return Err(VmmError::Api {
                endpoint: endpoint.to_owned(),
                message: "Firecracker API response exceeded 1 MiB safety cap".to_owned(),
            });
        }
        if !status.is_success() {
            return Err(VmmError::Api {
                endpoint: endpoint.to_owned(),
                message: format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&collected).trim()
                ),
            });
        }
        Ok(collected)
    }

    /// Returns the socket path for diagnostics.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}
