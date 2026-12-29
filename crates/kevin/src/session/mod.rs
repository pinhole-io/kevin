//! Session handle and control surfaces (computer-use, CDP browser, shell/files, live view, events).

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use kevin_proto::v1::kevin_daemon_client::KevinDaemonClient;
use kevin_proto::v1::{
    self, CreateLiveViewRequest, DeleteFileRequest, ExecRequest, ListDirRequest, PongResponse,
    ReadFileRequest, RestartBrowserRequest, RevokeLiveViewRequest, ScreenshotRequest,
    SessionIdRequest, SnapshotSessionRequest, UploadFileChunk, WaitForBrowserReadyRequest,
    WaitForSettleRequest, WaitForWindowTitleRequest, WriteClipboardRequest, WriteFileRequest,
};
use kevin_proto::{SessionId, SnapshotId};
use tonic::transport::Channel;

use crate::action::Action;
use crate::error::{Error, ErrorCode, Result};
use crate::spec::{ExecCommand, ImageFormat, ScreenshotOptions};

mod types;
mod wait;

pub use types::{EventStream, LiveView, OperationHandle, SessionArtifacts};

/// Cloneable handle to a running Kevin microVM session.
///
/// Dropping a `Session` does **not** terminate the underlying VM. Use [`Session::terminate`]
/// or rely on the session TTL configured in [`crate::SessionSpec`].
#[derive(Debug, Clone)]
pub struct Session {
    id: SessionId,
    info: v1::SessionInfo,
    rpc: KevinDaemonClient<Channel>,
}

/// Captured desktop image bytes and metadata.
#[derive(Debug, Clone)]
pub struct Screenshot {
    /// Encoded PNG or JPEG bytes.
    pub data: Bytes,
    /// Output format.
    pub format: ImageFormat,
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// Optional local artifact path if recorded by `kevind`.
    pub artifact_path: Option<String>,
}

impl Screenshot {
    pub(crate) fn from_proto(resp: v1::ScreenshotResponse) -> Self {
        let format = if resp.format == v1::ImageFormat::Jpeg as i32 {
            ImageFormat::Jpeg { quality: 85 }
        } else {
            ImageFormat::Png
        };
        Self {
            data: Bytes::from(resp.data),
            format,
            width: resp.width,
            height: resp.height,
            artifact_path: (!resp.artifact_path.is_empty()).then_some(resp.artifact_path),
        }
    }
}

/// Result of dispatching a computer-use [`Action`].
#[derive(Debug, Clone)]
pub struct ActionOutcome {
    /// Cursor X coordinate after the action.
    pub cursor_x: u32,
    /// Cursor Y coordinate after the action.
    pub cursor_y: u32,
    /// Automatic post-action screenshot when `screenshot_per_action` is enabled or `Action::Screenshot` ran.
    pub screenshot: Option<Screenshot>,
    /// Monotonic event sequence number in `events.jsonl`.
    pub event_seq: u64,
}

/// Result of executing a command inside the guest VM.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    /// Process exit code (`0` on success).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Bytes,
    /// Captured standard error bytes.
    pub stderr: Bytes,
    /// Whether the command was killed after exceeding its timeout.
    pub timed_out: bool,
}

impl ExecOutput {
    /// Decodes `stdout` as lossy UTF-8.
    #[must_use]
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Decodes `stderr` as lossy UTF-8.
    #[must_use]
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    /// Returns this output when the guest command finished with exit code 0.
    ///
    /// A timeout or a non-zero exit becomes [`ErrorCode::Internal`]. The message
    /// includes `label` and the captured stderr.
    pub fn ensure_success(self, label: &str) -> Result<Self> {
        if self.timed_out {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("{label} timed out: {}", self.stderr_lossy()),
                true,
            ));
        }
        if self.exit_code != 0 {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("{label} exited {}: {}", self.exit_code, self.stderr_lossy()),
                false,
            ));
        }
        Ok(self)
    }
}

/// Control surface for the guest Chromium instance over Chrome DevTools Protocol (CDP).
#[derive(Debug, Clone)]
pub struct BrowserHandle {
    session_id: SessionId,
    rpc: KevinDaemonClient<Channel>,
}

impl BrowserHandle {
    /// Returns a host-reachable CDP WebSocket URL compatible with `chromiumoxide` and Playwright `connectOverCDP`.
    pub async fn cdp_ws_url(&self) -> Result<String> {
        Ok(self.info().await?.cdp_ws_url)
    }

    /// Fetches full browser endpoints including HTTP `/json/version` URL and guest downloads directory.
    pub async fn info(&self) -> Result<v1::BrowserInfo> {
        let mut client = self.rpc.clone();
        let resp = client
            .get_browser_info(SessionIdRequest {
                session_id: self.session_id.as_str().to_owned(),
            })
            .await?;
        Ok(resp.into_inner())
    }

    /// Restarts Chromium inside the guest without rebooting the microVM.
    pub async fn restart(&self, start_url: Option<&str>) -> Result<v1::BrowserInfo> {
        let mut client = self.rpc.clone();
        let resp = client
            .restart_browser(RestartBrowserRequest {
                session_id: self.session_id.as_str().to_owned(),
                start_url: start_url.unwrap_or_default().to_owned(),
            })
            .await?;
        Ok(resp.into_inner())
    }
}

/// Control surface for reading, writing, listing, streaming, and deleting guest files.
#[derive(Debug, Clone)]
pub struct FilesHandle {
    session_id: SessionId,
    rpc: KevinDaemonClient<Channel>,
}

impl FilesHandle {
    /// Reads an entire guest file into memory.
    pub async fn read(&self, path: impl Into<String>) -> Result<Bytes> {
        let mut client = self.rpc.clone();
        let resp = client
            .read_file(ReadFileRequest {
                session_id: self.session_id.as_str().to_owned(),
                path: path.into(),
            })
            .await?
            .into_inner();
        Ok(Bytes::from(resp.data))
    }

    /// Writes `bytes` to `path` inside the guest with default mode `0o644`.
    pub async fn write(&self, path: impl Into<String>, bytes: &[u8]) -> Result<()> {
        self.write_with_mode(path, bytes, 0o644).await
    }

    /// Writes `bytes` to `path` inside the guest with explicit POSIX file permissions.
    pub async fn write_with_mode(
        &self,
        path: impl Into<String>,
        bytes: &[u8],
        mode: u32,
    ) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .write_file(WriteFileRequest {
                session_id: self.session_id.as_str().to_owned(),
                path: path.into(),
                data: bytes.to_vec(),
                mode,
            })
            .await?;
        Ok(())
    }

    /// Lists directory entries inside the guest.
    pub async fn list(&self, path: impl Into<String>) -> Result<Vec<v1::DirEntry>> {
        let mut client = self.rpc.clone();
        let resp = client
            .list_dir(ListDirRequest {
                session_id: self.session_id.as_str().to_owned(),
                path: path.into(),
            })
            .await?
            .into_inner();
        Ok(resp.entries)
    }

    /// Deletes a file or directory inside the guest.
    pub async fn delete(&self, path: impl Into<String>, recursive: bool) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .delete_file(DeleteFileRequest {
                session_id: self.session_id.as_str().to_owned(),
                path: path.into(),
                recursive,
            })
            .await?;
        Ok(())
    }

    /// Uploads a large byte payload as chunked gRPC frames.
    pub async fn upload_stream(
        &self,
        path: impl Into<String>,
        data: &[u8],
        mode: u32,
    ) -> Result<()> {
        let session_id = self.session_id.as_str().to_owned();
        let path = path.into();
        let chunks: Vec<UploadFileChunk> = if data.is_empty() {
            vec![UploadFileChunk {
                session_id,
                path,
                mode,
                data: Vec::new(),
            }]
        } else {
            data.chunks(64 * 1024)
                .map(|chunk| UploadFileChunk {
                    session_id: session_id.clone(),
                    path: path.clone(),
                    mode,
                    data: chunk.to_vec(),
                })
                .collect()
        };
        let mut client = self.rpc.clone();
        client
            .upload_file(futures_util::stream::iter(chunks))
            .await?;
        Ok(())
    }

    /// Downloads a guest file as a stream of byte chunks and concatenates it.
    pub async fn download_stream(&self, path: impl Into<String>) -> Result<Bytes> {
        let mut client = self.rpc.clone();
        let mut stream = client
            .download_file(ReadFileRequest {
                session_id: self.session_id.as_str().to_owned(),
                path: path.into(),
            })
            .await?
            .into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.message().await? {
            out.extend_from_slice(&chunk.data);
        }
        Ok(Bytes::from(out))
    }
}

/// Builder for minting a short-lived live view WebSocket token.
#[derive(Debug, Clone)]
pub struct LiveViewBuilder {
    session_id: SessionId,
    rpc: KevinDaemonClient<Channel>,
    interactive: bool,
    ttl: Duration,
}

impl LiveViewBuilder {
    /// Grants interactive mouse and keyboard control to the live-view viewer (pauses agent input).
    #[must_use]
    pub const fn interactive(mut self) -> Self {
        self.interactive = true;
        self
    }

    /// Restricts the live-view viewer to read-only observation (default).
    #[must_use]
    pub const fn view_only(mut self) -> Self {
        self.interactive = false;
        self
    }

    /// Sets the expiration TTL for the issued view token (capped at 15 minutes by `kevind`).
    #[must_use]
    pub const fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Mints the live view token from `kevind`.
    pub async fn create(self) -> Result<LiveView> {
        let mut client = self.rpc.clone();
        let resp = client
            .create_live_view(CreateLiveViewRequest {
                session_id: self.session_id.as_str().to_owned(),
                interactive: self.interactive,
                ttl_secs: self.ttl.as_secs().clamp(1, 900),
            })
            .await?
            .into_inner();
        Ok(LiveView {
            session_id: self.session_id,
            token_id: resp.token_id,
            ws_url: resp.ws_url,
            view_url: resp.view_url,
            interactive: resp.interactive,
            rpc: self.rpc,
        })
    }
}

impl std::future::IntoFuture for LiveViewBuilder {
    type Output = Result<LiveView>;
    type IntoFuture = Pin<Box<dyn std::future::Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.create())
    }
}
