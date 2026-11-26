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

impl Session {
    pub(crate) fn new(info: v1::SessionInfo, rpc: KevinDaemonClient<Channel>) -> Result<Self> {
        let id = SessionId::parse(info.session_id.clone())?;
        Ok(Self { id, info, rpc })
    }

    /// Returns the validated [`SessionId`].
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// Returns the image tag this session was booted from.
    #[must_use]
    pub fn image(&self) -> &str {
        &self.info.image
    }

    /// Returns the pinned kernel version recorded for this session.
    #[must_use]
    pub fn kernel(&self) -> &str {
        &self.info.kernel
    }

    /// Returns `true` if this session was served from the warm pool.
    #[must_use]
    pub fn from_warm_pool(&self) -> bool {
        self.info.from_warm_pool
    }

    /// Fetches fresh session metadata from `kevind`.
    pub async fn inspect(&self) -> Result<v1::SessionInfo> {
        let mut client = self.rpc.clone();
        let resp = client
            .get_session(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(resp.into_inner())
    }

    /// Captures a full-screen PNG screenshot.
    pub async fn screenshot(&self) -> Result<Screenshot> {
        self.screenshot_with(ScreenshotOptions::png()).await
    }

    /// Captures a screenshot with custom encoding, crop region, or downscale options.
    pub async fn screenshot_with(&self, opts: ScreenshotOptions) -> Result<Screenshot> {
        let (format, jpeg_quality) = match opts.format {
            ImageFormat::Png => (v1::ImageFormat::Png as i32, 0),
            ImageFormat::Jpeg { quality } => (v1::ImageFormat::Jpeg as i32, u32::from(quality)),
        };
        let req = ScreenshotRequest {
            session_id: self.id.as_str().to_owned(),
            format,
            jpeg_quality,
            region: opts.region.map(|r| v1::Rect {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
            }),
            downscale: opts.downscale.map(Into::into),
        };
        let mut client = self.rpc.clone();
        let resp = client.screenshot(req).await?.into_inner();
        Ok(Screenshot::from_proto(resp))
    }

    /// Dispatches a computer-use [`Action`] (mouse, keyboard, scroll, drag, wait, or screenshot).
    pub async fn act(&self, action: Action) -> Result<ActionOutcome> {
        let mut client = self.rpc.clone();
        let req = action.to_proto(self.id.as_str().to_owned());
        let resp = client.act(req).await?.into_inner();
        Ok(ActionOutcome {
            cursor_x: resp.cursor_x,
            cursor_y: resp.cursor_y,
            screenshot: resp.screenshot.map(Screenshot::from_proto),
            event_seq: resp.event_seq,
        })
    }

    /// Waits until the desktop framebuffer remains unchanged for `quiet`, up to `timeout`.
    pub async fn wait_for_settle(&self, quiet: Duration, timeout: Duration) -> Result<bool> {
        let mut client = self.rpc.clone();
        let resp = client
            .wait_for_settle(WaitForSettleRequest {
                session_id: self.id.as_str().to_owned(),
                quiet_ms: quiet.as_millis().min(60_000) as u64,
                timeout_ms: timeout.as_millis().min(300_000) as u64,
            })
            .await?
            .into_inner();
        Ok(resp.matched)
    }

    /// Waits until any X11 window title contains `substring`, up to `timeout`.
    pub async fn wait_for_window_title(
        &self,
        substring: impl Into<String>,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let mut client = self.rpc.clone();
        let resp = client
            .wait_for_window_title(WaitForWindowTitleRequest {
                session_id: self.id.as_str().to_owned(),
                substring: substring.into(),
                timeout_ms: timeout.as_millis().min(300_000) as u64,
            })
            .await?
            .into_inner();
        Ok(resp.matched.then_some(resp.window_title))
    }

    /// Pings the guest agent (version, uptime, Chromium CDP readiness).
    pub async fn ping(&self) -> Result<PongResponse> {
        let mut client = self.rpc.clone();
        let resp = client
            .ping_session(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(resp.into_inner())
    }

    /// Waits until guest Chromium CDP accepts TCP connections, up to `timeout`.
    ///
    /// This is the preferred "browser is loaded" signal for boot timing.
    pub async fn wait_for_browser_ready(&self, timeout: Duration) -> Result<bool> {
        let mut client = self.rpc.clone();
        let resp = client
            .wait_for_browser_ready(WaitForBrowserReadyRequest {
                session_id: self.id.as_str().to_owned(),
                timeout_ms: timeout.as_millis().min(300_000) as u64,
            })
            .await?
            .into_inner();
        Ok(resp.matched)
    }

    /// Reads the current UTF-8 text from the guest clipboard.
    pub async fn read_clipboard(&self) -> Result<String> {
        let mut client = self.rpc.clone();
        let resp = client
            .read_clipboard(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        Ok(resp.text)
    }

    /// Writes UTF-8 text into the guest clipboard.
    pub async fn write_clipboard(&self, text: impl Into<String>) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .write_clipboard(WriteClipboardRequest {
                session_id: self.id.as_str().to_owned(),
                text: text.into(),
            })
            .await?;
        Ok(())
    }

    /// Returns a handle to the Chromium DevTools Protocol (CDP) control surface.
    #[must_use]
    pub fn browser(&self) -> BrowserHandle {
        BrowserHandle {
            session_id: self.id.clone(),
            rpc: self.rpc.clone(),
        }
    }

    /// Runs a command directly inside the guest VM (no implicit shell).
    pub async fn exec<I, S>(&self, argv: I) -> Result<ExecOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exec_command(ExecCommand::new(argv)).await
    }

    /// Runs a configured [`ExecCommand`] with custom environment, working directory, and timeout.
    pub async fn exec_command(&self, cmd: ExecCommand) -> Result<ExecOutput> {
        if cmd.argv.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "exec argv must not be empty",
                false,
            ));
        }
        let mut client = self.rpc.clone();
        let resp = client
            .exec(ExecRequest {
                session_id: self.id.as_str().to_owned(),
                argv: cmd.argv,
                env: cmd
                    .env
                    .into_iter()
                    .map(|(key, value)| v1::EnvVar { key, value })
                    .collect(),
                cwd: cmd.cwd.unwrap_or_default(),
                timeout_ms: cmd.timeout.as_millis().min(3_600_000) as u64,
            })
            .await?
            .into_inner();
        Ok(ExecOutput {
            exit_code: resp.exit_code,
            stdout: Bytes::from(resp.stdout),
            stderr: Bytes::from(resp.stderr),
            timed_out: resp.timed_out,
        })
    }

    /// Returns a handle to the guest filesystem control surface.
    #[must_use]
    pub fn files(&self) -> FilesHandle {
        FilesHandle {
            session_id: self.id.clone(),
            rpc: self.rpc.clone(),
        }
    }

    /// Starts building a short-lived, session-scoped live view token (view-only by default).
    #[must_use]
    pub fn live_view(&self) -> LiveViewBuilder {
        LiveViewBuilder {
            session_id: self.id.clone(),
            rpc: self.rpc.clone(),
            interactive: false,
            ttl: Duration::from_secs(300),
        }
    }

    /// Releases human interactive takeover control and resumes agent input.
    pub async fn release_human_control(&self) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .release_control(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(())
    }

    /// Pauses the microVM vCPUs in place without snapshotting memory to disk.
    pub async fn pause(&self) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .pause_session(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(())
    }

    /// Resumes a previously paused microVM in place.
    pub async fn resume(&self) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .resume_session(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(())
    }

    /// Snapshots the running session (memory, device state, and overlay disk) and returns its [`SnapshotId`].
    ///
    /// The snapshot is a standalone full memory image. A diff snapshot cannot be loaded on its own.
    pub async fn snapshot(&self) -> Result<SnapshotId> {
        let mut handle = self.snapshot_with_progress(false, "").await?;
        handle.finish_snapshot().await
    }

    /// Starts a snapshot operation and returns an [`OperationHandle`] yielding progress events.
    pub async fn snapshot_with_progress(
        &self,
        diff: bool,
        label: impl Into<String>,
    ) -> Result<OperationHandle> {
        let mut client = self.rpc.clone();
        let stream = client
            .snapshot_session(SnapshotSessionRequest {
                session_id: self.id.as_str().to_owned(),
                diff,
                label: label.into(),
            })
            .await?
            .into_inner();
        Ok(OperationHandle {
            stream,
            rpc: self.rpc.clone(),
        })
    }

    /// Opens a live stream of timestamped session events (actions, exec, file ops, CDP, takeover).
    pub async fn events(&self) -> Result<EventStream> {
        let mut client = self.rpc.clone();
        let stream = client
            .stream_events(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        Ok(EventStream { stream })
    }

    /// Returns host paths to recorded session artifacts (`events.jsonl`, `video.mp4`, screenshots).
    pub async fn artifacts(&self) -> Result<SessionArtifacts> {
        let mut client = self.rpc.clone();
        let resp = client
            .get_artifacts(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        Ok(SessionArtifacts {
            session_dir: resp.session_dir,
            events_jsonl_path: resp.events_jsonl_path,
            video_mp4_path: (!resp.video_mp4_path.is_empty()).then_some(resp.video_mp4_path),
            screenshot_paths: resp.screenshot_paths,
        })
    }

    /// Terminates the session and releases all host resources. Safe to call multiple times.
    pub async fn terminate(&self) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .terminate_session(SessionIdRequest {
                session_id: self.id.as_str().to_owned(),
            })
            .await?;
        Ok(())
    }

    /// Runs `f` against this session, then terminates the VM.
    ///
    /// Termination runs after `f` returns `Ok` or `Err`. When both the work and
    /// the terminate call fail, the work error is returned.
    pub async fn run_and_terminate<F, Fut, T>(self, f: F) -> Result<T>
    where
        F: FnOnce(Session) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let result = f(self.clone()).await;
        match (result, self.terminate().await) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(work), _) => Err(work),
            (Ok(_), Err(term)) => Err(term),
        }
    }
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

/// Issued live view WebSocket URL and token handle.
#[derive(Debug, Clone)]
pub struct LiveView {
    session_id: SessionId,
    token_id: String,
    ws_url: String,
    view_url: String,
    interactive: bool,
    rpc: KevinDaemonClient<Channel>,
}

impl LiveView {
    /// Returns the noVNC-compatible WebSocket URL containing the scoped token.
    #[must_use]
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Returns the self-contained HTML5 viewer URL containing the scoped token.
    #[must_use]
    pub fn view_url(&self) -> &str {
        &self.view_url
    }

    /// Returns the server-side token identifier for auditing or revocation.
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Returns `true` if interactive takeover is allowed by this token.
    #[must_use]
    pub fn interactive(&self) -> bool {
        self.interactive
    }

    /// Revokes this live-view token immediately.
    pub async fn revoke(&self) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .revoke_live_view(RevokeLiveViewRequest {
                session_id: self.session_id.as_str().to_owned(),
                token_id: self.token_id.clone(),
            })
            .await?;
        Ok(())
    }
}

/// Long-running operation handle streaming progress updates for snapshots, restores, and forks.
pub struct OperationHandle {
    pub(crate) stream: tonic::Streaming<v1::OperationProgress>,
    pub(crate) rpc: KevinDaemonClient<Channel>,
}

impl OperationHandle {
    /// Reads the next progress event from `kevind`.
    pub async fn next_progress(&mut self) -> Result<Option<v1::OperationProgress>> {
        Ok(self.stream.message().await?)
    }

    /// Drains progress updates until completion and returns the resulting [`SnapshotId`].
    pub async fn finish_snapshot(&mut self) -> Result<SnapshotId> {
        let mut final_id = None;
        while let Some(ev) = self.next_progress().await? {
            if !ev.snapshot_id.is_empty() {
                final_id = Some(ev.snapshot_id);
            }
        }
        let raw = final_id.ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "snapshot operation completed without returning a snapshot_id",
                false,
            )
        })?;
        Ok(SnapshotId::parse(raw)?)
    }

    /// Drains progress updates until completion and returns all restored or forked [`Session`] handles.
    pub async fn finish_sessions(&mut self) -> Result<Vec<Session>> {
        let mut infos = Vec::new();
        while let Some(ev) = self.next_progress().await? {
            if !ev.sessions.is_empty() {
                infos = ev.sessions;
            }
        }
        infos
            .into_iter()
            .map(|info| Session::new(info, self.rpc.clone()))
            .collect()
    }
}

/// Async stream of [`v1::SessionEvent`] entries emitted by `kevind`.
pub struct EventStream {
    stream: tonic::Streaming<v1::SessionEvent>,
}

impl EventStream {
    /// Reads the next event from the session stream.
    pub async fn next_event(&mut self) -> Result<Option<v1::SessionEvent>> {
        Ok(self.stream.message().await?)
    }
}

impl Stream for EventStream {
    type Item = Result<v1::SessionEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.stream)
            .poll_next(cx)
            .map(|opt| opt.map(|res| res.map_err(Error::from)))
    }
}

/// Host filesystem paths to recorded session artifacts.
#[derive(Debug, Clone)]
pub struct SessionArtifacts {
    /// Base artifact directory for the session on host disk.
    pub session_dir: String,
    /// Append-only JSONL action/event log path.
    pub events_jsonl_path: String,
    /// Host-encoded H.264 MP4 recording path, if video recording was enabled.
    pub video_mp4_path: Option<String>,
    /// Ordered screenshot artifact paths linked to event sequence IDs.
    pub screenshot_paths: Vec<String>,
}
