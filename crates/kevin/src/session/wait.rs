use super::*;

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
