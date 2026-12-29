use super::*;

/// Issued live view WebSocket URL and token handle.
#[derive(Debug, Clone)]
pub struct LiveView {
    pub(super) session_id: SessionId,
    pub(super) token_id: String,
    pub(super) ws_url: String,
    pub(super) view_url: String,
    pub(super) interactive: bool,
    pub(super) rpc: KevinDaemonClient<Channel>,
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
    pub(super) stream: tonic::Streaming<v1::SessionEvent>,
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
