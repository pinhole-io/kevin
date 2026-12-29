use super::*;

/// Minimal 1x1 transparent PNG used by the mock daemon for fast screenshot responses.
pub(super) const SAMPLE_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
    0x42, 0x60, 0x82,
];

#[derive(Default)]
pub(super) struct MockState {
    pub(super) sessions: HashMap<String, MockSession>,
    pub(super) snapshots: HashMap<String, MockSnapshot>,
    pub(super) profiles: HashMap<String, Option<String>>,
    pub(super) warm_targets: Vec<v1::WarmPoolTarget>,
}

pub(super) struct MockSession {
    pub(super) info: SessionInfo,
    pub(super) cursor: (u32, u32),
    pub(super) clipboard: String,
    pub(super) files: HashMap<String, Vec<u8>>,
    pub(super) events: Vec<SessionEvent>,
    pub(super) event_tx: broadcast::Sender<SessionEvent>,
    pub(super) screenshot_per_action: bool,
}

#[derive(Clone)]
pub(super) struct MockSnapshot {
    pub(super) image: String,
    pub(super) kernel: String,
    pub(super) vcpus: u32,
    pub(super) memory_mib: u32,
    pub(super) resolution: Option<v1::Resolution>,
    pub(super) files: HashMap<String, Vec<u8>>,
}

/// Local mock `kevind` server for SDK unit and integration tests without KVM.
pub struct MockServer {
    pub(super) _tmpdir: tempfile::TempDir,
    pub(super) _shutdown_tx: tokio::sync::oneshot::Sender<()>,
    pub(super) client: Client,
}

impl MockServer {
    /// Starts a mock daemon on a temporary Unix socket and returns a connected [`Client`].
    pub async fn start() -> Self {
        let tmpdir = tempfile::tempdir()
            .unwrap_or_else(|e| panic!("tempdir for mock kevin socket failed: {e}"));
        let socket_path = tmpdir.path().join("kevin.sock");
        let state = Arc::new(Mutex::new(MockState::default()));
        let service = MockDaemon { state };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let listener = UnixListener::bind(&socket_path)
            .unwrap_or_else(|e| panic!("bind mock kevin socket failed: {e}"));
        let incoming = UnixListenerStream::new(listener);
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(KevinDaemonServer::new(service))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        // Wait briefly for the listener to accept connections.
        for _ in 0..50 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let client = Client::connect_unix(&socket_path)
            .await
            .unwrap_or_else(|e| panic!("mock kevin connect failed: {e}"));

        Self {
            _tmpdir: tmpdir,
            _shutdown_tx: shutdown_tx,
            client,
        }
    }

    /// Returns a [`Client`] wired to this mock daemon.
    #[must_use]
    pub fn client(&self) -> Client {
        self.client.clone()
    }
}

pub(super) struct MockDaemon {
    pub(super) state: Arc<Mutex<MockState>>,
}

pub(super) fn now_ts() -> prost_types::Timestamp {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    prost_types::Timestamp {
        seconds: dur.as_secs() as i64,
        nanos: dur.subsec_nanos() as i32,
    }
}

pub(super) fn record_event(
    session: &mut MockSession,
    kind: &str,
    summary: &str,
    screenshot_path: &str,
) -> u64 {
    let seq = (session.events.len() as u64) + 1;
    let ev = SessionEvent {
        seq,
        session_id: session.info.session_id.clone(),
        timestamp: Some(now_ts()),
        kind: kind.to_owned(),
        summary: summary.to_owned(),
        screenshot_path: screenshot_path.to_owned(),
        metadata_json: "{}".to_owned(),
    };
    session.events.push(ev.clone());
    let _ = session.event_tx.send(ev);
    seq
}

pub(super) type OpStream =
    Pin<Box<dyn Stream<Item = std::result::Result<OperationProgress, Status>> + Send>>;

pub(super) type EventBoxStream =
    Pin<Box<dyn Stream<Item = std::result::Result<SessionEvent, Status>> + Send>>;

pub(super) type ChunkBoxStream =
    Pin<Box<dyn Stream<Item = std::result::Result<FileChunk, Status>> + Send>>;

pub(super) type ExecBoxStream =
    Pin<Box<dyn Stream<Item = std::result::Result<ExecStreamOutput, Status>> + Send>>;

impl MockDaemon {
    pub(super) async fn fork_impl(
        &self,
        snapshot_id: &str,
        count: u32,
        ttl_secs: u64,
        recording: Option<v1::RecordingConfig>,
    ) -> std::result::Result<Response<OpStream>, Status> {
        let mut state = self.state.lock().await;
        let snap = state
            .snapshots
            .get(snapshot_id)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("snapshot '{snapshot_id}' not found")))?;

        let mut created_sessions = Vec::with_capacity(count as usize);
        let created = now_ts();
        for _ in 0..count {
            let sid = SessionId::generate().as_str().to_owned();
            let info = SessionInfo {
                session_id: sid.clone(),
                image: snap.image.clone(),
                kernel: snap.kernel.clone(),
                state: SessionState::Running as i32,
                vcpus: snap.vcpus,
                memory_mib: snap.memory_mib,
                resolution: snap.resolution,
                profile_id: String::new(),
                from_warm_pool: false,
                human_in_control: false,
                created_at: Some(created),
                expires_at: Some(prost_types::Timestamp {
                    seconds: created.seconds + ttl_secs as i64,
                    nanos: created.nanos,
                }),
            };
            let (tx, _) = broadcast::channel(64);
            let mut mock = MockSession {
                info: info.clone(),
                cursor: (0, 0),
                clipboard: String::new(),
                files: snap.files.clone(),
                events: Vec::new(),
                event_tx: tx,
                screenshot_per_action: recording.as_ref().is_some_and(|r| r.screenshot_per_action),
            };
            record_event(&mut mock, "session.restored", snapshot_id, "");
            state.sessions.insert(sid, mock);
            created_sessions.push(info);
        }

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let _ = tx
            .send(Ok(OperationProgress {
                operation_id: snapshot_id.to_owned(),
                stage: "done".to_owned(),
                percent: 100,
                done: true,
                snapshot_id: snapshot_id.to_owned(),
                sessions: created_sessions,
            }))
            .await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

pub(super) fn warm_status(targets: &[v1::WarmPoolTarget]) -> WarmPoolStatus {
    WarmPoolStatus {
        images: targets
            .iter()
            .map(|t| WarmPoolImageStatus {
                image: t.image.clone(),
                ready: t.min_size,
                warming: 0,
                min_size: t.min_size,
                max_size: t.max_size,
            })
            .collect(),
    }
}
