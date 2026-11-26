//! In-memory mock `kevind` server over `tokio::io::duplex` for fast tests without `/dev/kvm`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::Stream;
use kevin_proto::v1::kevin_daemon_server::{KevinDaemon, KevinDaemonServer};
use kevin_proto::v1::{
    self, ActRequest, ActResponse, BrowserInfo, ClipboardData, CreateLiveViewRequest,
    CreateSessionRequest, DeleteFileRequest, DirEntry, Empty, ExecRequest, ExecResponse,
    ExecStreamInput, ExecStreamOutput, FileBytesResponse, FileChunk, ForkSnapshotRequest,
    ListDirRequest, ListDirResponse, ListProfilesRequest, ListProfilesResponse,
    ListSessionsRequest, ListSessionsResponse, LiveViewInfo, OperationProgress, PongResponse,
    ProfileIdRequest, ProfileInfo, ReadFileRequest, RestartBrowserRequest, RestoreSessionRequest,
    RevokeLiveViewRequest, ScreenshotRequest, ScreenshotResponse, SessionArtifacts, SessionEvent,
    SessionIdRequest, SessionInfo, SessionState, SnapshotSessionRequest, TerminateSessionResponse,
    UploadFileChunk, WaitForBrowserReadyRequest, WaitForSettleRequest, WaitForWindowTitleRequest,
    WaitResponse, WarmPoolConfigRequest, WarmPoolImageStatus, WarmPoolStatus,
    WriteClipboardRequest, WriteFileRequest, act_request,
};
use kevin_proto::{SessionId, SnapshotId};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, broadcast};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};

use crate::Client;

/// Minimal 1x1 transparent PNG used by the mock daemon for fast screenshot responses.
const SAMPLE_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
    0x42, 0x60, 0x82,
];

#[derive(Default)]
struct MockState {
    sessions: HashMap<String, MockSession>,
    snapshots: HashMap<String, MockSnapshot>,
    profiles: HashMap<String, Option<String>>,
    warm_targets: Vec<v1::WarmPoolTarget>,
}

struct MockSession {
    info: SessionInfo,
    cursor: (u32, u32),
    clipboard: String,
    files: HashMap<String, Vec<u8>>,
    events: Vec<SessionEvent>,
    event_tx: broadcast::Sender<SessionEvent>,
    screenshot_per_action: bool,
}

#[derive(Clone)]
struct MockSnapshot {
    image: String,
    kernel: String,
    vcpus: u32,
    memory_mib: u32,
    resolution: Option<v1::Resolution>,
    files: HashMap<String, Vec<u8>>,
}

/// Local mock `kevind` server for SDK unit and integration tests without KVM.
pub struct MockServer {
    _tmpdir: tempfile::TempDir,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
    client: Client,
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

struct MockDaemon {
    state: Arc<Mutex<MockState>>,
}

fn now_ts() -> prost_types::Timestamp {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    prost_types::Timestamp {
        seconds: dur.as_secs() as i64,
        nanos: dur.subsec_nanos() as i32,
    }
}

fn record_event(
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

type OpStream = Pin<Box<dyn Stream<Item = std::result::Result<OperationProgress, Status>> + Send>>;
type EventBoxStream = Pin<Box<dyn Stream<Item = std::result::Result<SessionEvent, Status>> + Send>>;
type ChunkBoxStream = Pin<Box<dyn Stream<Item = std::result::Result<FileChunk, Status>> + Send>>;
type ExecBoxStream =
    Pin<Box<dyn Stream<Item = std::result::Result<ExecStreamOutput, Status>> + Send>>;

#[tonic::async_trait]
impl KevinDaemon for MockDaemon {
    type SnapshotSessionStream = OpStream;
    type RestoreSessionStream = OpStream;
    type ForkSnapshotStream = OpStream;
    type ExecStreamStream = ExecBoxStream;
    type DownloadFileStream = ChunkBoxStream;
    type ExportProfileStream = ChunkBoxStream;
    type StreamEventsStream = EventBoxStream;

    async fn create_session(
        &self,
        request: Request<CreateSessionRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        if !req.profile_id.is_empty()
            && let Some(Some(holder)) = state.profiles.get(&req.profile_id)
        {
            return Err(Status::already_exists(format!(
                "profile '{}' is already leased by session '{holder}'",
                req.profile_id
            )));
        }

        let session_id = SessionId::generate().as_str().to_owned();
        if !req.profile_id.is_empty() {
            state
                .profiles
                .insert(req.profile_id.clone(), Some(session_id.clone()));
        }
        let created = now_ts();
        let expires = prost_types::Timestamp {
            seconds: created.seconds + req.ttl_secs as i64,
            nanos: created.nanos,
        };
        let info = SessionInfo {
            session_id: session_id.clone(),
            image: req.image,
            kernel: "vmlinux-6.1-mock".to_owned(),
            state: SessionState::Running as i32,
            vcpus: req.vcpus,
            memory_mib: req.memory_mib,
            resolution: req.resolution,
            profile_id: req.profile_id,
            from_warm_pool: req.use_warm_pool,
            human_in_control: false,
            created_at: Some(created),
            expires_at: Some(expires),
        };
        let (tx, _) = broadcast::channel(64);
        let mut mock = MockSession {
            info: info.clone(),
            cursor: (0, 0),
            clipboard: String::new(),
            files: HashMap::new(),
            events: Vec::new(),
            event_tx: tx,
            screenshot_per_action: req
                .recording
                .as_ref()
                .is_some_and(|r| r.screenshot_per_action),
        };
        record_event(&mut mock, "session.created", "session started", "");
        state.sessions.insert(session_id, mock);
        Ok(Response::new(info))
    }

    async fn get_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        Ok(Response::new(sess.info.clone()))
    }

    async fn list_sessions(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> std::result::Result<Response<ListSessionsResponse>, Status> {
        let include = request.into_inner().include_terminated;
        let state = self.state.lock().await;
        let sessions = state
            .sessions
            .values()
            .filter(|s| include || s.info.state != SessionState::Terminated as i32)
            .map(|s| s.info.clone())
            .collect();
        Ok(Response::new(ListSessionsResponse { sessions }))
    }

    async fn terminate_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<TerminateSessionResponse>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let Some(sess) = state.sessions.get_mut(&id) else {
            return Ok(Response::new(TerminateSessionResponse {
                already_terminated: true,
            }));
        };
        let already = sess.info.state == SessionState::Terminated as i32;
        sess.info.state = SessionState::Terminated as i32;
        let profile = sess.info.profile_id.clone();
        if !already {
            record_event(sess, "session.terminated", "session terminated", "");
        }
        if !profile.is_empty() {
            state.profiles.insert(profile, None);
        }
        Ok(Response::new(TerminateSessionResponse {
            already_terminated: already,
        }))
    }

    async fn pause_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        sess.info.state = SessionState::Paused as i32;
        record_event(sess, "session.paused", "session paused", "");
        Ok(Response::new(sess.info.clone()))
    }

    async fn resume_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        sess.info.state = SessionState::Running as i32;
        record_event(sess, "session.resumed", "session resumed", "");
        Ok(Response::new(sess.info.clone()))
    }

    async fn snapshot_session(
        &self,
        request: Request<SnapshotSessionRequest>,
    ) -> std::result::Result<Response<Self::SnapshotSessionStream>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if !sess.info.profile_id.is_empty() {
            return Err(Status::failed_precondition(
                "cannot snapshot a session with an attached persistent profile",
            ));
        }
        let snap_id = SnapshotId::generate().as_str().to_owned();
        let snap = MockSnapshot {
            image: sess.info.image.clone(),
            kernel: sess.info.kernel.clone(),
            vcpus: sess.info.vcpus,
            memory_mib: sess.info.memory_mib,
            resolution: sess.info.resolution,
            files: sess.files.clone(),
        };
        record_event(sess, "session.snapshot", &snap_id, "");
        state.snapshots.insert(snap_id.clone(), snap);

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let _ = tx
            .send(Ok(OperationProgress {
                operation_id: snap_id.clone(),
                stage: "done".to_owned(),
                percent: 100,
                done: true,
                snapshot_id: snap_id,
                sessions: Vec::new(),
            }))
            .await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn restore_session(
        &self,
        request: Request<RestoreSessionRequest>,
    ) -> std::result::Result<Response<Self::RestoreSessionStream>, Status> {
        let req = request.into_inner();
        self.fork_impl(&req.snapshot_id, 1, req.ttl_secs, req.recording)
            .await
    }

    async fn fork_snapshot(
        &self,
        request: Request<ForkSnapshotRequest>,
    ) -> std::result::Result<Response<Self::ForkSnapshotStream>, Status> {
        let req = request.into_inner();
        self.fork_impl(&req.snapshot_id, req.count, req.ttl_secs, req.recording)
            .await
    }

    async fn screenshot(
        &self,
        request: Request<ScreenshotRequest>,
    ) -> std::result::Result<Response<ScreenshotResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let res = sess.info.resolution.unwrap_or(v1::Resolution {
            width: 1280,
            height: 800,
        });
        Ok(Response::new(ScreenshotResponse {
            data: SAMPLE_PNG.to_vec(),
            format: v1::ImageFormat::Png as i32,
            width: res.width,
            height: res.height,
            artifact_path: String::new(),
        }))
    }

    async fn act(
        &self,
        request: Request<ActRequest>,
    ) -> std::result::Result<Response<ActResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if sess.info.human_in_control {
            return Err(Status::failed_precondition(
                "HUMAN_IN_CONTROL: agent input paused while human controls live view",
            ));
        }
        match &req.action {
            Some(act_request::Action::MouseMove(m)) => sess.cursor = (m.x, m.y),
            Some(act_request::Action::MouseClick(c)) => {
                if let (Some(x), Some(y)) = (c.x, c.y) {
                    sess.cursor = (x, y);
                }
            }
            Some(act_request::Action::MouseDrag(d)) => sess.cursor = (d.end_x, d.end_y),
            _ => {}
        }
        let seq = record_event(sess, "action", "dispatched action", "");
        let screenshot = sess.screenshot_per_action.then(|| ScreenshotResponse {
            data: SAMPLE_PNG.to_vec(),
            format: v1::ImageFormat::Png as i32,
            width: 1280,
            height: 800,
            artifact_path: format!("/mock/sessions/{}/step-{seq}.png", sess.info.session_id),
        });
        Ok(Response::new(ActResponse {
            cursor_x: sess.cursor.0,
            cursor_y: sess.cursor.1,
            screenshot,
            event_seq: seq,
        }))
    }

    async fn wait_for_settle(
        &self,
        _request: Request<WaitForSettleRequest>,
    ) -> std::result::Result<Response<WaitResponse>, Status> {
        Ok(Response::new(WaitResponse {
            matched: true,
            window_title: String::new(),
            elapsed_ms: 10,
        }))
    }

    async fn wait_for_window_title(
        &self,
        request: Request<WaitForWindowTitleRequest>,
    ) -> std::result::Result<Response<WaitResponse>, Status> {
        Ok(Response::new(WaitResponse {
            matched: true,
            window_title: request.into_inner().substring,
            elapsed_ms: 5,
        }))
    }

    async fn ping_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<PongResponse>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        if !state.sessions.contains_key(&id) {
            return Err(Status::not_found("session not found"));
        }
        Ok(Response::new(PongResponse {
            agent_version: "mock".to_owned(),
            uptime_ms: 1,
            browser_ready: true,
        }))
    }

    async fn wait_for_browser_ready(
        &self,
        request: Request<WaitForBrowserReadyRequest>,
    ) -> std::result::Result<Response<WaitResponse>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        if !state.sessions.contains_key(&id) {
            return Err(Status::not_found("session not found"));
        }
        Ok(Response::new(WaitResponse {
            matched: true,
            window_title: String::new(),
            elapsed_ms: 1,
        }))
    }

    async fn read_clipboard(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<ClipboardData>, Status> {
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&request.into_inner().session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        Ok(Response::new(ClipboardData {
            text: sess.clipboard.clone(),
        }))
    }

    async fn write_clipboard(
        &self,
        request: Request<WriteClipboardRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.clipboard = req.text;
        Ok(Response::new(Empty {}))
    }

    async fn get_browser_info(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<BrowserInfo>, Status> {
        let id = request.into_inner().session_id;
        Ok(Response::new(BrowserInfo {
            cdp_ws_url: format!("ws://127.0.0.1:9222/devtools/browser/{id}"),
            cdp_http_url: "http://127.0.0.1:9222".to_owned(),
            downloads_dir: "/home/agent/Downloads".to_owned(),
        }))
    }

    async fn restart_browser(
        &self,
        request: Request<RestartBrowserRequest>,
    ) -> std::result::Result<Response<BrowserInfo>, Status> {
        let id = request.into_inner().session_id;
        Ok(Response::new(BrowserInfo {
            cdp_ws_url: format!("ws://127.0.0.1:9222/devtools/browser/{id}-restarted"),
            cdp_http_url: "http://127.0.0.1:9222".to_owned(),
            downloads_dir: "/home/agent/Downloads".to_owned(),
        }))
    }

    async fn exec(
        &self,
        request: Request<ExecRequest>,
    ) -> std::result::Result<Response<ExecResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        record_event(sess, "exec", &req.argv.join(" "), "");
        Ok(Response::new(ExecResponse {
            exit_code: 0,
            stdout: req.argv.join(" ").into_bytes(),
            stderr: Vec::new(),
            timed_out: false,
        }))
    }

    async fn exec_stream(
        &self,
        _request: Request<Streaming<ExecStreamInput>>,
    ) -> std::result::Result<Response<Self::ExecStreamStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let _ = tx
            .send(Ok(ExecStreamOutput {
                payload: Some(v1::exec_stream_output::Payload::ExitCode(0)),
            }))
            .await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn read_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> std::result::Result<Response<FileBytesResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let data = sess
            .files
            .get(&req.path)
            .cloned()
            .ok_or_else(|| Status::not_found("file not found"))?;
        Ok(Response::new(FileBytesResponse { data }))
    }

    async fn write_file(
        &self,
        request: Request<WriteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.insert(req.path.clone(), req.data);
        record_event(sess, "file.write", &req.path, "");
        Ok(Response::new(Empty {}))
    }

    async fn list_dir(
        &self,
        request: Request<ListDirRequest>,
    ) -> std::result::Result<Response<ListDirResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let entries = sess
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(&req.path))
            .map(|(k, v)| DirEntry {
                name: k.clone(),
                is_dir: false,
                size_bytes: v.len() as u64,
                mode: 0o644,
            })
            .collect();
        Ok(Response::new(ListDirResponse { entries }))
    }

    async fn delete_file(
        &self,
        request: Request<DeleteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.remove(&req.path);
        Ok(Response::new(Empty {}))
    }

    async fn download_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> std::result::Result<Response<Self::DownloadFileStream>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let data = sess
            .files
            .get(&req.path)
            .cloned()
            .ok_or_else(|| Status::not_found("file not found"))?;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let _ = tx.send(Ok(FileChunk { data })).await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let mut stream = request.into_inner();
        let mut session_id = String::new();
        let mut path = String::new();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.message().await? {
            if session_id.is_empty() {
                session_id = chunk.session_id;
                path = chunk.path;
            }
            buf.extend_from_slice(&chunk.data);
        }
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.insert(path, buf);
        Ok(Response::new(Empty {}))
    }

    async fn create_live_view(
        &self,
        request: Request<CreateLiveViewRequest>,
    ) -> std::result::Result<Response<LiveViewInfo>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if req.interactive {
            sess.info.human_in_control = true;
            record_event(sess, "control.human_takeover", "human took control", "");
        }
        let created = now_ts();
        Ok(Response::new(LiveViewInfo {
            token_id: "tok-mock".to_owned(),
            ws_url: format!("ws://127.0.0.1:6080/live/{}?token=mock", req.session_id),
            interactive: req.interactive,
            expires_at: Some(prost_types::Timestamp {
                seconds: created.seconds + req.ttl_secs as i64,
                nanos: created.nanos,
            }),
            view_url: format!("http://127.0.0.1:6080/view/{}?token=mock", req.session_id),
        }))
    }

    async fn revoke_live_view(
        &self,
        request: Request<RevokeLiveViewRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        if let Some(sess) = state.sessions.get_mut(&req.session_id) {
            sess.info.human_in_control = false;
        }
        Ok(Response::new(Empty {}))
    }

    async fn release_control(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.info.human_in_control = false;
        record_event(sess, "control.agent_resumed", "agent resumed control", "");
        Ok(Response::new(Empty {}))
    }

    async fn list_profiles(
        &self,
        _request: Request<ListProfilesRequest>,
    ) -> std::result::Result<Response<ListProfilesResponse>, Status> {
        let state = self.state.lock().await;
        let profiles = state
            .profiles
            .iter()
            .map(|(id, lease)| ProfileInfo {
                profile_id: id.clone(),
                size_bytes: 4096,
                encrypted: true,
                leased_by_session: lease.clone().unwrap_or_default(),
                updated_at: Some(now_ts()),
            })
            .collect();
        Ok(Response::new(ListProfilesResponse { profiles }))
    }

    async fn delete_profile(
        &self,
        request: Request<ProfileIdRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let id = request.into_inner().profile_id;
        let mut state = self.state.lock().await;
        if let Some(Some(_)) = state.profiles.get(&id) {
            return Err(Status::failed_precondition("profile is currently leased"));
        }
        state.profiles.remove(&id);
        Ok(Response::new(Empty {}))
    }

    async fn export_profile(
        &self,
        _request: Request<ProfileIdRequest>,
    ) -> std::result::Result<Response<Self::ExportProfileStream>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let _ = tx
            .send(Ok(FileChunk {
                data: b"mock-profile-tar".to_vec(),
            }))
            .await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn stream_events(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<Self::StreamEventsStream>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let history = sess.events.clone();
        let mut rx = sess.event_tx.subscribe();
        drop(state);

        let (tx, out_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            for ev in history {
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
            while let Ok(ev) = rx.recv().await {
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn get_artifacts(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionArtifacts>, Status> {
        let id = request.into_inner().session_id;
        Ok(Response::new(SessionArtifacts {
            session_dir: format!("/mock/sessions/{id}"),
            events_jsonl_path: format!("/mock/sessions/{id}/events.jsonl"),
            video_mp4_path: format!("/mock/sessions/{id}/video.mp4"),
            screenshot_paths: Vec::new(),
        }))
    }

    async fn configure_warm_pool(
        &self,
        request: Request<WarmPoolConfigRequest>,
    ) -> std::result::Result<Response<WarmPoolStatus>, Status> {
        let mut state = self.state.lock().await;
        state.warm_targets = request.into_inner().targets;
        Ok(Response::new(warm_status(&state.warm_targets)))
    }

    async fn get_warm_pool_status(
        &self,
        _request: Request<Empty>,
    ) -> std::result::Result<Response<WarmPoolStatus>, Status> {
        let state = self.state.lock().await;
        Ok(Response::new(warm_status(&state.warm_targets)))
    }
}

impl MockDaemon {
    async fn fork_impl(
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

fn warm_status(targets: &[v1::WarmPoolTarget]) -> WarmPoolStatus {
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
