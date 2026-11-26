//! gRPC `KevinDaemon` service implementation over a local Unix domain socket.

use std::pin::Pin;
use std::sync::Arc;

use futures_util::Stream;
use kevin_proto::v1::kevin_daemon_server::KevinDaemon;
use kevin_proto::v1::{
    self, ActRequest, ActResponse, BrowserInfo, ClipboardData, CreateLiveViewRequest,
    CreateSessionRequest, DeleteFileRequest, Empty, ExecRequest, ExecResponse, ExecStreamInput,
    ExecStreamOutput, FileBytesResponse, FileChunk, ForkSnapshotRequest, ListDirRequest,
    ListDirResponse, ListProfilesRequest, ListProfilesResponse, ListSessionsRequest,
    ListSessionsResponse, LiveViewInfo, OperationProgress, PongResponse, ProfileIdRequest,
    ProfileInfo, ReadFileRequest, RestartBrowserRequest, RestoreSessionRequest,
    RevokeLiveViewRequest, ScreenshotRequest, ScreenshotResponse, SessionArtifacts, SessionEvent,
    SessionIdRequest, SessionInfo, SnapshotSessionRequest, TerminateSessionResponse,
    UploadFileChunk, WaitForBrowserReadyRequest, WaitForSettleRequest, WaitForWindowTitleRequest,
    WaitResponse, WarmPoolConfigRequest, WarmPoolStatus, WriteClipboardRequest, WriteFileRequest,
};
use kevin_proto::{ProfileId, SessionId};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::artifacts::ArtifactStore;
use crate::sessions::{SessionError, SessionManager};

/// gRPC service adapter around [`SessionManager`].
pub struct DaemonService {
    /// Shared session manager backing every RPC.
    pub manager: Arc<SessionManager>,
}

impl DaemonService {
    /// Wraps a session manager as a tonic service.
    #[must_use]
    pub fn new(manager: Arc<SessionManager>) -> Self {
        Self { manager }
    }
}

fn map_err(err: SessionError) -> Status {
    err.into_status()
}

type EventStream = Pin<Box<dyn Stream<Item = Result<SessionEvent, Status>> + Send + 'static>>;
type ProgressStream =
    Pin<Box<dyn Stream<Item = Result<OperationProgress, Status>> + Send + 'static>>;
type FileChunkStream = Pin<Box<dyn Stream<Item = Result<FileChunk, Status>> + Send + 'static>>;
type ExecOutStream = Pin<Box<dyn Stream<Item = Result<ExecStreamOutput, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl KevinDaemon for DaemonService {
    async fn create_session(
        &self,
        request: Request<CreateSessionRequest>,
    ) -> Result<Response<SessionInfo>, Status> {
        let info = self
            .manager
            .create_session(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn get_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<SessionInfo>, Status> {
        let info = self
            .manager
            .get_session(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn list_sessions(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let sessions = self
            .manager
            .list_sessions(request.into_inner().include_terminated)
            .await
            .map_err(map_err)?;
        Ok(Response::new(ListSessionsResponse { sessions }))
    }

    async fn terminate_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<TerminateSessionResponse>, Status> {
        let already = self
            .manager
            .terminate_session(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(TerminateSessionResponse {
            already_terminated: already,
        }))
    }

    async fn pause_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<SessionInfo>, Status> {
        let info = self
            .manager
            .pause_session(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn resume_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<SessionInfo>, Status> {
        let info = self
            .manager
            .resume_session(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    type SnapshotSessionStream = ProgressStream;

    async fn snapshot_session(
        &self,
        request: Request<SnapshotSessionRequest>,
    ) -> Result<Response<Self::SnapshotSessionStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(OperationProgress {
                    operation_id: format!("snap-{}", req.session_id),
                    stage: "snapshotting".to_owned(),
                    percent: 10,
                    done: false,
                    snapshot_id: String::new(),
                    sessions: vec![],
                }))
                .await;
            match mgr
                .snapshot_session(&req.session_id, req.diff, &req.label)
                .await
            {
                Ok(id) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("snap-{}", req.session_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: id.as_str().to_owned(),
                            sessions: vec![],
                        }))
                        .await;
                }
                Err(err) => {
                    let _ = tx.send(Err(map_err(err))).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type RestoreSessionStream = ProgressStream;

    async fn restore_session(
        &self,
        request: Request<RestoreSessionRequest>,
    ) -> Result<Response<Self::RestoreSessionStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(OperationProgress {
                    operation_id: format!("restore-{}", req.snapshot_id),
                    stage: "restoring".to_owned(),
                    percent: 10,
                    done: false,
                    snapshot_id: req.snapshot_id.clone(),
                    sessions: vec![],
                }))
                .await;
            match mgr
                .restore_session(&req.snapshot_id, req.ttl_secs, req.proxy, req.recording)
                .await
            {
                Ok(info) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("restore-{}", req.snapshot_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: req.snapshot_id,
                            sessions: vec![info],
                        }))
                        .await;
                }
                Err(err) => {
                    let _ = tx.send(Err(map_err(err))).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type ForkSnapshotStream = ProgressStream;

    async fn fork_snapshot(
        &self,
        request: Request<ForkSnapshotRequest>,
    ) -> Result<Response<Self::ForkSnapshotStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            match mgr
                .fork_snapshot(
                    &req.snapshot_id,
                    req.count,
                    req.ttl_secs,
                    req.proxy,
                    req.recording,
                )
                .await
            {
                Ok(sessions) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("fork-{}", req.snapshot_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: req.snapshot_id,
                            sessions,
                        }))
                        .await;
                }
                Err(err) => {
                    let _ = tx.send(Err(map_err(err))).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn screenshot(
        &self,
        request: Request<ScreenshotRequest>,
    ) -> Result<Response<ScreenshotResponse>, Status> {
        let shot = self
            .manager
            .screenshot(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(shot))
    }

    async fn act(&self, request: Request<ActRequest>) -> Result<Response<ActResponse>, Status> {
        let resp = self
            .manager
            .act(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    async fn wait_for_settle(
        &self,
        request: Request<WaitForSettleRequest>,
    ) -> Result<Response<WaitResponse>, Status> {
        let resp = self
            .manager
            .wait_for_settle(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    async fn wait_for_window_title(
        &self,
        request: Request<WaitForWindowTitleRequest>,
    ) -> Result<Response<WaitResponse>, Status> {
        let resp = self
            .manager
            .wait_for_window_title(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    async fn ping_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<PongResponse>, Status> {
        let pong = self
            .manager
            .ping_session(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(pong))
    }

    async fn wait_for_browser_ready(
        &self,
        request: Request<WaitForBrowserReadyRequest>,
    ) -> Result<Response<WaitResponse>, Status> {
        let resp = self
            .manager
            .wait_for_browser_ready(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    async fn read_clipboard(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<ClipboardData>, Status> {
        let data = self
            .manager
            .read_clipboard(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(data))
    }

    async fn write_clipboard(
        &self,
        request: Request<WriteClipboardRequest>,
    ) -> Result<Response<Empty>, Status> {
        self.manager
            .write_clipboard(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    async fn get_browser_info(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<BrowserInfo>, Status> {
        let info = self
            .manager
            .browser_info(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn restart_browser(
        &self,
        request: Request<RestartBrowserRequest>,
    ) -> Result<Response<BrowserInfo>, Status> {
        let info = self
            .manager
            .restart_browser(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        let resp = self
            .manager
            .exec(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    type ExecStreamStream = ExecOutStream;

    async fn exec_stream(
        &self,
        request: Request<Streaming<ExecStreamInput>>,
    ) -> Result<Response<Self::ExecStreamStream>, Status> {
        // P1 streaming exec: accept the start frame, run a one-shot exec, and stream stdout/stderr.
        let mut inbound = request.into_inner();
        let start = loop {
            match inbound
                .message()
                .await
                .map_err(|e| Status::internal(e.to_string()))?
            {
                Some(msg) => match msg.payload {
                    Some(v1::exec_stream_input::Payload::Start(req)) => break req,
                    _ => continue,
                },
                None => return Err(Status::invalid_argument("exec stream missing start frame")),
            }
        };
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            match mgr.exec(start).await {
                Ok(resp) => {
                    if !resp.stdout.is_empty() {
                        let _ = tx
                            .send(Ok(ExecStreamOutput {
                                payload: Some(v1::exec_stream_output::Payload::StdoutChunk(
                                    resp.stdout,
                                )),
                            }))
                            .await;
                    }
                    if !resp.stderr.is_empty() {
                        let _ = tx
                            .send(Ok(ExecStreamOutput {
                                payload: Some(v1::exec_stream_output::Payload::StderrChunk(
                                    resp.stderr,
                                )),
                            }))
                            .await;
                    }
                    let _ = tx
                        .send(Ok(ExecStreamOutput {
                            payload: Some(v1::exec_stream_output::Payload::ExitCode(
                                resp.exit_code,
                            )),
                        }))
                        .await;
                }
                Err(err) => {
                    let _ = tx.send(Err(map_err(err))).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn read_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> Result<Response<FileBytesResponse>, Status> {
        let data = self
            .manager
            .read_file(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(data))
    }

    async fn write_file(
        &self,
        request: Request<WriteFileRequest>,
    ) -> Result<Response<Empty>, Status> {
        self.manager
            .write_file(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    async fn list_dir(
        &self,
        request: Request<ListDirRequest>,
    ) -> Result<Response<ListDirResponse>, Status> {
        let resp = self
            .manager
            .list_dir(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(resp))
    }

    async fn delete_file(
        &self,
        request: Request<DeleteFileRequest>,
    ) -> Result<Response<Empty>, Status> {
        self.manager
            .delete_file(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    type DownloadFileStream = FileChunkStream;

    async fn download_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> Result<Response<Self::DownloadFileStream>, Status> {
        let data = self
            .manager
            .read_file(request.into_inner())
            .await
            .map_err(map_err)?;
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            const CHUNK: usize = 64 * 1024;
            for chunk in data.data.chunks(CHUNK) {
                if tx
                    .send(Ok(FileChunk {
                        data: chunk.to_vec(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> Result<Response<Empty>, Status> {
        let mut inbound = request.into_inner();
        let mut session_id = String::new();
        let mut path = String::new();
        let mut mode = 0o644_u32;
        let mut data = Vec::new();
        while let Some(chunk) = inbound
            .message()
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            if session_id.is_empty() {
                session_id = chunk.session_id;
                path = chunk.path;
                if chunk.mode != 0 {
                    mode = chunk.mode;
                }
            }
            if data.len() + chunk.data.len() > 16 * 1024 * 1024 {
                return Err(Status::resource_exhausted("upload exceeds 16 MiB limit"));
            }
            data.extend_from_slice(&chunk.data);
        }
        if session_id.is_empty() || path.is_empty() {
            return Err(Status::invalid_argument(
                "upload missing session_id or path",
            ));
        }
        self.manager
            .write_file(WriteFileRequest {
                session_id,
                path,
                data,
                mode,
            })
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    async fn create_live_view(
        &self,
        request: Request<CreateLiveViewRequest>,
    ) -> Result<Response<LiveViewInfo>, Status> {
        let info = self
            .manager
            .create_live_view(request.into_inner())
            .await
            .map_err(map_err)?;
        Ok(Response::new(info))
    }

    async fn revoke_live_view(
        &self,
        request: Request<RevokeLiveViewRequest>,
    ) -> Result<Response<Empty>, Status> {
        let req = request.into_inner();
        self.manager
            .revoke_live_view(&req.session_id, &req.token_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    async fn release_control(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<Empty>, Status> {
        self.manager
            .release_control(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    async fn list_profiles(
        &self,
        _request: Request<ListProfilesRequest>,
    ) -> Result<Response<ListProfilesResponse>, Status> {
        let records = self
            .manager
            .profiles
            .list()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let profiles = records
            .into_iter()
            .map(|r| ProfileInfo {
                profile_id: r.profile_id.as_str().to_owned(),
                size_bytes: r.size_bytes,
                encrypted: r.encrypted,
                leased_by_session: r
                    .leased_by
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
                updated_at: Some(prost_types::Timestamp {
                    seconds: r.updated_unix_secs,
                    nanos: 0,
                }),
            })
            .collect();
        Ok(Response::new(ListProfilesResponse { profiles }))
    }

    async fn delete_profile(
        &self,
        request: Request<ProfileIdRequest>,
    ) -> Result<Response<Empty>, Status> {
        let pid = ProfileId::parse(request.into_inner().profile_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.manager
            .profiles
            .delete(&pid)
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        Ok(Response::new(Empty {}))
    }

    type ExportProfileStream = FileChunkStream;

    async fn export_profile(
        &self,
        request: Request<ProfileIdRequest>,
    ) -> Result<Response<Self::ExportProfileStream>, Status> {
        let pid = ProfileId::parse(request.into_inner().profile_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let data = self
            .manager
            .profiles
            .export(&pid)
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            const CHUNK: usize = 64 * 1024;
            for chunk in data.chunks(CHUNK) {
                if tx
                    .send(Ok(FileChunk {
                        data: chunk.to_vec(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type StreamEventsStream = EventStream;

    async fn stream_events(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<Self::StreamEventsStream>, Status> {
        let sid = SessionId::parse(request.into_inner().session_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut rx = self.manager.artifacts.subscribe(&sid).await;
        let (tx, out_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn get_artifacts(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<SessionArtifacts>, Status> {
        let arts = self
            .manager
            .get_artifacts(&request.into_inner().session_id)
            .await
            .map_err(map_err)?;
        Ok(Response::new(arts))
    }

    async fn configure_warm_pool(
        &self,
        request: Request<WarmPoolConfigRequest>,
    ) -> Result<Response<WarmPoolStatus>, Status> {
        let status = self
            .manager
            .configure_warm_pool(request.into_inner().targets)
            .await
            .map_err(map_err)?;
        Ok(Response::new(status))
    }

    async fn get_warm_pool_status(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<WarmPoolStatus>, Status> {
        Ok(Response::new(self.manager.pool.status().await))
    }
}
