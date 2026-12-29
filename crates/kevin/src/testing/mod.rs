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

mod mock;

pub use mock::MockServer;
use mock::{
    ChunkBoxStream, EventBoxStream, ExecBoxStream, MockDaemon, MockSession, MockSnapshot, OpStream,
    SAMPLE_PNG, now_ts, record_event, warm_status,
};

mod actions;
mod sessions;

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
        self.create_session_impl(request).await
    }

    async fn get_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        self.get_session_impl(request).await
    }

    async fn list_sessions(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> std::result::Result<Response<ListSessionsResponse>, Status> {
        self.list_sessions_impl(request).await
    }

    async fn terminate_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<TerminateSessionResponse>, Status> {
        self.terminate_session_impl(request).await
    }

    async fn pause_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        self.pause_session_impl(request).await
    }

    async fn resume_session(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        self.resume_session_impl(request).await
    }

    async fn snapshot_session(
        &self,
        request: Request<SnapshotSessionRequest>,
    ) -> std::result::Result<Response<Self::SnapshotSessionStream>, Status> {
        self.snapshot_session_impl(request).await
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
        self.screenshot_impl(request).await
    }

    async fn act(
        &self,
        request: Request<ActRequest>,
    ) -> std::result::Result<Response<ActResponse>, Status> {
        self.act_impl(request).await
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
        self.ping_session_impl(request).await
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
        self.exec_impl(request).await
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
        self.read_file_impl(request).await
    }

    async fn write_file(
        &self,
        request: Request<WriteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        self.write_file_impl(request).await
    }

    async fn list_dir(
        &self,
        request: Request<ListDirRequest>,
    ) -> std::result::Result<Response<ListDirResponse>, Status> {
        self.list_dir_impl(request).await
    }

    async fn delete_file(
        &self,
        request: Request<DeleteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        self.delete_file_impl(request).await
    }

    async fn download_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> std::result::Result<Response<Self::DownloadFileStream>, Status> {
        self.download_file_impl(request).await
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> std::result::Result<Response<Empty>, Status> {
        self.upload_file_impl(request).await
    }

    async fn create_live_view(
        &self,
        request: Request<CreateLiveViewRequest>,
    ) -> std::result::Result<Response<LiveViewInfo>, Status> {
        self.create_live_view_impl(request).await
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
        self.list_profiles_impl(_request).await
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
        self.stream_events_impl(request).await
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
