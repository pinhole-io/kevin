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

mod stream;

pub use stream::DaemonService;
use stream::{EventStream, ExecOutStream, FileChunkStream, ProgressStream, map_err};

mod snapshots;
mod transfers;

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
        self.snapshot_session_impl(request).await
    }

    type RestoreSessionStream = ProgressStream;

    async fn restore_session(
        &self,
        request: Request<RestoreSessionRequest>,
    ) -> Result<Response<Self::RestoreSessionStream>, Status> {
        self.restore_session_impl(request).await
    }

    type ForkSnapshotStream = ProgressStream;

    async fn fork_snapshot(
        &self,
        request: Request<ForkSnapshotRequest>,
    ) -> Result<Response<Self::ForkSnapshotStream>, Status> {
        self.fork_snapshot_impl(request).await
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
        self.exec_stream_impl(request).await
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
        self.download_file_impl(request).await
    }

    async fn upload_file(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> Result<Response<Empty>, Status> {
        self.upload_file_impl(request).await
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
        self.list_profiles_impl(_request).await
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
        self.export_profile_impl(request).await
    }

    type StreamEventsStream = EventStream;

    async fn stream_events(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<Self::StreamEventsStream>, Status> {
        self.stream_events_impl(request).await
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
