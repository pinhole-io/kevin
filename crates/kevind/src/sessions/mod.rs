//! Active session registry: lifecycle, vsock control surfaces, proxy, recording, and TTL reaping.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kevin_proto::v1::{
    self, ActRequest, ActResponse, BrowserInfo, ClipboardData, CreateLiveViewRequest,
    CreateSessionRequest, DeleteFileRequest, Empty, ExecRequest, ExecResponse, FileBytesResponse,
    ListDirRequest, ListDirResponse, LiveViewInfo, PongResponse, ReadFileRequest,
    RestartBrowserRequest, ScreenshotRequest, ScreenshotResponse, SessionArtifacts, SessionEvent,
    SessionInfo, SessionState, WaitForBrowserReadyRequest, WaitForSettleRequest,
    WaitForWindowTitleRequest, WaitResponse, WriteClipboardRequest, WriteFileRequest, act_request,
    agent_request,
};
use kevin_proto::{ImageTag, ProfileId, Resolution, SessionId, SnapshotId, VmId};
use kevin_vmm::{
    RestoreSpec, SnapshotFiles, SnapshotType, VmHandle, VmSpec, Vmm, generate_guest_mac,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::artifacts::{ArtifactStore, LocalArtifactStore, VideoRecorder};
use crate::gateway::{GatewayState, IssuedViewToken, MAX_VIEW_TOKEN_TTL, ViewTokenStore};
use crate::images::{ImageCatalog, ImageCatalogError};
use crate::network::{
    HOST_TAP_IP, ProxyForwarderHandle, TRANSPARENT_DNS_PORT, TRANSPARENT_TCP_PORT, UpstreamProxy,
    VmNetns, bind_listener_in_netns, bind_udp_in_netns, spawn_dns_forwarder_with_cancel,
    spawn_transparent_forwarder_with_cancel,
};
use crate::observability::{LatencyTimer, MetricsRegistry};
use crate::pool::{PoolTargetConfig, WarmPool};
use crate::profiles::{ProfileError, ProfileStore};
use crate::store::{
    SessionRow, SnapshotRow, StateStore, decode_snapshot_files, decode_vm_handle,
    encode_snapshot_files, encode_vm_handle, session_state_from_vm, unix_now,
};
use crate::vsock_client::{VsockError, VsockRpcClient};

mod file;
mod reattach;
mod session_reap;
mod session_terminate;
mod spawn_boot;
mod wait;

/// Runtime error surfaced to the gRPC layer.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Session ID was not found or already terminated.
    #[error("session '{0}' not found")]
    NotFound(String),
    /// Snapshot ID was not found.
    #[error("snapshot '{0}' not found")]
    SnapshotNotFound(String),
    /// Image tag missing from catalog.
    #[error("image '{0}' not found")]
    ImageNotFound(String),
    /// Profile lease or crypto failure.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// Network isolation / proxy failure.
    #[error(transparent)]
    Network(#[from] crate::network::NetworkError),
    /// VMM failure.
    #[error(transparent)]
    Vmm(#[from] kevin_vmm::VmmError),
    /// Guest agent RPC failure.
    #[error(transparent)]
    Vsock(#[from] VsockError),
    /// Artifact persistence failure.
    #[error(transparent)]
    Artifact(#[from] crate::artifacts::ArtifactError),
    /// SQLite state failure.
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    /// Invalid request arguments.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Operation is rejected by current session state or variant precondition.
    #[error("failed precondition: {0}")]
    FailedPrecondition(String),
    /// Human currently holds interactive control; agent input is paused.
    #[error("human holds interactive control of session '{0}'")]
    HumanInControl(String),
    /// Capacity limit reached.
    #[error("capacity exceeded: {0}")]
    Capacity(String),
    /// Host I/O error.
    #[error("session I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl SessionError {
    /// Maps this error into a tonic [`tonic::Status`].
    #[must_use]
    pub fn into_status(self) -> tonic::Status {
        match self {
            Self::NotFound(msg) | Self::SnapshotNotFound(msg) | Self::ImageNotFound(msg) => {
                tonic::Status::not_found(msg)
            }
            Self::InvalidArgument(msg) => tonic::Status::invalid_argument(msg),
            Self::FailedPrecondition(msg) => tonic::Status::failed_precondition(msg),
            Self::HumanInControl(msg) => tonic::Status::failed_precondition(format!(
                "human holds interactive control of session '{msg}'"
            )),
            Self::Capacity(msg) => tonic::Status::resource_exhausted(msg),
            Self::Profile(ProfileError::AlreadyLeased { .. }) => {
                tonic::Status::already_exists(self.to_string())
            }
            Self::Profile(ProfileError::NotFound(msg)) => tonic::Status::not_found(msg),
            other => tonic::Status::internal(other.to_string()),
        }
    }
}

/// Cached CDP gateway secret. The raw value is returned only over the gRPC socket.
struct CdpGate {
    raw_secret: String,
    expires_at: Instant,
}

struct LiveSession {
    info: SessionInfo,
    handle: VmHandle,
    netns: VmNetns,
    rpc: VsockRpcClient,
    _proxy: Option<Arc<UpstreamProxy>>,
    _forwarder: Option<ProxyForwarderHandle>,
    recorder: Option<VideoRecorder>,
    profile_id: Option<ProfileId>,
    screenshot_per_action: bool,
    _record_video: bool,
    human_in_control: bool,
    cdp_gate: Option<CdpGate>,
}

/// Shared daemon core coordinating VMs, pools, profiles, gateways, and artifacts.
pub struct SessionManager {
    vmm: Arc<dyn Vmm>,
    store: Arc<StateStore>,
    /// Encrypted Chromium profile store.
    pub profiles: Arc<ProfileStore>,
    /// Local artifact store for events, screenshots, and video.
    pub artifacts: Arc<LocalArtifactStore>,
    images: ImageCatalog,
    /// Background warm pool shared with the gRPC warm-pool RPCs.
    pub pool: WarmPool,
    gateway: GatewayState,
    tokens: ViewTokenStore,
    metrics: Arc<MetricsRegistry>,
    real_netns: bool,
    max_sessions: u32,
    jailer_uid: u32,
    jailer_gid: u32,
    live: Mutex<HashMap<String, LiveSession>>,
    snapshots_dir: PathBuf,
}

fn reconstruct_persisted_proxy(row: &SessionRow) -> Option<UpstreamProxy> {
    let host = row.proxy_host.as_ref()?.clone();
    let port = row.proxy_port?;
    let scheme = v1::ProxyScheme::try_from(row.proxy_scheme.unwrap_or(0)).ok()?;
    if scheme == v1::ProxyScheme::Unspecified {
        return None;
    }
    Some(UpstreamProxy {
        scheme,
        host,
        port,
        username: None,
        password: None,
        timezone: None,
        locale: None,
    })
}

fn session_info_from_row(row: &SessionRow) -> SessionInfo {
    SessionInfo {
        session_id: row.session_id.as_str().to_owned(),
        image: row.image.as_str().to_owned(),
        kernel: row.kernel.clone(),
        state: row.state,
        vcpus: row.vcpus,
        memory_mib: row.memory_mib,
        resolution: Some(v1::Resolution {
            width: row.width,
            height: row.height,
        }),
        profile_id: row
            .profile_id
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
        from_warm_pool: row.from_warm_pool,
        human_in_control: row.human_in_control,
        created_at: Some(prost_types::Timestamp {
            seconds: row.created_unix,
            nanos: 0,
        }),
        expires_at: Some(prost_types::Timestamp {
            seconds: row.expires_unix,
            nanos: 0,
        }),
    }
}

fn action_summary(req: &ActRequest) -> String {
    match req.action.as_ref() {
        Some(act_request::Action::MouseMove(a)) => format!("mouse_move({},{})", a.x, a.y),
        Some(act_request::Action::MouseClick(a)) => format!("mouse_click(clicks={})", a.clicks),
        Some(act_request::Action::MouseDrag(_)) => "mouse_drag".to_owned(),
        Some(act_request::Action::MouseScroll(_)) => "mouse_scroll".to_owned(),
        Some(act_request::Action::Key(a)) => format!("key({})", a.chord),
        Some(act_request::Action::TypeText(a)) => format!("type(len={})", a.text.len()),
        Some(act_request::Action::CursorPosition(_)) => "cursor_position".to_owned(),
        Some(act_request::Action::Wait(a)) => format!("wait({}ms)", a.duration_ms),
        Some(act_request::Action::Screenshot(_)) => "screenshot".to_owned(),
        None => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests;
