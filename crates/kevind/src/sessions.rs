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

impl SessionManager {
    /// Builds a session manager and reattaches to any VMs persisted from a previous daemon run.
    #[allow(clippy::too_many_arguments)]
    pub async fn bootstrap(
        vmm: Arc<dyn Vmm>,
        data_dir: &std::path::Path,
        images: ImageCatalog,
        gateway: GatewayState,
        tokens: ViewTokenStore,
        metrics: Arc<MetricsRegistry>,
        real_netns: bool,
        max_sessions: u32,
        jailer_uid: u32,
        jailer_gid: u32,
    ) -> Result<Arc<Self>, SessionError> {
        let store = Arc::new(StateStore::open(data_dir)?);
        let profiles = Arc::new(ProfileStore::open(data_dir)?);
        let artifacts = Arc::new(LocalArtifactStore::open(data_dir)?);
        let snapshots_dir = data_dir.join("snapshots");
        tokio::fs::create_dir_all(&snapshots_dir)
            .await
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;

        let leases = store.list_profile_leases()?;
        profiles.restore_leases(leases).await;

        let pool = WarmPool::new(
            Arc::clone(&vmm),
            real_netns,
            jailer_uid,
            jailer_gid,
            Arc::new(crate::pool::VsockReadyCheck),
        );
        let mgr = Arc::new(Self {
            vmm,
            store,
            profiles,
            artifacts,
            images,
            pool,
            gateway,
            tokens,
            metrics,
            real_netns,
            max_sessions,
            jailer_uid,
            jailer_gid,
            live: Mutex::new(HashMap::new()),
            snapshots_dir,
        });
        mgr.reattach_all().await?;
        Ok(mgr)
    }

    async fn reattach_all(self: &Arc<Self>) -> Result<(), SessionError> {
        let rows = self.store.list_sessions(false)?;
        for row in rows {
            if row.state == SessionState::Terminated as i32 {
                continue;
            }
            let handle = decode_vm_handle(&row.vm_handle_json)?;
            match self.vmm.reattach(&handle).await {
                Ok(vm_state) => {
                    let state = session_state_from_vm(vm_state);
                    if state == SessionState::Terminated {
                        let _ = self.store.mark_terminated(row.session_id.as_str());
                        continue;
                    }
                    let netns = if self.real_netns {
                        VmNetns {
                            name: row.netns_name.clone(),
                            path: PathBuf::from("/var/run/netns").join(&row.netns_name),
                            real: true,
                        }
                    } else {
                        VmNetns::simulated(&row.vm_id)
                    };
                    let rpc = VsockRpcClient::new(row.vsock_socket.clone());
                    let restored_proxy = reconstruct_persisted_proxy(&row).map(Arc::new);
                    let forwarder = if netns.real && netns.path.exists() {
                        match self
                            .spawn_netns_forwarders(&netns, restored_proxy.clone())
                            .await
                        {
                            Ok(handle) => handle,
                            Err(err) => {
                                warn!(
                                    session_id = %row.session_id,
                                    "failed to rebind netns forwarders on reattach: {err}"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let mut info = session_info_from_row(&row);
                    info.state = state as i32;
                    self.gateway
                        .register_session(&row.session_id, row.vsock_socket.clone())
                        .await;
                    self.live.lock().await.insert(
                        row.session_id.as_str().to_owned(),
                        LiveSession {
                            info,
                            handle,
                            netns,
                            rpc,
                            _proxy: restored_proxy,
                            _forwarder: forwarder,
                            recorder: None,
                            profile_id: row.profile_id.clone(),
                            screenshot_per_action: row.screenshot_per_action,
                            _record_video: row.record_video,
                            human_in_control: row.human_in_control,
                            cdp_gate: None,
                        },
                    );
                    info!(session_id = %row.session_id, "reattached running microVM");
                }
                Err(err) => {
                    warn!(
                        session_id = %row.session_id,
                        "failed to reattach VM; marking terminated: {err}"
                    );
                    let _ = self.store.mark_terminated(row.session_id.as_str());
                }
            }
        }
        self.refresh_active_metric().await;
        Ok(())
    }

    /// Spawns background TTL reaper and artifact TTL cleanup tasks.
    pub fn spawn_maintenance(self: &Arc<Self>, cancel: CancellationToken, artifact_ttl: Duration) {
        let mgr = Arc::clone(self);
        let cancel_ttl = cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    () = cancel_ttl.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = mgr.reap_expired_sessions().await {
                            warn!("TTL reaper error: {err}");
                        }
                    }
                }
            }
        });

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(300));
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        match mgr.artifacts.reap_expired(artifact_ttl).await {
                            Ok(n) if n > 0 => info!(removed = n, "reaped expired session artifacts"),
                            Err(err) => warn!("artifact reaper error: {err}"),
                            _ => {}
                        }
                    }
                }
            }
        });
    }

    async fn refresh_active_metric(&self) {
        let n = self.live.lock().await.len() as u64;
        self.metrics.set_sessions_active(n);
        let status = self.pool.status().await;
        let ready: u64 = status.images.iter().map(|i| u64::from(i.ready)).sum();
        let warming: u64 = status.images.iter().map(|i| u64::from(i.warming)).sum();
        self.metrics.set_pool_ready(ready);
        self.metrics.set_pool_warming(warming);
    }

    async fn reap_expired_sessions(&self) -> Result<(), SessionError> {
        let now = unix_now();
        let expired: Vec<String> = {
            let live = self.live.lock().await;
            live.values()
                .filter(|s| {
                    s.info
                        .expires_at
                        .as_ref()
                        .is_some_and(|ts| ts.seconds > 0 && ts.seconds <= now)
                })
                .map(|s| s.info.session_id.clone())
                .collect()
        };
        for sid in expired {
            let _ = self.terminate_session(&sid).await;
        }
        Ok(())
    }

    /// Creates a session from a warm pool acquire or cold boot (`LC-1..LC-4`).
    pub async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<SessionInfo, SessionError> {
        let timer = LatencyTimer::start();
        if self.live.lock().await.len() as u32 >= self.max_sessions {
            return Err(SessionError::Capacity(format!(
                "max concurrent sessions is {}",
                self.max_sessions
            )));
        }

        let image =
            ImageTag::parse(req.image).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let paths = self.boot_paths_reload_once(&image).await?;

        let resolution = req
            .resolution
            .map(|r| Resolution::new(r.width, r.height))
            .unwrap_or(Resolution::WXGA)
            .validate()
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let vcpus = if req.vcpus == 0 { 2 } else { req.vcpus };
        let memory_mib = if req.memory_mib == 0 {
            2048
        } else {
            req.memory_mib
        };
        let ttl_secs = if req.ttl_secs == 0 {
            30 * 60
        } else {
            req.ttl_secs
        };

        let proxy = req
            .proxy
            .as_ref()
            .map(UpstreamProxy::from_proto)
            .transpose()?;
        let recording = req.recording.unwrap_or_default();
        let profile_id = if req.profile_id.is_empty() {
            None
        } else {
            Some(
                ProfileId::parse(req.profile_id)
                    .map_err(|e| SessionError::InvalidArgument(e.to_string()))?,
            )
        };
        if !paths.variant.has_desktop() {
            if profile_id.is_some() {
                return Err(SessionError::InvalidArgument(
                    "headless image does not accept a browser profile".to_owned(),
                ));
            }
            if recording.video_mp4 {
                return Err(SessionError::InvalidArgument(
                    "headless image does not accept video recording".to_owned(),
                ));
            }
        }

        let session_id = SessionId::generate();
        let profile_image_path = if let Some(pid) = &profile_id {
            let staged = self
                .profiles
                .acquire_lease(pid, &session_id, Some(&paths.blank_profile_path))
                .await?;
            self.store.set_profile_lease(pid, &session_id)?;
            Some(staged)
        } else {
            None
        };

        let mut from_warm_pool = false;
        let (handle, netns) = if req.use_warm_pool && profile_id.is_none() {
            if let Some(warm) = self
                .pool
                .try_acquire(&image, vcpus, memory_mib, resolution)
                .await
            {
                from_warm_pool = true;
                self.metrics.observe_acquire_ms(timer.elapsed_ms());
                (warm.handle, warm.netns)
            } else {
                self.cold_boot(
                    &paths,
                    vcpus,
                    memory_mib,
                    resolution,
                    profile_image_path.clone(),
                )
                .await?
            }
        } else {
            self.cold_boot(&paths, vcpus, memory_mib, resolution, profile_image_path)
                .await?
        };

        if !from_warm_pool {
            self.metrics.observe_boot_ms(timer.elapsed_ms());
        }

        let rpc = VsockRpcClient::new(handle.vsock_socket.clone());
        rpc.wait_until_ready(Duration::from_secs(60))
            .await
            .map_err(|err| {
                SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                    "guest agent not ready: {err}"
                )))
            })?;
        if let Err(err) = rpc
            .reseed_and_sync(
                proxy.as_ref().and_then(|p| p.timezone.as_deref()),
                proxy.as_ref().and_then(|p| p.locale.as_deref()),
                profile_id.is_some(),
            )
            .await
        {
            if let Some(pid) = &profile_id {
                let _ = self.vmm.destroy(&handle).await;
                netns.destroy().await;
                let _ = self.profiles.release_lease(pid, &session_id).await;
                let _ = self.store.clear_profile_lease(pid);
                return Err(SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                    "guest profile mount failed: {err}"
                ))));
            }
            warn!(session_id = %session_id, "reseed_and_sync failed: {err}");
        }

        let proxy_arc = proxy.clone().map(Arc::new);
        let forwarder = match self.spawn_netns_forwarders(&netns, proxy_arc.clone()).await {
            Ok(fwd) => fwd,
            Err(err) => {
                let _ = self.vmm.destroy(&handle).await;
                netns.destroy().await;
                if let Some(pid) = &profile_id {
                    let _ = self.profiles.release_lease(pid, &session_id).await;
                    let _ = self.store.clear_profile_lease(pid);
                }
                return Err(err);
            }
        };

        self.artifacts.ensure_session_dir(&session_id).await?;
        let recorder = if recording.video_mp4 {
            match VideoRecorder::start(
                self.artifacts.as_ref(),
                &session_id,
                handle.vsock_socket.clone(),
                resolution.width,
                resolution.height,
            )
            .await
            {
                Ok(r) => Some(r),
                Err(err) => {
                    warn!(session_id = %session_id, "video recorder disabled: {err}");
                    None
                }
            }
        } else {
            None
        };

        let now = unix_now();
        let info = SessionInfo {
            session_id: session_id.as_str().to_owned(),
            image: image.as_str().to_owned(),
            kernel: paths.kernel_version.clone(),
            state: SessionState::Running as i32,
            vcpus,
            memory_mib,
            resolution: Some(resolution.into()),
            profile_id: profile_id
                .as_ref()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default(),
            from_warm_pool,
            human_in_control: false,
            created_at: Some(prost_types::Timestamp {
                seconds: now,
                nanos: 0,
            }),
            expires_at: Some(prost_types::Timestamp {
                seconds: now + ttl_secs as i64,
                nanos: 0,
            }),
        };

        let row = SessionRow {
            session_id: session_id.clone(),
            vm_id: handle.vm_id.clone(),
            image: image.clone(),
            kernel: paths.kernel_version,
            state: SessionState::Running as i32,
            vcpus,
            memory_mib,
            width: resolution.width,
            height: resolution.height,
            profile_id: profile_id.clone(),
            from_warm_pool,
            human_in_control: false,
            vm_handle_json: encode_vm_handle(&handle)?,
            netns_name: netns.name.clone(),
            vsock_socket: handle.vsock_socket.clone(),
            expires_unix: now + ttl_secs as i64,
            created_unix: now,
            record_video: recording.video_mp4,
            screenshot_per_action: recording.screenshot_per_action,
            proxy_host: proxy.as_ref().map(|p| p.host.clone()),
            proxy_port: proxy.as_ref().map(|p| p.port),
            proxy_scheme: proxy.as_ref().map(|p| p.scheme as i32),
        };
        self.store.upsert_session(&row)?;
        self.gateway
            .register_session(&session_id, handle.vsock_socket.clone())
            .await;

        let _ = self
            .artifacts
            .append_event(
                &session_id,
                SessionEvent {
                    seq: 0,
                    session_id: session_id.as_str().to_owned(),
                    timestamp: None,
                    kind: "lifecycle".to_owned(),
                    summary: if from_warm_pool {
                        "acquired from warm pool".to_owned()
                    } else {
                        "created".to_owned()
                    },
                    screenshot_path: String::new(),
                    metadata_json: "{}".to_owned(),
                },
            )
            .await;

        let elapsed_ms = timer.elapsed_ms();
        let has_network = handle.has_network;
        let netns_name = netns.name.clone();
        let vm_id = handle.vm_id.clone();

        self.live.lock().await.insert(
            session_id.as_str().to_owned(),
            LiveSession {
                info: info.clone(),
                handle,
                netns,
                rpc,
                _proxy: proxy_arc,
                _forwarder: forwarder,
                recorder,
                profile_id,
                screenshot_per_action: recording.screenshot_per_action,
                _record_video: recording.video_mp4,
                human_in_control: false,
                cdp_gate: None,
            },
        );
        self.metrics.inc_sessions_created();
        self.refresh_active_metric().await;
        tracing::info!(
            session_id = %session_id,
            vm_id = %vm_id,
            image = %image,
            has_network,
            netns = %netns_name,
            from_warm_pool,
            elapsed_ms,
            "kevind session created"
        );
        Ok(info)
    }

    async fn cold_boot(
        &self,
        paths: &crate::images::ImageBootPaths,
        vcpus: u32,
        memory_mib: u32,
        resolution: Resolution,
        profile_image_path: Option<PathBuf>,
    ) -> Result<(VmHandle, VmNetns), SessionError> {
        let vm_id = VmId::generate();
        let netns = if self.real_netns {
            VmNetns::create(&vm_id).await?
        } else {
            VmNetns::simulated(&vm_id)
        };

        let mut mac_seed = [0_u8; 4];
        let _ = getrandom::fill(&mut mac_seed);

        // A profile session can restore the golden snapshot when that snapshot
        // includes an unmounted `/dev/vdc` slot. When real networking is
        // enabled, skip snapshots captured without `eth0` so cold boot attaches
        // the TAP device.
        let golden = paths
            .golden_snapshot
            .as_ref()
            .filter(|snap| {
                (profile_image_path.is_none() || snap.has_profile_drive)
                    && (!netns.real || snap.has_network)
            })
            .cloned();
        let boot_res = if let Some(golden) = golden {
            let restore_profile = if profile_image_path.is_some() {
                profile_image_path
            } else {
                golden
                    .has_profile_drive
                    .then(|| paths.blank_profile_path.clone())
            };
            self.vmm
                .restore(&RestoreSpec {
                    vm_id: vm_id.clone(),
                    snapshot: golden,
                    rootfs_path: paths.rootfs_path.clone(),
                    profile_image_path: restore_profile,
                    netns_path: netns.real.then(|| netns.path.clone()),
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    vcpus,
                    memory_mib,
                    uffd_socket_path: None,
                })
                .await
        } else {
            self.vmm
                .boot(&VmSpec {
                    vm_id: vm_id.clone(),
                    kernel_path: paths.kernel_path.clone(),
                    rootfs_path: paths.rootfs_path.clone(),
                    overlay_template_path: paths.overlay_template_path.clone(),
                    profile_image_path,
                    vcpus,
                    memory_mib,
                    resolution,
                    guest_mac: generate_guest_mac(&mac_seed),
                    netns_path: netns.real.then(|| netns.path.clone()),
                    guest_cid: 3,
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    balloon_mib: None,
                    for_golden_snapshot: false,
                })
                .await
        };

        match boot_res {
            Ok(handle) => Ok((handle, netns)),
            Err(err) => {
                netns.destroy().await;
                Err(err.into())
            }
        }
    }

    async fn spawn_netns_forwarders(
        &self,
        netns: &VmNetns,
        upstream: Option<Arc<UpstreamProxy>>,
    ) -> Result<Option<ProxyForwarderHandle>, SessionError> {
        if !netns.real {
            return Ok(None);
        }
        let tcp_addr = SocketAddr::new(IpAddr::V4(HOST_TAP_IP), TRANSPARENT_TCP_PORT);
        let std_tcp = bind_listener_in_netns(&netns.path, tcp_addr)?;
        let tcp_listener = tokio::net::TcpListener::from_std(std_tcp)?;

        let dns_addr = SocketAddr::new(IpAddr::V4(HOST_TAP_IP), TRANSPARENT_DNS_PORT);
        let std_dns_udp = bind_udp_in_netns(&netns.path, dns_addr)?;
        let dns_udp = tokio::net::UdpSocket::from_std(std_dns_udp)?;
        let std_dns_tcp = bind_listener_in_netns(&netns.path, dns_addr)?;
        let dns_tcp = tokio::net::TcpListener::from_std(std_dns_tcp)?;

        let cancel = CancellationToken::new();
        spawn_transparent_forwarder_with_cancel(
            tcp_listener,
            upstream.clone(),
            None,
            cancel.clone(),
        );
        spawn_dns_forwarder_with_cancel(dns_udp, dns_tcp, upstream, None, cancel.clone());
        Ok(Some(ProxyForwarderHandle::new(cancel)))
    }

    /// Returns session metadata.
    pub async fn get_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let live = self.live.lock().await;
        live.get(session_id)
            .map(|s| s.info.clone())
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))
    }

    /// Lists sessions.
    pub async fn list_sessions(
        &self,
        include_terminated: bool,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        if include_terminated {
            Ok(self
                .store
                .list_sessions(true)?
                .into_iter()
                .map(|r| session_info_from_row(&r))
                .collect())
        } else {
            let live = self.live.lock().await;
            Ok(live.values().map(|s| s.info.clone()).collect())
        }
    }

    /// Idempotent terminate (`LC-3`).
    pub async fn terminate_session(&self, session_id: &str) -> Result<bool, SessionError> {
        let removed = {
            let mut live = self.live.lock().await;
            live.remove(session_id)
        };
        let Some(mut session) = removed else {
            // Idempotent: already gone.
            let _ = self.store.mark_terminated(session_id);
            return Ok(true);
        };

        if let Some(rec) = session.recorder.take() {
            rec.stop().await;
        }
        if let Some(pid) = &session.profile_id {
            let sid = SessionId::parse(session_id)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
            if session.handle.state == kevin_vmm::VmState::Running {
                let flush_req = ExecRequest {
                    session_id: String::new(),
                    argv: vec![
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        "pkill -TERM -f chromium 2>/dev/null || true; i=0; while pgrep -f chromium >/dev/null 2>&1 && [ $i -lt 10 ]; do sleep 0.05; i=$((i + 1)); done; sync; umount /run/profile 2>/dev/null || sync".to_owned(),
                    ],
                    env: vec![v1::EnvVar {
                        key: "USER".to_owned(),
                        value: "root".to_owned(),
                    }],
                    cwd: String::new(),
                    timeout_ms: 5_000,
                };
                let _ = session
                    .rpc
                    .call_with_timeout(
                        agent_request::Payload::Exec(flush_req),
                        Duration::from_secs(6),
                    )
                    .await;
            }
            let disk = session
                .handle
                .chroot_root
                .join(kevin_vmm::CHROOT_PROFILE_NAME);
            let _ = self.vmm.pause(&session.handle).await;
            if let Err(err) = self.profiles.capture_guest_disk(pid, &sid, &disk).await {
                warn!(error = %err, "failed to capture the guest profile disk");
            }
            let _ = self.profiles.release_lease(pid, &sid).await;
            let _ = self.store.clear_profile_lease(pid);
        }
        let _ = self.vmm.destroy(&session.handle).await;
        session.netns.destroy().await;
        self.gateway.unregister_session(session_id).await;
        self.store.mark_terminated(session_id)?;
        self.metrics.inc_sessions_terminated();
        self.metrics.clear_vm_usage(session_id).await;
        self.refresh_active_metric().await;
        tracing::info!(session_id = %session_id, "kevind session terminated");

        if let Ok(sid) = SessionId::parse(session_id) {
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: session_id.to_owned(),
                        timestamp: None,
                        kind: "lifecycle".to_owned(),
                        summary: "terminated".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        Ok(false)
    }

    /// Pauses a session in place (`LC-7`).
    pub async fn pause_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        self.vmm.pause(&session.handle).await?;
        session.info.state = SessionState::Paused as i32;
        session.handle.state = kevin_vmm::VmState::Paused;
        self.store.set_state(session_id, SessionState::Paused)?;
        Ok(session.info.clone())
    }

    /// Resumes a paused session (`LC-7`).
    pub async fn resume_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        self.vmm.resume(&session.handle).await?;
        session.info.state = SessionState::Running as i32;
        session.handle.state = kevin_vmm::VmState::Running;
        self.store.set_state(session_id, SessionState::Running)?;
        Ok(session.info.clone())
    }

    /// Captures a screenshot (`CU-1`).
    pub async fn screenshot(
        &self,
        req: ScreenshotRequest,
    ) -> Result<ScreenshotResponse, SessionError> {
        let timer = LatencyTimer::start();
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let resp = rpc
            .call(agent_request::Payload::Screenshot(agent_req))
            .await?;
        self.metrics.observe_screenshot_ms(timer.elapsed_ms());
        let mut shot = match resp.payload {
            Some(v1::agent_response::Payload::Screenshot(s)) => s,
            _ => {
                return Err(SessionError::InvalidArgument(
                    "guest returned empty screenshot payload".to_owned(),
                ));
            }
        };
        let session_id =
            SessionId::parse(&sid).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let ext = if shot.format == v1::ImageFormat::Jpeg as i32 {
            "jpg"
        } else {
            "png"
        };
        let rel = self
            .artifacts
            .write_screenshot(&session_id, unix_now() as u64, &shot.data, ext)
            .await?;
        shot.artifact_path = rel.display().to_string();
        Ok(shot)
    }

    /// Dispatches a computer-use action (`CU-2..CU-4`), pausing when a human holds control (`LV-3`).
    pub async fn act(&self, req: ActRequest) -> Result<ActResponse, SessionError> {
        let timer = LatencyTimer::start();
        let sid = req.session_id.clone();
        let (rpc, screenshot_per_action) = {
            let live = self.live.lock().await;
            let session = live
                .get(&sid)
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?;
            if session.human_in_control {
                return Err(SessionError::HumanInControl(sid));
            }
            (session.rpc.clone(), session.screenshot_per_action)
        };
        let mut agent_req = req;
        let action_summary = action_summary(&agent_req);
        agent_req.session_id.clear();
        let resp = rpc.call(agent_request::Payload::Act(agent_req)).await?;
        let mut act = match resp.payload {
            Some(v1::agent_response::Payload::Act(a)) => a,
            _ => ActResponse::default(),
        };

        let session_id =
            SessionId::parse(&sid).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let mut screenshot_path = String::new();
        if screenshot_per_action
            && let Ok(shot) = self
                .screenshot(ScreenshotRequest {
                    session_id: sid.clone(),
                    format: v1::ImageFormat::Png as i32,
                    jpeg_quality: 0,
                    region: None,
                    downscale: None,
                })
                .await
        {
            screenshot_path = shot.artifact_path.clone();
            act.screenshot = Some(shot);
        }
        let ev = self
            .artifacts
            .append_event(
                &session_id,
                SessionEvent {
                    seq: 0,
                    session_id: sid,
                    timestamp: None,
                    kind: "action".to_owned(),
                    summary: action_summary,
                    screenshot_path,
                    metadata_json: "{}".to_owned(),
                },
            )
            .await?;
        act.event_seq = ev.seq;
        self.metrics.observe_action_ms(timer.elapsed_ms());
        Ok(act)
    }

    /// Forwards wait-for-settle to the guest agent (`CU-5`).
    pub async fn wait_for_settle(
        &self,
        req: WaitForSettleRequest,
    ) -> Result<WaitResponse, SessionError> {
        let guest_timeout = Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        self.forward_wait(
            req.session_id.clone(),
            agent_request::Payload::WaitForSettle(req),
            guest_timeout,
        )
        .await
    }

    /// Forwards wait-for-window-title to the guest agent (`CU-5`).
    pub async fn wait_for_window_title(
        &self,
        req: WaitForWindowTitleRequest,
    ) -> Result<WaitResponse, SessionError> {
        let guest_timeout = Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        self.forward_wait(
            req.session_id.clone(),
            agent_request::Payload::WaitForWindowTitle(req),
            guest_timeout,
        )
        .await
    }

    /// Guest agent ping: version, uptime, and whether Chromium CDP is accepting connections.
    pub async fn ping_session(&self, session_id: &str) -> Result<PongResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?
        };
        Ok(rpc.ping().await?)
    }

    /// Blocks until guest Chromium CDP accepts TCP, or until `timeout_ms`.
    ///
    /// Implemented as a host-side `Ping` poll so short vsock RPCs stay under the
    /// default timeout and older guest agents (Ping only) still work.
    pub async fn wait_for_browser_ready(
        &self,
        req: WaitForBrowserReadyRequest,
    ) -> Result<WaitResponse, SessionError> {
        let start = std::time::Instant::now();
        let deadline = start + Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        loop {
            let pong = self.ping_session(&req.session_id).await?;
            if pong.browser_ready {
                return Ok(WaitResponse {
                    matched: true,
                    window_title: String::new(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            if std::time::Instant::now() >= deadline {
                return Ok(WaitResponse {
                    matched: false,
                    window_title: String::new(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn forward_wait(
        &self,
        session_id: String,
        payload: agent_request::Payload,
        guest_timeout: Duration,
    ) -> Result<WaitResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id))?
        };
        // Host deadline must outlive the guest wait or the vsock RPC aborts early.
        let host_timeout = guest_timeout + Duration::from_secs(15);
        let resp = rpc.call_with_timeout(payload, host_timeout).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::Wait(w)) => Ok(w),
            _ => Ok(WaitResponse::default()),
        }
    }

    /// Reads the guest clipboard (`CU-6`).
    pub async fn read_clipboard(&self, session_id: &str) -> Result<ClipboardData, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?
        };
        let resp = rpc
            .call(agent_request::Payload::ReadClipboard(Empty {}))
            .await?;
        match resp.payload {
            Some(v1::agent_response::Payload::Clipboard(c)) => Ok(c),
            _ => Ok(ClipboardData::default()),
        }
    }

    /// Writes the guest clipboard (`CU-6`).
    pub async fn write_clipboard(&self, req: WriteClipboardRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::WriteClipboard(agent_req))
            .await?;
        Ok(())
    }

    /// Returns host-reachable CDP URLs (`BR-1`, `BR-2`).
    ///
    /// The URLs carry a non-interactive live-view token. The gRPC socket is the
    /// only place that token is minted. The TCP gateway rejects CDP without it.
    pub async fn browser_info(&self, session_id: &str) -> Result<BrowserInfo, SessionError> {
        let sid = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let mut live = self.live.lock().await;
        if !live.contains_key(session_id) {
            return Err(SessionError::NotFound(session_id.to_owned()));
        }
        let secret = self.cdp_gate_secret(&mut live, &sid).await?;
        Ok(BrowserInfo {
            cdp_ws_url: self.gateway.cdp_ws_url(&sid, &secret),
            cdp_http_url: self.gateway.cdp_http_url(&sid, &secret),
            downloads_dir: "/home/agent/Downloads".to_owned(),
        })
    }

    /// Reuses the session CDP token until it is near expiry, then mints another.
    async fn cdp_gate_secret(
        &self,
        live: &mut HashMap<String, LiveSession>,
        sid: &SessionId,
    ) -> Result<String, SessionError> {
        let fresh = live.get(sid.as_str()).and_then(|session| {
            session.cdp_gate.as_ref().and_then(|gate| {
                (gate.expires_at > Instant::now() + Duration::from_secs(30))
                    .then(|| gate.raw_secret.clone())
            })
        });
        if let Some(secret) = fresh {
            return Ok(secret);
        }
        let issued = self
            .tokens
            .issue(sid.clone(), false, MAX_VIEW_TOKEN_TTL)
            .await
            .map_err(SessionError::InvalidArgument)?;
        let session = live
            .get_mut(sid.as_str())
            .ok_or_else(|| SessionError::NotFound(sid.as_str().to_owned()))?;
        let secret = issued.raw_secret.clone();
        session.cdp_gate = Some(CdpGate {
            raw_secret: issued.raw_secret,
            expires_at: Instant::now() + issued.ttl,
        });
        Ok(secret)
    }

    /// Restarts Chromium inside the guest without rebooting the VM (`BR-3`).
    pub async fn restart_browser(
        &self,
        req: RestartBrowserRequest,
    ) -> Result<BrowserInfo, SessionError> {
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::RestartBrowser(agent_req))
            .await?;
        self.browser_info(&sid).await
    }

    /// Executes a guest command (`SH-1`).
    pub async fn exec(&self, req: ExecRequest) -> Result<ExecResponse, SessionError> {
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let summary = format!("exec {}", req.argv.join(" "));
        let raw_timeout_ms = if req.timeout_ms == 0 {
            60_000
        } else {
            req.timeout_ms
        };
        let clamped_timeout_ms = raw_timeout_ms.clamp(100, 3_600_000);
        let host_timeout = Duration::from_millis(clamped_timeout_ms) + Duration::from_secs(15);
        let mut agent_req = req;
        agent_req.session_id.clear();
        agent_req.timeout_ms = clamped_timeout_ms;
        let resp = rpc
            .call_with_timeout(agent_request::Payload::Exec(agent_req), host_timeout)
            .await?;
        if let Ok(session_id) = SessionId::parse(&sid) {
            let _ = self
                .artifacts
                .append_event(
                    &session_id,
                    SessionEvent {
                        seq: 0,
                        session_id: sid,
                        timestamp: None,
                        kind: "exec".to_owned(),
                        summary,
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        match resp.payload {
            Some(v1::agent_response::Payload::Exec(e)) => Ok(e),
            _ => Ok(ExecResponse::default()),
        }
    }

    /// Reads a guest file (`SH-3`).
    pub async fn read_file(&self, req: ReadFileRequest) -> Result<FileBytesResponse, SessionError> {
        let session_id = req.session_id.clone();
        let mut agent_req = req;
        agent_req.session_id.clear();
        self.forward_file_bytes(session_id, agent_request::Payload::ReadFile(agent_req))
            .await
    }

    async fn forward_file_bytes(
        &self,
        session_id: String,
        payload: agent_request::Payload,
    ) -> Result<FileBytesResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id))?
        };
        let resp = rpc.call(payload).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::FileBytes(b)) => Ok(b),
            _ => Ok(FileBytesResponse::default()),
        }
    }

    /// Writes a guest file (`SH-3`).
    pub async fn write_file(&self, req: WriteFileRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::WriteFile(agent_req))
            .await?;
        Ok(())
    }

    /// Lists a guest directory (`SH-3`).
    pub async fn list_dir(&self, req: ListDirRequest) -> Result<ListDirResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let resp = rpc.call(agent_request::Payload::ListDir(agent_req)).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::ListDir(l)) => Ok(l),
            _ => Ok(ListDirResponse::default()),
        }
    }

    /// Deletes a guest file or directory (`SH-3`).
    pub async fn delete_file(&self, req: DeleteFileRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::DeleteFile(agent_req))
            .await?;
        Ok(())
    }

    /// Issues a live-view token and returns the WebSocket and HTML5 viewer URLs (`LV-1..LV-3`).
    pub async fn create_live_view(
        &self,
        req: CreateLiveViewRequest,
    ) -> Result<LiveViewInfo, SessionError> {
        let sid = SessionId::parse(&req.session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let image_tag = {
            let live = self.live.lock().await;
            let session = live
                .get(sid.as_str())
                .ok_or_else(|| SessionError::NotFound(sid.as_str().to_owned()))?;
            ImageTag::parse(&session.info.image)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?
        };
        let paths = self.boot_paths_reload_once(&image_tag).await?;
        if !paths.variant.has_desktop() {
            return Err(SessionError::FailedPrecondition(
                "image variant does not provide a desktop display for live view".to_owned(),
            ));
        }
        let ttl = Duration::from_secs(if req.ttl_secs == 0 { 600 } else { req.ttl_secs });
        let issued: IssuedViewToken = self
            .tokens
            .issue(sid.clone(), req.interactive, ttl)
            .await
            .map_err(SessionError::InvalidArgument)?;

        if req.interactive {
            let mut live = self.live.lock().await;
            if let Some(session) = live.get_mut(sid.as_str()) {
                session.human_in_control = true;
                session.info.human_in_control = true;
            }
            self.store.set_human_in_control(sid.as_str(), true)?;
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: sid.as_str().to_owned(),
                        timestamp: None,
                        kind: "takeover".to_owned(),
                        summary: "human took interactive control".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }

        let expires = unix_now() + issued.ttl.as_secs() as i64;
        Ok(LiveViewInfo {
            token_id: issued.token_id,
            ws_url: self.gateway.live_view_ws_url(&sid, &issued.raw_secret),
            interactive: issued.interactive,
            expires_at: Some(prost_types::Timestamp {
                seconds: expires,
                nanos: 0,
            }),
            view_url: self.gateway.live_view_url(&sid, &issued.raw_secret),
        })
    }

    /// Revokes a live-view token.
    pub async fn revoke_live_view(
        &self,
        session_id: &str,
        token_id: &str,
    ) -> Result<(), SessionError> {
        let _ = session_id;
        let _ = self.tokens.revoke(token_id).await;
        Ok(())
    }

    /// Releases human interactive control back to the agent (`LV-3`).
    pub async fn release_control(&self, session_id: &str) -> Result<(), SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        session.human_in_control = false;
        session.info.human_in_control = false;
        session.cdp_gate = None;
        self.store.set_human_in_control(session_id, false)?;
        drop(live);
        self.tokens.revoke_session(session_id).await;
        if let Ok(sid) = SessionId::parse(session_id) {
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: session_id.to_owned(),
                        timestamp: None,
                        kind: "takeover".to_owned(),
                        summary: "human released control".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        Ok(())
    }

    /// Snapshots a running session (`LC-5`).
    pub async fn snapshot_session(
        &self,
        session_id: &str,
        diff: bool,
        label: &str,
    ) -> Result<SnapshotId, SessionError> {
        if diff {
            tracing::debug!("diff snapshots are not loadable alone; writing a full snapshot");
        }
        let (handle, image, kernel, vcpus, memory_mib, width, height) = {
            let live = self.live.lock().await;
            let session = live
                .get(session_id)
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
            if session.profile_id.is_some() || !session.info.profile_id.is_empty() {
                return Err(SessionError::FailedPrecondition(
                    "cannot snapshot a session with an attached persistent profile".to_owned(),
                ));
            }
            (
                session.handle.clone(),
                ImageTag::parse(&session.info.image)
                    .map_err(|e| SessionError::InvalidArgument(e.to_string()))?,
                session.info.kernel.clone(),
                session.info.vcpus,
                session.info.memory_mib,
                session
                    .info
                    .resolution
                    .as_ref()
                    .map(|r| r.width)
                    .unwrap_or(1280),
                session
                    .info
                    .resolution
                    .as_ref()
                    .map(|r| r.height)
                    .unwrap_or(800),
            )
        };
        let snap_id = SnapshotId::generate();
        let target = self.snapshots_dir.join(snap_id.as_str());
        tokio::fs::create_dir_all(&target)
            .await
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let kind = SnapshotType::Full;
        let files = self.vmm.snapshot(&handle, &target, kind).await?;
        let source = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        self.store.insert_snapshot(&SnapshotRow {
            snapshot_id: snap_id.clone(),
            source_session_id: source,
            image,
            kernel,
            vcpus,
            memory_mib,
            width,
            height,
            files_json: encode_snapshot_files(&files)?,
            label: label.to_owned(),
            created_unix: unix_now(),
        })?;
        Ok(snap_id)
    }

    /// Restores a snapshot as a new session (`LC-5`).
    pub async fn restore_session(
        &self,
        snapshot_id: &str,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
    ) -> Result<SessionInfo, SessionError> {
        let row = self
            .store
            .get_snapshot(snapshot_id)?
            .ok_or_else(|| SessionError::SnapshotNotFound(snapshot_id.to_owned()))?;
        let files = decode_snapshot_files(&row.files_json)?;
        self.restore_from_files(
            &row.image,
            &row.kernel,
            row.vcpus,
            row.memory_mib,
            Resolution::new(row.width, row.height),
            files,
            ttl_secs,
            proxy,
            recording,
            1,
        )
        .await
        .map(|mut v| v.remove(0))
    }

    /// Forks N sessions from one snapshot with fresh entropy/MAC/clock (`LC-6`).
    pub async fn fork_snapshot(
        &self,
        snapshot_id: &str,
        count: u32,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        let n = count.clamp(1, 8);
        let row = self
            .store
            .get_snapshot(snapshot_id)?
            .ok_or_else(|| SessionError::SnapshotNotFound(snapshot_id.to_owned()))?;
        let files = decode_snapshot_files(&row.files_json)?;
        self.restore_from_files(
            &row.image,
            &row.kernel,
            row.vcpus,
            row.memory_mib,
            Resolution::new(row.width, row.height),
            files,
            ttl_secs,
            proxy,
            recording,
            n,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn restore_from_files(
        &self,
        image: &ImageTag,
        kernel: &str,
        vcpus: u32,
        memory_mib: u32,
        resolution: Resolution,
        files: SnapshotFiles,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
        count: u32,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        let paths = self
            .images
            .boot_paths(image)
            .await
            .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))?;
        let upstream = proxy.as_ref().map(UpstreamProxy::from_proto).transpose()?;
        let recording = recording.unwrap_or_default();
        if !paths.variant.has_desktop() && recording.video_mp4 {
            return Err(SessionError::InvalidArgument(
                "headless image does not accept video recording".to_owned(),
            ));
        }
        let ttl_secs = if ttl_secs == 0 { 30 * 60 } else { ttl_secs };
        let mut out = Vec::with_capacity(count as usize);

        for _ in 0..count {
            if self.live.lock().await.len() as u32 >= self.max_sessions {
                return Err(SessionError::Capacity(format!(
                    "max concurrent sessions is {}",
                    self.max_sessions
                )));
            }
            let session_id = SessionId::generate();
            let vm_id = VmId::generate();
            let netns = if self.real_netns {
                VmNetns::create(&vm_id).await?
            } else {
                VmNetns::simulated(&vm_id)
            };
            let handle = self
                .vmm
                .restore(&RestoreSpec {
                    vm_id: vm_id.clone(),
                    snapshot: files.clone(),
                    rootfs_path: paths.rootfs_path.clone(),
                    profile_image_path: files
                        .has_profile_drive
                        .then(|| paths.blank_profile_path.clone()),
                    netns_path: netns.real.then(|| netns.path.clone()),
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    vcpus,
                    memory_mib,
                    uffd_socket_path: None,
                })
                .await
                .inspect_err(|_| {
                    // Best-effort cleanup of the netns on failure.
                    let netns = netns.clone();
                    tokio::spawn(async move {
                        netns.destroy().await;
                    });
                })?;

            let rpc = VsockRpcClient::new(handle.vsock_socket.clone());
            rpc.wait_until_ready(Duration::from_secs(60))
                .await
                .map_err(|err| {
                    SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                        "guest agent not ready: {err}"
                    )))
                })?;
            let _ = rpc
                .reseed_and_sync(
                    upstream.as_ref().and_then(|p| p.timezone.as_deref()),
                    upstream.as_ref().and_then(|p| p.locale.as_deref()),
                    false,
                )
                .await;

            let upstream_arc = upstream.clone().map(Arc::new);
            let forwarder = match self
                .spawn_netns_forwarders(&netns, upstream_arc.clone())
                .await
            {
                Ok(fwd) => fwd,
                Err(err) => {
                    let _ = self.vmm.destroy(&handle).await;
                    netns.destroy().await;
                    return Err(err);
                }
            };

            self.artifacts.ensure_session_dir(&session_id).await?;
            let recorder = if recording.video_mp4 {
                VideoRecorder::start(
                    self.artifacts.as_ref(),
                    &session_id,
                    handle.vsock_socket.clone(),
                    resolution.width,
                    resolution.height,
                )
                .await
                .ok()
            } else {
                None
            };

            let now = unix_now();
            let info = SessionInfo {
                session_id: session_id.as_str().to_owned(),
                image: image.as_str().to_owned(),
                kernel: kernel.to_owned(),
                state: SessionState::Running as i32,
                vcpus,
                memory_mib,
                resolution: Some(resolution.into()),
                profile_id: String::new(),
                from_warm_pool: false,
                human_in_control: false,
                created_at: Some(prost_types::Timestamp {
                    seconds: now,
                    nanos: 0,
                }),
                expires_at: Some(prost_types::Timestamp {
                    seconds: now + ttl_secs as i64,
                    nanos: 0,
                }),
            };
            self.store.upsert_session(&SessionRow {
                session_id: session_id.clone(),
                vm_id,
                image: image.clone(),
                kernel: kernel.to_owned(),
                state: SessionState::Running as i32,
                vcpus,
                memory_mib,
                width: resolution.width,
                height: resolution.height,
                profile_id: None,
                from_warm_pool: false,
                human_in_control: false,
                vm_handle_json: encode_vm_handle(&handle)?,
                netns_name: netns.name.clone(),
                vsock_socket: handle.vsock_socket.clone(),
                expires_unix: now + ttl_secs as i64,
                created_unix: now,
                record_video: recording.video_mp4,
                screenshot_per_action: recording.screenshot_per_action,
                proxy_host: upstream.as_ref().map(|p| p.host.clone()),
                proxy_port: upstream.as_ref().map(|p| p.port),
                proxy_scheme: upstream.as_ref().map(|p| p.scheme as i32),
            })?;
            self.gateway
                .register_session(&session_id, handle.vsock_socket.clone())
                .await;
            self.live.lock().await.insert(
                session_id.as_str().to_owned(),
                LiveSession {
                    info: info.clone(),
                    handle,
                    netns,
                    rpc,
                    _proxy: upstream_arc,
                    _forwarder: forwarder,
                    recorder,
                    profile_id: None,
                    screenshot_per_action: recording.screenshot_per_action,
                    _record_video: recording.video_mp4,
                    human_in_control: false,
                    cdp_gate: None,
                },
            );
            self.metrics.inc_sessions_created();
            out.push(info);
        }
        self.refresh_active_metric().await;
        Ok(out)
    }

    /// Returns artifact paths for a session (`OB-1..OB-3`).
    pub async fn get_artifacts(&self, session_id: &str) -> Result<SessionArtifacts, SessionError> {
        let sid = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let paths = self.artifacts.paths(&sid).await?;
        Ok(SessionArtifacts {
            session_dir: paths.session_dir.display().to_string(),
            events_jsonl_path: paths.events_jsonl.display().to_string(),
            video_mp4_path: paths.video_mp4.display().to_string(),
            screenshot_paths: paths
                .screenshots
                .into_iter()
                .map(|p| p.display().to_string())
                .collect(),
        })
    }

    /// Configures warm pool targets (`LC-4`).
    pub async fn configure_warm_pool(
        &self,
        targets: Vec<v1::WarmPoolTarget>,
    ) -> Result<v1::WarmPoolStatus, SessionError> {
        // Pick up a golden snapshot written after this daemon started.
        if let Err(err) = self.images.reload().await {
            warn!("image catalog reload before warm pool configure failed: {err}");
        }
        let mut cfgs = Vec::with_capacity(targets.len());
        for t in targets {
            let image = ImageTag::parse(t.image)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
            let paths = self
                .images
                .boot_paths(&image)
                .await
                .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))?;
            let resolution = t
                .resolution
                .map(|r| Resolution::new(r.width, r.height))
                .unwrap_or(Resolution::WXGA);
            cfgs.push(PoolTargetConfig {
                image,
                min_size: t.min_size,
                max_size: t.max_size.max(t.min_size),
                vcpus: if t.vcpus == 0 { 2 } else { t.vcpus },
                memory_mib: if t.memory_mib == 0 {
                    2048
                } else {
                    t.memory_mib
                },
                resolution,
                kernel_path: paths.kernel_path,
                rootfs_path: paths.rootfs_path,
                overlay_template_path: paths.overlay_template_path,
                blank_profile_path: paths.blank_profile_path,
                golden_snapshot: paths.golden_snapshot,
                variant: paths.variant,
            });
        }
        Ok(self.pool.configure(cfgs).await)
    }

    /// Loads boot paths, and reloads the catalog once when the tag is missing.
    ///
    /// A daemon started before `kevin-image build` then sees the new manifest
    /// without a restart.
    async fn boot_paths_reload_once(
        &self,
        image: &ImageTag,
    ) -> Result<crate::images::ImageBootPaths, SessionError> {
        match self.images.boot_paths(image).await {
            Ok(paths) => Ok(paths),
            Err(ImageCatalogError::NotFound(_)) => {
                if let Err(err) = self.images.reload().await {
                    warn!(%image, "image catalog reload after miss failed: {err}");
                }
                self.images
                    .boot_paths(image)
                    .await
                    .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))
            }
            Err(err) => Err(SessionError::ImageNotFound(format!(
                "{} ({err})",
                image.as_str()
            ))),
        }
    }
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
mod tests {
    use async_trait::async_trait;
    use kevin_image::{DEFAULT_KERNEL_VERSION, ImageManifest, ImageVariant};
    use kevin_proto::frame::{decode_frame_len, decode_payload, encode_frame};
    use kevin_proto::v1::{AgentRequest, AgentResponse, agent_response};
    use kevin_vmm::FakeVmm;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;
    use crate::gateway::start_gateway;
    use crate::images::ensure_placeholder_image_files;

    struct VsockSimVmm {
        inner: FakeVmm,
    }

    impl VsockSimVmm {
        fn new(base_dir: PathBuf) -> Self {
            Self {
                inner: FakeVmm::new(base_dir),
            }
        }

        fn spawn_mock_agent(vsock_path: PathBuf) {
            if vsock_path.exists() {
                let _ = std::fs::remove_file(&vsock_path);
            }
            let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock");
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut line = Vec::new();
                        let mut b = [0_u8; 1];
                        while line.len() < 64 {
                            if stream.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            line.push(b[0]);
                            if b[0] == b'\n' {
                                break;
                            }
                        }
                        if line == b"CONNECT 5002\n" {
                            if stream.write_all(b"OK 5002\nRFB 003.008\n").await.is_err() {
                                return;
                            }
                            let mut sink = [0_u8; 256];
                            while let Ok(n) = stream.read(&mut sink).await {
                                if n == 0 {
                                    break;
                                }
                            }
                            return;
                        }
                        if stream.write_all(b"OK 5000\n").await.is_err() {
                            return;
                        }
                        let mut hdr = [0_u8; 4];
                        if stream.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let Ok(len) = decode_frame_len(hdr) else {
                            return;
                        };
                        let mut body = vec![0_u8; len];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let Ok(req) = decode_payload::<AgentRequest>(&body) else {
                            return;
                        };
                        let payload = match req.payload {
                            Some(agent_request::Payload::Ping(_)) => {
                                Some(agent_response::Payload::Pong(PongResponse {
                                    agent_version: "test".to_owned(),
                                    uptime_ms: 1,
                                    browser_ready: true,
                                }))
                            }
                            Some(agent_request::Payload::ReseedAndSync(_)) => {
                                Some(agent_response::Payload::Ok(Empty {}))
                            }
                            Some(agent_request::Payload::Exec(exec_req)) => {
                                if exec_req.argv.first().map(String::as_str) == Some("slow") {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                }
                                Some(agent_response::Payload::Exec(ExecResponse {
                                    exit_code: 0,
                                    stdout: exec_req.timeout_ms.to_string().into_bytes(),
                                    stderr: Vec::new(),
                                    timed_out: false,
                                }))
                            }
                            _ => Some(agent_response::Payload::Ok(Empty {})),
                        };
                        let resp = AgentResponse {
                            request_id: req.request_id,
                            error: String::new(),
                            payload,
                        };
                        if let Ok(frame) = encode_frame(&resp) {
                            let _ = stream.write_all(&frame).await;
                        }
                    });
                }
            });
        }
    }

    #[async_trait]
    impl Vmm for VsockSimVmm {
        async fn boot(&self, spec: &VmSpec) -> Result<VmHandle, kevin_vmm::VmmError> {
            let handle = self.inner.boot(spec).await?;
            Self::spawn_mock_agent(handle.vsock_socket.clone());
            Ok(handle)
        }

        async fn restore(&self, spec: &RestoreSpec) -> Result<VmHandle, kevin_vmm::VmmError> {
            let handle = self.inner.restore(spec).await?;
            Self::spawn_mock_agent(handle.vsock_socket.clone());
            Ok(handle)
        }

        async fn snapshot(
            &self,
            handle: &VmHandle,
            target_dir: &std::path::Path,
            kind: SnapshotType,
        ) -> Result<SnapshotFiles, kevin_vmm::VmmError> {
            self.inner.snapshot(handle, target_dir, kind).await
        }

        async fn pause(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
            self.inner.pause(handle).await
        }

        async fn resume(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
            self.inner.resume(handle).await
        }

        async fn reattach(
            &self,
            handle: &VmHandle,
        ) -> Result<kevin_vmm::VmState, kevin_vmm::VmmError> {
            self.inner.reattach(handle).await
        }

        async fn destroy(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
            self.inner.destroy(handle).await
        }
    }

    async fn setup_test_manager() -> (tempfile::TempDir, Arc<SessionManager>, CancellationToken) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let images_dir = tmp.path().join("images");
        let browser_dir = images_dir.join("debian-xfce-chromium__2026.12");
        ensure_placeholder_image_files(&browser_dir)
            .await
            .expect("placeholders");
        let browser_manifest = ImageManifest {
            tag: ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag"),
            variant: ImageVariant::Browser,
            kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
            kernel_sha256: "k".to_owned(),
            rootfs_sha256: "r".to_owned(),
            rootfs_path: browser_dir.join("rootfs.ext4"),
            kernel_path: browser_dir.join("vmlinux"),
            overlay_template_path: browser_dir.join("overlay-template.ext4"),
            blank_profile_path: browser_dir.join("profile-blank.ext4"),
            golden_snapshot: None,
        };
        let catalog = ImageCatalog::new(&images_dir);
        catalog.insert(browser_manifest).await;

        let coding_dir = images_dir.join("debian-coding__2026.12");
        ensure_placeholder_image_files(&coding_dir)
            .await
            .expect("coding placeholders");
        let coding_manifest = ImageManifest {
            tag: ImageTag::parse("debian-coding:2026.12").expect("coding tag"),
            variant: ImageVariant::Coding,
            kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
            kernel_sha256: "k".to_owned(),
            rootfs_sha256: "r".to_owned(),
            rootfs_path: coding_dir.join("rootfs.ext4"),
            kernel_path: coding_dir.join("vmlinux"),
            overlay_template_path: coding_dir.join("overlay-template.ext4"),
            blank_profile_path: coding_dir.join("profile-blank.ext4"),
            golden_snapshot: None,
        };
        catalog.insert(coding_manifest).await;

        let ws_dir = images_dir.join("debian-workstation__2026.12");
        ensure_placeholder_image_files(&ws_dir)
            .await
            .expect("workstation placeholders");
        let ws_manifest = ImageManifest {
            tag: ImageTag::parse("debian-workstation:2026.12").expect("workstation tag"),
            variant: ImageVariant::Workstation,
            kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
            kernel_sha256: "k".to_owned(),
            rootfs_sha256: "r".to_owned(),
            rootfs_path: ws_dir.join("rootfs.ext4"),
            kernel_path: ws_dir.join("vmlinux"),
            overlay_template_path: ws_dir.join("overlay-template.ext4"),
            blank_profile_path: ws_dir.join("profile-blank.ext4"),
            golden_snapshot: None,
        };
        catalog.insert(ws_manifest).await;

        let metrics = Arc::new(MetricsRegistry::default());
        let tokens = ViewTokenStore::default();
        let cancel = CancellationToken::new();
        let gateway = start_gateway(
            "127.0.0.1:0".parse().expect("addr"),
            tokens.clone(),
            Arc::clone(&metrics),
            cancel.clone(),
        )
        .await
        .expect("gateway");

        let vmm = Arc::new(VsockSimVmm::new(tmp.path().join("vms")));
        let mgr = SessionManager::bootstrap(
            vmm,
            tmp.path(),
            catalog,
            gateway,
            tokens,
            metrics,
            false,
            16,
            10_000,
            10_000,
        )
        .await
        .expect("bootstrap");

        (tmp, mgr, cancel)
    }

    #[tokio::test]
    async fn slow_exec_does_not_hold_global_live_lock_or_ignore_default_timeout() {
        let (_tmp, mgr, cancel) = setup_test_manager().await;
        let s1 = mgr
            .create_session(CreateSessionRequest {
                image: "debian-xfce-chromium:2026.12".to_owned(),
                vcpus: 2,
                memory_mib: 1024,
                ..Default::default()
            })
            .await
            .expect("create s1");
        let s2 = mgr
            .create_session(CreateSessionRequest {
                image: "debian-xfce-chromium:2026.12".to_owned(),
                vcpus: 2,
                memory_mib: 1024,
                ..Default::default()
            })
            .await
            .expect("create s2");

        let mgr_slow = Arc::clone(&mgr);
        let s1_id = s1.session_id.clone();
        let slow_handle = tokio::spawn(async move {
            mgr_slow
                .exec(ExecRequest {
                    session_id: s1_id,
                    argv: vec!["slow".to_owned()],
                    env: Vec::new(),
                    cwd: String::new(),
                    timeout_ms: 0,
                })
                .await
                .expect("slow exec")
        });

        // Give `slow_handle` a moment to enter `exec` and start awaiting vsock I/O.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let start = std::time::Instant::now();
        let fast = mgr
            .exec(ExecRequest {
                session_id: s2.session_id.clone(),
                argv: vec!["fast".to_owned()],
                env: Vec::new(),
                cwd: String::new(),
                timeout_ms: 0,
            })
            .await
            .expect("fast exec");
        let fast_elapsed = start.elapsed();

        let slow_out = slow_handle.await.expect("join slow");
        cancel.cancel();

        assert!(
            fast_elapsed < Duration::from_millis(200),
            "concurrent exec on s2 blocked on global live mutex ({fast_elapsed:?})"
        );
        assert_eq!(
            String::from_utf8_lossy(&fast.stdout),
            "60000",
            "timeout_ms = 0 should default to 60_000ms"
        );
        assert_eq!(String::from_utf8_lossy(&slow_out.stdout), "60000");
    }

    #[tokio::test]
    async fn live_view_coding_guard_release_control_disconnect_and_profile_snapshot_guard() {
        use futures_util::StreamExt;

        let (_tmp, mgr, cancel) = setup_test_manager().await;

        // 1. Coding image must reject create_live_view
        let coding = mgr
            .create_session(CreateSessionRequest {
                image: "debian-coding:2026.12".to_owned(),
                vcpus: 2,
                memory_mib: 1024,
                ..Default::default()
            })
            .await
            .expect("create coding");
        let coding_lv = mgr
            .create_live_view(CreateLiveViewRequest {
                session_id: coding.session_id.clone(),
                interactive: false,
                ttl_secs: 60,
            })
            .await;
        assert!(
            coding_lv.is_err(),
            "headless coding session must reject create_live_view"
        );

        // 2. Profile-attached session must reject snapshot_session
        let profiled = mgr
            .create_session(CreateSessionRequest {
                image: "debian-xfce-chromium:2026.12".to_owned(),
                vcpus: 2,
                memory_mib: 1024,
                profile_id: "bot-profile-1".to_owned(),
                ..Default::default()
            })
            .await
            .expect("create profiled");
        let snap_res = mgr
            .snapshot_session(&profiled.session_id, false, "forbid-profile-snap")
            .await;
        assert!(
            snap_res.is_err(),
            "snapshot_session must reject sessions with a persistent profile"
        );

        // 3. Interactive live_view returns view_url AND release_control revokes token + closes active WS
        let view = mgr
            .create_live_view(CreateLiveViewRequest {
                session_id: profiled.session_id.clone(),
                interactive: true,
                ttl_secs: 60,
            })
            .await
            .expect("create interactive live view");
        assert!(
            view.view_url.starts_with("http://127.0.0.1:"),
            "view_url must be populated, got {:?}",
            view.view_url
        );

        let (mut ws, _) = tokio_tungstenite::connect_async(&view.ws_url)
            .await
            .expect("connect interactive live view ws");
        let first_frame = ws.next().await.expect("greeting frame").expect("ws ok");
        assert!(matches!(
            first_frame,
            tokio_tungstenite::tungstenite::Message::Binary(_)
        ));

        mgr.release_control(&profiled.session_id)
            .await
            .expect("release control");

        // Active interactive WS must disconnect promptly on release_control
        let closed = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_close() {
                    break;
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "active interactive live-view WS must disconnect when release_control is called"
        );

        // Reconnecting with the revoked token must fail with 401
        let reconnect = tokio_tungstenite::connect_async(&view.ws_url).await;
        assert!(
            reconnect.is_err(),
            "revoked token must be rejected after release_control"
        );

        // 4. Workstation image supports persistent profiles and live view
        let workstation = mgr
            .create_session(CreateSessionRequest {
                image: "debian-workstation:2026.12".to_owned(),
                vcpus: 2,
                memory_mib: 2048,
                profile_id: "workstation-bot-1".to_owned(),
                ..Default::default()
            })
            .await
            .expect("create workstation with profile");
        let ws_lv = mgr
            .create_live_view(CreateLiveViewRequest {
                session_id: workstation.session_id.clone(),
                interactive: false,
                ttl_secs: 60,
            })
            .await
            .expect("workstation must support create_live_view");
        assert!(ws_lv.view_url.contains("/view/"));

        cancel.cancel();
    }
}
