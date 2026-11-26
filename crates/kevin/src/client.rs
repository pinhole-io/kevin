//! Thin async gRPC client connecting to `kevind` over a local Unix domain socket.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use kevin_proto::v1::kevin_daemon_client::KevinDaemonClient;
use kevin_proto::v1::{
    self, Empty, ForkSnapshotRequest, ListProfilesRequest, ListSessionsRequest, ProfileIdRequest,
    RestoreSessionRequest, SessionIdRequest, WarmPoolConfigRequest,
};
use kevin_proto::{ProfileId, SessionId, SnapshotId};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::error::{Error, ErrorCode, Result};
use crate::session::{OperationHandle, Session};
use crate::spec::{ProxyConfig, Recording, SessionSpec, WarmPoolTarget};

/// Default production Unix socket path for `kevind`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/kevin/kevin.sock";

/// Async client for the local `kevind` host daemon.
#[derive(Debug, Clone)]
pub struct Client {
    rpc: KevinDaemonClient<Channel>,
}

impl Client {
    /// Connects to `kevind` using `$KEVIN_SOCKET`, `$XDG_RUNTIME_DIR/kevin/kevin.sock` (if present),
    /// or [`DEFAULT_SOCKET_PATH`].
    pub async fn connect_default() -> Result<Self> {
        let path = default_socket_path();
        Self::connect_unix(&path).await
    }

    /// Connects to `kevind` over the specified local Unix domain socket path.
    pub async fn connect_unix(path: impl AsRef<Path>) -> Result<Self> {
        let socket_path = path.as_ref().to_path_buf();
        let channel = Endpoint::try_from("http://[::]:50051")
            .map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("invalid dummy URI: {err}"),
                    false,
                )
            })?
            .connect_with_connector(service_fn(move |_: Uri| {
                let path = socket_path.clone();
                async move {
                    let stream = UnixStream::connect(path).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(stream))
                }
            }))
            .await?;
        Ok(Self::from_channel(channel))
    }

    /// Builds a client from an existing [`tonic::transport::Channel`] (useful with in-memory tests).
    #[must_use]
    pub fn from_channel(channel: Channel) -> Self {
        let rpc = KevinDaemonClient::new(channel)
            .max_decoding_message_size(32 * 1024 * 1024)
            .max_encoding_message_size(32 * 1024 * 1024);
        Self { rpc }
    }

    /// Returns the session lifecycle client.
    #[must_use]
    pub fn sessions(&self) -> SessionsClient {
        SessionsClient {
            rpc: self.rpc.clone(),
        }
    }

    /// Returns the persistent Chromium profile management client.
    #[must_use]
    pub fn profiles(&self) -> ProfilesClient {
        ProfilesClient {
            rpc: self.rpc.clone(),
        }
    }

    /// Returns the warm-pool administration client.
    #[must_use]
    pub fn warm_pool(&self) -> WarmPoolClient {
        WarmPoolClient {
            rpc: self.rpc.clone(),
        }
    }
}

/// Resolves the default `kevind` Unix socket path.
#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("KEVIN_SOCKET")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let candidate = PathBuf::from(runtime_dir).join("kevin/kevin.sock");
        if candidate.exists() {
            return candidate;
        }
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

/// Client namespace for creating, listing, restoring, forking, and terminating sessions.
#[derive(Debug, Clone)]
pub struct SessionsClient {
    rpc: KevinDaemonClient<Channel>,
}

impl SessionsClient {
    /// Creates or acquires a desktop microVM session matching `spec`.
    pub async fn create(&self, spec: SessionSpec) -> Result<Session> {
        let req = spec.to_proto()?;
        let mut client = self.rpc.clone();
        let info = client.create_session(req).await?.into_inner();
        Session::new(info, self.rpc.clone())
    }

    /// Fetches a handle to an existing session by [`SessionId`].
    pub async fn get(&self, id: &SessionId) -> Result<Session> {
        let mut client = self.rpc.clone();
        let info = client
            .get_session(SessionIdRequest {
                session_id: id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        Session::new(info, self.rpc.clone())
    }

    /// Lists active sessions (or all sessions including terminated ones).
    pub async fn list(&self, include_terminated: bool) -> Result<Vec<v1::SessionInfo>> {
        let mut client = self.rpc.clone();
        let resp = client
            .list_sessions(ListSessionsRequest { include_terminated })
            .await?
            .into_inner();
        Ok(resp.sessions)
    }

    /// Restores a single new session from a saved [`SnapshotId`].
    pub async fn restore(&self, snapshot: &SnapshotId) -> Result<Session> {
        self.restore_with(
            snapshot,
            Duration::from_secs(30 * 60),
            None,
            Recording::none(),
        )
        .await
    }

    /// Restores a single session with explicit TTL, proxy, and recording options.
    pub async fn restore_with(
        &self,
        snapshot: &SnapshotId,
        ttl: Duration,
        proxy: Option<ProxyConfig>,
        recording: Recording,
    ) -> Result<Session> {
        let mut handle = self
            .restore_with_progress(snapshot, ttl, proxy, recording)
            .await?;
        let mut sessions = handle.finish_sessions().await?;
        sessions.pop().ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "restore operation completed without returning a session",
                false,
            )
        })
    }

    /// Starts a restore operation returning an [`OperationHandle`] for progress streaming.
    pub async fn restore_with_progress(
        &self,
        snapshot: &SnapshotId,
        ttl: Duration,
        proxy: Option<ProxyConfig>,
        recording: Recording,
    ) -> Result<OperationHandle> {
        let mut client = self.rpc.clone();
        let stream = client
            .restore_session(RestoreSessionRequest {
                snapshot_id: snapshot.as_str().to_owned(),
                ttl_secs: ttl.as_secs().max(1),
                proxy: proxy.as_ref().map(ProxyConfig::to_proto).transpose()?,
                recording: Some(recording.to_proto()),
            })
            .await?
            .into_inner();
        Ok(OperationHandle {
            stream,
            rpc: self.rpc.clone(),
        })
    }

    /// Forks `count` independent sessions from a single snapshot, each with fresh entropy, MAC, and clock.
    pub async fn fork(
        &self,
        snapshot: &SnapshotId,
        count: u32,
        ttl: Duration,
        proxy: Option<ProxyConfig>,
        recording: Recording,
    ) -> Result<Vec<Session>> {
        let mut handle = self
            .fork_with_progress(snapshot, count, ttl, proxy, recording)
            .await?;
        handle.finish_sessions().await
    }

    /// Starts an N-way fork operation returning an [`OperationHandle`] for progress streaming.
    pub async fn fork_with_progress(
        &self,
        snapshot: &SnapshotId,
        count: u32,
        ttl: Duration,
        proxy: Option<ProxyConfig>,
        recording: Recording,
    ) -> Result<OperationHandle> {
        if !(1..=16).contains(&count) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "fork count must be between 1 and 16",
                false,
            ));
        }
        let mut client = self.rpc.clone();
        let stream = client
            .fork_snapshot(ForkSnapshotRequest {
                snapshot_id: snapshot.as_str().to_owned(),
                count,
                ttl_secs: ttl.as_secs().max(1),
                proxy: proxy.as_ref().map(ProxyConfig::to_proto).transpose()?,
                recording: Some(recording.to_proto()),
            })
            .await?
            .into_inner();
        Ok(OperationHandle {
            stream,
            rpc: self.rpc.clone(),
        })
    }

    /// Terminates a session by ID (idempotent).
    pub async fn terminate(&self, id: &SessionId) -> Result<bool> {
        let mut client = self.rpc.clone();
        let resp = client
            .terminate_session(SessionIdRequest {
                session_id: id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        Ok(resp.already_terminated)
    }
}

/// Client namespace for persistent encrypted Chromium profiles.
#[derive(Debug, Clone)]
pub struct ProfilesClient {
    rpc: KevinDaemonClient<Channel>,
}

impl ProfilesClient {
    /// Lists all profiles known to `kevind`.
    pub async fn list(&self) -> Result<Vec<v1::ProfileInfo>> {
        let mut client = self.rpc.clone();
        let resp = client
            .list_profiles(ListProfilesRequest {})
            .await?
            .into_inner();
        Ok(resp.profiles)
    }

    /// Deletes an unleased profile and wipes its encrypted storage volume.
    pub async fn delete(&self, id: &ProfileId) -> Result<()> {
        let mut client = self.rpc.clone();
        client
            .delete_profile(ProfileIdRequest {
                profile_id: id.as_str().to_owned(),
            })
            .await?;
        Ok(())
    }

    /// Exports an unleased profile archive as raw bytes.
    pub async fn export(&self, id: &ProfileId) -> Result<Vec<u8>> {
        let mut client = self.rpc.clone();
        let mut stream = client
            .export_profile(ProfileIdRequest {
                profile_id: id.as_str().to_owned(),
            })
            .await?
            .into_inner();
        let mut data = Vec::new();
        while let Some(chunk) = stream.message().await? {
            data.extend_from_slice(&chunk.data);
        }
        Ok(data)
    }
}

/// Client namespace for warm pool configuration and inspection.
#[derive(Debug, Clone)]
pub struct WarmPoolClient {
    rpc: KevinDaemonClient<Channel>,
}

impl WarmPoolClient {
    /// Updates target warm-pool sizes per desktop image.
    pub async fn configure(&self, targets: Vec<WarmPoolTarget>) -> Result<v1::WarmPoolStatus> {
        let mut client = self.rpc.clone();
        let resp = client
            .configure_warm_pool(WarmPoolConfigRequest {
                targets: targets
                    .into_iter()
                    .map(|t| v1::WarmPoolTarget {
                        image: t.image,
                        min_size: t.min_size,
                        max_size: t.max_size,
                        vcpus: t.vcpus,
                        memory_mib: t.memory_mib,
                        resolution: Some(t.resolution.into()),
                    })
                    .collect(),
            })
            .await?
            .into_inner();
        Ok(resp)
    }

    /// Returns current warm pool readiness counts.
    pub async fn status(&self) -> Result<v1::WarmPoolStatus> {
        let mut client = self.rpc.clone();
        let resp = client.get_warm_pool_status(Empty {}).await?.into_inner();
        Ok(resp)
    }
}
