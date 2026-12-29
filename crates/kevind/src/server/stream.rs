use super::*;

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

pub(super) fn map_err(err: SessionError) -> Status {
    err.into_status()
}

pub(super) type EventStream =
    Pin<Box<dyn Stream<Item = Result<SessionEvent, Status>> + Send + 'static>>;

pub(super) type ProgressStream =
    Pin<Box<dyn Stream<Item = Result<OperationProgress, Status>> + Send + 'static>>;

pub(super) type FileChunkStream =
    Pin<Box<dyn Stream<Item = Result<FileChunk, Status>> + Send + 'static>>;

pub(super) type ExecOutStream =
    Pin<Box<dyn Stream<Item = Result<ExecStreamOutput, Status>> + Send + 'static>>;
