//! Typed errors for VMM lifecycle, jailer staging, and Firecracker API operations.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Error returned by [`crate::Vmm`] operations.
#[derive(Debug, Error)]
pub enum VmmError {
    /// Host lacks `/dev/kvm`, `firecracker`, or `jailer`.
    #[error("VMM environment unavailable: {0}")]
    Unavailable(String),

    /// Invalid VM or snapshot configuration.
    #[error("invalid VMM configuration: {0}")]
    InvalidConfig(String),

    /// Firecracker HTTP-over-UDS API returned a non-2xx status or transport error.
    #[error("Firecracker API error on {endpoint}: {message}")]
    Api {
        /// API endpoint path (for example `/snapshot/create`).
        endpoint: String,
        /// Sanitized diagnostic message.
        message: String,
    },

    /// Filesystem I/O failure while staging chroot, overlay, or snapshot artifacts.
    #[error("VMM I/O error at {path}: {source}")]
    Io {
        /// Affected filesystem path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Process spawn or control error.
    #[error("VMM process error: {0}")]
    Process(String),

    /// Requested VM or snapshot handle was not found.
    #[error("VM not found: {0}")]
    NotFound(String),

    /// Operation exceeded its timeout.
    #[error("VMM operation timed out after {0} ms")]
    TimedOut(u64),
}

impl VmmError {
    /// Wraps an [`io::Error`] with the path that failed.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
