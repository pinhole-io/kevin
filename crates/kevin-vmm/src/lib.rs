//! VMM trait, Firecracker `jailer` backend, and in-memory `FakeVmm` for Kevin.

#![warn(missing_docs)]

pub mod api;
pub mod error;
pub mod fake;
pub mod firecracker;
pub mod jailer;
pub mod types;
pub mod vsock_client;

use std::path::Path;

use async_trait::async_trait;

pub use error::VmmError;
pub use fake::FakeVmm;
pub use firecracker::FirecrackerVmm;
pub use jailer::{JailerConfig, resolve_parent_cgroup};
pub use types::{
    CHROOT_PROFILE_NAME, RestoreSpec, SnapshotFiles, SnapshotType, UNIFORM_TAP_NAME, VmHandle,
    VmSpec, VmState, generate_guest_mac,
};
pub use vsock_client::VsockRpcClient;

/// Abstract microVM lifecycle driver.
///
/// Keeping Firecracker behind this trait isolates `kevind` from hypervisor-specific APIs,
/// allows fast non-KVM testing with [`FakeVmm`], and keeps a future Cloud Hypervisor fallback clean.
#[async_trait]
pub trait Vmm: Send + Sync {
    /// Cold-boots a new microVM inside its chroot and network namespace.
    async fn boot(&self, spec: &VmSpec) -> Result<VmHandle, VmmError>;

    /// Restores or forks a microVM from previously captured [`SnapshotFiles`].
    async fn restore(&self, spec: &RestoreSpec) -> Result<VmHandle, VmmError>;

    /// Pauses, snapshots memory/vmstate/overlay into `target_dir`, and resumes the microVM.
    async fn snapshot(
        &self,
        handle: &VmHandle,
        target_dir: &Path,
        kind: SnapshotType,
    ) -> Result<SnapshotFiles, VmmError>;

    /// Pauses vCPUs in place without writing a snapshot to disk.
    async fn pause(&self, handle: &VmHandle) -> Result<(), VmmError>;

    /// Resumes vCPUs in place.
    async fn resume(&self, handle: &VmHandle) -> Result<(), VmmError>;

    /// Probes a previously persisted [`VmHandle`] after a daemon restart.
    async fn reattach(&self, handle: &VmHandle) -> Result<VmState, VmmError>;

    /// Terminates the VMM process and cleans up its chroot directory idempotently.
    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmmError>;
}
