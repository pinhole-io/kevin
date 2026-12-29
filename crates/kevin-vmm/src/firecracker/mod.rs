//! Production Firecracker VMM backend launched through `jailer`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::process::Command;
use tokio::time::sleep;

use crate::Vmm;
use crate::api::FirecrackerApiClient;
use crate::error::VmmError;
use crate::jailer::{
    ChrootLayout, JailerConfig, build_jailer_args, reflink_copy, stage_readonly_file,
};
use crate::types::{
    CHROOT_KERNEL_NAME, CHROOT_OVERLAY_NAME, CHROOT_PROFILE_NAME, CHROOT_ROOTFS_NAME,
    CHROOT_VSOCK_NAME, RestoreSpec, SnapshotFiles, SnapshotType, UNIFORM_TAP_NAME, VmHandle,
    VmSpec, VmState,
};

mod firecracker_vmm;
mod host;
mod vmm;

#[cfg(test)]
use host::should_attach_eth0;

const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Firecracker VMM implementation enforcing `jailer`, chroot, seccomp, cgroup v2, and uniform paths.
///
/// Set `bare` for local unprivileged bring-up: runs `firecracker` directly without `jailer`.
/// Production hosts must keep `bare = false`.
#[derive(Debug, Clone)]
pub struct FirecrackerVmm {
    config: JailerConfig,
    bare: bool,
}

#[cfg(test)]
mod tests;
