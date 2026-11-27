//! Core types shared across VMM backends (Firecracker and FakeVmm).

use std::path::PathBuf;

use kevin_proto::{Resolution, VmId};
use serde::{Deserialize, Serialize};

/// Uniform path inside every `jailer` chroot for the read-only base rootfs image.
pub const CHROOT_ROOTFS_NAME: &str = "rootfs.ext4";
/// Uniform path inside every `jailer` chroot for the per-session COW overlay disk.
pub const CHROOT_OVERLAY_NAME: &str = "overlay.ext4";
/// Uniform path inside every `jailer` chroot for the persistent profile block device (`/dev/vdc`).
pub const CHROOT_PROFILE_NAME: &str = "profile.ext4";
/// Uniform path inside every `jailer` chroot for the pinned Linux kernel.
pub const CHROOT_KERNEL_NAME: &str = "vmlinux";
/// Uniform path inside every `jailer` chroot for the Firecracker vsock Unix socket.
pub const CHROOT_VSOCK_NAME: &str = "vsock.sock";
/// Uniform path inside every `jailer` chroot for the Firecracker HTTP API Unix socket.
pub const CHROOT_API_SOCKET_REL: &str = "run/firecracker.socket";
/// Uniform TAP device name inside every VM network namespace.
pub const UNIFORM_TAP_NAME: &str = "tap0";

/// Lifecycle state of a Firecracker microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmState {
    /// MicroVM vCPUs are executing.
    Running,
    /// MicroVM vCPUs are paused in place (`PATCH /vm { "state": "Paused" }`).
    Paused,
    /// MicroVM process has exited or been terminated.
    Stopped,
}

/// Firecracker snapshot granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotType {
    /// Complete memory and vmstate snapshot (used for golden images).
    Full,
    /// Incremental dirty-page diff snapshot (used for fast session snapshots).
    Diff,
}

impl SnapshotType {
    /// Returns the Firecracker API `snapshot_type` enum string.
    #[must_use]
    pub const fn as_firecracker_str(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::Diff => "Diff",
        }
    }
}

/// Complete specification required to cold-boot a jailed Firecracker microVM.
#[derive(Debug, Clone)]
pub struct VmSpec {
    /// Unique identifier used for the jailer directory and netns.
    pub vm_id: VmId,
    /// Host path to the pinned `vmlinux` kernel.
    pub kernel_path: PathBuf,
    /// Host path to the shared read-only `rootfs.ext4`.
    pub rootfs_path: PathBuf,
    /// Host path to the pre-formatted overlay template image to reflink into the chroot.
    pub overlay_template_path: PathBuf,
    /// Host path to a profile ext4 image. `None` skips `/dev/vdc` (no persistent profile).
    pub profile_image_path: Option<PathBuf>,
    /// Number of vCPUs (`1..=16`).
    pub vcpus: u32,
    /// Guest RAM in MiB (`512..=16384`).
    pub memory_mib: u32,
    /// Display geometry passed to `/sbin/kevin-init` via kernel boot args.
    pub resolution: Resolution,
    /// Guest MAC address for `eth0`.
    pub guest_mac: String,
    /// Optional path to the VM's pre-created network namespace (`/var/run/netns/kevin-vm-...`).
    pub netns_path: Option<PathBuf>,
    /// Firecracker vsock guest CID (always `3` inside a per-VM chroot).
    pub guest_cid: u32,
    /// Dedicated unprivileged UID for `jailer`.
    pub jailer_uid: u32,
    /// Dedicated unprivileged GID for `jailer`.
    pub jailer_gid: u32,
    /// Optional virtio-balloon target in MiB (`None` disables ballooning by default).
    pub balloon_mib: Option<u32>,
    /// Bare-mode golden capture. Drive paths are relative to the VM root so a
    /// later restore can open a private copy by setting the process working
    /// directory. The vsock socket stays on the short absolute host path.
    pub for_golden_snapshot: bool,
}

/// Files produced by a VM snapshot operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFiles {
    /// Path to Firecracker device and CPU state file (`vmstate.snap`).
    pub vmstate_path: PathBuf,
    /// Path to Firecracker guest memory file (`mem.snap`).
    pub mem_path: PathBuf,
    /// Path to the reflinked writable overlay disk at snapshot time (`overlay.ext4`).
    pub overlay_path: PathBuf,
    /// Snapshot mode (`Full` or `Diff`).
    pub snapshot_type: SnapshotType,
    /// Vsock socket path configured at capture. Absent on older manifests.
    /// Bare restore does not bind this path. It passes a new path via
    /// Firecracker's `vsock_override`.
    #[serde(default)]
    pub vsock_uds_path: Option<PathBuf>,
    /// Whether the snapshotted VM had a `/dev/vdc` profile disk.
    ///
    /// Older snapshots omit the field. Those images have no profile drive.
    #[serde(default)]
    pub has_profile_drive: bool,
    /// Whether the snapshotted VM had an `eth0` network interface attached.
    ///
    /// Older snapshots omit the field and have no `eth0` device.
    #[serde(default)]
    pub has_network: bool,
}

/// Specification for restoring or forking a VM from [`SnapshotFiles`].
#[derive(Debug, Clone)]
pub struct RestoreSpec {
    /// Fresh identifier for the restored/forked VM instance.
    pub vm_id: VmId,
    /// Snapshot artifacts to load.
    pub snapshot: SnapshotFiles,
    /// Host path to the matching read-only `rootfs.ext4`.
    pub rootfs_path: PathBuf,
    /// Host path to the profile block device image (`/dev/vdc`).
    /// `None` means the snapshot has no profile drive.
    pub profile_image_path: Option<PathBuf>,
    /// Optional path to the pre-created isolated VM network namespace.
    pub netns_path: Option<PathBuf>,
    /// Dedicated unprivileged UID for `jailer`.
    pub jailer_uid: u32,
    /// Dedicated unprivileged GID for `jailer`.
    pub jailer_gid: u32,
    /// Number of vCPUs for cgroup v2 enforcement.
    pub vcpus: u32,
    /// Guest RAM in MiB for cgroup v2 enforcement.
    pub memory_mib: u32,
    /// Optional `userfaultfd` Unix socket path for P1 lazy memory paging.
    pub uffd_socket_path: Option<PathBuf>,
}

/// Runtime handle to an active or persisted Firecracker microVM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmHandle {
    /// Unique VM identifier.
    pub vm_id: VmId,
    /// Host PID of the running Firecracker process.
    pub pid: u32,
    /// Host path to the `jailer` chroot `root/` directory.
    pub chroot_root: PathBuf,
    /// Host path to the Firecracker HTTP API Unix socket inside the chroot.
    pub api_socket: PathBuf,
    /// Host path to the Firecracker vsock Unix socket inside the chroot.
    pub vsock_socket: PathBuf,
    /// Vsock path string stored in a snapshot of this VM, when this boot was
    /// a golden capture. Absent for normal sessions and for handles written
    /// before this field existed.
    #[serde(default)]
    pub snapshotted_vsock_path: Option<PathBuf>,
    /// Whether this VM has an `eth0` network interface attached.
    #[serde(default)]
    pub has_network: bool,
    /// Current VM execution state.
    pub state: VmState,
}

/// Generates a locally administered unicast MAC address with fresh random octets.
#[must_use]
pub fn generate_guest_mac(seed: &[u8; 4]) -> String {
    format!(
        "06:00:{:02x}:{:02x}:{:02x}:{:02x}",
        seed[0], seed[1], seed[2], seed[3]
    )
}
