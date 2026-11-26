//! Firecracker `jailer` confinement builder, uniform chroot staging, and cgroup v2 limits.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use kevin_proto::VmId;
use tokio::process::Command;

use crate::error::VmmError;
use crate::types::{
    CHROOT_API_SOCKET_REL, CHROOT_KERNEL_NAME, CHROOT_OVERLAY_NAME, CHROOT_PROFILE_NAME,
    CHROOT_ROOTFS_NAME, CHROOT_VSOCK_NAME,
};

/// Relative path under `/sys/fs/cgroup` for Kevin's parent slice name.
const KEVIN_CGROUP_LEAF: &str = "kevin.slice";

/// Configuration for the host `firecracker` and `jailer` binaries.
#[derive(Debug, Clone)]
pub struct JailerConfig {
    /// Absolute path to the `firecracker` binary.
    pub firecracker_bin: PathBuf,
    /// Absolute path to the `jailer` binary.
    pub jailer_bin: PathBuf,
    /// Base chroot directory (default `/srv/kevin/jailer`).
    pub chroot_base_dir: PathBuf,
    /// Parent cgroup v2 slice for all Kevin VMs (default `kevin.slice`).
    pub parent_cgroup: String,
    /// Seccomp filter level (`2` = Firecracker default strict seccomp).
    pub seccomp_level: u8,
}

impl Default for JailerConfig {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            chroot_base_dir: PathBuf::from("/srv/kevin/jailer"),
            parent_cgroup: KEVIN_CGROUP_LEAF.to_owned(),
            seccomp_level: 2,
        }
    }
}

/// Resolves a writable cgroup v2 parent for `jailer` on this host.
///
/// Prefers a delegated systemd user slice (`user@UID.service/kevin.slice`) so an
/// unprivileged `kevind` can create per-VM children. Falls back to `kevin.slice`
/// at the cgroup root when that path is writable (typical root / production hosts).
pub fn resolve_parent_cgroup() -> Result<String, VmmError> {
    let cgroup_root = Path::new("/sys/fs/cgroup");
    if let Some(user_service) = current_user_service_cgroup() {
        let parent = format!("{user_service}/{KEVIN_CGROUP_LEAF}");
        ensure_cgroup_dir(cgroup_root, &parent)?;
        enable_subtree_controllers(cgroup_root, &parent)?;
        return Ok(parent);
    }
    ensure_cgroup_dir(cgroup_root, KEVIN_CGROUP_LEAF)?;
    enable_subtree_controllers(cgroup_root, KEVIN_CGROUP_LEAF)?;
    Ok(KEVIN_CGROUP_LEAF.to_owned())
}

fn current_user_service_cgroup() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in raw.lines() {
        // cgroup v2: `0::/user.slice/user-1000.slice/user@1000.service/...`
        let Some(path) = line.split("::").nth(1) else {
            continue;
        };
        let path = path.trim().trim_start_matches('/');
        if path.is_empty() {
            continue;
        }
        // Keep everything through `user@N.service` — that node is usually delegated.
        let mut parts = Vec::new();
        for part in path.split('/') {
            parts.push(part);
            if part.starts_with("user@") && part.ends_with(".service") {
                return Some(parts.join("/"));
            }
        }
    }
    None
}

fn ensure_cgroup_dir(cgroup_root: &Path, relative: &str) -> Result<(), VmmError> {
    let abs = cgroup_root.join(relative);
    if abs.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(&abs).map_err(|err| {
        VmmError::Process(format!(
            "cannot create parent cgroup {}: {err} (need a writable cgroup delegate, or run as root)",
            abs.display()
        ))
    })?;
    Ok(())
}

fn enable_subtree_controllers(cgroup_root: &Path, relative: &str) -> Result<(), VmmError> {
    let subtree = cgroup_root.join(relative).join("cgroup.subtree_control");
    // Best-effort: jailer needs cpu/memory on the parent before it creates the VM child.
    let _ = std::fs::write(&subtree, "+cpu +memory +pids");
    Ok(())
}

/// Resolved host paths inside a single jailed VM's chroot root directory.
#[derive(Debug, Clone)]
pub struct ChrootLayout {
    /// `<chroot_base_dir>/firecracker/<vm_id>/root`
    pub root_dir: PathBuf,
    /// `<root_dir>/run/firecracker.socket`
    pub api_socket: PathBuf,
    /// `<root_dir>/vsock.sock`
    pub vsock_socket: PathBuf,
    /// `<root_dir>/rootfs.ext4`
    pub rootfs_path: PathBuf,
    /// `<root_dir>/overlay.ext4`
    pub overlay_path: PathBuf,
    /// `<root_dir>/profile.ext4`
    pub profile_path: PathBuf,
    /// `<root_dir>/vmlinux`
    pub kernel_path: PathBuf,
}

impl ChrootLayout {
    /// Computes the uniform chroot layout for `vm_id`.
    #[must_use]
    pub fn for_vm(config: &JailerConfig, vm_id: &VmId) -> Self {
        let exec_name = config
            .firecracker_bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("firecracker");
        let root_dir = config
            .chroot_base_dir
            .join(exec_name)
            .join(vm_id.as_str())
            .join("root");
        Self {
            api_socket: root_dir.join(CHROOT_API_SOCKET_REL),
            vsock_socket: root_dir.join(CHROOT_VSOCK_NAME),
            rootfs_path: root_dir.join(CHROOT_ROOTFS_NAME),
            overlay_path: root_dir.join(CHROOT_OVERLAY_NAME),
            profile_path: root_dir.join(CHROOT_PROFILE_NAME),
            kernel_path: root_dir.join(CHROOT_KERNEL_NAME),
            root_dir,
        }
    }

    /// Relocates API and vsock sockets under `$XDG_RUNTIME_DIR` (or `/tmp`) so bare
    /// Firecracker stays under the Unix `sockaddr_un` path length limit (~108 bytes).
    ///
    /// Uses the full UUID suffix from `vm_id` (not a truncated prefix). UUID v7
    /// timestamps share a leading prefix when many IDs are minted in the same ms;
    /// truncating that prefix caused concurrent bare boots to share one API socket.
    #[must_use]
    pub fn with_short_host_sockets(mut self, vm_id: &VmId) -> Self {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("kevin")
            .join("fc");
        let _ = std::fs::create_dir_all(&base);
        let id = vm_id.as_str();
        let suffix = id.strip_prefix("vm-").unwrap_or(id);
        self.api_socket = base.join(format!("a-{suffix}.sock"));
        self.vsock_socket = base.join(format!("v-{suffix}.sock"));
        debug_assert!(
            self.api_socket.as_os_str().len() < 100,
            "bare API socket path too long: {}",
            self.api_socket.display()
        );
        self
    }

    /// Creates the chroot root and `run/` directories on disk.
    pub async fn ensure_dirs(&self) -> Result<(), VmmError> {
        let run_dir = self.root_dir.join("run");
        tokio::fs::create_dir_all(&run_dir)
            .await
            .map_err(|err| VmmError::io(&run_dir, err))?;
        Ok(())
    }

    /// Removes the entire `<chroot_base_dir>/<exec>/<vm_id>` tree idempotently.
    pub async fn cleanup(&self) -> Result<(), VmmError> {
        if let Some(vm_dir) = self.root_dir.parent()
            && vm_dir.exists()
        {
            tokio::fs::remove_dir_all(vm_dir)
                .await
                .map_err(|err| VmmError::io(vm_dir, err))?;
        }
        Ok(())
    }
}

/// Computes the cgroup v2 `memory.max` (bytes) and `cpu.max` (`"<quota> <period>"`) limits.
///
/// Adds 192 MiB overhead above guest RAM for the Firecracker VMM process and virtio buffers.
#[must_use]
pub fn compute_cgroup_v2_limits(vcpus: u32, memory_mib: u32) -> (u64, String) {
    let memory_bytes = (u64::from(memory_mib) + 192) * 1024 * 1024;
    let period_us = 100_000_u64;
    let quota_us = u64::from(vcpus.max(1)) * period_us;
    (memory_bytes, format!("{quota_us} {period_us}"))
}

/// Builds the `jailer` argument vector enforcing chroot, UID/GID drop, seccomp, cgroup v2, and netns.
#[must_use]
pub fn build_jailer_args(
    config: &JailerConfig,
    vm_id: &VmId,
    uid: u32,
    gid: u32,
    vcpus: u32,
    memory_mib: u32,
    netns_path: Option<&Path>,
) -> Vec<String> {
    let (mem_max, cpu_max) = compute_cgroup_v2_limits(vcpus, memory_mib);
    let mut args = vec![
        "--id".to_owned(),
        vm_id.as_str().to_owned(),
        "--exec-file".to_owned(),
        config.firecracker_bin.display().to_string(),
        "--uid".to_owned(),
        uid.to_string(),
        "--gid".to_owned(),
        gid.to_string(),
        "--chroot-base-dir".to_owned(),
        config.chroot_base_dir.display().to_string(),
        "--cgroup-version".to_owned(),
        "2".to_owned(),
        "--parent-cgroup".to_owned(),
        config.parent_cgroup.clone(),
        "--cgroup".to_owned(),
        format!("memory.max={mem_max}"),
        "--cgroup".to_owned(),
        format!("cpu.max={cpu_max}"),
        "--daemonize".to_owned(),
    ];
    if let Some(netns) = netns_path {
        args.push("--netns".to_owned());
        args.push(netns.display().to_string());
    }
    args.push("--".to_owned());
    args.push("--seccomp-level".to_owned());
    args.push(config.seccomp_level.to_string());
    args.push("--api-sock".to_owned());
    args.push(format!("/{CHROOT_API_SOCKET_REL}"));
    args
}

/// Copies a disk image using `cp --reflink=auto` for instant copy-on-write on XFS/Btrfs,
/// falling back cleanly to a regular copy when the filesystem lacks reflinks.
pub async fn reflink_copy(src: &Path, dst: &Path) -> Result<(), VmmError> {
    let status = Command::new("cp")
        .arg("--reflink=auto")
        .arg("--sparse=always")
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .await
        .map_err(|err| VmmError::io(dst, err))?;
    if !status.success() {
        return Err(VmmError::Process(format!(
            "cp --reflink=auto {} -> {} exited with {status}",
            src.display(),
            dst.display()
        )));
    }
    Ok(())
}

/// Stages a read-only file into the chroot via hardlink (falling back to reflink copy across mounts).
pub async fn stage_readonly_file(src: &Path, dst: &Path) -> Result<(), VmmError> {
    if dst.exists() {
        let _ = tokio::fs::remove_file(dst).await;
    }
    if tokio::fs::hard_link(src, dst).await.is_ok() {
        return Ok(());
    }
    reflink_copy(src, dst).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_cgroup_keeps_user_service_prefix() {
        let path = "user.slice/user-1000.slice/user@1000.service/app.slice/app-foo.scope";
        let mut parts = Vec::new();
        let mut found = None;
        for part in path.split('/') {
            parts.push(part);
            if part.starts_with("user@") && part.ends_with(".service") {
                found = Some(parts.join("/"));
                break;
            }
        }
        assert_eq!(
            found.as_deref(),
            Some("user.slice/user-1000.slice/user@1000.service")
        );
    }

    #[test]
    fn bare_host_sockets_use_full_vm_suffix() {
        let cfg = JailerConfig::default();
        // Same leading timestamp nibble as concurrent UUID v7 mints; unique tails.
        let a = VmId::parse("vm-01a2165bef3500000000000000000001").expect("valid");
        let b = VmId::parse("vm-01a2165bef3500000000000000000002").expect("valid");
        let layout_a = ChrootLayout::for_vm(&cfg, &a).with_short_host_sockets(&a);
        let layout_b = ChrootLayout::for_vm(&cfg, &b).with_short_host_sockets(&b);
        assert_ne!(layout_a.api_socket, layout_b.api_socket);
        assert!(
            layout_a
                .api_socket
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.contains("0000000000000001")),
            "expected full suffix in {}",
            layout_a.api_socket.display()
        );
        assert!(layout_a.api_socket.as_os_str().len() < 100);
    }

    #[test]
    fn jailer_args_include_cgroup_v2_seccomp_and_netns() {
        let cfg = JailerConfig::default();
        let vm_id = VmId::parse("vm-test01").expect("valid vm id");
        let args = build_jailer_args(
            &cfg,
            &vm_id,
            10_001,
            10_001,
            2,
            2048,
            Some(Path::new("/var/run/netns/kevin-vm-test01")),
        );
        assert!(args.contains(&"--cgroup-version".to_owned()));
        assert!(args.contains(&"2".to_owned()));
        assert!(args.contains(&"cpu.max=200000 100000".to_owned()));
        assert!(args.contains(&"--netns".to_owned()));
        assert!(args.contains(&"--seccomp-level".to_owned()));
        assert!(args.contains(&"--daemonize".to_owned()));
    }
}
