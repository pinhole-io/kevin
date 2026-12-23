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

impl FirecrackerVmm {
    /// Creates a new Firecracker VMM driver with the provided [`JailerConfig`].
    #[must_use]
    pub fn new(config: JailerConfig) -> Self {
        Self {
            config,
            bare: false,
        }
    }

    /// Runs `firecracker` without `jailer` (local unprivileged bring-up only).
    #[must_use]
    pub fn bare(config: JailerConfig) -> Self {
        Self { config, bare: true }
    }

    /// Returns whether this driver skips `jailer`.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.bare
    }

    /// Checks whether `/dev/kvm`, `firecracker`, and (unless bare) `jailer` are present.
    pub fn check_host_prerequisites(&self) -> Result<(), VmmError> {
        if !Path::new("/dev/kvm").exists() {
            return Err(VmmError::Unavailable(
                "/dev/kvm is not available on this host".to_owned(),
            ));
        }
        if !self.config.firecracker_bin.is_file() {
            return Err(VmmError::Unavailable(format!(
                "firecracker binary not found at {}",
                self.config.firecracker_bin.display()
            )));
        }
        if !self.bare && !self.config.jailer_bin.is_file() {
            return Err(VmmError::Unavailable(format!(
                "jailer binary not found at {}",
                self.config.jailer_bin.display()
            )));
        }
        Ok(())
    }

    fn host_path(&self, layout: &ChrootLayout, name: &str) -> String {
        if self.bare {
            layout.root_dir.join(name).display().to_string()
        } else {
            format!("/{name}")
        }
    }

    fn vsock_host_path(&self, layout: &ChrootLayout) -> String {
        if self.bare {
            layout.vsock_socket.display().to_string()
        } else {
            format!("/{CHROOT_VSOCK_NAME}")
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_vmm(
        &self,
        vm_id: &kevin_proto::VmId,
        uid: u32,
        gid: u32,
        vcpus: u32,
        memory_mib: u32,
        netns_path: Option<&Path>,
        layout: &ChrootLayout,
    ) -> Result<u32, VmmError> {
        if self.bare {
            return self.spawn_bare_vmm(layout, netns_path).await;
        }
        self.spawn_jailed_vmm(vm_id, uid, gid, vcpus, memory_mib, netns_path, layout)
            .await
    }

    async fn spawn_bare_vmm(
        &self,
        layout: &ChrootLayout,
        netns_path: Option<&Path>,
    ) -> Result<u32, VmmError> {
        if let Some(parent) = layout.api_socket.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| VmmError::io(parent, err))?;
        }
        if layout.api_socket.exists() {
            let _ = tokio::fs::remove_file(&layout.api_socket).await;
        }
        if layout.vsock_socket.exists() {
            let _ = tokio::fs::remove_file(&layout.vsock_socket).await;
        }
        let sock_display = layout.api_socket.display().to_string();
        if sock_display.len() >= 100 {
            return Err(VmmError::Process(format!(
                "firecracker API socket path too long ({}\n{} chars; Unix limit is ~108)",
                sock_display,
                sock_display.len()
            )));
        }
        let ns_file = match netns_path {
            Some(ns_path) => {
                Some(std::fs::File::open(ns_path).map_err(|err| VmmError::io(ns_path, err))?)
            }
            None => None,
        };
        // Working directory is the VM root. Golden snapshots store drive paths
        // relative to this directory (`rootfs.ext4`, `overlay.ext4`), so each
        // restore opens its own copy. User namespaces are blocked on this host
        // (`apparmor_restrict_unprivileged_userns`), so a mount namespace cannot
        // remap absolute paths. Firecracker 1.16 `vsock_override` remaps the socket.
        let mut cmd = Command::new(&self.config.firecracker_bin);
        cmd.arg("--api-sock")
            .arg(&layout.api_socket)
            .current_dir(&layout.root_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        #[cfg(target_os = "linux")]
        if let Some(ref file) = ns_file {
            use std::os::fd::AsFd;
            let ns_file = file
                .try_clone()
                .map_err(|err| VmmError::io(netns_path.unwrap_or(Path::new("netns")), err))?;
            // SAFETY: `pre_exec` runs in the forked child. The inner `setns` uses safe `rustix`.
            unsafe {
                cmd.pre_exec(move || {
                    rustix::thread::move_into_link_name_space(
                        ns_file.as_fd(),
                        Some(rustix::thread::LinkNameSpaceType::Network),
                    )
                    .map_err(std::io::Error::from)
                });
            }
        }
        let child = cmd
            .spawn()
            .map_err(|err| VmmError::io(&self.config.firecracker_bin, err))?;
        drop(ns_file);
        let pid = child
            .id()
            .ok_or_else(|| VmmError::Process("firecracker spawn returned no pid".to_owned()))?;
        // Reap in the background; capture stderr if Firecracker exits before the API is up.
        let (early_tx, mut early_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            match child.wait_with_output().await {
                Ok(output) if !output.status.success() || !output.stderr.is_empty() => {
                    let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                    let _ = early_tx.send(format!(
                        "firecracker exited with {}: {detail}",
                        output.status
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    let _ = early_tx.send(format!("firecracker wait failed: {err}"));
                }
            }
        });

        let api = FirecrackerApiClient::new(&layout.api_socket);
        tokio::select! {
            msg = &mut early_rx => {
                return Err(VmmError::Process(msg.unwrap_or_else(|_| {
                    "firecracker exited before API socket was ready".to_owned()
                })));
            }
            ready = api.wait_ready(SOCKET_WAIT_TIMEOUT) => {
                ready?;
            }
        }
        Ok(pid)
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_jailed_vmm(
        &self,
        vm_id: &kevin_proto::VmId,
        uid: u32,
        gid: u32,
        vcpus: u32,
        memory_mib: u32,
        netns_path: Option<&Path>,
        layout: &ChrootLayout,
    ) -> Result<u32, VmmError> {
        let args = build_jailer_args(&self.config, vm_id, uid, gid, vcpus, memory_mib, netns_path);
        let output = Command::new(&self.config.jailer_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|err| VmmError::io(&self.config.jailer_bin, err))?;

        if !output.status.success() {
            return Err(VmmError::Process(format!(
                "jailer exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        let api = FirecrackerApiClient::new(&layout.api_socket);
        api.wait_ready(SOCKET_WAIT_TIMEOUT).await?;

        let pid_path = layout.root_dir.join(format!(
            "{}.pid",
            self.config
                .firecracker_bin
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("firecracker")
        ));
        let pid = read_pid_file(&pid_path).await?;
        Ok(pid)
    }
}

#[async_trait]
impl Vmm for FirecrackerVmm {
    async fn boot(&self, spec: &VmSpec) -> Result<VmHandle, VmmError> {
        self.check_host_prerequisites()?;
        let layout = {
            let layout = ChrootLayout::for_vm(&self.config, &spec.vm_id);
            if self.bare {
                layout.with_short_host_sockets(&spec.vm_id)
            } else {
                layout
            }
        };
        layout.ensure_dirs().await?;

        stage_readonly_file(&spec.kernel_path, &layout.kernel_path).await?;
        stage_readonly_file(&spec.rootfs_path, &layout.rootfs_path).await?;
        reflink_copy(&spec.overlay_template_path, &layout.overlay_path).await?;
        if let Some(profile) = &spec.profile_image_path {
            reflink_copy(profile, &layout.profile_path).await?;
        }

        let pid = self
            .spawn_vmm(
                &spec.vm_id,
                spec.jailer_uid,
                spec.jailer_gid,
                spec.vcpus,
                spec.memory_mib,
                spec.netns_path.as_deref(),
                &layout,
            )
            .await?;

        let api = FirecrackerApiClient::new(&layout.api_socket);
        let mut boot_args = format!(
            "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/sbin/kevin-init KEVIN_WIDTH={} KEVIN_HEIGHT={}",
            spec.resolution.width, spec.resolution.height
        );
        if spec.for_golden_snapshot && spec.profile_image_path.is_some() {
            boot_args.push_str(" KEVIN_DEFER_PROFILE_MOUNT=1");
        }

        api.put_json(
            "/boot-source",
            &json!({
                "kernel_image_path": self.host_path(&layout, CHROOT_KERNEL_NAME),
                "boot_args": boot_args,
            }),
        )
        .await?;

        // Bare mode records relative drive names. Restore sets the process
        // working directory to the new VM root, so those names open the new files.
        let relative_drives = self.bare;
        let drive_path = |name: &str| -> String {
            if relative_drives {
                name.to_owned()
            } else {
                self.host_path(&layout, name)
            }
        };

        api.put_json(
            "/drives/rootfs",
            &json!({
                "drive_id": "rootfs",
                "path_on_host": drive_path(CHROOT_ROOTFS_NAME),
                "is_root_device": true,
                "is_read_only": true,
            }),
        )
        .await?;

        api.put_json(
            "/drives/overlay",
            &json!({
                "drive_id": "overlay",
                "path_on_host": drive_path(CHROOT_OVERLAY_NAME),
                "is_root_device": false,
                "is_read_only": false,
            }),
        )
        .await?;

        if spec.profile_image_path.is_some() {
            api.put_json(
                "/drives/profile",
                &json!({
                    "drive_id": "profile",
                    "path_on_host": drive_path(CHROOT_PROFILE_NAME),
                    "is_root_device": false,
                    "is_read_only": false,
                }),
            )
            .await?;
        }

        api.put_json(
            "/machine-config",
            &json!({
                "vcpu_count": spec.vcpus,
                "mem_size_mib": spec.memory_mib,
                "smt": false,
                "track_dirty_pages": true,
            }),
        )
        .await?;

        api.put_json(
            "/vsock",
            &json!({
                "guest_cid": spec.guest_cid,
                "uds_path": self.vsock_host_path(&layout),
            }),
        )
        .await?;

        // Attach eth0 only inside the VM netns. A host tap0 has no nftables rules.
        let has_network = should_attach_eth0(spec.netns_path.as_deref());
        if has_network {
            api.put_json(
                "/network-interfaces/eth0",
                &json!({
                    "iface_id": "eth0",
                    "guest_mac": spec.guest_mac,
                    "host_dev_name": UNIFORM_TAP_NAME,
                }),
            )
            .await?;
        }

        // Attach virtio-rng so guests and forks always have hardware-backed entropy.
        api.put_json("/entropy", &json!({})).await?;

        if let Some(balloon_mib) = spec.balloon_mib {
            api.put_json(
                "/balloon",
                &json!({
                    "amount_mib": balloon_mib,
                    "deflate_on_oom": true,
                    "stats_polling_interval_s": 5,
                }),
            )
            .await?;
        }

        api.put_json("/actions", &json!({ "action_type": "InstanceStart" }))
            .await?;

        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            pid,
            chroot_root: layout.root_dir,
            api_socket: layout.api_socket,
            snapshotted_vsock_path: self.bare.then(|| layout.vsock_socket.clone()),
            has_network,
            vsock_socket: layout.vsock_socket,
            state: VmState::Running,
        })
    }

    async fn restore(&self, spec: &RestoreSpec) -> Result<VmHandle, VmmError> {
        self.check_host_prerequisites()?;
        let layout = {
            let layout = ChrootLayout::for_vm(&self.config, &spec.vm_id);
            if self.bare {
                layout.with_short_host_sockets(&spec.vm_id)
            } else {
                layout
            }
        };
        layout.ensure_dirs().await?;

        stage_readonly_file(&spec.rootfs_path, &layout.rootfs_path).await?;
        reflink_copy(&spec.snapshot.overlay_path, &layout.overlay_path).await?;
        if let Some(profile) = &spec.profile_image_path {
            reflink_copy(profile, &layout.profile_path).await?;
        }

        let snap_state_dst = layout.root_dir.join("vmstate.snap");
        let snap_mem_dst = layout.root_dir.join("mem.snap");
        stage_readonly_file(&spec.snapshot.vmstate_path, &snap_state_dst).await?;
        stage_readonly_file(&spec.snapshot.mem_path, &snap_mem_dst).await?;

        let pid = self
            .spawn_vmm(
                &spec.vm_id,
                spec.jailer_uid,
                spec.jailer_gid,
                spec.vcpus,
                spec.memory_mib,
                spec.netns_path.as_deref(),
                &layout,
            )
            .await?;

        let api = FirecrackerApiClient::new(&layout.api_socket);
        let mem_backend = match &spec.uffd_socket_path {
            Some(uffd_path) => json!({
                "backend_type": "Uffd",
                "backend_path": uffd_path.display().to_string(),
            }),
            None => json!({
                "backend_type": "File",
                "backend_path": self.host_path(&layout, "mem.snap"),
            }),
        };

        let mut load = json!({
            "snapshot_path": self.host_path(&layout, "vmstate.snap"),
            "mem_backend": mem_backend,
            "enable_diff_snapshots": true,
            "resume_vm": true,
        });
        if self.bare {
            // The snapshot records the capture VM's socket. Give this VM its own.
            load["vsock_override"] = json!({
                "uds_path": layout.vsock_socket.display().to_string(),
            });
        }

        api.put_json("/snapshot/load", &load).await?;

        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            pid,
            chroot_root: layout.root_dir,
            api_socket: layout.api_socket,
            vsock_socket: layout.vsock_socket,
            snapshotted_vsock_path: spec.snapshot.vsock_uds_path.clone(),
            has_network: spec.snapshot.has_network,
            state: VmState::Running,
        })
    }

    async fn snapshot(
        &self,
        handle: &VmHandle,
        target_dir: &Path,
        kind: SnapshotType,
    ) -> Result<SnapshotFiles, VmmError> {
        tokio::fs::create_dir_all(target_dir)
            .await
            .map_err(|err| VmmError::io(target_dir, err))?;

        let api = FirecrackerApiClient::new(&handle.api_socket);
        api.patch_json("/vm", &json!({ "state": "Paused" })).await?;

        let snap_res = api
            .put_json(
                "/snapshot/create",
                &json!({
                    "snapshot_type": kind.as_firecracker_str(),
                    "snapshot_path": if self.bare {
                        handle.chroot_root.join("vmstate.snap").display().to_string()
                    } else {
                        "/vmstate.snap".to_owned()
                    },
                    "mem_file_path": if self.bare {
                        handle.chroot_root.join("mem.snap").display().to_string()
                    } else {
                        "/mem.snap".to_owned()
                    },
                }),
            )
            .await;

        let overlay_src = handle.chroot_root.join(CHROOT_OVERLAY_NAME);
        let overlay_dst = target_dir.join("overlay.ext4");
        let copy_res = if snap_res.is_ok() {
            reflink_copy(&overlay_src, &overlay_dst).await
        } else {
            Ok(())
        };

        // Always attempt to resume the source VM even if snapshot creation failed.
        let resume_res = api.patch_json("/vm", &json!({ "state": "Resumed" })).await;
        snap_res?;
        copy_res?;
        resume_res?;

        let vmstate_dst = target_dir.join("vmstate.snap");
        let mem_dst = target_dir.join("mem.snap");
        reflink_copy(&handle.chroot_root.join("vmstate.snap"), &vmstate_dst).await?;
        reflink_copy(&handle.chroot_root.join("mem.snap"), &mem_dst).await?;
        let _ = tokio::fs::remove_file(handle.chroot_root.join("vmstate.snap")).await;
        let _ = tokio::fs::remove_file(handle.chroot_root.join("mem.snap")).await;

        Ok(SnapshotFiles {
            vmstate_path: vmstate_dst,
            mem_path: mem_dst,
            overlay_path: overlay_dst,
            snapshot_type: kind,
            vsock_uds_path: handle.snapshotted_vsock_path.clone(),
            has_profile_drive: handle.chroot_root.join(CHROOT_PROFILE_NAME).is_file(),
            has_network: handle.has_network,
        })
    }

    async fn pause(&self, handle: &VmHandle) -> Result<(), VmmError> {
        let api = FirecrackerApiClient::new(&handle.api_socket);
        api.patch_json("/vm", &json!({ "state": "Paused" })).await
    }

    async fn resume(&self, handle: &VmHandle) -> Result<(), VmmError> {
        let api = FirecrackerApiClient::new(&handle.api_socket);
        api.patch_json("/vm", &json!({ "state": "Resumed" })).await
    }

    async fn reattach(&self, handle: &VmHandle) -> Result<VmState, VmmError> {
        if !process_alive(handle.pid) {
            return Ok(VmState::Stopped);
        }
        let api = FirecrackerApiClient::new(&handle.api_socket);
        let info = api.get("/").await?;
        let parsed: serde_json::Value = serde_json::from_slice(&info).unwrap_or_default();
        let state = match parsed.get("state").and_then(serde_json::Value::as_str) {
            Some("Paused") => VmState::Paused,
            Some("Running") => VmState::Running,
            _ => VmState::Running,
        };
        Ok(state)
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmmError> {
        if process_alive(handle.pid) {
            signal_process(handle.pid, rustix::process::Signal::TERM);
            for _ in 0..20 {
                if !process_alive(handle.pid) {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
            if process_alive(handle.pid) {
                signal_process(handle.pid, rustix::process::Signal::KILL);
            }
        }
        let layout = ChrootLayout {
            root_dir: handle.chroot_root.clone(),
            api_socket: handle.api_socket.clone(),
            vsock_socket: handle.vsock_socket.clone(),
            rootfs_path: handle.chroot_root.join(CHROOT_ROOTFS_NAME),
            overlay_path: handle.chroot_root.join(CHROOT_OVERLAY_NAME),
            profile_path: handle.chroot_root.join(CHROOT_PROFILE_NAME),
            kernel_path: handle.chroot_root.join(CHROOT_KERNEL_NAME),
        };
        layout.cleanup().await
    }
}

async fn read_pid_file(path: &PathBuf) -> Result<u32, VmmError> {
    let raw = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| VmmError::io(path, err))?;
    raw.trim()
        .parse::<u32>()
        .map_err(|err| VmmError::Process(format!("invalid pid file {}: {err}", path.display())))
}

fn process_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

fn signal_process(pid: u32, signal: rustix::process::Signal) {
    let Ok(raw) = i32::try_from(pid) else {
        return;
    };
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return;
    };
    let _ = rustix::process::kill_process(pid, signal);
}

/// Returns true when the guest NIC should attach.
///
/// The NIC attaches only when `netns_path` is set. A host `tap0` is not enough:
/// that device is outside the per-VM filter.
fn should_attach_eth0(netns_path: Option<&Path>) -> bool {
    netns_path.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attaches_eth0_only_when_vm_netns_is_configured() {
        let vm_netns = Path::new("/var/run/netns/kevin-vm-test");
        assert!(should_attach_eth0(Some(vm_netns)));
        assert!(!should_attach_eth0(None));
    }
}
