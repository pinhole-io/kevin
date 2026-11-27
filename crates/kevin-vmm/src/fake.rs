//! In-memory fake VMM backend for fast tests without `/dev/kvm` or root privileges.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use kevin_proto::VmId;
use tokio::sync::Mutex;

use crate::Vmm;
use crate::error::VmmError;
use crate::types::{RestoreSpec, SnapshotFiles, SnapshotType, VmHandle, VmSpec, VmState};

/// Deterministic in-memory [`Vmm`] implementation used by `cargo test` without KVM.
#[derive(Debug, Clone)]
pub struct FakeVmm {
    base_dir: PathBuf,
    next_pid: Arc<AtomicU32>,
    vms: Arc<Mutex<HashMap<VmId, VmHandle>>>,
}

impl FakeVmm {
    /// Creates a `FakeVmm` storing simulated chroot directories under `base_dir`.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
            next_pid: Arc::new(AtomicU32::new(40_000)),
            vms: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns the number of currently tracked live VMs.
    pub async fn live_count(&self) -> usize {
        self.vms
            .lock()
            .await
            .values()
            .filter(|h| h.state != VmState::Stopped)
            .count()
    }
}

#[async_trait]
impl Vmm for FakeVmm {
    async fn boot(&self, spec: &VmSpec) -> Result<VmHandle, VmmError> {
        let chroot_root = self.base_dir.join(spec.vm_id.as_str()).join("root");
        tokio::fs::create_dir_all(&chroot_root)
            .await
            .map_err(|err| VmmError::io(&chroot_root, err))?;
        if spec.profile_image_path.is_some() {
            let profile = chroot_root.join(crate::types::CHROOT_PROFILE_NAME);
            tokio::fs::write(&profile, b"fake-profile")
                .await
                .map_err(|err| VmmError::io(&profile, err))?;
        }
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            pid,
            api_socket: chroot_root.join("firecracker.socket"),
            vsock_socket: chroot_root.join("vsock.sock"),
            snapshotted_vsock_path: spec
                .for_golden_snapshot
                .then(|| chroot_root.join("vsock.sock")),
            has_network: spec.netns_path.is_some(),
            chroot_root,
            state: VmState::Running,
        };
        self.vms
            .lock()
            .await
            .insert(spec.vm_id.clone(), handle.clone());
        Ok(handle)
    }

    async fn restore(&self, spec: &RestoreSpec) -> Result<VmHandle, VmmError> {
        if !spec.snapshot.vmstate_path.exists() {
            return Err(VmmError::NotFound(format!(
                "snapshot vmstate missing: {}",
                spec.snapshot.vmstate_path.display()
            )));
        }
        let chroot_root = self.base_dir.join(spec.vm_id.as_str()).join("root");
        tokio::fs::create_dir_all(&chroot_root)
            .await
            .map_err(|err| VmmError::io(&chroot_root, err))?;
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            pid,
            api_socket: chroot_root.join("firecracker.socket"),
            vsock_socket: chroot_root.join("vsock.sock"),
            snapshotted_vsock_path: spec.snapshot.vsock_uds_path.clone(),
            has_network: spec.snapshot.has_network,
            chroot_root,
            state: VmState::Running,
        };
        self.vms
            .lock()
            .await
            .insert(spec.vm_id.clone(), handle.clone());
        Ok(handle)
    }

    async fn snapshot(
        &self,
        handle: &VmHandle,
        target_dir: &Path,
        kind: SnapshotType,
    ) -> Result<SnapshotFiles, VmmError> {
        let vms = self.vms.lock().await;
        if !vms.contains_key(&handle.vm_id) {
            return Err(VmmError::NotFound(handle.vm_id.to_string()));
        }
        drop(vms);

        tokio::fs::create_dir_all(target_dir)
            .await
            .map_err(|err| VmmError::io(target_dir, err))?;
        let vmstate_path = target_dir.join("vmstate.snap");
        let mem_path = target_dir.join("mem.snap");
        let overlay_path = target_dir.join("overlay.ext4");
        tokio::fs::write(&vmstate_path, b"fake-vmstate")
            .await
            .map_err(|err| VmmError::io(&vmstate_path, err))?;
        tokio::fs::write(&mem_path, b"fake-mem")
            .await
            .map_err(|err| VmmError::io(&mem_path, err))?;
        tokio::fs::write(&overlay_path, b"fake-overlay")
            .await
            .map_err(|err| VmmError::io(&overlay_path, err))?;

        Ok(SnapshotFiles {
            vmstate_path,
            mem_path,
            overlay_path,
            snapshot_type: kind,
            vsock_uds_path: handle.snapshotted_vsock_path.clone(),
            has_profile_drive: handle
                .chroot_root
                .join(crate::types::CHROOT_PROFILE_NAME)
                .is_file(),
            has_network: handle.has_network,
        })
    }

    async fn pause(&self, handle: &VmHandle) -> Result<(), VmmError> {
        let mut vms = self.vms.lock().await;
        let entry = vms
            .get_mut(&handle.vm_id)
            .ok_or_else(|| VmmError::NotFound(handle.vm_id.to_string()))?;
        entry.state = VmState::Paused;
        Ok(())
    }

    async fn resume(&self, handle: &VmHandle) -> Result<(), VmmError> {
        let mut vms = self.vms.lock().await;
        let entry = vms
            .get_mut(&handle.vm_id)
            .ok_or_else(|| VmmError::NotFound(handle.vm_id.to_string()))?;
        entry.state = VmState::Running;
        Ok(())
    }

    async fn reattach(&self, handle: &VmHandle) -> Result<VmState, VmmError> {
        let vms = self.vms.lock().await;
        Ok(vms
            .get(&handle.vm_id)
            .map_or(VmState::Stopped, |entry| entry.state))
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmmError> {
        self.vms.lock().await.remove(&handle.vm_id);
        if let Some(parent) = handle.chroot_root.parent()
            && parent.exists()
        {
            let _ = tokio::fs::remove_dir_all(parent).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use kevin_proto::Resolution;

    use super::*;

    #[tokio::test]
    async fn fake_vmm_lifecycle_snapshot_restore_and_destroy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vmm = FakeVmm::new(tmp.path().join("vms"));
        let vm_id = VmId::generate();
        let spec = VmSpec {
            vm_id: vm_id.clone(),
            kernel_path: tmp.path().join("vmlinux"),
            rootfs_path: tmp.path().join("rootfs.ext4"),
            overlay_template_path: tmp.path().join("overlay.ext4"),
            profile_image_path: Some(tmp.path().join("profile.ext4")),
            vcpus: 2,
            memory_mib: 2048,
            resolution: Resolution::WXGA,
            guest_mac: "06:00:ac:10:00:02".to_owned(),
            netns_path: None,
            guest_cid: 3,
            jailer_uid: 10_000,
            jailer_gid: 10_000,
            balloon_mib: None,
            for_golden_snapshot: false,
        };
        let handle = vmm.boot(&spec).await.expect("boot");
        assert_eq!(vmm.live_count().await, 1);

        vmm.pause(&handle).await.expect("pause");
        assert_eq!(
            vmm.reattach(&handle).await.expect("reattach"),
            VmState::Paused
        );
        vmm.resume(&handle).await.expect("resume");

        let snap = vmm
            .snapshot(&handle, &tmp.path().join("snap1"), SnapshotType::Diff)
            .await
            .expect("snapshot");

        let forked = vmm
            .restore(&RestoreSpec {
                vm_id: VmId::generate(),
                snapshot: snap,
                rootfs_path: spec.rootfs_path.clone(),
                profile_image_path: spec.profile_image_path.clone(),
                netns_path: None,
                jailer_uid: 10_001,
                jailer_gid: 10_001,
                vcpus: 2,
                memory_mib: 2048,
                uffd_socket_path: None,
            })
            .await
            .expect("restore");
        assert_eq!(vmm.live_count().await, 2);

        vmm.destroy(&forked).await.expect("destroy fork");
        vmm.destroy(&handle).await.expect("destroy original");
        assert_eq!(vmm.live_count().await, 0);
    }
}
