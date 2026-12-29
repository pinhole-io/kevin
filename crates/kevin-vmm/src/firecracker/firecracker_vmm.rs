use super::host::{process_alive, should_attach_eth0, signal_process};
use super::*;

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
