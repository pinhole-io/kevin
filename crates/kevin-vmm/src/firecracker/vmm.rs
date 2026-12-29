use super::host::read_pid_file;
use super::*;

impl FirecrackerVmm {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn spawn_vmm(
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

    pub(super) async fn spawn_bare_vmm(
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
    pub(super) async fn spawn_jailed_vmm(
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
