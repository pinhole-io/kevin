use super::*;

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

    pub(super) fn host_path(&self, layout: &ChrootLayout, name: &str) -> String {
        if self.bare {
            layout.root_dir.join(name).display().to_string()
        } else {
            format!("/{name}")
        }
    }

    pub(super) fn vsock_host_path(&self, layout: &ChrootLayout) -> String {
        if self.bare {
            layout.vsock_socket.display().to_string()
        } else {
            format!("/{CHROOT_VSOCK_NAME}")
        }
    }
}

pub(super) async fn read_pid_file(path: &PathBuf) -> Result<u32, VmmError> {
    let raw = tokio::fs::read_to_string(path)
        .await
        .map_err(|err| VmmError::io(path, err))?;
    raw.trim()
        .parse::<u32>()
        .map_err(|err| VmmError::Process(format!("invalid pid file {}: {err}", path.display())))
}

pub(super) fn process_alive(pid: u32) -> bool {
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

pub(super) fn signal_process(pid: u32, signal: rustix::process::Signal) {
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
pub(super) fn should_attach_eth0(netns_path: Option<&Path>) -> bool {
    netns_path.is_some()
}
