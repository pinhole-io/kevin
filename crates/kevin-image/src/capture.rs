use super::*;

/// Downloads a pinned Firecracker x86_64 `vmlinux` kernel artifact via `curl`.
pub async fn fetch_pinned_kernel(
    output_path: &Path,
    kernel_version: &str,
    explicit_url: Option<&str>,
) -> Result<(), ImageError> {
    if let Some(parent) = output_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|err| ImageError::io(parent, err))?;
    }
    let url = match explicit_url {
        Some(u) => u.to_owned(),
        None => format!(
            "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.11/x86_64/vmlinux-{kernel_version}"
        ),
    };
    let tmp = output_path.with_extension("tmp");
    run_streaming(
        "curl",
        &[
            "--fail",
            "--location",
            "--retry",
            "3",
            "--progress-bar",
            "--output",
            &tmp.display().to_string(),
            &url,
        ],
    )
    .await?;
    tokio::fs::rename(&tmp, output_path)
        .await
        .map_err(|err| ImageError::io(output_path, err))?;
    Ok(())
}

/// Sizing and readiness options for [`capture_golden_snapshot`].
#[derive(Debug, Clone, Copy)]
pub struct GoldenSnapshotOptions {
    /// vCPU count to configure on the golden snapshot VM.
    pub vcpus: u32,
    /// Guest RAM in MiB to configure on the golden snapshot VM.
    pub memory_mib: u32,
    /// Display geometry passed to guest init.
    pub resolution: Resolution,
    /// Maximum settle wait for guest readiness before snapshotting.
    pub settle_wait: Duration,
    /// Whether to poll the guest over vsock before capturing the snapshot.
    pub wait_until_ready: bool,
}

/// Captures a golden full snapshot of a booted VM (`IM-3`) and updates `manifest.json`.
///
/// When `opts.wait_until_ready` is set, desktop images (`Browser`, `Workstation`) wait for
/// Chromium CDP and headless `Coding` images wait until the guest agent answers Ping.
pub async fn capture_golden_snapshot(
    vmm: &dyn Vmm,
    manifest: &mut ImageManifest,
    manifest_path: &Path,
    opts: &GoldenSnapshotOptions,
) -> Result<SnapshotFiles, ImageError> {
    let vm_id = VmId::generate();
    let spec = VmSpec {
        vm_id,
        kernel_path: manifest.kernel_path.clone(),
        rootfs_path: manifest.rootfs_path.clone(),
        overlay_template_path: manifest.overlay_template_path.clone(),
        profile_image_path: manifest
            .variant
            .has_desktop()
            .then(|| manifest.blank_profile_path.clone()),
        vcpus: opts.vcpus,
        memory_mib: opts.memory_mib,
        resolution: opts.resolution,
        guest_mac: generate_guest_mac(&[0x10, 0x00, 0x00, 0x02]),
        netns_path: None,
        guest_cid: 3,
        jailer_uid: 10_000,
        jailer_gid: 10_000,
        balloon_mib: None,
        for_golden_snapshot: true,
    };

    let handle = vmm.boot(&spec).await?;
    if opts.wait_until_ready {
        let client = kevin_vmm::VsockRpcClient::new(&handle.vsock_socket);
        let ready = if manifest.variant.has_desktop() {
            client.wait_until_browser_ready(opts.settle_wait).await
        } else {
            client.wait_until_ready(opts.settle_wait).await
        };
        if let Err(err) = ready {
            let _ = vmm.destroy(&handle).await;
            let what = if manifest.variant.has_desktop() {
                "Chromium CDP"
            } else {
                "guest agent"
            };
            return Err(ImageError::InvalidConfig(format!(
                "{what} was not ready before snapshot: {err}"
            )));
        }
    }

    let snap_dir = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("golden-snapshot");
    let snap_res = vmm.snapshot(&handle, &snap_dir, SnapshotType::Full).await;
    let _ = vmm.destroy(&handle).await;
    let snapshot = snap_res?;

    manifest.golden_snapshot = Some(snapshot.clone());
    manifest.save(manifest_path).await?;
    Ok(snapshot)
}

/// Computes the hex-encoded SHA-256 digest of a file on a blocking worker thread.
pub async fn sha256_file(path: &Path) -> Result<String, ImageError> {
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<String, ImageError> {
        let mut file =
            std::fs::File::open(&path_owned).map_err(|err| ImageError::io(&path_owned, err))?;
        let mut hasher = Sha256::new();
        io::copy(&mut file, &mut hasher).map_err(|err| ImageError::io(&path_owned, err))?;
        Ok(hex::encode(hasher.finalize()))
    })
    .await
    .map_err(|err| ImageError::InvalidConfig(format!("sha256 task failed: {err}")))?
}

pub(crate) fn stage(message: &str) {
    eprintln!("==> {message}");
}

/// Runs a host tool with inherited stdout/stderr so long builds show live progress.
pub(crate) async fn run_streaming(tool: &'static str, args: &[&str]) -> Result<(), ImageError> {
    let status = Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .map_err(|err| ImageError::ToolFailed {
            tool,
            message: err.to_string(),
        })?;
    if !status.success() {
        return Err(ImageError::ToolFailed {
            tool,
            message: format!("exit {status}"),
        });
    }
    Ok(())
}

pub(crate) async fn run_capture(tool: &'static str, args: &[&str]) -> Result<String, ImageError> {
    let output = Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| ImageError::ToolFailed {
            tool,
            message: err.to_string(),
        })?;
    if !output.status.success() {
        return Err(ImageError::ToolFailed {
            tool,
            message: format!(
                "exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
