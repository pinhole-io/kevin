//! Reproducible desktop rootfs builder, pinned kernel fetcher, and golden snapshot creator (`IM-1..IM-3`).

#![warn(missing_docs)]

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use kevin_proto::{ImageTag, Resolution, VmId};
use kevin_vmm::{SnapshotFiles, SnapshotType, VmSpec, Vmm, VmmError, generate_guest_mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::process::Command;

mod capture;

pub use capture::{
    GoldenSnapshotOptions, capture_golden_snapshot, fetch_pinned_kernel, sha256_file,
};
use capture::{run_capture, run_streaming, stage};

/// Default pinned Firecracker 6.1 x86_64 kernel version.
pub const DEFAULT_KERNEL_VERSION: &str = "6.1.102";

/// Error returned during image, kernel, or golden snapshot builds.
#[derive(Debug, Error)]
pub enum ImageError {
    /// Invalid image tag or path.
    #[error("invalid image configuration: {0}")]
    InvalidConfig(String),
    /// External build tool (`docker`, `mkfs.ext4`, `tar`, `curl`) failed.
    #[error("build tool `{tool}` failed: {message}")]
    ToolFailed {
        /// Tool binary name.
        tool: &'static str,
        /// Captured diagnostic output.
        message: String,
    },
    /// Filesystem I/O error.
    #[error("image I/O error at {path}: {source}")]
    Io {
        /// Failing path.
        path: PathBuf,
        /// OS error cause.
        #[source]
        source: io::Error,
    },
    /// VMM failure while creating a golden snapshot.
    #[error("VMM golden snapshot failed: {0}")]
    Vmm(#[from] VmmError),
    /// Manifest serialization error.
    #[error("manifest JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ImageError {
    fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Guest workload baked into a rootfs.
///
/// Missing values in older manifests deserialize as [`ImageVariant::Browser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageVariant {
    /// Xvnc, Xfce, and Chromium. Ready when CDP accepts connections.
    #[default]
    Browser,
    /// Headless toolchain. Ready when the guest agent answers Ping.
    Coding,
    /// Full workstation combining Xvnc/Xfce/Chromium with developer toolchains.
    Workstation,
}

impl ImageVariant {
    /// Returns `true` when this image starts an Xvnc/Xfce desktop and Chromium (`Browser` or `Workstation`).
    #[must_use]
    pub const fn has_desktop(self) -> bool {
        matches!(self, Self::Browser | Self::Workstation)
    }

    /// Returns `true` when this image includes coding toolchains (`Coding` or `Workstation`).
    #[must_use]
    pub const fn has_toolchains(self) -> bool {
        matches!(self, Self::Coding | Self::Workstation)
    }
}

/// On-disk metadata describing a built versioned Kevin image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageManifest {
    /// Versioned image tag (for example `debian-xfce-chromium:2026.12`).
    pub tag: ImageTag,
    /// Workload this rootfs boots. Older manifests omit the field and stay browsers.
    #[serde(default)]
    pub variant: ImageVariant,
    /// Pinned Linux kernel label recorded on sessions (`IM-2`).
    pub kernel_version: String,
    /// SHA-256 hex digest of `vmlinux`.
    pub kernel_sha256: String,
    /// SHA-256 hex digest of `rootfs.ext4`.
    pub rootfs_sha256: String,
    /// Path to the read-only `rootfs.ext4` image.
    pub rootfs_path: PathBuf,
    /// Path to the pinned `vmlinux` kernel image.
    pub kernel_path: PathBuf,
    /// Path to the pre-formatted sparse `overlay-template.ext4`.
    pub overlay_template_path: PathBuf,
    /// Path to the pre-formatted blank `profile-blank.ext4`.
    pub blank_profile_path: PathBuf,
    /// Optional golden snapshot captured once Xvnc, Xfce, and Chromium are ready (`IM-3`).
    pub golden_snapshot: Option<SnapshotFiles>,
}

impl ImageManifest {
    /// Reads an `ImageManifest` from `<image_dir>/manifest.json`.
    pub async fn load(path: &Path) -> Result<Self, ImageError> {
        let raw = tokio::fs::read(path)
            .await
            .map_err(|err| ImageError::io(path, err))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Atomically writes this manifest to `path`.
    pub async fn save(&self, path: &Path) -> Result<(), ImageError> {
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        tokio::fs::write(&tmp, bytes)
            .await
            .map_err(|err| ImageError::io(&tmp, err))?;
        tokio::fs::rename(&tmp, path)
            .await
            .map_err(|err| ImageError::io(path, err))?;
        Ok(())
    }
}

/// Options for compiling a Dockerfile into a versioned Kevin ext4 rootfs image.
#[derive(Debug, Clone)]
pub struct BuildImageOptions {
    /// Path to the guest Dockerfile (for example `images/debian-xfce-chromium/Dockerfile`).
    pub dockerfile: PathBuf,
    /// Versioned image tag (`debian-xfce-chromium:2026.12`).
    pub tag: ImageTag,
    /// Workload written into `manifest.json`.
    pub variant: ImageVariant,
    /// Path to the compiled static `x86_64-unknown-linux-musl` `kevin-agent` binary.
    pub agent_binary: PathBuf,
    /// Root output directory where `<safe_tag>/` will be written.
    pub output_dir: PathBuf,
    /// Rootfs ext4 size in MiB (default `4096`).
    pub rootfs_size_mib: u64,
    /// Overlay template ext4 size in MiB (default `2048`).
    pub overlay_size_mib: u64,
    /// Blank profile ext4 size in MiB (default `512`).
    pub profile_size_mib: u64,
    /// Kernel version string (default [`DEFAULT_KERNEL_VERSION`]).
    pub kernel_version: String,
    /// Optional local pre-downloaded kernel path (skips network download when set).
    pub existing_kernel: Option<PathBuf>,
}

/// Builds a versioned ext4 rootfs, sparse overlay/profile templates, and `manifest.json` (`IM-1`, `IM-2`).
///
/// Uses `mkfs.ext4 -d <staging_dir>` so no root loop mount is required on the build host.
pub async fn build_image(opts: &BuildImageOptions) -> Result<ImageManifest, ImageError> {
    if !opts.dockerfile.is_file() {
        return Err(ImageError::InvalidConfig(format!(
            "dockerfile not found: {}",
            opts.dockerfile.display()
        )));
    }
    if !opts.agent_binary.is_file() {
        return Err(ImageError::InvalidConfig(format!(
            "static kevin-agent binary not found: {}",
            opts.agent_binary.display()
        )));
    }

    let image_dir = opts.output_dir.join(opts.tag.safe_dir_name());
    tokio::fs::create_dir_all(&image_dir)
        .await
        .map_err(|err| ImageError::io(&image_dir, err))?;

    let context_dir = opts
        .dockerfile
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let docker_tag = format!("kevin-build-{}", opts.tag.safe_dir_name());

    stage("docker build (Debian + Xfce + Chromium; first run is slow)");
    run_streaming(
        "docker",
        &[
            "build",
            "--progress=plain",
            "-f",
            &opts.dockerfile.display().to_string(),
            "-t",
            &docker_tag,
            &context_dir.display().to_string(),
        ],
    )
    .await?;

    stage("docker create");
    let container_id = run_capture("docker", &["create", &docker_tag]).await?;
    let container_id = container_id.trim().to_owned();

    let work = tempfile::tempdir().map_err(|err| ImageError::io(&image_dir, err))?;
    let export_tar = work.path().join("rootfs.tar");
    let staging = work.path().join("staging");
    tokio::fs::create_dir_all(&staging)
        .await
        .map_err(|err| ImageError::io(&staging, err))?;

    stage("docker export rootfs tar");
    let export_res = run_streaming(
        "docker",
        &[
            "export",
            "--output",
            &export_tar.display().to_string(),
            &container_id,
        ],
    )
    .await;
    let _ = run_streaming("docker", &["rm", "-f", &container_id]).await;
    export_res?;

    stage("extract rootfs tar into staging");
    run_streaming(
        "tar",
        &[
            "-xf",
            &export_tar.display().to_string(),
            "-C",
            &staging.display().to_string(),
        ],
    )
    .await?;

    stage("install static kevin-agent into staging");
    let agent_dst = staging.join("usr/local/bin/kevin-agent");
    if let Some(parent) = agent_dst.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|err| ImageError::io(parent, err))?;
    }
    tokio::fs::copy(&opts.agent_binary, &agent_dst)
        .await
        .map_err(|err| ImageError::io(&agent_dst, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&agent_dst, std::fs::Permissions::from_mode(0o755))
            .await
            .map_err(|err| ImageError::io(&agent_dst, err))?;
    }

    stage(&format!(
        "mkfs.ext4 rootfs.ext4 ({} MiB)",
        opts.rootfs_size_mib
    ));
    let rootfs_path = image_dir.join("rootfs.ext4");
    create_ext4_from_dir(&staging, &rootfs_path, opts.rootfs_size_mib).await?;

    stage("create blank overlay and profile disks");
    let overlay_template_path = image_dir.join("overlay-template.ext4");
    create_blank_ext4(&overlay_template_path, opts.overlay_size_mib).await?;

    let blank_profile_path = image_dir.join("profile-blank.ext4");
    create_blank_ext4(&blank_profile_path, opts.profile_size_mib).await?;

    let kernel_path = image_dir.join("vmlinux");
    if let Some(existing) = &opts.existing_kernel {
        stage("copy existing kernel");
        tokio::fs::copy(existing, &kernel_path)
            .await
            .map_err(|err| ImageError::io(&kernel_path, err))?;
    } else {
        stage(&format!("fetch Firecracker kernel {}", opts.kernel_version));
        fetch_pinned_kernel(&kernel_path, &opts.kernel_version, None).await?;
    }

    stage("write manifest.json");

    let rootfs_sha256 = sha256_file(&rootfs_path).await?;
    let kernel_sha256 = sha256_file(&kernel_path).await?;

    let manifest = ImageManifest {
        tag: opts.tag.clone(),
        variant: opts.variant,
        kernel_version: opts.kernel_version.clone(),
        kernel_sha256,
        rootfs_sha256,
        rootfs_path,
        kernel_path,
        overlay_template_path,
        blank_profile_path,
        golden_snapshot: None,
    };
    manifest.save(&image_dir.join("manifest.json")).await?;
    Ok(manifest)
}

/// Creates a formatted ext4 image populated from `source_dir` using `mkfs.ext4 -d`.
pub async fn create_ext4_from_dir(
    source_dir: &Path,
    output_path: &Path,
    size_mib: u64,
) -> Result<(), ImageError> {
    let size_bytes = size_mib * 1024 * 1024;
    let file = tokio::fs::File::create(output_path)
        .await
        .map_err(|err| ImageError::io(output_path, err))?;
    file.set_len(size_bytes)
        .await
        .map_err(|err| ImageError::io(output_path, err))?;
    drop(file);

    run_streaming(
        "mkfs.ext4",
        &[
            "-F",
            "-d",
            &source_dir.display().to_string(),
            &output_path.display().to_string(),
        ],
    )
    .await
}

/// Creates an empty sparse formatted ext4 image for overlays or browser profiles.
pub async fn create_blank_ext4(output_path: &Path, size_mib: u64) -> Result<(), ImageError> {
    let size_bytes = size_mib * 1024 * 1024;
    let file = tokio::fs::File::create(output_path)
        .await
        .map_err(|err| ImageError::io(output_path, err))?;
    file.set_len(size_bytes)
        .await
        .map_err(|err| ImageError::io(output_path, err))?;
    drop(file);

    run_streaming("mkfs.ext4", &["-F", &output_path.display().to_string()]).await
}

#[cfg(test)]
mod tests;
