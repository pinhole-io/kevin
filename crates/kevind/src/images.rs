//! Versioned desktop image catalog loaded from `<data_dir>/images/*/manifest.json`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kevin_image::{ImageManifest, ImageVariant};
use kevin_proto::ImageTag;
use kevin_vmm::SnapshotFiles;
use thiserror::Error;
use tokio::sync::RwLock;

/// Image catalog error.
#[derive(Debug, Error)]
pub enum ImageCatalogError {
    /// Requested image tag is not present on disk.
    #[error("image '{0}' not found in catalog")]
    NotFound(String),
    /// Failed to read or parse a manifest.
    #[error("image catalog error: {0}")]
    Load(String),
}

/// In-memory catalog of built Kevin desktop images.
#[derive(Clone, Default)]
pub struct ImageCatalog {
    images: Arc<RwLock<HashMap<ImageTag, ImageManifest>>>,
    images_dir: PathBuf,
}

impl ImageCatalog {
    /// Creates an empty catalog rooted at `images_dir`.
    #[must_use]
    pub fn new(images_dir: impl Into<PathBuf>) -> Self {
        Self {
            images: Arc::new(RwLock::new(HashMap::new())),
            images_dir: images_dir.into(),
        }
    }

    /// Scans `<images_dir>/*/manifest.json` and loads every valid manifest.
    pub async fn reload(&self) -> Result<usize, ImageCatalogError> {
        let mut loaded = HashMap::new();
        if !self.images_dir.is_dir() {
            *self.images.write().await = loaded;
            return Ok(0);
        }
        let mut rd = tokio::fs::read_dir(&self.images_dir)
            .await
            .map_err(|e| ImageCatalogError::Load(e.to_string()))?;
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| ImageCatalogError::Load(e.to_string()))?
        {
            let manifest_path = entry.path().join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            match ImageManifest::load(&manifest_path).await {
                Ok(manifest) => {
                    loaded.insert(manifest.tag.clone(), manifest);
                }
                Err(err) => {
                    tracing::warn!(
                        path = %manifest_path.display(),
                        "skipping invalid image manifest: {err}"
                    );
                }
            }
        }
        let count = loaded.len();
        *self.images.write().await = loaded;
        Ok(count)
    }

    /// Inserts or replaces a manifest (used by tests and `kevin-image` post-build hooks).
    pub async fn insert(&self, manifest: ImageManifest) {
        self.images
            .write()
            .await
            .insert(manifest.tag.clone(), manifest);
    }

    /// Looks up a loaded image by tag.
    pub async fn get(&self, tag: &ImageTag) -> Result<ImageManifest, ImageCatalogError> {
        self.images
            .read()
            .await
            .get(tag)
            .cloned()
            .ok_or_else(|| ImageCatalogError::NotFound(tag.as_str().to_owned()))
    }

    /// Returns host paths needed to boot or restore a warm-pool VM for `tag`.
    pub async fn boot_paths(&self, tag: &ImageTag) -> Result<ImageBootPaths, ImageCatalogError> {
        let m = self.get(tag).await?;
        Ok(ImageBootPaths {
            kernel_path: m.kernel_path,
            rootfs_path: m.rootfs_path,
            overlay_template_path: m.overlay_template_path,
            blank_profile_path: m.blank_profile_path,
            kernel_version: m.kernel_version,
            golden_snapshot: m.golden_snapshot,
            variant: m.variant,
        })
    }
}

/// Host paths extracted from an [`ImageManifest`] for VMM boot/restore.
#[derive(Debug, Clone)]
pub struct ImageBootPaths {
    /// Pinned `vmlinux`.
    pub kernel_path: PathBuf,
    /// Read-only `rootfs.ext4`.
    pub rootfs_path: PathBuf,
    /// Sparse overlay template.
    pub overlay_template_path: PathBuf,
    /// Blank profile disk.
    pub blank_profile_path: PathBuf,
    /// Kernel version label recorded on sessions.
    pub kernel_version: String,
    /// Optional golden snapshot.
    pub golden_snapshot: Option<SnapshotFiles>,
    /// Workload that decides when a booted VM is ready.
    pub variant: ImageVariant,
}

/// Ensures `path` exists for FakeVmm tests by creating empty placeholder files.
pub async fn ensure_placeholder_image_files(dir: &Path) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    for name in [
        "vmlinux",
        "rootfs.ext4",
        "overlay-template.ext4",
        "profile-blank.ext4",
    ] {
        let p = dir.join(name);
        if !p.exists() {
            tokio::fs::write(&p, []).await?;
        }
    }
    Ok(())
}
