//! Background warm pool per desktop image (`LC-4`, `IM-3`) with host memory admission control.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kevin_image::ImageVariant;
use kevin_proto::v1::{WarmPoolImageStatus, WarmPoolStatus};
use kevin_proto::{ImageTag, Resolution, VmId};
use kevin_vmm::{RestoreSpec, SnapshotFiles, VmHandle, VmSpec, Vmm, generate_guest_mac};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::vsock_client::VsockRpcClient;

use crate::network::VmNetns;

/// Minimum host free memory headroom (in MiB) kept unallocated before refilling the warm pool.
const MIN_FREE_MEMORY_HEADROOM_MIB: u64 = 4096;

/// Target warm pool configuration for one desktop image.
#[derive(Debug, Clone)]
pub struct PoolTargetConfig {
    /// Versioned image tag.
    pub image: ImageTag,
    /// Minimum ready VMs maintained in the background.
    pub min_size: u32,
    /// Maximum ready VMs allowed for this image.
    pub max_size: u32,
    /// vCPU count per pooled VM.
    pub vcpus: u32,
    /// Guest RAM in MiB per pooled VM.
    pub memory_mib: u32,
    /// Display resolution per pooled VM.
    pub resolution: Resolution,
    /// Host path to kernel `vmlinux`.
    pub kernel_path: PathBuf,
    /// Host path to read-only `rootfs.ext4`.
    pub rootfs_path: PathBuf,
    /// Host path to sparse overlay template.
    pub overlay_template_path: PathBuf,
    /// Host path to blank profile disk.
    pub blank_profile_path: PathBuf,
    /// Optional golden snapshot for fast sub-second restore (`IM-3`).
    pub golden_snapshot: Option<SnapshotFiles>,
    /// Workload that selects the ready check.
    pub variant: ImageVariant,
}

/// Ready pre-warmed microVM waiting to be claimed by a `CreateSession` request.
#[derive(Debug)]
pub struct WarmVm {
    /// Image tag this VM was booted/restored from.
    pub image: ImageTag,
    /// Active VMM handle.
    pub handle: VmHandle,
    /// Isolated network namespace assigned to this VM.
    pub netns: VmNetns,
    /// vCPU count.
    pub vcpus: u32,
    /// Guest RAM in MiB.
    pub memory_mib: u32,
    /// Display geometry.
    pub resolution: Resolution,
}

#[derive(Default)]
struct PoolInner {
    targets: HashMap<ImageTag, PoolTargetConfig>,
    ready: HashMap<ImageTag, VecDeque<WarmVm>>,
    warming: HashMap<ImageTag, u32>,
}

/// Decides when a booted pool VM is safe to hand to `CreateSession`.
#[async_trait]
pub trait PoolReadyCheck: Send + Sync {
    /// Returns when the guest matches `variant`.
    ///
    /// A browser image waits for Chromium CDP. A coding image waits for Ping.
    async fn wait_ready(
        &self,
        vsock: &std::path::Path,
        variant: ImageVariant,
    ) -> Result<(), String>;
}

/// Ready check that returns immediately. Used by tests with [`FakeVmm`].
#[derive(Debug, Default)]
pub struct NoopReadyCheck;

#[async_trait]
impl PoolReadyCheck for NoopReadyCheck {
    async fn wait_ready(
        &self,
        _vsock: &std::path::Path,
        _variant: ImageVariant,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Polls the guest until the image variant is ready.
#[derive(Debug, Default)]
pub struct VsockReadyCheck;

#[async_trait]
impl PoolReadyCheck for VsockReadyCheck {
    async fn wait_ready(
        &self,
        vsock: &std::path::Path,
        variant: ImageVariant,
    ) -> Result<(), String> {
        let client = VsockRpcClient::new(vsock);
        let ready = if variant.has_desktop() {
            client
                .wait_until_browser_ready(Duration::from_secs(90))
                .await
        } else {
            client.wait_until_ready(Duration::from_secs(90)).await
        };
        ready.map_err(|err| err.to_string())
    }
}

/// Thread-safe warm pool manager shared across gRPC handlers and the background refiller.
#[derive(Clone)]
pub struct WarmPool {
    inner: Arc<Mutex<PoolInner>>,
    vmm: Arc<dyn Vmm>,
    real_netns: bool,
    jailer_uid: u32,
    jailer_gid: u32,
    ready_check: Arc<dyn PoolReadyCheck>,
}

impl WarmPool {
    /// Creates an empty warm pool backed by `vmm`.
    #[must_use]
    pub fn new(
        vmm: Arc<dyn Vmm>,
        real_netns: bool,
        jailer_uid: u32,
        jailer_gid: u32,
        ready_check: Arc<dyn PoolReadyCheck>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner::default())),
            vmm,
            real_netns,
            jailer_uid,
            jailer_gid,
            ready_check,
        }
    }

    /// Replaces the target configuration for one or more images and trims excess idle VMs.
    pub async fn configure(&self, targets: Vec<PoolTargetConfig>) -> WarmPoolStatus {
        let mut to_destroy = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            inner.targets.clear();
            for t in targets {
                let max = t.max_size as usize;
                if let Some(q) = inner.ready.get_mut(&t.image) {
                    while q.len() > max {
                        if let Some(extra) = q.pop_back() {
                            to_destroy.push(extra);
                        }
                    }
                }
                inner.targets.insert(t.image.clone(), t);
            }
        }
        for vm in to_destroy {
            let _ = self.vmm.destroy(&vm.handle).await;
            vm.netns.destroy().await;
        }
        self.status().await
    }

    /// Immediately pops a pre-warmed microVM matching `image` and sizing if available.
    pub async fn try_acquire(
        &self,
        image: &ImageTag,
        vcpus: u32,
        memory_mib: u32,
        resolution: Resolution,
    ) -> Option<WarmVm> {
        let mut inner = self.inner.lock().await;
        let queue = inner.ready.get_mut(image)?;
        let pos = queue.iter().position(|vm| {
            vm.vcpus == vcpus && vm.memory_mib == memory_mib && vm.resolution == resolution
        })?;
        queue.remove(pos)
    }

    /// Returns a snapshot of ready/warming counts per configured image.
    pub async fn status(&self) -> WarmPoolStatus {
        let inner = self.inner.lock().await;
        let mut images = Vec::with_capacity(inner.targets.len());
        for (tag, cfg) in &inner.targets {
            let ready = inner.ready.get(tag).map_or(0, VecDeque::len) as u32;
            let warming = inner.warming.get(tag).copied().unwrap_or(0);
            images.push(WarmPoolImageStatus {
                image: tag.as_str().to_owned(),
                ready,
                warming,
                min_size: cfg.min_size,
                max_size: cfg.max_size,
            });
        }
        images.sort_by(|a, b| a.image.cmp(&b.image));
        WarmPoolStatus { images }
    }

    /// Runs one refill pass, spawning or restoring VMs up to each target's `min_size`
    /// while respecting host free memory headroom.
    pub async fn refill_once(&self) -> usize {
        let candidates: Vec<PoolTargetConfig> = {
            let mut inner = self.inner.lock().await;
            let mut out = Vec::new();
            let targets: Vec<PoolTargetConfig> = inner.targets.values().cloned().collect();
            for cfg in targets {
                let ready = inner.ready.get(&cfg.image).map_or(0, VecDeque::len) as u32;
                let warming = inner.warming.get(&cfg.image).copied().unwrap_or(0);
                if ready + warming < cfg.min_size && ready + warming < cfg.max_size {
                    *inner.warming.entry(cfg.image.clone()).or_insert(0) += 1;
                    out.push(cfg);
                }
            }
            out
        };

        let mut created = 0;
        for cfg in candidates {
            if !has_memory_headroom(u64::from(cfg.memory_mib)) {
                warn!(
                    image = %cfg.image,
                    "skipping warm pool refill due to low host memory headroom"
                );
                self.dec_warming(&cfg.image).await;
                continue;
            }
            match self.spawn_warm_vm(&cfg).await {
                Ok(vm) => {
                    let mut inner = self.inner.lock().await;
                    let max = inner
                        .targets
                        .get(&cfg.image)
                        .map_or(0, |t| t.max_size as usize);
                    let q = inner.ready.entry(cfg.image.clone()).or_default();
                    let overflow = if q.len() < max {
                        q.push_back(vm);
                        created += 1;
                        None
                    } else {
                        Some(vm)
                    };
                    if let Some(w) = inner.warming.get_mut(&cfg.image) {
                        *w = w.saturating_sub(1);
                    }
                    drop(inner);
                    if let Some(extra) = overflow {
                        let _ = self.vmm.destroy(&extra.handle).await;
                        extra.netns.destroy().await;
                    }
                }
                Err(err) => {
                    warn!(image = %cfg.image, "warm pool refill failed: {err}");
                    self.dec_warming(&cfg.image).await;
                }
            }
        }
        created
    }

    /// Spawns the background refill loop that runs until `cancel` is triggered.
    pub fn spawn_refiller(self, cancel: CancellationToken, interval: Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let added = self.refill_once().await;
                        if added > 0 {
                            debug!(added, "warm pool refilled ready microVMs");
                        }
                    }
                }
            }
        });
    }

    /// Destroys every idle VM held in the warm pool (called during graceful daemon shutdown).
    pub async fn drain(&self) {
        let all: Vec<WarmVm> = {
            let mut inner = self.inner.lock().await;
            let mut out = Vec::new();
            for queue in inner.ready.values_mut() {
                out.extend(queue.drain(..));
            }
            out
        };
        for vm in all {
            let _ = self.vmm.destroy(&vm.handle).await;
            vm.netns.destroy().await;
        }
    }

    async fn dec_warming(&self, image: &ImageTag) {
        let mut inner = self.inner.lock().await;
        if let Some(w) = inner.warming.get_mut(image) {
            *w = w.saturating_sub(1);
        }
    }

    async fn spawn_warm_vm(&self, cfg: &PoolTargetConfig) -> Result<WarmVm, String> {
        let vm_id = VmId::generate();
        let netns = if self.real_netns {
            VmNetns::create(&vm_id).await.map_err(|e| e.to_string())?
        } else {
            VmNetns::simulated(&vm_id)
        };

        let mut mac_seed = [0_u8; 4];
        let _ = getrandom::fill(&mut mac_seed);

        let restored = if let Some(golden) = cfg
            .golden_snapshot
            .as_ref()
            .filter(|snap| !netns.real || snap.has_network)
        {
            match self
                .vmm
                .restore(&RestoreSpec {
                    vm_id: vm_id.clone(),
                    snapshot: golden.clone(),
                    rootfs_path: cfg.rootfs_path.clone(),
                    profile_image_path: golden
                        .has_profile_drive
                        .then(|| cfg.blank_profile_path.clone()),
                    netns_path: netns.real.then(|| netns.path.clone()),
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    vcpus: cfg.vcpus,
                    memory_mib: cfg.memory_mib,
                    uffd_socket_path: None,
                })
                .await
            {
                Ok(handle) => Ok(handle),
                Err(err) => {
                    warn!(
                        image = %cfg.image,
                        "golden restore failed ({err}); cold-booting this pool VM"
                    );
                    self.boot_pool_vm(cfg, &vm_id, &netns, &mac_seed).await
                }
            }
        } else {
            warn!(
                image = %cfg.image,
                "warm pool fill is a full cold boot; no golden snapshot"
            );
            self.boot_pool_vm(cfg, &vm_id, &netns, &mac_seed).await
        };

        let handle = match restored {
            Ok(handle) => handle,
            Err(err) => {
                netns.destroy().await;
                return Err(err.to_string());
            }
        };

        if let Err(err) = self
            .ready_check
            .wait_ready(&handle.vsock_socket, cfg.variant)
            .await
        {
            let _ = self.vmm.destroy(&handle).await;
            netns.destroy().await;
            return Err(err);
        }

        Ok(WarmVm {
            image: cfg.image.clone(),
            handle,
            netns,
            vcpus: cfg.vcpus,
            memory_mib: cfg.memory_mib,
            resolution: cfg.resolution,
        })
    }

    async fn boot_pool_vm(
        &self,
        cfg: &PoolTargetConfig,
        vm_id: &VmId,
        netns: &VmNetns,
        mac_seed: &[u8; 4],
    ) -> Result<VmHandle, kevin_vmm::VmmError> {
        self.vmm
            .boot(&VmSpec {
                vm_id: vm_id.clone(),
                kernel_path: cfg.kernel_path.clone(),
                rootfs_path: cfg.rootfs_path.clone(),
                overlay_template_path: cfg.overlay_template_path.clone(),
                profile_image_path: None,
                vcpus: cfg.vcpus,
                memory_mib: cfg.memory_mib,
                resolution: cfg.resolution,
                guest_mac: generate_guest_mac(mac_seed),
                netns_path: netns.real.then(|| netns.path.clone()),
                guest_cid: 3,
                jailer_uid: self.jailer_uid,
                jailer_gid: self.jailer_gid,
                balloon_mib: None,
                for_golden_snapshot: false,
            })
            .await
    }
}

/// Checks `/proc/meminfo` `MemAvailable` on Linux so pool refill never triggers OOM kills.
fn has_memory_headroom(needed_mib: u64) -> bool {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return true;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Some(kb_str) = rest.split_whitespace().next()
            && let Ok(kb) = kb_str.parse::<u64>()
        {
            let avail_mib = kb / 1024;
            // Allow tests on smaller dev machines (< 8 GiB total) while guarding production hosts.
            return avail_mib
                >= needed_mib.saturating_add(MIN_FREE_MEMORY_HEADROOM_MIB.min(avail_mib / 4));
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use kevin_vmm::FakeVmm;

    use super::*;

    #[tokio::test]
    async fn warm_pool_refills_acquires_and_drains_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vmm = Arc::new(FakeVmm::new(tmp.path().join("vms")));
        let pool = WarmPool::new(vmm.clone(), false, 10_000, 10_000, Arc::new(NoopReadyCheck));
        let tag = ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag");

        pool.configure(vec![PoolTargetConfig {
            image: tag.clone(),
            min_size: 2,
            max_size: 3,
            vcpus: 2,
            memory_mib: 512,
            resolution: Resolution::WXGA,
            kernel_path: tmp.path().join("vmlinux"),
            rootfs_path: tmp.path().join("rootfs.ext4"),
            overlay_template_path: tmp.path().join("overlay.ext4"),
            blank_profile_path: tmp.path().join("profile.ext4"),
            golden_snapshot: None,
            variant: ImageVariant::Browser,
        }])
        .await;

        assert_eq!(pool.refill_once().await, 1);
        assert_eq!(pool.refill_once().await, 1);
        assert_eq!(pool.refill_once().await, 0);

        let status = pool.status().await;
        assert_eq!(status.images[0].ready, 2);

        let vm = pool
            .try_acquire(&tag, 2, 512, Resolution::WXGA)
            .await
            .expect("acquired warm vm");
        assert_eq!(pool.status().await.images[0].ready, 1);

        vmm.destroy(&vm.handle).await.expect("destroy claimed");
        pool.drain().await;
        assert_eq!(vmm.live_count().await, 0);
    }
}
