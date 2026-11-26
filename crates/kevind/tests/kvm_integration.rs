//! Hardware KVM integration tests. Run with `just test-kvm` on a host with `/dev/kvm`.

use std::path::Path;
use std::time::Duration;

use kevin_image::ImageManifest;
use kevin_proto::{ImageTag, Resolution};
use kevin_vmm::{FakeVmm, FirecrackerVmm, JailerConfig, VmSpec, Vmm, generate_guest_mac};
use kevind::network::{is_blocked_destination, render_nftables_ruleset};
use kevind::pool::{PoolTargetConfig, WarmPool};

#[test]
fn nftables_and_ssrf_guards_are_fail_closed() {
    assert!(is_blocked_destination("169.254.169.254".parse().unwrap()));
    assert!(is_blocked_destination("10.0.0.1".parse().unwrap()));
    let rules = render_nftables_ruleset("tap0", 10800, 5353);
    assert!(rules.contains("policy drop"));
    assert!(rules.contains("169.254.0.0/16"));
}

#[tokio::test]
async fn fake_vmm_warm_pool_acquire_is_subsecond() {
    let tmp = tempfile::tempdir().unwrap();
    let vmm = std::sync::Arc::new(FakeVmm::new(tmp.path().join("vms")));
    let pool = WarmPool::new(
        vmm,
        false,
        10_000,
        10_000,
        std::sync::Arc::new(kevind::pool::NoopReadyCheck),
    );
    let tag = ImageTag::parse("debian-xfce-chromium:2026.12").unwrap();
    pool.configure(vec![PoolTargetConfig {
        image: tag.clone(),
        min_size: 1,
        max_size: 2,
        vcpus: 2,
        memory_mib: 512,
        resolution: Resolution::WXGA,
        kernel_path: tmp.path().join("vmlinux"),
        rootfs_path: tmp.path().join("rootfs.ext4"),
        overlay_template_path: tmp.path().join("overlay.ext4"),
        blank_profile_path: tmp.path().join("profile.ext4"),
        golden_snapshot: None,
        variant: kevin_image::ImageVariant::Browser,
    }])
    .await;
    assert_eq!(pool.refill_once().await, 1);

    let start = std::time::Instant::now();
    let vm = pool
        .try_acquire(&tag, 2, 512, Resolution::WXGA)
        .await
        .expect("warm vm");
    assert!(start.elapsed() < Duration::from_millis(500));
    drop(vm);
}

#[tokio::test]
#[ignore = "requires /dev/kvm, firecracker, jailer, and a built kevin desktop image"]
async fn kvm_cold_boot_desktop_image() {
    assert!(
        Path::new("/dev/kvm").exists(),
        "/dev/kvm required for this test"
    );

    let images_dir = std::env::var("KEVIN_DATA_DIR")
        .map(|d| Path::new(&d).join("images"))
        .unwrap_or_else(|_| Path::new("/var/lib/kevin/images").to_path_buf());
    let tag = ImageTag::parse(
        std::env::var("KEVIN_IMAGE").unwrap_or_else(|_| "debian-xfce-chromium:2026.12".into()),
    )
    .unwrap();
    let manifest_path = images_dir.join(tag.safe_dir_name()).join("manifest.json");
    let manifest = ImageManifest::load(&manifest_path)
        .await
        .expect("load image manifest");

    let vmm = FirecrackerVmm::new(JailerConfig::default());
    vmm.check_host_prerequisites().expect("host ready");

    let mut mac = [0_u8; 4];
    let _ = getrandom::fill(&mut mac);
    let handle = vmm
        .boot(&VmSpec {
            vm_id: kevin_proto::VmId::generate(),
            kernel_path: manifest.kernel_path,
            rootfs_path: manifest.rootfs_path,
            overlay_template_path: manifest.overlay_template_path,
            profile_image_path: Some(manifest.blank_profile_path),
            vcpus: 2,
            memory_mib: 2048,
            resolution: Resolution::WXGA,
            guest_mac: generate_guest_mac(&mac),
            netns_path: None,
            guest_cid: 3,
            jailer_uid: 10_000,
            jailer_gid: 10_000,
            balloon_mib: None,
            for_golden_snapshot: false,
        })
        .await
        .expect("boot");

    tokio::time::sleep(Duration::from_secs(8)).await;
    vmm.destroy(&handle).await.expect("destroy");
}
