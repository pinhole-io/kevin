use kevin_vmm::FakeVmm;

use super::*;

#[tokio::test]
async fn golden_snapshot_updates_manifest_using_fake_vmm() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_path = tmp.path().join("manifest.json");
    let mut manifest = ImageManifest {
        tag: ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag"),
        variant: ImageVariant::Browser,
        kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
        kernel_sha256: "abc".to_owned(),
        rootfs_sha256: "def".to_owned(),
        rootfs_path: tmp.path().join("rootfs.ext4"),
        kernel_path: tmp.path().join("vmlinux"),
        overlay_template_path: tmp.path().join("overlay.ext4"),
        blank_profile_path: tmp.path().join("profile.ext4"),
        golden_snapshot: None,
    };
    manifest.save(&manifest_path).await.expect("save");

    let vmm = FakeVmm::new(tmp.path().join("vms"));
    let snap = capture_golden_snapshot(
        &vmm,
        &mut manifest,
        &manifest_path,
        &GoldenSnapshotOptions {
            vcpus: 2,
            memory_mib: 2048,
            resolution: Resolution::WXGA,
            settle_wait: Duration::from_millis(1),
            wait_until_ready: false,
        },
    )
    .await
    .expect("capture golden");
    assert!(snap.vmstate_path.exists());
    assert!(snap.has_profile_drive);
    assert_eq!(vmm.live_count().await, 0);

    let reloaded = ImageManifest::load(&manifest_path).await.expect("reload");
    assert!(reloaded.golden_snapshot.is_some());
    assert_eq!(reloaded.variant, ImageVariant::Browser);
}

#[test]
fn manifest_without_variant_stays_a_browser() {
    let raw = r#"{
            "tag": "debian-xfce-chromium:2026.12",
            "kernel_version": "6.1.102",
            "kernel_sha256": "abc",
            "rootfs_sha256": "def",
            "rootfs_path": "rootfs.ext4",
            "kernel_path": "vmlinux",
            "overlay_template_path": "overlay.ext4",
            "blank_profile_path": "profile.ext4",
            "golden_snapshot": null
        }"#;
    let manifest: ImageManifest = serde_json::from_str(raw).expect("parse");
    assert_eq!(manifest.variant, ImageVariant::Browser);
}

#[tokio::test]
async fn workstation_variant_capabilities_and_golden_snapshot_profile_drive() {
    assert!(ImageVariant::Browser.has_desktop());
    assert!(!ImageVariant::Browser.has_toolchains());
    assert!(!ImageVariant::Coding.has_desktop());
    assert!(ImageVariant::Coding.has_toolchains());
    assert!(ImageVariant::Workstation.has_desktop());
    assert!(ImageVariant::Workstation.has_toolchains());

    let json = serde_json::to_string(&ImageVariant::Workstation).expect("serialize");
    assert_eq!(json, "\"workstation\"");
    let parsed: ImageVariant = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, ImageVariant::Workstation);

    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_path = tmp.path().join("manifest.json");
    let mut manifest = ImageManifest {
        tag: ImageTag::parse("debian-workstation:2026.12").expect("tag"),
        variant: ImageVariant::Workstation,
        kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
        kernel_sha256: "abc".to_owned(),
        rootfs_sha256: "def".to_owned(),
        rootfs_path: tmp.path().join("rootfs.ext4"),
        kernel_path: tmp.path().join("vmlinux"),
        overlay_template_path: tmp.path().join("overlay.ext4"),
        blank_profile_path: tmp.path().join("profile.ext4"),
        golden_snapshot: None,
    };
    manifest.save(&manifest_path).await.expect("save");

    let vmm = FakeVmm::new(tmp.path().join("vms"));
    let snap = capture_golden_snapshot(
        &vmm,
        &mut manifest,
        &manifest_path,
        &GoldenSnapshotOptions {
            vcpus: 4,
            memory_mib: 4096,
            resolution: Resolution::WXGA,
            settle_wait: Duration::from_millis(1),
            wait_until_ready: false,
        },
    )
    .await
    .expect("capture workstation golden");
    assert!(
        snap.has_profile_drive,
        "workstation golden snapshot must attach blank profile drive"
    );
}
