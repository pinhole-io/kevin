use kevin_proto::Resolution;
use kevin_vmm::VmHandle;

use super::*;

#[test]
fn session_round_trip_and_lease_persistence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open(tmp.path()).expect("open");
    let sid = SessionId::generate();
    let vid = VmId::generate();
    let handle = VmHandle {
        vm_id: vid.clone(),
        pid: 42,
        chroot_root: tmp.path().join("chroot"),
        api_socket: tmp.path().join("api.sock"),
        vsock_socket: tmp.path().join("vsock.sock"),
        snapshotted_vsock_path: None,
        has_network: false,
        state: VmState::Running,
    };
    let row = SessionRow {
        session_id: sid.clone(),
        vm_id: vid,
        image: ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag"),
        kernel: "6.1.102".to_owned(),
        state: SessionState::Running as i32,
        vcpus: 2,
        memory_mib: 2048,
        width: Resolution::WXGA.width,
        height: Resolution::WXGA.height,
        profile_id: Some(ProfileId::parse("acct-42").expect("pid")),
        from_warm_pool: true,
        human_in_control: false,
        vm_handle_json: encode_vm_handle(&handle).expect("enc"),
        netns_name: "kevin-test".to_owned(),
        vsock_socket: handle.vsock_socket.clone(),
        expires_unix: unix_now() + 3600,
        created_unix: unix_now(),
        record_video: true,
        screenshot_per_action: true,
        proxy_host: Some("proxy.internal".to_owned()),
        proxy_port: Some(1080),
        proxy_scheme: Some(2),
    };
    store.upsert_session(&row).expect("upsert");
    store
        .set_profile_lease(row.profile_id.as_ref().expect("pid"), &sid)
        .expect("lease");

    let loaded = store.get_session(sid.as_str()).expect("get").expect("row");
    assert_eq!(loaded.vcpus, 2);
    assert!(loaded.from_warm_pool);
    assert_eq!(
        store.list_profile_leases().expect("leases")[0].0.as_str(),
        "acct-42"
    );

    store.mark_terminated(sid.as_str()).expect("term");
    assert!(store.list_profile_leases().expect("leases").is_empty());
    assert_eq!(store.list_sessions(false).expect("list").len(), 0);
    assert_eq!(store.list_sessions(true).expect("list all").len(), 1);
}
