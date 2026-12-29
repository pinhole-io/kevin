use async_trait::async_trait;
use kevin_image::{DEFAULT_KERNEL_VERSION, ImageManifest, ImageVariant};
use kevin_proto::frame::{decode_frame_len, decode_payload, encode_frame};
use kevin_proto::v1::{AgentRequest, AgentResponse, agent_response};
use kevin_vmm::FakeVmm;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use super::*;
use crate::gateway::start_gateway;
use crate::images::ensure_placeholder_image_files;

struct VsockSimVmm {
    inner: FakeVmm,
}

impl VsockSimVmm {
    fn new(base_dir: PathBuf) -> Self {
        Self {
            inner: FakeVmm::new(base_dir),
        }
    }

    fn spawn_mock_agent(vsock_path: PathBuf) {
        if vsock_path.exists() {
            let _ = std::fs::remove_file(&vsock_path);
        }
        let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut line = Vec::new();
                    let mut b = [0_u8; 1];
                    while line.len() < 64 {
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        line.push(b[0]);
                        if b[0] == b'\n' {
                            break;
                        }
                    }
                    if line == b"CONNECT 5002\n" {
                        if stream.write_all(b"OK 5002\nRFB 003.008\n").await.is_err() {
                            return;
                        }
                        let mut sink = [0_u8; 256];
                        while let Ok(n) = stream.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                        return;
                    }
                    if stream.write_all(b"OK 5000\n").await.is_err() {
                        return;
                    }
                    let mut hdr = [0_u8; 4];
                    if stream.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let Ok(len) = decode_frame_len(hdr) else {
                        return;
                    };
                    let mut body = vec![0_u8; len];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = decode_payload::<AgentRequest>(&body) else {
                        return;
                    };
                    let payload = match req.payload {
                        Some(agent_request::Payload::Ping(_)) => {
                            Some(agent_response::Payload::Pong(PongResponse {
                                agent_version: "test".to_owned(),
                                uptime_ms: 1,
                                browser_ready: true,
                            }))
                        }
                        Some(agent_request::Payload::ReseedAndSync(_)) => {
                            Some(agent_response::Payload::Ok(Empty {}))
                        }
                        Some(agent_request::Payload::Exec(exec_req)) => {
                            if exec_req.argv.first().map(String::as_str) == Some("slow") {
                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                            Some(agent_response::Payload::Exec(ExecResponse {
                                exit_code: 0,
                                stdout: exec_req.timeout_ms.to_string().into_bytes(),
                                stderr: Vec::new(),
                                timed_out: false,
                            }))
                        }
                        _ => Some(agent_response::Payload::Ok(Empty {})),
                    };
                    let resp = AgentResponse {
                        request_id: req.request_id,
                        error: String::new(),
                        payload,
                    };
                    if let Ok(frame) = encode_frame(&resp) {
                        let _ = stream.write_all(&frame).await;
                    }
                });
            }
        });
    }
}

#[async_trait]
impl Vmm for VsockSimVmm {
    async fn boot(&self, spec: &VmSpec) -> Result<VmHandle, kevin_vmm::VmmError> {
        let handle = self.inner.boot(spec).await?;
        Self::spawn_mock_agent(handle.vsock_socket.clone());
        Ok(handle)
    }

    async fn restore(&self, spec: &RestoreSpec) -> Result<VmHandle, kevin_vmm::VmmError> {
        let handle = self.inner.restore(spec).await?;
        Self::spawn_mock_agent(handle.vsock_socket.clone());
        Ok(handle)
    }

    async fn snapshot(
        &self,
        handle: &VmHandle,
        target_dir: &std::path::Path,
        kind: SnapshotType,
    ) -> Result<SnapshotFiles, kevin_vmm::VmmError> {
        self.inner.snapshot(handle, target_dir, kind).await
    }

    async fn pause(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
        self.inner.pause(handle).await
    }

    async fn resume(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
        self.inner.resume(handle).await
    }

    async fn reattach(&self, handle: &VmHandle) -> Result<kevin_vmm::VmState, kevin_vmm::VmmError> {
        self.inner.reattach(handle).await
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), kevin_vmm::VmmError> {
        self.inner.destroy(handle).await
    }
}

async fn setup_test_manager() -> (tempfile::TempDir, Arc<SessionManager>, CancellationToken) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let images_dir = tmp.path().join("images");
    let browser_dir = images_dir.join("debian-xfce-chromium__2026.12");
    ensure_placeholder_image_files(&browser_dir)
        .await
        .expect("placeholders");
    let browser_manifest = ImageManifest {
        tag: ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag"),
        variant: ImageVariant::Browser,
        kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
        kernel_sha256: "k".to_owned(),
        rootfs_sha256: "r".to_owned(),
        rootfs_path: browser_dir.join("rootfs.ext4"),
        kernel_path: browser_dir.join("vmlinux"),
        overlay_template_path: browser_dir.join("overlay-template.ext4"),
        blank_profile_path: browser_dir.join("profile-blank.ext4"),
        golden_snapshot: None,
    };
    let catalog = ImageCatalog::new(&images_dir);
    catalog.insert(browser_manifest).await;

    let coding_dir = images_dir.join("debian-coding__2026.12");
    ensure_placeholder_image_files(&coding_dir)
        .await
        .expect("coding placeholders");
    let coding_manifest = ImageManifest {
        tag: ImageTag::parse("debian-coding:2026.12").expect("coding tag"),
        variant: ImageVariant::Coding,
        kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
        kernel_sha256: "k".to_owned(),
        rootfs_sha256: "r".to_owned(),
        rootfs_path: coding_dir.join("rootfs.ext4"),
        kernel_path: coding_dir.join("vmlinux"),
        overlay_template_path: coding_dir.join("overlay-template.ext4"),
        blank_profile_path: coding_dir.join("profile-blank.ext4"),
        golden_snapshot: None,
    };
    catalog.insert(coding_manifest).await;

    let ws_dir = images_dir.join("debian-workstation__2026.12");
    ensure_placeholder_image_files(&ws_dir)
        .await
        .expect("workstation placeholders");
    let ws_manifest = ImageManifest {
        tag: ImageTag::parse("debian-workstation:2026.12").expect("workstation tag"),
        variant: ImageVariant::Workstation,
        kernel_version: DEFAULT_KERNEL_VERSION.to_owned(),
        kernel_sha256: "k".to_owned(),
        rootfs_sha256: "r".to_owned(),
        rootfs_path: ws_dir.join("rootfs.ext4"),
        kernel_path: ws_dir.join("vmlinux"),
        overlay_template_path: ws_dir.join("overlay-template.ext4"),
        blank_profile_path: ws_dir.join("profile-blank.ext4"),
        golden_snapshot: None,
    };
    catalog.insert(ws_manifest).await;

    let metrics = Arc::new(MetricsRegistry::default());
    let tokens = ViewTokenStore::default();
    let cancel = CancellationToken::new();
    let gateway = start_gateway(
        "127.0.0.1:0".parse().expect("addr"),
        tokens.clone(),
        Arc::clone(&metrics),
        cancel.clone(),
    )
    .await
    .expect("gateway");

    let vmm = Arc::new(VsockSimVmm::new(tmp.path().join("vms")));
    let mgr = SessionManager::bootstrap(
        vmm,
        tmp.path(),
        catalog,
        gateway,
        tokens,
        metrics,
        false,
        16,
        10_000,
        10_000,
    )
    .await
    .expect("bootstrap");

    (tmp, mgr, cancel)
}

#[tokio::test]
async fn slow_exec_does_not_hold_global_live_lock_or_ignore_default_timeout() {
    let (_tmp, mgr, cancel) = setup_test_manager().await;
    let s1 = mgr
        .create_session(CreateSessionRequest {
            image: "debian-xfce-chromium:2026.12".to_owned(),
            vcpus: 2,
            memory_mib: 1024,
            ..Default::default()
        })
        .await
        .expect("create s1");
    let s2 = mgr
        .create_session(CreateSessionRequest {
            image: "debian-xfce-chromium:2026.12".to_owned(),
            vcpus: 2,
            memory_mib: 1024,
            ..Default::default()
        })
        .await
        .expect("create s2");

    let mgr_slow = Arc::clone(&mgr);
    let s1_id = s1.session_id.clone();
    let slow_handle = tokio::spawn(async move {
        mgr_slow
            .exec(ExecRequest {
                session_id: s1_id,
                argv: vec!["slow".to_owned()],
                env: Vec::new(),
                cwd: String::new(),
                timeout_ms: 0,
            })
            .await
            .expect("slow exec")
    });

    // Give `slow_handle` a moment to enter `exec` and start awaiting vsock I/O.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = std::time::Instant::now();
    let fast = mgr
        .exec(ExecRequest {
            session_id: s2.session_id.clone(),
            argv: vec!["fast".to_owned()],
            env: Vec::new(),
            cwd: String::new(),
            timeout_ms: 0,
        })
        .await
        .expect("fast exec");
    let fast_elapsed = start.elapsed();

    let slow_out = slow_handle.await.expect("join slow");
    cancel.cancel();

    assert!(
        fast_elapsed < Duration::from_millis(200),
        "concurrent exec on s2 blocked on global live mutex ({fast_elapsed:?})"
    );
    assert_eq!(
        String::from_utf8_lossy(&fast.stdout),
        "60000",
        "timeout_ms = 0 should default to 60_000ms"
    );
    assert_eq!(String::from_utf8_lossy(&slow_out.stdout), "60000");
}

#[tokio::test]
async fn live_view_coding_guard_release_control_disconnect_and_profile_snapshot_guard() {
    use futures_util::StreamExt;

    let (_tmp, mgr, cancel) = setup_test_manager().await;

    // 1. Coding image must reject create_live_view
    let coding = mgr
        .create_session(CreateSessionRequest {
            image: "debian-coding:2026.12".to_owned(),
            vcpus: 2,
            memory_mib: 1024,
            ..Default::default()
        })
        .await
        .expect("create coding");
    let coding_lv = mgr
        .create_live_view(CreateLiveViewRequest {
            session_id: coding.session_id.clone(),
            interactive: false,
            ttl_secs: 60,
        })
        .await;
    assert!(
        coding_lv.is_err(),
        "headless coding session must reject create_live_view"
    );

    // 2. Profile-attached session must reject snapshot_session
    let profiled = mgr
        .create_session(CreateSessionRequest {
            image: "debian-xfce-chromium:2026.12".to_owned(),
            vcpus: 2,
            memory_mib: 1024,
            profile_id: "bot-profile-1".to_owned(),
            ..Default::default()
        })
        .await
        .expect("create profiled");
    let snap_res = mgr
        .snapshot_session(&profiled.session_id, false, "forbid-profile-snap")
        .await;
    assert!(
        snap_res.is_err(),
        "snapshot_session must reject sessions with a persistent profile"
    );

    // 3. Interactive live_view returns view_url AND release_control revokes token + closes active WS
    let view = mgr
        .create_live_view(CreateLiveViewRequest {
            session_id: profiled.session_id.clone(),
            interactive: true,
            ttl_secs: 60,
        })
        .await
        .expect("create interactive live view");
    assert!(
        view.view_url.starts_with("http://127.0.0.1:"),
        "view_url must be populated, got {:?}",
        view.view_url
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(&view.ws_url)
        .await
        .expect("connect interactive live view ws");
    let first_frame = ws.next().await.expect("greeting frame").expect("ws ok");
    assert!(matches!(
        first_frame,
        tokio_tungstenite::tungstenite::Message::Binary(_)
    ));

    mgr.release_control(&profiled.session_id)
        .await
        .expect("release control");

    // Active interactive WS must disconnect promptly on release_control
    let closed = tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(Ok(msg)) = ws.next().await {
            if msg.is_close() {
                break;
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "active interactive live-view WS must disconnect when release_control is called"
    );

    // Reconnecting with the revoked token must fail with 401
    let reconnect = tokio_tungstenite::connect_async(&view.ws_url).await;
    assert!(
        reconnect.is_err(),
        "revoked token must be rejected after release_control"
    );

    // 4. Workstation image supports persistent profiles and live view
    let workstation = mgr
        .create_session(CreateSessionRequest {
            image: "debian-workstation:2026.12".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            profile_id: "workstation-bot-1".to_owned(),
            ..Default::default()
        })
        .await
        .expect("create workstation with profile");
    let ws_lv = mgr
        .create_live_view(CreateLiveViewRequest {
            session_id: workstation.session_id.clone(),
            interactive: false,
            ttl_secs: 60,
        })
        .await
        .expect("workstation must support create_live_view");
    assert!(ws_lv.view_url.contains("/view/"));

    cancel.cancel();
}
