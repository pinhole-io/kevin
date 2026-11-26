//! Fast SDK integration tests against the in-memory mock daemon (no KVM required).

use std::time::Duration;

use kevin::testing::MockServer;
use kevin::{Action, Recording, Resolution, SessionSpec};

#[tokio::test]
async fn mock_computer_use_loop_create_act_screenshot_terminate() {
    let server = MockServer::start().await;
    let client = server.client();

    let session = client
        .sessions()
        .create(
            SessionSpec::desktop("debian-xfce-chromium:2026.12")
                .resolution(Resolution::WXGA)
                .record(Recording::screenshots_only())
                .ttl(Duration::from_secs(600)),
        )
        .await
        .expect("create");

    let shot = session.screenshot().await.expect("screenshot");
    assert!(shot.width > 0);
    assert!(!shot.data.is_empty());

    session
        .act(Action::left_click(10, 10))
        .await
        .expect("click");
    session.act(Action::type_text("hello")).await.expect("type");
    session.act(Action::key("ctrl+l")).await.expect("key");

    let out = session.exec(["echo", "ok"]).await.expect("exec");
    assert_eq!(out.exit_code, 0);

    let cdp = session.browser().cdp_ws_url().await.expect("cdp");
    assert!(cdp.starts_with("ws://"));

    session.terminate().await.expect("terminate");
}

#[tokio::test]
async fn mock_snapshot_restore_and_fork() {
    let server = MockServer::start().await;
    let client = server.client();

    let session = client
        .sessions()
        .create(SessionSpec::desktop("debian-xfce-chromium:2026.12"))
        .await
        .expect("create");
    let snap = session.snapshot().await.expect("snapshot");

    let restored = client.sessions().restore(&snap).await.expect("restore");
    assert_ne!(restored.id(), session.id());

    let forks = client
        .sessions()
        .fork(&snap, 2, Duration::from_secs(600), None, Recording::none())
        .await
        .expect("fork");
    assert_eq!(forks.len(), 2);

    for s in forks {
        s.terminate().await.expect("term fork");
    }
    restored.terminate().await.expect("term restored");
    session.terminate().await.expect("term original");
}

#[tokio::test]
async fn mock_live_view_and_human_takeover() {
    let server = MockServer::start().await;
    let client = server.client();
    let session = client
        .sessions()
        .create(SessionSpec::desktop("debian-xfce-chromium:2026.12"))
        .await
        .expect("create");

    let view = session
        .live_view()
        .interactive()
        .ttl(Duration::from_secs(60))
        .await
        .expect("live view");
    assert!(view.interactive());
    assert!(view.ws_url().contains("ws://"));
    assert!(view.view_url().contains("http://"));

    session
        .release_human_control()
        .await
        .expect("release control");
    view.revoke().await.expect("revoke");
    session.terminate().await.expect("terminate");
}

#[tokio::test]
async fn mock_rejects_snapshot_when_profile_attached() {
    let server = MockServer::start().await;
    let client = server.client();
    let session = client
        .sessions()
        .create(SessionSpec::desktop("debian-xfce-chromium:2026.12").profile("alice-bot"))
        .await
        .expect("create profiled session");

    let err = session
        .snapshot()
        .await
        .expect_err("snapshot must fail when a persistent profile is attached");
    assert!(
        err.to_string().to_ascii_lowercase().contains("profile"),
        "unexpected error: {err}"
    );
    session.terminate().await.expect("terminate");
}
