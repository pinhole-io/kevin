use super::*;

#[tokio::test]
async fn local_artifact_store_appends_events_and_screenshots() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = LocalArtifactStore::open(tmp.path()).expect("open");
    let sid = SessionId::generate();

    let ev = store
        .append_event(
            &sid,
            SessionEvent {
                seq: 0,
                session_id: String::new(),
                timestamp: None,
                kind: "lifecycle".to_owned(),
                summary: "created".to_owned(),
                screenshot_path: String::new(),
                metadata_json: "{}".to_owned(),
            },
        )
        .await
        .expect("append");
    assert_eq!(ev.seq, 1);

    let rel = store
        .write_screenshot(&sid, 1, b"png-bytes", "png")
        .await
        .expect("shot");
    assert!(rel.ends_with("000001.png"));

    let paths = store.paths(&sid).await.expect("paths");
    assert!(paths.events_jsonl.is_file());
    assert_eq!(paths.screenshots.len(), 1);

    let line = tokio::fs::read_to_string(&paths.events_jsonl)
        .await
        .expect("read jsonl");
    assert!(line.contains("\"kind\":\"lifecycle\""));
}
