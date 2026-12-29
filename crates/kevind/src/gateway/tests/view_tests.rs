use super::*;

#[tokio::test]
async fn rfb_view_only_blocks_coalesced_split_and_qemu_key_injection_over_ws() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vsock_path = tmp.path().join("vsock.sock");
    let listener = tokio::net::UnixListener::bind(&vsock_path).expect("bind vsock");
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let captured_tx = Arc::new(Mutex::new(Some(captured_tx)));

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let captured_tx = Arc::clone(&captured_tx);
            tokio::spawn(async move {
                let mut line = [0_u8; 13];
                if stream.read_exact(&mut line).await.is_err() {
                    return;
                }
                assert_eq!(&line, b"CONNECT 5002\n");
                if stream.write_all(b"OK 5002\n").await.is_err() {
                    return;
                }
                let _ = stream.write_all(b"RFB 003.008\n").await;
                let mut client_ver = [0_u8; 12];
                if stream.read_exact(&mut client_ver).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[1, 1]).await;
                let mut sec_choice = [0_u8; 1];
                if stream.read_exact(&mut sec_choice).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0, 0, 0, 0]).await;
                let mut client_init = [0_u8; 1];
                if stream.read_exact(&mut client_init).await.is_err() {
                    return;
                }
                let mut server_init = vec![0_u8; 24];
                server_init[0..2].copy_from_slice(&640_u16.to_be_bytes());
                server_init[2..4].copy_from_slice(&480_u16.to_be_bytes());
                server_init[4] = 32;
                server_init[5] = 24;
                server_init[7] = 1;
                server_init[20..24].copy_from_slice(&4_u32.to_be_bytes());
                server_init.extend_from_slice(b"test");
                let _ = stream.write_all(&server_init).await;

                let mut post_handshake = Vec::new();
                let _ = stream.read_to_end(&mut post_handshake).await;
                if let Some(tx) = captured_tx.lock().await.take() {
                    let _ = tx.send(post_handshake);
                }
            });
        }
    });

    let tokens = ViewTokenStore::default();
    let cancel = CancellationToken::new();
    let state = start_gateway(
        "127.0.0.1:0".parse().expect("addr"),
        tokens.clone(),
        Arc::new(MetricsRegistry::default()),
        cancel.clone(),
    )
    .await
    .expect("gateway");
    let sid = SessionId::generate();
    state.register_session(&sid, vsock_path).await;

    let tok = tokens
        .issue(sid.clone(), false, Duration::from_secs(60))
        .await
        .expect("issue");
    let ws_url = state.live_view_ws_url(&sid, &tok.raw_secret);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    let _ = ws.next().await;
    ws.send(TungMessage::Binary(b"RFB 003.008\n".to_vec().into()))
        .await
        .expect("send ver");
    let _ = ws.next().await;
    ws.send(TungMessage::Binary(vec![1_u8].into()))
        .await
        .expect("send sec");
    let _ = ws.next().await;
    ws.send(TungMessage::Binary(vec![1_u8].into()))
        .await
        .expect("send client init");
    let _ = ws.next().await;

    let mut set_enc = vec![2_u8, 0, 0, 3];
    set_enc.extend_from_slice(&0_i32.to_be_bytes());
    set_enc.extend_from_slice(&(-258_i32).to_be_bytes());
    set_enc.extend_from_slice(&1_i32.to_be_bytes());
    ws.send(TungMessage::Binary(set_enc.into()))
        .await
        .expect("send encodings");

    let fbu1 = [3_u8, 0, 0, 0, 0, 0, 2, 128, 1, 224];
    let key_ev = [4_u8, 1, 0, 0, 0, 0, 0, 65];
    let ptr_ev = [5_u8, 1, 0, 10, 0, 20];
    let fbu2 = [3_u8, 1, 0, 0, 0, 0, 2, 128, 1, 224];
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&fbu1);
    coalesced.extend_from_slice(&key_ev);
    coalesced.extend_from_slice(&ptr_ev);
    coalesced.extend_from_slice(&fbu2);
    ws.send(TungMessage::Binary(coalesced.into()))
        .await
        .expect("send coalesced");

    let split_a = vec![6_u8, 0, 0, 0, 0, 0, 0, 5, b'p', b'w'];
    let mut split_b = vec![b'n', b'e', b'd'];
    split_b.extend_from_slice(&[255_u8, 0, 0, 1, 0, 0, 0, 65, 0, 0, 0, 30]);
    split_b.extend_from_slice(&fbu2);
    ws.send(TungMessage::Binary(split_a.into()))
        .await
        .expect("send split a");
    ws.send(TungMessage::Binary(split_b.into()))
        .await
        .expect("send split b");

    ws.close(None).await.expect("close ws");
    let received = tokio::time::timeout(Duration::from_secs(2), captured_rx)
        .await
        .expect("timeout waiting for guest vnc close")
        .expect("captured bytes");
    cancel.cancel();

    let mut expected = vec![2_u8, 0, 0, 2];
    expected.extend_from_slice(&0_i32.to_be_bytes());
    expected.extend_from_slice(&1_i32.to_be_bytes());
    expected.extend_from_slice(&fbu1);
    expected.extend_from_slice(&fbu2);
    expected.extend_from_slice(&fbu2);
    assert_eq!(
        received, expected,
        "view-only RFB filter must strip -258 encoding and drop coalesced/split input messages"
    );
}

#[tokio::test]
async fn view_endpoint_enforces_token_sets_security_headers_and_preserves_token_for_ws() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vsock_path = tmp.path().join("vsock.sock");
    let tokens = ViewTokenStore::default();
    let cancel = CancellationToken::new();
    let state = start_gateway(
        "127.0.0.1:0".parse().expect("addr"),
        tokens.clone(),
        Arc::new(MetricsRegistry::default()),
        cancel.clone(),
    )
    .await
    .expect("gateway");
    let sid = SessionId::generate();
    state.register_session(&sid, vsock_path).await;

    let (missing_code, _, _) =
        http_get_raw(state.bind_addr, &format!("/view/{}", sid.as_str())).await;
    assert_eq!(missing_code, 401);

    let (wrong_code, _, _) = http_get_raw(
        state.bind_addr,
        &format!("/view/{}?token=bad-token", sid.as_str()),
    )
    .await;
    assert_eq!(wrong_code, 401);

    let issued = tokens
        .issue(sid.clone(), false, Duration::from_secs(60))
        .await
        .expect("issue");
    let (ok_code, headers, html_bytes) = http_get_raw(
        state.bind_addr,
        &format!("/view/{}?token={}", sid.as_str(), issued.raw_secret),
    )
    .await;
    assert_eq!(ok_code, 200);
    let hdr_map: HashMap<String, String> = headers.into_iter().collect();
    assert_eq!(
        hdr_map.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(
        hdr_map.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    let csp = hdr_map.get("content-security-policy").expect("csp header");
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'self'"));
    let html = String::from_utf8_lossy(&html_bytes);
    assert!(html.contains("View-Only"));
    assert!(html.contains("/view-assets/viewer.js"));
    assert!(!html.contains(&issued.raw_secret));

    let (js_code, _, js_bytes) = http_get_raw(state.bind_addr, "/view-assets/viewer.js").await;
    assert_eq!(js_code, 200);
    let js = String::from_utf8_lossy(&js_bytes);
    assert!(js.contains("history.replaceState"));

    // Token must remain valid for the browser's subsequent WebSocket handshake!
    assert!(
        tokens
            .validate(sid.as_str(), &issued.raw_secret)
            .await
            .is_some()
    );
    cancel.cancel();
}

#[test]
fn gateway_bind_allows_only_localhost() {
    assert!(gateway_bind_allowed("127.0.0.1:9".parse().expect("addr")));
    assert!(gateway_bind_allowed("[::1]:9".parse().expect("addr")));
    assert!(!gateway_bind_allowed("0.0.0.0:9".parse().expect("addr")));
    assert!(!gateway_bind_allowed("127.0.0.2:9".parse().expect("addr")));
    assert!(!gateway_bind_allowed("[::]:9".parse().expect("addr")));
}

#[tokio::test]
async fn gateway_refuses_non_loopback_and_requires_token_for_metrics() {
    let started = start_gateway(
        "0.0.0.0:0".parse().expect("addr"),
        ViewTokenStore::default(),
        Arc::new(MetricsRegistry::default()),
        CancellationToken::new(),
    )
    .await;
    let Err(err) = started else {
        panic!("non-loopback bind must fail");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    let tokens = ViewTokenStore::default();
    let cancel = CancellationToken::new();
    let state = start_gateway(
        "127.0.0.1:0".parse().expect("addr"),
        tokens.clone(),
        Arc::new(MetricsRegistry::default()),
        cancel.clone(),
    )
    .await
    .expect("gateway");

    let (missing_code, _, _) = http_get_raw(state.bind_addr, "/metrics").await;
    assert_eq!(missing_code, 401);
    let (bad_code, _, _) = http_get_raw(state.bind_addr, "/metrics?token=nope").await;
    assert_eq!(bad_code, 401);

    let sid = SessionId::generate();
    let issued = tokens
        .issue(sid, false, Duration::from_secs(60))
        .await
        .expect("issue");
    let (ok_code, _, body) = http_get_raw(
        state.bind_addr,
        &format!("/metrics?token={}", issued.raw_secret),
    )
    .await;
    assert_eq!(ok_code, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("kevin_sessions_active"));
    cancel.cancel();
}
