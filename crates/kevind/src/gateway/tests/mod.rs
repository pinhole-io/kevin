use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

mod view_tests;

struct PrefixedUnixStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: tokio::net::UnixStream,
}

impl AsyncRead for PrefixedUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let rem = &self.prefix.get_ref()[pos..];
        if !rem.is_empty() {
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.prefix.set_position((pos + n) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn http_get_raw(addr: SocketAddr, path: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.expect("read resp");
    let split_at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split_at]);
    let body = raw[split_at + 4..].to_vec();
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("parse status");
    let headers = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (code, headers, body)
}

#[test]
fn rfb_filter_blocks_pointer_key_and_cut_text_and_allows_framebuffer_requests() {
    let mut filter = RfbClientFilter::new_post_handshake(false);
    assert!(
        filter
            .filter(&[4, 1, 0, 0, 0, 0, 0, 65])
            .expect("key")
            .is_empty()
    );
    assert!(
        filter
            .filter(&[5, 1, 0, 100, 0, 200])
            .expect("ptr")
            .is_empty()
    );
    assert!(
        filter
            .filter(&[6, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c'])
            .expect("cut")
            .is_empty()
    );
    let fbu = [3_u8, 1, 0, 0, 0, 0, 5, 0, 3, 32];
    assert_eq!(filter.filter(&fbu).expect("fbu"), fbu);
}

#[tokio::test]
async fn view_token_validation_is_session_scoped_and_revocable() {
    let store = ViewTokenStore::default();
    let s1 = SessionId::generate();
    let s2 = SessionId::generate();

    let issued = store
        .issue(s1.clone(), false, Duration::from_secs(60))
        .await
        .expect("issue");
    assert!(
        store
            .validate(s1.as_str(), &issued.raw_secret)
            .await
            .is_some()
    );
    assert!(
        store
            .validate(s2.as_str(), &issued.raw_secret)
            .await
            .is_none()
    );
    assert!(store.validate(s1.as_str(), "wrong-secret").await.is_none());

    assert!(store.revoke(&issued.token_id).await);
    assert!(
        store
            .validate(s1.as_str(), &issued.raw_secret)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn cdp_version_trailing_slash_and_ws_bridge_against_mock_guest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vsock_path = tmp.path().join("vsock.sock");
    let listener = tokio::net::UnixListener::bind(&vsock_path).expect("bind vsock");

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut line = Vec::new();
                let mut ch = [0_u8; 1];
                while line.len() < 64 {
                    if stream.read_exact(&mut ch).await.is_err() {
                        return;
                    }
                    line.push(ch[0]);
                    if ch[0] == b'\n' {
                        break;
                    }
                }
                assert_eq!(line, b"CONNECT 5001\n");
                if stream.write_all(b"OK 5001\n").await.is_err() {
                    return;
                }

                let mut req_buf = Vec::new();
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if stream.read_exact(&mut ch).await.is_err() {
                        return;
                    }
                    req_buf.push(ch[0]);
                }
                let head = String::from_utf8_lossy(&req_buf);
                if head.starts_with("GET /json/version ") {
                    assert!(
                        head.to_ascii_lowercase()
                            .contains("host: 127.0.0.1:9222\r\n")
                    );
                    let body = r#"{"Browser":"HeadlessChrome/130.0","Protocol-Version":"1.3","User-Agent":"GuestChromiumTest","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/guest-uuid-42"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if head.starts_with("GET /devtools/browser/guest-uuid-42 ") {
                    let lower = head.to_ascii_lowercase();
                    assert!(
                        lower.contains("host: 127.0.0.1:9222\r\n"),
                        "guest CDP requires Host: 127.0.0.1:9222, got {head}"
                    );
                    assert!(
                        !lower.contains("\r\norigin:"),
                        "guest CDP rejects unexpected Origin header, got {head}"
                    );
                    let combined = PrefixedUnixStream {
                        prefix: std::io::Cursor::new(req_buf),
                        inner: stream,
                    };
                    let ws_cfg = WebSocketConfig::default()
                        .max_message_size(Some(MAX_CDP_WS_BYTES))
                        .max_frame_size(Some(MAX_CDP_WS_BYTES));
                    let Ok(mut ws) =
                        tokio_tungstenite::accept_async_with_config(combined, Some(ws_cfg)).await
                    else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        match msg {
                            TungMessage::Text(t) => {
                                if ws.send(TungMessage::Text(t)).await.is_err() {
                                    break;
                                }
                            }
                            TungMessage::Binary(b) => {
                                if ws.send(TungMessage::Binary(b)).await.is_err() {
                                    break;
                                }
                            }
                            TungMessage::Close(_) => break,
                            _ => {}
                        }
                    }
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
    let issued = tokens
        .issue(sid.clone(), false, Duration::from_secs(60))
        .await
        .expect("issue");
    let token = &issued.raw_secret;

    let (missing_code, _, _) = http_get_raw(
        state.bind_addr,
        &format!("/cdp/{}/json/version", sid.as_str()),
    )
    .await;
    assert_eq!(missing_code, 401);

    let (code_no_slash, _, body_a) = http_get_raw(
        state.bind_addr,
        &format!("/cdp/{}/json/version?token={token}", sid.as_str()),
    )
    .await;
    let (code_slash, _, body_b) = http_get_raw(
        state.bind_addr,
        &format!("/cdp/{}/json/version/?token={token}", sid.as_str()),
    )
    .await;

    assert_eq!(code_no_slash, 200);
    assert_eq!(
        code_slash, 200,
        "trailing slash /json/version/ must be registered"
    );
    let json_a: serde_json::Value = serde_json::from_slice(&body_a).expect("json a");
    let json_b: serde_json::Value = serde_json::from_slice(&body_b).expect("json b");
    assert_eq!(json_a["User-Agent"], "GuestChromiumTest");
    assert_eq!(
        json_a["webSocketDebuggerUrl"],
        state.cdp_ws_url(&sid, token)
    );
    assert_eq!(
        json_b["webSocketDebuggerUrl"],
        state.cdp_ws_url(&sid, token)
    );

    let (mut cdp_ws, _) = tokio_tungstenite::connect_async(state.cdp_ws_url(&sid, token))
        .await
        .expect("connect cdp ws");
    let cmd = r#"{"id":1,"method":"Browser.getVersion"}"#;
    cdp_ws
        .send(TungMessage::Text(cmd.into()))
        .await
        .expect("send cdp text");
    let reply = tokio::time::timeout(Duration::from_secs(2), cdp_ws.next())
        .await
        .expect("cdp ws reply timeout")
        .expect("cdp ws stream")
        .expect("cdp ws frame");
    assert_eq!(reply.into_text().expect("text").as_str(), cmd);

    let large = "x".repeat(128 * 1024);
    cdp_ws
        .send(TungMessage::Text(large.clone().into()))
        .await
        .expect("send large cdp text");
    let large_reply = tokio::time::timeout(Duration::from_secs(2), cdp_ws.next())
        .await
        .expect("large cdp reply timeout")
        .expect("large cdp stream")
        .expect("large cdp frame");
    assert_eq!(
        large_reply.into_text().expect("large text").len(),
        large.len()
    );

    let _ = cdp_ws.close(None).await;
    cancel.cancel();
}

#[tokio::test]
async fn cdp_version_returns_without_waiting_for_eof_on_keep_alive() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vsock_path = tmp.path().join("vsock-keepalive.sock");
    let listener = tokio::net::UnixListener::bind(&vsock_path).expect("bind vsock");

    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut line = [0_u8; 13];
        if stream.read_exact(&mut line).await.is_err() {
            return;
        }
        assert_eq!(&line, b"CONNECT 5001\n");
        let _ = stream.write_all(b"OK 5001\n").await;
        let mut req_buf = [0_u8; 1024];
        let _ = stream.read(&mut req_buf).await;
        let body = r#"{"Browser":"Chrome/136.0","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/keepalive-id"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        // Hold the connection open like Chromium's DevTools HTTP/1.1 server.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let version =
        tokio::time::timeout(Duration::from_secs(2), fetch_guest_cdp_version(&vsock_path))
            .await
            .expect("must not wait for EOF on Content-Length response")
            .expect("parsed version JSON");
    assert_eq!(
        version["webSocketDebuggerUrl"],
        "ws://127.0.0.1:9222/devtools/browser/keepalive-id"
    );
}
