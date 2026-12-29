use super::*;

pub(super) async fn fetch_guest_cdp_version(
    vsock_socket: &FsPath,
) -> Result<serde_json::Value, String> {
    let rpc = VsockRpcClient::new(vsock_socket);
    let mut stream = tokio::time::timeout(Duration::from_secs(5), rpc.connect_cdp())
        .await
        .map_err(|_| "guest CDP connect timed out".to_owned())?
        .map_err(|e| format!("guest CDP connect failed: {e}"))?;

    tokio::time::timeout(
        Duration::from_secs(5),
        stream.write_all(
            b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nConnection: close\r\n\r\n",
        ),
    )
    .await
    .map_err(|_| "guest CDP version request write timed out".to_owned())?
    .map_err(|e| format!("guest CDP version write failed: {e}"))?;

    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 4096];
    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if raw.len() + n > MAX_CDP_HTTP_VERSION_BYTES {
                        break Err("guest /json/version exceeded 256 KiB".to_owned());
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if http_response_complete(&raw)? {
                        break Ok(());
                    }
                }
                Err(e) => break Err(format!("guest /json/version read failed: {e}")),
            }
        }
    })
    .await
    .map_err(|_| "guest /json/version read timed out".to_owned())?;
    read_res?;

    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from guest /json/version".to_owned());
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status_ok = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .is_some_and(|code| code == "200");
    if !status_ok {
        return Err(format!(
            "guest /json/version returned non-200 status: {}",
            head.lines().next().unwrap_or_default()
        ));
    }

    let is_chunked = is_chunked_encoding(&head);
    let raw_body = &raw[header_end + 4..];
    let decoded_body = if is_chunked {
        decode_http_chunked(raw_body)?
    } else if let Some(content_len) = parse_content_length(&head)? {
        if raw_body.len() < content_len {
            return Err("truncated HTTP body from guest /json/version".to_owned());
        }
        raw_body[..content_len].to_vec()
    } else {
        raw_body.to_vec()
    };

    serde_json::from_slice(&decoded_body)
        .map_err(|e| format!("invalid JSON from guest /json/version: {e}"))
}

pub(super) fn is_chunked_encoding(head: &str) -> bool {
    head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

pub(super) fn parse_content_length(head: &str) -> Result<Option<usize>, String> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let len = v
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header from guest /json/version".to_owned())?;
            return Ok(Some(len));
        }
    }
    Ok(None)
}

pub(super) fn http_response_complete(raw: &[u8]) -> Result<bool, String> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(false);
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let body = &raw[header_end + 4..];
    if is_chunked_encoding(&head) {
        return Ok(decode_http_chunked(body).is_ok());
    }
    if let Some(content_len) = parse_content_length(&head)? {
        return Ok(body.len() >= content_len);
    }
    Ok(false)
}

pub(super) fn decode_http_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked header".to_owned());
        };
        let size_hex = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunked size".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid hex chunk length".to_owned())?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("truncated chunked body".to_owned());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

pub(super) async fn handle_cdp_version(
    Path(session_id): Path<String>,
    Query(query): Query<OptionalTokenQuery>,
    State(state): State<GatewayState>,
) -> Response {
    let Some(raw_token) = query.token.as_deref() else {
        return (StatusCode::UNAUTHORIZED, "missing view token").into_response();
    };
    if state
        .tokens
        .validate(&session_id, raw_token)
        .await
        .is_none()
    {
        return (StatusCode::UNAUTHORIZED, "invalid or expired view token").into_response();
    }
    let route = state.routes.lock().await.get(&session_id).cloned();
    let Some(route) = route else {
        return (StatusCode::NOT_FOUND, "session not found").into_response();
    };
    let Ok(sid) = SessionId::parse(&session_id) else {
        return (StatusCode::BAD_REQUEST, "invalid session_id").into_response();
    };
    let mut version_json = match fetch_guest_cdp_version(&route.vsock_socket).await {
        Ok(v) => v,
        Err(err) => {
            warn!(session_id, error = %err, "failed to fetch guest /json/version");
            return (StatusCode::BAD_GATEWAY, err).into_response();
        }
    };
    if let Some(obj) = version_json.as_object_mut() {
        obj.insert(
            "webSocketDebuggerUrl".to_owned(),
            serde_json::Value::String(state.cdp_ws_url(&sid, raw_token)),
        );
    }
    (StatusCode::OK, axum::Json(version_json)).into_response()
}

pub(super) async fn handle_cdp_ws(
    Path(session_id): Path<String>,
    Query(query): Query<OptionalTokenQuery>,
    State(state): State<GatewayState>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(raw_token) = query.token.as_deref() else {
        return (StatusCode::UNAUTHORIZED, "missing view token").into_response();
    };
    let Some(token) = state.tokens.validate(&session_id, raw_token).await else {
        return (StatusCode::UNAUTHORIZED, "invalid or expired view token").into_response();
    };
    let route = state.routes.lock().await.get(&session_id).cloned();
    let Some(route) = route else {
        return (StatusCode::NOT_FOUND, "session not found").into_response();
    };
    let token_cancel = token.cancel.clone();
    ws.max_message_size(MAX_CDP_WS_BYTES)
        .max_frame_size(MAX_CDP_WS_BYTES)
        .on_upgrade(move |socket| bridge_cdp_ws(socket, route.vsock_socket, token_cancel))
}

pub(super) async fn bridge_cdp_ws(
    socket: WebSocket,
    vsock_socket: PathBuf,
    token_cancel: CancellationToken,
) {
    // 1. Discover guest `/devtools/browser/<uuid>` path via vsock connection 1.
    let version = match fetch_guest_cdp_version(&vsock_socket).await {
        Ok(v) => v,
        Err(err) => {
            warn!(error = %err, "CDP WS bridge could not discover guest /json/version");
            return;
        }
    };
    let guest_path = version
        .get("webSocketDebuggerUrl")
        .and_then(serde_json::Value::as_str)
        .and_then(|u| url::Url::parse(u).ok())
        .map(|u| u.path().to_owned())
        .filter(|p| p.starts_with('/'))
        .unwrap_or_else(|| "/devtools/browser".to_owned());

    // 2. Open vsock connection 2 and perform RFC 6455 upgrade against guest Chromium.
    let rpc = VsockRpcClient::new(vsock_socket);
    let vsock_stream = match rpc.connect_cdp().await {
        Ok(stream) => stream,
        Err(err) => {
            warn!(error = %err, "failed to open guest CDP vsock stream for WebSocket upgrade");
            return;
        }
    };

    let target_uri = format!("ws://127.0.0.1:9222{guest_path}");
    let Ok(mut req) = target_uri.into_client_request() else {
        warn!("invalid guest CDP WebSocket URI");
        return;
    };
    req.headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:9222"));
    req.headers_mut().remove(header::ORIGIN);

    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_CDP_WS_BYTES))
        .max_frame_size(Some(MAX_CDP_WS_BYTES));

    let (guest_ws, _) =
        match tokio_tungstenite::client_async_with_config(req, vsock_stream, Some(ws_cfg)).await {
            Ok(ws) => ws,
            Err(err) => {
                warn!(error = %err, "guest Chromium rejected CDP WebSocket upgrade");
                return;
            }
        };

    let (mut guest_tx, mut guest_rx) = guest_ws.split();
    let (mut host_tx, mut host_rx) = socket.split();

    let mut to_host = tokio::spawn(async move {
        while let Some(Ok(msg)) = guest_rx.next().await {
            let out = match msg {
                TungMessage::Text(t) => WsMessage::Text(t.as_str().to_owned().into()),
                TungMessage::Binary(b) => WsMessage::Binary(b),
                TungMessage::Ping(p) => WsMessage::Ping(p),
                TungMessage::Pong(p) => WsMessage::Pong(p),
                TungMessage::Close(_) => {
                    let _ = host_tx.send(WsMessage::Close(None)).await;
                    break;
                }
                TungMessage::Frame(_) => continue,
            };
            if host_tx.send(out).await.is_err() {
                break;
            }
        }
    });

    let mut to_guest = tokio::spawn(async move {
        while let Some(Ok(msg)) = host_rx.next().await {
            let out = match msg {
                WsMessage::Text(t) => TungMessage::Text(t.as_str().to_owned().into()),
                WsMessage::Binary(b) => TungMessage::Binary(b),
                WsMessage::Ping(p) => TungMessage::Ping(p),
                WsMessage::Pong(p) => TungMessage::Pong(p),
                WsMessage::Close(_) => {
                    let _ = guest_tx.send(TungMessage::Close(None)).await;
                    break;
                }
            };
            if guest_tx.send(out).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = &mut to_host => {},
        _ = &mut to_guest => {},
        () = token_cancel.cancelled() => {},
    }
    to_host.abort();
    to_guest.abort();
}

/// Drops expired tokens and cancels any socket still bound to them.
pub(super) fn retain_unexpired(tokens: &mut HashMap<String, StoredViewToken>) {
    let now = Instant::now();
    tokens.retain(|_, tok| {
        if tok.expires_at <= now {
            tok.cancel.cancel();
            false
        } else {
            true
        }
    });
}

/// The gateway is a TCP listener. Only loopback addresses are allowed.
pub(super) fn gateway_bind_allowed(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    }
}
