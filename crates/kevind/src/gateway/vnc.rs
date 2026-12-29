use super::*;

pub(super) async fn handle_live_view_ws(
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

    ws.protocols(["binary"]).on_upgrade(move |socket| {
        bridge_vnc_ws(socket, route.vsock_socket, token.interactive, token.cancel)
    })
}

pub(super) async fn bridge_vnc_ws(
    socket: WebSocket,
    vsock_socket: PathBuf,
    interactive: bool,
    token_cancel: CancellationToken,
) {
    let rpc = VsockRpcClient::new(vsock_socket);
    let Ok(vsock_stream) = rpc.connect_vnc().await else {
        debug!("failed to open guest VNC vsock bridge");
        return;
    };
    let (mut vnc_read, mut vnc_write) = tokio::io::split(vsock_stream);
    let (mut ws_tx, mut ws_rx) = socket.split();

    let mut to_ws = tokio::spawn(async move {
        let mut buf = vec![0_u8; 32 * 1024];
        loop {
            match vnc_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(WsMessage::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let mut from_ws = tokio::spawn(async move {
        let mut filter = RfbClientFilter::new(interactive);
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                WsMessage::Binary(data) => match filter.filter(&data) {
                    Ok(sanitized) => {
                        if !sanitized.is_empty() && vnc_write.write_all(&sanitized).await.is_err() {
                            break;
                        }
                    }
                    Err(reason) => {
                        debug!(reason, "closing live-view WS due to RFB filter violation");
                        break;
                    }
                },
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = &mut to_ws => {},
        _ = &mut from_ws => {},
        () = token_cancel.cancelled() => {},
    }
    to_ws.abort();
    from_ws.abort();
}
