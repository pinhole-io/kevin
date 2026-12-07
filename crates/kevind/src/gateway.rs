//! Host localhost HTTP/WebSocket gateways for Chromium CDP (`BR-1`, `BR-2`),
//! token-scoped live view with server-enforced stateful RFB filtering (`LV-1..LV-3`),
//! zero-npm `/view/{session_id}` HTML5 Canvas viewer, and Prometheus `/metrics` (`OB-4`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use kevin_proto::SessionId;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::observability::MetricsRegistry;
pub use crate::rfb::{RfbClientFilter, is_rfb_input_message};
use crate::viewer::{
    render_viewer_html_response, render_viewer_js_response, viewer_error_response,
};
use crate::vsock_client::VsockRpcClient;

/// Maximum allowed lifetime of a live-view token (15 minutes).
pub const MAX_VIEW_TOKEN_TTL: Duration = Duration::from_secs(900);

/// Maximum CDP WebSocket frame/message size (`64 MiB`) for full-page DOM snapshots and screenshots.
const MAX_CDP_WS_BYTES: usize = 64 * 1024 * 1024;

/// Maximum `/json/version` HTTP response size read from guest Chromium (`256 KiB`).
const MAX_CDP_HTTP_VERSION_BYTES: usize = 256 * 1024;

/// Stored metadata for one active live-view token (only the SHA-256 digest is stored).
#[derive(Debug, Clone)]
pub struct StoredViewToken {
    /// Public audit ID returned to callers for revocation.
    pub token_id: String,
    /// Bound session identifier.
    pub session_id: SessionId,
    /// SHA-256 digest of the raw 256-bit secret token.
    secret_digest: [u8; 32],
    /// Whether interactive mouse/keyboard input is allowed.
    pub interactive: bool,
    /// Absolute monotonic expiration instant.
    pub expires_at: Instant,
    /// Triggered immediately when this token or its session's interactive control is revoked.
    pub cancel: CancellationToken,
}

/// Issued live-view token returned once at creation time.
#[derive(Debug, Clone)]
pub struct IssuedViewToken {
    /// Public audit token ID.
    pub token_id: String,
    /// Raw 256-bit hex secret embedded once in the returned URLs.
    pub raw_secret: String,
    /// Whether interactive takeover is granted.
    pub interactive: bool,
    /// Token lifetime.
    pub ttl: Duration,
}

/// Thread-safe live-view token registry with constant-time validation and instant revocation.
#[derive(Default, Clone)]
pub struct ViewTokenStore {
    tokens: Arc<Mutex<HashMap<String, StoredViewToken>>>,
}

impl ViewTokenStore {
    /// Mints a new 256-bit random session-scoped live-view token.
    pub async fn issue(
        &self,
        session_id: SessionId,
        interactive: bool,
        ttl: Duration,
    ) -> Result<IssuedViewToken, String> {
        let clamped_ttl = ttl.clamp(Duration::from_secs(1), MAX_VIEW_TOKEN_TTL);
        let mut raw_bytes = [0_u8; 32];
        getrandom::fill(&mut raw_bytes).map_err(|e| e.to_string())?;
        let raw_secret = hex::encode(raw_bytes);
        let secret_digest: [u8; 32] = Sha256::digest(raw_secret.as_bytes()).into();
        let token_id = format!("vtok-{}", Uuid::now_v7().simple());

        let record = StoredViewToken {
            token_id: token_id.clone(),
            session_id,
            secret_digest,
            interactive,
            expires_at: Instant::now() + clamped_ttl,
            cancel: CancellationToken::new(),
        };
        self.tokens.lock().await.insert(token_id.clone(), record);
        Ok(IssuedViewToken {
            token_id,
            raw_secret,
            interactive,
            ttl: clamped_ttl,
        })
    }

    /// Validates `raw_secret` against active non-expired tokens for `session_id` in constant time.
    pub async fn validate(&self, session_id: &str, raw_secret: &str) -> Option<StoredViewToken> {
        let candidate: [u8; 32] = Sha256::digest(raw_secret.as_bytes()).into();
        let mut tokens = self.tokens.lock().await;
        retain_unexpired(&mut tokens);

        for tok in tokens.values() {
            if tok.session_id.as_str() == session_id
                && bool::from(tok.secret_digest.ct_eq(&candidate))
            {
                return Some(tok.clone());
            }
        }
        None
    }

    /// Returns true when `raw_secret` matches any active token.
    ///
    /// `/metrics` is host-wide. A live-view token or a CDP token is enough.
    pub async fn validate_any(&self, raw_secret: &str) -> bool {
        let candidate: [u8; 32] = Sha256::digest(raw_secret.as_bytes()).into();
        let mut tokens = self.tokens.lock().await;
        retain_unexpired(&mut tokens);
        tokens
            .values()
            .any(|tok| bool::from(tok.secret_digest.ct_eq(&candidate)))
    }

    /// Revokes one token by ID and cancels any active WebSocket using it.
    pub async fn revoke(&self, token_id: &str) -> bool {
        if let Some(removed) = self.tokens.lock().await.remove(token_id) {
            removed.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Revokes all tokens issued for `session_id` and cancels any active live-view WebSockets.
    pub async fn revoke_session(&self, session_id: &str) {
        let mut guard = self.tokens.lock().await;
        guard.retain(|_, tok| {
            if tok.session_id.as_str() == session_id {
                tok.cancel.cancel();
                false
            } else {
                true
            }
        });
    }
}

/// Active routing entry mapping a `SessionId` to its vsock Unix socket path.
#[derive(Debug, Clone)]
pub struct SessionRoute {
    /// Host path to Firecracker's `vsock.sock` inside the VM chroot.
    pub vsock_socket: PathBuf,
}

/// Shared state for the localhost HTTP/WebSocket gateway.
#[derive(Clone)]
pub struct GatewayState {
    /// Bound `127.0.0.1:<port>` address advertised in CDP and live-view URLs.
    pub bind_addr: SocketAddr,
    /// Session routes updated on create/reattach/terminate.
    pub routes: Arc<Mutex<HashMap<String, SessionRoute>>>,
    /// Live-view token validator.
    pub tokens: ViewTokenStore,
    /// Prometheus metrics registry.
    pub metrics: Arc<MetricsRegistry>,
}

impl GatewayState {
    /// Registers or updates the vsock route for `session_id`.
    pub async fn register_session(&self, session_id: &SessionId, vsock_socket: PathBuf) {
        self.routes.lock().await.insert(
            session_id.as_str().to_owned(),
            SessionRoute { vsock_socket },
        );
    }

    /// Removes the route and revokes any live-view tokens for `session_id`.
    pub async fn unregister_session(&self, session_id: &str) {
        self.routes.lock().await.remove(session_id);
        self.tokens.revoke_session(session_id).await;
    }

    /// Formats the host-reachable CDP WebSocket URL for `session_id`.
    ///
    /// `raw_secret` is a live-view token. The gateway rejects the socket without it.
    #[must_use]
    pub fn cdp_ws_url(&self, session_id: &SessionId, raw_secret: &str) -> String {
        format!(
            "ws://{}/cdp/{}/devtools/browser?token={raw_secret}",
            self.bind_addr,
            session_id.as_str()
        )
    }

    /// Formats the host-reachable CDP `/json/version` URL for `session_id`.
    ///
    /// `raw_secret` is a live-view token. The gateway rejects the request without it.
    #[must_use]
    pub fn cdp_http_url(&self, session_id: &SessionId, raw_secret: &str) -> String {
        format!(
            "http://{}/cdp/{}/json/version?token={raw_secret}",
            self.bind_addr,
            session_id.as_str()
        )
    }

    /// Formats the noVNC-compatible live-view WebSocket URL for an issued token.
    #[must_use]
    pub fn live_view_ws_url(&self, session_id: &SessionId, raw_secret: &str) -> String {
        format!(
            "ws://{}/live/{}?token={raw_secret}",
            self.bind_addr,
            session_id.as_str()
        )
    }

    /// Formats the self-contained HTML5 viewer URL for an issued token.
    #[must_use]
    pub fn live_view_url(&self, session_id: &SessionId, raw_secret: &str) -> String {
        format!(
            "http://{}/view/{}?token={raw_secret}",
            self.bind_addr,
            session_id.as_str()
        )
    }
}

/// Starts the localhost HTTP/WS gateway serving `/view/{session_id}`, `/live/{session_id}`,
/// `/cdp/{session_id}/*`, and `/metrics`.
pub async fn start_gateway(
    addr: SocketAddr,
    tokens: ViewTokenStore,
    metrics: Arc<MetricsRegistry>,
    cancel: CancellationToken,
) -> Result<GatewayState, std::io::Error> {
    if !gateway_bind_allowed(addr) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "gateway bind must be 127.0.0.1 or ::1",
        ));
    }
    let listener = TcpListener::bind(addr).await?;
    let bind_addr = listener.local_addr()?;
    let state = GatewayState {
        bind_addr,
        routes: Arc::new(Mutex::new(HashMap::new())),
        tokens,
        metrics,
    };

    let router = Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/view/{session_id}", get(handle_live_view_page))
        .route("/view-assets/viewer.js", get(handle_viewer_js))
        .route("/live/{session_id}", get(handle_live_view_ws))
        .route("/cdp/{session_id}/json/version", get(handle_cdp_version))
        .route("/cdp/{session_id}/json/version/", get(handle_cdp_version))
        .route("/cdp/{session_id}/devtools/browser", get(handle_cdp_ws))
        .with_state(state.clone());

    tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            cancel.cancelled().await;
        });
        if let Err(err) = server.await {
            warn!("gateway server exited with error: {err}");
        }
    });

    Ok(state)
}

#[derive(Deserialize)]
struct OptionalTokenQuery {
    token: Option<String>,
}

async fn handle_metrics(
    Query(query): Query<OptionalTokenQuery>,
    State(state): State<GatewayState>,
) -> Response {
    let Some(raw_token) = query.token.as_deref() else {
        return (StatusCode::UNAUTHORIZED, "missing view token").into_response();
    };
    if !state.tokens.validate_any(raw_token).await {
        return (StatusCode::UNAUTHORIZED, "invalid or expired view token").into_response();
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus().await,
    )
        .into_response()
}

async fn handle_live_view_page(
    Path(session_id): Path<String>,
    Query(query): Query<OptionalTokenQuery>,
    State(state): State<GatewayState>,
) -> Response {
    let Some(raw_token) = query.token.as_deref() else {
        return viewer_error_response(StatusCode::UNAUTHORIZED, "missing view token");
    };
    let Some(token) = state.tokens.validate(&session_id, raw_token).await else {
        return viewer_error_response(StatusCode::UNAUTHORIZED, "invalid or expired view token");
    };
    let exists = state.routes.lock().await.contains_key(&session_id);
    if !exists {
        return viewer_error_response(StatusCode::NOT_FOUND, "session not found");
    }
    render_viewer_html_response(&session_id, token.interactive)
}

async fn handle_viewer_js() -> Response {
    render_viewer_js_response()
}

async fn handle_live_view_ws(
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

async fn bridge_vnc_ws(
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

async fn fetch_guest_cdp_version(vsock_socket: &FsPath) -> Result<serde_json::Value, String> {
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

fn is_chunked_encoding(head: &str) -> bool {
    head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

fn parse_content_length(head: &str) -> Result<Option<usize>, String> {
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

fn http_response_complete(raw: &[u8]) -> Result<bool, String> {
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

fn decode_http_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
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

async fn handle_cdp_version(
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

async fn handle_cdp_ws(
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

async fn bridge_cdp_ws(socket: WebSocket, vsock_socket: PathBuf, token_cancel: CancellationToken) {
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
fn retain_unexpired(tokens: &mut HashMap<String, StoredViewToken>) {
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
fn gateway_bind_allowed(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip == Ipv6Addr::LOCALHOST,
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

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

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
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
                            tokio_tungstenite::accept_async_with_config(combined, Some(ws_cfg))
                                .await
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
}
