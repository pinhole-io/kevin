//! Host localhost HTTP/WebSocket gateways for Chromium CDP (`BR-1`, `BR-2`),
//! token-scoped noVNC live view with server-enforced view-only RFB filtering (`LV-1..LV-3`),
//! and Prometheus `/metrics` (`OB-4`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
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
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::observability::MetricsRegistry;
use crate::vsock_client::VsockRpcClient;

/// Maximum allowed lifetime of a live-view token (15 minutes).
pub const MAX_VIEW_TOKEN_TTL: Duration = Duration::from_secs(900);

/// RFB client-to-server message type for keyboard events (RFC 6143 §7.5.4).
const RFB_KEY_EVENT: u8 = 4;
/// RFB client-to-server message type for mouse pointer events (RFC 6143 §7.5.5).
const RFB_POINTER_EVENT: u8 = 5;
/// RFB client-to-server message type for client clipboard injection (RFC 6143 §7.5.6).
const RFB_CLIENT_CUT_TEXT: u8 = 6;

/// Returns `true` if a client-to-server RFB binary frame carries interactive input
/// (`KeyEvent`, `PointerEvent`, or `ClientCutText`) that must be blocked for view-only tokens.
#[must_use]
pub fn is_rfb_input_message(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(RFB_KEY_EVENT | RFB_POINTER_EVENT | RFB_CLIENT_CUT_TEXT)
    )
}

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
}

/// Issued live-view token returned once at creation time.
#[derive(Debug, Clone)]
pub struct IssuedViewToken {
    /// Public audit token ID.
    pub token_id: String,
    /// Raw 256-bit hex secret embedded once in the returned WebSocket URL.
    pub raw_secret: String,
    /// Whether interactive takeover is granted.
    pub interactive: bool,
    /// Token lifetime.
    pub ttl: Duration,
}

/// Thread-safe live-view token registry with constant-time validation.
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
        let now = Instant::now();
        let candidate: [u8; 32] = Sha256::digest(raw_secret.as_bytes()).into();
        let mut tokens = self.tokens.lock().await;
        tokens.retain(|_, tok| tok.expires_at > now);

        for tok in tokens.values() {
            if tok.session_id.as_str() == session_id
                && bool::from(tok.secret_digest.ct_eq(&candidate))
            {
                return Some(tok.clone());
            }
        }
        None
    }

    /// Revokes one token by ID.
    pub async fn revoke(&self, token_id: &str) -> bool {
        self.tokens.lock().await.remove(token_id).is_some()
    }

    /// Revokes all tokens issued for `session_id`.
    pub async fn revoke_session(&self, session_id: &str) {
        self.tokens
            .lock()
            .await
            .retain(|_, tok| tok.session_id.as_str() != session_id);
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
    /// Bound `127.0.0.1:<port>` address advertised in CDP and noVNC URLs.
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
    #[must_use]
    pub fn cdp_ws_url(&self, session_id: &SessionId) -> String {
        format!(
            "ws://{}/cdp/{}/devtools/browser",
            self.bind_addr,
            session_id.as_str()
        )
    }

    /// Formats the host-reachable CDP HTTP base URL for `session_id`.
    #[must_use]
    pub fn cdp_http_url(&self, session_id: &SessionId) -> String {
        format!("http://{}/cdp/{}", self.bind_addr, session_id.as_str())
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
}

/// Starts the localhost HTTP/WS gateway serving `/live/{session_id}`, `/cdp/{session_id}/*`, and `/metrics`.
pub async fn start_gateway(
    addr: SocketAddr,
    tokens: ViewTokenStore,
    metrics: Arc<MetricsRegistry>,
    cancel: CancellationToken,
) -> Result<GatewayState, std::io::Error> {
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
        .route("/live/{session_id}", get(handle_live_view_ws))
        .route("/cdp/{session_id}/json/version", get(handle_cdp_version))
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
struct LiveQuery {
    token: String,
}

async fn handle_metrics(State(state): State<GatewayState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus().await,
    )
}

async fn handle_live_view_ws(
    Path(session_id): Path<String>,
    Query(query): Query<LiveQuery>,
    State(state): State<GatewayState>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = state.tokens.validate(&session_id, &query.token).await else {
        return (StatusCode::UNAUTHORIZED, "invalid or expired view token").into_response();
    };
    let route = state.routes.lock().await.get(&session_id).cloned();
    let Some(route) = route else {
        return (StatusCode::NOT_FOUND, "session not found").into_response();
    };

    ws.protocols(["binary"])
        .on_upgrade(move |socket| bridge_vnc_ws(socket, route.vsock_socket, token.interactive))
}

async fn bridge_vnc_ws(socket: WebSocket, vsock_socket: PathBuf, interactive: bool) {
    let rpc = VsockRpcClient::new(vsock_socket);
    let Ok(vsock_stream) = rpc.connect_vnc().await else {
        debug!("failed to open guest VNC vsock bridge");
        return;
    };
    let (mut vnc_read, mut vnc_write) = tokio::io::split(vsock_stream);
    let (mut ws_tx, mut ws_rx) = socket.split();

    let to_ws = tokio::spawn(async move {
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

    let from_ws = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let WsMessage::Binary(data) = msg {
                if !interactive && is_rfb_input_message(&data) {
                    // Server-side enforcement: drop interactive pointer/keyboard/clipboard frames on view-only tokens.
                    continue;
                }
                if vnc_write.write_all(&data).await.is_err() {
                    break;
                }
            } else if matches!(msg, WsMessage::Close(_)) {
                break;
            }
        }
    });

    tokio::select! {
        _ = to_ws => {},
        _ = from_ws => {},
    };
}

async fn handle_cdp_version(
    Path(session_id): Path<String>,
    State(state): State<GatewayState>,
) -> Response {
    let exists = state.routes.lock().await.contains_key(&session_id);
    if !exists {
        return (StatusCode::NOT_FOUND, "session not found").into_response();
    }
    let body = serde_json::json!({
        "Browser": "Chromium/Kevin",
        "Protocol-Version": "1.3",
        "webSocketDebuggerUrl": format!("ws://{}/cdp/{session_id}/devtools/browser", state.bind_addr),
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

async fn handle_cdp_ws(
    Path(session_id): Path<String>,
    State(state): State<GatewayState>,
    ws: WebSocketUpgrade,
) -> Response {
    let route = state.routes.lock().await.get(&session_id).cloned();
    let Some(route) = route else {
        return (StatusCode::NOT_FOUND, "session not found").into_response();
    };
    ws.on_upgrade(move |socket| bridge_cdp_ws(socket, route.vsock_socket))
}

async fn bridge_cdp_ws(socket: WebSocket, vsock_socket: PathBuf) {
    let rpc = VsockRpcClient::new(vsock_socket);
    let Ok(vsock_stream) = rpc.connect_cdp().await else {
        debug!("failed to open guest CDP vsock bridge");
        return;
    };
    let (mut cdp_read, mut cdp_write) = tokio::io::split(vsock_stream);
    let (mut ws_tx, mut ws_rx) = socket.split();

    let to_ws = tokio::spawn(async move {
        let mut buf = vec![0_u8; 32 * 1024];
        loop {
            match cdp_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if ws_tx.send(WsMessage::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let from_ws = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                WsMessage::Text(t) => {
                    if cdp_write.write_all(t.as_bytes()).await.is_err() {
                        break;
                    }
                }
                WsMessage::Binary(b) => {
                    if cdp_write.write_all(&b).await.is_err() {
                        break;
                    }
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = to_ws => {},
        _ = from_ws => {},
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfb_filter_blocks_pointer_key_and_cut_text_and_allows_framebuffer_requests() {
        assert!(is_rfb_input_message(&[4, 1, 0, 0, 0, 0, 0, 65])); // KeyEvent
        assert!(is_rfb_input_message(&[5, 1, 0, 100, 0, 200])); // PointerEvent
        assert!(is_rfb_input_message(&[6, 0, 0, 0, 0, 0, 0, 3])); // ClientCutText
        assert!(!is_rfb_input_message(&[3, 1, 0, 0, 0, 0, 5, 0, 3, 32])); // FramebufferUpdateRequest
        assert!(!is_rfb_input_message(&[]));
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
}
