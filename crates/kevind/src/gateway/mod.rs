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

mod cdp;
mod vnc;

#[cfg(test)]
use cdp::fetch_guest_cdp_version;
use cdp::{gateway_bind_allowed, handle_cdp_version, handle_cdp_ws, retain_unexpired};
use vnc::handle_live_view_ws;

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

#[cfg(test)]
mod tests;
