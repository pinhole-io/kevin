//! Async host-side Firecracker vsock client (`CONNECT <port>\n`) for RPC, CDP, and RFB.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kevin_proto::frame::{FrameError, decode_frame_len, decode_payload, encode_frame};
use kevin_proto::v1::{AgentRequest, AgentResponse, ReseedAndSyncRequest, agent_request};
use kevin_proto::{VSOCK_CDP_PORT, VSOCK_RPC_PORT, VSOCK_VNC_PORT};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_TIMEOUT: Duration = Duration::from_secs(60);

/// Error communicating with `kevin-agent` over Firecracker's vsock Unix socket.
#[derive(Debug, Error)]
pub enum VsockError {
    /// Framing or Protobuf decode error.
    #[error("vsock framing error: {0}")]
    Frame(#[from] FrameError),
    /// Guest or Firecracker rejected the `CONNECT <port>` handshake.
    #[error("vsock handshake rejected: {0}")]
    Handshake(String),
    /// Guest agent returned an application-level error string.
    #[error("guest agent error: {0}")]
    Guest(String),
    /// Underlying Unix socket I/O error.
    #[error("vsock I/O error: {0}")]
    Io(#[from] io::Error),
    /// Timed out waiting for guest agent response.
    #[error("vsock RPC timed out")]
    TimedOut,
}

/// Opens a Firecracker host-to-guest vsock stream on `guest_port` via `CONNECT <port>\n`.
pub async fn connect_vsock(socket_path: &Path, guest_port: u32) -> Result<UnixStream, VsockError> {
    timeout(HANDSHAKE_TIMEOUT, async move {
        let mut stream = UnixStream::connect(socket_path).await?;
        stream
            .write_all(format!("CONNECT {guest_port}\n").as_bytes())
            .await?;
        let mut resp = Vec::with_capacity(32);
        let mut byte = [0_u8; 1];
        while resp.len() < 128 {
            stream.read_exact(&mut byte).await?;
            resp.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        let line = String::from_utf8_lossy(&resp);
        if !line.starts_with("OK") {
            return Err(VsockError::Handshake(line.trim().to_owned()));
        }
        Ok(stream)
    })
    .await
    .map_err(|_| VsockError::TimedOut)?
}

/// Host client for sending framed Protobuf RPCs to `kevin-agent` over vsock port `5000`.
#[derive(Debug, Clone)]
pub struct VsockRpcClient {
    socket_path: Arc<Path>,
    next_id: Arc<AtomicU64>,
}

impl VsockRpcClient {
    /// Creates an RPC client bound to one VM's `vsock.sock`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        let pb: PathBuf = socket_path.into();
        Self {
            socket_path: Arc::from(pb),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Sends one [`agent_request::Payload`] and returns the guest's [`AgentResponse`].
    pub async fn call(&self, payload: agent_request::Payload) -> Result<AgentResponse, VsockError> {
        self.call_with_timeout(payload, RPC_TIMEOUT).await
    }

    /// Like [`Self::call`], but with an explicit host-side deadline.
    ///
    /// Long guest waits (`WaitForSettle`, `WaitForWindowTitle`, `WaitForBrowserReady`) must
    /// pass `guest_timeout + slack` so the host does not abort before the agent returns.
    pub async fn call_with_timeout(
        &self,
        payload: agent_request::Payload,
        rpc_timeout: Duration,
    ) -> Result<AgentResponse, VsockError> {
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = AgentRequest {
            request_id,
            payload: Some(payload),
        };
        let encoded = encode_frame(&req)?;

        timeout(rpc_timeout, async {
            let mut stream = connect_vsock(&self.socket_path, VSOCK_RPC_PORT).await?;
            stream.write_all(&encoded).await?;
            stream.flush().await?;

            let mut hdr = [0_u8; 4];
            stream.read_exact(&mut hdr).await?;
            let len = decode_frame_len(hdr)?;
            let mut body = vec![0_u8; len];
            stream.read_exact(&mut body).await?;
            let resp: AgentResponse = decode_payload(&body)?;
            if !resp.error.is_empty() {
                return Err(VsockError::Guest(resp.error));
            }
            Ok(resp)
        })
        .await
        .map_err(|_| VsockError::TimedOut)?
    }

    /// Round-trip a guest `Ping` (proves the agent RPC loop is alive).
    pub async fn ping(&self) -> Result<kevin_proto::v1::PongResponse, VsockError> {
        let resp = self
            .call(agent_request::Payload::Ping(
                kevin_proto::v1::PingRequest {},
            ))
            .await?;
        match resp.payload {
            Some(kevin_proto::v1::agent_response::Payload::Pong(p)) => Ok(p),
            _ => Err(VsockError::Guest(
                "agent Ping returned unexpected payload".to_owned(),
            )),
        }
    }

    /// Sends fresh 64-byte CSPRNG entropy, current UTC host timestamp, and proxy timezone/locale
    /// to a freshly restored or forked guest (`LC-6`, snapshot hygiene).
    pub async fn reseed_and_sync(
        &self,
        timezone: Option<&str>,
        locale: Option<&str>,
        mount_profile: bool,
    ) -> Result<(), VsockError> {
        let mut entropy = vec![0_u8; 64];
        getrandom::fill(&mut entropy).map_err(|err| VsockError::Guest(err.to_string()))?;
        let unix_time_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i64;
        let _ = self
            .call(agent_request::Payload::ReseedAndSync(
                ReseedAndSyncRequest {
                    entropy,
                    unix_time_nanos,
                    timezone: timezone.unwrap_or_default().to_owned(),
                    locale: locale.unwrap_or_default().to_owned(),
                    mount_profile,
                },
            ))
            .await?;
        Ok(())
    }

    /// Polls until guest `Ping` reports Chromium CDP is accepting connections.
    pub async fn wait_until_browser_ready(&self, max_wait: Duration) -> Result<(), VsockError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        let mut last = VsockError::TimedOut;
        while tokio::time::Instant::now() < deadline {
            match self.ping().await {
                Ok(pong) if pong.browser_ready => return Ok(()),
                Ok(_) => {
                    last = VsockError::Guest("agent up, CDP not open".to_owned());
                }
                Err(err) => last = err,
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(last)
    }

    /// Polls until a guest `Ping` succeeds or `max_wait` elapses.
    pub async fn wait_until_ready(&self, max_wait: Duration) -> Result<(), VsockError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        let mut last = VsockError::TimedOut;
        while tokio::time::Instant::now() < deadline {
            match self.ping().await {
                Ok(_) => return Ok(()),
                Err(err) => {
                    last = err;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        Err(last)
    }

    /// Opens a raw byte stream to guest Chromium CDP (vsock port `5001`).
    pub async fn connect_cdp(&self) -> Result<UnixStream, VsockError> {
        connect_vsock(&self.socket_path, VSOCK_CDP_PORT).await
    }

    /// Opens a raw byte stream to guest Xvnc RFB (vsock port `5002`).
    pub async fn connect_vnc(&self) -> Result<UnixStream, VsockError> {
        connect_vsock(&self.socket_path, VSOCK_VNC_PORT).await
    }
}
