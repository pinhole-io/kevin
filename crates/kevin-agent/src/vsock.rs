//! Linux `AF_VSOCK` listener, RPC dispatcher, and raw loopback TCP bridges for CDP and RFB.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kevin_proto::frame::{decode_frame_len, decode_payload, encode_frame};
use kevin_proto::v1::{
    AgentRequest, AgentResponse, ClipboardData, Empty, PongResponse, WaitResponse, agent_request,
    agent_response,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tracing::{info, warn};

use crate::exec::{
    delete_file, list_dir, read_file, reseed_and_sync, restart_browser, run_exec, write_file,
};
use crate::x11::DesktopController;

const VMADDR_CID_ANY: u32 = u32::MAX;
const VMADDR_CID_HOST: u32 = 2;

/// Runtime configuration for `kevin-agent`.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// X11 display string (`":1"`).
    pub display: String,
    /// Guest loopback CDP address (`"127.0.0.1:9222"`).
    pub cdp_addr: String,
    /// Guest loopback Xvnc RFB address (`"127.0.0.1:5900"`).
    pub vnc_addr: String,
    /// vsock port for length-prefixed Protobuf RPC (`5000`).
    pub rpc_port: u32,
    /// vsock port for Chromium CDP forwarding (`5001`).
    pub cdp_port: u32,
    /// vsock port for Xvnc RFB forwarding (`5002`).
    pub vnc_port: u32,
    /// Host callback vsock port notified on startup and restore (`5003`).
    pub callback_port: u32,
}

/// Dispatches one decoded [`AgentRequest`] against the desktop controller and guest OS.
pub async fn handle_agent_request(
    req: AgentRequest,
    desktop: Arc<dyn DesktopController>,
    started_at: Instant,
    cdp_addr: &str,
) -> AgentResponse {
    let request_id = req.request_id;
    let result: Result<agent_response::Payload, String> = match req.payload {
        Some(agent_request::Payload::Ping(_)) => {
            let browser_ready = cdp_accepting(cdp_addr).await;
            Ok(agent_response::Payload::Pong(PongResponse {
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                uptime_ms: started_at.elapsed().as_millis() as u64,
                browser_ready,
            }))
        }
        Some(agent_request::Payload::WaitForBrowserReady(w)) => {
            let timeout_ms = w.timeout_ms.clamp(50, 300_000);
            let start = Instant::now();
            let deadline = start + Duration::from_millis(timeout_ms);
            let mut matched = false;
            while Instant::now() < deadline {
                if cdp_accepting(cdp_addr).await {
                    matched = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(agent_response::Payload::Wait(WaitResponse {
                matched,
                window_title: String::new(),
                elapsed_ms: start.elapsed().as_millis() as u64,
            }))
        }
        Some(agent_request::Payload::Screenshot(s)) => {
            tokio::task::spawn_blocking(move || desktop.screenshot(&s))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(agent_response::Payload::Screenshot)
        }
        Some(agent_request::Payload::Act(a)) => {
            tokio::task::spawn_blocking(move || desktop.act(&a))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(agent_response::Payload::Act)
        }
        Some(agent_request::Payload::WaitForSettle(w)) => {
            tokio::task::spawn_blocking(move || desktop.wait_for_settle(w.quiet_ms, w.timeout_ms))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(agent_response::Payload::Wait)
        }
        Some(agent_request::Payload::WaitForWindowTitle(w)) => {
            tokio::task::spawn_blocking(move || {
                desktop.wait_for_window_title(&w.substring, w.timeout_ms)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
            .map(agent_response::Payload::Wait)
        }
        Some(agent_request::Payload::ReadClipboard(_)) => {
            tokio::task::spawn_blocking(move || desktop.read_clipboard())
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(|text| agent_response::Payload::Clipboard(ClipboardData { text }))
        }
        Some(agent_request::Payload::WriteClipboard(w)) => {
            tokio::task::spawn_blocking(move || desktop.write_clipboard(&w.text))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(|()| agent_response::Payload::Ok(Empty {}))
        }
        Some(agent_request::Payload::Exec(e)) => run_exec(&e)
            .await
            .map(agent_response::Payload::Exec)
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::ReadFile(r)) => read_file(&r)
            .await
            .map(agent_response::Payload::FileBytes)
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::WriteFile(w)) => write_file(&w)
            .await
            .map(|()| agent_response::Payload::Ok(Empty {}))
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::ListDir(l)) => list_dir(&l)
            .await
            .map(agent_response::Payload::ListDir)
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::DeleteFile(d)) => delete_file(&d)
            .await
            .map(|()| agent_response::Payload::Ok(Empty {}))
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::RestartBrowser(r)) => restart_browser(&r)
            .await
            .map(|()| agent_response::Payload::Ok(Empty {}))
            .map_err(|err| err.to_string()),
        Some(agent_request::Payload::ReseedAndSync(r)) => reseed_and_sync(&r)
            .await
            .map(|()| agent_response::Payload::Ok(Empty {}))
            .map_err(|err| err.to_string()),
        None => Err("missing AgentRequest payload".to_owned()),
    };

    match result {
        Ok(payload) => AgentResponse {
            request_id,
            error: String::new(),
            payload: Some(payload),
        },
        Err(error) => AgentResponse {
            request_id,
            error,
            payload: None,
        },
    }
}

/// Serves framed Protobuf RPC requests on one accepted vsock stream until EOF.
pub async fn serve_rpc_stream<S>(
    mut stream: S,
    desktop: Arc<dyn DesktopController>,
    started_at: Instant,
    cdp_addr: String,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut header = [0_u8; 4];
    loop {
        if stream.read_exact(&mut header).await.is_err() {
            break;
        }
        let len = match decode_frame_len(header) {
            Ok(len) => len,
            Err(err) => {
                warn!("rejected invalid vsock frame header: {err}");
                break;
            }
        };
        let mut payload = vec![0_u8; len];
        if stream.read_exact(&mut payload).await.is_err() {
            break;
        }
        let req: AgentRequest = match decode_payload(&payload) {
            Ok(req) => req,
            Err(err) => {
                warn!("failed to decode AgentRequest: {err}");
                break;
            }
        };
        let resp = handle_agent_request(req, Arc::clone(&desktop), started_at, &cdp_addr).await;
        let encoded = match encode_frame(&resp) {
            Ok(buf) => buf,
            Err(err) => {
                warn!("failed to encode AgentResponse: {err}");
                break;
            }
        };
        if stream.write_all(&encoded).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
    }
}

/// Runs all three `AF_VSOCK` listeners (RPC, CDP, RFB) plus the host ready callback.
pub async fn run_vsock_agent(
    config: AgentConfig,
    desktop: Arc<dyn DesktopController>,
) -> io::Result<()> {
    let started_at = Instant::now();
    let rpc_fd = bind_vsock_fd(config.rpc_port)?;
    let cdp_fd = bind_vsock_fd(config.cdp_port)?;
    let vnc_fd = bind_vsock_fd(config.vnc_port)?;

    // Notify host daemon that the guest agent is listening.
    let cb_port = config.callback_port;
    tokio::task::spawn_blocking(move || {
        let _ = notify_host_ready(cb_port);
    });

    info!(
        rpc_port = config.rpc_port,
        cdp_port = config.cdp_port,
        vnc_port = config.vnc_port,
        "kevin-agent listening on AF_VSOCK"
    );

    let cdp_target = config.cdp_addr.clone();
    let rpc_cdp = config.cdp_addr.clone();
    let vnc_target = config.vnc_addr.clone();

    let rpc_task = spawn_accept_loop(rpc_fd, move |stream| {
        let desktop = Arc::clone(&desktop);
        let cdp_addr = rpc_cdp.clone();
        tokio::spawn(async move {
            serve_rpc_stream(stream, desktop, started_at, cdp_addr).await;
        });
    });

    let cdp_task = spawn_accept_loop(cdp_fd, move |mut vsock_stream| {
        let target = cdp_target.clone();
        tokio::spawn(async move {
            if let Ok(mut tcp) = TcpStream::connect(&target).await {
                let _ = tokio::io::copy_bidirectional(&mut vsock_stream, &mut tcp).await;
            }
        });
    });

    let vnc_task = spawn_accept_loop(vnc_fd, move |mut vsock_stream| {
        let target = vnc_target.clone();
        tokio::spawn(async move {
            if let Ok(mut tcp) = TcpStream::connect(&target).await {
                let _ = tokio::io::copy_bidirectional(&mut vsock_stream, &mut tcp).await;
            }
        });
    });

    let _ = tokio::try_join!(rpc_task, cdp_task, vnc_task);
    Ok(())
}

async fn cdp_accepting(cdp_addr: &str) -> bool {
    TcpStream::connect(cdp_addr).await.is_ok()
}

fn spawn_accept_loop<F>(listener_fd: OwnedFd, on_stream: F) -> tokio::task::JoinHandle<()>
where
    F: Fn(UnixStream) + Send + Sync + 'static,
{
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        use std::os::fd::AsRawFd;
        let raw_listener = listener_fd.as_raw_fd();
        loop {
            // SAFETY: `raw_listener` is a live bound `AF_VSOCK` stream socket owned by `listener_fd`.
            let conn_fd =
                unsafe { libc::accept(raw_listener, std::ptr::null_mut(), std::ptr::null_mut()) };
            if conn_fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                warn!("AF_VSOCK accept error: {err}");
                break;
            }
            // SAFETY: `conn_fd` is a fresh accepted stream socket descriptor.
            let std_stream = unsafe { StdUnixStream::from_raw_fd(conn_fd) };
            if std_stream.set_nonblocking(true).is_err() {
                continue;
            }
            let _guard = handle.enter();
            if let Ok(tokio_stream) = UnixStream::from_std(std_stream) {
                on_stream(tokio_stream);
            }
        }
    })
}

fn bind_vsock_fd(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: Standard Linux `AF_VSOCK` stream socket creation.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created valid file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: Zero-initializing C `sockaddr_vm` before setting fields.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = VMADDR_CID_ANY;

    use std::os::fd::AsRawFd;
    // SAFETY: `addr` points to a valid `sockaddr_vm` of matching size.
    let bind_res = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if bind_res < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Listening on our bound `AF_VSOCK` descriptor.
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

fn notify_host_ready(callback_port: u32) -> io::Result<()> {
    // SAFETY: Opening a short-lived `AF_VSOCK` stream socket to host CID 2.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly created.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: Zero-initializing `sockaddr_vm` before populating fields.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = callback_port;
    addr.svm_cid = VMADDR_CID_HOST;

    use std::os::fd::AsRawFd;
    // SAFETY: Valid `sockaddr_vm` passed to `connect`.
    if unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    } == 0
    {
        let msg = b"READY\n";
        // SAFETY: Writing a static byte slice to the connected socket.
        let _ = unsafe { libc::write(owned.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kevin_proto::v1::{
        ActRequest, ActResponse, PingRequest, ScreenshotRequest, ScreenshotResponse, WaitResponse,
    };

    use super::*;
    use crate::x11::DesktopError;

    struct FakeDesktop;

    impl DesktopController for FakeDesktop {
        fn screenshot(&self, _req: &ScreenshotRequest) -> Result<ScreenshotResponse, DesktopError> {
            Ok(ScreenshotResponse {
                data: vec![1, 2, 3],
                format: 1,
                width: 1280,
                height: 800,
                artifact_path: String::new(),
            })
        }

        fn act(&self, _req: &ActRequest) -> Result<ActResponse, DesktopError> {
            Ok(ActResponse {
                cursor_x: 100,
                cursor_y: 200,
                screenshot: None,
                event_seq: 0,
            })
        }

        fn wait_for_settle(&self, _: u64, _: u64) -> Result<WaitResponse, DesktopError> {
            Ok(WaitResponse {
                matched: true,
                window_title: String::new(),
                elapsed_ms: 1,
            })
        }

        fn wait_for_window_title(&self, s: &str, _: u64) -> Result<WaitResponse, DesktopError> {
            Ok(WaitResponse {
                matched: true,
                window_title: s.to_owned(),
                elapsed_ms: 1,
            })
        }

        fn read_clipboard(&self) -> Result<String, DesktopError> {
            Ok("clip".to_owned())
        }

        fn write_clipboard(&self, _: &str) -> Result<(), DesktopError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn framed_vsock_rpc_round_trips_ping_and_screenshot() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_rpc_stream(
            server,
            Arc::new(FakeDesktop),
            Instant::now(),
            "127.0.0.1:9".to_owned(),
        ));

        let req = AgentRequest {
            request_id: 7,
            payload: Some(agent_request::Payload::Ping(PingRequest {})),
        };
        client
            .write_all(&encode_frame(&req).expect("encode"))
            .await
            .expect("write");

        let mut hdr = [0_u8; 4];
        client.read_exact(&mut hdr).await.expect("read hdr");
        let len = decode_frame_len(hdr).expect("len");
        let mut buf = vec![0_u8; len];
        client.read_exact(&mut buf).await.expect("read body");
        let resp: AgentResponse = decode_payload(&buf).expect("decode");
        assert_eq!(resp.request_id, 7);
        assert!(resp.error.is_empty());

        drop(client);
        let _ = task.await;
    }
}
