#[cfg(target_os = "linux")]
use super::netn::original_dst_v4;
#[cfg(not(target_os = "linux"))]
use super::netn::original_dst_v4;
use super::*;

/// RFC 1928 / RFC 1929 SOCKS5 client handshake with optional username/password authentication.
pub async fn socks5_handshake(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), NetworkError> {
    let use_auth = username.is_some();
    if use_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0_u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(NetworkError::Proxy(
            "invalid SOCKS5 version reply".to_owned(),
        ));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let user = username.unwrap_or_default().as_bytes();
            let pass = password.unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(NetworkError::InvalidConfig(
                    "SOCKS5 credentials exceed 255-byte protocol limit".to_owned(),
                ));
            }
            let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
            auth_buf.push(0x01);
            auth_buf.push(user.len() as u8);
            auth_buf.extend_from_slice(user);
            auth_buf.push(pass.len() as u8);
            auth_buf.extend_from_slice(pass);
            stream.write_all(&auth_buf).await?;

            let mut auth_resp = [0_u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(NetworkError::Proxy(
                    "SOCKS5 authentication rejected".to_owned(),
                ));
            }
        }
        0xFF => {
            return Err(NetworkError::Proxy(
                "SOCKS5 server rejected all auth methods".to_owned(),
            ));
        }
        other => {
            return Err(NetworkError::Proxy(format!(
                "unsupported SOCKS5 auth method 0x{other:02x}"
            )));
        }
    }

    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(IpAddr::V4(v4)) = target_host.parse::<IpAddr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(IpAddr::V6(v6)) = target_host.parse::<IpAddr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(NetworkError::InvalidConfig(
                "target hostname too long".to_owned(),
            ));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0_u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(NetworkError::Proxy(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            hdr[1]
        )));
    }
    // Drain bound address returned by server.
    match hdr[3] {
        0x01 => {
            let mut rest = [0_u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0_u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0_u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0_u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        other => {
            return Err(NetworkError::Proxy(format!(
                "invalid SOCKS5 bound address type 0x{other:02x}"
            )));
        }
    }
    Ok(())
}

/// HTTP `CONNECT` proxy handshake with optional `Proxy-Authorization: Basic`.
pub async fn http_connect_handshake(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), NetworkError> {
    let authority = format!("{target_host}:{target_port}");
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = username {
        let creds = format!("{user}:{}", password.unwrap_or_default());
        let encoded = encode_base64(creds.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await?;
        resp.push(byte[0]);
        if resp.len() > 16 * 1024 {
            return Err(NetworkError::Proxy(
                "HTTP CONNECT response header exceeded 16 KiB".to_owned(),
            ));
        }
    }
    let header_str = String::from_utf8_lossy(&resp);
    let status_line = header_str.lines().next().unwrap_or_default();
    if !status_line.contains(" 200") {
        return Err(NetworkError::Proxy(format!(
            "HTTP CONNECT rejected: {status_line}"
        )));
    }
    Ok(())
}

/// Minimal RFC 4648 base64 encoder avoiding an extra crate solely for HTTP Basic proxy auth.
pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Active host-side transparent TCP and DNS forwarder tasks bound to a VM's network namespace.
pub struct ProxyForwarderHandle {
    pub(super) cancel: CancellationToken,
}

impl ProxyForwarderHandle {
    /// Creates a new handle wrapping `cancel`.
    #[must_use]
    pub fn new(cancel: CancellationToken) -> Self {
        Self { cancel }
    }

    /// Stops the proxy and DNS forwarder tasks for this session.
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for ProxyForwarderHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Spawns a bounded-concurrency TCP forwarder that tunnels accepted connections through `upstream`
/// when `Some`, or dials directly from the host namespace with SSRF checks when `None`.
///
/// On real Linux hosts, pass a `TcpListener` bound on `100.64.0.1:10800` inside the VM's netns
/// (via `bind_listener_in_netns`) so accepted sockets originate in the VM namespace while outbound
/// dials execute in the host namespace.
pub fn spawn_transparent_forwarder(
    listener: TcpListener,
    upstream: Option<Arc<UpstreamProxy>>,
    explicit_target: Option<SocketAddr>,
) -> ProxyForwarderHandle {
    let cancel = CancellationToken::new();
    spawn_transparent_forwarder_with_cancel(listener, upstream, explicit_target, cancel.clone());
    ProxyForwarderHandle { cancel }
}

pub(crate) fn spawn_transparent_forwarder_with_cancel(
    listener: TcpListener,
    upstream: Option<Arc<UpstreamProxy>>,
    explicit_target: Option<SocketAddr>,
    child_cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_PROXY_CONNS_PER_SESSION));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = child_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut inbound, peer)) = accepted else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        warn!(%peer, "session proxy connection cap reached; dropping");
                        continue;
                    };
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let target = explicit_target
                            .or_else(|| original_dst_v4(&inbound).map(SocketAddr::V4));
                        let Some(dst) = target else {
                            debug!(%peer, "unable to resolve SO_ORIGINAL_DST; dropping");
                            return;
                        };
                        if is_blocked_destination(dst.ip()) {
                            warn!(%dst, "blocked forbidden guest egress destination");
                            return;
                        }
                        let host = dst.ip().to_string();
                        let dial_res = match &upstream {
                            Some(proxy) => proxy.dial(&host, dst.port()).await,
                            None => dial_direct(&host, dst.port()).await,
                        };
                        match dial_res {
                            Ok(mut outbound) => {
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                            Err(err) => {
                                debug!(%dst, "egress dial failed: {err}");
                            }
                        }
                    });
                }
            }
        }
    });
}
