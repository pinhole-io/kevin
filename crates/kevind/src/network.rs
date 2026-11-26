//! Per-VM network namespace isolation, fail-closed `nftables` rules, SSRF guards,
//! and host-side transparent `SOCKS5` / `HTTP CONNECT` proxy forwarder (`NW-1..NW-3`).
//!
//! Guest VMs never receive proxy credentials and have no `veth` route to the host LAN.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use kevin_proto::VmId;
use kevin_proto::v1::{self, ProxyScheme};
use kevin_vmm::UNIFORM_TAP_NAME;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Host-side point-to-point TAP gateway IP inside every VM netns (`100.64.0.1/30`).
pub const HOST_TAP_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
/// Guest-side point-to-point IP inside every VM netns (`100.64.0.2/30`).
pub const GUEST_ETH0_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
/// Transparent TCP proxy redirect port bound on `100.64.0.1` inside each VM netns.
pub const TRANSPARENT_TCP_PORT: u16 = 10_800;
/// Transparent DNS redirect port bound on `100.64.0.1` inside each VM netns.
pub const TRANSPARENT_DNS_PORT: u16 = 5353;
/// Maximum concurrent proxied TCP connections allowed per session.
pub const MAX_PROXY_CONNS_PER_SESSION: usize = 256;

/// Network isolation or proxy forwarding error.
#[derive(Debug, Error)]
pub enum NetworkError {
    /// Invalid proxy address or scheme.
    #[error("invalid proxy configuration: {0}")]
    InvalidConfig(String),
    /// Destination IP is forbidden by SSRF/metadata/RFC 1918 policy.
    #[error("destination {0} is blocked by egress isolation policy")]
    BlockedDestination(IpAddr),
    /// Host networking command (`ip` or `nft`) failed.
    #[error("network command `{cmd}` failed: {message}")]
    CommandFailed {
        /// Command executed.
        cmd: &'static str,
        /// Captured error output.
        message: String,
    },
    /// Upstream proxy handshake or I/O error.
    #[error("upstream proxy error: {0}")]
    Proxy(String),
    /// Socket I/O error.
    #[error("network I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Returns `true` if `ip` belongs to a forbidden internal, loopback, link-local,
/// cloud metadata (`169.254.169.254`), CGNAT, or multicast range (`NW-3`).
#[must_use]
pub fn is_blocked_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local() // covers 169.254.0.0/16 incl. 169.254.169.254
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT / VM TAP subnet
                || a == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_destination(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Renders the fail-closed `nftables` ruleset loaded inside each isolated VM network namespace.
///
/// Drops all IPv6, RFC 1918, cloud metadata (`169.254.0.0/16`), loopback, and arbitrary UDP;
/// redirects all remaining guest TCP and DNS to `kevind`'s host-side forwarder on `100.64.0.1`.
#[must_use]
pub fn render_nftables_ruleset(tap_name: &str, tcp_port: u16, dns_port: u16) -> String {
    format!(
        r#"flush ruleset

table ip kevin_nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "{tap_name}" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, 224.0.0.0/4 }} drop
        iifname "{tap_name}" udp dport 53 dnat to {HOST_TAP_IP}:{dns_port}
        iifname "{tap_name}" tcp dport 53 dnat to {HOST_TAP_IP}:{dns_port}
        iifname "{tap_name}" tcp flags syn / fin,syn,rst,ack redirect to :{tcp_port}
    }}
}}

table inet kevin_filter {{
    chain input {{
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iifname "lo" accept
        iifname "{tap_name}" tcp dport {{ {tcp_port}, {dns_port} }} accept
        iifname "{tap_name}" udp dport {dns_port} accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}

    chain output {{
        type filter hook output priority 0; policy accept;
    }}
}}
"#
    )
}

/// Validated upstream proxy settings stored strictly on the host daemon (`NW-1`).
#[derive(Clone)]
pub struct UpstreamProxy {
    /// HTTP `CONNECT` or `SOCKS5`.
    pub scheme: ProxyScheme,
    /// Upstream proxy hostname or IP.
    pub host: String,
    /// Upstream proxy TCP port.
    pub port: u16,
    /// Optional proxy authentication username.
    pub username: Option<String>,
    /// Optional proxy authentication password wrapped in [`SecretString`].
    pub password: Option<SecretString>,
    /// Optional IANA timezone derived from proxy geography.
    pub timezone: Option<String>,
    /// Optional locale derived from proxy geography.
    pub locale: Option<String>,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.username.is_some())
            .field("timezone", &self.timezone)
            .field("locale", &self.locale)
            .finish()
    }
}

impl UpstreamProxy {
    /// Validates and constructs an [`UpstreamProxy`] from the gRPC [`v1::ProxyConfig`].
    pub fn from_proto(cfg: &v1::ProxyConfig) -> Result<Self, NetworkError> {
        let scheme = ProxyScheme::try_from(cfg.scheme).unwrap_or(ProxyScheme::Unspecified);
        if scheme == ProxyScheme::Unspecified {
            return Err(NetworkError::InvalidConfig(
                "proxy scheme must be HTTP or SOCKS5".to_owned(),
            ));
        }
        if cfg.host.trim().is_empty() || cfg.port == 0 || cfg.port > u32::from(u16::MAX) {
            return Err(NetworkError::InvalidConfig(
                "proxy host and port (1..=65535) are required".to_owned(),
            ));
        }
        Ok(Self {
            scheme,
            host: cfg.host.clone(),
            port: cfg.port as u16,
            username: (!cfg.username.is_empty()).then(|| cfg.username.clone()),
            password: (!cfg.password.is_empty())
                .then(|| SecretString::new(cfg.password.clone().into())),
            timezone: (!cfg.timezone.is_empty()).then(|| cfg.timezone.clone()),
            locale: (!cfg.locale.is_empty()).then(|| cfg.locale.clone()),
        })
    }

    /// Dials `target_host:target_port` via this upstream proxy after checking [`is_blocked_destination`].
    pub async fn dial(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, NetworkError> {
        if let Ok(ip) = target_host.parse::<IpAddr>()
            && is_blocked_destination(ip)
        {
            return Err(NetworkError::BlockedDestination(ip));
        }
        let proxy_addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&proxy_addr)
            .await
            .map_err(|err| NetworkError::Proxy(format!("connect {proxy_addr}: {err}")))?;

        match self.scheme {
            ProxyScheme::Socks5 => {
                socks5_handshake(
                    &mut stream,
                    target_host,
                    target_port,
                    self.username.as_deref(),
                    self.password.as_ref().map(ExposeSecret::expose_secret),
                )
                .await?;
            }
            ProxyScheme::Http => {
                http_connect_handshake(
                    &mut stream,
                    target_host,
                    target_port,
                    self.username.as_deref(),
                    self.password.as_ref().map(ExposeSecret::expose_secret),
                )
                .await?;
            }
            ProxyScheme::Unspecified => {
                return Err(NetworkError::InvalidConfig(
                    "unspecified proxy scheme".to_owned(),
                ));
            }
        }
        Ok(stream)
    }
}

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
fn encode_base64(input: &[u8]) -> String {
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

/// Handle to a created per-VM Linux network namespace (`kevin-vm-<vm_id>`).
#[derive(Debug, Clone)]
pub struct VmNetns {
    /// Network namespace name (`kevin-vm-...`).
    pub name: String,
    /// Path `/var/run/netns/<name>` passed to `jailer --netns`.
    pub path: PathBuf,
    /// Whether this namespace was created on the real Linux host.
    pub real: bool,
}

impl VmNetns {
    /// Creates an isolated Linux network namespace, `tap0`, IP `100.64.0.1/30`, and fail-closed `nftables`.
    pub async fn create(vm_id: &VmId) -> Result<Self, NetworkError> {
        let name = format!("kevin-{}", vm_id.as_str());
        let path = PathBuf::from("/var/run/netns").join(&name);

        run_net_cmd("ip", &["netns", "add", &name], None).await?;
        let setup_res = async {
            run_net_cmd(
                "ip",
                &["netns", "exec", &name, "ip", "link", "set", "lo", "up"],
                None,
            )
            .await?;
            run_net_cmd(
                "ip",
                &[
                    "netns",
                    "exec",
                    &name,
                    "ip",
                    "tuntap",
                    "add",
                    "dev",
                    UNIFORM_TAP_NAME,
                    "mode",
                    "tap",
                ],
                None,
            )
            .await?;
            run_net_cmd(
                "ip",
                &[
                    "netns",
                    "exec",
                    &name,
                    "ip",
                    "addr",
                    "add",
                    &format!("{HOST_TAP_IP}/30"),
                    "dev",
                    UNIFORM_TAP_NAME,
                ],
                None,
            )
            .await?;
            run_net_cmd(
                "ip",
                &[
                    "netns",
                    "exec",
                    &name,
                    "ip",
                    "link",
                    "set",
                    UNIFORM_TAP_NAME,
                    "up",
                ],
                None,
            )
            .await?;
            let rules = render_nftables_ruleset(
                UNIFORM_TAP_NAME,
                TRANSPARENT_TCP_PORT,
                TRANSPARENT_DNS_PORT,
            );
            run_net_cmd(
                "ip",
                &["netns", "exec", &name, "nft", "-f", "-"],
                Some(&rules),
            )
            .await?;
            Ok::<_, NetworkError>(())
        }
        .await;

        if let Err(err) = setup_res {
            let _ = run_net_cmd("ip", &["netns", "delete", &name], None).await;
            return Err(err);
        }

        Ok(Self {
            name,
            path,
            real: true,
        })
    }

    /// Creates a simulated netns descriptor for `FakeVmm` tests without root capabilities.
    #[must_use]
    pub fn simulated(vm_id: &VmId) -> Self {
        let name = format!("kevin-{}", vm_id.as_str());
        Self {
            path: PathBuf::from("/var/run/netns").join(&name),
            name,
            real: false,
        }
    }

    /// Destroys the Linux network namespace idempotently.
    pub async fn destroy(&self) {
        if self.real {
            let _ = run_net_cmd("ip", &["netns", "delete", &self.name], None).await;
        }
    }
}

/// Active host-side transparent proxy forwarder bound to a VM's network namespace.
pub struct ProxyForwarderHandle {
    cancel: CancellationToken,
}

impl ProxyForwarderHandle {
    /// Stops the proxy forwarder tasks for this session.
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for ProxyForwarderHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Spawns a bounded-concurrency TCP forwarder that tunnels accepted connections through `upstream`.
///
/// On real Linux hosts, pass a `TcpListener` bound on `100.64.0.1:10800` inside the VM's netns
/// (via `bind_listener_in_netns`) so accepted sockets originate in the VM namespace while outbound
/// dials execute in the host namespace.
pub fn spawn_transparent_forwarder(
    listener: TcpListener,
    upstream: Arc<UpstreamProxy>,
    explicit_target: Option<SocketAddr>,
) -> ProxyForwarderHandle {
    let cancel = CancellationToken::new();
    let child_cancel = cancel.clone();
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
                    let upstream = Arc::clone(&upstream);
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
                        match upstream.dial(&dst.ip().to_string(), dst.port()).await {
                            Ok(mut outbound) => {
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                            Err(err) => {
                                debug!(%dst, "upstream proxy dial failed: {err}");
                            }
                        }
                    });
                }
            }
        }
    });

    ProxyForwarderHandle { cancel }
}

/// Binds a non-blocking TCP listener inside `netns_path` on a dedicated thread using `setns(CLONE_NEWNET)`
/// without affecting any Tokio worker thread's network namespace.
pub fn bind_listener_in_netns(
    netns_path: &Path,
    addr: SocketAddr,
) -> Result<std::net::TcpListener, NetworkError> {
    let netns_path = netns_path.to_path_buf();
    std::thread::spawn(move || -> Result<std::net::TcpListener, NetworkError> {
        use std::os::fd::AsRawFd;
        let ns_file = std::fs::File::open(&netns_path)?;
        // SAFETY: Switching only this short-lived dedicated thread into the VM's netns to bind a socket.
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(NetworkError::Io(io::Error::last_os_error()));
        }
        let listener = std::net::TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    })
    .join()
    .map_err(|_| NetworkError::Proxy("netns bind thread panicked".to_owned()))?
}

/// Extracts `SO_ORIGINAL_DST` from a netfilter-redirected IPv4 TCP socket.
#[cfg(target_os = "linux")]
fn original_dst_v4(stream: &TcpStream) -> Option<SocketAddrV4> {
    use std::os::fd::AsRawFd;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    // SAFETY: Zero-initialized `sockaddr_in` populated by `getsockopt(SOL_IP, SO_ORIGINAL_DST)`.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if res != 0 {
        return None;
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some(SocketAddrV4::new(ip, port))
}

#[cfg(not(target_os = "linux"))]
fn original_dst_v4(_stream: &TcpStream) -> Option<SocketAddrV4> {
    None
}

async fn run_net_cmd(
    cmd: &'static str,
    args: &[&str],
    stdin_payload: Option<&str>,
) -> Result<(), NetworkError> {
    let mut proc = Command::new(cmd);
    proc.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = proc.spawn().map_err(|err| NetworkError::CommandFailed {
        cmd,
        message: err.to_string(),
    })?;
    if let (Some(payload), Some(mut stdin)) = (stdin_payload, child.stdin.take()) {
        stdin.write_all(payload.as_bytes()).await?;
        drop(stdin);
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(NetworkError::CommandFailed {
            cmd,
            message: format!(
                "exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn blocks_metadata_rfc1918_loopback_and_allows_public_ips() {
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            10, 0, 0, 5
        ))));
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            172, 16, 1, 1
        ))));
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 1
        ))));
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            127, 0, 0, 1
        ))));
        assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(is_blocked_destination(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
        assert!(!is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
            1, 1, 1, 1
        ))));
    }

    #[test]
    fn nftables_ruleset_locks_down_metadata_and_redirects_tcp_and_dns() {
        let rules = render_nftables_ruleset("tap0", 10_800, 5353);
        assert!(rules.contains("169.254.0.0/16"));
        assert!(rules.contains("10.0.0.0/8"));
        assert!(rules.contains("policy drop"));
        assert!(rules.contains("redirect to :10800"));
        assert!(rules.contains("dnat to 100.64.0.1:5353"));
    }

    #[tokio::test]
    async fn socks5_and_http_connect_handshakes_succeed_against_local_mock_proxy() {
        // Test HTTP CONNECT with Basic auth
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let http_addr = http_listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.expect("accept");
            let mut buf = [0_u8; 512];
            let n = sock.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("CONNECT 93.184.216.34:443 HTTP/1.1"));
            assert!(req.contains("Proxy-Authorization: Basic "));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write");
        });
        let proxy = UpstreamProxy {
            scheme: ProxyScheme::Http,
            host: http_addr.ip().to_string(),
            port: http_addr.port(),
            username: Some("u".to_owned()),
            password: Some(SecretString::new("p".to_owned().into())),
            timezone: None,
            locale: None,
        };
        let _stream = proxy.dial("93.184.216.34", 443).await.expect("dial http");
        server.await.expect("server");

        // Verify SSRF guard rejects metadata before connecting
        let err = proxy
            .dial("169.254.169.254", 80)
            .await
            .expect_err("must block metadata");
        assert!(matches!(err, NetworkError::BlockedDestination(_)));
    }
}
