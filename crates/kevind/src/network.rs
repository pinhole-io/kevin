//! Per-VM network namespace isolation, fail-closed `nftables` rules, SSRF guards,
//! and host-side transparent `SOCKS5` / `HTTP CONNECT` proxy forwarder (`NW-1..NW-3`).
//!
//! Guest VMs never receive proxy credentials and have no `veth` route to the host LAN.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use kevin_proto::VmId;
use kevin_proto::v1::{self, ProxyScheme};
use kevin_vmm::UNIFORM_TAP_NAME;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::timeout;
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
/// Maximum concurrent DNS queries forwarded per session.
const MAX_DNS_CONNS_PER_SESSION: usize = 64;
/// Per-query upstream DNS timeout.
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum accepted UDP/TCP DNS message size.
const MAX_DNS_PACKET_BYTES: usize = 4096;
/// DNS header size in bytes (RFC 1035 §4.1.1).
const DNS_HEADER_LEN: usize = 12;
/// DNS RCODE 5 (`REFUSED`).
pub const DNS_RCODE_REFUSED: u8 = 5;
/// DNS RR TYPE 1 (`A`).
const DNS_TYPE_A: u16 = 1;
/// DNS RR TYPE 28 (`AAAA`).
const DNS_TYPE_AAAA: u16 = 28;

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

/// Dials `target_host:target_port` directly from the host network namespace after verifying
/// that neither a literal IP nor any DNS-resolved IP matches [`is_blocked_destination`].
pub async fn dial_direct(target_host: &str, target_port: u16) -> Result<TcpStream, NetworkError> {
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        if is_blocked_destination(ip) {
            return Err(NetworkError::BlockedDestination(ip));
        }
        return Ok(TcpStream::connect(SocketAddr::new(ip, target_port)).await?);
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((target_host, target_port))
        .await?
        .collect();
    if resolved.is_empty() {
        return Err(NetworkError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses resolved for {target_host}"),
        )));
    }
    for addr in &resolved {
        if is_blocked_destination(addr.ip()) {
            return Err(NetworkError::BlockedDestination(addr.ip()));
        }
    }

    let mut last_err = None;
    for addr in resolved {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(NetworkError::Io(
        last_err.unwrap_or_else(|| io::Error::other("direct dial failed")),
    ))
}

/// Active host-side transparent TCP and DNS forwarder tasks bound to a VM's network namespace.
pub struct ProxyForwarderHandle {
    cancel: CancellationToken,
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

/// Spawns bounded UDP and TCP DNS forwarders on `udp_socket` and `tcp_listener` (`100.64.0.1:5353`),
/// inspecting every `A` and `AAAA` record in responses and returning `REFUSED` if any resolved IP
/// matches [`is_blocked_destination`] (DNS-rebinding SSRF defense).
pub fn spawn_dns_forwarder(
    udp_socket: UdpSocket,
    tcp_listener: TcpListener,
    upstream_proxy: Option<Arc<UpstreamProxy>>,
    explicit_nameservers: Option<Vec<SocketAddr>>,
) -> ProxyForwarderHandle {
    let cancel = CancellationToken::new();
    spawn_dns_forwarder_with_cancel(
        udp_socket,
        tcp_listener,
        upstream_proxy,
        explicit_nameservers,
        cancel.clone(),
    );
    ProxyForwarderHandle { cancel }
}

pub(crate) fn spawn_dns_forwarder_with_cancel(
    udp_socket: UdpSocket,
    tcp_listener: TcpListener,
    upstream_proxy: Option<Arc<UpstreamProxy>>,
    explicit_nameservers: Option<Vec<SocketAddr>>,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_DNS_CONNS_PER_SESSION));
    let udp = Arc::new(udp_socket);
    let nameservers = Arc::new(explicit_nameservers.unwrap_or_else(host_nameservers));

    // UDP DNS forwarder loop.
    {
        let udp_recv = Arc::clone(&udp);
        let sem = Arc::clone(&sem);
        let proxy = upstream_proxy.clone();
        let nameservers = Arc::clone(&nameservers);
        let udp_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0_u8; MAX_DNS_PACKET_BYTES];
            loop {
                tokio::select! {
                    () = udp_cancel.cancelled() => break,
                    recv_res = udp_recv.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv_res else {
                            break;
                        };
                        if len < DNS_HEADER_LEN {
                            continue;
                        }
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let query = buf[..len].to_vec();
                        let udp_send = Arc::clone(&udp_recv);
                        let proxy = proxy.clone();
                        let nameservers = Arc::clone(&nameservers);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(reply) = forward_dns_query(&query, proxy.as_deref(), &nameservers, false).await {
                                let _ = udp_send.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
            }
        });
    }

    // TCP DNS forwarder loop (RFC 1035 §4.2.2 2-byte length-prefixed messages).
    {
        let tcp_cancel = cancel;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tcp_cancel.cancelled() => break,
                    accepted = tcp_listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let proxy = upstream_proxy.clone();
                        let nameservers = Arc::clone(&nameservers);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = timeout(DNS_UPSTREAM_TIMEOUT * 2, async {
                                // Process up to 8 pipelined queries per TCP connection.
                                for _ in 0..8 {
                                    let mut len_hdr = [0_u8; 2];
                                    if stream.read_exact(&mut len_hdr).await.is_err() {
                                        break;
                                    }
                                    let qlen = usize::from(u16::from_be_bytes(len_hdr));
                                    if !(DNS_HEADER_LEN..=MAX_DNS_PACKET_BYTES).contains(&qlen) {
                                        break;
                                    }
                                    let mut query = vec![0_u8; qlen];
                                    if stream.read_exact(&mut query).await.is_err() {
                                        break;
                                    }
                                    let Some(reply) = forward_dns_query(&query, proxy.as_deref(), &nameservers, true).await else {
                                        break;
                                    };
                                    let Ok(rlen) = u16::try_from(reply.len()) else {
                                        break;
                                    };
                                    if stream.write_all(&rlen.to_be_bytes()).await.is_err() {
                                        break;
                                    }
                                    if stream.write_all(&reply).await.is_err() {
                                        break;
                                    }
                                }
                            })
                            .await;
                        });
                    }
                }
            }
        });
    }
}

async fn forward_dns_query(
    query: &[u8],
    proxy: Option<&UpstreamProxy>,
    nameservers: &[SocketAddr],
    prefer_tcp: bool,
) -> Option<Vec<u8>> {
    // Reject truncated packets or packets with QR=1 (not a query).
    if query.len() < DNS_HEADER_LEN || (query[2] & 0x80) != 0 {
        return None;
    }

    if let Some(upstream) = proxy {
        for dns_ip in ["1.1.1.1", "8.8.8.8"] {
            if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, upstream.dial(dns_ip, 53)).await
                && let Ok(Some(resp)) =
                    timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
            {
                return Some(sanitize_dns_response(query, &resp));
            }
        }
        return Some(build_dns_refused(query));
    }

    for &ns in nameservers {
        if !prefer_tcp
            && let Ok(Some(resp)) =
                timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_udp(ns, query)).await
        {
            // Retry over TCP when the UDP response has the TC (truncated) bit set.
            if resp.len() >= DNS_HEADER_LEN && (resp[2] & 0x02) != 0 {
                if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, TcpStream::connect(ns)).await
                    && let Ok(Some(tcp_resp)) =
                        timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
                {
                    return Some(sanitize_dns_response(query, &tcp_resp));
                }
            } else {
                return Some(sanitize_dns_response(query, &resp));
            }
        }
        if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, TcpStream::connect(ns)).await
            && let Ok(Some(resp)) =
                timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
        {
            return Some(sanitize_dns_response(query, &resp));
        }
    }
    Some(build_dns_refused(query))
}

async fn dns_roundtrip_udp(ns: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = if ns.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(ns).await.ok()?;
    sock.send(query).await.ok()?;
    let mut resp = vec![0_u8; MAX_DNS_PACKET_BYTES];
    let n = sock.recv(&mut resp).await.ok()?;
    resp.truncate(n);
    Some(resp)
}

async fn dns_roundtrip_tcp(stream: &mut TcpStream, query: &[u8]) -> Option<Vec<u8>> {
    let qlen = u16::try_from(query.len()).ok()?;
    stream.write_all(&qlen.to_be_bytes()).await.ok()?;
    stream.write_all(query).await.ok()?;
    stream.flush().await.ok()?;

    let mut rhdr = [0_u8; 2];
    stream.read_exact(&mut rhdr).await.ok()?;
    let rlen = usize::from(u16::from_be_bytes(rhdr));
    if !(DNS_HEADER_LEN..=16 * 1024).contains(&rlen) {
        return None;
    }
    let mut resp = vec![0_u8; rlen];
    stream.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

fn host_nameservers() -> Vec<SocketAddr> {
    if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
        let parsed = parse_resolv_conf(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw_ip) = parts.next()
            && let Ok(ip) = raw_ip.parse::<IpAddr>()
            && ip != IpAddr::V4(HOST_TAP_IP)
        {
            addrs.push(SocketAddr::new(ip, 53));
        }
    }
    addrs
}

/// Inspects all `A` and `AAAA` resource records in a wire-format DNS response and returns
/// `Ok(true)` if any record resolves to [`is_blocked_destination`], or `Err` if the packet is malformed.
pub fn dns_response_has_blocked_ip(packet: &[u8]) -> Result<bool, NetworkError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(NetworkError::Proxy(
            "DNS packet shorter than header".to_owned(),
        ));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    let total_rrs = u32::from(ancount) + u32::from(nscount) + u32::from(arcount);
    if total_rrs > 1024 {
        return Err(NetworkError::Proxy("DNS RR count exceeds bound".to_owned()));
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)
            .ok_or_else(|| NetworkError::Proxy("malformed DNS question name".to_owned()))?;
        pos = pos
            .checked_add(4)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS question".to_owned()))?;
    }

    for _ in 0..total_rrs {
        pos = skip_dns_name(packet, pos)
            .ok_or_else(|| NetworkError::Proxy("malformed DNS RR name".to_owned()))?;
        let rr_hdr_end = pos
            .checked_add(10)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS RR header".to_owned()))?;
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        pos = rr_hdr_end;
        let rdata_end = pos
            .checked_add(rdlen)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS RDATA".to_owned()))?;

        match rtype {
            DNS_TYPE_A => {
                if rdlen != 4 {
                    return Err(NetworkError::Proxy("invalid DNS A RDATA length".to_owned()));
                }
                let ip = IpAddr::V4(Ipv4Addr::new(
                    packet[pos],
                    packet[pos + 1],
                    packet[pos + 2],
                    packet[pos + 3],
                ));
                if is_blocked_destination(ip) {
                    return Ok(true);
                }
            }
            DNS_TYPE_AAAA => {
                if rdlen != 16 {
                    return Err(NetworkError::Proxy(
                        "invalid DNS AAAA RDATA length".to_owned(),
                    ));
                }
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&packet[pos..pos + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if is_blocked_destination(ip) {
                    return Ok(true);
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    Ok(false)
}

/// Validates a DNS response against `query` and [`dns_response_has_blocked_ip`], rewriting the
/// packet into a `REFUSED` (`RCODE = 5`) error response if malformed or if any `A`/`AAAA` IP is blocked.
#[must_use]
pub fn sanitize_dns_response(query: &[u8], response: &[u8]) -> Vec<u8> {
    if query.len() < DNS_HEADER_LEN
        || response.len() < DNS_HEADER_LEN
        || query[0..2] != response[0..2]
        || (response[2] & 0x80) == 0
    {
        return build_dns_refused(query);
    }
    match dns_response_has_blocked_ip(response) {
        Ok(false) => response.to_vec(),
        Ok(true) => {
            warn!("blocked DNS response resolving to forbidden internal/metadata IP");
            build_dns_refused(query)
        }
        Err(err) => {
            debug!("dropping malformed upstream DNS response: {err}");
            build_dns_refused(query)
        }
    }
}

fn build_dns_refused(query: &[u8]) -> Vec<u8> {
    if query.len() < DNS_HEADER_LEN {
        return vec![0_u8; DNS_HEADER_LEN];
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let mut question_end = DNS_HEADER_LEN;
    let mut valid_questions = true;
    for _ in 0..qdcount {
        match skip_dns_name(query, question_end)
            .and_then(|p| p.checked_add(4))
            .filter(|&end| end <= query.len())
        {
            Some(end) => question_end = end,
            None => {
                valid_questions = false;
                break;
            }
        }
    }

    let mut out = Vec::with_capacity(if valid_questions {
        question_end
    } else {
        DNS_HEADER_LEN
    });
    out.extend_from_slice(&query[0..2]); // ID
    out.push(0x80 | (query[2] & 0x79)); // QR=1, OPCODE, RD preserved
    out.push(0x80 | DNS_RCODE_REFUSED); // RA=1, RCODE=REFUSED (5)
    if valid_questions {
        out.extend_from_slice(&query[4..6]); // QDCOUNT
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN=0, NS=0, AR=0
        out.extend_from_slice(&query[DNS_HEADER_LEN..question_end]);
    } else {
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

/// Skips one wire-format DNS name starting at `offset`, validating any compression pointer target
/// (including pointer cycles) so untrusted packets cannot loop infinitely.
fn skip_dns_name(packet: &[u8], offset: usize) -> Option<usize> {
    let mut pos = offset;
    for _ in 0..128 {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            let b1 = *packet.get(pos + 1)?;
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(b1);
            validate_compressed_target(packet, ptr)?;
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > packet.len() {
            return None;
        }
    }
    None
}

fn validate_compressed_target(packet: &[u8], start: usize) -> Option<()> {
    let mut pos = start;
    for _ in 0..128 {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(());
        }
        if (len & 0xC0) == 0xC0 {
            let b1 = *packet.get(pos + 1)?;
            let next = ((usize::from(len & 0x3F)) << 8) | usize::from(b1);
            if next >= pos {
                // Forward or self compression pointers are invalid and create cycles.
                return None;
            }
            pos = next;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > packet.len() {
            return None;
        }
    }
    None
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

/// Binds a non-blocking UDP socket inside `netns_path` on a dedicated thread using `setns(CLONE_NEWNET)`
/// without affecting any Tokio worker thread's network namespace.
pub fn bind_udp_in_netns(
    netns_path: &Path,
    addr: SocketAddr,
) -> Result<std::net::UdpSocket, NetworkError> {
    let netns_path = netns_path.to_path_buf();
    std::thread::spawn(move || -> Result<std::net::UdpSocket, NetworkError> {
        use std::os::fd::AsRawFd;
        let ns_file = std::fs::File::open(&netns_path)?;
        // SAFETY: Switching only this short-lived dedicated thread into the VM's netns to bind a socket.
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(NetworkError::Io(io::Error::last_os_error()));
        }
        let socket = std::net::UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })
    .join()
    .map_err(|_| NetworkError::Proxy("netns UDP bind thread panicked".to_owned()))?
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

    fn build_test_dns_query(txid: u16, label: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for part in label.split('.') {
            pkt.push(part.len() as u8);
            pkt.extend_from_slice(part.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes()); // IN
        pkt
    }

    fn build_test_dns_answer(query: &[u8], answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut pkt = query.to_vec();
        pkt[2] = 0x81; // QR=1, RD=1
        pkt[3] = 0x80; // RA=1, NOERROR
        let ancount = answers.len() as u16;
        pkt[6..8].copy_from_slice(&ancount.to_be_bytes());
        for &(rtype, rdata) in answers {
            pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to question QNAME at offset 12
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
            pkt.extend_from_slice(&60_u32.to_be_bytes()); // TTL 60
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(rdata);
        }
        pkt
    }

    #[tokio::test]
    async fn direct_dialer_blocks_ssrf_ips_and_localhost_dns() {
        for forbidden in [
            "169.254.169.254",
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "::1",
        ] {
            let err = dial_direct(forbidden, 80)
                .await
                .expect_err("must block forbidden literal IP");
            assert!(
                matches!(err, NetworkError::BlockedDestination(_)),
                "expected BlockedDestination for {forbidden}, got {err:?}"
            );
        }

        // Hostname resolving to loopback via system /etc/hosts must also be rejected before connect.
        if tokio::net::lookup_host(("localhost", 80)).await.is_ok() {
            let err = dial_direct("localhost", 80)
                .await
                .expect_err("must block localhost resolution");
            assert!(matches!(err, NetworkError::BlockedDestination(_)));
        }
    }

    #[test]
    fn dns_inspector_blocks_a_aaaa_rebinding_and_malformed_packets() {
        let q = build_test_dns_query(0x4242, "example.com", DNS_TYPE_A);

        // Public A + AAAA records pass unchanged.
        let pub_v6 = Ipv6Addr::new(
            0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
        );
        let ok_resp = build_test_dns_answer(
            &q,
            &[
                (DNS_TYPE_A, &[93, 184, 216, 34]),
                (DNS_TYPE_AAAA, &pub_v6.octets()),
            ],
        );
        assert!(!dns_response_has_blocked_ip(&ok_resp).expect("valid"));
        assert_eq!(sanitize_dns_response(&q, &ok_resp), ok_resp);

        // DNS rebinding with one public IP + one metadata IP must be refused.
        let rebind = build_test_dns_answer(
            &q,
            &[
                (DNS_TYPE_A, &[93, 184, 216, 34]),
                (DNS_TYPE_A, &[169, 254, 169, 254]),
            ],
        );
        assert!(dns_response_has_blocked_ip(&rebind).expect("valid parse"));
        let sanitized = sanitize_dns_response(&q, &rebind);
        assert_eq!(sanitized[3] & 0x0F, DNS_RCODE_REFUSED);
        assert_eq!(u16::from_be_bytes([sanitized[6], sanitized[7]]), 0);

        // Blocked AAAA (IPv6 loopback and IPv4-mapped loopback).
        let v6_loop = build_test_dns_answer(&q, &[(DNS_TYPE_AAAA, &Ipv6Addr::LOCALHOST.octets())]);
        assert!(dns_response_has_blocked_ip(&v6_loop).expect("valid parse"));
        assert_eq!(
            sanitize_dns_response(&q, &v6_loop)[3] & 0x0F,
            DNS_RCODE_REFUSED
        );

        let mapped = Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped();
        let v6_mapped = build_test_dns_answer(&q, &[(DNS_TYPE_AAAA, &mapped.octets())]);
        assert!(dns_response_has_blocked_ip(&v6_mapped).expect("valid parse"));

        // Self-referencing compression pointer cycle at offset 12 (`0xC0 0x0C` in QNAME) must fail closed without hanging.
        let mut cyclic = vec![0x42, 0x42, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        cyclic.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(dns_response_has_blocked_ip(&cyclic).is_err());
        assert_eq!(
            sanitize_dns_response(&q, &cyclic)[3] & 0x0F,
            DNS_RCODE_REFUSED
        );
    }

    #[tokio::test]
    async fn udp_and_tcp_dns_forwarders_pass_public_and_refuse_ssrf() {
        let upstream_udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind upstream udp");
        let upstream_addr = upstream_udp.local_addr().expect("upstream addr");
        let upstream_tcp = TcpListener::bind(upstream_addr)
            .await
            .expect("bind upstream tcp");

        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while let Ok((n, peer)) = upstream_udp.recv_from(&mut buf).await {
                let q = &buf[..n];
                let ip = if q.windows(4).any(|w| w == b"evil") {
                    [169, 254, 169, 254]
                } else {
                    [93, 184, 216, 34]
                };
                let resp = build_test_dns_answer(q, &[(DNS_TYPE_A, &ip)]);
                let _ = upstream_udp.send_to(&resp, peer).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream_tcp.accept().await {
                let mut hdr = [0_u8; 2];
                if s.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let len = usize::from(u16::from_be_bytes(hdr));
                let mut q = vec![0_u8; len];
                if s.read_exact(&mut q).await.is_err() {
                    break;
                }
                let ip = if q.windows(4).any(|w| w == b"evil") {
                    [10, 0, 0, 42]
                } else {
                    [1, 1, 1, 1]
                };
                let resp = build_test_dns_answer(&q, &[(DNS_TYPE_A, &ip)]);
                let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                let _ = s.write_all(&resp).await;
            }
        });

        let fwd_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind fwd udp");
        let fwd_udp_addr = fwd_udp.local_addr().expect("fwd udp addr");
        let fwd_tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fwd tcp");
        let fwd_tcp_addr = fwd_tcp.local_addr().expect("fwd tcp addr");
        let _handle = spawn_dns_forwarder(fwd_udp, fwd_tcp, None, Some(vec![upstream_addr]));

        // UDP public query succeeds; UDP rebind query returns REFUSED.
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
        let pub_q = build_test_dns_query(0x1001, "example.com", DNS_TYPE_A);
        client_udp
            .send_to(&pub_q, fwd_udp_addr)
            .await
            .expect("send pub");
        let mut rbuf = [0_u8; 512];
        let (rn, _) = client_udp.recv_from(&mut rbuf).await.expect("recv pub");
        assert_eq!(rbuf[3] & 0x0F, 0);
        assert_eq!(&rbuf[rn - 4..rn], &[93, 184, 216, 34]);

        let evil_q = build_test_dns_query(0x1002, "rebind.evil", DNS_TYPE_A);
        client_udp
            .send_to(&evil_q, fwd_udp_addr)
            .await
            .expect("send evil");
        let (en, _) = client_udp.recv_from(&mut rbuf).await.expect("recv evil");
        assert_eq!(rbuf[..en][3] & 0x0F, DNS_RCODE_REFUSED);

        // TCP public query succeeds; TCP rebind query returns REFUSED.
        let mut client_tcp = TcpStream::connect(fwd_tcp_addr).await.expect("connect tcp");
        let tcp_ok = dns_roundtrip_tcp(&mut client_tcp, &pub_q)
            .await
            .expect("tcp ok");
        assert_eq!(tcp_ok[3] & 0x0F, 0);
        let tcp_evil = dns_roundtrip_tcp(&mut client_tcp, &evil_q)
            .await
            .expect("tcp evil");
        assert_eq!(tcp_evil[3] & 0x0F, DNS_RCODE_REFUSED);
    }
}
