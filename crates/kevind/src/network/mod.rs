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

mod dns;
mod handshake_transparent;
mod netn;
mod target;

#[cfg(test)]
use dns::dns_roundtrip_tcp;
pub(crate) use dns::spawn_dns_forwarder_with_cancel;
pub use dns::{dns_response_has_blocked_ip, sanitize_dns_response, spawn_dns_forwarder};
pub(crate) use handshake_transparent::spawn_transparent_forwarder_with_cancel;
pub use handshake_transparent::{
    ProxyForwarderHandle, http_connect_handshake, socks5_handshake, spawn_transparent_forwarder,
};
pub use netn::{bind_listener_in_netns, bind_udp_in_netns, dial_direct};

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

#[cfg(test)]
mod tests;
