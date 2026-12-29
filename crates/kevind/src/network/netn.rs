use super::*;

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

/// Binds a non-blocking TCP listener inside `netns_path` on a dedicated thread using `setns(CLONE_NEWNET)`
/// without affecting any Tokio worker thread's network namespace.
pub fn bind_listener_in_netns(
    netns_path: &Path,
    addr: SocketAddr,
) -> Result<std::net::TcpListener, NetworkError> {
    let netns_path = netns_path.to_path_buf();
    std::thread::spawn(move || -> Result<std::net::TcpListener, NetworkError> {
        use std::os::fd::AsFd;
        let ns_file = std::fs::File::open(&netns_path)?;
        rustix::thread::move_into_link_name_space(
            ns_file.as_fd(),
            Some(rustix::thread::LinkNameSpaceType::Network),
        )
        .map_err(io::Error::from)?;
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
        use std::os::fd::AsFd;
        let ns_file = std::fs::File::open(&netns_path)?;
        rustix::thread::move_into_link_name_space(
            ns_file.as_fd(),
            Some(rustix::thread::LinkNameSpaceType::Network),
        )
        .map_err(io::Error::from)?;
        let socket = std::net::UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })
    .join()
    .map_err(|_| NetworkError::Proxy("netns UDP bind thread panicked".to_owned()))?
}

/// Extracts `SO_ORIGINAL_DST` from a netfilter-redirected IPv4 TCP socket.
#[cfg(target_os = "linux")]
pub(super) fn original_dst_v4(stream: &TcpStream) -> Option<SocketAddrV4> {
    rustix::net::sockopt::ip_original_dst(stream).ok()
}

#[cfg(not(target_os = "linux"))]
pub(super) fn original_dst_v4(_stream: &TcpStream) -> Option<SocketAddrV4> {
    None
}

pub(super) async fn run_net_cmd(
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
