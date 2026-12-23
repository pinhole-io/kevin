//! `kevind` — host daemon owning Firecracker desktop microVMs for the Kevin SDK.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use kevin_proto::v1::kevin_daemon_server::KevinDaemonServer;
use kevin_vmm::{FakeVmm, FirecrackerVmm, JailerConfig, resolve_parent_cgroup};
use kevind::gateway::{ViewTokenStore, start_gateway};
use kevind::images::ImageCatalog;
use kevind::observability::MetricsRegistry;
use kevind::server::DaemonService;
use kevind::sessions::SessionManager;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(name = "kevind", about = "Kevin Firecracker host daemon")]
struct Cli {
    /// Unix domain socket path for the gRPC API.
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<PathBuf>,

    /// Durable state, artifacts, images, and profiles directory.
    #[arg(long, env = "KEVIN_DATA_DIR", default_value = "/var/lib/kevin")]
    data_dir: PathBuf,

    /// Bind address for localhost CDP / noVNC / Prometheus gateways.
    #[arg(long, default_value = "127.0.0.1:0")]
    gateway_addr: SocketAddr,

    /// Maximum concurrent sessions on this host.
    #[arg(long, default_value_t = 50)]
    max_sessions: u32,

    /// Use `FakeVmm` instead of Firecracker (for local tests without `/dev/kvm`).
    #[arg(long, default_value_t = false)]
    fake_vmm: bool,

    /// Run `firecracker` without `jailer` (local unprivileged bring-up only).
    ///
    /// Default: on when the process is not root. Production hosts must run as root
    /// so `jailer` confinement stays enabled (`--bare-vmm=false`).
    #[arg(
        long,
        env = "KEVIN_BARE_VMM",
        default_value_t = !is_running_as_root(),
        action = clap::ArgAction::Set
    )]
    bare_vmm: bool,

    /// Create real Linux network namespaces (`ip netns`). Requires root.
    ///
    /// Default: on when the process is root.
    #[arg(
        long,
        env = "KEVIN_REAL_NETNS",
        default_value_t = is_running_as_root(),
        action = clap::ArgAction::Set
    )]
    real_netns: bool,

    /// Path to the `firecracker` binary (default: search `$PATH`, then `~/.local/bin`).
    #[arg(long, env = "KEVIN_FIRECRACKER")]
    firecracker_bin: Option<PathBuf>,

    /// Path to the `jailer` binary (default: search `$PATH`, then `~/.local/bin`).
    #[arg(long, env = "KEVIN_JAILER")]
    jailer_bin: Option<PathBuf>,

    /// Jailer UID for Firecracker processes (default: current UID).
    #[arg(long, default_value_t = default_jailer_uid())]
    jailer_uid: u32,

    /// Jailer GID for Firecracker processes (default: current GID).
    #[arg(long, default_value_t = default_jailer_gid())]
    jailer_gid: u32,

    /// Parent cgroup v2 path relative to `/sys/fs/cgroup` (default: auto-detect).
    #[arg(long, env = "KEVIN_PARENT_CGROUP")]
    parent_cgroup: Option<String>,

    /// Artifact retention TTL in seconds.
    #[arg(long, default_value_t = 86_400)]
    artifact_ttl_secs: u64,

    /// Warm pool refill interval in milliseconds.
    /// Gap between warm-pool refill attempts. The spawn itself is the limiter.
    #[arg(long, default_value_t = 200)]
    pool_refill_ms: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let socket_path = resolve_socket(cli.socket);
    let data_dir = cli.data_dir;
    tokio::fs::create_dir_all(&data_dir).await?;
    tokio::fs::create_dir_all(data_dir.join("images")).await?;
    tokio::fs::create_dir_all(data_dir.join("vms")).await?;

    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
        }
    }
    if socket_path.exists() {
        tokio::fs::remove_file(&socket_path).await?;
    }

    let metrics = Arc::new(MetricsRegistry::default());
    let tokens = ViewTokenStore::default();
    let cancel = tokio_util::sync::CancellationToken::new();

    let gateway = start_gateway(
        cli.gateway_addr,
        tokens.clone(),
        Arc::clone(&metrics),
        cancel.clone(),
    )
    .await?;
    info!(%gateway.bind_addr, "localhost CDP/noVNC/metrics gateway listening");

    let images = ImageCatalog::new(data_dir.join("images"));
    match images.reload().await {
        Ok(n) => info!(images = n, "loaded desktop image catalog"),
        Err(err) => warn!("image catalog reload failed: {err}"),
    }

    let vmm: Arc<dyn kevin_vmm::Vmm> = if cli.fake_vmm || !PathBuf::from("/dev/kvm").exists() {
        if !cli.fake_vmm {
            warn!("/dev/kvm missing; falling back to FakeVmm");
        }
        Arc::new(FakeVmm::new(data_dir.join("vms")))
    } else {
        let firecracker_bin = cli
            .firecracker_bin
            .unwrap_or_else(|| which_bin("firecracker"));
        let jailer_bin = cli.jailer_bin.unwrap_or_else(|| which_bin("jailer"));
        info!(
            firecracker = %firecracker_bin.display(),
            jailer = %jailer_bin.display(),
            "using Firecracker VMM"
        );
        if !jailer_bin.is_file() {
            return Err(format!(
                "jailer binary not found at {} (install the sibling binary from the Firecracker release, or set --jailer-bin / KEVIN_JAILER)",
                jailer_bin.display()
            )
            .into());
        }
        if !firecracker_bin.is_file() {
            return Err(format!(
                "firecracker binary not found at {} (set --firecracker-bin / KEVIN_FIRECRACKER)",
                firecracker_bin.display()
            )
            .into());
        }
        let chroot_base_dir = data_dir.join("jailer");
        tokio::fs::create_dir_all(&chroot_base_dir).await?;
        let parent_cgroup = match cli.parent_cgroup {
            Some(path) => path,
            None if cli.bare_vmm => String::new(),
            None => resolve_parent_cgroup()?,
        };
        let jailer_config = JailerConfig {
            firecracker_bin,
            jailer_bin,
            chroot_base_dir: chroot_base_dir.clone(),
            parent_cgroup: if parent_cgroup.is_empty() {
                "kevin.slice".to_owned()
            } else {
                parent_cgroup.clone()
            },
            ..JailerConfig::default()
        };
        if cli.bare_vmm {
            warn!(
                chroot = %chroot_base_dir.display(),
                "bare Firecracker mode: jailer/cgroup/netns confinement disabled (local unprivileged only)"
            );
            Arc::new(FirecrackerVmm::bare(jailer_config))
        } else {
            info!(
                %parent_cgroup,
                jailer_uid = cli.jailer_uid,
                jailer_gid = cli.jailer_gid,
                chroot = %chroot_base_dir.display(),
                "jailer confinement"
            );
            Arc::new(FirecrackerVmm::new(jailer_config))
        }
    };

    let manager = SessionManager::bootstrap(
        vmm,
        &data_dir,
        images,
        gateway,
        tokens,
        metrics,
        cli.real_netns,
        cli.max_sessions,
        cli.jailer_uid,
        cli.jailer_gid,
    )
    .await?;

    manager
        .pool
        .clone()
        .spawn_refiller(cancel.clone(), Duration::from_millis(cli.pool_refill_ms));
    manager.spawn_maintenance(cancel.clone(), Duration::from_secs(cli.artifact_ttl_secs));

    let listener = UnixListener::bind(&socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if is_running_as_root()
            && let Some((uid, gid)) = sudo_owner_ids()
        {
            let _ = std::os::unix::fs::chown(&socket_path, Some(uid), Some(gid));
            if let Some(parent) = socket_path.parent() {
                let _ = std::os::unix::fs::chown(parent, Some(uid), Some(gid));
            }
        }
        let _ =
            tokio::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)).await;
    }
    info!(socket = %socket_path.display(), "kevind gRPC listening");

    let incoming = UnixListenerStream::new(listener);
    let service = KevinDaemonServer::new(DaemonService::new(Arc::clone(&manager)))
        .max_decoding_message_size(32 * 1024 * 1024)
        .max_encoding_message_size(32 * 1024 * 1024);

    let shutdown_cancel = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("shutdown signal received");
        shutdown_cancel.cancel();
    });

    Server::builder()
        .add_service(service)
        .serve_with_incoming_shutdown(incoming, async move {
            cancel.cancelled().await;
        })
        .await?;

    manager.pool.drain().await;
    info!("kevind stopped");
    Ok(())
}

fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        rustix::process::geteuid().is_root()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn default_jailer_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        10_000
    }
}

fn default_jailer_gid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getgid().as_raw()
    }
    #[cfg(not(unix))]
    {
        10_000
    }
}

fn sudo_owner_ids() -> Option<(u32, u32)> {
    let uid = std::env::var("SUDO_UID").ok()?.parse::<u32>().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse::<u32>().ok()?;
    (uid != 0).then_some((uid, gid))
}

fn which_bin(name: &str) -> PathBuf {
    let mut search = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in path.to_string_lossy().split(':') {
            if !dir.is_empty() {
                search.push(PathBuf::from(dir));
            }
        }
    }
    // cargo/just often inherit a PATH without ~/.local/bin; always probe it.
    if let Some(home) = std::env::var_os("HOME") {
        search.push(PathBuf::from(home).join(".local/bin"));
    }
    if let Ok(user) = std::env::var("SUDO_USER")
        && !user.is_empty()
        && !user.contains('/')
    {
        search.push(PathBuf::from("/home").join(user).join(".local/bin"));
    }
    search.push(PathBuf::from("/usr/local/bin"));
    search.push(PathBuf::from("/usr/bin"));

    for dir in search {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(format!("/usr/local/bin/{name}"))
}

fn resolve_socket(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Ok(path) = std::env::var("KEVIN_SOCKET")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime.is_empty()
    {
        return PathBuf::from(runtime).join("kevin/kevin.sock");
    }
    PathBuf::from("/run/kevin/kevin.sock")
}
