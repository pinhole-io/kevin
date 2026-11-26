//! CLI for building versioned Kevin desktop ext4 images, fetching kernels, and creating golden snapshots.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kevin_image::{
    BuildImageOptions, DEFAULT_KERNEL_VERSION, GoldenSnapshotOptions, ImageManifest, ImageVariant,
    build_image, capture_golden_snapshot, fetch_pinned_kernel,
};
use kevin_proto::{ImageTag, Resolution};
use kevin_vmm::{FirecrackerVmm, JailerConfig};

#[derive(Debug, Parser)]
#[command(
    name = "kevin-image",
    about = "Build and manage Kevin desktop microVM images"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Build a versioned ext4 rootfs image from a Dockerfile and static kevin-agent binary.
    Build {
        #[arg(long)]
        dockerfile: PathBuf,
        #[arg(long)]
        tag: String,
        /// Workload baked into the image. `browser` and `workstation` wait for CDP; `coding` waits for the agent.
        #[arg(long, value_enum, default_value_t = CliImageVariant::Browser)]
        variant: CliImageVariant,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long, default_value = "/var/lib/kevin/images")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 4096)]
        rootfs_size_mib: u64,
        #[arg(long, default_value_t = 2048)]
        overlay_size_mib: u64,
        #[arg(long, default_value = DEFAULT_KERNEL_VERSION)]
        kernel_version: String,
        #[arg(long)]
        existing_kernel: Option<PathBuf>,
    },
    /// Download a pinned Firecracker x86_64 vmlinux kernel.
    FetchKernel {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = DEFAULT_KERNEL_VERSION)]
        kernel_version: String,
        #[arg(long)]
        url: Option<String>,
    },
    /// Boot an image under Firecracker and capture its golden warm-pool snapshot.
    GoldenSnapshot {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value_t = 2)]
        vcpus: u32,
        #[arg(long, default_value_t = 2048)]
        memory_mib: u32,
        #[arg(long, default_value_t = 1280)]
        width: u32,
        #[arg(long, default_value_t = 800)]
        height: u32,
        /// Seconds to wait for Chromium CDP before snapshotting.
        #[arg(long, default_value_t = 90)]
        settle_secs: u64,
    },
    /// Print JSON metadata for a built image manifest.
    Inspect {
        #[arg(long)]
        manifest: PathBuf,
    },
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
    match cli.command {
        Commands::Build {
            dockerfile,
            tag,
            variant,
            agent_bin,
            output_dir,
            rootfs_size_mib,
            overlay_size_mib,
            kernel_version,
            existing_kernel,
        } => {
            let tag = ImageTag::parse(tag)?;
            let manifest = build_image(&BuildImageOptions {
                dockerfile,
                tag,
                variant: variant.into(),
                agent_binary: agent_bin,
                output_dir,
                rootfs_size_mib,
                overlay_size_mib,
                profile_size_mib: 512,
                kernel_version,
                existing_kernel,
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Commands::FetchKernel {
            output,
            kernel_version,
            url,
        } => {
            fetch_pinned_kernel(&output, &kernel_version, url.as_deref()).await?;
            println!("fetched kernel to {}", output.display());
        }
        Commands::GoldenSnapshot {
            manifest,
            vcpus,
            memory_mib,
            width,
            height,
            settle_secs,
        } => {
            let mut loaded = ImageManifest::load(&manifest).await?;
            let resolution = Resolution::new(width, height).validate()?;
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let chroot = home.join(".local/share/kevin/jailer");
            tokio::fs::create_dir_all(&chroot).await?;
            let vmm = FirecrackerVmm::bare(JailerConfig {
                firecracker_bin: which_bin("firecracker"),
                jailer_bin: which_bin("jailer"),
                chroot_base_dir: chroot,
                ..JailerConfig::default()
            });
            let snap = capture_golden_snapshot(
                &vmm,
                &mut loaded,
                &manifest,
                &GoldenSnapshotOptions {
                    vcpus,
                    memory_mib,
                    resolution,
                    settle_wait: Duration::from_secs(settle_secs),
                    wait_until_ready: true,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&snap)?);
        }
        Commands::Inspect { manifest } => {
            let loaded = ImageManifest::load(&manifest).await?;
            println!("{}", serde_json::to_string_pretty(&loaded)?);
        }
    }
    Ok(())
}

/// CLI spelling of [`ImageVariant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CliImageVariant {
    Browser,
    Coding,
    Workstation,
}

impl From<CliImageVariant> for ImageVariant {
    fn from(value: CliImageVariant) -> Self {
        match value {
            CliImageVariant::Browser => ImageVariant::Browser,
            CliImageVariant::Coding => ImageVariant::Coding,
            CliImageVariant::Workstation => ImageVariant::Workstation,
        }
    }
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
    if let Some(home) = std::env::var_os("HOME") {
        search.push(PathBuf::from(home).join(".local/bin"));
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
