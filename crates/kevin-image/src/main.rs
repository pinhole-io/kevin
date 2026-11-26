//! CLI for building versioned Kevin desktop ext4 images, fetching kernels, and creating golden snapshots.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kevin_image::{
    BuildImageOptions, DEFAULT_KERNEL_VERSION, ImageManifest, build_image, capture_golden_snapshot,
    fetch_pinned_kernel,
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
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long, default_value = "/var/lib/kevin/images")]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 4096)]
        rootfs_size_mib: u64,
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
        #[arg(long, default_value_t = 8)]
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
            agent_bin,
            output_dir,
            rootfs_size_mib,
            kernel_version,
            existing_kernel,
        } => {
            let tag = ImageTag::parse(tag)?;
            let manifest = build_image(&BuildImageOptions {
                dockerfile,
                tag,
                agent_binary: agent_bin,
                output_dir,
                rootfs_size_mib,
                overlay_size_mib: 2048,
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
            let vmm = FirecrackerVmm::new(JailerConfig::default());
            let snap = capture_golden_snapshot(
                &vmm,
                &mut loaded,
                &manifest,
                vcpus,
                memory_mib,
                resolution,
                Duration::from_secs(settle_secs),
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
