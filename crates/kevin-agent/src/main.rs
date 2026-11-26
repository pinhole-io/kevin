//! Binary entrypoint for `kevin-agent` inside the guest Firecracker microVM.

use std::sync::Arc;

use clap::Parser;
use kevin_agent::vsock::{AgentConfig, run_vsock_agent};
use kevin_agent::x11::X11Desktop;
use kevin_proto::{VSOCK_CALLBACK_PORT, VSOCK_CDP_PORT, VSOCK_RPC_PORT, VSOCK_VNC_PORT};

#[derive(Debug, Parser)]
#[command(
    name = "kevin-agent",
    about = "Guest agent for Kevin Firecracker microVMs"
)]
struct Cli {
    #[arg(long, default_value = ":1")]
    display: String,
    #[arg(long, default_value = "127.0.0.1:9222")]
    cdp_addr: String,
    #[arg(long, default_value = "127.0.0.1:5900")]
    vnc_addr: String,
    #[arg(long, default_value_t = VSOCK_RPC_PORT)]
    rpc_port: u32,
    #[arg(long, default_value_t = VSOCK_CDP_PORT)]
    cdp_port: u32,
    #[arg(long, default_value_t = VSOCK_VNC_PORT)]
    vnc_port: u32,
    #[arg(long, default_value_t = VSOCK_CALLBACK_PORT)]
    callback_port: u32,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let desktop = Arc::new(X11Desktop::new(&cli.display));
    run_vsock_agent(
        AgentConfig {
            display: cli.display,
            cdp_addr: cli.cdp_addr,
            vnc_addr: cli.vnc_addr,
            rpc_port: cli.rpc_port,
            cdp_port: cli.cdp_port,
            vnc_port: cli.vnc_port,
            callback_port: cli.callback_port,
        },
        desktop,
    )
    .await?;
    Ok(())
}
