//! Human takeover: pause agent input, mint an interactive live-view token, then release control.

use std::time::Duration;

use clap::Parser;
use kevin::{Client, Resolution, SessionSpec};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    image: String,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let client = match args.socket {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    let session = client
        .sessions()
        .create(
            SessionSpec::desktop(&args.image)
                .resolution(Resolution::WXGA)
                .ttl(Duration::from_secs(30 * 60)),
        )
        .await?;

    println!("Agent hit a login wall — handing interactive control to a human.");
    let view = session
        .live_view()
        .interactive()
        .ttl(Duration::from_secs(600))
        .await?;
    println!(
        "Open this noVNC WebSocket URL in a viewer: {}",
        view.ws_url()
    );
    println!("token_id={}", view.token_id());

    println!("Waiting 30s for human input (demo)...");
    tokio::time::sleep(Duration::from_secs(30)).await;

    session.release_human_control().await?;
    println!("Human released control; agent resumes.");

    session.terminate().await?;
    Ok(())
}
