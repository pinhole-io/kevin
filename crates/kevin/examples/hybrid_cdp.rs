//! Hybrid browser task: CDP navigate plus pixel fallback for native UI.

use std::time::Duration;

use clap::Parser;
use kevin::{Action, Client, Resolution, SessionSpec};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    image: String,
    #[arg(long, default_value = "https://example.com")]
    url: String,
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
                .ttl(Duration::from_secs(20 * 60))
                .warm_pool(true),
        )
        .await?;

    let cdp = session.browser().cdp_ws_url().await?;
    println!("CDP WebSocket URL (hand to chromiumoxide / Playwright): {cdp}");
    println!("Navigate guest Chromium to {}", args.url);

    // Pixel fallback for file pickers / canvas / native dialogs.
    session.act(Action::key("ctrl+l")).await?;
    session.act(Action::type_text(&args.url)).await?;
    session.act(Action::key("Return")).await?;
    let _ = session
        .wait_for_settle(Duration::from_millis(500), Duration::from_secs(10))
        .await?;

    let downloads = session.exec(["ls", "-la", "/home/agent/Downloads"]).await?;
    println!(
        "downloads exit={} stdout=\n{}",
        downloads.exit_code,
        String::from_utf8_lossy(&downloads.stdout)
    );

    session.terminate().await?;
    Ok(())
}
