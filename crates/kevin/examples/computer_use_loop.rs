//! Computer-use loop: acquire a session, screenshot, click, type, screenshot again.

use std::time::Duration;

use clap::Parser;
use kevin::{Action, Client, Recording, Resolution, SessionSpec};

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
                .vcpus(2)
                .memory_mib(2048)
                .resolution(Resolution::WXGA)
                .warm_pool(true)
                .ttl(Duration::from_secs(15 * 60))
                .record(Recording::video().screenshot_per_action()),
        )
        .await?;

    let shot = session.screenshot().await?;
    println!(
        "screenshot {}x{} ({} bytes)",
        shot.width,
        shot.height,
        shot.data.len()
    );

    session
        .act(Action::left_click(shot.width / 2, shot.height / 2))
        .await?;
    session.act(Action::type_text("hello from kevin")).await?;
    session.act(Action::key("ctrl+l")).await?;

    let shot2 = session.screenshot().await?;
    println!(
        "post-action screenshot {}x{} ({} bytes)",
        shot2.width,
        shot2.height,
        shot2.data.len()
    );

    session.terminate().await?;
    Ok(())
}
