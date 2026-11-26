//! Branching exploration: snapshot before a risky step, fork two sessions, keep one path.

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
                .resolution(Resolution::WXGA)
                .ttl(Duration::from_secs(30 * 60)),
        )
        .await?;

    session.act(Action::type_text("before risky step")).await?;
    let snap = session.snapshot().await?;
    println!("snapshot={}", snap.as_str());

    let forks = client
        .sessions()
        .fork(
            &snap,
            2,
            Duration::from_secs(30 * 60),
            None,
            Recording::none(),
        )
        .await?;
    println!("forked {} sessions", forks.len());

    for (i, fork) in forks.iter().enumerate() {
        fork.act(Action::type_text(format!(" path-{i}"))).await?;
        let shot = fork.screenshot().await?;
        println!(
            "fork[{}] session={} screenshot={}x{}",
            i,
            fork.id(),
            shot.width,
            shot.height
        );
    }

    for fork in forks.iter().skip(1) {
        fork.terminate().await?;
    }
    session.terminate().await?;
    if let Some(keeper) = forks.first() {
        println!("keeping {}", keeper.id());
        keeper.terminate().await?;
    }
    Ok(())
}
