//! 50-session continuous churn soak for Gate 4 leak detection.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use kevin::{Action, Client, Recording, Resolution, SessionSpec};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    image: String,
    #[arg(long, default_value_t = 50)]
    sessions: u32,
    #[arg(long, default_value_t = 86_400)]
    duration_secs: u64,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let client = match args.socket {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    let created = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.duration_secs);

    let mut workers = Vec::new();
    for worker_id in 0..args.sessions {
        let client = client.clone();
        let image = args.image.clone();
        let created = Arc::clone(&created);
        let failed = Arc::clone(&failed);
        workers.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                match run_one_cycle(&client, &image).await {
                    Ok(()) => {
                        created.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        failed.fetch_add(1, Ordering::Relaxed);
                        eprintln!("worker[{worker_id}] cycle failed: {err}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }));
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    while Instant::now() < deadline {
        ticker.tick().await;
        println!(
            "soak progress created={} failed={} elapsed_secs={}",
            created.load(Ordering::Relaxed),
            failed.load(Ordering::Relaxed),
            started.elapsed().as_secs()
        );
    }

    for w in workers {
        let _ = w.await;
    }
    println!(
        "soak complete created={} failed={}",
        created.load(Ordering::Relaxed),
        failed.load(Ordering::Relaxed)
    );
    Ok(())
}

async fn run_one_cycle(client: &Client, image: &str) -> kevin::Result<()> {
    let session = client
        .sessions()
        .create(
            SessionSpec::desktop(image)
                .vcpus(2)
                .memory_mib(2048)
                .resolution(Resolution::WXGA)
                .warm_pool(true)
                .ttl(Duration::from_secs(10 * 60))
                .record(Recording::screenshots_only()),
        )
        .await?;

    let _ = session.screenshot().await?;
    session.act(Action::mouse_move(100, 100)).await?;
    session.act(Action::left_click(100, 100)).await?;
    let _ = session.exec(["true"]).await?;
    let snap = session.snapshot().await?;
    let restored = client.sessions().restore(&snap).await?;
    restored.terminate().await?;
    session.terminate().await?;
    Ok(())
}
