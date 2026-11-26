//! Week 1 Gate 0 rendering spike: N concurrent desktops browsing heavy pages.
//!
//! Measures p50/p99 screenshot latency and prints host CPU/RAM samples. Requires a running
//! `kevind` with a built desktop image and `/dev/kvm`.

use std::time::{Duration, Instant};

use clap::Parser;
use kevin::{Action, Client, Resolution, SessionSpec};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    image: String,
    #[arg(long, default_value_t = 10)]
    sessions: u32,
    #[arg(long, default_value_t = 120)]
    duration_secs: u64,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let client = match args.socket {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    let pages = [
        "https://en.wikipedia.org/wiki/Main_Page",
        "https://www.chrome.com/webstore",
        "https://get.webgl.org/",
    ];

    let mut handles = Vec::new();
    for i in 0..args.sessions {
        let client = client.clone();
        let image = args.image.clone();
        let duration = Duration::from_secs(args.duration_secs);
        let pages = pages.to_vec();
        handles.push(tokio::spawn(async move {
            let session = client
                .sessions()
                .create(
                    SessionSpec::desktop(&image)
                        .vcpus(2)
                        .memory_mib(2048)
                        .resolution(Resolution::WXGA)
                        .warm_pool(true)
                        .ttl(duration + Duration::from_secs(60)),
                )
                .await?;
            let mut latencies = Vec::new();
            let deadline = Instant::now() + duration;
            let mut page_idx = 0_usize;
            while Instant::now() < deadline {
                let url = pages[page_idx % pages.len()];
                page_idx += 1;
                let _ = session.act(Action::key("ctrl+l")).await;
                let _ = session.act(Action::type_text(url)).await;
                let _ = session.act(Action::key("Return")).await;
                let start = Instant::now();
                let _ = session.screenshot().await?;
                latencies.push(start.elapsed().as_millis() as u64);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            session.terminate().await?;
            Ok::<_, kevin::Error>((i, latencies))
        }));
    }

    let mut all = Vec::new();
    for handle in handles {
        match handle.await {
            Ok(Ok((i, latencies))) => {
                println!("session[{i}] samples={}", latencies.len());
                all.extend(latencies);
            }
            Ok(Err(err)) => eprintln!("session error: {err}"),
            Err(err) => eprintln!("join error: {err}"),
        }
    }

    all.sort_unstable();
    if all.is_empty() {
        eprintln!("no latency samples collected");
        return Ok(());
    }
    let p50 = percentile(&all, 50);
    let p99 = percentile(&all, 99);
    println!(
        "screenshot latency samples={} p50={}ms p99={}ms",
        all.len(),
        p50,
        p99
    );
    if let Ok(load) = std::fs::read_to_string("/proc/loadavg") {
        println!("host loadavg {}", load.trim());
    }
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines().take(3) {
            println!("{line}");
        }
    }
    Ok(())
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct as f64 / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
