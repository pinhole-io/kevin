//! Concurrent boot timing for the browser image and the coding image.
//!
//! `--case browser` waits until Chromium CDP accepts. `--case coding` waits until
//! the guest agent answers. `--case both` runs those two clocks one after the other.

use std::io::{Write, stdout};
use std::time::{Duration, Instant};

use clap::Parser;
use kevin::{Client, Error, ErrorCode, Resolution, Session, SessionSpec, WarmPoolTarget};

mod heartbeat;

use heartbeat::{boot_one, log_line, print_latency_block};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    /// Built-in image clock. Omit this to use `--image` and `--wait-browser`.
    #[arg(long, value_enum)]
    case: Option<BootCase>,
    /// Image tag used when `--case` is omitted.
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    image: String,
    /// Number of microVMs to create concurrently.
    #[arg(long, default_value_t = 50)]
    sessions: u32,
    #[arg(long, default_value_t = 2)]
    vcpus: u32,
    #[arg(long, default_value_t = 2048)]
    memory_mib: u32,
    /// Draw from the warm pool when ready VMs exist.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    warm_pool: bool,
    /// Keep sessions alive this long after create (then terminate).
    #[arg(long, default_value_t = 120)]
    ttl_secs: u64,
    /// Max time to wait for Chromium CDP after the guest agent is up.
    #[arg(long, default_value_t = 90)]
    browser_timeout_secs: u64,
    /// Wait for Chromium CDP. Set false for a headless coding image.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    wait_browser: bool,
}

const BROWSER_IMAGE: &str = "debian-xfce-chromium:2026.12";
const CODING_IMAGE: &str = "debian-coding:2026.12";

/// Which built-in image clock to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum BootCase {
    /// Desktop image. Ready when Chromium CDP accepts.
    Browser,
    /// Headless coding image. Ready when the guest agent answers.
    Coding,
    /// Browser clock, then the coding clock.
    Both,
}

struct Clock {
    label: &'static str,
    image: String,
    wait_browser: bool,
}

struct BootSample {
    index: u32,
    /// Time from start until `sessions.create` returns (guest agent ready).
    agent_ms: u64,
    /// Time from start until Chromium CDP accepted connections.
    browser_ms: u64,
    session: Session,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let client = match args.socket.as_deref() {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    let clocks = clocks_for(&args);
    log_line(&format!(
        "boot_timing: {} case(s), {} sessions each, warm_pool={}",
        clocks.len(),
        args.sessions,
        args.warm_pool
    ));
    for clock in clocks {
        if let Err(err) = run_clock(&client, &args, &clock).await {
            let _ = drain_warm_pool(&client, &args, &clock).await;
            return Err(err);
        }
    }
    Ok(())
}

fn clocks_for(args: &Args) -> Vec<Clock> {
    let browser = Clock {
        label: "browser",
        image: BROWSER_IMAGE.to_owned(),
        wait_browser: true,
    };
    let coding = Clock {
        label: "coding",
        image: CODING_IMAGE.to_owned(),
        wait_browser: false,
    };
    match args.case {
        Some(BootCase::Browser) => vec![browser],
        Some(BootCase::Coding) => vec![coding],
        Some(BootCase::Both) => vec![browser, coding],
        None => vec![Clock {
            label: if args.wait_browser {
                "browser"
            } else {
                "coding"
            },
            image: args.image.clone(),
            wait_browser: args.wait_browser,
        }],
    }
}

async fn run_clock(client: &Client, args: &Args, clock: &Clock) -> kevin::Result<()> {
    let goal = if clock.wait_browser {
        "Chromium CDP"
    } else {
        "guest agent"
    };
    log_line(&format!(
        "case={} image={} → wait for {goal} (sessions={}, warm_pool={}, browser_timeout={}s)",
        clock.label, clock.image, args.sessions, args.warm_pool, args.browser_timeout_secs
    ));

    if args.warm_pool
        && let Err(err) = fill_warm_pool(client, args, clock).await
    {
        let _ = drain_warm_pool(client, args, clock).await;
        return Err(err);
    }

    let wall_start = Instant::now();
    let mut handles = Vec::with_capacity(args.sessions as usize);
    for i in 0..args.sessions {
        let client = client.clone();
        let image = clock.image.clone();
        let warm_pool = args.warm_pool;
        let vcpus = args.vcpus;
        let memory_mib = args.memory_mib;
        let ttl = Duration::from_secs(args.ttl_secs);
        let browser_timeout = Duration::from_secs(args.browser_timeout_secs);
        let wait_browser = clock.wait_browser;
        handles.push(tokio::spawn(async move {
            boot_one(
                i,
                &client,
                &image,
                warm_pool,
                vcpus,
                memory_mib,
                ttl,
                browser_timeout,
                wait_browser,
            )
            .await
        }));
    }

    let mut samples = Vec::new();
    let mut failed = 0_usize;
    let mut finished = 0_usize;
    let total = args.sessions as usize;
    let label = clock.label;
    for handle in handles {
        match handle.await {
            Ok(Ok(sample)) => {
                finished += 1;
                log_line(&format!(
                    "[{label}] session[{}] ready agent_ms={} browser_ms={} id={} warm={} ({finished}/{total})",
                    sample.index,
                    sample.agent_ms,
                    sample.browser_ms,
                    sample.session.id(),
                    sample.session.from_warm_pool()
                ));
                samples.push(sample);
            }
            Ok(Err((i, err))) => {
                finished += 1;
                log_line(&format!(
                    "[{label}] session[{i}] fail ({finished}/{total}): {err}"
                ));
                failed += 1;
            }
            Err(err) => {
                finished += 1;
                log_line(&format!("[{label}] join error ({finished}/{total}): {err}"));
                failed += 1;
            }
        }
    }

    let wall_ms = wall_start.elapsed().as_millis() as u64;
    let mut agent_ms: Vec<u64> = samples.iter().map(|s| s.agent_ms).collect();
    let mut browser_ms: Vec<u64> = samples.iter().map(|s| s.browser_ms).collect();
    agent_ms.sort_unstable();
    browser_ms.sort_unstable();
    let ready = samples.len();

    println!();
    println!(
        "=== boot timing [{label}] {} (start → {goal}) ===",
        clock.image
    );
    println!("requested={}", args.sessions);
    println!("ready={ready}");
    println!("failed={failed}");
    println!("wall_ms={wall_ms}");
    print_latency_block("agent_ready", &agent_ms);
    if clock.wait_browser {
        print_latency_block("browser_loaded", &browser_ms);
    }
    if let Ok(load) = std::fs::read_to_string("/proc/loadavg") {
        println!("host_loadavg={}", load.trim());
    }
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines().take(3) {
            println!("{line}");
        }
    }

    let terminate_start = Instant::now();
    let mut term_handles = Vec::with_capacity(samples.len());
    for sample in samples {
        let i = sample.index;
        let session = sample.session;
        term_handles.push(tokio::spawn(async move {
            if let Err(err) = session.terminate().await {
                eprintln!("[{label}] session[{i}] terminate_fail: {err}");
            }
        }));
    }
    for handle in term_handles {
        let _ = handle.await;
    }
    println!(
        "terminate_wall_ms={}",
        terminate_start.elapsed().as_millis()
    );

    if args.warm_pool
        && let Err(err) = drain_warm_pool(client, args, clock).await
    {
        log_line(&format!("[{label}] warm pool drain failed: {err}"));
    }

    if failed > 0 {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "[{label}] {failed} of {} sessions failed before the guest was ready",
                args.sessions
            ),
            false,
        ));
    }
    Ok(())
}

fn pool_target(args: &Args, clock: &Clock, min_size: u32, max_size: u32) -> WarmPoolTarget {
    WarmPoolTarget {
        image: clock.image.clone(),
        min_size,
        max_size,
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        resolution: Resolution::WXGA,
    }
}

async fn fill_warm_pool(client: &Client, args: &Args, clock: &Clock) -> kevin::Result<()> {
    let started = Instant::now();
    client
        .warm_pool()
        .configure(vec![pool_target(args, clock, args.sessions, args.sessions)])
        .await?;
    let deadline = Instant::now() + Duration::from_secs(u64::from(args.sessions) * 30 + 120);
    loop {
        let status = client.warm_pool().status().await?;
        let ready = status
            .images
            .iter()
            .find(|image| image.image == clock.image)
            .map(|image| image.ready)
            .unwrap_or(0);
        let warming = status
            .images
            .iter()
            .find(|image| image.image == clock.image)
            .map(|image| image.warming)
            .unwrap_or(0);
        log_line(&format!(
            "[{}] warm pool ready={ready} warming={warming} want={} elapsed_ms={}",
            clock.label,
            args.sessions,
            started.elapsed().as_millis()
        ));
        if ready >= args.sessions {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorCode::Internal,
                format!(
                    "warm pool reached {ready} of {} ready VMs before the deadline",
                    args.sessions
                ),
                false,
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Keep the ready VMs, but do not refill while the burst acquires them.
    client
        .warm_pool()
        .configure(vec![pool_target(args, clock, 0, args.sessions)])
        .await?;
    log_line(&format!(
        "[{}] warm pool full in {}ms",
        clock.label,
        started.elapsed().as_millis()
    ));
    Ok(())
}

async fn drain_warm_pool(client: &Client, args: &Args, clock: &Clock) -> kevin::Result<()> {
    client
        .warm_pool()
        .configure(vec![pool_target(args, clock, 0, 0)])
        .await?;
    Ok(())
}
