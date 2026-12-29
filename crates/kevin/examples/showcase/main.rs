//! End-to-end showcase for the Kevin SDK against a running `kevind`.
//!
//! Suites cover the browser, live view, encrypted profiles, the coding
//! pipeline, live forks, pause and resume, and the warm pool.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use clap::Parser;
use kevin::{
    Action, Client, Error, ErrorCode, ExecCommand, ImageFormat, ProfileId, Recording, Rect,
    Resolution, ScreenshotOptions, Session, SessionSpec, WarmPoolTarget,
};
use url::Url;

mod pool;

use pool::{
    body_after_headers, coding, coding_fork, desktop, fail, http_get, lifecycle, profile_session,
    wait_ready, warm_pool,
};

const PROFILE_NAME: &str = "showcase-profile";
const SUITES: &[&str] = &[
    "browser",
    "live-view",
    "profiles",
    "coding-pipeline",
    "coding-fork",
    "lifecycle",
    "warm-pool",
];

#[derive(Debug, Parser)]
struct Args {
    /// Unix socket for `kevind`. Defaults to `KEVIN_SOCKET`.
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-xfce-chromium:2026.12")]
    browser_image: String,
    #[arg(long, default_value = "debian-coding:2026.12")]
    coding_image: String,
    /// `all`, or a comma-separated subset of the suite names.
    #[arg(long, default_value = "all")]
    only: String,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let selected = parse_suites(&args.only)?;
    let client = match args.socket.as_deref() {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    let mut failures = Vec::new();
    for name in selected {
        let started = Instant::now();
        match run_suite(&client, &args, name).await {
            Ok(()) => {
                println!("PASS {name} {}ms", started.elapsed().as_millis());
            }
            Err(err) => {
                println!("FAIL {name} {}ms: {err}", started.elapsed().as_millis());
                failures.push(format!("{name}: {err}"));
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(fail(failures.join("; ")))
    }
}

fn parse_suites(only: &str) -> kevin::Result<Vec<&'static str>> {
    let raw = only.trim();
    if raw.is_empty() || raw == "all" {
        return Ok(SUITES.to_vec());
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let name = part.trim();
        let known = SUITES
            .iter()
            .copied()
            .find(|suite| *suite == name)
            .ok_or_else(|| {
                fail(format!(
                    "unknown suite `{name}`; expected all or {}",
                    SUITES.join(", ")
                ))
            })?;
        if !out.contains(&known) {
            out.push(known);
        }
    }
    if out.is_empty() {
        return Err(fail("select at least one suite"));
    }
    Ok(out)
}

async fn run_suite(client: &Client, args: &Args, name: &str) -> kevin::Result<()> {
    match name {
        "browser" => browser(client, args).await,
        "live-view" => live_view(client, args).await,
        "profiles" => profiles(client, args).await,
        "coding-pipeline" => coding_pipeline(client, args).await,
        "coding-fork" => coding_fork(client, args).await,
        "lifecycle" => lifecycle(client, args).await,
        "warm-pool" => warm_pool(client, args).await,
        _ => Err(fail(format!("unknown suite `{name}`"))),
    }
}

async fn browser(client: &Client, args: &Args) -> kevin::Result<()> {
    let session = client
        .sessions()
        .create(
            SessionSpec::desktop(&args.browser_image)
                .warm_pool(false)
                .record(Recording::screenshots_only()),
        )
        .await?;
    session
        .run_and_terminate(|session| async move {
            wait_ready(&session).await?;
            let info = session.browser().info().await?;
            let body = http_get(&info.cdp_http_url)?;
            let parsed: serde_json::Value = serde_json::from_str(body_after_headers(&body))
                .map_err(|err| fail(format!("CDP /json/version is not JSON: {err}")))?;
            if !parsed.is_object() {
                return Err(fail("CDP /json/version did not return a JSON object"));
            }

            session.browser().restart(None).await?;
            wait_ready(&session).await?;

            let full = session.screenshot().await?;
            if full.data.len() < 8 || full.width == 0 || full.height == 0 {
                return Err(fail("full screenshot was empty"));
            }
            if !matches!(full.format, ImageFormat::Png) {
                return Err(fail("full screenshot was not a PNG"));
            }
            let cropped = session
                .screenshot_with(ScreenshotOptions::jpeg(80).region(Rect {
                    x: 0,
                    y: 0,
                    width: 200,
                    height: 120,
                }))
                .await?;
            if cropped.data.len() < 4 || !matches!(cropped.format, ImageFormat::Jpeg { .. }) {
                return Err(fail("cropped screenshot was not a JPEG"));
            }

            session.act(Action::left_click(40, 40)).await?;
            let marker = "kevin-showcase-clipboard";
            session.write_clipboard(marker).await?;
            let round_trip = session.read_clipboard().await?;
            if round_trip != marker {
                return Err(fail(format!(
                    "clipboard round trip returned `{round_trip}`"
                )));
            }

            let artifacts = session.artifacts().await?;
            if !std::path::Path::new(&artifacts.events_jsonl_path).is_file() {
                return Err(fail(format!(
                    "events.jsonl is missing at {}",
                    artifacts.events_jsonl_path
                )));
            }
            if artifacts.screenshot_paths.is_empty() {
                return Err(fail("artifacts listed no screenshots"));
            }
            for path in &artifacts.screenshot_paths {
                if !std::path::Path::new(path).is_file() {
                    return Err(fail(format!("screenshot artifact is missing at {path}")));
                }
            }
            Ok(())
        })
        .await
}

async fn live_view(client: &Client, args: &Args) -> kevin::Result<()> {
    let session = desktop(client, args).await?;
    session
        .run_and_terminate(|session| async move {
            wait_ready(&session).await?;
            let view = session.live_view().view_only().create().await?;
            if view.interactive() || view.ws_url().is_empty() {
                return Err(fail("view-only token was not read only"));
            }
            let interactive = session.live_view().interactive().create().await?;
            if !interactive.interactive() || interactive.ws_url().is_empty() {
                return Err(fail("interactive token did not grant control"));
            }
            match session.act(Action::left_click(20, 20)).await {
                Ok(_) => return Err(fail("act succeeded while a human holds control")),
                Err(err) if err.code() == ErrorCode::HumanInControl => {}
                Err(err) => return Err(err),
            }
            session.release_human_control().await?;
            session.act(Action::left_click(24, 24)).await?;
            Ok(())
        })
        .await
}

async fn profiles(client: &Client, args: &Args) -> kevin::Result<()> {
    let profile = ProfileId::parse(PROFILE_NAME)?;
    let _ = client.profiles().delete(&profile).await;
    let first = profile_session(client, args).await?;
    let write = async {
        first
            .exec([
                "/bin/sh",
                "-c",
                "printf showcase-marker > /run/profile/marker.txt && sync",
            ])
            .await?
            .ensure_success("write profile marker")?;
        match profile_session(client, args).await {
            Ok(second) => {
                let _ = second.terminate().await;
                Err(fail("second session leased a live profile"))
            }
            Err(err) if err.code() == ErrorCode::Conflict => Ok(()),
            Err(err) => Err(err),
        }
    }
    .await;
    let _ = first.terminate().await;
    if let Err(err) = write {
        let _ = client.profiles().delete(&profile).await;
        return Err(err);
    }

    let third = profile_session(client, args).await?;
    let read = async {
        let output = third
            .exec(["/bin/cat", "/run/profile/marker.txt"])
            .await?
            .ensure_success("read profile marker")?;
        if output.stdout_lossy().trim() != "showcase-marker" {
            return Err(fail(format!(
                "profile marker did not persist: {}",
                output.stdout_lossy()
            )));
        }
        let listed = client.profiles().list().await?;
        let row = listed
            .iter()
            .find(|row| row.profile_id == PROFILE_NAME)
            .ok_or_else(|| fail("profile list omitted the showcase profile"))?;
        if !row.encrypted {
            return Err(fail("showcase profile is not encrypted"));
        }
        Ok(())
    }
    .await;
    let _ = third.terminate().await;
    if let Err(err) = read {
        let _ = client.profiles().delete(&profile).await;
        return Err(err);
    }
    let exported = client.profiles().export(&profile).await?;
    let _ = client.profiles().delete(&profile).await;
    if exported.is_empty() {
        return Err(fail("profile export was empty"));
    }
    Ok(())
}

async fn coding_pipeline(client: &Client, args: &Args) -> kevin::Result<()> {
    let session = coding(client, args).await?;
    session
        .run_and_terminate(|session| async move {
            session
                .exec(["/bin/mkdir", "-p", "/workspace/project/src"])
                .await?
                .ensure_success("mkdir project")?;
            let files = session.files();
            files
                .write("/workspace/project/app.py", b"print('py-ok')\n")
                .await?;
            files
                .write("/workspace/project/check.mjs", b"console.log('node-ok')\n")
                .await?;
            files
                .write(
                    "/workspace/project/Cargo.toml",
                    b"[package]\nname = \"showcase\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .await?;
            files
                .write(
                    "/workspace/project/src/main.rs",
                    b"fn main() { println!(\"rust-ok\"); }\n",
                )
                .await?;

            let py = session
                .exec_command(ExecCommand::new(["python3", "app.py"]).cwd("/workspace/project"))
                .await?
                .ensure_success("python")?;
            if !py.stdout_lossy().contains("py-ok") {
                return Err(fail("python did not print py-ok"));
            }
            let node = session
                .exec_command(ExecCommand::new(["node", "check.mjs"]).cwd("/workspace/project"))
                .await?
                .ensure_success("node")?;
            if !node.stdout_lossy().contains("node-ok") {
                return Err(fail("node did not print node-ok"));
            }
            let rust = session
                .exec_command(
                    ExecCommand::new(["cargo", "run", "--quiet"]).cwd("/workspace/project"),
                )
                .await?
                .ensure_success("cargo")?;
            if !rust.stdout_lossy().contains("rust-ok") {
                return Err(fail("cargo did not print rust-ok"));
            }
            session
                .exec_command(ExecCommand::new(["git", "init"]).cwd("/workspace/project"))
                .await?
                .ensure_success("git init")?;
            session
                .exec_command(
                    ExecCommand::new(["git", "status", "--short"]).cwd("/workspace/project"),
                )
                .await?
                .ensure_success("git status")?;

            let timed = session
                .exec_command(ExecCommand::new(["sleep", "5"]).timeout(Duration::from_millis(200)))
                .await?;
            if !timed.timed_out {
                return Err(fail("sleep 5 with a 200 ms timeout did not time out"));
            }

            files
                .write("/workspace/project/out.txt", b"artifact-ok\n")
                .await?;
            let downloaded = files.download_stream("/workspace/project/out.txt").await?;
            if downloaded.as_ref() != b"artifact-ok\n" {
                return Err(fail("downloaded artifact did not match"));
            }
            Ok(())
        })
        .await
}
