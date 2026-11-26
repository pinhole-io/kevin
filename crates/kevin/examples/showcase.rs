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
            let version_url = format!("{}/json/version", info.cdp_http_url.trim_end_matches('/'));
            let body = http_get(&version_url)?;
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

async fn coding_fork(client: &Client, args: &Args) -> kevin::Result<()> {
    let parent = coding(client, args).await?;
    let mut forks = Vec::new();
    let result = async {
        parent
            .exec([
                "/bin/sh",
                "-c",
                "printf shared-base > /workspace/base.txt && sync",
            ])
            .await?
            .ensure_success("write base file")?;
        let snapshot = parent.snapshot().await?;
        forks = client
            .sessions()
            .fork(
                &snapshot,
                2,
                Duration::from_secs(600),
                None,
                Recording::none(),
            )
            .await?;
        if forks.len() != 2 {
            return Err(fail(format!("fork returned {} sessions", forks.len())));
        }
        let left = forks[0].clone();
        let right = forks[1].clone();
        let (left_write, right_write) = tokio::join!(
            write_marker(&left, "/workspace/fork-0.txt", "fork-0"),
            write_marker(&right, "/workspace/fork-1.txt", "fork-1"),
        );
        left_write?;
        right_write?;
        expect_file(&left, "/workspace/base.txt", true).await?;
        expect_file(&right, "/workspace/base.txt", true).await?;
        expect_file(&left, "/workspace/fork-0.txt", true).await?;
        expect_file(&right, "/workspace/fork-1.txt", true).await?;
        expect_file(&left, "/workspace/fork-1.txt", false).await?;
        expect_file(&right, "/workspace/fork-0.txt", false).await?;
        Ok(())
    }
    .await;
    for fork in forks {
        let _ = fork.terminate().await;
    }
    let _ = parent.terminate().await;
    result
}

async fn lifecycle(client: &Client, args: &Args) -> kevin::Result<()> {
    let session = coding(client, args).await?;
    session
        .run_and_terminate(|session| async move {
            let listed = client.sessions().list(false).await?;
            if !listed
                .iter()
                .any(|row| row.session_id == session.id().as_str())
            {
                return Err(fail("sessions.list omitted the live session"));
            }
            let fetched = client.sessions().get(session.id()).await?;
            if fetched.id().as_str() != session.id().as_str() {
                return Err(fail("sessions.get returned a different session"));
            }
            session
                .ping()
                .await
                .map_err(|err| fail(format!("ping before pause: {err}")))?;
            session.pause().await?;
            session.resume().await?;
            session
                .ping()
                .await
                .map_err(|err| fail(format!("ping after resume: {err}")))?;
            let mut events = session.events().await?;
            session
                .exec(["echo", "resumed"])
                .await?
                .ensure_success("echo resumed")?;
            let next = tokio::time::timeout(Duration::from_secs(5), events.next_event())
                .await
                .map_err(|_| fail("event stream timed out"))?
                .map_err(|err| fail(format!("event stream failed: {err}")))?;
            if next.is_none() {
                return Err(fail("event stream closed before the exec event"));
            }
            Ok(())
        })
        .await
}

async fn warm_pool(client: &Client, args: &Args) -> kevin::Result<()> {
    let targets = vec![
        pool_target(&args.browser_image, 1, 1),
        pool_target(&args.coding_image, 1, 1),
    ];
    let result = async {
        client.warm_pool().configure(targets).await?;
        wait_pool_ready(client, &args.browser_image, 1).await?;
        wait_pool_ready(client, &args.coding_image, 1).await?;
        let browser = client
            .sessions()
            .create(SessionSpec::desktop(&args.browser_image).warm_pool(true))
            .await?;
        let coding_session = client
            .sessions()
            .create(SessionSpec::coding(&args.coding_image).warm_pool(true))
            .await?;
        let checked = async {
            if !browser.from_warm_pool() {
                return Err(fail("browser session was not acquired from the warm pool"));
            }
            if !coding_session.from_warm_pool() {
                return Err(fail("coding session was not acquired from the warm pool"));
            }
            if !browser
                .wait_for_browser_ready(Duration::from_secs(5))
                .await?
            {
                return Err(fail("warm browser session was not browser ready"));
            }
            coding_session.ping().await?;
            Ok(())
        }
        .await;
        let _ = browser.terminate().await;
        let _ = coding_session.terminate().await;
        checked
    }
    .await;
    let _ = client
        .warm_pool()
        .configure(vec![
            pool_target(&args.browser_image, 0, 0),
            pool_target(&args.coding_image, 0, 0),
        ])
        .await;
    result
}

fn pool_target(image: &str, min_size: u32, max_size: u32) -> WarmPoolTarget {
    WarmPoolTarget {
        image: image.to_owned(),
        min_size,
        max_size,
        vcpus: 2,
        memory_mib: 2048,
        resolution: Resolution::WXGA,
    }
}

async fn wait_pool_ready(client: &Client, image: &str, want: u32) -> kevin::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let status = client.warm_pool().status().await?;
        let ready = status
            .images
            .iter()
            .find(|row| row.image == image)
            .map(|row| row.ready)
            .unwrap_or(0);
        if ready >= want {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "warm pool for {image} reached {ready} ready VMs"
            )));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn desktop(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(SessionSpec::desktop(&args.browser_image).warm_pool(false))
        .await
}

async fn coding(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(SessionSpec::coding(&args.coding_image).warm_pool(false))
        .await
}

async fn profile_session(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(
            SessionSpec::desktop(&args.browser_image)
                .warm_pool(false)
                .profile(PROFILE_NAME),
        )
        .await
}

async fn wait_ready(session: &Session) -> kevin::Result<()> {
    if !session
        .wait_for_browser_ready(Duration::from_secs(60))
        .await?
    {
        return Err(fail("browser was not ready before the deadline"));
    }
    Ok(())
}

async fn write_marker(session: &Session, path: &str, text: &str) -> kevin::Result<()> {
    session.files().write(path, text.as_bytes()).await
}

async fn expect_file(session: &Session, path: &str, present: bool) -> kevin::Result<()> {
    let output = session.exec(["test", "-f", path]).await?;
    let exists = output.exit_code == 0;
    if exists != present {
        return Err(fail(format!(
            "{path} present={exists}, expected present={present}"
        )));
    }
    Ok(())
}

fn http_get(raw: &str) -> kevin::Result<String> {
    let url = Url::parse(raw).map_err(|err| fail(format!("bad CDP url `{raw}`: {err}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| fail(format!("CDP url `{raw}` has no host")))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let mut stream = TcpStream::connect((host, port))
        .map_err(|err| fail(format!("CDP connect failed: {err}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|err| fail(format!("CDP timeout setup failed: {err}")))?;
    let path = if url.query().is_some() {
        format!("{}?{}", url.path(), url.query().unwrap_or_default())
    } else {
        url.path().to_owned()
    };
    write!(
        stream,
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|err| fail(format!("CDP request failed: {err}")))?;
    let mut body = String::new();
    stream
        .read_to_string(&mut body)
        .map_err(|err| fail(format!("CDP read failed: {err}")))?;
    if !body.contains("200") {
        return Err(fail(format!("CDP /json/version failed: {body}")));
    }
    Ok(body)
}

fn body_after_headers(raw: &str) -> &str {
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or(raw)
}

fn fail(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Internal, message, false)
}
