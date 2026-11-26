//! Spin up a coding microVM, run a project, pull artifacts, then spin the VM down.
//!
//! With no `--project-dir`, the example writes a small Python, Node, and Rust
//! project. With `--project-dir`, it uploads that directory instead.

use std::fs;
use std::io::{Write, stdout};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Parser;
use kevin::{
    Client, Error, ErrorCode, ExecCommand, Resolution, Session, SessionSpec, WarmPoolTarget,
};

const PROJECT_ROOT: &str = "/workspace/project";
const ARTIFACT_ROOT: &str = "/workspace/artifacts";
const MAX_UPLOAD_FILES: usize = 256;
const MAX_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "KEVIN_SOCKET")]
    socket: Option<String>,
    #[arg(long, default_value = "debian-coding:2026.12")]
    image: String,
    /// Draw this session from the warm pool when a VM is ready.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    warm_pool: bool,
    /// Fill one warm VM before create, then drain it after terminate.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    prefill_pool: bool,
    /// Host directory to upload. Omit this to run the built-in sample.
    #[arg(long)]
    project_dir: Option<PathBuf>,
    /// Host directory that receives files from `/workspace/artifacts`.
    #[arg(long)]
    output_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    vcpus: u32,
    #[arg(long, default_value_t = 2048)]
    memory_mib: u32,
    #[arg(long, default_value_t = 300)]
    ttl_secs: u64,
}

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let args = Args::parse();
    let client = match args.socket.as_deref() {
        Some(path) => Client::connect_unix(path).await?,
        None => Client::connect_default().await?,
    };

    if args.prefill_pool {
        if let Err(err) = prefill_pool(&client, &args).await {
            let _ = drain_pool(&client, &args).await;
            return Err(err);
        }
    }

    let result = spin_run_down(&client, &args).await;
    if args.prefill_pool {
        if let Err(err) = drain_pool(&client, &args).await {
            log_line(&format!("warm pool drain failed: {err}"));
        }
    }
    result
}

async fn spin_run_down(client: &Client, args: &Args) -> kevin::Result<()> {
    let spin_start = Instant::now();
    let session = client
        .sessions()
        .create(
            SessionSpec::coding(&args.image)
                .vcpus(args.vcpus)
                .memory_mib(args.memory_mib)
                .warm_pool(args.warm_pool)
                .ttl(Duration::from_secs(args.ttl_secs)),
        )
        .await?;
    log_line(&format!(
        "spin_up_ms={} id={} warm={}",
        spin_start.elapsed().as_millis(),
        session.id(),
        session.from_warm_pool()
    ));

    let output_dir = args.output_dir.clone();
    let project_dir = args.project_dir.clone();
    let report = session
        .run_and_terminate(|session| async move {
            let stage_start = Instant::now();
            stage_project(&session, project_dir.as_deref()).await?;
            log_line(&format!("stage_ms={}", stage_start.elapsed().as_millis()));

            let exec_start = Instant::now();
            execute_project(&session).await?;
            log_line(&format!("exec_ms={}", exec_start.elapsed().as_millis()));

            let pull_start = Instant::now();
            let report = pull_artifacts(&session, output_dir.as_deref()).await?;
            log_line(&format!("pull_ms={}", pull_start.elapsed().as_millis()));

            let term_start = Instant::now();
            session.terminate().await?;
            log_line(&format!(
                "terminate_ms={}",
                term_start.elapsed().as_millis()
            ));
            Ok(report)
        })
        .await?;

    println!("report={report}");
    Ok(())
}

async fn stage_project(session: &Session, project_dir: Option<&Path>) -> kevin::Result<()> {
    guest_mkdir(session, PROJECT_ROOT).await?;
    guest_mkdir(session, ARTIFACT_ROOT).await?;
    guest_mkdir(session, &format!("{PROJECT_ROOT}/src")).await?;
    match project_dir {
        Some(dir) => upload_project(session, dir).await,
        None => write_builtin_project(session).await,
    }
}

async fn write_builtin_project(session: &Session) -> kevin::Result<()> {
    let files = [
        ("app.py", PYTHON_APP),
        ("check.mjs", NODE_CHECK),
        ("Cargo.toml", CARGO_TOML),
        ("src/main.rs", RUST_MAIN),
    ];
    for (name, body) in files {
        let path = format!("{PROJECT_ROOT}/{name}");
        session.files().write(path, body.as_bytes()).await?;
        log_line(&format!("wrote {PROJECT_ROOT}/{name}"));
    }
    Ok(())
}

async fn upload_project(session: &Session, project_dir: &Path) -> kevin::Result<()> {
    let mut files = Vec::new();
    collect_uploads(project_dir, Path::new(""), &mut files)?;
    if files.len() > MAX_UPLOAD_FILES {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "project has {} files; the limit is {MAX_UPLOAD_FILES}",
                files.len()
            ),
            false,
        ));
    }
    for (rel, host_path) in files {
        let bytes = fs::read(&host_path).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("read {}: {err}", host_path.display()),
                false,
            )
        })?;
        let guest = guest_project_path(&rel)?;
        if let Some(parent) = parent_guest_dir(&guest) {
            guest_mkdir(session, &parent).await?;
        }
        session.files().upload_stream(guest, &bytes, 0o644).await?;
        log_line(&format!("uploaded {}", host_path.display()));
    }
    Ok(())
}

fn collect_uploads(dir: &Path, rel: &Path, out: &mut Vec<(PathBuf, PathBuf)>) -> kevin::Result<()> {
    let entries = fs::read_dir(dir).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("read dir {}: {err}", dir.display()),
            false,
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("read dir entry in {}: {err}", dir.display()),
                false,
            )
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".git" || name == "target" || name == "node_modules" {
            continue;
        }
        let host_path = entry.path();
        let meta = fs::symlink_metadata(&host_path).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("stat {}: {err}", host_path.display()),
                false,
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("refusing symlink {}", host_path.display()),
                false,
            ));
        }
        let child_rel = rel.join(entry.file_name());
        if meta.is_dir() {
            collect_uploads(&host_path, &child_rel, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_UPLOAD_BYTES {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{} is {} bytes; the limit is {MAX_UPLOAD_BYTES}",
                    host_path.display(),
                    meta.len()
                ),
                false,
            ));
        }
        out.push((child_rel, host_path));
    }
    Ok(())
}

fn guest_project_path(rel: &Path) -> kevin::Result<String> {
    let mut path = PROJECT_ROOT.to_owned();
    if rel.as_os_str().is_empty() {
        return Ok(path);
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name.contains('\0') || name.contains('/') || name.contains('\\') || name == ".."
                {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        format!("refusing path component {name}"),
                        false,
                    ));
                }
                path.push('/');
                path.push_str(&name);
            }
            Component::CurDir => {}
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("refusing guest path {}", rel.display()),
                    false,
                ));
            }
        }
    }
    Ok(path)
}

fn parent_guest_dir(path: &str) -> Option<String> {
    path.rsplit_once('/').map(|(parent, _)| parent.to_owned())
}

async fn execute_project(session: &Session) -> kevin::Result<()> {
    run_in_project(session, ["python3", "app.py"], 60, "python3 app.py").await?;
    run_in_project(session, ["node", "check.mjs"], 60, "node check.mjs").await?;
    run_in_project(
        session,
        ["cargo", "run", "--quiet"],
        180,
        "cargo run --quiet",
    )
    .await?;
    let git = session
        .exec_command(
            ExecCommand::new(["/bin/sh", "-c", "git init -q && git status -s"])
                .cwd(PROJECT_ROOT)
                .timeout(Duration::from_secs(60)),
        )
        .await?
        .ensure_success("git init && git status")?;
    log_line(&format!("git status:\n{}", git.stdout_lossy()));
    Ok(())
}

async fn run_in_project(
    session: &Session,
    argv: impl IntoIterator<Item = impl Into<String>>,
    timeout_secs: u64,
    label: &str,
) -> kevin::Result<()> {
    let output = session
        .exec_command(
            ExecCommand::new(argv)
                .cwd(PROJECT_ROOT)
                .timeout(Duration::from_secs(timeout_secs)),
        )
        .await?
        .ensure_success(label)?;
    let stdout = output.stdout_lossy();
    if !stdout.is_empty() {
        log_line(&format!("{label}: {}", stdout.trim()));
    }
    Ok(())
}

async fn pull_artifacts(session: &Session, output_dir: Option<&Path>) -> kevin::Result<String> {
    if let Some(dir) = output_dir {
        fs::create_dir_all(dir).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("create {}: {err}", dir.display()),
                false,
            )
        })?;
    }
    let entries = session.files().list(ARTIFACT_ROOT).await?;
    let mut report = String::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let name = safe_artifact_name(&entry.name)?;
        let guest = format!("{ARTIFACT_ROOT}/{name}");
        let bytes = session.files().download_stream(&guest).await?;
        if name == "report.json" {
            report = String::from_utf8_lossy(&bytes).into_owned();
        }
        log_line(&format!("artifact {name} bytes={}", bytes.len()));
        if let Some(dir) = output_dir {
            let host = dir.join(name);
            fs::write(&host, &bytes).map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("write {}: {err}", host.display()),
                    false,
                )
            })?;
        }
    }
    if report.is_empty() {
        return Err(Error::new(
            ErrorCode::Internal,
            "guest did not write /workspace/artifacts/report.json",
            false,
        ));
    }
    Ok(report)
}

fn safe_artifact_name(name: &str) -> kevin::Result<&str> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("refusing artifact name {name:?}"),
            false,
        ));
    }
    Ok(name)
}

async fn guest_mkdir(session: &Session, path: &str) -> kevin::Result<()> {
    session
        .exec_command(ExecCommand::new(["mkdir", "-p", path]).timeout(Duration::from_secs(30)))
        .await?
        .ensure_success("mkdir")?;
    Ok(())
}

fn pool_target(args: &Args, min_size: u32, max_size: u32) -> WarmPoolTarget {
    WarmPoolTarget {
        image: args.image.clone(),
        min_size,
        max_size,
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        resolution: Resolution::WXGA,
    }
}

async fn prefill_pool(client: &Client, args: &Args) -> kevin::Result<()> {
    client
        .warm_pool()
        .configure(vec![pool_target(args, 1, 1)])
        .await?;
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let status = client.warm_pool().status().await?;
        let ready = status
            .images
            .iter()
            .find(|image| image.image == args.image)
            .map(|image| image.ready)
            .unwrap_or(0);
        log_line(&format!("warm pool ready={ready}"));
        if ready >= 1 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorCode::Internal,
                "warm pool did not ready a coding VM",
                false,
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    client
        .warm_pool()
        .configure(vec![pool_target(args, 0, 1)])
        .await?;
    Ok(())
}

async fn drain_pool(client: &Client, args: &Args) -> kevin::Result<()> {
    client
        .warm_pool()
        .configure(vec![pool_target(args, 0, 0)])
        .await?;
    Ok(())
}

fn log_line(msg: &str) {
    let _ = writeln!(stdout(), "{msg}");
    let _ = stdout().flush();
}

const PYTHON_APP: &str = r#"import json
from pathlib import Path

payload = {"tool": "python", "ok": True}
path = Path("/workspace/artifacts/python.json")
path.write_text(json.dumps(payload))
print(json.dumps(payload))
"#;

const NODE_CHECK: &str = r#"import { readFileSync, writeFileSync } from "node:fs";

const python = JSON.parse(readFileSync("/workspace/artifacts/python.json", "utf8"));
const node = { tool: "node", python };
writeFileSync("/workspace/artifacts/node.json", JSON.stringify(node));
console.log(JSON.stringify(node));
"#;

const CARGO_TOML: &str = r#"[package]
name = "pipeline-report"
version = "0.1.0"
edition = "2021"
"#;

const RUST_MAIN: &str = r##"use std::fs;

fn main() {
    let python = fs::read_to_string("/workspace/artifacts/python.json").expect("python.json");
    let node = fs::read_to_string("/workspace/artifacts/node.json").expect("node.json");
    let report = format!(r#"{{"tool":"rust","python":{python},"node":{node}}}"#);
    fs::write("/workspace/artifacts/report.json", &report).expect("report.json");
    println!("{report}");
}
"##;
