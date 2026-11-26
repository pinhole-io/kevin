//! Guest command execution, bounded filesystem operations, browser restart, and post-restore reseed.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use kevin_proto::v1::{
    DeleteFileRequest, DirEntry, ExecRequest, ExecResponse, FileBytesResponse, ListDirRequest,
    ListDirResponse, ReadFileRequest, ReseedAndSyncRequest, RestartBrowserRequest,
    WriteFileRequest,
};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

/// Maximum stdout or stderr bytes captured by a single `Exec` RPC (8 MiB).
pub const MAX_EXEC_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum single-RPC file read size (16 MiB).
pub const MAX_FILE_RPC_BYTES: usize = 16 * 1024 * 1024;

/// Error returned by guest exec, file, or system operations.
#[derive(Debug, Error)]
pub enum GuestOpError {
    /// Invalid request parameter or path.
    #[error("invalid guest operation argument: {0}")]
    InvalidArgument(String),
    /// Filesystem or process I/O error.
    #[error("guest I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates and normalizes an absolute guest path, rejecting null bytes and `..` traversal components.
pub fn validate_guest_path(raw: &str) -> Result<PathBuf, GuestOpError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(GuestOpError::InvalidArgument(
            "guest path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(GuestOpError::InvalidArgument(format!(
            "guest path must be absolute: {raw}"
        )));
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(GuestOpError::InvalidArgument(format!(
                "guest path must not contain '..': {raw}"
            )));
        }
    }
    Ok(path.to_path_buf())
}

/// Executes a command directly (no shell) with bounded stdout/stderr and timeout (`SH-1`).
pub async fn run_exec(req: &ExecRequest) -> Result<ExecResponse, GuestOpError> {
    let Some((program, args)) = req.argv.split_first() else {
        return Err(GuestOpError::InvalidArgument(
            "exec argv must not be empty".to_owned(),
        ));
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if !req.cwd.is_empty() {
        let cwd = validate_guest_path(&req.cwd)?;
        cmd.current_dir(cwd);
    }
    for env in &req.env {
        cmd.env(&env.key, &env.value);
    }

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(read_bounded(stdout_pipe, MAX_EXEC_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr_pipe, MAX_EXEC_OUTPUT_BYTES));

    let wait_dur = Duration::from_millis(req.timeout_ms.clamp(100, 3_600_000));
    let (exit_code, timed_out) = match timeout(wait_dur, child.wait()).await {
        Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
        Ok(Err(err)) => return Err(GuestOpError::Io(err)),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (-1, true)
        }
    };

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();

    Ok(ExecResponse {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

async fn read_bounded<R>(pipe: Option<R>, cap: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    while buf.len() < cap {
        let remaining = cap - buf.len();
        let n = remaining.min(chunk.len());
        match reader.read(&mut chunk[..n]).await {
            Ok(0) | Err(_) => break,
            Ok(read) => buf.extend_from_slice(&chunk[..read]),
        }
    }
    buf
}

/// Reads a bounded guest file (`SH-3`).
pub async fn read_file(req: &ReadFileRequest) -> Result<FileBytesResponse, GuestOpError> {
    let path = validate_guest_path(&req.path)?;
    let meta = tokio::fs::metadata(&path).await?;
    if meta.len() as usize > MAX_FILE_RPC_BYTES {
        return Err(GuestOpError::InvalidArgument(format!(
            "file {} exceeds {MAX_FILE_RPC_BYTES}-byte RPC limit",
            path.display()
        )));
    }
    let data = tokio::fs::read(&path).await?;
    Ok(FileBytesResponse { data })
}

/// Writes bytes to a guest file with explicit permissions (`SH-3`).
pub async fn write_file(req: &WriteFileRequest) -> Result<(), GuestOpError> {
    let path = validate_guest_path(&req.path)?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&path, &req.data).await?;
    #[cfg(unix)]
    if req.mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(req.mode)).await?;
    }
    Ok(())
}

/// Lists directory entries inside the guest (`SH-3`).
pub async fn list_dir(req: &ListDirRequest) -> Result<ListDirResponse, GuestOpError> {
    let path = validate_guest_path(&req.path)?;
    let mut rd = tokio::fs::read_dir(&path).await?;
    let mut entries = Vec::new();
    while let Some(entry) = rd.next_entry().await? {
        let meta = entry.metadata().await?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = 0o644;
        entries.push(DirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            size_bytes: meta.len(),
            mode,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ListDirResponse { entries })
}

/// Deletes a file or directory inside the guest (`SH-3`).
pub async fn delete_file(req: &DeleteFileRequest) -> Result<(), GuestOpError> {
    let path = validate_guest_path(&req.path)?;
    let meta = tokio::fs::symlink_metadata(&path).await?;
    if meta.is_dir() {
        if req.recursive {
            tokio::fs::remove_dir_all(&path).await?;
        } else {
            tokio::fs::remove_dir(&path).await?;
        }
    } else {
        tokio::fs::remove_file(&path).await?;
    }
    Ok(())
}

const PROFILE_MOUNT_DIR: &str = "/run/profile";

async fn stop_chromium() {
    let _ = Command::new("pkill")
        .args(["-TERM", "-f", "chromium"])
        .status()
        .await;
    for _ in 0..10 {
        let alive = Command::new("pgrep")
            .args(["-f", "chromium"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if !alive {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = Command::new("pkill")
        .args(["-KILL", "-f", "chromium"])
        .status()
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
}

fn spawn_chromium(start_url: &str) -> Result<(), GuestOpError> {
    let mut cmd = Command::new("su");
    cmd.args([
        "-p",
        "-s",
        "/bin/sh",
        "agent",
        "-c",
        "exec /usr/local/bin/kevin-launch-chromium >/tmp/kevin-logs/chromium.log 2>&1",
    ])
    .env("HOME", "/home/agent")
    .env("DISPLAY", ":1")
    .env("KEVIN_CHROMIUM_PROFILE", PROFILE_MOUNT_DIR)
    .env("KEVIN_START_URL", start_url)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let _ = cmd.spawn()?;
    Ok(())
}

async fn is_profile_mounted() -> bool {
    let Ok(mounts) = tokio::fs::read_to_string("/proc/mounts").await else {
        return false;
    };
    mounts.lines().any(|line| {
        let mut cols = line.split_whitespace();
        cols.next() == Some("/dev/vdc") && cols.next() == Some(PROFILE_MOUNT_DIR)
    })
}

/// Restarts Chromium inside the guest without rebooting the VM (`BR-3`).
pub async fn restart_browser(req: &RestartBrowserRequest) -> Result<(), GuestOpError> {
    stop_chromium().await;

    let start_url = if req.start_url.is_empty() {
        "about:blank"
    } else {
        req.start_url.as_str()
    };
    spawn_chromium(start_url)
}

/// Applies post-restore/fork snapshot hygiene inside the guest (`LC-6`, Security):
/// mixes fresh host entropy into `/dev/urandom`, resyncs `CLOCK_REALTIME`, updates timezone/locale,
/// and optionally mounts `/dev/vdc` for a leased persistent profile.
pub async fn reseed_and_sync(req: &ReseedAndSyncRequest) -> Result<(), GuestOpError> {
    if !req.entropy.is_empty() {
        let _ = tokio::fs::write("/dev/urandom", &req.entropy).await;
    }

    #[cfg(target_os = "linux")]
    if req.unix_time_nanos > 0 {
        let ts = libc::timespec {
            tv_sec: (req.unix_time_nanos / 1_000_000_000) as libc::time_t,
            tv_nsec: (req.unix_time_nanos % 1_000_000_000) as libc::c_long,
        };
        // SAFETY: `ts` is a valid initialized `libc::timespec` passed to `clock_settime`.
        let _ = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
    }

    if !req.timezone.is_empty() {
        let tz_src = Path::new("/usr/share/zoneinfo").join(&req.timezone);
        if tz_src.is_file() {
            let _ = tokio::fs::remove_file("/etc/localtime").await;
            let _ = tokio::fs::symlink(&tz_src, "/etc/localtime").await;
            let _ = tokio::fs::write("/etc/timezone", format!("{}\n", req.timezone)).await;
        }
    }

    if req.mount_profile && Path::new("/dev/vdc").exists() && !is_profile_mounted().await {
        stop_chromium().await;
        tokio::fs::create_dir_all(PROFILE_MOUNT_DIR).await?;
        let mount_out = Command::new("mount")
            .args(["/dev/vdc", PROFILE_MOUNT_DIR])
            .output()
            .await?;
        if !mount_out.status.success() {
            return Err(GuestOpError::Io(std::io::Error::other(format!(
                "mount /dev/vdc on {PROFILE_MOUNT_DIR} failed: {}",
                String::from_utf8_lossy(&mount_out.stderr).trim()
            ))));
        }
        let chown_out = Command::new("chown")
            .args(["1000:1000", PROFILE_MOUNT_DIR])
            .output()
            .await?;
        if !chown_out.status.success() {
            return Err(GuestOpError::Io(std::io::Error::other(format!(
                "chown {PROFILE_MOUNT_DIR} failed: {}",
                String::from_utf8_lossy(&chown_out.stderr).trim()
            ))));
        }
        spawn_chromium("about:blank")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_path_rejects_relative_and_traversal() {
        assert!(validate_guest_path("relative/file").is_err());
        assert!(validate_guest_path("/tmp/../etc/shadow").is_err());
        assert!(validate_guest_path("/tmp/ok.csv").is_ok());
    }

    #[tokio::test]
    async fn exec_and_file_ops_round_trip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("input.csv");
        let path_str = file.display().to_string();

        write_file(&WriteFileRequest {
            session_id: "s".to_owned(),
            path: path_str.clone(),
            data: b"a,b\n1,2\n".to_vec(),
            mode: 0o600,
        })
        .await
        .expect("write");

        let read = read_file(&ReadFileRequest {
            session_id: "s".to_owned(),
            path: path_str.clone(),
        })
        .await
        .expect("read");
        assert_eq!(read.data, b"a,b\n1,2\n");

        let listing = list_dir(&ListDirRequest {
            session_id: "s".to_owned(),
            path: tmp.path().display().to_string(),
        })
        .await
        .expect("list");
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "input.csv");

        let out = run_exec(&ExecRequest {
            session_id: "s".to_owned(),
            argv: vec!["/bin/echo".to_owned(), "hello-kevin".to_owned()],
            env: Vec::new(),
            cwd: tmp.path().display().to_string(),
            timeout_ms: 5_000,
        })
        .await
        .expect("exec");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello-kevin");

        delete_file(&DeleteFileRequest {
            session_id: "s".to_owned(),
            path: path_str,
            recursive: false,
        })
        .await
        .expect("delete");
        assert!(!file.exists());
    }
}
