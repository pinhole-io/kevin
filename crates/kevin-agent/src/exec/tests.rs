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

#[tokio::test]
async fn noisy_stdout_exceeding_cap_drains_without_sigpipe() {
    // Writes 9 MiB (> 8 MiB MAX_EXEC_OUTPUT_BYTES). Dropping the pipe early kills `dd` with SIGPIPE.
    let out = run_exec(&ExecRequest {
        session_id: "s".to_owned(),
        argv: vec![
            "/bin/dd".to_owned(),
            "if=/dev/zero".to_owned(),
            "bs=65536".to_owned(),
            "count=144".to_owned(),
            "status=none".to_owned(),
        ],
        env: Vec::new(),
        cwd: String::new(),
        timeout_ms: 10_000,
    })
    .await
    .expect("exec noisy dd");
    assert!(!out.timed_out);
    assert_eq!(out.exit_code, 0, "noisy command must not die with SIGPIPE");
    assert_eq!(out.stdout.len(), MAX_EXEC_OUTPUT_BYTES);
}

#[tokio::test]
async fn timeout_with_grandchild_holding_stdout_does_not_hang_run_exec() {
    let start = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        run_exec(&ExecRequest {
            session_id: "s".to_owned(),
            argv: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "printf partial-out; (sleep 30) & sleep 30".to_owned(),
            ],
            env: Vec::new(),
            cwd: String::new(),
            timeout_ms: 200,
        }),
    )
    .await
    .expect("run_exec must not hang waiting on grandchild pipe")
    .expect("exec result");
    assert!(res.timed_out);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(res.stdout, b"partial-out");
}

#[test]
fn agent_uid_selection_and_workspace_ownership_bounds() {
    let base_req = ExecRequest {
        session_id: "s".to_owned(),
        argv: vec!["cargo".to_owned(), "build".to_owned()],
        env: Vec::new(),
        cwd: "/workspace/app".to_owned(),
        timeout_ms: 0,
    };
    assert!(should_run_as_agent_user(&base_req, true, true));
    assert!(!should_run_as_agent_user(&base_req, false, true));
    assert!(!should_run_as_agent_user(&base_req, true, false));

    let mut root_cwd = base_req.clone();
    root_cwd.cwd = "/root".to_owned();
    assert!(!should_run_as_agent_user(&root_cwd, true, true));

    let mut root_env = base_req;
    root_env.env.push(kevin_proto::v1::EnvVar {
        key: "USER".to_owned(),
        value: "root".to_owned(),
    });
    assert!(!should_run_as_agent_user(&root_env, true, true));

    assert!(is_agent_owned_path(Path::new("/workspace/src/lib.rs")));
    assert!(is_agent_owned_path(Path::new("/home/agent/.npm/cache")));
    assert!(!is_agent_owned_path(Path::new("/etc/hosts")));
    assert!(!is_agent_owned_path(Path::new("/tmp/scratch")));
}
