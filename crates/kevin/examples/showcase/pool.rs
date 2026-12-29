use super::*;

pub(crate) async fn coding_fork(client: &Client, args: &Args) -> kevin::Result<()> {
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

pub(crate) async fn lifecycle(client: &Client, args: &Args) -> kevin::Result<()> {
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

pub(crate) async fn warm_pool(client: &Client, args: &Args) -> kevin::Result<()> {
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

pub(crate) fn pool_target(image: &str, min_size: u32, max_size: u32) -> WarmPoolTarget {
    WarmPoolTarget {
        image: image.to_owned(),
        min_size,
        max_size,
        vcpus: 2,
        memory_mib: 2048,
        resolution: Resolution::WXGA,
    }
}

pub(crate) async fn wait_pool_ready(client: &Client, image: &str, want: u32) -> kevin::Result<()> {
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

pub(crate) async fn desktop(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(SessionSpec::desktop(&args.browser_image).warm_pool(false))
        .await
}

pub(crate) async fn coding(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(SessionSpec::coding(&args.coding_image).warm_pool(false))
        .await
}

pub(crate) async fn profile_session(client: &Client, args: &Args) -> kevin::Result<Session> {
    client
        .sessions()
        .create(
            SessionSpec::desktop(&args.browser_image)
                .warm_pool(false)
                .profile(PROFILE_NAME),
        )
        .await
}

pub(crate) async fn wait_ready(session: &Session) -> kevin::Result<()> {
    if !session
        .wait_for_browser_ready(Duration::from_secs(60))
        .await?
    {
        return Err(fail("browser was not ready before the deadline"));
    }
    Ok(())
}

pub(crate) async fn write_marker(session: &Session, path: &str, text: &str) -> kevin::Result<()> {
    session.files().write(path, text.as_bytes()).await
}

pub(crate) async fn expect_file(session: &Session, path: &str, present: bool) -> kevin::Result<()> {
    let output = session.exec(["test", "-f", path]).await?;
    let exists = output.exit_code == 0;
    if exists != present {
        return Err(fail(format!(
            "{path} present={exists}, expected present={present}"
        )));
    }
    Ok(())
}

pub(crate) fn http_get(raw: &str) -> kevin::Result<String> {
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

pub(crate) fn body_after_headers(raw: &str) -> &str {
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or(raw)
}

pub(crate) fn fail(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Internal, message, false)
}
