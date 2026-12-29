use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn boot_one(
    index: u32,
    client: &Client,
    image: &str,
    warm_pool: bool,
    vcpus: u32,
    memory_mib: u32,
    ttl: Duration,
    browser_timeout: Duration,
    wait_browser: bool,
) -> Result<BootSample, (u32, kevin::Error)> {
    let started = Instant::now();
    log_line(&format!(
        "session[{index}] create_start image={image} warm_pool={warm_pool}"
    ));

    let spec = if wait_browser {
        SessionSpec::desktop(image)
    } else {
        SessionSpec::coding(image)
    };
    let session = client
        .sessions()
        .create(
            spec.vcpus(vcpus)
                .memory_mib(memory_mib)
                .resolution(Resolution::WXGA)
                .warm_pool(warm_pool)
                .ttl(ttl),
        )
        .await
        .map_err(|err| {
            log_line(&format!(
                "session[{index}] create_fail after {}ms: {err}",
                started.elapsed().as_millis()
            ));
            (index, err)
        })?;
    let agent_ms = started.elapsed().as_millis() as u64;
    log_line(&format!(
        "session[{index}] agent_ready {}ms id={} warm={}",
        agent_ms,
        session.id(),
        session.from_warm_pool()
    ));

    if !wait_browser {
        return Ok(BootSample {
            index,
            agent_ms,
            browser_ms: agent_ms,
            session,
        });
    }

    // Heartbeat via Ping while waiting for CDP.
    log_line(&format!(
        "session[{index}] waiting for Chromium CDP (timeout {browser_timeout:?})"
    ));
    let ready = wait_for_browser_with_heartbeat(index, &session, browser_timeout, started)
        .await
        .map_err(|err| (index, err))?;
    if !ready {
        log_line(&format!(
            "session[{index}] browser_timeout after {}ms",
            started.elapsed().as_millis()
        ));
        let _ = session.terminate().await;
        return Err((
            index,
            Error::new(
                ErrorCode::Timeout,
                format!("Chromium CDP not ready within {browser_timeout:?}"),
                true,
            ),
        ));
    }

    let browser_ms = started.elapsed().as_millis() as u64;
    Ok(BootSample {
        index,
        agent_ms,
        browser_ms,
        session,
    })
}

/// Polls `ping()` for progress logs, and uses `wait_for_browser_ready` in short slices
/// so a stuck guest still prints heartbeats.
pub(crate) async fn wait_for_browser_with_heartbeat(
    index: u32,
    session: &Session,
    browser_timeout: Duration,
    started: Instant,
) -> kevin::Result<bool> {
    let deadline = Instant::now() + browser_timeout;
    let slice = Duration::from_secs(2);
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }

        match session.ping().await {
            Ok(pong) => {
                log_line(&format!(
                    "session[{index}] ping uptime_ms={} browser_ready={} agent={} elapsed_ms={}",
                    pong.uptime_ms,
                    pong.browser_ready,
                    pong.agent_version,
                    started.elapsed().as_millis()
                ));
                if pong.browser_ready {
                    return Ok(true);
                }
            }
            Err(err) => {
                log_line(&format!(
                    "session[{index}] ping_err attempt={attempt} elapsed_ms={}: {err}",
                    started.elapsed().as_millis()
                ));
            }
        }

        let wait = remaining.min(slice);
        if session.wait_for_browser_ready(wait).await? {
            log_line(&format!(
                "session[{index}] cdp_ready at {}ms",
                started.elapsed().as_millis()
            ));
            return Ok(true);
        }
        log_line(&format!(
            "session[{index}] still waiting for CDP… attempt={attempt} elapsed_ms={}",
            started.elapsed().as_millis()
        ));
    }
}

pub(crate) fn log_line(msg: &str) {
    let _ = writeln!(stdout(), "{msg}");
    let _ = stdout().flush();
}

pub(crate) fn print_latency_block(label: &str, sorted: &[u64]) {
    if sorted.is_empty() {
        return;
    }
    let sum: u64 = sorted.iter().sum();
    println!(
        "{label}_min_ms={} {label}_p50_ms={} {label}_p95_ms={} {label}_p99_ms={} {label}_max_ms={} {label}_mean_ms={}",
        sorted[0],
        percentile(sorted, 50),
        percentile(sorted, 95),
        percentile(sorted, 99),
        sorted[sorted.len() - 1],
        sum / sorted.len() as u64
    );
}

pub(crate) fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct as f64 / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
