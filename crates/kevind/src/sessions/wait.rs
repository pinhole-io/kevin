use super::*;

impl SessionManager {
    /// Forwards wait-for-settle to the guest agent (`CU-5`).
    pub async fn wait_for_settle(
        &self,
        req: WaitForSettleRequest,
    ) -> Result<WaitResponse, SessionError> {
        let guest_timeout = Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        self.forward_wait(
            req.session_id.clone(),
            agent_request::Payload::WaitForSettle(req),
            guest_timeout,
        )
        .await
    }

    /// Forwards wait-for-window-title to the guest agent (`CU-5`).
    pub async fn wait_for_window_title(
        &self,
        req: WaitForWindowTitleRequest,
    ) -> Result<WaitResponse, SessionError> {
        let guest_timeout = Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        self.forward_wait(
            req.session_id.clone(),
            agent_request::Payload::WaitForWindowTitle(req),
            guest_timeout,
        )
        .await
    }

    /// Blocks until guest Chromium CDP accepts TCP, or until `timeout_ms`.
    ///
    /// Implemented as a host-side `Ping` poll so short vsock RPCs stay under the
    /// default timeout and older guest agents (Ping only) still work.
    pub async fn wait_for_browser_ready(
        &self,
        req: WaitForBrowserReadyRequest,
    ) -> Result<WaitResponse, SessionError> {
        let start = std::time::Instant::now();
        let deadline = start + Duration::from_millis(req.timeout_ms.clamp(50, 300_000));
        loop {
            let pong = self.ping_session(&req.session_id).await?;
            if pong.browser_ready {
                return Ok(WaitResponse {
                    matched: true,
                    window_title: String::new(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            if std::time::Instant::now() >= deadline {
                return Ok(WaitResponse {
                    matched: false,
                    window_title: String::new(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub(super) async fn forward_wait(
        &self,
        session_id: String,
        payload: agent_request::Payload,
        guest_timeout: Duration,
    ) -> Result<WaitResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id))?
        };
        // Host deadline must outlive the guest wait or the vsock RPC aborts early.
        let host_timeout = guest_timeout + Duration::from_secs(15);
        let resp = rpc.call_with_timeout(payload, host_timeout).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::Wait(w)) => Ok(w),
            _ => Ok(WaitResponse::default()),
        }
    }

    /// Reads the guest clipboard (`CU-6`).
    pub async fn read_clipboard(&self, session_id: &str) -> Result<ClipboardData, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?
        };
        let resp = rpc
            .call(agent_request::Payload::ReadClipboard(Empty {}))
            .await?;
        match resp.payload {
            Some(v1::agent_response::Payload::Clipboard(c)) => Ok(c),
            _ => Ok(ClipboardData::default()),
        }
    }

    /// Writes the guest clipboard (`CU-6`).
    pub async fn write_clipboard(&self, req: WriteClipboardRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::WriteClipboard(agent_req))
            .await?;
        Ok(())
    }

    /// Returns host-reachable CDP URLs (`BR-1`, `BR-2`).
    ///
    /// The URLs carry a non-interactive live-view token. The gRPC socket is the
    /// only place that token is minted. The TCP gateway rejects CDP without it.
    pub async fn browser_info(&self, session_id: &str) -> Result<BrowserInfo, SessionError> {
        let sid = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let mut live = self.live.lock().await;
        if !live.contains_key(session_id) {
            return Err(SessionError::NotFound(session_id.to_owned()));
        }
        let secret = self.cdp_gate_secret(&mut live, &sid).await?;
        Ok(BrowserInfo {
            cdp_ws_url: self.gateway.cdp_ws_url(&sid, &secret),
            cdp_http_url: self.gateway.cdp_http_url(&sid, &secret),
            downloads_dir: "/home/agent/Downloads".to_owned(),
        })
    }

    /// Reuses the session CDP token until it is near expiry, then mints another.
    pub(super) async fn cdp_gate_secret(
        &self,
        live: &mut HashMap<String, LiveSession>,
        sid: &SessionId,
    ) -> Result<String, SessionError> {
        let fresh = live.get(sid.as_str()).and_then(|session| {
            session.cdp_gate.as_ref().and_then(|gate| {
                (gate.expires_at > Instant::now() + Duration::from_secs(30))
                    .then(|| gate.raw_secret.clone())
            })
        });
        if let Some(secret) = fresh {
            return Ok(secret);
        }
        let issued = self
            .tokens
            .issue(sid.clone(), false, MAX_VIEW_TOKEN_TTL)
            .await
            .map_err(SessionError::InvalidArgument)?;
        let session = live
            .get_mut(sid.as_str())
            .ok_or_else(|| SessionError::NotFound(sid.as_str().to_owned()))?;
        let secret = issued.raw_secret.clone();
        session.cdp_gate = Some(CdpGate {
            raw_secret: issued.raw_secret,
            expires_at: Instant::now() + issued.ttl,
        });
        Ok(secret)
    }

    /// Restarts Chromium inside the guest without rebooting the VM (`BR-3`).
    pub async fn restart_browser(
        &self,
        req: RestartBrowserRequest,
    ) -> Result<BrowserInfo, SessionError> {
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::RestartBrowser(agent_req))
            .await?;
        self.browser_info(&sid).await
    }
}
