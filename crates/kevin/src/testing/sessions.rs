use super::*;

impl MockDaemon {
    pub(super) async fn create_session_impl(
        &self,
        request: Request<CreateSessionRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        if !req.profile_id.is_empty()
            && let Some(Some(holder)) = state.profiles.get(&req.profile_id)
        {
            return Err(Status::already_exists(format!(
                "profile '{}' is already leased by session '{holder}'",
                req.profile_id
            )));
        }

        let session_id = SessionId::generate().as_str().to_owned();
        if !req.profile_id.is_empty() {
            state
                .profiles
                .insert(req.profile_id.clone(), Some(session_id.clone()));
        }
        let created = now_ts();
        let expires = prost_types::Timestamp {
            seconds: created.seconds + req.ttl_secs as i64,
            nanos: created.nanos,
        };
        let info = SessionInfo {
            session_id: session_id.clone(),
            image: req.image,
            kernel: "vmlinux-6.1-mock".to_owned(),
            state: SessionState::Running as i32,
            vcpus: req.vcpus,
            memory_mib: req.memory_mib,
            resolution: req.resolution,
            profile_id: req.profile_id,
            from_warm_pool: req.use_warm_pool,
            human_in_control: false,
            created_at: Some(created),
            expires_at: Some(expires),
        };
        let (tx, _) = broadcast::channel(64);
        let mut mock = MockSession {
            info: info.clone(),
            cursor: (0, 0),
            clipboard: String::new(),
            files: HashMap::new(),
            events: Vec::new(),
            event_tx: tx,
            screenshot_per_action: req
                .recording
                .as_ref()
                .is_some_and(|r| r.screenshot_per_action),
        };
        record_event(&mut mock, "session.created", "session started", "");
        state.sessions.insert(session_id, mock);
        Ok(Response::new(info))
    }

    pub(super) async fn get_session_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        Ok(Response::new(sess.info.clone()))
    }

    pub(super) async fn list_sessions_impl(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> std::result::Result<Response<ListSessionsResponse>, Status> {
        let include = request.into_inner().include_terminated;
        let state = self.state.lock().await;
        let sessions = state
            .sessions
            .values()
            .filter(|s| include || s.info.state != SessionState::Terminated as i32)
            .map(|s| s.info.clone())
            .collect();
        Ok(Response::new(ListSessionsResponse { sessions }))
    }

    pub(super) async fn terminate_session_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<TerminateSessionResponse>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let Some(sess) = state.sessions.get_mut(&id) else {
            return Ok(Response::new(TerminateSessionResponse {
                already_terminated: true,
            }));
        };
        let already = sess.info.state == SessionState::Terminated as i32;
        sess.info.state = SessionState::Terminated as i32;
        let profile = sess.info.profile_id.clone();
        if !already {
            record_event(sess, "session.terminated", "session terminated", "");
        }
        if !profile.is_empty() {
            state.profiles.insert(profile, None);
        }
        Ok(Response::new(TerminateSessionResponse {
            already_terminated: already,
        }))
    }

    pub(super) async fn pause_session_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        sess.info.state = SessionState::Paused as i32;
        record_event(sess, "session.paused", "session paused", "");
        Ok(Response::new(sess.info.clone()))
    }

    pub(super) async fn resume_session_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<SessionInfo>, Status> {
        let id = request.into_inner().session_id;
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&id)
            .ok_or_else(|| Status::not_found(format!("session '{id}' not found")))?;
        sess.info.state = SessionState::Running as i32;
        record_event(sess, "session.resumed", "session resumed", "");
        Ok(Response::new(sess.info.clone()))
    }

    pub(super) async fn snapshot_session_impl(
        &self,
        request: Request<SnapshotSessionRequest>,
    ) -> std::result::Result<Response<OpStream>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if !sess.info.profile_id.is_empty() {
            return Err(Status::failed_precondition(
                "cannot snapshot a session with an attached persistent profile",
            ));
        }
        let snap_id = SnapshotId::generate().as_str().to_owned();
        let snap = MockSnapshot {
            image: sess.info.image.clone(),
            kernel: sess.info.kernel.clone(),
            vcpus: sess.info.vcpus,
            memory_mib: sess.info.memory_mib,
            resolution: sess.info.resolution,
            files: sess.files.clone(),
        };
        record_event(sess, "session.snapshot", &snap_id, "");
        state.snapshots.insert(snap_id.clone(), snap);

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let _ = tx
            .send(Ok(OperationProgress {
                operation_id: snap_id.clone(),
                stage: "done".to_owned(),
                percent: 100,
                done: true,
                snapshot_id: snap_id,
                sessions: Vec::new(),
            }))
            .await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    pub(super) async fn ping_session_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<PongResponse>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        if !state.sessions.contains_key(&id) {
            return Err(Status::not_found("session not found"));
        }
        Ok(Response::new(PongResponse {
            agent_version: "mock".to_owned(),
            uptime_ms: 1,
            browser_ready: true,
        }))
    }

    pub(super) async fn stream_events_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> std::result::Result<Response<EventBoxStream>, Status> {
        let id = request.into_inner().session_id;
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let history = sess.events.clone();
        let mut rx = sess.event_tx.subscribe();
        drop(state);

        let (tx, out_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            for ev in history {
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
            while let Ok(ev) = rx.recv().await {
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}
