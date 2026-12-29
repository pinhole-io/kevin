use super::*;

impl SessionManager {
    /// Idempotent terminate (`LC-3`).
    pub async fn terminate_session(&self, session_id: &str) -> Result<bool, SessionError> {
        let removed = {
            let mut live = self.live.lock().await;
            live.remove(session_id)
        };
        let Some(mut session) = removed else {
            // Idempotent: already gone.
            let _ = self.store.mark_terminated(session_id);
            return Ok(true);
        };

        if let Some(rec) = session.recorder.take() {
            rec.stop().await;
        }
        if let Some(pid) = &session.profile_id {
            let sid = SessionId::parse(session_id)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
            if session.handle.state == kevin_vmm::VmState::Running {
                let flush_req = ExecRequest {
                    session_id: String::new(),
                    argv: vec![
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        "pkill -TERM -f chromium 2>/dev/null || true; i=0; while pgrep -f chromium >/dev/null 2>&1 && [ $i -lt 10 ]; do sleep 0.05; i=$((i + 1)); done; sync; umount /run/profile 2>/dev/null || sync".to_owned(),
                    ],
                    env: vec![v1::EnvVar {
                        key: "USER".to_owned(),
                        value: "root".to_owned(),
                    }],
                    cwd: String::new(),
                    timeout_ms: 5_000,
                };
                let _ = session
                    .rpc
                    .call_with_timeout(
                        agent_request::Payload::Exec(flush_req),
                        Duration::from_secs(6),
                    )
                    .await;
            }
            let disk = session
                .handle
                .chroot_root
                .join(kevin_vmm::CHROOT_PROFILE_NAME);
            let _ = self.vmm.pause(&session.handle).await;
            if let Err(err) = self.profiles.capture_guest_disk(pid, &sid, &disk).await {
                warn!(error = %err, "failed to capture the guest profile disk");
            }
            let _ = self.profiles.release_lease(pid, &sid).await;
            let _ = self.store.clear_profile_lease(pid);
        }
        let _ = self.vmm.destroy(&session.handle).await;
        session.netns.destroy().await;
        self.gateway.unregister_session(session_id).await;
        self.store.mark_terminated(session_id)?;
        self.metrics.inc_sessions_terminated();
        self.metrics.clear_vm_usage(session_id).await;
        self.refresh_active_metric().await;
        tracing::info!(session_id = %session_id, "kevind session terminated");

        if let Ok(sid) = SessionId::parse(session_id) {
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: session_id.to_owned(),
                        timestamp: None,
                        kind: "lifecycle".to_owned(),
                        summary: "terminated".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        Ok(false)
    }

    /// Pauses a session in place (`LC-7`).
    pub async fn pause_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        self.vmm.pause(&session.handle).await?;
        session.info.state = SessionState::Paused as i32;
        session.handle.state = kevin_vmm::VmState::Paused;
        self.store.set_state(session_id, SessionState::Paused)?;
        Ok(session.info.clone())
    }

    /// Resumes a paused session (`LC-7`).
    pub async fn resume_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        self.vmm.resume(&session.handle).await?;
        session.info.state = SessionState::Running as i32;
        session.handle.state = kevin_vmm::VmState::Running;
        self.store.set_state(session_id, SessionState::Running)?;
        Ok(session.info.clone())
    }

    /// Guest agent ping: version, uptime, and whether Chromium CDP is accepting connections.
    pub async fn ping_session(&self, session_id: &str) -> Result<PongResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?
        };
        Ok(rpc.ping().await?)
    }

    /// Snapshots a running session (`LC-5`).
    pub async fn snapshot_session(
        &self,
        session_id: &str,
        diff: bool,
        label: &str,
    ) -> Result<SnapshotId, SessionError> {
        if diff {
            tracing::debug!("diff snapshots are not loadable alone; writing a full snapshot");
        }
        let (handle, image, kernel, vcpus, memory_mib, width, height) = {
            let live = self.live.lock().await;
            let session = live
                .get(session_id)
                .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
            if session.profile_id.is_some() || !session.info.profile_id.is_empty() {
                return Err(SessionError::FailedPrecondition(
                    "cannot snapshot a session with an attached persistent profile".to_owned(),
                ));
            }
            (
                session.handle.clone(),
                ImageTag::parse(&session.info.image)
                    .map_err(|e| SessionError::InvalidArgument(e.to_string()))?,
                session.info.kernel.clone(),
                session.info.vcpus,
                session.info.memory_mib,
                session
                    .info
                    .resolution
                    .as_ref()
                    .map(|r| r.width)
                    .unwrap_or(1280),
                session
                    .info
                    .resolution
                    .as_ref()
                    .map(|r| r.height)
                    .unwrap_or(800),
            )
        };
        let snap_id = SnapshotId::generate();
        let target = self.snapshots_dir.join(snap_id.as_str());
        tokio::fs::create_dir_all(&target)
            .await
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let kind = SnapshotType::Full;
        let files = self.vmm.snapshot(&handle, &target, kind).await?;
        let source = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        self.store.insert_snapshot(&SnapshotRow {
            snapshot_id: snap_id.clone(),
            source_session_id: source,
            image,
            kernel,
            vcpus,
            memory_mib,
            width,
            height,
            files_json: encode_snapshot_files(&files)?,
            label: label.to_owned(),
            created_unix: unix_now(),
        })?;
        Ok(snap_id)
    }

    /// Restores a snapshot as a new session (`LC-5`).
    pub async fn restore_session(
        &self,
        snapshot_id: &str,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
    ) -> Result<SessionInfo, SessionError> {
        let row = self
            .store
            .get_snapshot(snapshot_id)?
            .ok_or_else(|| SessionError::SnapshotNotFound(snapshot_id.to_owned()))?;
        let files = decode_snapshot_files(&row.files_json)?;
        self.restore_from_files(
            &row.image,
            &row.kernel,
            row.vcpus,
            row.memory_mib,
            Resolution::new(row.width, row.height),
            files,
            ttl_secs,
            proxy,
            recording,
            1,
        )
        .await
        .map(|mut v| v.remove(0))
    }
}
