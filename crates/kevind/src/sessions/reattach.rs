use super::*;

impl SessionManager {
    /// Builds a session manager and reattaches to any VMs persisted from a previous daemon run.
    #[allow(clippy::too_many_arguments)]
    pub async fn bootstrap(
        vmm: Arc<dyn Vmm>,
        data_dir: &std::path::Path,
        images: ImageCatalog,
        gateway: GatewayState,
        tokens: ViewTokenStore,
        metrics: Arc<MetricsRegistry>,
        real_netns: bool,
        max_sessions: u32,
        jailer_uid: u32,
        jailer_gid: u32,
    ) -> Result<Arc<Self>, SessionError> {
        let store = Arc::new(StateStore::open(data_dir)?);
        let profiles = Arc::new(ProfileStore::open(data_dir)?);
        let artifacts = Arc::new(LocalArtifactStore::open(data_dir)?);
        let snapshots_dir = data_dir.join("snapshots");
        tokio::fs::create_dir_all(&snapshots_dir)
            .await
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;

        let leases = store.list_profile_leases()?;
        profiles.restore_leases(leases).await;

        let pool = WarmPool::new(
            Arc::clone(&vmm),
            real_netns,
            jailer_uid,
            jailer_gid,
            Arc::new(crate::pool::VsockReadyCheck),
        );
        let mgr = Arc::new(Self {
            vmm,
            store,
            profiles,
            artifacts,
            images,
            pool,
            gateway,
            tokens,
            metrics,
            real_netns,
            max_sessions,
            jailer_uid,
            jailer_gid,
            live: Mutex::new(HashMap::new()),
            snapshots_dir,
        });
        mgr.reattach_all().await?;
        Ok(mgr)
    }

    pub(super) async fn reattach_all(self: &Arc<Self>) -> Result<(), SessionError> {
        let rows = self.store.list_sessions(false)?;
        for row in rows {
            if row.state == SessionState::Terminated as i32 {
                continue;
            }
            let handle = decode_vm_handle(&row.vm_handle_json)?;
            match self.vmm.reattach(&handle).await {
                Ok(vm_state) => {
                    let state = session_state_from_vm(vm_state);
                    if state == SessionState::Terminated {
                        let _ = self.store.mark_terminated(row.session_id.as_str());
                        continue;
                    }
                    let netns = if self.real_netns {
                        VmNetns {
                            name: row.netns_name.clone(),
                            path: PathBuf::from("/var/run/netns").join(&row.netns_name),
                            real: true,
                        }
                    } else {
                        VmNetns::simulated(&row.vm_id)
                    };
                    let rpc = VsockRpcClient::new(row.vsock_socket.clone());
                    let restored_proxy = reconstruct_persisted_proxy(&row).map(Arc::new);
                    let forwarder = if netns.real && netns.path.exists() {
                        match self
                            .spawn_netns_forwarders(&netns, restored_proxy.clone())
                            .await
                        {
                            Ok(handle) => handle,
                            Err(err) => {
                                warn!(
                                    session_id = %row.session_id,
                                    "failed to rebind netns forwarders on reattach: {err}"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let mut info = session_info_from_row(&row);
                    info.state = state as i32;
                    self.gateway
                        .register_session(&row.session_id, row.vsock_socket.clone())
                        .await;
                    self.live.lock().await.insert(
                        row.session_id.as_str().to_owned(),
                        LiveSession {
                            info,
                            handle,
                            netns,
                            rpc,
                            _proxy: restored_proxy,
                            _forwarder: forwarder,
                            recorder: None,
                            profile_id: row.profile_id.clone(),
                            screenshot_per_action: row.screenshot_per_action,
                            _record_video: row.record_video,
                            human_in_control: row.human_in_control,
                            cdp_gate: None,
                        },
                    );
                    info!(session_id = %row.session_id, "reattached running microVM");
                }
                Err(err) => {
                    warn!(
                        session_id = %row.session_id,
                        "failed to reattach VM; marking terminated: {err}"
                    );
                    let _ = self.store.mark_terminated(row.session_id.as_str());
                }
            }
        }
        self.refresh_active_metric().await;
        Ok(())
    }

    /// Captures a screenshot (`CU-1`).
    pub async fn screenshot(
        &self,
        req: ScreenshotRequest,
    ) -> Result<ScreenshotResponse, SessionError> {
        let timer = LatencyTimer::start();
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let resp = rpc
            .call(agent_request::Payload::Screenshot(agent_req))
            .await?;
        self.metrics.observe_screenshot_ms(timer.elapsed_ms());
        let mut shot = match resp.payload {
            Some(v1::agent_response::Payload::Screenshot(s)) => s,
            _ => {
                return Err(SessionError::InvalidArgument(
                    "guest returned empty screenshot payload".to_owned(),
                ));
            }
        };
        let session_id =
            SessionId::parse(&sid).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let ext = if shot.format == v1::ImageFormat::Jpeg as i32 {
            "jpg"
        } else {
            "png"
        };
        let rel = self
            .artifacts
            .write_screenshot(&session_id, unix_now() as u64, &shot.data, ext)
            .await?;
        shot.artifact_path = rel.display().to_string();
        Ok(shot)
    }

    /// Dispatches a computer-use action (`CU-2..CU-4`), pausing when a human holds control (`LV-3`).
    pub async fn act(&self, req: ActRequest) -> Result<ActResponse, SessionError> {
        let timer = LatencyTimer::start();
        let sid = req.session_id.clone();
        let (rpc, screenshot_per_action) = {
            let live = self.live.lock().await;
            let session = live
                .get(&sid)
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?;
            if session.human_in_control {
                return Err(SessionError::HumanInControl(sid));
            }
            (session.rpc.clone(), session.screenshot_per_action)
        };
        let mut agent_req = req;
        let action_summary = action_summary(&agent_req);
        agent_req.session_id.clear();
        let resp = rpc.call(agent_request::Payload::Act(agent_req)).await?;
        let mut act = match resp.payload {
            Some(v1::agent_response::Payload::Act(a)) => a,
            _ => ActResponse::default(),
        };

        let session_id =
            SessionId::parse(&sid).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let mut screenshot_path = String::new();
        if screenshot_per_action
            && let Ok(shot) = self
                .screenshot(ScreenshotRequest {
                    session_id: sid.clone(),
                    format: v1::ImageFormat::Png as i32,
                    jpeg_quality: 0,
                    region: None,
                    downscale: None,
                })
                .await
        {
            screenshot_path = shot.artifact_path.clone();
            act.screenshot = Some(shot);
        }
        let ev = self
            .artifacts
            .append_event(
                &session_id,
                SessionEvent {
                    seq: 0,
                    session_id: sid,
                    timestamp: None,
                    kind: "action".to_owned(),
                    summary: action_summary,
                    screenshot_path,
                    metadata_json: "{}".to_owned(),
                },
            )
            .await?;
        act.event_seq = ev.seq;
        self.metrics.observe_action_ms(timer.elapsed_ms());
        Ok(act)
    }

    /// Executes a guest command (`SH-1`).
    pub async fn exec(&self, req: ExecRequest) -> Result<ExecResponse, SessionError> {
        let sid = req.session_id.clone();
        let rpc = {
            let live = self.live.lock().await;
            live.get(&sid)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(sid.clone()))?
        };
        let summary = format!("exec {}", req.argv.join(" "));
        let raw_timeout_ms = if req.timeout_ms == 0 {
            60_000
        } else {
            req.timeout_ms
        };
        let clamped_timeout_ms = raw_timeout_ms.clamp(100, 3_600_000);
        let host_timeout = Duration::from_millis(clamped_timeout_ms) + Duration::from_secs(15);
        let mut agent_req = req;
        agent_req.session_id.clear();
        agent_req.timeout_ms = clamped_timeout_ms;
        let resp = rpc
            .call_with_timeout(agent_request::Payload::Exec(agent_req), host_timeout)
            .await?;
        if let Ok(session_id) = SessionId::parse(&sid) {
            let _ = self
                .artifacts
                .append_event(
                    &session_id,
                    SessionEvent {
                        seq: 0,
                        session_id: sid,
                        timestamp: None,
                        kind: "exec".to_owned(),
                        summary,
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        match resp.payload {
            Some(v1::agent_response::Payload::Exec(e)) => Ok(e),
            _ => Ok(ExecResponse::default()),
        }
    }

    /// Forks N sessions from one snapshot with fresh entropy/MAC/clock (`LC-6`).
    pub async fn fork_snapshot(
        &self,
        snapshot_id: &str,
        count: u32,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        let n = count.clamp(1, 8);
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
            n,
        )
        .await
    }

    /// Configures warm pool targets (`LC-4`).
    pub async fn configure_warm_pool(
        &self,
        targets: Vec<v1::WarmPoolTarget>,
    ) -> Result<v1::WarmPoolStatus, SessionError> {
        // Pick up a golden snapshot written after this daemon started.
        if let Err(err) = self.images.reload().await {
            warn!("image catalog reload before warm pool configure failed: {err}");
        }
        let mut cfgs = Vec::with_capacity(targets.len());
        for t in targets {
            let image = ImageTag::parse(t.image)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
            let paths = self
                .images
                .boot_paths(&image)
                .await
                .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))?;
            let resolution = t
                .resolution
                .map(|r| Resolution::new(r.width, r.height))
                .unwrap_or(Resolution::WXGA);
            cfgs.push(PoolTargetConfig {
                image,
                min_size: t.min_size,
                max_size: t.max_size.max(t.min_size),
                vcpus: if t.vcpus == 0 { 2 } else { t.vcpus },
                memory_mib: if t.memory_mib == 0 {
                    2048
                } else {
                    t.memory_mib
                },
                resolution,
                kernel_path: paths.kernel_path,
                rootfs_path: paths.rootfs_path,
                overlay_template_path: paths.overlay_template_path,
                blank_profile_path: paths.blank_profile_path,
                golden_snapshot: paths.golden_snapshot,
                variant: paths.variant,
            });
        }
        Ok(self.pool.configure(cfgs).await)
    }
}
