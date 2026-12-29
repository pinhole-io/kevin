use super::*;

impl SessionManager {
    pub(super) async fn reap_expired_sessions(&self) -> Result<(), SessionError> {
        let now = unix_now();
        let expired: Vec<String> = {
            let live = self.live.lock().await;
            live.values()
                .filter(|s| {
                    s.info
                        .expires_at
                        .as_ref()
                        .is_some_and(|ts| ts.seconds > 0 && ts.seconds <= now)
                })
                .map(|s| s.info.session_id.clone())
                .collect()
        };
        for sid in expired {
            let _ = self.terminate_session(&sid).await;
        }
        Ok(())
    }

    /// Creates a session from a warm pool acquire or cold boot (`LC-1..LC-4`).
    pub async fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> Result<SessionInfo, SessionError> {
        let timer = LatencyTimer::start();
        if self.live.lock().await.len() as u32 >= self.max_sessions {
            return Err(SessionError::Capacity(format!(
                "max concurrent sessions is {}",
                self.max_sessions
            )));
        }

        let image =
            ImageTag::parse(req.image).map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let paths = self.boot_paths_reload_once(&image).await?;

        let resolution = req
            .resolution
            .map(|r| Resolution::new(r.width, r.height))
            .unwrap_or(Resolution::WXGA)
            .validate()
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let vcpus = if req.vcpus == 0 { 2 } else { req.vcpus };
        let memory_mib = if req.memory_mib == 0 {
            2048
        } else {
            req.memory_mib
        };
        let ttl_secs = if req.ttl_secs == 0 {
            30 * 60
        } else {
            req.ttl_secs
        };

        let proxy = req
            .proxy
            .as_ref()
            .map(UpstreamProxy::from_proto)
            .transpose()?;
        let recording = req.recording.unwrap_or_default();
        let profile_id = if req.profile_id.is_empty() {
            None
        } else {
            Some(
                ProfileId::parse(req.profile_id)
                    .map_err(|e| SessionError::InvalidArgument(e.to_string()))?,
            )
        };
        if !paths.variant.has_desktop() {
            if profile_id.is_some() {
                return Err(SessionError::InvalidArgument(
                    "headless image does not accept a browser profile".to_owned(),
                ));
            }
            if recording.video_mp4 {
                return Err(SessionError::InvalidArgument(
                    "headless image does not accept video recording".to_owned(),
                ));
            }
        }

        let session_id = SessionId::generate();
        let profile_image_path = if let Some(pid) = &profile_id {
            let staged = self
                .profiles
                .acquire_lease(pid, &session_id, Some(&paths.blank_profile_path))
                .await?;
            self.store.set_profile_lease(pid, &session_id)?;
            Some(staged)
        } else {
            None
        };

        let mut from_warm_pool = false;
        let (handle, netns) = if req.use_warm_pool && profile_id.is_none() {
            if let Some(warm) = self
                .pool
                .try_acquire(&image, vcpus, memory_mib, resolution)
                .await
            {
                from_warm_pool = true;
                self.metrics.observe_acquire_ms(timer.elapsed_ms());
                (warm.handle, warm.netns)
            } else {
                self.cold_boot(
                    &paths,
                    vcpus,
                    memory_mib,
                    resolution,
                    profile_image_path.clone(),
                )
                .await?
            }
        } else {
            self.cold_boot(&paths, vcpus, memory_mib, resolution, profile_image_path)
                .await?
        };

        if !from_warm_pool {
            self.metrics.observe_boot_ms(timer.elapsed_ms());
        }

        let rpc = VsockRpcClient::new(handle.vsock_socket.clone());
        rpc.wait_until_ready(Duration::from_secs(60))
            .await
            .map_err(|err| {
                SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                    "guest agent not ready: {err}"
                )))
            })?;
        if let Err(err) = rpc
            .reseed_and_sync(
                proxy.as_ref().and_then(|p| p.timezone.as_deref()),
                proxy.as_ref().and_then(|p| p.locale.as_deref()),
                profile_id.is_some(),
            )
            .await
        {
            if let Some(pid) = &profile_id {
                let _ = self.vmm.destroy(&handle).await;
                netns.destroy().await;
                let _ = self.profiles.release_lease(pid, &session_id).await;
                let _ = self.store.clear_profile_lease(pid);
                return Err(SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                    "guest profile mount failed: {err}"
                ))));
            }
            warn!(session_id = %session_id, "reseed_and_sync failed: {err}");
        }

        let proxy_arc = proxy.clone().map(Arc::new);
        let forwarder = match self.spawn_netns_forwarders(&netns, proxy_arc.clone()).await {
            Ok(fwd) => fwd,
            Err(err) => {
                let _ = self.vmm.destroy(&handle).await;
                netns.destroy().await;
                if let Some(pid) = &profile_id {
                    let _ = self.profiles.release_lease(pid, &session_id).await;
                    let _ = self.store.clear_profile_lease(pid);
                }
                return Err(err);
            }
        };

        self.artifacts.ensure_session_dir(&session_id).await?;
        let recorder = if recording.video_mp4 {
            match VideoRecorder::start(
                self.artifacts.as_ref(),
                &session_id,
                handle.vsock_socket.clone(),
                resolution.width,
                resolution.height,
            )
            .await
            {
                Ok(r) => Some(r),
                Err(err) => {
                    warn!(session_id = %session_id, "video recorder disabled: {err}");
                    None
                }
            }
        } else {
            None
        };

        let now = unix_now();
        let info = SessionInfo {
            session_id: session_id.as_str().to_owned(),
            image: image.as_str().to_owned(),
            kernel: paths.kernel_version.clone(),
            state: SessionState::Running as i32,
            vcpus,
            memory_mib,
            resolution: Some(resolution.into()),
            profile_id: profile_id
                .as_ref()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default(),
            from_warm_pool,
            human_in_control: false,
            created_at: Some(prost_types::Timestamp {
                seconds: now,
                nanos: 0,
            }),
            expires_at: Some(prost_types::Timestamp {
                seconds: now + ttl_secs as i64,
                nanos: 0,
            }),
        };

        let row = SessionRow {
            session_id: session_id.clone(),
            vm_id: handle.vm_id.clone(),
            image: image.clone(),
            kernel: paths.kernel_version,
            state: SessionState::Running as i32,
            vcpus,
            memory_mib,
            width: resolution.width,
            height: resolution.height,
            profile_id: profile_id.clone(),
            from_warm_pool,
            human_in_control: false,
            vm_handle_json: encode_vm_handle(&handle)?,
            netns_name: netns.name.clone(),
            vsock_socket: handle.vsock_socket.clone(),
            expires_unix: now + ttl_secs as i64,
            created_unix: now,
            record_video: recording.video_mp4,
            screenshot_per_action: recording.screenshot_per_action,
            proxy_host: proxy.as_ref().map(|p| p.host.clone()),
            proxy_port: proxy.as_ref().map(|p| p.port),
            proxy_scheme: proxy.as_ref().map(|p| p.scheme as i32),
        };
        self.store.upsert_session(&row)?;
        self.gateway
            .register_session(&session_id, handle.vsock_socket.clone())
            .await;

        let _ = self
            .artifacts
            .append_event(
                &session_id,
                SessionEvent {
                    seq: 0,
                    session_id: session_id.as_str().to_owned(),
                    timestamp: None,
                    kind: "lifecycle".to_owned(),
                    summary: if from_warm_pool {
                        "acquired from warm pool".to_owned()
                    } else {
                        "created".to_owned()
                    },
                    screenshot_path: String::new(),
                    metadata_json: "{}".to_owned(),
                },
            )
            .await;

        let elapsed_ms = timer.elapsed_ms();
        let has_network = handle.has_network;
        let netns_name = netns.name.clone();
        let vm_id = handle.vm_id.clone();

        self.live.lock().await.insert(
            session_id.as_str().to_owned(),
            LiveSession {
                info: info.clone(),
                handle,
                netns,
                rpc,
                _proxy: proxy_arc,
                _forwarder: forwarder,
                recorder,
                profile_id,
                screenshot_per_action: recording.screenshot_per_action,
                _record_video: recording.video_mp4,
                human_in_control: false,
                cdp_gate: None,
            },
        );
        self.metrics.inc_sessions_created();
        self.refresh_active_metric().await;
        tracing::info!(
            session_id = %session_id,
            vm_id = %vm_id,
            image = %image,
            has_network,
            netns = %netns_name,
            from_warm_pool,
            elapsed_ms,
            "kevind session created"
        );
        Ok(info)
    }

    /// Returns session metadata.
    pub async fn get_session(&self, session_id: &str) -> Result<SessionInfo, SessionError> {
        let live = self.live.lock().await;
        live.get(session_id)
            .map(|s| s.info.clone())
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))
    }

    /// Lists sessions.
    pub async fn list_sessions(
        &self,
        include_terminated: bool,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        if include_terminated {
            Ok(self
                .store
                .list_sessions(true)?
                .into_iter()
                .map(|r| session_info_from_row(&r))
                .collect())
        } else {
            let live = self.live.lock().await;
            Ok(live.values().map(|s| s.info.clone()).collect())
        }
    }
}
