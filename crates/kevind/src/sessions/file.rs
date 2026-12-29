use super::*;

impl SessionManager {
    /// Reads a guest file (`SH-3`).
    pub async fn read_file(&self, req: ReadFileRequest) -> Result<FileBytesResponse, SessionError> {
        let session_id = req.session_id.clone();
        let mut agent_req = req;
        agent_req.session_id.clear();
        self.forward_file_bytes(session_id, agent_request::Payload::ReadFile(agent_req))
            .await
    }

    pub(super) async fn forward_file_bytes(
        &self,
        session_id: String,
        payload: agent_request::Payload,
    ) -> Result<FileBytesResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(session_id))?
        };
        let resp = rpc.call(payload).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::FileBytes(b)) => Ok(b),
            _ => Ok(FileBytesResponse::default()),
        }
    }

    /// Writes a guest file (`SH-3`).
    pub async fn write_file(&self, req: WriteFileRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::WriteFile(agent_req))
            .await?;
        Ok(())
    }

    /// Lists a guest directory (`SH-3`).
    pub async fn list_dir(&self, req: ListDirRequest) -> Result<ListDirResponse, SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let resp = rpc.call(agent_request::Payload::ListDir(agent_req)).await?;
        match resp.payload {
            Some(v1::agent_response::Payload::ListDir(l)) => Ok(l),
            _ => Ok(ListDirResponse::default()),
        }
    }

    /// Deletes a guest file or directory (`SH-3`).
    pub async fn delete_file(&self, req: DeleteFileRequest) -> Result<(), SessionError> {
        let rpc = {
            let live = self.live.lock().await;
            live.get(&req.session_id)
                .map(|s| s.rpc.clone())
                .ok_or_else(|| SessionError::NotFound(req.session_id.clone()))?
        };
        let mut agent_req = req;
        agent_req.session_id.clear();
        let _ = rpc
            .call(agent_request::Payload::DeleteFile(agent_req))
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn restore_from_files(
        &self,
        image: &ImageTag,
        kernel: &str,
        vcpus: u32,
        memory_mib: u32,
        resolution: Resolution,
        files: SnapshotFiles,
        ttl_secs: u64,
        proxy: Option<v1::ProxyConfig>,
        recording: Option<v1::RecordingConfig>,
        count: u32,
    ) -> Result<Vec<SessionInfo>, SessionError> {
        let paths = self
            .images
            .boot_paths(image)
            .await
            .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))?;
        let upstream = proxy.as_ref().map(UpstreamProxy::from_proto).transpose()?;
        let recording = recording.unwrap_or_default();
        if !paths.variant.has_desktop() && recording.video_mp4 {
            return Err(SessionError::InvalidArgument(
                "headless image does not accept video recording".to_owned(),
            ));
        }
        let ttl_secs = if ttl_secs == 0 { 30 * 60 } else { ttl_secs };
        let mut out = Vec::with_capacity(count as usize);

        for _ in 0..count {
            if self.live.lock().await.len() as u32 >= self.max_sessions {
                return Err(SessionError::Capacity(format!(
                    "max concurrent sessions is {}",
                    self.max_sessions
                )));
            }
            let session_id = SessionId::generate();
            let vm_id = VmId::generate();
            let netns = if self.real_netns {
                VmNetns::create(&vm_id).await?
            } else {
                VmNetns::simulated(&vm_id)
            };
            let handle = self
                .vmm
                .restore(&RestoreSpec {
                    vm_id: vm_id.clone(),
                    snapshot: files.clone(),
                    rootfs_path: paths.rootfs_path.clone(),
                    profile_image_path: files
                        .has_profile_drive
                        .then(|| paths.blank_profile_path.clone()),
                    netns_path: netns.real.then(|| netns.path.clone()),
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    vcpus,
                    memory_mib,
                    uffd_socket_path: None,
                })
                .await
                .inspect_err(|_| {
                    // Best-effort cleanup of the netns on failure.
                    let netns = netns.clone();
                    tokio::spawn(async move {
                        netns.destroy().await;
                    });
                })?;

            let rpc = VsockRpcClient::new(handle.vsock_socket.clone());
            rpc.wait_until_ready(Duration::from_secs(60))
                .await
                .map_err(|err| {
                    SessionError::Vmm(kevin_vmm::VmmError::Process(format!(
                        "guest agent not ready: {err}"
                    )))
                })?;
            let _ = rpc
                .reseed_and_sync(
                    upstream.as_ref().and_then(|p| p.timezone.as_deref()),
                    upstream.as_ref().and_then(|p| p.locale.as_deref()),
                    false,
                )
                .await;

            let upstream_arc = upstream.clone().map(Arc::new);
            let forwarder = match self
                .spawn_netns_forwarders(&netns, upstream_arc.clone())
                .await
            {
                Ok(fwd) => fwd,
                Err(err) => {
                    let _ = self.vmm.destroy(&handle).await;
                    netns.destroy().await;
                    return Err(err);
                }
            };

            self.artifacts.ensure_session_dir(&session_id).await?;
            let recorder = if recording.video_mp4 {
                VideoRecorder::start(
                    self.artifacts.as_ref(),
                    &session_id,
                    handle.vsock_socket.clone(),
                    resolution.width,
                    resolution.height,
                )
                .await
                .ok()
            } else {
                None
            };

            let now = unix_now();
            let info = SessionInfo {
                session_id: session_id.as_str().to_owned(),
                image: image.as_str().to_owned(),
                kernel: kernel.to_owned(),
                state: SessionState::Running as i32,
                vcpus,
                memory_mib,
                resolution: Some(resolution.into()),
                profile_id: String::new(),
                from_warm_pool: false,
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
            self.store.upsert_session(&SessionRow {
                session_id: session_id.clone(),
                vm_id,
                image: image.clone(),
                kernel: kernel.to_owned(),
                state: SessionState::Running as i32,
                vcpus,
                memory_mib,
                width: resolution.width,
                height: resolution.height,
                profile_id: None,
                from_warm_pool: false,
                human_in_control: false,
                vm_handle_json: encode_vm_handle(&handle)?,
                netns_name: netns.name.clone(),
                vsock_socket: handle.vsock_socket.clone(),
                expires_unix: now + ttl_secs as i64,
                created_unix: now,
                record_video: recording.video_mp4,
                screenshot_per_action: recording.screenshot_per_action,
                proxy_host: upstream.as_ref().map(|p| p.host.clone()),
                proxy_port: upstream.as_ref().map(|p| p.port),
                proxy_scheme: upstream.as_ref().map(|p| p.scheme as i32),
            })?;
            self.gateway
                .register_session(&session_id, handle.vsock_socket.clone())
                .await;
            self.live.lock().await.insert(
                session_id.as_str().to_owned(),
                LiveSession {
                    info: info.clone(),
                    handle,
                    netns,
                    rpc,
                    _proxy: upstream_arc,
                    _forwarder: forwarder,
                    recorder,
                    profile_id: None,
                    screenshot_per_action: recording.screenshot_per_action,
                    _record_video: recording.video_mp4,
                    human_in_control: false,
                    cdp_gate: None,
                },
            );
            self.metrics.inc_sessions_created();
            out.push(info);
        }
        self.refresh_active_metric().await;
        Ok(out)
    }

    /// Returns artifact paths for a session (`OB-1..OB-3`).
    pub async fn get_artifacts(&self, session_id: &str) -> Result<SessionArtifacts, SessionError> {
        let sid = SessionId::parse(session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let paths = self.artifacts.paths(&sid).await?;
        Ok(SessionArtifacts {
            session_dir: paths.session_dir.display().to_string(),
            events_jsonl_path: paths.events_jsonl.display().to_string(),
            video_mp4_path: paths.video_mp4.display().to_string(),
            screenshot_paths: paths
                .screenshots
                .into_iter()
                .map(|p| p.display().to_string())
                .collect(),
        })
    }
}
