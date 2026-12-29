use super::*;

impl SessionManager {
    /// Spawns background TTL reaper and artifact TTL cleanup tasks.
    pub fn spawn_maintenance(self: &Arc<Self>, cancel: CancellationToken, artifact_ttl: Duration) {
        let mgr = Arc::clone(self);
        let cancel_ttl = cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    () = cancel_ttl.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = mgr.reap_expired_sessions().await {
                            warn!("TTL reaper error: {err}");
                        }
                    }
                }
            }
        });

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(300));
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        match mgr.artifacts.reap_expired(artifact_ttl).await {
                            Ok(n) if n > 0 => info!(removed = n, "reaped expired session artifacts"),
                            Err(err) => warn!("artifact reaper error: {err}"),
                            _ => {}
                        }
                    }
                }
            }
        });
    }

    pub(super) async fn refresh_active_metric(&self) {
        let n = self.live.lock().await.len() as u64;
        self.metrics.set_sessions_active(n);
        let status = self.pool.status().await;
        let ready: u64 = status.images.iter().map(|i| u64::from(i.ready)).sum();
        let warming: u64 = status.images.iter().map(|i| u64::from(i.warming)).sum();
        self.metrics.set_pool_ready(ready);
        self.metrics.set_pool_warming(warming);
    }

    pub(super) async fn cold_boot(
        &self,
        paths: &crate::images::ImageBootPaths,
        vcpus: u32,
        memory_mib: u32,
        resolution: Resolution,
        profile_image_path: Option<PathBuf>,
    ) -> Result<(VmHandle, VmNetns), SessionError> {
        let vm_id = VmId::generate();
        let netns = if self.real_netns {
            VmNetns::create(&vm_id).await?
        } else {
            VmNetns::simulated(&vm_id)
        };

        let mut mac_seed = [0_u8; 4];
        let _ = getrandom::fill(&mut mac_seed);

        // A profile session can restore the golden snapshot when that snapshot
        // includes an unmounted `/dev/vdc` slot. When real networking is
        // enabled, skip snapshots captured without `eth0` so cold boot attaches
        // the TAP device.
        let golden = paths
            .golden_snapshot
            .as_ref()
            .filter(|snap| {
                (profile_image_path.is_none() || snap.has_profile_drive)
                    && (!netns.real || snap.has_network)
            })
            .cloned();
        let boot_res = if let Some(golden) = golden {
            let restore_profile = if profile_image_path.is_some() {
                profile_image_path
            } else {
                golden
                    .has_profile_drive
                    .then(|| paths.blank_profile_path.clone())
            };
            self.vmm
                .restore(&RestoreSpec {
                    vm_id: vm_id.clone(),
                    snapshot: golden,
                    rootfs_path: paths.rootfs_path.clone(),
                    profile_image_path: restore_profile,
                    netns_path: netns.real.then(|| netns.path.clone()),
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    vcpus,
                    memory_mib,
                    uffd_socket_path: None,
                })
                .await
        } else {
            self.vmm
                .boot(&VmSpec {
                    vm_id: vm_id.clone(),
                    kernel_path: paths.kernel_path.clone(),
                    rootfs_path: paths.rootfs_path.clone(),
                    overlay_template_path: paths.overlay_template_path.clone(),
                    profile_image_path,
                    vcpus,
                    memory_mib,
                    resolution,
                    guest_mac: generate_guest_mac(&mac_seed),
                    netns_path: netns.real.then(|| netns.path.clone()),
                    guest_cid: 3,
                    jailer_uid: self.jailer_uid,
                    jailer_gid: self.jailer_gid,
                    balloon_mib: None,
                    for_golden_snapshot: false,
                })
                .await
        };

        match boot_res {
            Ok(handle) => Ok((handle, netns)),
            Err(err) => {
                netns.destroy().await;
                Err(err.into())
            }
        }
    }

    pub(super) async fn spawn_netns_forwarders(
        &self,
        netns: &VmNetns,
        upstream: Option<Arc<UpstreamProxy>>,
    ) -> Result<Option<ProxyForwarderHandle>, SessionError> {
        if !netns.real {
            return Ok(None);
        }
        let tcp_addr = SocketAddr::new(IpAddr::V4(HOST_TAP_IP), TRANSPARENT_TCP_PORT);
        let std_tcp = bind_listener_in_netns(&netns.path, tcp_addr)?;
        let tcp_listener = tokio::net::TcpListener::from_std(std_tcp)?;

        let dns_addr = SocketAddr::new(IpAddr::V4(HOST_TAP_IP), TRANSPARENT_DNS_PORT);
        let std_dns_udp = bind_udp_in_netns(&netns.path, dns_addr)?;
        let dns_udp = tokio::net::UdpSocket::from_std(std_dns_udp)?;
        let std_dns_tcp = bind_listener_in_netns(&netns.path, dns_addr)?;
        let dns_tcp = tokio::net::TcpListener::from_std(std_dns_tcp)?;

        let cancel = CancellationToken::new();
        spawn_transparent_forwarder_with_cancel(
            tcp_listener,
            upstream.clone(),
            None,
            cancel.clone(),
        );
        spawn_dns_forwarder_with_cancel(dns_udp, dns_tcp, upstream, None, cancel.clone());
        Ok(Some(ProxyForwarderHandle::new(cancel)))
    }

    /// Issues a live-view token and returns the WebSocket and HTML5 viewer URLs (`LV-1..LV-3`).
    pub async fn create_live_view(
        &self,
        req: CreateLiveViewRequest,
    ) -> Result<LiveViewInfo, SessionError> {
        let sid = SessionId::parse(&req.session_id)
            .map_err(|e| SessionError::InvalidArgument(e.to_string()))?;
        let image_tag = {
            let live = self.live.lock().await;
            let session = live
                .get(sid.as_str())
                .ok_or_else(|| SessionError::NotFound(sid.as_str().to_owned()))?;
            ImageTag::parse(&session.info.image)
                .map_err(|e| SessionError::InvalidArgument(e.to_string()))?
        };
        let paths = self.boot_paths_reload_once(&image_tag).await?;
        if !paths.variant.has_desktop() {
            return Err(SessionError::FailedPrecondition(
                "image variant does not provide a desktop display for live view".to_owned(),
            ));
        }
        let ttl = Duration::from_secs(if req.ttl_secs == 0 { 600 } else { req.ttl_secs });
        let issued: IssuedViewToken = self
            .tokens
            .issue(sid.clone(), req.interactive, ttl)
            .await
            .map_err(SessionError::InvalidArgument)?;

        if req.interactive {
            let mut live = self.live.lock().await;
            if let Some(session) = live.get_mut(sid.as_str()) {
                session.human_in_control = true;
                session.info.human_in_control = true;
            }
            self.store.set_human_in_control(sid.as_str(), true)?;
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: sid.as_str().to_owned(),
                        timestamp: None,
                        kind: "takeover".to_owned(),
                        summary: "human took interactive control".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }

        let expires = unix_now() + issued.ttl.as_secs() as i64;
        Ok(LiveViewInfo {
            token_id: issued.token_id,
            ws_url: self.gateway.live_view_ws_url(&sid, &issued.raw_secret),
            interactive: issued.interactive,
            expires_at: Some(prost_types::Timestamp {
                seconds: expires,
                nanos: 0,
            }),
            view_url: self.gateway.live_view_url(&sid, &issued.raw_secret),
        })
    }

    /// Revokes a live-view token.
    pub async fn revoke_live_view(
        &self,
        session_id: &str,
        token_id: &str,
    ) -> Result<(), SessionError> {
        let _ = session_id;
        let _ = self.tokens.revoke(token_id).await;
        Ok(())
    }

    /// Releases human interactive control back to the agent (`LV-3`).
    pub async fn release_control(&self, session_id: &str) -> Result<(), SessionError> {
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_owned()))?;
        session.human_in_control = false;
        session.info.human_in_control = false;
        session.cdp_gate = None;
        self.store.set_human_in_control(session_id, false)?;
        drop(live);
        self.tokens.revoke_session(session_id).await;
        if let Ok(sid) = SessionId::parse(session_id) {
            let _ = self
                .artifacts
                .append_event(
                    &sid,
                    SessionEvent {
                        seq: 0,
                        session_id: session_id.to_owned(),
                        timestamp: None,
                        kind: "takeover".to_owned(),
                        summary: "human released control".to_owned(),
                        screenshot_path: String::new(),
                        metadata_json: "{}".to_owned(),
                    },
                )
                .await;
        }
        Ok(())
    }

    /// Loads boot paths, and reloads the catalog once when the tag is missing.
    ///
    /// A daemon started before `kevin-image build` then sees the new manifest
    /// without a restart.
    pub(super) async fn boot_paths_reload_once(
        &self,
        image: &ImageTag,
    ) -> Result<crate::images::ImageBootPaths, SessionError> {
        match self.images.boot_paths(image).await {
            Ok(paths) => Ok(paths),
            Err(ImageCatalogError::NotFound(_)) => {
                if let Err(err) = self.images.reload().await {
                    warn!(%image, "image catalog reload after miss failed: {err}");
                }
                self.images
                    .boot_paths(image)
                    .await
                    .map_err(|_| SessionError::ImageNotFound(image.as_str().to_owned()))
            }
            Err(err) => Err(SessionError::ImageNotFound(format!(
                "{} ({err})",
                image.as_str()
            ))),
        }
    }
}
