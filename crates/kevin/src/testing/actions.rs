use super::*;

impl MockDaemon {
    pub(super) async fn screenshot_impl(
        &self,
        request: Request<ScreenshotRequest>,
    ) -> std::result::Result<Response<ScreenshotResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let res = sess.info.resolution.unwrap_or(v1::Resolution {
            width: 1280,
            height: 800,
        });
        Ok(Response::new(ScreenshotResponse {
            data: SAMPLE_PNG.to_vec(),
            format: v1::ImageFormat::Png as i32,
            width: res.width,
            height: res.height,
            artifact_path: String::new(),
        }))
    }

    pub(super) async fn act_impl(
        &self,
        request: Request<ActRequest>,
    ) -> std::result::Result<Response<ActResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if sess.info.human_in_control {
            return Err(Status::failed_precondition(
                "HUMAN_IN_CONTROL: agent input paused while human controls live view",
            ));
        }
        match &req.action {
            Some(act_request::Action::MouseMove(m)) => sess.cursor = (m.x, m.y),
            Some(act_request::Action::MouseClick(c)) => {
                if let (Some(x), Some(y)) = (c.x, c.y) {
                    sess.cursor = (x, y);
                }
            }
            Some(act_request::Action::MouseDrag(d)) => sess.cursor = (d.end_x, d.end_y),
            _ => {}
        }
        let seq = record_event(sess, "action", "dispatched action", "");
        let screenshot = sess.screenshot_per_action.then(|| ScreenshotResponse {
            data: SAMPLE_PNG.to_vec(),
            format: v1::ImageFormat::Png as i32,
            width: 1280,
            height: 800,
            artifact_path: format!("/mock/sessions/{}/step-{seq}.png", sess.info.session_id),
        });
        Ok(Response::new(ActResponse {
            cursor_x: sess.cursor.0,
            cursor_y: sess.cursor.1,
            screenshot,
            event_seq: seq,
        }))
    }

    pub(super) async fn exec_impl(
        &self,
        request: Request<ExecRequest>,
    ) -> std::result::Result<Response<ExecResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        record_event(sess, "exec", &req.argv.join(" "), "");
        Ok(Response::new(ExecResponse {
            exit_code: 0,
            stdout: req.argv.join(" ").into_bytes(),
            stderr: Vec::new(),
            timed_out: false,
        }))
    }

    pub(super) async fn read_file_impl(
        &self,
        request: Request<ReadFileRequest>,
    ) -> std::result::Result<Response<FileBytesResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let data = sess
            .files
            .get(&req.path)
            .cloned()
            .ok_or_else(|| Status::not_found("file not found"))?;
        Ok(Response::new(FileBytesResponse { data }))
    }

    pub(super) async fn write_file_impl(
        &self,
        request: Request<WriteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.insert(req.path.clone(), req.data);
        record_event(sess, "file.write", &req.path, "");
        Ok(Response::new(Empty {}))
    }

    pub(super) async fn list_dir_impl(
        &self,
        request: Request<ListDirRequest>,
    ) -> std::result::Result<Response<ListDirResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let entries = sess
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(&req.path))
            .map(|(k, v)| DirEntry {
                name: k.clone(),
                is_dir: false,
                size_bytes: v.len() as u64,
                mode: 0o644,
            })
            .collect();
        Ok(Response::new(ListDirResponse { entries }))
    }

    pub(super) async fn delete_file_impl(
        &self,
        request: Request<DeleteFileRequest>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.remove(&req.path);
        Ok(Response::new(Empty {}))
    }

    pub(super) async fn download_file_impl(
        &self,
        request: Request<ReadFileRequest>,
    ) -> std::result::Result<Response<ChunkBoxStream>, Status> {
        let req = request.into_inner();
        let state = self.state.lock().await;
        let sess = state
            .sessions
            .get(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        let data = sess
            .files
            .get(&req.path)
            .cloned()
            .ok_or_else(|| Status::not_found("file not found"))?;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let _ = tx.send(Ok(FileChunk { data })).await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    pub(super) async fn upload_file_impl(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> std::result::Result<Response<Empty>, Status> {
        let mut stream = request.into_inner();
        let mut session_id = String::new();
        let mut path = String::new();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.message().await? {
            if session_id.is_empty() {
                session_id = chunk.session_id;
                path = chunk.path;
            }
            buf.extend_from_slice(&chunk.data);
        }
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        sess.files.insert(path, buf);
        Ok(Response::new(Empty {}))
    }

    pub(super) async fn create_live_view_impl(
        &self,
        request: Request<CreateLiveViewRequest>,
    ) -> std::result::Result<Response<LiveViewInfo>, Status> {
        let req = request.into_inner();
        let mut state = self.state.lock().await;
        let sess = state
            .sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found("session not found"))?;
        if req.interactive {
            sess.info.human_in_control = true;
            record_event(sess, "control.human_takeover", "human took control", "");
        }
        let created = now_ts();
        Ok(Response::new(LiveViewInfo {
            token_id: "tok-mock".to_owned(),
            ws_url: format!("ws://127.0.0.1:6080/live/{}?token=mock", req.session_id),
            interactive: req.interactive,
            expires_at: Some(prost_types::Timestamp {
                seconds: created.seconds + req.ttl_secs as i64,
                nanos: created.nanos,
            }),
            view_url: format!("http://127.0.0.1:6080/view/{}?token=mock", req.session_id),
        }))
    }

    pub(super) async fn list_profiles_impl(
        &self,
        _request: Request<ListProfilesRequest>,
    ) -> std::result::Result<Response<ListProfilesResponse>, Status> {
        let state = self.state.lock().await;
        let profiles = state
            .profiles
            .iter()
            .map(|(id, lease)| ProfileInfo {
                profile_id: id.clone(),
                size_bytes: 4096,
                encrypted: true,
                leased_by_session: lease.clone().unwrap_or_default(),
                updated_at: Some(now_ts()),
            })
            .collect();
        Ok(Response::new(ListProfilesResponse { profiles }))
    }
}
