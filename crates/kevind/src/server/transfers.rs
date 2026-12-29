use super::*;

impl DaemonService {
    pub(super) async fn exec_stream_impl(
        &self,
        request: Request<Streaming<ExecStreamInput>>,
    ) -> Result<Response<ExecOutStream>, Status> {
        // P1 streaming exec: accept the start frame, run a one-shot exec, and stream stdout/stderr.
        let mut inbound = request.into_inner();
        let start = loop {
            match inbound
                .message()
                .await
                .map_err(|e| Status::internal(e.to_string()))?
            {
                Some(msg) => match msg.payload {
                    Some(v1::exec_stream_input::Payload::Start(req)) => break req,
                    _ => continue,
                },
                None => return Err(Status::invalid_argument("exec stream missing start frame")),
            }
        };
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            match mgr.exec(start).await {
                Ok(resp) => {
                    if !resp.stdout.is_empty() {
                        let _ = tx
                            .send(Ok(ExecStreamOutput {
                                payload: Some(v1::exec_stream_output::Payload::StdoutChunk(
                                    resp.stdout,
                                )),
                            }))
                            .await;
                    }
                    if !resp.stderr.is_empty() {
                        let _ = tx
                            .send(Ok(ExecStreamOutput {
                                payload: Some(v1::exec_stream_output::Payload::StderrChunk(
                                    resp.stderr,
                                )),
                            }))
                            .await;
                    }
                    let _ = tx
                        .send(Ok(ExecStreamOutput {
                            payload: Some(v1::exec_stream_output::Payload::ExitCode(
                                resp.exit_code,
                            )),
                        }))
                        .await;
                }
                Err(err) => {
                    let _ = tx.send(Err(map_err(err))).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    pub(super) async fn download_file_impl(
        &self,
        request: Request<ReadFileRequest>,
    ) -> Result<Response<FileChunkStream>, Status> {
        let data = self
            .manager
            .read_file(request.into_inner())
            .await
            .map_err(map_err)?;
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            const CHUNK: usize = 64 * 1024;
            for chunk in data.data.chunks(CHUNK) {
                if tx
                    .send(Ok(FileChunk {
                        data: chunk.to_vec(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    pub(super) async fn upload_file_impl(
        &self,
        request: Request<Streaming<UploadFileChunk>>,
    ) -> Result<Response<Empty>, Status> {
        let mut inbound = request.into_inner();
        let mut session_id = String::new();
        let mut path = String::new();
        let mut mode = 0o644_u32;
        let mut data = Vec::new();
        while let Some(chunk) = inbound
            .message()
            .await
            .map_err(|e| Status::internal(e.to_string()))?
        {
            if session_id.is_empty() {
                session_id = chunk.session_id;
                path = chunk.path;
                if chunk.mode != 0 {
                    mode = chunk.mode;
                }
            }
            if data.len() + chunk.data.len() > 16 * 1024 * 1024 {
                return Err(Status::resource_exhausted("upload exceeds 16 MiB limit"));
            }
            data.extend_from_slice(&chunk.data);
        }
        if session_id.is_empty() || path.is_empty() {
            return Err(Status::invalid_argument(
                "upload missing session_id or path",
            ));
        }
        self.manager
            .write_file(WriteFileRequest {
                session_id,
                path,
                data,
                mode,
            })
            .await
            .map_err(map_err)?;
        Ok(Response::new(Empty {}))
    }

    pub(super) async fn list_profiles_impl(
        &self,
        _request: Request<ListProfilesRequest>,
    ) -> Result<Response<ListProfilesResponse>, Status> {
        let records = self
            .manager
            .profiles
            .list()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let profiles = records
            .into_iter()
            .map(|r| ProfileInfo {
                profile_id: r.profile_id.as_str().to_owned(),
                size_bytes: r.size_bytes,
                encrypted: r.encrypted,
                leased_by_session: r
                    .leased_by
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
                updated_at: Some(prost_types::Timestamp {
                    seconds: r.updated_unix_secs,
                    nanos: 0,
                }),
            })
            .collect();
        Ok(Response::new(ListProfilesResponse { profiles }))
    }

    pub(super) async fn export_profile_impl(
        &self,
        request: Request<ProfileIdRequest>,
    ) -> Result<Response<FileChunkStream>, Status> {
        let pid = ProfileId::parse(request.into_inner().profile_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let data = self
            .manager
            .profiles
            .export(&pid)
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            const CHUNK: usize = 64 * 1024;
            for chunk in data.chunks(CHUNK) {
                if tx
                    .send(Ok(FileChunk {
                        data: chunk.to_vec(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}
