use super::*;

impl DaemonService {
    pub(super) async fn snapshot_session_impl(
        &self,
        request: Request<SnapshotSessionRequest>,
    ) -> Result<Response<ProgressStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(OperationProgress {
                    operation_id: format!("snap-{}", req.session_id),
                    stage: "snapshotting".to_owned(),
                    percent: 10,
                    done: false,
                    snapshot_id: String::new(),
                    sessions: vec![],
                }))
                .await;
            match mgr
                .snapshot_session(&req.session_id, req.diff, &req.label)
                .await
            {
                Ok(id) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("snap-{}", req.session_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: id.as_str().to_owned(),
                            sessions: vec![],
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

    pub(super) async fn restore_session_impl(
        &self,
        request: Request<RestoreSessionRequest>,
    ) -> Result<Response<ProgressStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(OperationProgress {
                    operation_id: format!("restore-{}", req.snapshot_id),
                    stage: "restoring".to_owned(),
                    percent: 10,
                    done: false,
                    snapshot_id: req.snapshot_id.clone(),
                    sessions: vec![],
                }))
                .await;
            match mgr
                .restore_session(&req.snapshot_id, req.ttl_secs, req.proxy, req.recording)
                .await
            {
                Ok(info) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("restore-{}", req.snapshot_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: req.snapshot_id,
                            sessions: vec![info],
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

    pub(super) async fn fork_snapshot_impl(
        &self,
        request: Request<ForkSnapshotRequest>,
    ) -> Result<Response<ProgressStream>, Status> {
        let req = request.into_inner();
        let mgr = Arc::clone(&self.manager);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            match mgr
                .fork_snapshot(
                    &req.snapshot_id,
                    req.count,
                    req.ttl_secs,
                    req.proxy,
                    req.recording,
                )
                .await
            {
                Ok(sessions) => {
                    let _ = tx
                        .send(Ok(OperationProgress {
                            operation_id: format!("fork-{}", req.snapshot_id),
                            stage: "done".to_owned(),
                            percent: 100,
                            done: true,
                            snapshot_id: req.snapshot_id,
                            sessions,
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

    pub(super) async fn stream_events_impl(
        &self,
        request: Request<SessionIdRequest>,
    ) -> Result<Response<EventStream>, Status> {
        let sid = SessionId::parse(request.into_inner().session_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut rx = self.manager.artifacts.subscribe(&sid).await;
        let (tx, out_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}
