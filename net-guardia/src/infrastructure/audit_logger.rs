use std::future::Future;
use std::sync::Arc;

use macros::log;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::common::log::audit::AuditLog;
use crate::common::worker::Worker;
use crate::domain::common::event::{AuditEvent, DriftDetectedEvent};
use crate::interface::system::audit::AuditRepo;

pub struct AuditLogger {
    db: Arc<dyn AuditRepo>,
}

impl AuditLogger {
    pub fn new(db: Arc<dyn AuditRepo>) -> Self {
        Self { db }
    }

    /// Starts one consumer per channel. On shutdown each consumer stops waiting and persists the
    /// events already queued in its channel before it exits, so a clean stop loses no audit rows.
    /// Detection evidence and control-plane events use separate channels so a detection burst,
    /// which may lag the broadcast consumer, never displaces a control-plane row.
    pub fn start(
        self: Arc<Self>,
        detection_audit_rx: broadcast::Receiver<AuditEvent>,
        control_audit_rx: Option<mpsc::Receiver<AuditEvent>>,
        drift_rx: broadcast::Receiver<DriftDetectedEvent>,
    ) -> Vec<Worker> {
        let mut workers = Vec::new();
        let detection_logger = self.clone();
        workers.push(spawn_consumer(
            "audit_logger_detection_events",
            "detection_audit",
            detection_audit_rx,
            move |event| {
                let logger = detection_logger.clone();
                async move { logger.handle_audit_event(event).await }
            },
        ));
        if let Some(control_audit_rx) = control_audit_rx {
            let control_logger = self.clone();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let task = tokio::spawn(consume_queue(control_audit_rx, shutdown_rx, move |event| {
                let logger = control_logger.clone();
                async move { logger.handle_audit_event(event).await }
            }));
            workers.push(Worker::task("audit_logger_control_events", shutdown_tx, task));
        }
        workers.push(spawn_consumer(
            "audit_logger_drift_events",
            "drift",
            drift_rx,
            move |event| {
                let logger = self.clone();
                async move { logger.handle_drift_event(event).await }
            },
        ));
        workers
    }

    async fn handle_audit_event(&self, event: AuditEvent) {
        log!(AuditLog::AuditEvent(event.actor.clone(), event.action.clone(),));

        if let Err(e) = self
            .db
            .insert_audit_log(&event.actor, &event.action, &event.detail)
            .await
        {
            log!(AuditLog::AuditDbWriteFailed(e.to_string(), event.actor, event.action));
        }
    }

    async fn handle_drift_event(&self, event: DriftDetectedEvent) {
        let detail = serde_json::json!({
            "drifted_features": event.drifted_features,
            "max_deviation": event.max_deviation,
        })
        .to_string();

        log!(AuditLog::AuditDriftEvent(event.drifted_features.len()));

        if let Err(e) = self.db.insert_audit_log("system", "ml_drift_detected", &detail).await {
            log!(AuditLog::AuditDriftDbWriteFailed(e.to_string()));
        }
    }
}

fn spawn_consumer<T, F, Fut>(name: &'static str, channel: &'static str, rx: broadcast::Receiver<T>, handle: F) -> Worker
where
    T: Clone + Send + 'static,
    F: Fn(T) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(consume(channel, rx, shutdown_rx, handle));
    Worker::task(name, shutdown_tx, task)
}

async fn consume<T, F, Fut>(
    channel: &'static str,
    mut rx: broadcast::Receiver<T>,
    mut shutdown_rx: oneshot::Receiver<()>,
    handle: F,
) where
    T: Clone,
    F: Fn(T) -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown_rx => break,
            received = rx.recv() => match received {
                Ok(event) => handle(event).await,
                Err(RecvError::Lagged(n)) => log!(AuditLog::AuditLagged(channel, n)),
                Err(RecvError::Closed) => {
                    log!(AuditLog::AuditChannelClosed);
                    return;
                }
            },
        }
    }

    loop {
        match rx.try_recv() {
            Ok(event) => handle(event).await,
            Err(TryRecvError::Lagged(n)) => log!(AuditLog::AuditLagged(channel, n)),
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
}

async fn consume_queue<F, Fut>(mut rx: mpsc::Receiver<AuditEvent>, mut shutdown_rx: oneshot::Receiver<()>, handle: F)
where
    F: Fn(AuditEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown_rx => break,
            received = rx.recv() => match received {
                Some(event) => handle(event).await,
                None => {
                    log!(AuditLog::AuditChannelClosed);
                    return;
                }
            },
        }
    }

    rx.close();
    while let Some(event) = rx.recv().await {
        handle(event).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::common::worker::stop_all;

    fn event(actor: &str, action: String) -> AuditEvent {
        AuditEvent {
            actor: actor.to_string(),
            action,
            detail: "{}".to_string(),
        }
    }

    #[tokio::test]
    async fn queued_audit_events_are_persisted_on_shutdown() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let (audit_tx, audit_rx) = broadcast::channel::<AuditEvent>(64);
        let (control_tx, control_rx) = mpsc::channel::<AuditEvent>(64);
        let (_drift_tx, drift_rx) = broadcast::channel::<DriftDetectedEvent>(8);
        let logger = Arc::new(AuditLogger::new(db.clone() as Arc<dyn AuditRepo>));
        let before = db.list_audit_logs().await.expect("list").len();

        for i in 0..20 {
            audit_tx.send(event("tester", format!("action-{i}"))).expect("send");
            control_tx
                .send(event("admin", format!("control-{i}")))
                .await
                .expect("send");
        }
        let workers = logger.start(audit_rx, Some(control_rx), drift_rx);
        stop_all(workers, Duration::from_secs(5)).await;

        let after = db.list_audit_logs().await.expect("list").len();
        assert_eq!(after - before, 40);
    }

    #[tokio::test]
    async fn detection_burst_does_not_evict_control_plane_audit() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let (detection_tx, detection_rx) = broadcast::channel::<AuditEvent>(8);
        let (control_tx, control_rx) = mpsc::channel::<AuditEvent>(8);
        let (_drift_tx, drift_rx) = broadcast::channel::<DriftDetectedEvent>(8);
        let logger = Arc::new(AuditLogger::new(db.clone() as Arc<dyn AuditRepo>));

        control_tx
            .send(event("system", "flow_trace_stopped".to_string()))
            .await
            .expect("send control event");
        for i in 0..200 {
            let _ = detection_tx.send(event("fusion", format!("fused-{i}")));
        }
        let workers = logger.start(detection_rx, Some(control_rx), drift_rx);
        stop_all(workers, Duration::from_secs(5)).await;

        let rows = db.list_audit_logs().await.expect("list");
        assert!(rows.iter().any(|row| row.action == "flow_trace_stopped"));
        assert!(rows.iter().filter(|row| row.actor == "fusion").count() <= 8);
    }
}
