use std::future::Future;
use std::sync::Arc;

use macros::log;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{broadcast, oneshot};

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
    pub fn start(
        self: Arc<Self>,
        audit_rx: broadcast::Receiver<AuditEvent>,
        drift_rx: broadcast::Receiver<DriftDetectedEvent>,
    ) -> Vec<Worker> {
        let audit_logger = self.clone();
        let audit = spawn_consumer("audit_logger_audit_events", "audit", audit_rx, move |event| {
            let logger = audit_logger.clone();
            async move { logger.handle_audit_event(event).await }
        });
        let drift = spawn_consumer("audit_logger_drift_events", "drift", drift_rx, move |event| {
            let logger = self.clone();
            async move { logger.handle_drift_event(event).await }
        });
        vec![audit, drift]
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::common::worker::stop_all;

    #[tokio::test]
    async fn queued_audit_events_are_persisted_on_shutdown() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let (audit_tx, audit_rx) = broadcast::channel::<AuditEvent>(64);
        let (_drift_tx, drift_rx) = broadcast::channel::<DriftDetectedEvent>(8);
        let logger = Arc::new(AuditLogger::new(db.clone() as Arc<dyn AuditRepo>));
        let before = db.list_audit_logs().await.expect("list").len();

        for i in 0..20 {
            let event = AuditEvent {
                actor: "tester".to_string(),
                action: format!("action-{i}"),
                detail: "{}".to_string(),
            };
            audit_tx.send(event).expect("send");
        }
        let workers = logger.start(audit_rx, drift_rx);
        stop_all(workers, Duration::from_secs(5)).await;

        let after = db.list_audit_logs().await.expect("list").len();
        assert_eq!(after - before, 20);
    }
}
