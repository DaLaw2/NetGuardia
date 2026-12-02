use std::sync::Arc;

use macros::log;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::common::log::audit::AuditLog;
use crate::domain::common::event::{AuditEvent, DriftDetectedEvent};
use crate::interface::system::audit::AuditRepo;

pub struct AuditLogger {
    db: Arc<dyn AuditRepo>,
}

impl AuditLogger {
    pub fn new(db: Arc<dyn AuditRepo>) -> Self {
        Self { db }
    }

    pub async fn run_audit_events(self: Arc<Self>, mut rx: broadcast::Receiver<AuditEvent>) {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    self.handle_audit_event(event).await;
                }
                Err(RecvError::Lagged(n)) => {
                    log!(AuditLog::AuditLagged("audit".to_string(), n));
                }
                Err(RecvError::Closed) => {
                    log!(AuditLog::AuditChannelClosed);
                    break;
                }
            }
        }
    }

    pub async fn run_drift_events(self: Arc<Self>, mut rx: broadcast::Receiver<DriftDetectedEvent>) {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    self.handle_drift_event(event).await;
                }
                Err(RecvError::Lagged(n)) => {
                    log!(AuditLog::AuditLagged("drift".to_string(), n));
                }
                Err(RecvError::Closed) => {
                    log!(AuditLog::AuditChannelClosed);
                    break;
                }
            }
        }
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

        let action = if event.drifted_features.is_empty() {
            "ml_drift_cleared"
        } else {
            "ml_drift_detected"
        };
        if let Err(e) = self.db.insert_audit_log("system", action, &detail).await {
            log!(AuditLog::AuditDriftDbWriteFailed(e.to_string()));
        }
    }
}
