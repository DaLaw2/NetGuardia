use std::sync::Arc;

use async_trait::async_trait;

use crate::domain::common::event::AuditEvent;
use crate::domain::notification::alert::AlertPayload;
use crate::domain::notification::credentials::TelegramCredentials;
use crate::interface::error::Error;

#[async_trait]
pub trait AlertNotifier: Send + Sync {
    async fn send_alert(&self, payload: &AlertPayload) -> Result<(), Error>;
    async fn send_test_message(&self) -> Result<(), Error>;
}

pub trait AlertNotifierFactory: Send + Sync {
    fn create(&self) -> Result<Arc<dyn AlertNotifier>, Error>;
}

#[async_trait]
pub trait TelegramConfigStore: Send + Sync {
    async fn load_telegram_credentials(&self) -> Result<Option<TelegramCredentials>, Error>;
    /// Replaces the stored credentials and appends `audit`, in one transaction.
    async fn save_telegram_credentials(&self, credentials: TelegramCredentials, audit: AuditEvent)
    -> Result<(), Error>;
}
