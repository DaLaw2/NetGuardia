use async_trait::async_trait;

use crate::domain::common::event::AuditEvent;
use crate::interface::error::Error;

#[async_trait]
pub trait ConfigRepo: Send + Sync {
    async fn get_config_value(&self, key: &str) -> Result<Option<String>, Error>;
    async fn set_config_value(&self, key: &str, value: &str) -> Result<(), Error>;
}

/// One configuration update: plain settings, secret settings in plaintext, and the audit row that
/// records it. The store seals the secrets and commits all three together or not at all.
pub struct SettingsChange {
    pub values: Vec<(String, String)>,
    pub secrets: Vec<(String, String)>,
    pub audit: AuditEvent,
}

#[async_trait]
pub trait SettingsStore: Send + Sync {
    async fn save_settings(&self, change: SettingsChange) -> Result<(), Error>;
}
