use async_trait::async_trait;

use crate::domain::notification::credentials::TelegramCredentials;
use crate::interface::error::Error;

#[async_trait]
pub trait SetupRepo: Send + Sync {
    /// `secrets` are plaintext; the store seals them before they are persisted.
    async fn complete_setup_atomically(
        &self,
        config_values: Vec<(String, String)>,
        secrets: Vec<(String, String)>,
        telegram: Option<TelegramCredentials>,
        admin_username: &str,
        password_hash: &str,
    ) -> Result<(), Error>;
}
