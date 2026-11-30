use std::sync::Arc;

use async_trait::async_trait;

use crate::adapter::persistence::Database;
use crate::adapter::secret_store::SecretStore;
use crate::common::error::notification::NotificationError;
use crate::domain::common::event::AuditEvent;
use crate::domain::notification::credentials::{TELEGRAM_BOT_TOKEN_SECRET, TELEGRAM_CHANNEL, TelegramCredentials};
use crate::interface::error::Error;
use crate::interface::response::notification::TelegramConfigStore;
use crate::interface::system::config_repo::{SettingsChange, SettingsStore};
use crate::interface::system::secret_store::SecretStorePort;
use crate::interface::system::setup::SetupRepo;

const TELEGRAM_CHAT_ID_FIELD: &str = "chat_id";

/// Persists configuration that carries secrets. Callers hand over plaintext; this adapter seals
/// every secret into its envelope and writes it, the settings that go with it and the audit row in
/// one transaction, so no core service ever sees an envelope or a half-applied change.
pub struct SealedConfigStore {
    database: Arc<Database>,
    sealer: Arc<SecretStore>,
}

impl SealedConfigStore {
    pub fn new(database: Arc<Database>, sealer: Arc<SecretStore>) -> Self {
        Self { database, sealer }
    }

    fn seal(&self, secrets: Vec<(String, String)>) -> Result<Vec<(String, String)>, Error> {
        secrets
            .into_iter()
            .map(|(key, plaintext)| Ok((key, self.sealer.encrypt_envelope(&plaintext)?)))
            .collect()
    }

    fn telegram_channel_row(&self, credentials: TelegramCredentials) -> Result<(String, Vec<(String, String)>), Error> {
        let config_json = serde_json::json!({ TELEGRAM_CHAT_ID_FIELD: credentials.chat_id }).to_string();
        let sealed = self.seal(vec![(TELEGRAM_BOT_TOKEN_SECRET.to_string(), credentials.bot_token)])?;
        Ok((config_json, sealed))
    }
}

#[async_trait]
impl SettingsStore for SealedConfigStore {
    async fn save_settings(&self, change: SettingsChange) -> Result<(), Error> {
        let sealed = self.seal(change.secrets)?;
        self.database
            .update_settings_atomically(change.values, sealed, change.audit)
            .await
    }
}

#[async_trait]
impl TelegramConfigStore for SealedConfigStore {
    /// The bot token is read only from the sealed secret; a token left in the channel row by an
    /// older build is never returned.
    async fn load_telegram_credentials(&self) -> Result<Option<TelegramCredentials>, Error> {
        let Some(config_json) = self.database.get_notification_config(TELEGRAM_CHANNEL).await? else {
            return Ok(None);
        };
        let config: serde_json::Value =
            serde_json::from_str(&config_json).map_err(NotificationError::InvalidChannelConfig)?;
        let chat_id = config
            .get(TELEGRAM_CHAT_ID_FIELD)
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty());
        let Some(chat_id) = chat_id else {
            return Ok(None);
        };
        let bot_token = self.sealer.get_secret(TELEGRAM_BOT_TOKEN_SECRET).await?;
        let credentials = bot_token
            .filter(|token| !token.is_empty())
            .map(|bot_token| TelegramCredentials {
                bot_token,
                chat_id: chat_id.to_string(),
            });
        Ok(credentials)
    }

    async fn save_telegram_credentials(
        &self,
        credentials: TelegramCredentials,
        audit: AuditEvent,
    ) -> Result<(), Error> {
        let (config_json, sealed) = self.telegram_channel_row(credentials)?;
        self.database
            .save_notification_channel_atomically(TELEGRAM_CHANNEL, &config_json, sealed, audit)
            .await
    }
}

#[async_trait]
impl SetupRepo for SealedConfigStore {
    async fn complete_setup_atomically(
        &self,
        config_values: Vec<(String, String)>,
        secrets: Vec<(String, String)>,
        telegram: Option<TelegramCredentials>,
        admin_username: &str,
        password_hash: &str,
    ) -> Result<(), Error> {
        let mut sealed = self.seal(secrets)?;
        let mut notification_configs = Vec::new();
        if let Some(credentials) = telegram {
            let (config_json, sealed_token) = self.telegram_channel_row(credentials)?;
            sealed.extend(sealed_token);
            notification_configs.push((TELEGRAM_CHANNEL.to_string(), config_json));
        }
        self.database
            .complete_setup_atomically(
                config_values,
                sealed,
                notification_configs,
                admin_username,
                password_hash,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::notification::credentials::SMTP_PASSWORD_SECRET;

    async fn store() -> (SealedConfigStore, Arc<Database>) {
        let database = Arc::new(Database::new(":memory:").await.expect("database"));
        let sealer = Arc::new(SecretStore::new(database.clone()));
        (SealedConfigStore::new(database.clone(), sealer), database)
    }

    fn audit(action: &str) -> AuditEvent {
        AuditEvent {
            actor: "tester".to_string(),
            action: action.to_string(),
            detail: "{}".to_string(),
        }
    }

    #[tokio::test]
    async fn settings_secrets_are_sealed_before_they_are_persisted() {
        let (store, database) = store().await;

        store
            .save_settings(SettingsChange {
                values: vec![("smtp_host".to_string(), "mail.example.test".to_string())],
                secrets: vec![(SMTP_PASSWORD_SECRET.to_string(), "hunter2-password".to_string())],
                audit: audit("config_update"),
            })
            .await
            .expect("save");

        let stored = database
            .get_app_secret(SMTP_PASSWORD_SECRET)
            .await
            .expect("read")
            .expect("secret row");
        assert!(!stored.contains("hunter2-password"));
        let envelope: serde_json::Value = serde_json::from_str(&stored).expect("envelope json");
        assert_eq!(envelope["v"], 1);
        assert_eq!(
            store
                .sealer
                .get_secret(SMTP_PASSWORD_SECRET)
                .await
                .expect("open")
                .as_deref(),
            Some("hunter2-password")
        );
        assert_eq!(
            database.get_config_value("smtp_host").await.expect("read").as_deref(),
            Some("mail.example.test")
        );
        assert_eq!(
            database.get_config_value(SMTP_PASSWORD_SECRET).await.expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn telegram_credentials_round_trip_without_plaintext_in_the_channel_row() {
        let (store, database) = store().await;
        let credentials = TelegramCredentials {
            bot_token: "123456:secret-bot-token".to_string(),
            chat_id: "-1001".to_string(),
        };

        store
            .save_telegram_credentials(credentials, audit("telegram_config_update"))
            .await
            .expect("save");

        let row = database
            .get_notification_config(TELEGRAM_CHANNEL)
            .await
            .expect("read")
            .expect("row");
        assert!(!row.contains("secret-bot-token"));
        let loaded = store
            .load_telegram_credentials()
            .await
            .expect("load")
            .expect("configured");
        assert_eq!(loaded.bot_token, "123456:secret-bot-token");
        assert_eq!(loaded.chat_id, "-1001");
    }

    #[tokio::test]
    async fn plaintext_token_in_a_legacy_channel_row_is_ignored() {
        let (store, database) = store().await;
        database
            .save_notification_channel_atomically(
                TELEGRAM_CHANNEL,
                r#"{"bot_token":"plaintext-token","chat_id":"-1001"}"#,
                Vec::new(),
                audit("seed"),
            )
            .await
            .expect("seed legacy row");

        assert!(store.load_telegram_credentials().await.expect("load").is_none());
    }
}
