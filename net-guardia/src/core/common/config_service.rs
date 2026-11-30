use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;

use crate::common::error::system::SystemError;
use crate::core::common::config_loader::load_app_config;
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::constants::AUDIT_ACTOR_SECURITY_ADMIN_PREFIX;
use crate::domain::common::config::pipeline::normalize_pipeline_stages;
use crate::domain::common::config::section::ConfigSection;
use crate::domain::common::event::AuditEvent;
use crate::interface::error::Error;
use crate::interface::system::config_repo::{ConfigRepo, SettingsChange, SettingsStore};

const AUDIT_ACTION_CONFIG_UPDATE: &str = "config_update";
const CLEARABLE_CONFIG_KEYS: &[&str] = &["smtp_host", "smtp_username", "smtp_sender", "smtp_recipient"];
const PIPELINE_SECTION: &str = "pipeline";
const PIPELINE_FIELDS: &[(&str, &str)] = &[("ingress", "pipeline_ingress"), ("egress", "pipeline_egress")];

/// Result of an accepted configuration update.
#[derive(Debug, PartialEq, Eq)]
pub struct ConfigUpdate {
    pub updated: Vec<String>,
    /// Updated settings that were persisted but only take effect after the process restarts.
    pub restart_required: Vec<String>,
}

#[derive(Default)]
struct ConfigChange {
    values: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    updated: Vec<String>,
}

pub struct ConfigService {
    db: Arc<dyn ConfigRepo>,
    store: Arc<dyn SettingsStore>,
    app_config: Arc<ArcSwap<AppConfig>>,
    running_config: Arc<AppConfig>,
}

struct CandidateConfigRepo {
    base: Arc<dyn ConfigRepo>,
    values: HashMap<String, String>,
}

#[async_trait]
impl ConfigRepo for CandidateConfigRepo {
    async fn get_config_value(&self, key: &str) -> Result<Option<String>, Error> {
        if let Some(value) = self.values.get(key) {
            return Ok(Some(value.clone()));
        }
        self.base.get_config_value(key).await
    }

    async fn set_config_value(&self, key: &str, value: &str) -> Result<(), Error> {
        self.base.set_config_value(key, value).await
    }
}

impl ConfigService {
    /// `app_config` must still hold the snapshot the runtime was built from: it becomes the
    /// baseline that restart-required changes are compared against.
    pub fn new(db: Arc<dyn ConfigRepo>, store: Arc<dyn SettingsStore>, app_config: Arc<ArcSwap<AppConfig>>) -> Self {
        let running_config = app_config.load_full();
        Self {
            db,
            store,
            app_config,
            running_config,
        }
    }

    pub async fn get_config(&self) -> serde_json::Value {
        let cfg = self.app_config.load();
        let values = cfg.api_setting_values();
        let mut root = serde_json::Map::new();
        for section in ConfigSection::ALL {
            let mut section_obj = serde_json::Map::new();
            section.for_each_key(|key| {
                let value = values.get(key).cloned().unwrap_or_default();
                section_obj.insert(key.to_string(), serde_json::json!(value));
            });
            root.insert(section.name().to_string(), section_obj.into());
        }
        root.insert(
            "pipeline".to_string(),
            serde_json::json!({
                "ingress": cfg.pipeline.ingress.join(","),
                "egress": cfg.pipeline.egress.join(","),
            }),
        );
        root.into()
    }

    /// Validates, persists and applies a settings update. Secrets travel to the store in
    /// plaintext and are sealed there; the update and its audit row (keys only, never values)
    /// commit together.
    pub async fn update_config(&self, body: &serde_json::Value, actor_username: &str) -> Result<ConfigUpdate, Error> {
        let change = parse_config_change(body)?;

        let candidate_repo = CandidateConfigRepo {
            base: self.db.clone(),
            values: change.values.iter().cloned().collect(),
        };
        let new_cfg = load_app_config(&candidate_repo).await?;
        reject_unapplied_config_values(&change.values, &new_cfg)?;

        let pending = new_cfg.pending_restart_keys(&self.running_config);
        let restart_required: Vec<String> = change
            .updated
            .iter()
            .filter(|key| pending.contains(&key.as_str()))
            .cloned()
            .collect();

        let audit = AuditEvent {
            actor: format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@{actor_username}"),
            action: AUDIT_ACTION_CONFIG_UPDATE.to_string(),
            detail: serde_json::json!({
                "updated": change.updated,
                "restart_required": restart_required,
            })
            .to_string(),
        };
        self.store
            .save_settings(SettingsChange {
                values: change.values,
                secrets: change.secrets,
                audit,
            })
            .await?;
        self.app_config.store(Arc::new(new_cfg));

        Ok(ConfigUpdate {
            updated: change.updated,
            restart_required,
        })
    }

    /// Persisted restart-required settings that differ from what the running process was built
    /// with. Empty once the process restarts, or when a change is reverted before restarting.
    pub fn pending_restart_keys(&self) -> Vec<&'static str> {
        self.app_config.load().pending_restart_keys(&self.running_config)
    }
}

fn parse_config_change(body: &serde_json::Value) -> Result<ConfigChange, Error> {
    let body = body.as_object().ok_or(SystemError::ConfigBodyNotObject)?;
    let settings = AppConfig::defaults().setting_values();
    let mut change = ConfigChange::default();

    for (section_name, section_value) in body {
        if section_name == PIPELINE_SECTION {
            parse_pipeline_change(section_value, &mut change)?;
            continue;
        }
        let section = ConfigSection::ALL
            .iter()
            .find(|section| section.name() == section_name)
            .ok_or_else(|| SystemError::UnknownConfigSection(section_name.clone()))?;
        let section_obj = section_value
            .as_object()
            .ok_or_else(|| SystemError::InvalidConfigField(section_name.clone()))?;

        let mut section_keys = Vec::new();
        section.for_each_key(|key| section_keys.push(key));
        for (key, value) in section_obj {
            if let Some(&known) = section_keys.iter().find(|known| **known == key) {
                if let Some(val) = config_json_value_as_string(known, value) {
                    change.values.push((known.to_string(), val));
                    change.updated.push(known.to_string());
                }
            } else if section.secret_keys().contains(&key.as_str()) {
                if let Some(val) = json_value_as_string(value) {
                    change.secrets.push((key.clone(), val));
                    change.updated.push(key.clone());
                }
            } else if settings.contains_key(key.as_str()) {
                Err(SystemError::ConfigKeyNotWritable(key.clone()))?;
            } else {
                Err(SystemError::UnknownConfigKey(section_name.clone(), key.clone()))?;
            }
        }
    }
    Ok(change)
}

/// The `pipeline` shorthand is the only way to write the `pipeline_*` settings: they are not
/// exposed as section keys, so stage lists are always normalized before they are persisted.
fn parse_pipeline_change(value: &serde_json::Value, change: &mut ConfigChange) -> Result<(), Error> {
    let pipeline_obj = value
        .as_object()
        .ok_or_else(|| SystemError::InvalidConfigField(PIPELINE_SECTION))?;
    for (field, value) in pipeline_obj {
        let Some((_, db_key)) = PIPELINE_FIELDS.iter().find(|(name, _)| name == field) else {
            return Err(SystemError::UnknownConfigKey(PIPELINE_SECTION, field.clone()).into());
        };
        let raw = value.as_str().ok_or_else(|| SystemError::InvalidConfigField(*db_key))?;
        let stages = normalize_pipeline_stages(raw)?;
        change.values.push((db_key.to_string(), stages.join(",")));
        change.updated.push(db_key.to_string());
    }
    Ok(())
}

fn json_value_as_string(v: &serde_json::Value) -> Option<String> {
    if let Some(s) = v.as_str()
        && !s.is_empty()
    {
        return Some(s.to_string());
    }
    if let Some(b) = v.as_bool() {
        return Some(b.to_string());
    }
    v.as_number().map(ToString::to_string)
}

fn config_json_value_as_string(key: &str, v: &serde_json::Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        if CLEARABLE_CONFIG_KEYS.contains(&key) {
            return Some(s.trim().to_string());
        }
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    if let Some(b) = v.as_bool() {
        return Some(b.to_string());
    }
    v.as_number().map(ToString::to_string)
}

fn reject_unapplied_config_values(config_values: &[(String, String)], new_cfg: &AppConfig) -> Result<(), Error> {
    let applied_values = new_cfg.setting_values();
    for (key, value) in config_values {
        let Some(applied) = applied_values.get(key.as_str()) else {
            continue;
        };
        if applied != value {
            Err(SystemError::InvalidConfigField(key.clone()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::persistence::Database;
    use crate::adapter::sealed_config_store::SealedConfigStore;
    use crate::adapter::secret_store::SecretStore;
    use crate::domain::notification::credentials::SMTP_PASSWORD_SECRET;
    use crate::interface::system::secret_store::SecretStorePort;

    fn config_service(db: &Arc<Database>, app_config: Arc<ArcSwap<AppConfig>>) -> ConfigService {
        let sealer = Arc::new(SecretStore::new(db.clone()));
        let store = Arc::new(SealedConfigStore::new(db.clone(), sealer));
        ConfigService::new(db.clone() as Arc<dyn ConfigRepo>, store, app_config)
    }

    async fn service_with_db() -> (ConfigService, Arc<Database>, Arc<ArcSwap<AppConfig>>) {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config.clone());
        (service, db, app_config)
    }

    #[tokio::test]
    async fn smtp_password_is_sealed_outside_settings_and_audited_by_key() {
        let (service, db, _app_config) = service_with_db().await;
        let audit_rows_before = db.list_audit_logs().await.expect("audit").len();

        let body = serde_json::json!({
            "smtp": { "smtp_host": "mail.example.test", "smtp_password": "hunter2-password" }
        });
        let update = service.update_config(&body, "alice").await.expect("update");

        assert_eq!(
            update.updated,
            vec!["smtp_host".to_string(), "smtp_password".to_string()]
        );
        assert_eq!(db.get_config_value(SMTP_PASSWORD_SECRET).await.unwrap(), None);
        let sealer = SecretStore::new(db.clone());
        assert_eq!(
            sealer.get_secret(SMTP_PASSWORD_SECRET).await.unwrap().as_deref(),
            Some("hunter2-password")
        );
        let rows = db.list_audit_logs().await.expect("audit");
        assert_eq!(rows.len(), audit_rows_before + 1);
        let row = &rows[0];
        assert_eq!(row.action, AUDIT_ACTION_CONFIG_UPDATE);
        assert!(row.actor.ends_with("@alice"));
        assert!(row.detail.contains("smtp_password"));
        assert!(!row.detail.contains("hunter2-password"));
    }

    #[tokio::test]
    async fn restart_required_changes_are_persisted_and_reported() {
        let (service, db, app_config) = service_with_db().await;

        let body = serde_json::json!({
            "xdp": { "channel_size": 8192 },
            "soar": { "soar_max_ttl_secs": 3600 },
            "pipeline": { "ingress": "access_control,service" }
        });
        let update = service.update_config(&body, "tester").await.expect("update");

        assert_eq!(
            update.restart_required,
            vec!["pipeline_ingress".to_string(), "channel_size".to_string()]
        );
        assert_eq!(
            db.get_config_value("channel_size").await.unwrap(),
            Some("8192".to_string())
        );
        assert_eq!(app_config.load().soar.max_ttl_secs, 3600);
        let mut pending = service.pending_restart_keys();
        pending.sort_unstable();
        assert_eq!(pending, vec!["channel_size", "pipeline_ingress"]);
    }

    #[tokio::test]
    async fn reverting_a_restart_required_change_clears_pending_restart() {
        let (service, _db, _app_config) = service_with_db().await;

        let changed = serde_json::json!({ "xdp": { "channel_size": 8192 } });
        service.update_config(&changed, "tester").await.expect("change");
        assert_eq!(service.pending_restart_keys(), vec!["channel_size"]);

        let reverted = serde_json::json!({ "xdp": { "channel_size": 4096 } });
        let update = service.update_config(&reverted, "tester").await.expect("revert");

        assert!(update.restart_required.is_empty());
        assert!(service.pending_restart_keys().is_empty());
    }

    #[tokio::test]
    async fn non_api_key_in_section_is_rejected() {
        let (service, db, _app_config) = service_with_db().await;

        let body = serde_json::json!({ "http": { "cors_allowed_origins": "https://evil.test" } });
        let err = service.update_config(&body, "tester").await.expect_err("non-api key");

        assert!(matches!(err, Error::System(SystemError::ConfigKeyNotWritable { .. })));
        assert_eq!(db.get_config_value("cors_allowed_origins").await.unwrap(), None);
    }

    #[tokio::test]
    async fn non_api_key_under_another_section_is_rejected() {
        let (service, db, _app_config) = service_with_db().await;

        let body = serde_json::json!({ "network": { "pipeline_ingress": "service" } });
        let err = service.update_config(&body, "tester").await.expect_err("non-api key");

        assert!(matches!(err, Error::System(SystemError::ConfigKeyNotWritable { .. })));
        assert_eq!(db.get_config_value("pipeline_ingress").await.unwrap(), None);
    }

    #[tokio::test]
    async fn unknown_keys_sections_and_pipeline_fields_are_rejected() {
        let (service, db, _app_config) = service_with_db().await;

        for body in [
            serde_json::json!({ "http": { "http_port": 9090, "no_such_key": 1 } }),
            serde_json::json!({ "no_such_section": { "http_port": 9090 } }),
            serde_json::json!({ "pipeline": { "ingress": "service", "mirror": "service" } }),
            serde_json::json!(["http_port"]),
        ] {
            assert!(service.update_config(&body, "tester").await.is_err(), "{body} accepted");
        }
        assert_eq!(db.get_config_value("http_port").await.unwrap(), None);
        assert_eq!(db.get_config_value("pipeline_ingress").await.unwrap(), None);
    }

    #[tokio::test]
    async fn invalid_config_update_is_not_persisted() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config);

        let body = serde_json::json!({
            "http": {
                "http_port": 0
            }
        });

        assert!(service.update_config(&body, "tester").await.is_err());
        assert_eq!(db.get_config_value("http_port").await.unwrap(), None);
    }

    #[tokio::test]
    async fn unparsable_config_update_is_not_persisted() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config);

        let body = serde_json::json!({
            "http": {
                "http_port": "not_a_number"
            }
        });

        assert!(service.update_config(&body, "tester").await.is_err());
        assert_eq!(db.get_config_value("http_port").await.unwrap(), None);
    }

    #[tokio::test]
    async fn pipeline_update_is_normalized_before_persisting() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config.clone());

        let body = serde_json::json!({
            "pipeline": {
                "ingress": " access_control , service ",
                "egress": "   "
            }
        });

        service.update_config(&body, "tester").await.expect("pipeline update");

        assert_eq!(
            db.get_config_value("pipeline_ingress").await.unwrap(),
            Some("access_control,service".to_string())
        );
        assert_eq!(
            db.get_config_value("pipeline_egress").await.unwrap(),
            Some(String::new())
        );
        assert_eq!(app_config.load().pipeline.ingress, vec!["access_control", "service"]);
        assert!(app_config.load().pipeline.egress.is_empty());
    }

    #[tokio::test]
    async fn invalid_pipeline_update_is_not_persisted() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config);

        let body = serde_json::json!({
            "pipeline": {
                "ingress": "access_control,,service"
            }
        });

        assert!(service.update_config(&body, "tester").await.is_err());
        assert_eq!(db.get_config_value("pipeline_ingress").await.unwrap(), None);
    }

    #[tokio::test]
    async fn update_config_allows_clearing_smtp_recipient() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        db.set_config_value("smtp_recipient", "ops@example.test")
            .await
            .expect("seed smtp recipient");
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config.clone());

        let body = serde_json::json!({
            "smtp": {
                "smtp_recipient": ""
            }
        });

        let update = service
            .update_config(&body, "tester")
            .await
            .expect("clear smtp recipient");

        assert_eq!(update.updated, vec!["smtp_recipient".to_string()]);
        assert!(update.restart_required.is_empty());
        assert_eq!(
            db.get_config_value("smtp_recipient").await.unwrap(),
            Some(String::new())
        );
        assert_eq!(app_config.load().notification.smtp.recipient, "");
    }

    #[tokio::test]
    async fn update_config_trims_clearable_smtp_text_fields() {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = config_service(&db, app_config.clone());

        let body = serde_json::json!({
            "smtp": {
                "smtp_host": " smtp.example.test ",
                "smtp_username": " mailer ",
                "smtp_sender": " sender@example.test ",
                "smtp_recipient": " security@example.test "
            }
        });

        let update = service
            .update_config(&body, "tester")
            .await
            .expect("update smtp config");

        assert_eq!(
            update.updated,
            vec![
                "smtp_host".to_string(),
                "smtp_recipient".to_string(),
                "smtp_sender".to_string(),
                "smtp_username".to_string()
            ]
        );
        assert_eq!(
            db.get_config_value("smtp_host").await.unwrap(),
            Some("smtp.example.test".to_string())
        );
        assert_eq!(
            db.get_config_value("smtp_username").await.unwrap(),
            Some("mailer".to_string())
        );
        assert_eq!(
            db.get_config_value("smtp_sender").await.unwrap(),
            Some("sender@example.test".to_string())
        );
        assert_eq!(
            db.get_config_value("smtp_recipient").await.unwrap(),
            Some("security@example.test".to_string())
        );
        assert_eq!(app_config.load().notification.smtp.host, "smtp.example.test");
        assert_eq!(app_config.load().notification.smtp.username, "mailer");
        assert_eq!(app_config.load().notification.smtp.sender, "sender@example.test");
        assert_eq!(app_config.load().notification.smtp.recipient, "security@example.test");
    }

    #[tokio::test]
    async fn settings_edited_by_the_shipped_settings_ui_are_accepted_and_applied() {
        let (service, _db, app_config) = service_with_db().await;

        let body = serde_json::json!({
            "observability": { "health_cpu_warn_percent": "70" },
            "inference": { "ml_min_packets_floor": "3" }
        });
        service.update_config(&body, "tester").await.expect("ui keys");

        assert_eq!(app_config.load().health.cpu_warn_percent, 70.0);
        assert_eq!(app_config.load().ml.inference.min_packets_floor, 3);
        let config = service.get_config().await;
        assert!(config["observability"].get("health_cpu_warn_percent").is_some());
        assert!(config["inference"].get("ml_min_packets_floor").is_some());
    }
}
