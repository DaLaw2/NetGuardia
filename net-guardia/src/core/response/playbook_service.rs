use std::net::IpAddr;
use std::sync::Arc;

use crate::core::response::engine::SoarEngine;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::response::error::SoarError;
use crate::interface::data_plane::soar_block::SoarBlockPort;
use crate::interface::error::Error;
use crate::interface::response::playbook_data::{
    ActiveBlockView, CreatePlaybookInput, ExecutionView, PlaybookView, UpdatePlaybookInput,
};
use crate::interface::response::soar::SoarControlRepo;

pub struct PlaybookService {
    db: Arc<dyn SoarControlRepo>,
    soar_engine: Arc<SoarEngine>,
    soar_blocks: Arc<dyn SoarBlockPort>,
}

impl PlaybookService {
    pub fn new(
        db: Arc<dyn SoarControlRepo>,
        soar_engine: Arc<SoarEngine>,
        soar_blocks: Arc<dyn SoarBlockPort>,
    ) -> Self {
        Self {
            db,
            soar_engine,
            soar_blocks,
        }
    }

    pub async fn list_playbooks(&self) -> Result<Vec<PlaybookView>, Error> {
        self.db.list_playbooks().await
    }

    pub async fn create_playbook(&self, input: &CreatePlaybookInput) -> Result<i64, Error> {
        let playbook_id = self
            .db
            .insert_playbook_atomic(input, &input.actions, &input.conditions)
            .await?;
        self.soar_engine.reload_cache().await?;
        Ok(playbook_id)
    }

    pub async fn update_playbook(&self, id: i64, input: &CreatePlaybookInput) -> Result<bool, Error> {
        let row = UpdatePlaybookInput {
            name: input.name.clone(),
            trigger_event: input.trigger_event.clone(),
            condition_threshold: input.condition_threshold,
            condition_count: input.condition_count,
            condition_window_secs: input.condition_window_secs,
            cooldown_secs: input.cooldown_secs,
        };
        let updated = self
            .db
            .update_playbook_atomic(id, &row, &input.actions, &input.conditions)
            .await?;
        if !updated {
            return Ok(false);
        }
        self.soar_engine.reload_cache().await?;
        Ok(true)
    }

    pub async fn toggle_playbook(&self, id: i64, enabled: bool) -> Result<bool, Error> {
        let updated = self.db.update_playbook_enabled(id, enabled).await?;
        if updated {
            self.soar_engine.reload_cache().await?;
        }
        Ok(updated)
    }

    pub async fn delete_playbook(&self, id: i64) -> Result<bool, Error> {
        let deleted = self.db.delete_playbook(id).await?;
        if deleted {
            self.soar_engine.reload_cache().await?;
        }
        Ok(deleted)
    }

    pub async fn list_active_blocks(&self) -> Result<Vec<ActiveBlockView>, Error> {
        self.db.list_active_soar_blocks().await
    }

    pub async fn manual_unblock(&self, id: i64) -> Result<(), Error> {
        self.db
            .find_soar_block_by_id(id)
            .await?
            .ok_or_else(|| SoarError::UnblockRuleNotFound(id))?;
        if self.soar_blocks.release(id).await? {
            self.soar_engine.decrement_block_count();
        }
        Ok(())
    }

    pub async fn list_executions(&self, limit: i64) -> Result<Vec<ExecutionView>, Error> {
        self.db.list_soar_executions(limit).await
    }

    pub async fn list_whitelist(&self) -> Result<Vec<String>, Error> {
        self.db.list_admin_whitelist().await
    }

    pub async fn add_whitelist(&self, ip: &str) -> Result<(), Error> {
        let ip = normalize_admin_whitelist_ip(ip)?;
        self.db.insert_admin_whitelist(&ip).await?;
        self.soar_engine.reload_cache().await?;
        Ok(())
    }

    pub async fn remove_whitelist(&self, ip: &str) -> Result<(), Error> {
        let ip = normalize_admin_whitelist_ip(ip)?;
        self.db.delete_admin_whitelist(&ip).await?;
        self.soar_engine.reload_cache().await?;
        Ok(())
    }
}

fn normalize_admin_whitelist_ip(ip: &str) -> Result<String, Error> {
    let trimmed = ip.trim();
    let parsed = trimmed
        .parse::<IpAddr>()
        .map_err(|_| EbpfError::InvalidIpAddress(ip.to_string()))?;
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU8;

    use arc_swap::ArcSwap;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::core::common::config_loader::{load_app_config, seed_config_defaults};
    use crate::core::data_plane::acl_policy::AclPolicyOwner;
    use crate::core::data_plane::acl_policy::fake::FakeAccessControl;
    use crate::core::response::engine::SoarEngineDeps;
    use crate::domain::common::config::notification::SmtpConfig;
    use crate::domain::data_plane::acl_policy::{AclEntry, AclKey};
    use crate::interface::data_plane::acl::AclRepo;
    use crate::interface::reporting::email_sender::{EmailSender, EmailSenderFactory};
    use crate::interface::response::webhook_sender::WebhookSender;
    use crate::interface::system::secret_store::SecretStorePort;

    const SOURCE_IP: &str = "198.51.100.10";
    const ACTIVE_UNTIL: &str = "2999-01-01 00:00:00";

    struct NoopEmailSenderFactory;

    #[async_trait::async_trait]
    impl EmailSenderFactory for NoopEmailSenderFactory {
        async fn build_smtp_sender(
            &self,
            _cfg: &SmtpConfig,
            _secrets: Option<&dyn SecretStorePort>,
        ) -> Result<Option<Box<dyn EmailSender>>, Error> {
            Ok(None)
        }
    }

    struct NoopWebhookSender;

    #[async_trait::async_trait]
    impl WebhookSender for NoopWebhookSender {
        async fn post_json(&self, _url: &str, _timeout_secs: u64, _payload: &serde_json::Value) -> Result<u16, Error> {
            Ok(200)
        }
    }

    struct Fixture {
        db: Arc<Database>,
        map: Arc<FakeAccessControl>,
        owner: Arc<AclPolicyOwner>,
        service: PlaybookService,
    }

    async fn fixture() -> Fixture {
        let db = Arc::new(Database::new(":memory:").await.expect("test db"));
        seed_config_defaults(&*db).await.expect("seed config defaults");
        let config = Arc::new(ArcSwap::from_pointee(load_app_config(&*db).await.expect("load config")));
        let map = Arc::new(FakeAccessControl::default());
        let owner = Arc::new(AclPolicyOwner::new(
            db.clone() as Arc<dyn AclRepo>,
            map.clone(),
            config.clone(),
        ));
        let db_repo = db.clone() as Arc<dyn SoarControlRepo>;
        let engine = Arc::new(
            SoarEngine::new(SoarEngineDeps {
                db: db_repo.clone(),
                config,
                soar_blocks: owner.clone(),
                alert_notifier: None,
                geoip: None,
                rate_limit: None,
                enforce_level_cache: Arc::new(AtomicU8::new(2)),
                secrets: None,
                email_sender_factory: Arc::new(NoopEmailSenderFactory),
                webhook_sender: Arc::new(NoopWebhookSender),
            })
            .await
            .expect("soar engine"),
        );
        let service = PlaybookService::new(db_repo, engine, owner.clone());
        Fixture {
            db,
            map,
            owner,
            service,
        }
    }

    #[tokio::test]
    async fn manual_unblock_leaves_operator_rule_in_data_plane() {
        let f = fixture().await;
        let key = AclKey::soar_block(SOURCE_IP.parse().expect("test ip"));
        let block_id = f
            .owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");
        f.owner.add_operator_rule(key, 0).await.expect("operator rule");

        f.service.manual_unblock(block_id).await.expect("manual unblock");

        assert_eq!(f.map.entry(&key), Some(AclEntry::MatchAll));
        assert!(f.db.list_active_soar_blocks().await.expect("active blocks").is_empty());
    }

    #[tokio::test]
    async fn manual_unblock_of_unknown_block_is_not_found() {
        let f = fixture().await;

        let err = f.service.manual_unblock(42).await.expect_err("unknown block");

        assert!(matches!(err, Error::Soar(SoarError::UnblockRuleNotFound { .. })));
    }

    #[tokio::test]
    async fn whitelist_entries_are_validated_and_canonicalized() {
        let f = fixture().await;

        f.service
            .add_whitelist(" 2001:0db8:0000:0000:0000:0000:0000:0001 ")
            .await
            .expect("valid IPv6 whitelist entry");

        let entries = f.db.list_admin_whitelist().await.expect("whitelist entries");
        assert_eq!(entries, vec!["2001:db8::1"]);

        let err = f
            .service
            .add_whitelist("not an ip")
            .await
            .expect_err("invalid whitelist entry should fail");
        assert!(matches!(err, Error::Ebpf(EbpfError::InvalidIpAddress { .. })));
    }
}
