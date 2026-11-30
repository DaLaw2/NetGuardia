use std::sync::Arc;

use macros::log;

use crate::core::response::engine::SoarEngine;
use crate::domain::response::log::SoarLog;
use crate::interface::data_plane::soar_block::SoarBlockPort;
use crate::interface::error::Error;
use crate::interface::response::soar::SoarControlRepo;

pub struct TtlScheduler {
    db: Arc<dyn SoarControlRepo>,
    soar_blocks: Arc<dyn SoarBlockPort>,
    soar_engine: Arc<SoarEngine>,
}

impl TtlScheduler {
    pub fn new(
        db: Arc<dyn SoarControlRepo>,
        soar_blocks: Arc<dyn SoarBlockPort>,
        soar_engine: Arc<SoarEngine>,
    ) -> Self {
        Self {
            db,
            soar_blocks,
            soar_engine,
        }
    }

    pub async fn sweep(&self) -> Result<(), Error> {
        if let Err(e) = self.soar_engine.check_rate_limit_restoration().await {
            log!(SoarLog::RateLimitRestorationCheckFailed(e.to_string()));
        }
        self.soar_engine.cleanup_expired_cooldowns();

        let expired = self.db.list_expired_soar_blocks().await?;

        let mut removed = 0u32;
        let mut skipped = 0u32;
        for block in &expired {
            match self.soar_blocks.release(block.id).await {
                Ok(true) => {
                    self.soar_engine.decrement_block_count();
                    removed += 1;
                }
                Ok(false) => {}
                Err(e) => {
                    log!(SoarLog::UnblockFailed(block.source_ip.clone(), e.to_string()));
                    skipped += 1;
                }
            }
        }

        if removed > 0 || skipped > 0 {
            log!(SoarLog::TtlSweepComplete(removed, skipped));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use arc_swap::ArcSwap;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::core::common::config_loader::{load_app_config, seed_config_defaults};
    use crate::core::data_plane::acl_policy::AclPolicyOwner;
    use crate::core::data_plane::acl_policy::fake::FakeAccessControl;
    use crate::core::response::engine::SoarEngineDeps;
    use crate::domain::common::config::notification::SmtpConfig;
    use crate::domain::data_plane::acl_policy::{AclEntry, AclKey};
    use crate::domain::data_plane::direction::FlowDirection;
    use crate::domain::data_plane::list_type::ListType;
    use crate::interface::data_plane::acl::AclRepo;
    use crate::interface::reporting::email_sender::{EmailSender, EmailSenderFactory};
    use crate::interface::response::soar::SoarControlRepo;
    use crate::interface::response::webhook_sender::WebhookSender;
    use crate::interface::system::secret_store::SecretStorePort;

    const EXPIRED_AT: &str = "2000-01-01 00:00:00";
    const SOURCE_IP: &str = "198.51.100.10";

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
        scheduler: TtlScheduler,
        engine: Arc<SoarEngine>,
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
        let engine = Arc::new(
            SoarEngine::new(SoarEngineDeps {
                db: db.clone() as Arc<dyn SoarControlRepo>,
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
        let scheduler = TtlScheduler::new(db.clone() as Arc<dyn SoarControlRepo>, owner.clone(), engine.clone());
        Fixture {
            db,
            map,
            owner,
            scheduler,
            engine,
        }
    }

    fn source_black() -> AclKey {
        AclKey {
            direction: FlowDirection::Source,
            list_type: ListType::Black,
            ip: SOURCE_IP.parse().expect("test ip"),
        }
    }

    #[tokio::test]
    async fn ttl_sweep_leaves_operator_port_rule_after_soar_block_expires() {
        let f = fixture().await;
        f.owner
            .add_operator_rule(source_black(), 443)
            .await
            .expect("operator rule");
        f.owner.block_soar(SOURCE_IP, 1, EXPIRED_AT).await.expect("soar block");
        assert_eq!(f.map.entry(&source_black()), Some(AclEntry::MatchAll));
        f.engine.matcher.active_block_count.store(1, Ordering::SeqCst);

        f.scheduler.sweep().await.expect("ttl sweep");

        assert_eq!(f.map.entry(&source_black()), Some(AclEntry::Ports(vec![443])));
        assert!(f.db.list_expired_soar_blocks().await.expect("expired").is_empty());
        assert_eq!(f.engine.matcher.active_block_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ttl_sweep_removes_soar_only_entry() {
        let f = fixture().await;
        f.owner.block_soar(SOURCE_IP, 1, EXPIRED_AT).await.expect("soar block");
        f.engine.matcher.active_block_count.store(1, Ordering::SeqCst);

        f.scheduler.sweep().await.expect("ttl sweep");

        assert_eq!(f.map.entry(&source_black()), None);
        assert_eq!(f.engine.matcher.active_block_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ttl_sweep_keeps_block_active_when_map_write_fails() {
        let f = fixture().await;
        f.owner.block_soar(SOURCE_IP, 1, EXPIRED_AT).await.expect("soar block");
        f.engine.matcher.active_block_count.store(1, Ordering::SeqCst);
        f.map.fail_writes(true);

        f.scheduler.sweep().await.expect("ttl sweep");

        assert_eq!(f.map.entry(&source_black()), Some(AclEntry::MatchAll));
        assert_eq!(
            f.db.list_expired_soar_blocks().await.expect("expired").len(),
            1,
            "failed release must stay active so the next sweep retries it"
        );
        assert_eq!(f.engine.matcher.active_block_count.load(Ordering::SeqCst), 1);

        f.map.fail_writes(false);
        f.scheduler.sweep().await.expect("retry sweep");
        assert_eq!(f.map.entry(&source_black()), None);
    }
}
