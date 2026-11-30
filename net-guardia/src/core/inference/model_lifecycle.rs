use std::sync::Arc;

use arc_swap::ArcSwap;
use macros::log;
use tokio::task;

use crate::common::error::codec::CodecError;
use crate::common::log::audit::AuditLog;
use crate::core::inference::model_adapter::ModelSourceState;
use crate::core::inference::model_promotion::ModelPromotionDeps;
use crate::core::inference::model_watcher::{ModelReloadOutcome, reload_model_from_disk};
use crate::core::inference::runner::Inference;
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::constants::AUDIT_ACTOR_SECURITY_ADMIN_PREFIX;
use crate::domain::detection::error::MLError;
use crate::domain::detection::model_source::ModelInfo;
use crate::interface::error::Error;
use crate::interface::system::audit::AuditRepo;

const AUDIT_ACTION_MODEL_DORMANT: &str = "model_dormant";
const AUDIT_ACTION_MODEL_ENABLE: &str = "model_enable";
const AUDIT_ACTION_MODEL_RELOAD: &str = "model_reload";
const AUDIT_ACTOR_SYSTEM: &str = "system";

/// Transitions of the active model source, whether an operator asked for them or the model files
/// changed on disk. Each transition is recorded in the audit chain before it is reported as done;
/// a failed audit write rolls the transition back.
pub struct ModelLifecycleService {
    inference: Arc<Inference>,
    app_config: Arc<ArcSwap<AppConfig>>,
    promotion_deps: Arc<ModelPromotionDeps>,
    audit_repo: Arc<dyn AuditRepo>,
}

pub enum ModelDormantOutcome {
    AlreadyDormant,
    MadeDormant,
}

impl ModelLifecycleService {
    pub fn new(
        inference: Arc<Inference>,
        app_config: Arc<ArcSwap<AppConfig>>,
        promotion_deps: Arc<ModelPromotionDeps>,
        audit_repo: Arc<dyn AuditRepo>,
    ) -> Self {
        Self {
            inference,
            app_config,
            promotion_deps,
            audit_repo,
        }
    }

    pub async fn make_dormant(&self, actor_username: &str) -> Result<ModelDormantOutcome, Error> {
        let before_status = self.inference.model_source_status();
        if before_status.is_dormant() {
            return Ok(ModelDormantOutcome::AlreadyDormant);
        }

        let before_json = serde_json::to_value(&before_status).map_err(CodecError::SerializeFailed)?;
        let detail = serde_json::json!({ "before": before_json }).to_string();
        let actor = format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@{actor_username}");
        self.record_required_audit(&actor, AUDIT_ACTION_MODEL_DORMANT, &detail)
            .await?;

        self.inference.swap_state(ModelSourceState::Dormant);
        Ok(ModelDormantOutcome::MadeDormant)
    }

    /// Reloads the model on disk on an operator's request. An activation is kept only once its
    /// audit row is written.
    pub async fn enable_current(&self, actor_username: &str) -> Result<ModelReloadOutcome, Error> {
        let (before_state, before_json, outcome) = self.reload().await?;
        if let ModelReloadOutcome::Active { ref info } = outcome {
            let detail = serde_json::json!({
                "before": before_json,
                "after": active_detail(info),
            })
            .to_string();
            let actor = format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@{actor_username}");
            self.audit_or_restore(before_state, &actor, AUDIT_ACTION_MODEL_ENABLE, &detail)
                .await?;
        }
        Ok(outcome)
    }

    /// Reloads the model after its files changed on disk. Every resulting transition is audited
    /// as a system action; if the audit row cannot be written the previous state is restored.
    pub async fn reload_after_file_change(&self) -> Result<ModelReloadOutcome, Error> {
        let (before_state, before_json, outcome) = self.reload().await?;
        let after = match outcome {
            ModelReloadOutcome::Active { ref info } => active_detail(info),
            ModelReloadOutcome::Dormant => serde_json::json!({ "state": "dormant" }),
            ModelReloadOutcome::Error { ref msg, .. } => serde_json::json!({ "state": "error", "error": msg }),
        };
        let detail = serde_json::json!({ "before": before_json, "after": after }).to_string();
        self.audit_or_restore(before_state, AUDIT_ACTOR_SYSTEM, AUDIT_ACTION_MODEL_RELOAD, &detail)
            .await?;
        Ok(outcome)
    }

    async fn reload(&self) -> Result<(ModelSourceState, serde_json::Value, ModelReloadOutcome), Error> {
        let before_state = self.inference.model_source_state();
        let before_json = serde_json::to_value(before_state.to_status()).map_err(CodecError::SerializeFailed)?;

        let inference = Arc::clone(&self.inference);
        let app_config = Arc::clone(&self.app_config);
        let deps = Arc::clone(&self.promotion_deps);
        let outcome = task::spawn_blocking(move || {
            reload_model_from_disk(
                &inference,
                &app_config,
                deps.model_runtime_loader.as_ref(),
                deps.model_artifact_resolver.as_ref(),
                deps.model_config_loader.as_ref(),
            )
        })
        .await
        .map_err(MLError::ModelReloadTaskFailed)?;
        Ok((before_state, before_json, outcome))
    }

    async fn audit_or_restore(
        &self,
        before_state: ModelSourceState,
        actor: &str,
        action: &str,
        detail: &str,
    ) -> Result<(), Error> {
        if let Err(err) = self.record_required_audit(actor, action, detail).await {
            self.inference.swap_state(before_state);
            return Err(err);
        }
        Ok(())
    }

    async fn record_required_audit(&self, actor: &str, action: &str, detail: &str) -> Result<(), Error> {
        if let Err(err) = self.audit_repo.insert_audit_log(actor, action, detail).await {
            log!(AuditLog::AuditDbWriteFailed(
                err.to_string(),
                actor.to_string(),
                action.to_string()
            ));
            return Err(MLError::LifecycleAuditFailed(action, err).into());
        }
        log!(AuditLog::AuditEvent(actor.to_string(), action.to_string()));
        Ok(())
    }
}

fn active_detail(info: &ModelInfo) -> serde_json::Value {
    serde_json::json!({
        "name": info.name(),
        "adapter_kind": info.adapter_kind(),
        "loaded_at_secs": info.loaded_at_secs,
        "features_count": info.features_count(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::adapter::model_loading::artifact_resolver::FsModelArtifactResolver;
    use crate::adapter::model_loading::config_loader::FsModelConfigLoader;
    use crate::adapter::model_loading::onnx_runtime::OnnxRuntimeLoader;
    use crate::adapter::model_promotion_store::FsModelPromotionStore;
    use crate::adapter::persistence::Database;
    use crate::common::error::database::DatabaseError;
    use crate::core::inference::model_promotion::PromoteGate;
    use crate::domain::common::audit::AuditLogEntry;

    struct FailingAuditRepo;

    #[async_trait::async_trait]
    impl AuditRepo for FailingAuditRepo {
        async fn insert_audit_log(&self, _actor: &str, _action: &str, _detail: &str) -> Result<(), Error> {
            Err(DatabaseError::QueryFailed("forced audit failure"))?
        }

        async fn list_audit_logs(&self) -> Result<Vec<AuditLogEntry>, Error> {
            Ok(Vec::new())
        }

        async fn list_audit_logs_by_src_ip(&self, _src_ip: &str, _limit: i64) -> Result<Vec<AuditLogEntry>, Error> {
            Ok(Vec::new())
        }

        async fn verify_audit_log_chain(&self, _after_id: i64) -> Result<(usize, i64), Error> {
            Ok((0, 0))
        }
    }

    fn service(state: ModelSourceState, audit_repo: Arc<dyn AuditRepo>) -> (ModelLifecycleService, Arc<Inference>) {
        let app_config = Arc::new(ArcSwap::from_pointee(AppConfig::defaults()));
        let inference = Arc::new(Inference::new(state, app_config.clone()));
        let deps = Arc::new(ModelPromotionDeps {
            model_runtime_loader: Arc::new(OnnxRuntimeLoader),
            model_artifact_resolver: Arc::new(FsModelArtifactResolver),
            model_config_loader: Arc::new(FsModelConfigLoader),
            promotion_store: Arc::new(FsModelPromotionStore),
            validation_gate: Arc::new(PromoteGate::new()),
        });
        let service = ModelLifecycleService::new(inference.clone(), app_config, deps, audit_repo);
        (service, inference)
    }

    fn error_state() -> ModelSourceState {
        ModelSourceState::Error {
            msg: "broken".to_string(),
            since: SystemTime::now(),
            last_attempted_path: None,
        }
    }

    #[tokio::test]
    async fn dormant_transition_is_audited() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let (service, inference) = service(error_state(), db.clone());

        let outcome = service.make_dormant("alice").await.expect("dormant");

        assert!(matches!(outcome, ModelDormantOutcome::MadeDormant));
        assert!(inference.model_source_status().is_dormant());
        let rows = db.list_audit_logs().await.expect("audit rows");
        assert!(rows.iter().any(|row| row.action == AUDIT_ACTION_MODEL_DORMANT));
    }

    #[tokio::test]
    async fn dormant_transition_is_refused_when_audit_fails() {
        let (service, inference) = service(error_state(), Arc::new(FailingAuditRepo));

        assert!(service.make_dormant("alice").await.is_err());
        assert!(!inference.model_source_status().is_dormant());
    }

    #[tokio::test]
    async fn already_dormant_model_is_not_audited_again() {
        let (service, _inference) = service(ModelSourceState::Dormant, Arc::new(FailingAuditRepo));

        let outcome = service.make_dormant("alice").await.expect("no-op");

        assert!(matches!(outcome, ModelDormantOutcome::AlreadyDormant));
    }

    #[tokio::test]
    async fn file_change_reload_is_audited_as_a_system_action() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let (service, inference) = service(error_state(), db.clone());

        let outcome = service.reload_after_file_change().await.expect("reload");

        assert!(matches!(outcome, ModelReloadOutcome::Dormant));
        assert!(inference.model_source_status().is_dormant());
        let rows = db.list_audit_logs().await.expect("audit rows");
        let row = rows
            .iter()
            .find(|row| row.action == AUDIT_ACTION_MODEL_RELOAD)
            .expect("reload audit row");
        assert_eq!(row.actor, AUDIT_ACTOR_SYSTEM);
    }

    #[tokio::test]
    async fn file_change_reload_is_rolled_back_when_audit_fails() {
        let (service, inference) = service(error_state(), Arc::new(FailingAuditRepo));

        assert!(service.reload_after_file_change().await.is_err());
        assert!(!inference.model_source_status().is_dormant());
    }
}
