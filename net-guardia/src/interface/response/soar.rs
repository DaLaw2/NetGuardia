use async_trait::async_trait;

use crate::domain::response::condition::CreateConditionInput;
use crate::interface::error::Error;
use crate::interface::response::playbook_data::{
    ActionInput, ActiveBlockView, CreatePlaybookInput, ExecutionView, PlaybookView, UpdatePlaybookInput,
};

#[async_trait]
pub trait PlaybookRepo: Send + Sync {
    async fn list_playbooks(&self) -> Result<Vec<PlaybookView>, Error>;
    async fn insert_playbook_atomic(
        &self,
        input: &CreatePlaybookInput,
        actions: &[ActionInput],
        conditions: &[CreateConditionInput],
    ) -> Result<i64, Error>;
    async fn update_playbook_enabled(&self, id: i64, enabled: bool) -> Result<bool, Error>;
    async fn update_playbook_atomic(
        &self,
        id: i64,
        row: &UpdatePlaybookInput,
        actions: &[ActionInput],
        conditions: &[CreateConditionInput],
    ) -> Result<bool, Error>;
    async fn delete_playbook(&self, id: i64) -> Result<bool, Error>;
}

#[async_trait]
pub trait SoarBlockRepo: Send + Sync {
    async fn count_active_soar_blocks(&self) -> Result<u32, Error>;
    async fn list_active_soar_blocks(&self) -> Result<Vec<ActiveBlockView>, Error>;
    async fn find_soar_block_by_id(&self, id: i64) -> Result<Option<ActiveBlockView>, Error>;
    async fn list_expired_soar_blocks(&self) -> Result<Vec<ActiveBlockView>, Error>;
    async fn list_soar_executions(&self, limit: i64) -> Result<Vec<ExecutionView>, Error>;
    async fn insert_soar_execution(
        &self,
        playbook_id: i64,
        source_ip: Option<&str>,
        trigger_event: &str,
        actions_json: &str,
    ) -> Result<i64, Error>;
}

#[async_trait]
pub trait AdminWhitelistRepo: Send + Sync {
    async fn list_admin_whitelist(&self) -> Result<Vec<String>, Error>;
    async fn insert_admin_whitelist(&self, ip: &str) -> Result<(), Error>;
    async fn delete_admin_whitelist(&self, ip: &str) -> Result<(), Error>;
}

pub trait SoarControlRepo: PlaybookRepo + SoarBlockRepo + AdminWhitelistRepo + Send + Sync {}

impl<T> SoarControlRepo for T where T: PlaybookRepo + SoarBlockRepo + AdminWhitelistRepo + Send + Sync + ?Sized {}
