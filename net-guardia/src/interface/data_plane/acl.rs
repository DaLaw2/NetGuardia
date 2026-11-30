use async_trait::async_trait;

use crate::domain::data_plane::acl_rule::AclRuleView;
use crate::interface::error::Error;

/// Persisted owners of the eBPF ACL maps: operator rules in `acl_rules`, and the source-blacklist
/// contribution of every SOAR block that has not been released yet.
pub struct AclPolicyRecords {
    pub operator_rules: Vec<AclRuleView>,
    pub soar_block_ips: Vec<String>,
}

#[async_trait]
pub trait AclRepo: Send + Sync {
    async fn load_acl_policy(&self) -> Result<AclPolicyRecords, Error>;

    async fn insert_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error>;

    async fn delete_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error>;

    async fn insert_soar_block(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error>;

    async fn delete_soar_block(&self, id: i64) -> Result<(), Error>;

    /// Marks an active SOAR block released and returns its source IP; `None` when it was not active.
    async fn release_soar_block(&self, id: i64) -> Result<Option<String>, Error>;

    async fn reactivate_soar_block(&self, id: i64) -> Result<(), Error>;
}
