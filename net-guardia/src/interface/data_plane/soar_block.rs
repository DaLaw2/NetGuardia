use async_trait::async_trait;

use crate::interface::error::Error;

/// SOAR's write access to the ACL maps. Implementations own the merge with operator rules, so a
/// SOAR block never replaces an operator rule and releasing it removes only SOAR's contribution.
#[async_trait]
pub trait SoarBlockPort: Send + Sync {
    /// Persists and enforces a block on `source_ip`; returns the block id.
    async fn block(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error>;

    /// Releases block `id`; returns `false` when it was not active.
    async fn release(&self, id: i64) -> Result<bool, Error>;
}
