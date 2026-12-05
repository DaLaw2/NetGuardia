use serde::Serialize;

use crate::domain::common::utc_timestamp;

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub detail: String,
    #[serde(serialize_with = "utc_timestamp::serialize")]
    pub created_at: String,
}
