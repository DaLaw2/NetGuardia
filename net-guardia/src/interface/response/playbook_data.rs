use serde::Serialize;

use crate::domain::common::utc_timestamp;
use crate::domain::response::condition::CreateConditionInput;

#[derive(Clone)]
pub struct UpdatePlaybookInput {
    pub name: String,
    pub trigger_event: String,
    pub condition_count: Option<i64>,
    pub condition_window_secs: Option<i64>,
    pub cooldown_secs: i64,
}

#[derive(Clone)]
pub struct ActionInput {
    pub action_order: i64,
    pub action_type: String,
    pub params_json: String,
}

#[derive(Clone)]
pub struct CreatePlaybookInput {
    pub name: String,
    pub trigger_event: String,
    pub condition_count: Option<i64>,
    pub condition_window_secs: Option<i64>,
    pub cooldown_secs: i64,
    pub actions: Vec<ActionInput>,
    pub conditions: Vec<CreateConditionInput>,
}

#[derive(Serialize)]
pub struct ConditionView {
    pub id: i64,
    pub condition_type: String,
    pub operator: String,
    pub value: String,
    pub value2: Option<String>,
}

#[derive(Serialize)]
pub struct PlaybookView {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub trigger_event: String,
    pub condition_count: Option<i64>,
    pub condition_window_secs: Option<i64>,
    pub cooldown_secs: i64,
    pub actions: Vec<ActionView>,
    pub conditions: Vec<ConditionView>,
}

#[derive(Serialize)]
pub struct ActionView {
    pub id: i64,
    pub action_order: i64,
    pub action_type: String,
    pub params: serde_json::Value,
}

#[derive(Serialize)]
pub struct ExecutionView {
    pub id: i64,
    pub playbook_id: i64,
    pub source_ip: Option<String>,
    pub trigger_event: String,
    pub actions_executed: serde_json::Value,
    #[serde(serialize_with = "utc_timestamp::serialize")]
    pub created_at: String,
}

#[derive(Serialize)]
pub struct ActiveBlockView {
    pub id: i64,
    pub source_ip: String,
    pub playbook_id: i64,
    #[serde(serialize_with = "utc_timestamp::serialize")]
    pub expires_at: String,
}

#[derive(Serialize)]
pub struct PendingUnblock {
    pub id: i64,
    pub source_ip: String,
    pub retry_count: i64,
    #[serde(serialize_with = "utc_timestamp::serialize_option")]
    pub exhausted_at: Option<String>,
    pub last_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_block_expiry_is_serialized_as_utc() {
        let block = ActiveBlockView {
            id: 1,
            source_ip: "203.0.113.9".to_string(),
            playbook_id: 2,
            expires_at: "2026-12-05 03:30:00".to_string(),
        };

        let json = serde_json::to_value(&block).expect("serialize block");

        assert_eq!(json["expires_at"], "2026-12-05T03:30:00Z");
    }
}
