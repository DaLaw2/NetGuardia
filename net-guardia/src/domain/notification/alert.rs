use std::fmt;

use chrono::{DateTime, Utc};

use crate::domain::common::event::ThreatDetectedEvent;

#[derive(Debug, Clone)]
pub struct AlertPayload {
    pub source_ip: String,
    pub dest_ip: String,
    pub country: Option<String>,
    pub threat_type: String,
    pub confidence: f32,
    pub action_description: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertChannel {
    Telegram,
    Email,
    Webhook { url: String, timeout_secs: u64 },
}

impl AlertChannel {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Email => "email",
            Self::Webhook { .. } => "webhook",
        }
    }
}

impl fmt::Display for AlertChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone)]
pub struct AlertRequest {
    pub channel: AlertChannel,
    pub event: ThreatDetectedEvent,
    pub raised_at: DateTime<Utc>,
}

impl AlertRequest {
    pub fn new(channel: AlertChannel, event: ThreatDetectedEvent) -> Self {
        Self {
            channel,
            event,
            raised_at: Utc::now(),
        }
    }
}
