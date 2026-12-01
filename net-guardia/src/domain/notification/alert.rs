use chrono::{DateTime, Utc};

use crate::domain::common::event::ThreatDetectedEvent;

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
