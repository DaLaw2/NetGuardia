use macros::config_settings;

use crate::common::error::system::SystemError;
use crate::domain::common::config::require_config_field;
use crate::domain::notification::credentials::SMTP_PASSWORD_SECRET;

#[config_settings(section = "telegram")]
#[derive(Debug, Clone)]
pub struct TelegramConfig {
    #[setting(key = "telegram_rate_limit_max_messages", default = "20")]
    pub rate_limit_max_messages: u32,
    #[setting(key = "telegram_rate_limit_window_secs", default = "60")]
    pub rate_limit_window_secs: u32,
    #[setting(key = "telegram_max_retries", default = "2")]
    pub max_retries: u32,
}

#[config_settings(section = "smtp")]
#[derive(Debug, Clone)]
pub struct SmtpConfig {
    #[setting(key = "smtp_host", default = "")]
    pub host: String,
    #[setting(key = "smtp_port", default = "587")]
    pub port: u16,
    #[setting(key = "smtp_username", default = "")]
    pub username: String,
    #[setting(key = "smtp_sender", default = "")]
    pub sender: String,
    #[setting(key = "smtp_recipient", default = "")]
    pub recipient: String,
}

#[config_settings]
#[derive(Debug, Clone)]
pub struct NotificationConfig {
    #[setting(flatten)]
    pub telegram: TelegramConfig,
    #[setting(flatten)]
    pub smtp: SmtpConfig,
    #[setting(
        key = "notification_dispatch_queue_capacity",
        default = "256",
        api = false,
        restart = true
    )]
    pub dispatch_queue_capacity: usize,
    #[setting(
        key = "notification_dispatch_concurrency",
        default = "4",
        api = false,
        restart = true
    )]
    pub dispatch_concurrency: usize,
}

impl NotificationConfig {
    pub fn validate(&self) -> Result<(), SystemError> {
        require_config_field(self.dispatch_queue_capacity > 0, "notification.dispatch_queue_capacity")?;
        require_config_field(self.dispatch_concurrency > 0, "notification.dispatch_concurrency")?;
        self.telegram.validate()?;
        self.smtp.validate()
    }
}

impl TelegramConfig {
    fn validate(&self) -> Result<(), SystemError> {
        require_config_field(
            self.rate_limit_max_messages > 0,
            "notification.telegram.rate_limit_max_messages",
        )?;
        require_config_field(
            self.rate_limit_window_secs > 0,
            "notification.telegram.rate_limit_window_secs",
        )
    }
}

impl SmtpConfig {
    /// Write-only SMTP settings: accepted by the config API, kept sealed outside `settings` and
    /// never echoed back.
    pub const SECRET_KEYS: &[&str] = &[SMTP_PASSWORD_SECRET];

    fn validate(&self) -> Result<(), SystemError> {
        require_config_field(self.port > 0, "notification.smtp.port")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::NotificationConfig;
    use crate::domain::common::config::AppConfig;

    #[test]
    fn zero_smtp_port_is_invalid() {
        let mut cfg = NotificationConfig::defaults();
        cfg.smtp.port = 0;

        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_telegram_rate_limit_is_invalid() {
        let invalid_cases: [fn(&mut NotificationConfig); 2] = [
            |cfg: &mut NotificationConfig| cfg.telegram.rate_limit_max_messages = 0,
            |cfg: &mut NotificationConfig| cfg.telegram.rate_limit_window_secs = 0,
        ];

        for apply_invalid in invalid_cases {
            let mut cfg = NotificationConfig::defaults();
            apply_invalid(&mut cfg);

            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn zero_dispatch_bounds_are_invalid() {
        let invalid_cases: [fn(&mut NotificationConfig); 2] = [
            |cfg: &mut NotificationConfig| cfg.dispatch_queue_capacity = 0,
            |cfg: &mut NotificationConfig| cfg.dispatch_concurrency = 0,
        ];

        for apply_invalid in invalid_cases {
            let mut cfg = NotificationConfig::defaults();
            apply_invalid(&mut cfg);

            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn stored_zero_telegram_rate_limit_is_rejected_at_load() {
        let values = HashMap::from([("telegram_rate_limit_max_messages".to_string(), "0".to_string())]);

        assert!(AppConfig::from_config_values(&values).is_err());
    }
}
