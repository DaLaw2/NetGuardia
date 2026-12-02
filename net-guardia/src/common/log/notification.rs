use macros::loggable;
use tracing;

loggable! {
    NotificationLog {
        #[error("Telegram alerts not available: {reason}. Alerts disabled.")]
        TelegramUnavailable { reason: String } => tracing::Level::WARN,

        #[error("Telegram rate limited, retrying after {retry_after}s (attempt {attempt}/{max})")]
        TelegramRateLimitedRetry { retry_after: u64, attempt: u32, max: u32 } => tracing::Level::WARN,

        #[error("Telegram not configured, skipping alert")]
        TelegramNotConfiguredSkipped => tracing::Level::DEBUG,

        #[error("Telegram rate limit reached ({max_messages} per {window_secs}s), dropping alert for IP {source_ip}")]
        TelegramLocalRateLimitDropped { max_messages: u32, window_secs: u32, source_ip: String } => tracing::Level::WARN,

        #[error("Telegram rate limit reached ({max_messages} per {window_secs}s), dropping system notice")]
        TelegramSystemNoticeRateLimited { max_messages: u32, window_secs: u32 } => tracing::Level::WARN,

        #[error("System notice delivery failed: {error}")]
        SystemNoticeFailed { error: String } => tracing::Level::WARN,

        #[error("Alert delivery worker started (concurrency {concurrency})")]
        AlertDeliveryStarted { concurrency: usize } => tracing::Level::INFO,

        #[error("Alert delivery worker stopped: dispatch channel closed")]
        AlertDeliveryStopped => tracing::Level::INFO,

        #[error("{channel} alert for {source_ip} delivered: {outcome}")]
        AlertDelivered { channel: String, source_ip: String, outcome: String } => tracing::Level::INFO,

        #[error("{channel} alert for {source_ip} failed: {error}")]
        AlertDeliveryFailed { channel: String, source_ip: String, error: String } => tracing::Level::WARN,
    }
}
