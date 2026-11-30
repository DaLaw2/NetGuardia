use std::fmt;

pub const TELEGRAM_CHANNEL: &str = "telegram";
pub const TELEGRAM_BOT_TOKEN_SECRET: &str = "telegram_bot_token";
pub const SMTP_PASSWORD_SECRET: &str = "smtp_password";

/// Telegram delivery credentials as the notification context sees them: plaintext in memory,
/// sealed only by the store that persists them.
#[derive(Clone)]
pub struct TelegramCredentials {
    pub bot_token: String,
    pub chat_id: String,
}

impl fmt::Debug for TelegramCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramCredentials")
            .field("bot_token", &"<redacted>")
            .field("chat_id", &self.chat_id)
            .finish()
    }
}
