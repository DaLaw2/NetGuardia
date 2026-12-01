use std::time::Duration;

use reqwest::Client;
use url::Url;

use crate::domain::response::error::SoarError;
use crate::interface::error::Error;
use crate::interface::response::webhook_sender::WebhookSender;

pub struct ReqwestWebhookSender {
    client: Client,
}

impl ReqwestWebhookSender {
    pub fn new() -> Result<Self, Error> {
        let client = Client::builder()
            .build()
            .map_err(|e| SoarError::ActionFailed("webhook", e))?;
        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl WebhookSender for ReqwestWebhookSender {
    async fn post_json(&self, url: &str, timeout_secs: u64, payload: &serde_json::Value) -> Result<u16, Error> {
        let parsed_url = Url::parse(url).map_err(|e| SoarError::ActionFailed("webhook", e))?;
        require_supported_webhook_scheme(&parsed_url)?;

        let resp = self
            .client
            .post(parsed_url)
            .timeout(Duration::from_secs(timeout_secs))
            .json(payload)
            .send()
            .await
            .map_err(|e| SoarError::ActionFailed("webhook", e))?;

        Ok(resp.status().as_u16())
    }
}

fn require_supported_webhook_scheme(parsed_url: &Url) -> Result<(), Error> {
    match parsed_url.scheme() {
        "http" | "https" => Ok(()),
        other => Err(SoarError::WebhookUnsupportedScheme(other))?,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_scheme_accepts_http_and_https() {
        for url in ["http://example.com/hook", "https://example.com/hook"] {
            let parsed = Url::parse(url).expect("valid test URL");

            require_supported_webhook_scheme(&parsed).expect("scheme should be supported");
        }
    }

    #[test]
    fn webhook_scheme_rejects_non_http_urls() {
        for url in ["ftp://example.com/hook", "file:///tmp/hook"] {
            let parsed = Url::parse(url).expect("valid test URL");

            let result = require_supported_webhook_scheme(&parsed);

            assert!(result.is_err(), "{url} should be rejected");
        }
    }
}
