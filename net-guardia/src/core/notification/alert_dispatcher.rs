use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use macros::log;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::{JoinSet, spawn_blocking};

use crate::common::error::notification::NotificationError;
use crate::common::log::notification::NotificationLog;
use crate::domain::common::config::AppConfig;
use crate::domain::notification::alert::{AlertChannel, AlertRequest};
use crate::domain::notification::format::{email_message, telegram_payload, webhook_payload};
use crate::interface::detection::geo_lookup::GeoLookup;
use crate::interface::error::Error;
use crate::interface::reporting::email_sender::EmailSenderFactory;
use crate::interface::response::alert_dispatch::AlertDispatchPort;
use crate::interface::response::notification::AlertNotifier;
use crate::interface::response::webhook_sender::WebhookSender;
use crate::interface::system::secret_store::SecretStorePort;

pub struct AlertDeliveryDeps {
    pub config: Arc<ArcSwap<AppConfig>>,
    pub telegram: Option<Arc<dyn AlertNotifier>>,
    pub geoip: Option<Arc<dyn GeoLookup>>,
    pub email_sender_factory: Arc<dyn EmailSenderFactory>,
    pub secrets: Option<Arc<dyn SecretStorePort>>,
    pub webhook_sender: Arc<dyn WebhookSender>,
}

pub struct AlertDispatcher {
    tx: Sender<AlertRequest>,
}

impl AlertDispatcher {
    pub fn new(deps: AlertDeliveryDeps) -> (Self, AlertDeliveryWorker) {
        let notification_cfg = deps.config.load().notification.clone();
        let (tx, rx) = mpsc::channel(notification_cfg.dispatch_queue_capacity.max(1));
        let worker = AlertDeliveryWorker {
            rx,
            delivery: Arc::new(AlertDelivery { deps }),
            concurrency: notification_cfg.dispatch_concurrency.max(1),
        };
        (Self { tx }, worker)
    }
}

impl AlertDispatchPort for AlertDispatcher {
    fn dispatch(&self, request: AlertRequest) -> Result<(), Error> {
        match self.tx.try_send(request) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(request)) => Err(NotificationError::DispatchQueueFull(request.channel.name()))?,
            Err(TrySendError::Closed(request)) => Err(NotificationError::DispatchClosed(request.channel.name()))?,
        }
    }
}

pub struct AlertDeliveryWorker {
    rx: Receiver<AlertRequest>,
    delivery: Arc<AlertDelivery>,
    concurrency: usize,
}

impl AlertDeliveryWorker {
    pub async fn run(mut self) {
        log!(NotificationLog::AlertDeliveryStarted(self.concurrency));
        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let mut in_flight = JoinSet::new();
        while let Some(request) = self.rx.recv().await {
            while in_flight.try_join_next().is_some() {}
            let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                break;
            };
            let delivery = Arc::clone(&self.delivery);
            in_flight.spawn(async move {
                delivery.deliver_and_log(&request).await;
                drop(permit);
            });
        }
        while in_flight.join_next().await.is_some() {}
        log!(NotificationLog::AlertDeliveryStopped);
    }
}

struct AlertDelivery {
    deps: AlertDeliveryDeps,
}

impl AlertDelivery {
    async fn deliver_and_log(&self, request: &AlertRequest) {
        let channel = request.channel.name();
        let source_ip = request.event.source_ip.clone();
        match self.deliver(request).await {
            Ok(outcome) => log!(NotificationLog::AlertDelivered(channel, source_ip, outcome)),
            Err(e) => log!(NotificationLog::AlertDeliveryFailed(channel, source_ip, e.to_string())),
        }
    }

    async fn deliver(&self, request: &AlertRequest) -> Result<String, Error> {
        match &request.channel {
            AlertChannel::Telegram => self.deliver_telegram(request).await,
            AlertChannel::Email => self.deliver_email(request).await,
            AlertChannel::Webhook { url, timeout_secs } => self.deliver_webhook(request, url, *timeout_secs).await,
        }
    }

    async fn deliver_telegram(&self, request: &AlertRequest) -> Result<String, Error> {
        let Some(notifier) = &self.deps.telegram else {
            return Ok("Telegram not configured, skipped".to_string());
        };
        let country = self.lookup_country(&request.event.source_ip).await;
        notifier.send_alert(&telegram_payload(request, country)).await?;
        Ok("Telegram notification sent".to_string())
    }

    async fn lookup_country(&self, source_ip: &str) -> Option<String> {
        let geoip = self.deps.geoip.as_ref()?;
        let ip_addr = source_ip.parse::<IpAddr>().ok()?;
        geoip.lookup(ip_addr).await.and_then(|location| location.country)
    }

    async fn deliver_email(&self, request: &AlertRequest) -> Result<String, Error> {
        let smtp_cfg = self.deps.config.load().notification.smtp.clone();
        let Some(smtp) = self
            .deps
            .email_sender_factory
            .build_smtp_sender(&smtp_cfg, self.deps.secrets.as_deref())
            .await?
        else {
            return Ok("SMTP not configured, skipped".to_string());
        };
        if smtp_cfg.recipient.is_empty() {
            return Ok("No SMTP recipient configured, skipped".to_string());
        }
        let message = email_message(request);
        let recipient = smtp_cfg.recipient;
        spawn_blocking(move || smtp.send(&recipient, &message.subject, &message.html_body))
            .await
            .map_err(NotificationError::SmtpSendFailed)??;
        Ok("Email alert sent".to_string())
    }

    async fn deliver_webhook(&self, request: &AlertRequest, url: &str, timeout_secs: u64) -> Result<String, Error> {
        let status = self
            .deps
            .webhook_sender
            .post_json(url, timeout_secs, &webhook_payload(request))
            .await?;
        if !(200..300).contains(&status) {
            Err(NotificationError::WebhookHttpStatus(status))?;
        }
        Ok(format!("Webhook sent to {url} (status {status})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::common::config::notification::SmtpConfig;
    use crate::domain::common::event::{DetectionSource, ThreatDetectedEvent};
    use crate::interface::reporting::email_sender::EmailSender;

    struct NoopEmailSenderFactory;

    #[async_trait::async_trait]
    impl EmailSenderFactory for NoopEmailSenderFactory {
        async fn build_smtp_sender(
            &self,
            _cfg: &SmtpConfig,
            _secrets: Option<&dyn SecretStorePort>,
        ) -> Result<Option<Box<dyn EmailSender>>, Error> {
            Ok(None)
        }
    }

    struct OkWebhookSender;

    #[async_trait::async_trait]
    impl WebhookSender for OkWebhookSender {
        async fn post_json(&self, _url: &str, _timeout_secs: u64, _payload: &serde_json::Value) -> Result<u16, Error> {
            Ok(200)
        }
    }

    fn event() -> ThreatDetectedEvent {
        ThreatDetectedEvent {
            attack_type: "port_scan".to_string(),
            confidence: 0.9,
            source_ip: "198.51.100.20".to_string(),
            dest_ip: "10.0.0.1".to_string(),
            flow_count: 3,
            packet_rate: 1.0,
            protocol: 6,
            geoip_country: None,
            is_repeat_offender: false,
            sources: vec![DetectionSource::ML],
            active_source_count: 1,
            fused_confidence: 0.9,
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn dispatch_never_blocks_and_rejects_when_full_or_stopped() {
        let mut config = AppConfig::defaults();
        config.notification.dispatch_queue_capacity = 1;
        let (dispatcher, worker) = AlertDispatcher::new(AlertDeliveryDeps {
            config: Arc::new(ArcSwap::from_pointee(config)),
            telegram: None,
            geoip: None,
            email_sender_factory: Arc::new(NoopEmailSenderFactory),
            secrets: None,
            webhook_sender: Arc::new(OkWebhookSender),
        });

        dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Email, event()))
            .expect("first alert fits the queue");
        let full = dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Email, event()))
            .expect_err("second alert must be rejected");
        assert!(full.to_string().contains("queue full"), "unexpected error: {full}");

        drop(worker);
        let closed = dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Telegram, event()))
            .expect_err("a stopped worker must reject new alerts");
        assert!(
            closed.to_string().contains("worker stopped"),
            "unexpected error: {closed}"
        );
    }
}
