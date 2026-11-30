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
        let country = match self.lookup_country(&request.event.source_ip).await {
            Some(country) => Some(country),
            None => request.event.geoip_country.clone(),
        };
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
    use std::time::Duration;

    use parking_lot::Mutex;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::domain::common::config::notification::SmtpConfig;
    use crate::domain::common::event::{DetectionSource, ThreatDetectedEvent};
    use crate::interface::reporting::email_sender::EmailSender;

    #[derive(Default)]
    struct SentEmails {
        sent: Mutex<Vec<(String, String, String)>>,
    }

    struct RecordingEmailSender {
        sink: Arc<SentEmails>,
    }

    impl EmailSender for RecordingEmailSender {
        fn send(&self, to: &str, subject: &str, html_body: &str) -> Result<(), Error> {
            self.sink
                .sent
                .lock()
                .push((to.to_string(), subject.to_string(), html_body.to_string()));
            Ok(())
        }
    }

    struct RecordingEmailSenderFactory {
        sink: Arc<SentEmails>,
    }

    #[async_trait::async_trait]
    impl EmailSenderFactory for RecordingEmailSenderFactory {
        async fn build_smtp_sender(
            &self,
            _cfg: &SmtpConfig,
            _secrets: Option<&dyn SecretStorePort>,
        ) -> Result<Option<Box<dyn EmailSender>>, Error> {
            Ok(Some(Box::new(RecordingEmailSender {
                sink: Arc::clone(&self.sink),
            })))
        }
    }

    struct FixedStatusWebhookSender {
        status: u16,
        payloads: Mutex<Vec<serde_json::Value>>,
    }

    #[async_trait::async_trait]
    impl WebhookSender for FixedStatusWebhookSender {
        async fn post_json(&self, _url: &str, _timeout_secs: u64, payload: &serde_json::Value) -> Result<u16, Error> {
            self.payloads.lock().push(payload.clone());
            Ok(self.status)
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

    fn deps(
        config: AppConfig,
        email: Arc<dyn EmailSenderFactory>,
        webhook: Arc<dyn WebhookSender>,
    ) -> AlertDeliveryDeps {
        AlertDeliveryDeps {
            config: Arc::new(ArcSwap::from_pointee(config)),
            telegram: None,
            geoip: None,
            email_sender_factory: email,
            secrets: None,
            webhook_sender: webhook,
        }
    }

    fn ok_webhook() -> Arc<FixedStatusWebhookSender> {
        Arc::new(FixedStatusWebhookSender {
            status: 200,
            payloads: Mutex::new(Vec::new()),
        })
    }

    #[test]
    fn full_queue_rejects_instead_of_blocking() {
        let mut config = AppConfig::defaults();
        config.notification.dispatch_queue_capacity = 1;
        let sink = Arc::new(SentEmails::default());
        let (dispatcher, _worker) = AlertDispatcher::new(deps(
            config,
            Arc::new(RecordingEmailSenderFactory { sink }),
            ok_webhook(),
        ));

        dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Email, event()))
            .expect("first alert fits the queue");
        let err = dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Email, event()))
            .expect_err("second alert must be rejected");

        assert!(err.to_string().contains("queue full"), "unexpected error: {err}");
    }

    #[test]
    fn stopped_worker_rejects_dispatch() {
        let sink = Arc::new(SentEmails::default());
        let (dispatcher, worker) = AlertDispatcher::new(deps(
            AppConfig::defaults(),
            Arc::new(RecordingEmailSenderFactory { sink }),
            ok_webhook(),
        ));
        drop(worker);

        let err = dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Telegram, event()))
            .expect_err("closed queue must reject");

        assert!(err.to_string().contains("worker stopped"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn worker_formats_and_sends_email() {
        let mut config = AppConfig::defaults();
        config.notification.smtp.recipient = "soc@example.com".to_string();
        let sink = Arc::new(SentEmails::default());
        let (dispatcher, worker) = AlertDispatcher::new(deps(
            config,
            Arc::new(RecordingEmailSenderFactory {
                sink: Arc::clone(&sink),
            }),
            ok_webhook(),
        ));
        let worker_task = tokio::spawn(worker.run());

        dispatcher
            .dispatch(AlertRequest::new(AlertChannel::Email, event()))
            .expect("dispatch");
        timeout(Duration::from_secs(2), async {
            while sink.sent.lock().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("email should be delivered");

        let sent = sink.sent.lock().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "soc@example.com");
        assert_eq!(sent[0].1, "[NetGuardia] Threat Alert: port_scan from 198.51.100.20");
        assert!(sent[0].2.contains("<b>Source IP:</b> 198.51.100.20"));
        worker_task.abort();
    }

    #[tokio::test]
    async fn worker_exits_after_dispatcher_is_dropped() {
        let sink = Arc::new(SentEmails::default());
        let (dispatcher, worker) = AlertDispatcher::new(deps(
            AppConfig::defaults(),
            Arc::new(RecordingEmailSenderFactory { sink }),
            ok_webhook(),
        ));
        drop(dispatcher);

        timeout(Duration::from_secs(1), worker.run())
            .await
            .expect("worker must stop when every dispatcher is gone");
    }

    #[tokio::test]
    async fn webhook_non_success_status_is_a_delivery_failure() {
        let webhook = Arc::new(FixedStatusWebhookSender {
            status: 500,
            payloads: Mutex::new(Vec::new()),
        });
        let sink = Arc::new(SentEmails::default());
        let delivery = AlertDelivery {
            deps: deps(
                AppConfig::defaults(),
                Arc::new(RecordingEmailSenderFactory { sink }),
                webhook.clone(),
            ),
        };
        let request = AlertRequest::new(
            AlertChannel::Webhook {
                url: "https://hooks.example.com/soar".to_string(),
                timeout_secs: 5,
            },
            event(),
        );

        let err = delivery.deliver(&request).await.expect_err("HTTP 500 must fail");

        assert!(err.to_string().contains("500"), "unexpected error: {err}");
        assert_eq!(webhook.payloads.lock()[0]["source_ip"], "198.51.100.20");
    }

    #[tokio::test]
    async fn telegram_without_notifier_is_skipped() {
        let sink = Arc::new(SentEmails::default());
        let delivery = AlertDelivery {
            deps: deps(
                AppConfig::defaults(),
                Arc::new(RecordingEmailSenderFactory { sink }),
                ok_webhook(),
            ),
        };

        let outcome = delivery
            .deliver(&AlertRequest::new(AlertChannel::Telegram, event()))
            .await
            .expect("skip is not an error");

        assert!(outcome.contains("not configured"));
    }
}
