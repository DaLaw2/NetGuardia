use serde_json::{Value, json};

use crate::domain::notification::alert::{AlertPayload, AlertRequest};

const ALERT_TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S UTC";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailMessage {
    pub subject: String,
    pub html_body: String,
}

pub fn telegram_payload(request: &AlertRequest, country: Option<String>) -> AlertPayload {
    let event = &request.event;
    let repeat_tag = if event.is_repeat_offender { " [REPEAT]" } else { "" };
    AlertPayload {
        source_ip: event.source_ip.clone(),
        dest_ip: event.dest_ip.clone(),
        country,
        threat_type: event.attack_type.clone(),
        confidence: event.confidence,
        action_description: format!(
            "SOAR auto-response triggered (hits: {}{})",
            event.flow_count, repeat_tag
        ),
        timestamp: request.raised_at.timestamp(),
    }
}

pub fn email_message(request: &AlertRequest) -> EmailMessage {
    let event = &request.event;
    let subject = format!(
        "[NetGuardia] Threat Alert: {} from {}",
        event.attack_type, event.source_ip
    );
    let html_body = format!(
        "<h2>Threat Detected</h2>\
         <p><b>Source IP:</b> {}</p>\
         <p><b>Threat Type:</b> {}</p>\
         <p><b>Confidence:</b> {:.1}%</p>\
         <p><b>Time:</b> {}</p>",
        html_escape(&event.source_ip),
        html_escape(&event.attack_type),
        event.confidence * 100.0,
        request.raised_at.format(ALERT_TIME_FORMAT),
    );
    EmailMessage { subject, html_body }
}

pub fn webhook_payload(request: &AlertRequest) -> Value {
    let event = &request.event;
    json!({
        "source_ip": event.source_ip,
        "dest_ip": event.dest_ip,
        "attack_type": event.attack_type,
        "confidence": event.confidence,
        "flow_count": event.flow_count,
        "packet_rate": event.packet_rate,
        "protocol": event.protocol,
        "geoip_country": event.geoip_country,
        "is_repeat_offender": event.is_repeat_offender,
        "detection_sources": &event.sources,
        "timestamp": request.raised_at.format(ALERT_TIME_FORMAT).to_string(),
    })
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::*;
    use crate::domain::common::event::{DetectionSource, ThreatDetectedEvent};
    use crate::domain::notification::alert::AlertChannel;

    fn request(channel: AlertChannel) -> AlertRequest {
        AlertRequest {
            channel,
            event: ThreatDetectedEvent {
                attack_type: "port_scan<x>".to_string(),
                confidence: 0.875,
                source_ip: "198.51.100.7".to_string(),
                dest_ip: "10.0.0.1".to_string(),
                flow_count: 12,
                packet_rate: 40.5,
                protocol: 6,
                geoip_country: Some("NL".to_string()),
                is_repeat_offender: true,
                sources: vec![DetectionSource::ML, DetectionSource::Suricata],
                active_source_count: 2,
                fused_confidence: 0.9,
                diagnostics: Vec::new(),
            },
            raised_at: Utc.with_ymd_and_hms(2026, 5, 9, 12, 0, 0).single().unwrap_or_default(),
        }
    }

    #[test]
    fn telegram_payload_uses_raise_time_and_repeat_tag() {
        let payload = telegram_payload(&request(AlertChannel::Telegram), Some("NL".to_string()));

        assert_eq!(payload.source_ip, "198.51.100.7");
        assert_eq!(payload.country.as_deref(), Some("NL"));
        assert_eq!(payload.timestamp, 1_778_328_000);
        assert_eq!(
            payload.action_description,
            "SOAR auto-response triggered (hits: 12 [REPEAT])"
        );
    }

    #[test]
    fn email_message_escapes_event_fields() {
        let message = email_message(&request(AlertChannel::Email));

        assert_eq!(
            message.subject,
            "[NetGuardia] Threat Alert: port_scan<x> from 198.51.100.7"
        );
        assert!(message.html_body.contains("port_scan&lt;x&gt;"));
        assert!(message.html_body.contains("<b>Confidence:</b> 87.5%"));
        assert!(message.html_body.contains("2026-05-09 12:00:00 UTC"));
    }

    #[test]
    fn webhook_payload_carries_alert_facts() {
        let payload = webhook_payload(&request(AlertChannel::Webhook {
            url: "https://hooks.example.com/x".to_string(),
            timeout_secs: 5,
        }));

        assert_eq!(payload["source_ip"], "198.51.100.7");
        assert_eq!(payload["flow_count"], 12);
        assert_eq!(payload["detection_sources"], json!(["ML", "Suricata"]));
        assert_eq!(payload["timestamp"], "2026-05-09 12:00:00 UTC");
    }
}
