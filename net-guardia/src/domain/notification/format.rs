use serde_json::{Value, json};

use crate::domain::common::notification::AlertPayload;
use crate::domain::notification::alert::AlertRequest;

const ALERT_TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S UTC";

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
        event.source_ip,
        event.attack_type,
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
