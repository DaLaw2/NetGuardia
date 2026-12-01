use std::sync::Arc;

use actix_ws::{CloseCode, CloseReason, Message, MessageStream, Session};
use futures_util::StreamExt;
use macros::log;
use serde::Serialize;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::common::error::codec::CodecError;
use crate::common::error::http::HttpError;
use crate::common::log::http::HttpLog;
use crate::core::identity::session_service::SessionService;

pub struct WsGrant {
    pub sessions: Arc<SessionService>,
    pub session_id: String,
    pub permission: &'static str,
}

impl WsGrant {
    pub fn is_active(&self) -> bool {
        self.sessions.session_grants(&self.session_id, self.permission)
    }
}

pub fn revoked_close_reason() -> CloseReason {
    CloseReason {
        code: CloseCode::Policy,
        description: Some("Session revoked or permission withdrawn".to_string()),
    }
}

async fn handle_client_message(
    session: &mut Session,
    msg_result: Option<Result<Message, actix_ws::ProtocolError>>,
) -> bool {
    match msg_result {
        Some(Ok(Message::Text(_))) => true,
        Some(Ok(Message::Ping(bytes))) => session.pong(&bytes).await.is_ok(),
        Some(Ok(Message::Close(reason))) => {
            let _ = (session.clone()).close(reason).await;
            false
        }
        Some(Err(err)) => {
            log!(HttpError::WebSocketError(err));
            false
        }
        None => false,
        _ => true,
    }
}

pub fn serialize_json<T: Serialize>(value: &T) -> Option<String> {
    match serde_json::to_string(value) {
        Ok(json) => Some(json),
        Err(err) => {
            log!(CodecError::SerializeFailed(err));
            None
        }
    }
}

pub async fn broadcast_json<T: Serialize + Clone + Send + 'static>(
    session: Session,
    msg_stream: MessageStream,
    rx: broadcast::Receiver<T>,
    grant: WsGrant,
) {
    broadcast_loop(session, msg_stream, rx, grant, |event| serialize_json(event)).await;
}

pub async fn broadcast_loop<T: Clone + Send + 'static>(
    mut session: Session,
    mut msg_stream: MessageStream,
    mut rx: broadcast::Receiver<T>,
    grant: WsGrant,
    to_json: impl Fn(&T) -> Option<String>,
) {
    let mut close_reason = None;
    loop {
        tokio::select! {
            msg_result = msg_stream.next() => {
                if !handle_client_message(&mut session, msg_result).await {
                    break;
                }
            },
            broadcast_result = rx.recv() => {
                match broadcast_result {
                    Ok(event) => {
                        if !grant.is_active() {
                            close_reason = Some(revoked_close_reason());
                            break;
                        }
                        let Some(json) = to_json(&event) else {
                            continue;
                        };
                        if session.text(json).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        log!(HttpLog::WebSocketLagged(skipped));
                        continue;
                    }
                    Err(RecvError::Closed) => {
                        break;
                    }
                }
            },
        }
    }

    let _ = session.close(close_reason).await;
}

#[cfg(test)]
mod tests {
    use arc_swap::ArcSwap;

    use super::*;
    use crate::domain::common::config::AppConfig;
    use crate::domain::identity::auth::Claims;

    #[test]
    fn grant_ends_when_the_user_sessions_are_revoked() {
        let sessions = Arc::new(SessionService::new(Arc::new(ArcSwap::from_pointee(
            AppConfig::defaults(),
        ))));
        let session = sessions.create_session(Claims {
            sub: 7,
            username: "analyst".to_string(),
            role: "viewer".to_string(),
            permissions: vec!["dashboard:read".to_string()],
        });
        let grant = WsGrant {
            sessions: sessions.clone(),
            session_id: session.id,
            permission: "dashboard:read",
        };

        assert!(grant.is_active());
        sessions.remove_sessions_for_user(7);
        assert!(!grant.is_active());
    }
}
