use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::Method;
use actix_web::{Error as ActixError, HttpMessage, web};
use macros::log;
use tokio::sync::broadcast;

use crate::adapter::http::middleware::routed_path;
use crate::common::log::audit::AuditLog;
use crate::domain::common::config::constants::AUDIT_ACTOR_SECURITY_ADMIN_PREFIX;
use crate::domain::common::event::AuditEvent;
use crate::domain::identity::auth::Claims;

const AUDIT_ACTION_API_MUTATION: &str = "api_mutation";

pub struct AuditMiddleware;

impl<S, B> Transform<S, ServiceRequest> for AuditMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type Transform = AuditMiddlewareService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuditMiddlewareService {
            service: Rc::new(service),
        }))
    }
}

pub struct AuditMiddlewareService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for AuditMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = ActixError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let audit_tx = req.app_data::<web::Data<broadcast::Sender<AuditEvent>>>().cloned();
        if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) || audit_tx.is_none() {
            return Box::pin(async move { service.call(req).await });
        }
        let request_line = format!("{} {}", req.method(), routed_path(&req));

        Box::pin(async move {
            let res = service.call(req).await?;
            let actor = res
                .request()
                .extensions()
                .get::<Claims>()
                .map(|claims| format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@{}", claims.username));
            if let (Some(actor), Some(audit_tx)) = (actor, audit_tx) {
                let event = AuditEvent {
                    actor,
                    action: AUDIT_ACTION_API_MUTATION.to_string(),
                    detail: format!("{request_line} -> {}", res.status().as_u16()),
                };
                if let Err(err) = audit_tx.send(event) {
                    let event = err.0;
                    log!(AuditLog::AuditPublishFailed(
                        "no active audit receivers",
                        event.actor,
                        event.action
                    ));
                }
            }
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use actix_web::cookie::Cookie;
    use actix_web::http::StatusCode;
    use actix_web::{App, HttpResponse, test};
    use arc_swap::ArcSwap;

    use super::*;
    use crate::adapter::http::middleware::auth::AuthMiddleware;
    use crate::adapter::http::session::SessionCookieService;
    use crate::core::identity::session_service::SessionService;
    use crate::domain::common::config::AppConfig;

    #[actix_web::test]
    async fn authenticated_mutations_are_recorded_including_forbidden_ones() {
        let config = Arc::new(ArcSwap::from_pointee(AppConfig::defaults()));
        let sessions = Arc::new(SessionService::new(config.clone()));
        let cookies = Arc::new(SessionCookieService::new(config));
        let (audit_tx, mut audit_rx) = broadcast::channel::<AuditEvent>(8);
        let session = sessions.create_session(Claims {
            sub: 7,
            username: "operator".to_string(),
            role: "custom".to_string(),
            permissions: vec!["access_control:read".to_string()],
        });
        let cookie = Cookie::new(cookies.cookie_name(), session.id);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::from(sessions))
                .app_data(web::Data::from(cookies))
                .app_data(web::Data::new(audit_tx))
                .service(
                    web::scope("/api")
                        .wrap(AuthMiddleware)
                        .wrap(AuditMiddleware)
                        .route("/acl/rules", web::route().to(HttpResponse::Ok)),
                ),
        )
        .await;

        for req in [
            test::TestRequest::get().uri("/api/acl/rules").cookie(cookie.clone()),
            test::TestRequest::post().uri("/api/acl/rules"),
            test::TestRequest::post().uri("/api/acl/rules").cookie(cookie),
        ] {
            test::call_service(&app, req.to_request()).await;
        }

        let event = audit_rx.try_recv().expect("forbidden mutation audited");
        assert_eq!(event.actor, format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@operator"));
        assert_eq!(
            event.detail,
            format!("POST /api/acl/rules -> {}", StatusCode::FORBIDDEN.as_u16())
        );
        assert!(audit_rx.try_recv().is_err());
    }
}
