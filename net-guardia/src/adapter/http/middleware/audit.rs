use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::Method;
use actix_web::{Error as ActixError, HttpMessage, web};
use macros::log;

use crate::adapter::http::middleware::routed_path;
use crate::common::log::audit::AuditLog;
use crate::domain::common::config::constants::AUDIT_ACTOR_SECURITY_ADMIN_PREFIX;
use crate::domain::identity::auth::Claims;
use crate::interface::system::audit::AuditRepo;

const AUDIT_ACTION_API_MUTATION: &str = "api_mutation";
const ANONYMOUS_ACTOR: &str = "anonymous";

/// Records every state-changing API request (method, path, status, actor) in the audit chain.
/// Wrapped outside `AuthMiddleware` so rejected attempts are recorded too; the actor is read from
/// the claims that middleware attaches. Request bodies are never recorded.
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
        if !is_mutation(req.method()) {
            return Box::pin(async move { service.call(req).await });
        }
        let method = req.method().to_string();
        let path = routed_path(&req);
        let audit_repo = req.app_data::<web::Data<dyn AuditRepo>>().cloned();

        Box::pin(async move {
            let res = service.call(req).await?;
            let Some(audit_repo) = audit_repo else {
                return Ok(res);
            };
            let actor = res
                .request()
                .extensions()
                .get::<Claims>()
                .map(|claims| format!("{AUDIT_ACTOR_SECURITY_ADMIN_PREFIX}@{}", claims.username))
                .unwrap_or_else(|| ANONYMOUS_ACTOR.to_string());
            let detail = format!("{method} {path} -> {}", res.status().as_u16());
            if let Err(err) = audit_repo
                .insert_audit_log(&actor, AUDIT_ACTION_API_MUTATION, &detail)
                .await
            {
                log!(AuditLog::AuditDbWriteFailed(
                    err.to_string(),
                    actor,
                    AUDIT_ACTION_API_MUTATION.to_string(),
                ));
            }
            Ok(res)
        })
    }
}

fn is_mutation(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use actix_web::{App, HttpResponse, test};
    use tokio::sync::Mutex;

    use super::*;
    use crate::domain::common::audit::AuditLogEntry;
    use crate::interface::error::Error;

    #[derive(Default)]
    struct RecordingRepo {
        rows: Mutex<Vec<(String, String, String)>>,
    }

    #[async_trait::async_trait]
    impl AuditRepo for RecordingRepo {
        async fn insert_audit_log(&self, actor: &str, action: &str, detail: &str) -> Result<(), Error> {
            self.rows
                .lock()
                .await
                .push((actor.to_string(), action.to_string(), detail.to_string()));
            Ok(())
        }

        async fn list_audit_logs(&self) -> Result<Vec<AuditLogEntry>, Error> {
            Ok(Vec::new())
        }

        async fn list_audit_logs_by_src_ip(&self, _src_ip: &str, _limit: i64) -> Result<Vec<AuditLogEntry>, Error> {
            Ok(Vec::new())
        }

        async fn verify_audit_log_chain(&self, _after_id: i64) -> Result<(usize, i64), Error> {
            Ok((0, 0))
        }
    }

    #[actix_web::test]
    async fn records_mutations_but_not_reads() {
        let repo = Arc::new(RecordingRepo::default());
        let app = test::init_service(
            App::new()
                .app_data(web::Data::from(repo.clone() as Arc<dyn AuditRepo>))
                .wrap(AuditMiddleware)
                .route("/api/acl", web::post().to(HttpResponse::Created))
                .route("/api/acl", web::get().to(HttpResponse::Ok)),
        )
        .await;

        test::call_service(&app, test::TestRequest::get().uri("/api/acl").to_request()).await;
        test::call_service(&app, test::TestRequest::post().uri("/api/acl").to_request()).await;

        let rows = repo.rows.lock().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, ANONYMOUS_ACTOR);
        assert_eq!(rows[0].2, "POST /api/acl -> 201");
    }
}
