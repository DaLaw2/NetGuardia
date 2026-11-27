use actix_web::{Scope, web};

use crate::adapter::http::data_plane::{acl, filter, rate_limit};
use crate::adapter::http::detection::{byo, flow_trace, fusion, health, ml, model_upload, stats};
use crate::adapter::http::identity::{api_keys, auth};
use crate::adapter::http::middleware::audit::AuditMiddleware;
use crate::adapter::http::middleware::auth::AuthMiddleware;
use crate::adapter::http::middleware::csrf::CsrfMiddleware;
use crate::adapter::http::response::{notification, report, soar};
use crate::adapter::http::{audit, logs, setup, system};

pub fn configure_setup_api(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api")
            .wrap(AuthMiddleware)
            .wrap(AuditMiddleware)
            .service(auth::initialize())
            .service(setup::initialize())
            .service(health::initialize()),
    );
}

pub fn configure_authenticated_api(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api")
            .wrap(CsrfMiddleware)
            .wrap(AuthMiddleware)
            .wrap(AuditMiddleware)
            .service(health::initialize())
            .service(ml_scope())
            .service(byo::initialize())
            .service(fusion::initialize())
            .service(flow_trace::initialize())
            .service(stats::initialize())
            .service(auth::initialize())
            .service(acl::initialize())
            .service(filter::initialize())
            .service(rate_limit::initialize())
            .service(soar::initialize())
            .service(notification::initialize())
            .service(report::initialize())
            .service(system::initialize())
            .service(setup::initialize())
            .service(api_keys::initialize())
            .service(logs::initialize())
            .service(audit::initialize()),
    );
}

fn ml_scope() -> Scope {
    ml::initialize().service(model_upload::initialize())
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use actix_web::{App, test};

    use super::*;

    #[actix_web::test]
    async fn model_upload_route_is_reachable_under_ml_scope() {
        let app = test::init_service(App::new().service(web::scope("/api").service(ml_scope()))).await;
        let upload = test::TestRequest::post().uri("/api/ml/models/upload").to_request();
        let current = test::TestRequest::get().uri("/api/ml/models/current").to_request();

        assert_ne!(test::call_service(&app, upload).await.status(), StatusCode::NOT_FOUND);
        assert_ne!(test::call_service(&app, current).await.status(), StatusCode::NOT_FOUND);
    }
}
