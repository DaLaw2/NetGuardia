use actix_web::{HttpResponse, Responder, Scope, web};

use crate::adapter::http::helpers::internal_error;
use crate::adapter::http::middleware::extractor::AuthClaims;
use crate::core::inference::engine::Engine;
use crate::core::inference::model_lifecycle::{ModelDormantOutcome, ModelLifecycleService};
use crate::core::inference::model_watcher::ModelReloadOutcome;
use crate::core::inference::runner::Inference;
use crate::domain::common::config::constants::PERMISSION_USERS_ADMIN;

const MODEL_LIFECYCLE_REQUIRED_PERMISSION: &str = PERMISSION_USERS_ADMIN;

pub fn initialize() -> Scope {
    web::scope("/ml")
        .route("/status", web::get().to(get_status))
        .route("/models/current", web::get().to(get_current_model))
        .route("/models/current", web::delete().to(delete_current_model))
        .route("/models/current/enable", web::post().to(enable_current_model))
}

async fn get_status(engine: web::Data<Engine>) -> impl Responder {
    let total_flows = engine.tracker().flow_count();
    let has_traffic_logger = engine.has_traffic_logger();

    HttpResponse::Ok().json(serde_json::json!({
        "active": true,
        "mode": if has_traffic_logger { "traffic_logging" } else { "inference" },
        "total_flows": total_flows,
        "inference_interval_secs": engine.inference_interval_secs(),
    }))
}

async fn get_current_model(inference: web::Data<Inference>) -> impl Responder {
    let status = inference.model_source_status();
    let label = if status.is_active() {
        "active"
    } else if status.is_dormant() {
        "dormant"
    } else {
        "error"
    };
    HttpResponse::Ok().json(serde_json::json!({
        "label": label,
        "status": status,
    }))
}

async fn delete_current_model(lifecycle: web::Data<ModelLifecycleService>, claims: AuthClaims) -> impl Responder {
    if !claims
        .permissions
        .iter()
        .any(|p| p == MODEL_LIFECYCLE_REQUIRED_PERMISSION)
    {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": format!("model dormant requires the {MODEL_LIFECYCLE_REQUIRED_PERMISSION} permission"),
        }));
    }

    match lifecycle.make_dormant(&claims.username).await {
        Ok(ModelDormantOutcome::AlreadyDormant) => HttpResponse::Ok().json(serde_json::json!({
            "already_dormant": true,
        })),
        Ok(ModelDormantOutcome::MadeDormant) => HttpResponse::Ok().json(serde_json::json!({
            "already_dormant": false,
        })),
        Err(err) => internal_error(err),
    }
}

async fn enable_current_model(
    inference: web::Data<Inference>,
    lifecycle: web::Data<ModelLifecycleService>,
    claims: AuthClaims,
) -> impl Responder {
    if !claims
        .permissions
        .iter()
        .any(|p| p == MODEL_LIFECYCLE_REQUIRED_PERMISSION)
    {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": format!("model enable requires the {MODEL_LIFECYCLE_REQUIRED_PERMISSION} permission"),
        }));
    }

    match lifecycle.enable_current(&claims.username).await {
        Ok(ModelReloadOutcome::Active { .. }) => HttpResponse::Ok().json(serde_json::json!({
            "enabled": true,
            "label": "active",
            "status": inference.model_source_status(),
        })),
        Ok(ModelReloadOutcome::Dormant) => HttpResponse::NotFound().json(serde_json::json!({
            "enabled": false,
            "label": "dormant",
            "error": "models/manifest.yaml is missing",
            "status": inference.model_source_status(),
        })),
        Ok(ModelReloadOutcome::Error {
            msg,
            last_attempted_path,
        }) => HttpResponse::UnprocessableEntity().json(serde_json::json!({
            "enabled": false,
            "label": "error",
            "error": msg,
            "last_attempted_path": last_attempted_path,
            "status": inference.model_source_status(),
        })),
        Err(err) => internal_error(err),
    }
}
