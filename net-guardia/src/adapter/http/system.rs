use actix_web::{HttpResponse, Responder, Scope, web};
use serde::Deserialize;

use crate::adapter::http::helpers::{bad_request, conflict, forbidden, internal_error};
use crate::adapter::http::middleware::extractor::AuthClaims;
use crate::core::common::config_service::ConfigService;
use crate::core::common::enforce_mode_handler::EnforceModeHandler;
use crate::domain::common::config::constants::PERMISSION_SYSTEM_ADMIN;
use crate::domain::common::config::system::EnforceMode;
use crate::interface::system::system_control::{BootTimeQuery, LogLevelControl, SystemCommandPort, XdpModeQuery};

#[derive(Deserialize)]
struct EnforceModeRequest {
    mode: String,
}

pub fn initialize() -> Scope {
    web::scope("/system")
        .route("/boot-time", web::get().to(get_boot_time))
        .route("/enforce-mode", web::get().to(get_enforce_mode))
        .route("/enforce-mode", web::put().to(set_enforce_mode))
        .route("/xdp-mode", web::get().to(get_xdp_mode))
        .route("/config", web::get().to(get_config))
        .route("/config", web::put().to(update_config))
        .route("/config/pending-restart", web::get().to(get_pending_restart))
        .route("/log-level", web::get().to(get_log_level))
        .route("/log-level", web::put().to(set_log_level))
        .route("/shutdown", web::post().to(shutdown))
        .route("/restart", web::post().to(restart))
}

async fn get_boot_time(boot_time: web::Data<dyn BootTimeQuery>) -> impl Responder {
    HttpResponse::Ok().json(boot_time.boot_time_ns())
}

async fn get_enforce_mode(handler: web::Data<EnforceModeHandler>) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({"mode": handler.get_mode().to_string()}))
}

async fn set_enforce_mode(
    body: web::Json<EnforceModeRequest>,
    handler: web::Data<EnforceModeHandler>,
) -> impl Responder {
    let Ok(mode) = body.mode.parse::<EnforceMode>() else {
        return bad_request("Mode must be 'monitor', 'ml_only', or 'enforce'");
    };

    match handler.change_mode(mode).await {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({"mode": mode.to_string()})),
        Err(e) => internal_error(e),
    }
}

async fn get_xdp_mode(runtime_state: web::Data<dyn XdpModeQuery>) -> impl Responder {
    let xdp = runtime_state.get_xdp_modes();

    HttpResponse::Ok().json(serde_json::json!({
        "ingress_mode": xdp.ingress_mode,
        "egress_mode": xdp.egress_mode,
    }))
}

async fn get_config(svc: web::Data<ConfigService>) -> impl Responder {
    HttpResponse::Ok().json(svc.get_config().await)
}

async fn get_pending_restart(svc: web::Data<ConfigService>) -> impl Responder {
    let keys = svc.pending_restart_keys();
    HttpResponse::Ok().json(serde_json::json!({
        "restart_pending": !keys.is_empty(),
        "keys": keys,
    }))
}

async fn get_log_level(logging: web::Data<dyn LogLevelControl>) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "level": logging.current_level(),
    }))
}

#[derive(Deserialize)]
struct LogLevelRequest {
    level: String,
}

async fn set_log_level(body: web::Json<LogLevelRequest>, logging: web::Data<dyn LogLevelControl>) -> impl Responder {
    match logging.set_level(&body.level) {
        Ok(new_level) => HttpResponse::Ok().json(serde_json::json!({
            "level": new_level,
            "message": "Log level updated",
        })),
        Err(e) => bad_request(e),
    }
}

const HTTP_RELOAD_KEYS: &[&str] = &["http_port", "cors_allowed_origins", "force_https"];

fn updated_keys_need_http_restart(updated: &[String]) -> bool {
    updated.iter().any(|key| HTTP_RELOAD_KEYS.contains(&key.as_str()))
}

async fn update_config(
    auth: AuthClaims,
    body: web::Json<serde_json::Value>,
    svc: web::Data<ConfigService>,
    handle: web::Data<dyn SystemCommandPort>,
) -> impl Responder {
    match svc.update_config(&body, &auth.username).await {
        Ok(update) => {
            if updated_keys_need_http_restart(&update.restart_required) {
                let triggered = handle.trigger_restart();
                HttpResponse::Ok().json(serde_json::json!({
                    "updated": update.updated,
                    "restart_required": update.restart_required,
                    "message": if triggered {
                        "Settings updated. Server restarting to apply HTTP config changes."
                    } else {
                        "Settings updated. Restart already in progress."
                    },
                    "restarting": triggered,
                }))
            } else {
                let message = if update.updated.is_empty() {
                    "No changes"
                } else if update.restart_required.is_empty() {
                    "Settings updated"
                } else {
                    "Settings saved. Restart required to apply some changes."
                };
                HttpResponse::Ok().json(serde_json::json!({
                    "updated": update.updated,
                    "restart_required": update.restart_required,
                    "message": message,
                }))
            }
        }
        Err(e) => bad_request(e),
    }
}

async fn shutdown(auth: AuthClaims, handle: web::Data<dyn SystemCommandPort>) -> impl Responder {
    if !auth.permissions.iter().any(|p| p == PERMISSION_SYSTEM_ADMIN) {
        return forbidden("Requires system:admin permission");
    }
    if handle.trigger_shutdown() {
        HttpResponse::Ok().json(serde_json::json!({"message": "Shutdown initiated"}))
    } else {
        conflict("Shutdown already in progress")
    }
}

async fn restart(auth: AuthClaims, handle: web::Data<dyn SystemCommandPort>) -> impl Responder {
    if !auth.permissions.iter().any(|p| p == PERMISSION_SYSTEM_ADMIN) {
        return forbidden("Requires system:admin permission");
    }
    if handle.trigger_restart() {
        HttpResponse::Ok().json(serde_json::json!({"message": "Restart initiated"}))
    } else {
        conflict("Shutdown already in progress")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use actix_web::dev::Service;
    use actix_web::test as actix_test;
    use actix_web::{App, HttpMessage};
    use arc_swap::ArcSwap;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::adapter::sealed_config_store::SealedConfigStore;
    use crate::adapter::secret_store::SecretStore;
    use crate::core::common::config_loader::load_app_config;
    use crate::domain::common::event::AuditEvent;
    use crate::domain::identity::auth::Claims;
    use crate::domain::notification::credentials::SMTP_PASSWORD_SECRET;
    use crate::interface::system::config_repo::{ConfigRepo, SettingsChange, SettingsStore};
    use crate::interface::system::secret_store::SecretStorePort;

    #[derive(Default)]
    struct RecordingCommands {
        restarted: AtomicBool,
    }

    impl SystemCommandPort for RecordingCommands {
        fn trigger_shutdown(&self) -> bool {
            true
        }

        fn trigger_restart(&self) -> bool {
            self.restarted.store(true, Ordering::SeqCst);
            true
        }
    }

    /// Builds the PUT body the settings UI would send if every value it received from GET were
    /// submitted unchanged: one object per section, every value as a string.
    fn ui_body_from_get(config: &serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::Map::new();
        for (section, entries) in config.as_object().expect("config object") {
            let mut section_body = serde_json::Map::new();
            for (key, value) in entries.as_object().expect("section object") {
                let text = match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                section_body.insert(key.clone(), serde_json::Value::String(text));
            }
            body.insert(section.clone(), section_body.into());
        }
        body.into()
    }

    #[actix_web::test]
    async fn echoing_the_full_get_response_back_changes_nothing() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let sealer = Arc::new(SecretStore::new(db.clone()));
        let store = Arc::new(SealedConfigStore::new(db.clone(), sealer.clone()));
        store
            .save_settings(SettingsChange {
                values: Vec::new(),
                secrets: vec![(SMTP_PASSWORD_SECRET.to_string(), "stored-password".to_string())],
                audit: AuditEvent {
                    actor: "seed".to_string(),
                    action: "seed".to_string(),
                    detail: "{}".to_string(),
                },
            })
            .await
            .expect("seed secret");
        let app_config = Arc::new(ArcSwap::from_pointee(
            load_app_config(db.as_ref()).await.expect("initial config"),
        ));
        let service = Arc::new(ConfigService::new(
            db.clone() as Arc<dyn ConfigRepo>,
            store,
            app_config.clone(),
        ));
        let commands = Arc::new(RecordingCommands::default());
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::from(service))
                .app_data(web::Data::from(commands.clone() as Arc<dyn SystemCommandPort>))
                .wrap_fn(|req, srv| {
                    req.extensions_mut().insert(Claims {
                        sub: 1,
                        username: "admin".to_string(),
                        role: "admin".to_string(),
                        permissions: Vec::new(),
                    });
                    srv.call(req)
                })
                .service(initialize()),
        )
        .await;
        let before = app_config.load().setting_values();

        let get = actix_test::TestRequest::get().uri("/system/config").to_request();
        let config: serde_json::Value = actix_test::call_and_read_body_json(&app, get).await;
        let mut body = ui_body_from_get(&config);
        body["smtp"]["smtp_password"] = serde_json::Value::String(String::new());

        let put = actix_test::TestRequest::put()
            .uri("/system/config")
            .set_json(&body)
            .to_request();
        let response = actix_test::call_service(&app, put).await;
        let status = response.status();
        let response: serde_json::Value = actix_test::read_body_json(response).await;

        assert_eq!(status, 200, "{response}");
        assert_eq!(response["restart_required"], serde_json::json!([]));
        assert!(!commands.restarted.load(Ordering::SeqCst));
        assert_eq!(app_config.load().setting_values(), before);
        let get = actix_test::TestRequest::get().uri("/system/config").to_request();
        let after: serde_json::Value = actix_test::call_and_read_body_json(&app, get).await;
        assert_eq!(after, config);
        assert_eq!(
            sealer
                .get_secret(SMTP_PASSWORD_SECRET)
                .await
                .expect("secret")
                .as_deref(),
            Some("stored-password")
        );
        assert!(config["smtp"].get("smtp_password").is_none());
    }

    #[test]
    fn session_expiry_update_does_not_require_http_restart() {
        assert!(!updated_keys_need_http_restart(&["session_expiry_hours".to_string()]));
    }

    #[test]
    fn non_http_runtime_update_does_not_require_http_restart() {
        assert!(!updated_keys_need_http_restart(&[
            "smtp_host".to_string(),
            "beaconing_cv_threshold".to_string()
        ]));
    }
}
