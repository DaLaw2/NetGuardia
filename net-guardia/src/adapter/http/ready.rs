use std::sync::atomic::Ordering::SeqCst;

use actix_web::{HttpResponse, web};

use crate::interface::system::http_runtime::ReadinessQuery;
use crate::interface::system::http_runtime::ReadyFlag;

pub async fn health_ready(ready: web::Data<ReadyFlag>, state: web::Data<dyn ReadinessQuery>) -> HttpResponse {
    HttpResponse::Ok().json(state.snapshot(ready.0.load(SeqCst)))
}
