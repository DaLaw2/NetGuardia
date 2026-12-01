pub mod audit;
pub mod auth;
pub mod csrf;
pub mod extractor;
pub mod https_redirect;
pub mod setup_guard;

use actix_web::dev::ServiceRequest;

pub fn routed_path(req: &ServiceRequest) -> String {
    req.match_info().as_str().to_string()
}
