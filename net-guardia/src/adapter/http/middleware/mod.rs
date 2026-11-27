pub mod audit;
pub mod auth;
pub mod csrf;
pub mod extractor;
pub mod https_redirect;
pub mod setup_guard;

use actix_web::dev::ServiceRequest;

/// The path the router dispatches on. actix decodes percent-escapes (all but `%2F`, `%25` and
/// `%2B`) before routing, so `/api/%61cl` reaches the `/api/acl` handlers; path-based policy
/// must match the same decoded form or an encoded path slips past its prefix checks.
pub fn routed_path(req: &ServiceRequest) -> String {
    req.match_info().as_str().to_string()
}
