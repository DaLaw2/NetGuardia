use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use actix_web::body::EitherBody;
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header;
use actix_web::http::uri::Authority;
use actix_web::{Error as ActixError, HttpResponse, web};

use crate::interface::system::http_runtime::ForceHttpsFlag;

fn is_valid_authority(host: &str) -> bool {
    !host.contains('@') && host.parse::<Authority>().is_ok()
}

fn is_forwarded_https(proto: &str) -> bool {
    proto
        .split(',')
        .next()
        .is_some_and(|first| first.trim().eq_ignore_ascii_case("https"))
}

pub struct HttpsRedirect;

impl<S, B> Transform<S, ServiceRequest> for HttpsRedirect
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Transform = HttpsRedirectService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(HttpsRedirectService {
            service: Rc::new(service),
        }))
    }
}

pub struct HttpsRedirectService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for HttpsRedirectService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ActixError> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ActixError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);

        Box::pin(async move {
            let force = req
                .app_data::<web::Data<ForceHttpsFlag>>()
                .map(|flag| flag.0.load(Ordering::Relaxed))
                .unwrap_or(false);

            if !force {
                let res = service.call(req).await?.map_into_left_body();
                return Ok(res);
            }

            let path = req.path();
            if path.starts_with("/health/") {
                let res = service.call(req).await?.map_into_left_body();
                return Ok(res);
            }

            let proto = req
                .headers()
                .get("X-Forwarded-Proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("http");

            if is_forwarded_https(proto) {
                let res = service.call(req).await?.map_into_left_body();
                return Ok(res);
            }

            let host = req.connection_info().host().to_string();
            let uri = req.uri().clone();

            if !is_valid_authority(&host) {
                let resp = HttpResponse::BadRequest().finish();
                return Ok(req.into_response(resp).map_into_right_body());
            }

            let redirect_url = format!("https://{}{}", host, uri);
            let resp = HttpResponse::MovedPermanently()
                .insert_header((header::LOCATION, redirect_url))
                .finish();
            Ok(req.into_response(resp).map_into_right_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_accepts_any_host_authority_and_rejects_malformed() {
        assert!(is_valid_authority("netguardia.example.edu"));
        assert!(is_valid_authority("192.168.1.10:8443"));
        assert!(is_valid_authority("[::1]:8443"));
        assert!(!is_valid_authority(""));
        assert!(!is_valid_authority("bad host"));
        assert!(!is_valid_authority("user@evil.com"));
    }

    #[test]
    fn forwarded_proto_accepts_proxy_chain_first_hop() {
        assert!(is_forwarded_https("https"));
        assert!(is_forwarded_https("HTTPS"));
        assert!(is_forwarded_https(" https, http"));
        assert!(!is_forwarded_https("http, https"));
        assert!(!is_forwarded_https(""));
    }
}
