use std::net::SocketAddr;

use actix_web::{HttpResponse, Responder, Scope, web};
use net_guardia_abi::model::http_method::HttpMethod;
use serde::Deserialize;

use crate::adapter::http::helpers::{bad_request, internal_error};
use crate::core::data_plane::dns_filter_service::DnsFilterService;
use crate::core::data_plane::http_filter_service::HttpFilterService;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::interface::error::Error;

pub fn initialize() -> Scope {
    web::scope("/filter").service(http_scope()).service(dns_scope())
}

#[derive(Deserialize)]
struct DnsDomainsRequest {
    domains: Vec<String>,
}

fn parse_ip_version(path: &str) -> Option<IpVersion> {
    match path {
        "ipv4" => Some(IpVersion::V4),
        "ipv6" => Some(IpVersion::V6),
        _ => None,
    }
}

fn dns_scope() -> Scope {
    web::scope("/dns").service(
        web::scope("/blacklist")
            .route("", web::get().to(get_dns_blacklist))
            .route("", web::put().to(add_dns_blacklist))
            .route("", web::delete().to(remove_dns_blacklist)),
    )
}

async fn get_dns_blacklist(service: web::Data<DnsFilterService>) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({"domains": service.list_domains()}))
}

async fn add_dns_blacklist(
    payload: web::Json<DnsDomainsRequest>,
    service: web::Data<DnsFilterService>,
) -> impl Responder {
    let domains = payload.into_inner().domains;
    match service.add_domains(&domains).await {
        Ok(count) => HttpResponse::Ok().json(serde_json::json!({"added": count})),
        Err(e) => dns_filter_error(e),
    }
}

async fn remove_dns_blacklist(
    payload: web::Json<DnsDomainsRequest>,
    service: web::Data<DnsFilterService>,
) -> impl Responder {
    let domains = payload.into_inner().domains;
    match service.remove_domains(&domains).await {
        Ok(count) => HttpResponse::Ok().json(serde_json::json!({"removed": count})),
        Err(e) => dns_filter_error(e),
    }
}

fn dns_filter_error(error: Error) -> HttpResponse {
    match &error {
        Error::Ebpf(
            EbpfError::InvalidDnsDomain { .. }
            | EbpfError::DnsLabelOutOfRange { .. }
            | EbpfError::DnsDomainTooLong { .. },
        ) => bad_request(error),
        _ => internal_error(error),
    }
}

fn protocol_filter_result(result: Result<(), Error>) -> HttpResponse {
    match result {
        Ok(()) => HttpResponse::Ok().finish(),
        Err(error) => protocol_filter_error(error),
    }
}

fn protocol_filter_error(error: Error) -> HttpResponse {
    match &error {
        Error::Ebpf(EbpfError::IpVersionMismatch { .. }) => bad_request(error),
        _ => internal_error(error),
    }
}

fn http_scope() -> Scope {
    web::scope("/http")
        .route("/{version}", web::get().to(get_http_service))
        .route("/{version}", web::put().to(add_http_service))
        .route("/{version}", web::delete().to(remove_http_service))
}

async fn get_http_service(path: web::Path<String>, service: web::Data<HttpFilterService>) -> impl Responder {
    let Some(version) = parse_ip_version(&path) else {
        return bad_request("invalid IP version");
    };
    HttpResponse::Ok().json(service.get_http_service(version))
}

async fn add_http_service(
    path: web::Path<String>,
    payload: web::Json<(SocketAddr, Vec<HttpMethod>)>,
    service: web::Data<HttpFilterService>,
) -> impl Responder {
    let Some(version) = parse_ip_version(&path) else {
        return bad_request("invalid IP version");
    };
    let (addr, methods) = payload.into_inner();
    protocol_filter_result(service.add_http_service(version, addr, methods).await)
}

async fn remove_http_service(
    path: web::Path<String>,
    payload: web::Json<(SocketAddr, Vec<HttpMethod>)>,
    service: web::Data<HttpFilterService>,
) -> impl Responder {
    let Some(version) = parse_ip_version(&path) else {
        return bad_request("invalid IP version");
    };
    let (addr, methods) = payload.into_inner();
    protocol_filter_result(service.remove_http_service(version, addr, methods).await)
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;

    use super::*;

    #[test]
    fn dns_filter_validation_errors_are_bad_requests() {
        let response = dns_filter_error(
            EbpfError::InvalidDnsDomain {
                message: "bad".to_string(),
            }
            .into(),
        );

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn protocol_filter_ip_version_mismatch_is_bad_request() {
        let response = protocol_filter_error(
            EbpfError::IpVersionMismatch {
                expected: "IPv4".to_string(),
            }
            .into(),
        );

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
