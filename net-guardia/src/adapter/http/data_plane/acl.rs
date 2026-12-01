use std::net::{SocketAddrV4, SocketAddrV6};

use actix_web::{HttpResponse, Responder, Scope, web};
use serde::Deserialize;

use crate::adapter::http::helpers::{bad_request, conflict, internal_error, ok_or_error};
use crate::core::data_plane::acl_service::AclService;
use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::list_type::ListType;
use crate::interface::error::Error;

#[derive(Deserialize)]
struct CountryCodesRequest {
    country_codes: Vec<String>,
}

pub fn initialize() -> Scope {
    web::scope("/acl")
        .route("/ipv4/{direction}/{list_type}", web::get().to(get_ipv4_list))
        .route("/ipv6/{direction}/{list_type}", web::get().to(get_ipv6_list))
        .route("/ipv4/{direction}/{list_type}", web::put().to(add_ipv4_list))
        .route("/ipv6/{direction}/{list_type}", web::put().to(add_ipv6_list))
        .route("/ipv4/{direction}/{list_type}", web::delete().to(remove_ipv4_list))
        .route("/ipv6/{direction}/{list_type}", web::delete().to(remove_ipv6_list))
        .route("/geo/blocked", web::get().to(get_geo_blocked))
        .route("/geo/block", web::put().to(block_geo_countries))
        .route("/geo/unblock", web::delete().to(unblock_geo_countries))
}

async fn get_ipv4_list(path: web::Path<(FlowDirection, ListType)>, acl: web::Data<AclService>) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    let list = acl.access_control().get_ipv4_list(direction, list_type);
    HttpResponse::Ok().json(list)
}

async fn get_ipv6_list(path: web::Path<(FlowDirection, ListType)>, acl: web::Data<AclService>) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    let list = acl.access_control().get_ipv6_list(direction, list_type);
    HttpResponse::Ok().json(list)
}

async fn add_ipv4_list(
    address: web::Json<SocketAddrV4>,
    path: web::Path<(FlowDirection, ListType)>,
    acl: web::Data<AclService>,
) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    ok_or_error(acl.add_ipv4(direction, list_type, address.into_inner()).await)
}

async fn add_ipv6_list(
    address: web::Json<SocketAddrV6>,
    path: web::Path<(FlowDirection, ListType)>,
    acl: web::Data<AclService>,
) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    ok_or_error(acl.add_ipv6(direction, list_type, address.into_inner()).await)
}

async fn remove_ipv4_list(
    address: web::Json<SocketAddrV4>,
    path: web::Path<(FlowDirection, ListType)>,
    acl: web::Data<AclService>,
) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    ok_or_error(acl.remove_ipv4(direction, list_type, address.into_inner()).await)
}

async fn remove_ipv6_list(
    address: web::Json<SocketAddrV6>,
    path: web::Path<(FlowDirection, ListType)>,
    acl: web::Data<AclService>,
) -> impl Responder {
    let (direction, list_type) = path.into_inner();
    ok_or_error(acl.remove_ipv6(direction, list_type, address.into_inner()).await)
}

async fn get_geo_blocked(acl: web::Data<AclService>) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({"blocked_countries": acl.get_blocked_countries()}))
}

async fn block_geo_countries(body: web::Json<CountryCodesRequest>, acl: web::Data<AclService>) -> impl Responder {
    let codes = body.into_inner().country_codes;
    match acl.block_geo_countries(&codes).await {
        Ok(total_prefixes) => HttpResponse::Ok().json(serde_json::json!({
            "blocked_countries": acl.get_blocked_countries(),
            "total_prefixes": total_prefixes,
        })),
        Err(e) => geo_block_error(e),
    }
}

async fn unblock_geo_countries(body: web::Json<CountryCodesRequest>, acl: web::Data<AclService>) -> impl Responder {
    let codes = body.into_inner().country_codes;
    match acl.unblock_geo_countries(&codes).await {
        Ok(total_prefixes) => HttpResponse::Ok().json(serde_json::json!({
            "blocked_countries": acl.get_blocked_countries(),
            "total_prefixes": total_prefixes,
        })),
        Err(e) => geo_block_error(e),
    }
}

fn geo_block_error(error: Error) -> HttpResponse {
    match &error {
        Error::Ebpf(EbpfError::InvalidCountryCode { .. }) => bad_request(error),
        Error::Ebpf(EbpfError::GeoCapacityExceeded { .. }) => conflict(error),
        _ => internal_error(error),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;

    use super::*;

    #[test]
    fn geo_block_validation_errors_are_bad_requests() {
        let response = geo_block_error(
            EbpfError::InvalidCountryCode {
                code: "USA".to_string(),
            }
            .into(),
        );

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
