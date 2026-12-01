use std::collections::HashMap;
use std::net::SocketAddr;

use net_guardia_abi::model::http_method::HttpMethod;

use crate::domain::data_plane::ip_version::IpVersion;
use crate::interface::error::Error;

pub trait HttpFilterPort: Send + Sync {
    fn get_http_service(&self, version: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>>;
    fn add_http_service(&self, version: IpVersion, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error>;
    fn remove_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error>;
}
