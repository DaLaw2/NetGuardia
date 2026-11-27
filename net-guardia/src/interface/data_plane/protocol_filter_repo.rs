use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use net_guardia_abi::model::http_method::HttpMethod;

use crate::domain::data_plane::protocol_filter::{ProtocolFilterSnapshot, SshIpList};
use crate::interface::error::Error;

#[async_trait]
pub trait ProtocolFilterRepo: Send + Sync {
    async fn load_protocol_filters(&self) -> Result<ProtocolFilterSnapshot, Error>;
    async fn save_http_service(&self, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error>;
    async fn delete_http_service(&self, address: SocketAddr) -> Result<(), Error>;
    async fn insert_ssh_service(&self, address: SocketAddr) -> Result<(), Error>;
    async fn delete_ssh_service(&self, address: SocketAddr) -> Result<(), Error>;
    async fn insert_ssh_ip(&self, list: SshIpList, ip: IpAddr) -> Result<(), Error>;
    async fn delete_ssh_ip(&self, list: SshIpList, ip: IpAddr) -> Result<(), Error>;
    async fn set_ssh_white_list_enabled(&self, enabled: bool) -> Result<(), Error>;
}
