use std::net::{IpAddr, SocketAddr};

use net_guardia_abi::model::http_method::HttpMethod;

use crate::domain::data_plane::ip_version::IpVersion;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SshIpList {
    WhiteList,
    BlackList,
}

impl SshIpList {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WhiteList => "white_list",
            Self::BlackList => "black_list",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "white_list" => Some(Self::WhiteList),
            "black_list" => Some(Self::BlackList),
            _ => None,
        }
    }
}

/// Persisted protocol-filter rules, replayed into the eBPF maps on startup.
#[derive(Debug, Default)]
pub struct ProtocolFilterSnapshot {
    pub http_services: Vec<(SocketAddr, Vec<HttpMethod>)>,
    pub ssh_services: Vec<SocketAddr>,
    pub ssh_ips: Vec<(SshIpList, IpAddr)>,
    pub ssh_white_list_enabled: bool,
}

pub const fn socket_ip_version(address: SocketAddr) -> IpVersion {
    match address {
        SocketAddr::V4(_) => IpVersion::V4,
        SocketAddr::V6(_) => IpVersion::V6,
    }
}

pub const fn ip_version(ip: IpAddr) -> IpVersion {
    match ip {
        IpAddr::V4(_) => IpVersion::V4,
        IpAddr::V6(_) => IpVersion::V6,
    }
}
