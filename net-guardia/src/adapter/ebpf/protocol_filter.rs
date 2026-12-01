use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use aya::maps::{HashMap as AyaHashMap, MapData};
use aya::{Ebpf, Pod};
use net_guardia_abi::model::http_method::{HttpMethod, HttpMethodBitmap};
use net_guardia_abi::model::ip_address::{AddrPortV4, AddrPortV6};
use parking_lot::RwLock;

use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_address::NativeConvert;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::interface::data_plane::protocol_filter::HttpFilterPort;
use crate::interface::error::Error;

pub struct ProtocolFilter {
    ipv4_http_service: RwLock<HttpServiceWrapper<AddrPortV4>>,
    ipv6_http_service: RwLock<HttpServiceWrapper<AddrPortV6>>,
}

impl ProtocolFilter {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self, Error> {
        let service = Self {
            ipv4_http_service: RwLock::new(HttpServiceWrapper::new(ebpf, "IPV4_HTTP_SERVICE")?),
            ipv6_http_service: RwLock::new(HttpServiceWrapper::new(ebpf, "IPV6_HTTP_SERVICE")?),
        };
        Ok(service)
    }

    pub fn unavailable() -> Self {
        Self {
            ipv4_http_service: RwLock::new(HttpServiceWrapper::unavailable()),
            ipv6_http_service: RwLock::new(HttpServiceWrapper::unavailable()),
        }
    }
}

fn require_v4_socket(addr: SocketAddr) -> Result<SocketAddrV4, Error> {
    match addr {
        SocketAddr::V4(a) => Ok(a),
        SocketAddr::V6(_) => Err(EbpfError::IpVersionMismatch("IPv4".to_string()))?,
    }
}

fn require_v6_socket(addr: SocketAddr) -> Result<SocketAddrV6, Error> {
    match addr {
        SocketAddr::V6(a) => Ok(a),
        SocketAddr::V4(_) => Err(EbpfError::IpVersionMismatch("IPv6".to_string()))?,
    }
}

impl HttpFilterPort for ProtocolFilter {
    fn get_http_service(&self, version: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>> {
        match version {
            IpVersion::V4 => self
                .ipv4_http_service
                .read()
                .get_http_method()
                .into_iter()
                .map(|(k, v)| (SocketAddr::V4(k), v))
                .collect(),
            IpVersion::V6 => self
                .ipv6_http_service
                .read()
                .get_http_method()
                .into_iter()
                .map(|(k, v)| (SocketAddr::V6(k), v))
                .collect(),
        }
    }

    fn add_http_service(&self, version: IpVersion, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error> {
        match version {
            IpVersion::V4 => self
                .ipv4_http_service
                .write()
                .add_http_service(require_v4_socket(address)?, methods),
            IpVersion::V6 => self
                .ipv6_http_service
                .write()
                .add_http_service(require_v6_socket(address)?, methods),
        }
    }

    fn remove_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error> {
        match version {
            IpVersion::V4 => self
                .ipv4_http_service
                .write()
                .remove_http_service(require_v4_socket(address)?, methods),
            IpVersion::V6 => self
                .ipv6_http_service
                .write()
                .remove_http_service(require_v6_socket(address)?, methods),
        }
    }
}

struct HttpServiceWrapper<T> {
    map: Option<AyaHashMap<MapData, T, HttpMethodBitmap>>,
}

impl<T: NativeConvert + Pod> HttpServiceWrapper<T> {
    fn new(ebpf: &mut Ebpf, map_name: &str) -> Result<Self, Error> {
        let map = ebpf.take_map(map_name).ok_or(EbpfError::MapNotFound)?;
        let map = AyaHashMap::try_from(map).map_err(EbpfError::MapOperationError)?;
        Ok(Self { map: Some(map) })
    }

    fn unavailable() -> Self {
        Self { map: None }
    }

    fn get_http_method(&self) -> HashMap<T::Native, Vec<HttpMethod>> {
        let Some(map) = self.map.as_ref() else {
            return HashMap::new();
        };
        map.iter()
            .filter_map(Result::ok)
            .map(|(key, value)| {
                let address = key.into_native();
                (address, HttpMethod::convert_from_bitmap(value))
            })
            .collect()
    }

    fn add_http_service(&mut self, address: T::Native, http_method: Vec<HttpMethod>) -> Result<(), Error> {
        let map = self.map.as_mut().ok_or(EbpfError::NotLoaded)?;
        let address = T::from_native(address);
        let ebpf_method = HttpMethod::convert_to_bitmap(http_method);
        map.insert(&address, &ebpf_method, 0)
            .map_err(EbpfError::MapOperationError)?;
        Ok(())
    }

    fn remove_http_service(&mut self, address: T::Native, removed_http_method: Vec<HttpMethod>) -> Result<(), Error> {
        let map = self.map.as_mut().ok_or(EbpfError::NotLoaded)?;
        let address = T::from_native(address);
        if let Ok(current_http_method) = map.get(&address, 0) {
            let mut http_method = HttpMethod::convert_from_bitmap(current_http_method);
            http_method.retain(|method| !removed_http_method.contains(method));
            if http_method.is_empty() {
                map.remove(&address).map_err(EbpfError::MapOperationError)?;
            } else {
                let new_http_method = HttpMethod::convert_to_bitmap(http_method);
                map.insert(&address, &new_http_method, 0)
                    .map_err(EbpfError::MapOperationError)?;
            }
            Ok(())
        } else {
            Err(EbpfError::IpDoesNotExist)?
        }
    }
}
