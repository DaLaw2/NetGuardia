use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya::maps::{HashMap as AyaHashMap, MapData};
use aya::{Ebpf, Pod};
use net_guardia_abi::model::ip_address::{IPv4, IPv6, Port};
use net_guardia_abi::model::port_rule::PortRule;
use parking_lot::RwLock;

use crate::domain::data_plane::acl_policy::{AclEntry, AclKey};
use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_address::NativeConvert;
use crate::domain::data_plane::list_type::ListType;
use crate::interface::data_plane::access_control_admin::AccessControlAdminPort;
use crate::interface::error::Error;

pub struct AccessControl {
    ipv4_src_whitelist: RwLock<MapWrapper<IPv4>>,
    ipv4_src_blacklist: RwLock<MapWrapper<IPv4>>,
    ipv4_dst_whitelist: RwLock<MapWrapper<IPv4>>,
    ipv4_dst_blacklist: RwLock<MapWrapper<IPv4>>,
    ipv6_src_whitelist: RwLock<MapWrapper<IPv6>>,
    ipv6_src_blacklist: RwLock<MapWrapper<IPv6>>,
    ipv6_dst_whitelist: RwLock<MapWrapper<IPv6>>,
    ipv6_dst_blacklist: RwLock<MapWrapper<IPv6>>,
}

impl AccessControl {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self, Error> {
        let access_control = Self {
            ipv4_src_whitelist: RwLock::new(MapWrapper::new(ebpf, "IPV4_SRC_WHITELIST")?),
            ipv4_src_blacklist: RwLock::new(MapWrapper::new(ebpf, "IPV4_SRC_BLACKLIST")?),
            ipv4_dst_whitelist: RwLock::new(MapWrapper::new(ebpf, "IPV4_DST_WHITELIST")?),
            ipv4_dst_blacklist: RwLock::new(MapWrapper::new(ebpf, "IPV4_DST_BLACKLIST")?),
            ipv6_src_whitelist: RwLock::new(MapWrapper::new(ebpf, "IPV6_SRC_WHITELIST")?),
            ipv6_src_blacklist: RwLock::new(MapWrapper::new(ebpf, "IPV6_SRC_BLACKLIST")?),
            ipv6_dst_whitelist: RwLock::new(MapWrapper::new(ebpf, "IPV6_DST_WHITELIST")?),
            ipv6_dst_blacklist: RwLock::new(MapWrapper::new(ebpf, "IPV6_DST_BLACKLIST")?),
        };
        Ok(access_control)
    }

    pub fn unavailable() -> Self {
        Self {
            ipv4_src_whitelist: RwLock::new(MapWrapper::unavailable()),
            ipv4_src_blacklist: RwLock::new(MapWrapper::unavailable()),
            ipv4_dst_whitelist: RwLock::new(MapWrapper::unavailable()),
            ipv4_dst_blacklist: RwLock::new(MapWrapper::unavailable()),
            ipv6_src_whitelist: RwLock::new(MapWrapper::unavailable()),
            ipv6_src_blacklist: RwLock::new(MapWrapper::unavailable()),
            ipv6_dst_whitelist: RwLock::new(MapWrapper::unavailable()),
            ipv6_dst_blacklist: RwLock::new(MapWrapper::unavailable()),
        }
    }

    pub fn get_ipv4_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv4Addr, Vec<Port>> {
        let map_wrapper = match (direction, list_type) {
            (FlowDirection::Source, ListType::White) => self.ipv4_src_whitelist.read(),
            (FlowDirection::Source, ListType::Black) => self.ipv4_src_blacklist.read(),
            (FlowDirection::Destination, ListType::White) => self.ipv4_dst_whitelist.read(),
            (FlowDirection::Destination, ListType::Black) => self.ipv4_dst_blacklist.read(),
        };
        map_wrapper.get_list()
    }

    pub fn get_ipv6_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv6Addr, Vec<Port>> {
        let map_wrapper = match (direction, list_type) {
            (FlowDirection::Source, ListType::White) => self.ipv6_src_whitelist.read(),
            (FlowDirection::Source, ListType::Black) => self.ipv6_src_blacklist.read(),
            (FlowDirection::Destination, ListType::White) => self.ipv6_dst_whitelist.read(),
            (FlowDirection::Destination, ListType::Black) => self.ipv6_dst_blacklist.read(),
        };
        map_wrapper.get_list()
    }

    pub fn write_entry(&self, key: &AclKey, entry: Option<&AclEntry>) -> Result<(), Error> {
        let rule = entry.map(port_rule_for).transpose()?;
        match key.ip {
            IpAddr::V4(ip) => {
                let mut map_wrapper = match (key.direction, key.list_type) {
                    (FlowDirection::Source, ListType::White) => self.ipv4_src_whitelist.write(),
                    (FlowDirection::Source, ListType::Black) => self.ipv4_src_blacklist.write(),
                    (FlowDirection::Destination, ListType::White) => self.ipv4_dst_whitelist.write(),
                    (FlowDirection::Destination, ListType::Black) => self.ipv4_dst_blacklist.write(),
                };
                map_wrapper.write(ip.to_bits().to_be(), rule)
            }
            IpAddr::V6(ip) => {
                let mut map_wrapper = match (key.direction, key.list_type) {
                    (FlowDirection::Source, ListType::White) => self.ipv6_src_whitelist.write(),
                    (FlowDirection::Source, ListType::Black) => self.ipv6_src_blacklist.write(),
                    (FlowDirection::Destination, ListType::White) => self.ipv6_dst_whitelist.write(),
                    (FlowDirection::Destination, ListType::Black) => self.ipv6_dst_blacklist.write(),
                };
                map_wrapper.write(ip.to_bits().to_be(), rule)
            }
        }
    }
}

impl AccessControlAdminPort for AccessControl {
    fn get_ipv4_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv4Addr, Vec<Port>> {
        self.get_ipv4_list(direction, list_type)
    }

    fn get_ipv6_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv6Addr, Vec<Port>> {
        self.get_ipv6_list(direction, list_type)
    }

    fn write_entry(&self, key: &AclKey, entry: Option<&AclEntry>) -> Result<(), Error> {
        self.write_entry(key, entry)
    }
}

struct MapWrapper<T> {
    map: Option<AyaHashMap<MapData, T, PortRule>>,
}

impl<T: NativeConvert + Pod> MapWrapper<T> {
    fn new(ebpf: &mut Ebpf, map_name: &str) -> Result<Self, Error> {
        let map = ebpf.take_map(map_name).ok_or(EbpfError::MapNotFound)?;
        let map = AyaHashMap::try_from(map).map_err(EbpfError::MapOperationError)?;
        Ok(Self { map: Some(map) })
    }

    fn unavailable() -> Self {
        Self { map: None }
    }

    fn get_list(&self) -> HashMap<T::Native, Vec<Port>> {
        let Some(map) = self.map.as_ref() else {
            return HashMap::new();
        };
        map.iter()
            .filter_map(Result::ok)
            .map(|(key, rule)| (key.into_native(), rule.to_port_vec()))
            .collect()
    }

    fn write(&mut self, ip: T, rule: Option<PortRule>) -> Result<(), Error> {
        let Some(map) = self.map.as_mut() else {
            return Err(EbpfError::NotLoaded.into());
        };
        match rule {
            Some(rule) => map.insert(&ip, &rule, 0).map_err(EbpfError::MapOperationError)?,
            None => {
                if map.get(&ip, 0).is_ok() {
                    map.remove(&ip).map_err(EbpfError::MapOperationError)?;
                }
            }
        }
        Ok(())
    }
}

fn port_rule_for(entry: &AclEntry) -> Result<PortRule, Error> {
    match entry {
        AclEntry::MatchAll => Ok(PortRule::new_match_all()),
        AclEntry::Ports(ports) => {
            let mut rule = PortRule::new_empty();
            for port in ports {
                if !rule.add_port(*port) {
                    Err(EbpfError::RuleReachLimit)?;
                }
            }
            Ok(rule)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_all_entry_becomes_match_all_rule() {
        let rule = port_rule_for(&AclEntry::MatchAll).expect("match-all rule");

        assert!(rule.is_match_all());
    }

    #[test]
    fn port_entry_becomes_port_rule() {
        let rule = port_rule_for(&AclEntry::Ports(vec![22, 443])).expect("port rule");

        assert!(!rule.is_match_all());
        assert_eq!(rule.to_port_vec(), vec![22, 443]);
    }
}
