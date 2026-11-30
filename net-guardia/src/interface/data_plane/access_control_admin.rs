use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use net_guardia_abi::model::ip_address::Port;

use crate::domain::data_plane::acl_policy::{AclEntry, AclKey};
use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::list_type::ListType;
use crate::interface::error::Error;

pub trait AccessControlAdminPort: Send + Sync {
    fn get_ipv4_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv4Addr, Vec<Port>>;

    fn get_ipv6_list(&self, direction: FlowDirection, list_type: ListType) -> HashMap<Ipv6Addr, Vec<Port>>;

    /// Replaces the map entry for `key` with `entry`, or deletes it when `entry` is `None`.
    fn write_entry(&self, key: &AclKey, entry: Option<&AclEntry>) -> Result<(), Error>;
}
