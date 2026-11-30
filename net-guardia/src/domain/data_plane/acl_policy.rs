use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;

use net_guardia_abi::define::setting::{MAX_RULES, MAX_RULES_PORT};

use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::list_type::ListType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AclKey {
    pub direction: FlowDirection,
    pub list_type: ListType,
    pub ip: IpAddr,
}

impl AclKey {
    pub fn soar_block(ip: IpAddr) -> Self {
        Self {
            direction: FlowDirection::Source,
            list_type: ListType::Black,
            ip,
        }
    }

    fn map_id(&self) -> (bool, FlowDirection, ListType) {
        (self.ip.is_ipv4(), self.direction, self.list_type)
    }

    fn is_soar_map(&self) -> bool {
        self.direction == FlowDirection::Source && self.list_type == ListType::Black
    }
}

impl fmt::Display for AclKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.direction.as_str(), self.list_type.as_str(), self.ip)
    }
}

/// The value one eBPF ACL map entry must hold, merged from every owner's contribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclEntry {
    MatchAll,
    Ports(Vec<u16>),
}

#[derive(Debug, Default, Clone)]
struct Contributions {
    operator_ports: BTreeSet<u16>,
    soar_blocks: usize,
}

impl Contributions {
    fn effective(&self) -> Option<AclEntry> {
        if self.soar_blocks > 0 || self.operator_ports.contains(&0) {
            return Some(AclEntry::MatchAll);
        }
        if self.operator_ports.is_empty() {
            return None;
        }
        Some(AclEntry::Ports(self.operator_ports.iter().copied().collect()))
    }

    fn is_empty(&self) -> bool {
        self.operator_ports.is_empty() && self.soar_blocks == 0
    }
}

/// Aggregate root for the eBPF ACL maps: every entry records which owners (operator port rules,
/// SOAR blocks) contribute to it, so one owner's change never clobbers or deletes another's.
#[derive(Debug, Default, Clone)]
pub struct AclPolicy {
    entries: HashMap<AclKey, Contributions>,
}

impl AclPolicy {
    pub fn has_operator_rule(&self, key: &AclKey, port: u16) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.operator_ports.contains(&port))
    }

    pub fn add_operator_rule(&mut self, key: AclKey, port: u16) {
        self.entries.entry(key).or_default().operator_ports.insert(port);
    }

    pub fn remove_operator_rule(&mut self, key: &AclKey, port: u16) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.operator_ports.remove(&port);
        }
        self.prune(key);
    }

    pub fn add_soar_block(&mut self, ip: IpAddr) {
        self.entries.entry(AclKey::soar_block(ip)).or_default().soar_blocks += 1;
    }

    pub fn remove_soar_block(&mut self, ip: IpAddr) {
        let key = AclKey::soar_block(ip);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.soar_blocks = entry.soar_blocks.saturating_sub(1);
        }
        self.prune(&key);
    }

    pub fn entry(&self, key: &AclKey) -> Option<AclEntry> {
        self.entries.get(key).and_then(Contributions::effective)
    }

    pub fn entries(&self) -> impl Iterator<Item = (AclKey, AclEntry)> + '_ {
        self.entries
            .iter()
            .filter_map(|(key, contributions)| contributions.effective().map(|entry| (*key, entry)))
    }

    /// Rejects an operator rule that would overflow the entry's port slots, the operator's share of
    /// the map (the source blacklist keeps `soar_reserve` slots free for SOAR), or the map itself.
    pub fn check_operator_insert(&self, key: &AclKey, port: u16, soar_reserve: usize) -> Result<(), EbpfError> {
        let current = self.entries.get(key);
        let ports = current.map(|entry| &entry.operator_ports);
        if ports.is_some_and(|ports| ports.contains(&port)) {
            return Ok(());
        }

        let specific_ports = ports.map_or(0, |ports| ports.iter().filter(|port| **port != 0).count());
        if port != 0 && specific_ports >= MAX_RULES_PORT {
            return Err(EbpfError::RuleReachLimit);
        }

        if ports.is_none_or(BTreeSet::is_empty) {
            let reserved = if key.is_soar_map() { soar_reserve } else { 0 };
            let limit = MAX_RULES.saturating_sub(reserved);
            if self.operator_keys(key) >= limit {
                return Err(EbpfError::AclOperatorQuotaExceeded(limit, reserved));
            }
        }

        self.check_map_capacity(key)
    }

    pub fn check_soar_insert(&self, ip: IpAddr) -> Result<(), EbpfError> {
        self.check_map_capacity(&AclKey::soar_block(ip))
    }

    fn check_map_capacity(&self, key: &AclKey) -> Result<(), EbpfError> {
        if self.entry(key).is_some() {
            return Ok(());
        }
        if self.map_occupancy(key) >= MAX_RULES {
            return Err(EbpfError::AclMapFull(MAX_RULES));
        }
        Ok(())
    }

    fn map_occupancy(&self, key: &AclKey) -> usize {
        let map_id = key.map_id();
        self.entries
            .iter()
            .filter(|(other, contributions)| other.map_id() == map_id && !contributions.is_empty())
            .count()
    }

    fn operator_keys(&self, key: &AclKey) -> usize {
        let map_id = key.map_id();
        self.entries
            .iter()
            .filter(|(other, contributions)| other.map_id() == map_id && !contributions.operator_ports.is_empty())
            .count()
    }

    fn prune(&mut self, key: &AclKey) {
        if self.entries.get(key).is_some_and(Contributions::is_empty) {
            self.entries.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    fn source_black(ip: IpAddr) -> AclKey {
        AclKey::soar_block(ip)
    }

    fn nth_v4(n: usize) -> IpAddr {
        let n = u32::try_from(n).expect("test index fits u32");
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    #[test]
    fn soar_block_over_operator_port_rule_matches_all_and_keeps_operator_ports() {
        let mut policy = AclPolicy::default();
        policy.add_operator_rule(source_black(IP), 443);

        policy.add_soar_block(IP);
        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::MatchAll));

        policy.remove_soar_block(IP);
        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::Ports(vec![443])));
    }

    #[test]
    fn operator_delete_keeps_active_soar_block() {
        let mut policy = AclPolicy::default();
        policy.add_soar_block(IP);
        policy.add_operator_rule(source_black(IP), 0);

        policy.remove_operator_rule(&source_black(IP), 0);

        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::MatchAll));
    }

    #[test]
    fn overlapping_soar_blocks_are_reference_counted() {
        let mut policy = AclPolicy::default();
        policy.add_soar_block(IP);
        policy.add_soar_block(IP);

        policy.remove_soar_block(IP);
        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::MatchAll));

        policy.remove_soar_block(IP);
        assert_eq!(policy.entry(&source_black(IP)), None);
    }

    #[test]
    fn operator_port_zero_matches_all_alongside_specific_ports() {
        let mut policy = AclPolicy::default();
        policy.add_operator_rule(source_black(IP), 22);
        policy.add_operator_rule(source_black(IP), 0);
        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::MatchAll));

        policy.remove_operator_rule(&source_black(IP), 0);
        assert_eq!(policy.entry(&source_black(IP)), Some(AclEntry::Ports(vec![22])));
    }

    #[test]
    fn operator_source_blacklist_quota_reserves_soar_cap() {
        let mut policy = AclPolicy::default();
        let reserve = 100;
        let limit = MAX_RULES - reserve;
        for n in 0..limit {
            policy.add_operator_rule(source_black(nth_v4(n)), 0);
        }

        let err = policy
            .check_operator_insert(&source_black(nth_v4(limit)), 0, reserve)
            .expect_err("quota must be enforced");
        assert!(matches!(err, EbpfError::AclOperatorQuotaExceeded { .. }));

        let ipv6_key = source_black(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(policy.check_operator_insert(&ipv6_key, 0, reserve).is_ok());
        assert!(
            policy
                .check_operator_insert(&source_black(nth_v4(0)), 80, reserve)
                .is_ok()
        );
    }

    #[test]
    fn whitelist_quota_ignores_soar_reserve() {
        let policy = AclPolicy::default();
        let key = AclKey {
            direction: FlowDirection::Source,
            list_type: ListType::White,
            ip: IP,
        };

        assert!(policy.check_operator_insert(&key, 0, MAX_RULES).is_ok());
    }

    #[test]
    fn soar_insert_is_rejected_when_map_is_full() {
        let mut policy = AclPolicy::default();
        for n in 0..MAX_RULES {
            policy.add_soar_block(nth_v4(n));
        }

        let err = policy.check_soar_insert(nth_v4(MAX_RULES)).expect_err("map is full");
        assert!(matches!(err, EbpfError::AclMapFull { .. }));
        assert!(policy.check_soar_insert(nth_v4(0)).is_ok());
    }

    #[test]
    fn operator_port_slots_are_limited() {
        let mut policy = AclPolicy::default();
        for port in 1..=MAX_RULES_PORT {
            policy.add_operator_rule(source_black(IP), u16::try_from(port).expect("port fits u16"));
        }

        let err = policy
            .check_operator_insert(&source_black(IP), 9000, 0)
            .expect_err("port slots exhausted");
        assert!(matches!(err, EbpfError::RuleReachLimit));
        assert!(policy.check_operator_insert(&source_black(IP), 0, 0).is_ok());
    }
}
