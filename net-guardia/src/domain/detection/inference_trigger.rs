use crate::domain::common::config::constants::KNOWN_C2_PORTS;
use crate::domain::detection::ml_detection::FlowKey;

const ICMP_PROTOCOL: u8 = 1;
const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
const DNS_PORT: u16 = 53;
const NTP_PORT: u16 = 123;

#[derive(Debug, Clone, Copy)]
pub struct InferenceTrigger {
    min_packets: usize,
}

impl InferenceTrigger {
    pub fn new(min_packets: usize, floor: usize) -> Self {
        Self {
            min_packets: min_packets.max(floor.max(1)),
        }
    }

    pub fn first_threshold(&self, flow_key: &FlowKey) -> usize {
        match flow_key.protocol {
            ICMP_PROTOCOL => 1,
            UDP_PROTOCOL => match flow_key.dst_port {
                DNS_PORT => 1,
                NTP_PORT => 2,
                3333 | 45700 => 2,
                _ => self.min_packets,
            },
            TCP_PROTOCOL => match flow_key.dst_port {
                DNS_PORT => 2,
                3333 | 45700 => 2,
                port if KNOWN_C2_PORTS.contains(&port) => 2,
                _ => self.min_packets,
            },
            _ => self.min_packets,
        }
    }

    pub fn next_threshold(inferred_packets: usize) -> usize {
        inferred_packets.saturating_mul(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::data_plane::ip_version::IpVersion;

    const HTTPS_PORT: u16 = 443;
    const TEST_FLOOR: usize = 5;

    fn flow_key(protocol: u8, dst_port: u16) -> FlowKey {
        FlowKey {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port: 12345,
            dst_port,
            protocol,
            ip_version: IpVersion::V4,
        }
    }

    fn threshold(global: usize, protocol: u8, dst_port: u16) -> usize {
        InferenceTrigger::new(global, TEST_FLOOR).first_threshold(&flow_key(protocol, dst_port))
    }

    #[test]
    fn floor_applies_when_global_below_five() {
        assert_eq!(threshold(2, TCP_PROTOCOL, HTTPS_PORT), TEST_FLOOR);
        assert_eq!(threshold(0, UDP_PROTOCOL, 500), TEST_FLOOR);
        assert_eq!(threshold(1, 132, 9), TEST_FLOOR);
    }

    #[test]
    fn floor_respects_higher_global() {
        assert_eq!(threshold(12, TCP_PROTOCOL, HTTPS_PORT), 12);
        assert_eq!(threshold(8, UDP_PROTOCOL, 500), 8);
    }

    #[test]
    fn icmp_override_bypasses_floor() {
        assert_eq!(threshold(100, ICMP_PROTOCOL, 0), 1);
    }

    #[test]
    fn low_packet_overrides_preserved() {
        assert_eq!(threshold(100, UDP_PROTOCOL, DNS_PORT), 1);
        assert_eq!(threshold(100, UDP_PROTOCOL, NTP_PORT), 2);
        assert_eq!(threshold(100, UDP_PROTOCOL, 3333), 2);
        assert_eq!(threshold(100, UDP_PROTOCOL, 45700), 2);
        assert_eq!(threshold(100, TCP_PROTOCOL, DNS_PORT), 2);
        for port in [4444u16, 8443, 8080, 1337, 31337] {
            assert_eq!(threshold(100, TCP_PROTOCOL, port), 2);
        }
        assert_eq!(threshold(100, TCP_PROTOCOL, 3333), 2);
    }

    #[test]
    fn exact_floor_value_passes_through() {
        assert_eq!(threshold(5, TCP_PROTOCOL, HTTPS_PORT), 5);
    }
}
