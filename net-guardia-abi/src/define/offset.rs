use core::mem::size_of;

use network_types::eth::EthHdr;
use network_types::ip::{Ipv4Hdr, Ipv6Hdr};

pub const ETHER_HEADER_START: usize = 0;
pub const ETHER_HEADER_END: usize = ETHER_HEADER_START + size_of::<EthHdr>();
pub const ETHER_TYPE_OFFSET: usize = 12;

pub const ETHER_TYPE_IPV4: u16 = 0x0800;
pub const ETHER_TYPE_IPV6: u16 = 0x86DD;
pub const ETHER_TYPE_VLAN: u16 = 0x8100;
pub const ETHER_TYPE_QINQ: u16 = 0x88A8;
/// 802.1Q tag: 2-byte TCI followed by the encapsulated EtherType.
pub const VLAN_TAG_LEN: usize = 4;
/// Single 802.1Q tag or a QinQ (802.1ad + 802.1Q) stack.
pub const MAX_VLAN_TAGS: usize = 2;
/// Upper bound for `ParsedPacket::payload_offset`. IPv4 needs at most 142 bytes (two VLAN tags,
/// 60-byte IPv4 and TCP headers); the rest leaves room for IPv6 extension headers. A frame whose
/// payload would start later is reported as a truncated header chain and dropped, so payload
/// checks (DNS, HTTP) cannot be skipped by padding the chain.
pub const MAX_PAYLOAD_OFFSET: usize = 511;

pub const IPV4_HEADER_LEN: usize = size_of::<Ipv4Hdr>();
pub const IPV6_HEADER_LEN: usize = size_of::<Ipv6Hdr>();

#[inline(always)]
pub const fn is_vlan_ether_type(ether_type: u16) -> bool {
    ether_type == ETHER_TYPE_VLAN || ether_type == ETHER_TYPE_QINQ
}

#[cfg(not(feature = "user"))]
const _: () = {
    assert!(size_of::<EthHdr>() == 14);
    assert!(size_of::<Ipv4Hdr>() == 20);
    assert!(size_of::<Ipv6Hdr>() == 40);
};
