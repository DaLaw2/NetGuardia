//! IP header fields both packet parsers (XDP and AF_XDP userspace) interpret identically.

/// Offset of the flags + fragment-offset field inside the IPv4 header.
pub const IPV4_FRAGMENT_FIELD_OFFSET: usize = 6;
pub const IPV4_MORE_FRAGMENTS: u16 = 0x2000;
pub const IPV4_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

pub const IPV6_NEXT_HEADER_OFFSET: usize = 6;
pub const IPV6_EXT_HOP_BY_HOP: u8 = 0;
pub const IPV6_EXT_ROUTING: u8 = 43;
pub const IPV6_EXT_FRAGMENT: u8 = 44;
pub const IPV6_EXT_AUTH: u8 = 51;
pub const IPV6_EXT_DEST_OPTS: u8 = 60;
/// Every extension header type walked here is at least 8 bytes long.
pub const IPV6_EXT_HEADER_MIN_LEN: usize = 8;
/// Offset of the fragment-offset + M-flag field inside the IPv6 fragment header.
pub const IPV6_FRAGMENT_FIELD_OFFSET: usize = 2;
pub const IPV6_MORE_FRAGMENTS: u16 = 0x0001;
pub const IPV6_FRAGMENT_OFFSET_MASK: u16 = 0xfff8;
/// Extension headers walked before the chain counts as truncated. Real traffic carries at most
/// a few (RFC 8200 section 4.1 order: HBH, DestOpts, Routing, Fragment, AH, DestOpts).
pub const MAX_IPV6_EXT_HEADERS: usize = 6;

/// Extension headers that sit between the IPv6 header and the upper-layer header. Every other
/// value (TCP, UDP, ICMPv6, ESP, No Next Header, ...) ends the walk.
#[inline(always)]
pub const fn is_ipv6_ext_header(next_hdr: u8) -> bool {
    matches!(
        next_hdr,
        IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_FRAGMENT | IPV6_EXT_AUTH | IPV6_EXT_DEST_OPTS
    )
}

/// Byte length of an extension header for which [`is_ipv6_ext_header`] holds, from its
/// `Hdr Ext Len` byte. The fragment header is always 8 bytes (its second byte is reserved) and
/// AH counts 4-byte words minus 2 (RFC 4302); the others count 8-byte words minus 1.
#[inline(always)]
pub const fn ipv6_ext_header_len(next_hdr: u8, hdr_ext_len: u8) -> usize {
    match next_hdr {
        IPV6_EXT_FRAGMENT => 8,
        IPV6_EXT_AUTH => (hdr_ext_len as usize + 2) * 4,
        _ => (hdr_ext_len as usize + 1) * 8,
    }
}
