
pub const IPV4_FRAGMENT_FIELD_OFFSET: usize = 6;
pub const IPV4_MORE_FRAGMENTS: u16 = 0x2000;
pub const IPV4_FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

pub const IPV6_NEXT_HEADER_OFFSET: usize = 6;
pub const IPV6_EXT_HOP_BY_HOP: u8 = 0;
pub const IPV6_EXT_ROUTING: u8 = 43;
pub const IPV6_EXT_FRAGMENT: u8 = 44;
pub const IPV6_EXT_AUTH: u8 = 51;
pub const IPV6_EXT_DEST_OPTS: u8 = 60;
pub const IPV6_EXT_HEADER_MIN_LEN: usize = 8;
pub const IPV6_FRAGMENT_FIELD_OFFSET: usize = 2;
pub const IPV6_MORE_FRAGMENTS: u16 = 0x0001;
pub const IPV6_FRAGMENT_OFFSET_MASK: u16 = 0xfff8;
pub const MAX_IPV6_EXT_HEADERS: usize = 6;

#[inline(always)]
pub const fn is_ipv6_ext_header(next_hdr: u8) -> bool {
    matches!(
        next_hdr,
        IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_FRAGMENT | IPV6_EXT_AUTH | IPV6_EXT_DEST_OPTS
    )
}

#[inline(always)]
pub const fn ipv6_ext_header_len(next_hdr: u8, hdr_ext_len: u8) -> usize {
    match next_hdr {
        IPV6_EXT_FRAGMENT => 8,
        IPV6_EXT_AUTH => (hdr_ext_len as usize + 2) * 4,
        _ => (hdr_ext_len as usize + 1) * 8,
    }
}
