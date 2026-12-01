use core::mem::size_of;
use core::ptr;

use network_types::ip::{IpProto, Ipv4Hdr, Ipv6Hdr};
use network_types::tcp::TcpHdr;
use network_types::udp::UdpHdr;

use crate::define::ip_header::*;
use crate::define::offset::*;
use crate::model::ip_address::IpVersion;
use crate::model::parsed_packet::ParsedPacket;

/// How much of a parsed frame the filter stages can trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderChain {
    /// Every header up to the upper-layer protocol was parsed. `protocol` is the upper-layer
    /// protocol; ports, TCP flags and the payload offset are set only when a TCP/UDP header was
    /// parsed, so non-first fragments and other protocols carry zeroes there.
    Complete,
    /// The header chain could not be followed to the upper-layer header within the frame,
    /// `MAX_IPV6_EXT_HEADERS` or `MAX_PAYLOAD_OFFSET`, or a first fragment does not hold the
    /// whole TCP/UDP header. Port and payload checks cannot see the real L4 header, so callers
    /// drop the frame. Addresses are filled; L4 fields are zeroed.
    Truncated,
}

/// Fragment position of an IP packet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fragment {
    /// Unfragmented, or an atomic fragment (offset 0 without the more-fragments flag).
    Whole,
    /// Offset 0 with the more-fragments flag: carries the L4 header, but not the whole datagram.
    First,
    /// Offset != 0: carries no L4 header, so its first bytes must not be read as ports.
    NonFirst,
}

/// Parses the frame between `start` and `end` into `target`. Returns `None` for frames that are
/// not IPv4/IPv6 or whose fixed IP header is malformed.
///
/// # Safety
///
/// `start..end` must be the readable bytes of one frame and `target` must be valid for writes.
pub unsafe fn parse_packet(start: usize, end: usize, target: *mut ParsedPacket) -> Option<HeaderChain> {
    let (ether_type, l3_start) = l3_header(start, end)?;
    unsafe {
        match ether_type {
            ETHER_TYPE_IPV4 => parse_ipv4_packet(start, end, l3_start, target),
            ETHER_TYPE_IPV6 => parse_ipv6_packet(start, end, l3_start, target),
            _ => None,
        }
    }
}

/// Skips up to `MAX_VLAN_TAGS` 802.1Q/802.1ad tags so tagged frames are filtered like untagged
/// ones instead of bypassing every stage.
#[inline(always)]
fn l3_header(start: usize, end: usize) -> Option<(u16, usize)> {
    if start + ETHER_HEADER_END > end {
        return None;
    }
    let mut ether_type = read_be_u16(start, end, ETHER_TYPE_OFFSET)?;
    let mut l3_start = ETHER_HEADER_END;
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan_ether_type(ether_type) {
            break;
        }
        ether_type = read_be_u16(start, end, l3_start + 2)?;
        l3_start += VLAN_TAG_LEN;
    }
    Some((ether_type, l3_start))
}

#[inline(always)]
unsafe fn parse_ipv4_packet(
    start: usize,
    end: usize,
    l3_start: usize,
    target: *mut ParsedPacket,
) -> Option<HeaderChain> {
    if start + l3_start + IPV4_HEADER_LEN > end {
        return None;
    }

    unsafe {
        let ipv4 = &*((start + l3_start) as *const Ipv4Hdr);
        let ipv4_header_len = parse_ipv4_header_len(start, end, l3_start)?;
        let l4_start = l3_start + ipv4_header_len;
        let ip_total_len = read_be_u16(start, end, l3_start + 2)? as usize;
        if ip_total_len < ipv4_header_len {
            return None;
        }
        let transport_len = ip_total_len - ipv4_header_len;
        let fragment_field = read_be_u16(start, end, l3_start + IPV4_FRAGMENT_FIELD_OFFSET)?;

        let t = &mut *target;
        ptr::copy_nonoverlapping(ipv4.src_addr.as_ptr(), t.src_ip.as_mut_ptr(), 4);
        ptr::copy_nonoverlapping(ipv4.dst_addr.as_ptr(), t.dst_ip.as_mut_ptr(), 4);
        t.packet_length = ip_total_len as u32;
        t.ip_version = IpVersion::V4.as_u8();
        t.protocol = ipv4.proto;

        let fragment = if fragment_field & IPV4_FRAGMENT_OFFSET_MASK != 0 {
            Fragment::NonFirst
        } else if fragment_field & IPV4_MORE_FRAGMENTS != 0 {
            Fragment::First
        } else {
            Fragment::Whole
        };
        Some(fill_l4(start, end, l4_start, transport_len, ipv4.proto, fragment, t))
    }
}

#[inline(always)]
unsafe fn parse_ipv6_packet(
    start: usize,
    end: usize,
    l3_start: usize,
    target: *mut ParsedPacket,
) -> Option<HeaderChain> {
    if start + l3_start + IPV6_HEADER_LEN > end {
        return None;
    }

    unsafe {
        let ipv6 = &*((start + l3_start) as *const Ipv6Hdr);
        let payload_len = read_be_u16(start, end, l3_start + 4)? as usize;

        let t = &mut *target;
        ptr::copy_nonoverlapping(ipv6.src_addr.as_ptr(), t.src_ip.as_mut_ptr(), 16);
        ptr::copy_nonoverlapping(ipv6.dst_addr.as_ptr(), t.dst_ip.as_mut_ptr(), 16);
        t.packet_length = (IPV6_HEADER_LEN + payload_len) as u32;
        t.ip_version = IpVersion::V6.as_u8();
        t.protocol = ipv6.next_hdr;

        let ext_start = l3_start + IPV6_HEADER_LEN;
        let Some((proto, l4_start, fragment)) = walk_ipv6_ext_headers(start, end, ext_start, ipv6.next_hdr) else {
            clear_l4(t);
            return Some(HeaderChain::Truncated);
        };
        t.protocol = proto;
        let ext_len = l4_start - ext_start;
        if ext_len > payload_len {
            clear_l4(t);
            return Some(HeaderChain::Truncated);
        }
        Some(fill_l4(start, end, l4_start, payload_len - ext_len, proto, fragment, t))
    }
}

/// Follows the extension-header chain starting at `ext_start` and returns the upper-layer
/// protocol, the offset of its header and the fragment position, or `None` when the chain does
/// not end within the frame, `MAX_IPV6_EXT_HEADERS` headers or `MAX_PAYLOAD_OFFSET`. A non-first
/// fragment ends the walk at its fragment header: the protocol is the one that header names.
///
/// Each iteration only branches on the header type and on bounds checks, and the offset stays
/// below `MAX_PAYLOAD_OFFSET` plus one header, so the verifier sees a small, bounded state set.
#[inline(always)]
fn walk_ipv6_ext_headers(start: usize, end: usize, ext_start: usize, first: u8) -> Option<(u8, usize, Fragment)> {
    let mut next_hdr = first;
    let mut offset = ext_start;
    let mut fragment = Fragment::Whole;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if !is_ipv6_ext_header(next_hdr) {
            return Some((next_hdr, offset, fragment));
        }
        // Every extension header is at least 8 bytes, so one check covers all fields read here.
        let header = checked_ptr(start, end, offset, IPV6_EXT_HEADER_MIN_LEN)?;
        let (header_next, hdr_ext_len, fragment_field) = unsafe {
            let bytes = &*(header as *const [u8; IPV6_EXT_HEADER_MIN_LEN]);
            let at = IPV6_FRAGMENT_FIELD_OFFSET;
            (bytes[0], bytes[1], u16::from_be_bytes([bytes[at], bytes[at + 1]]))
        };
        let header_len = ipv6_ext_header_len(next_hdr, hdr_ext_len);
        if next_hdr == IPV6_EXT_FRAGMENT {
            if fragment_field & IPV6_FRAGMENT_OFFSET_MASK != 0 {
                return Some((header_next, offset + header_len, Fragment::NonFirst));
            }
            if fragment_field & IPV6_MORE_FRAGMENTS != 0 {
                fragment = Fragment::First;
            }
        }
        next_hdr = header_next;
        offset += header_len;
        if offset > MAX_PAYLOAD_OFFSET || start + offset > end {
            return None;
        }
    }
    if is_ipv6_ext_header(next_hdr) {
        return None;
    }
    Some((next_hdr, offset, fragment))
}

/// A malformed or unknown L4 header leaves ports/flags zeroed instead of failing the whole
/// parse, so address-based ACL, geo and rate-limit rules still apply to the packet. Only a first
/// fragment that cannot hold its TCP/UDP header, or a payload past `MAX_PAYLOAD_OFFSET`, is
/// truncated: there the real ports would only appear after reassembly.
#[inline(always)]
unsafe fn fill_l4(
    start: usize,
    end: usize,
    l4_start: usize,
    transport_len: usize,
    proto: u8,
    fragment: Fragment,
    t: &mut ParsedPacket,
) -> HeaderChain {
    let is_tcp = proto == IpProto::Tcp as u8;
    let is_udp = proto == IpProto::Udp as u8;
    let l4 = if fragment == Fragment::NonFirst {
        None
    } else if is_tcp {
        unsafe { parse_tcp(start, end, l4_start, transport_len) }
    } else if is_udp {
        unsafe { parse_udp(start, end, l4_start, transport_len, fragment == Fragment::First) }
    } else {
        None
    };
    match l4 {
        Some((src_port, dst_port, tcp_flags, l4_header_len, transport_len)) => {
            let payload_offset = l4_start + l4_header_len;
            if payload_offset > MAX_PAYLOAD_OFFSET {
                clear_l4(t);
                return HeaderChain::Truncated;
            }
            t.payload_length = (transport_len as u32).saturating_sub(l4_header_len as u32);
            t.src_port = src_port;
            t.dst_port = dst_port;
            t.tcp_flags = tcp_flags;
            t.payload_offset = payload_offset as u16;
            HeaderChain::Complete
        }
        None => {
            clear_l4(t);
            if fragment == Fragment::First && (is_tcp || is_udp) {
                HeaderChain::Truncated
            } else {
                HeaderChain::Complete
            }
        }
    }
}

#[inline(always)]
fn clear_l4(t: &mut ParsedPacket) {
    t.payload_length = 0;
    t.src_port = 0;
    t.dst_port = 0;
    t.tcp_flags = 0;
    t.payload_offset = 0;
}

#[inline(always)]
unsafe fn parse_ipv4_header_len(start: usize, end: usize, l3_start: usize) -> Option<usize> {
    if start + l3_start + 1 > end {
        return None;
    }

    let version_ihl = unsafe { *((start + l3_start) as *const u8) };
    let version = version_ihl >> 4;
    let ihl = (version_ihl & 0x0f) as usize;
    if version != 4 || !(5..=15).contains(&ihl) {
        return None;
    }

    let header_len = ihl * 4;
    if start + l3_start + header_len > end {
        return None;
    }

    Some(header_len)
}

#[inline(always)]
unsafe fn parse_tcp(
    start: usize,
    end: usize,
    tcp_start: usize,
    transport_len: usize,
) -> Option<(u16, u16, u8, usize, usize)> {
    let tcp_ptr = checked_ptr(start, end, tcp_start, size_of::<TcpHdr>())?;
    if transport_len < size_of::<TcpHdr>() {
        return None;
    }

    unsafe {
        let tcp = &*(tcp_ptr as *const TcpHdr);
        let data_offset = (*((tcp_ptr + 12) as *const u8) >> 4) as usize;
        if !(5..=15).contains(&data_offset) {
            return None;
        }
        let header_len = data_offset * 4;
        if header_len > transport_len || tcp_ptr + header_len > end {
            return None;
        }
        let flags = *((tcp_ptr + 13) as *const u8);
        Some((
            u16::from_be_bytes(tcp.source),
            u16::from_be_bytes(tcp.dest),
            flags,
            header_len,
            transport_len,
        ))
    }
}

/// In a first fragment the UDP length covers the whole datagram, so it may exceed the bytes this
/// fragment carries; the payload length is then limited to those bytes.
#[inline(always)]
unsafe fn parse_udp(
    start: usize,
    end: usize,
    udp_start: usize,
    transport_len: usize,
    first_fragment: bool,
) -> Option<(u16, u16, u8, usize, usize)> {
    let udp_ptr = checked_ptr(start, end, udp_start, size_of::<UdpHdr>())?;
    if transport_len < size_of::<UdpHdr>() {
        return None;
    }

    let udp = unsafe { &*(udp_ptr as *const UdpHdr) };
    let udp_len = udp.len() as usize;
    if udp_len < size_of::<UdpHdr>() || (udp_len > transport_len && !first_fragment) {
        return None;
    }
    Some((
        udp.src_port(),
        udp.dst_port(),
        0u8,
        size_of::<UdpHdr>(),
        udp_len.min(transport_len),
    ))
}

/// Returns `start + offset` when `len` bytes are readable there; `len` must be at least 2.
///
/// The verifier only trusts loads through the register it saw compared against `data_end`. With
/// a variable `offset` inside a loop, LLVM hoists `start + k` and rebuilds the load address from
/// a different base, so the load register never gets a range. Passing the pointer through a
/// volatile stack slot pins one register for both the check and the loads. `len == 1` is not
/// enough: LLVM rewrites `ptr + 1 > end` to `ptr >= end`, which grants no range.
#[inline(always)]
fn checked_ptr(start: usize, end: usize, offset: usize, len: usize) -> Option<usize> {
    let slot = start + offset;
    let ptr = unsafe { ptr::read_volatile(&slot) };
    if ptr + len > end {
        return None;
    }
    Some(ptr)
}

#[inline(always)]
fn read_be_u16(start: usize, end: usize, offset: usize) -> Option<u16> {
    if start + offset + 2 > end {
        return None;
    }
    let hi = unsafe { *((start + offset) as *const u8) };
    let lo = unsafe { *((start + offset + 1) as *const u8) };
    Some(u16::from_be_bytes([hi, lo]))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const TCP_PROTO: u8 = 6;
    const UDP_PROTO: u8 = 17;
    const ICMPV6_PROTO: u8 = 58;

    fn ipv4_tcp_frame(tcp_data_offset_words: u8) -> Vec<u8> {
        let mut frame = vec![0u8; ETHER_HEADER_END + IPV4_HEADER_LEN + 24];
        frame[ETHER_TYPE_OFFSET..ETHER_TYPE_OFFSET + 2].copy_from_slice(&ETHER_TYPE_IPV4.to_be_bytes());
        let ip = ETHER_HEADER_END;
        frame[ip] = 0x45;
        frame[ip + 2..ip + 4].copy_from_slice(&((IPV4_HEADER_LEN + 24) as u16).to_be_bytes());
        frame[ip + 9] = TCP_PROTO;
        frame[ip + 12..ip + 16].copy_from_slice(&[192, 0, 2, 1]);
        frame[ip + 16..ip + 20].copy_from_slice(&[198, 51, 100, 2]);
        let tcp = ip + IPV4_HEADER_LEN;
        frame[tcp..tcp + 2].copy_from_slice(&40000u16.to_be_bytes());
        frame[tcp + 2..tcp + 4].copy_from_slice(&22u16.to_be_bytes());
        frame[tcp + 12] = tcp_data_offset_words << 4;
        frame[tcp + 13] = 0x18;
        frame
    }

    fn tagged(mut frame: Vec<u8>, tpids: &[u16]) -> Vec<u8> {
        for tpid in tpids.iter().rev() {
            let mut tag = [0u8; VLAN_TAG_LEN];
            tag[..2].copy_from_slice(&tpid.to_be_bytes());
            tag[3] = 10;
            frame.splice(ETHER_TYPE_OFFSET..ETHER_TYPE_OFFSET, tag);
        }
        frame
    }

    fn parse_chain(frame: &[u8]) -> Option<(HeaderChain, ParsedPacket)> {
        let mut packet = unsafe { core::mem::zeroed::<ParsedPacket>() };
        let start = frame.as_ptr() as usize;
        unsafe { parse_packet(start, start + frame.len(), &mut packet) }.map(|chain| (chain, packet))
    }

    fn parse(frame: &[u8]) -> Option<ParsedPacket> {
        let (chain, packet) = parse_chain(frame)?;
        assert_eq!(chain, HeaderChain::Complete);
        Some(packet)
    }

    fn truncated(frame: &[u8]) -> ParsedPacket {
        let (chain, packet) = parse_chain(frame).expect("L3 must parse");
        assert_eq!(chain, HeaderChain::Truncated);
        assert_eq!((packet.src_port, packet.dst_port, packet.payload_offset), (0, 0, 0));
        packet
    }

    fn set_ipv4_fragment(frame: &mut [u8], field: u16) {
        let at = ETHER_HEADER_END + IPV4_FRAGMENT_FIELD_OFFSET;
        frame[at..at + 2].copy_from_slice(&field.to_be_bytes());
    }

    fn ipv4_udp_fragment(udp_len: u16, carried: usize, field: u16) -> Vec<u8> {
        let mut frame = vec![0u8; ETHER_HEADER_END + IPV4_HEADER_LEN + carried];
        frame[ETHER_TYPE_OFFSET..ETHER_TYPE_OFFSET + 2].copy_from_slice(&ETHER_TYPE_IPV4.to_be_bytes());
        let ip = ETHER_HEADER_END;
        frame[ip] = 0x45;
        frame[ip + 2..ip + 4].copy_from_slice(&((IPV4_HEADER_LEN + carried) as u16).to_be_bytes());
        frame[ip + 9] = UDP_PROTO;
        frame[ip + 12..ip + 16].copy_from_slice(&[192, 0, 2, 1]);
        frame[ip + 16..ip + 20].copy_from_slice(&[198, 51, 100, 2]);
        set_ipv4_fragment(&mut frame, field);
        let udp = ip + IPV4_HEADER_LEN;
        if carried >= 8 {
            frame[udp..udp + 2].copy_from_slice(&5353u16.to_be_bytes());
            frame[udp + 2..udp + 4].copy_from_slice(&53u16.to_be_bytes());
            frame[udp + 4..udp + 6].copy_from_slice(&udp_len.to_be_bytes());
        }
        frame
    }

    /// IPv6 frame whose payload is `ext` followed by `l4`; `first` is the IPv6 next header.
    fn ipv6_frame(first: u8, ext: &[u8], l4: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; ETHER_HEADER_END + IPV6_HEADER_LEN];
        frame[ETHER_TYPE_OFFSET..ETHER_TYPE_OFFSET + 2].copy_from_slice(&ETHER_TYPE_IPV6.to_be_bytes());
        let ip = ETHER_HEADER_END;
        frame[ip] = 0x60;
        frame[ip + 4..ip + 6].copy_from_slice(&((ext.len() + l4.len()) as u16).to_be_bytes());
        frame[ip + 6] = first;
        frame[ip + 8] = 0x20;
        frame[ip + 23] = 1;
        frame[ip + 24] = 0x20;
        frame[ip + 39] = 2;
        frame.extend_from_slice(ext);
        frame.extend_from_slice(l4);
        frame
    }

    /// Options-style extension header (HBH, Routing, DestOpts) of `8 * (len_units + 1)` bytes.
    fn ext_header(next: u8, len_units: u8) -> Vec<u8> {
        let mut header = vec![0u8; 8 * (len_units as usize + 1)];
        header[0] = next;
        header[1] = len_units;
        header
    }

    fn fragment_header(next: u8, offset_units: u16, more: bool) -> Vec<u8> {
        let field = (offset_units << 3) | u16::from(more);
        let mut header = vec![next, 0];
        header.extend_from_slice(&field.to_be_bytes());
        header.extend_from_slice(&[0, 0, 0, 1]);
        header
    }

    fn auth_header(next: u8) -> Vec<u8> {
        // 12-byte ICV: Payload Len = (24 / 4) - 2.
        let mut header = vec![0u8; 24];
        header[0] = next;
        header[1] = 4;
        header
    }

    fn tcp_header() -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&22u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02;
        tcp
    }

    fn udp_datagram(dst_port: u16, payload: usize) -> Vec<u8> {
        let mut udp = vec![0u8; 8 + payload];
        udp[..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
        udp
    }

    fn concat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn untagged_frame_parses_ports_and_payload_offset() {
        let packet = parse(&ipv4_tcp_frame(5)).expect("parse");

        assert_eq!(packet.src_ip[..4], [192, 0, 2, 1]);
        assert_eq!(packet.dst_port, 22);
        assert_eq!(packet.payload_offset as usize, ETHER_HEADER_END + IPV4_HEADER_LEN + 20);
    }

    #[test]
    fn vlan_and_qinq_frames_are_parsed_instead_of_bypassing_filters() {
        for tpids in [&[ETHER_TYPE_VLAN][..], &[ETHER_TYPE_QINQ, ETHER_TYPE_VLAN][..]] {
            let packet = parse(&tagged(ipv4_tcp_frame(5), tpids)).expect("tagged frame must parse");

            assert_eq!(packet.src_ip[..4], [192, 0, 2, 1]);
            assert_eq!(packet.dst_port, 22);
            assert_eq!(
                packet.payload_offset as usize,
                ETHER_HEADER_END + tpids.len() * VLAN_TAG_LEN + IPV4_HEADER_LEN + 20
            );
        }
    }

    #[test]
    fn malformed_tcp_header_keeps_l3_addresses_for_acl() {
        let packet = parse(&ipv4_tcp_frame(4)).expect("L3 must still parse");

        assert_eq!(packet.src_ip[..4], [192, 0, 2, 1]);
        assert_eq!(packet.dst_port, 0);
        assert_eq!(packet.payload_offset, 0);
    }

    #[test]
    fn ipv6_extension_headers_are_walked_to_the_l4_header() {
        let hbh = ext_header(IPV6_EXT_DEST_OPTS, 0);
        let dest_opts = ext_header(IPV6_EXT_ROUTING, 1);
        let routing = ext_header(IPV6_EXT_AUTH, 0);
        let auth = auth_header(TCP_PROTO);
        let ext = concat(&[&hbh, &dest_opts, &routing, &auth]);
        let packet = parse(&ipv6_frame(IPV6_EXT_HOP_BY_HOP, &ext, &tcp_header())).expect("parse");

        assert_eq!(packet.protocol, TCP_PROTO);
        assert_eq!(packet.dst_port, 22);
        assert_eq!(packet.tcp_flags, 0x02);
        assert_eq!(
            packet.payload_offset as usize,
            ETHER_HEADER_END + IPV6_HEADER_LEN + ext.len() + 20
        );
    }

    #[test]
    fn ipv6_dns_query_behind_dest_opts_keeps_port_and_payload() {
        let ext = ext_header(UDP_PROTO, 0);
        let packet = parse(&ipv6_frame(IPV6_EXT_DEST_OPTS, &ext, &udp_datagram(53, 20))).expect("parse");

        assert_eq!(packet.protocol, UDP_PROTO);
        assert_eq!(packet.dst_port, 53);
        assert_eq!(packet.payload_length, 20);
        assert_eq!(
            packet.payload_offset as usize,
            ETHER_HEADER_END + IPV6_HEADER_LEN + 8 + 8
        );
    }

    #[test]
    fn ipv6_first_fragment_parses_ports_from_partial_udp() {
        let frag = fragment_header(UDP_PROTO, 0, true);
        let mut udp = udp_datagram(53, 16);
        udp[4..6].copy_from_slice(&3000u16.to_be_bytes());
        let packet = parse(&ipv6_frame(IPV6_EXT_FRAGMENT, &frag, &udp)).expect("parse");

        assert_eq!(packet.protocol, UDP_PROTO);
        assert_eq!(packet.dst_port, 53);
        assert_eq!(packet.payload_length, 16);
    }

    #[test]
    fn ipv6_non_first_fragment_has_protocol_but_no_ports() {
        let frag = fragment_header(TCP_PROTO, 2, true);
        let packet = parse(&ipv6_frame(IPV6_EXT_FRAGMENT, &frag, &tcp_header())).expect("parse");

        assert_eq!(packet.protocol, TCP_PROTO);
        assert_eq!((packet.src_port, packet.dst_port, packet.tcp_flags), (0, 0, 0));
        assert_eq!(packet.payload_offset, 0);
        assert_eq!(packet.dst_ip[15], 2);
    }

    #[test]
    fn ipv6_atomic_fragment_is_parsed_like_an_unfragmented_packet() {
        let frag = fragment_header(TCP_PROTO, 0, false);
        let packet = parse(&ipv6_frame(IPV6_EXT_FRAGMENT, &frag, &tcp_header())).expect("parse");

        assert_eq!(packet.dst_port, 22);
    }

    #[test]
    fn ipv6_upper_layer_without_ports_is_complete() {
        let ext = ext_header(ICMPV6_PROTO, 0);
        let packet = parse(&ipv6_frame(IPV6_EXT_HOP_BY_HOP, &ext, &[128, 0, 0, 0])).expect("parse");

        assert_eq!(packet.protocol, ICMPV6_PROTO);
        assert_eq!(packet.dst_port, 0);
    }

    #[test]
    fn ipv6_chain_longer_than_the_walk_bound_is_truncated() {
        let mut ext = Vec::new();
        for _ in 0..MAX_IPV6_EXT_HEADERS {
            ext.extend_from_slice(&ext_header(IPV6_EXT_DEST_OPTS, 0));
        }
        ext.extend_from_slice(&ext_header(TCP_PROTO, 0));
        let packet = truncated(&ipv6_frame(IPV6_EXT_DEST_OPTS, &ext, &tcp_header()));

        assert_eq!(packet.dst_ip[15], 2);
    }

    #[test]
    fn ipv6_chain_padded_past_the_payload_bound_is_truncated() {
        let ext = ext_header(UDP_PROTO, 60);
        truncated(&ipv6_frame(IPV6_EXT_DEST_OPTS, &ext, &udp_datagram(53, 20)));
    }

    #[test]
    fn ipv6_extension_header_past_the_frame_is_truncated() {
        let mut frame = ipv6_frame(IPV6_EXT_HOP_BY_HOP, &ext_header(TCP_PROTO, 3), &[]);
        frame.truncate(frame.len() - 24);
        truncated(&frame);
    }

    #[test]
    fn ipv6_extension_headers_beyond_payload_length_are_truncated() {
        let mut frame = ipv6_frame(IPV6_EXT_HOP_BY_HOP, &ext_header(TCP_PROTO, 0), &tcp_header());
        let ip = ETHER_HEADER_END;
        frame[ip + 4..ip + 6].copy_from_slice(&4u16.to_be_bytes());
        truncated(&frame);
    }

    #[test]
    fn ipv6_first_fragment_without_the_whole_tcp_header_is_truncated() {
        let frag = fragment_header(TCP_PROTO, 0, true);
        truncated(&ipv6_frame(IPV6_EXT_FRAGMENT, &frag, &tcp_header()[..8]));
    }

    #[test]
    fn ipv4_non_first_fragment_has_protocol_but_no_ports() {
        let mut frame = ipv4_tcp_frame(5);
        set_ipv4_fragment(&mut frame, 3);
        let packet = parse(&frame).expect("parse");

        assert_eq!(packet.protocol, TCP_PROTO);
        assert_eq!((packet.src_port, packet.dst_port, packet.tcp_flags), (0, 0, 0));
        assert_eq!(packet.payload_offset, 0);
    }

    #[test]
    fn ipv4_dont_fragment_flag_does_not_affect_parsing() {
        let mut frame = ipv4_tcp_frame(5);
        set_ipv4_fragment(&mut frame, 0x4000);

        assert_eq!(parse(&frame).expect("parse").dst_port, 22);
    }

    #[test]
    fn ipv4_first_udp_fragment_keeps_ports_with_datagram_longer_than_fragment() {
        let packet = parse(&ipv4_udp_fragment(1200, 24, IPV4_MORE_FRAGMENTS)).expect("parse");

        assert_eq!(packet.dst_port, 53);
        assert_eq!(packet.payload_length, 16);
    }

    #[test]
    fn ipv4_unfragmented_udp_longer_than_packet_has_no_ports() {
        let packet = parse(&ipv4_udp_fragment(1200, 24, 0)).expect("parse");

        assert_eq!(packet.dst_port, 0);
    }

    #[test]
    fn ipv4_tiny_first_fragment_is_truncated() {
        truncated(&ipv4_udp_fragment(1200, 4, IPV4_MORE_FRAGMENTS));
    }
}
