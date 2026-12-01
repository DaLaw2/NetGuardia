use net_guardia_abi::define::ip_header::{
    IPV4_FRAGMENT_FIELD_OFFSET, IPV4_FRAGMENT_OFFSET_MASK, IPV4_MORE_FRAGMENTS, IPV6_EXT_FRAGMENT,
    IPV6_FRAGMENT_FIELD_OFFSET, IPV6_FRAGMENT_OFFSET_MASK, IPV6_MORE_FRAGMENTS, IPV6_NEXT_HEADER_OFFSET,
    MAX_IPV6_EXT_HEADERS, ipv6_ext_header_len, is_ipv6_ext_header,
};
use net_guardia_abi::define::offset::{
    ETHER_HEADER_END, ETHER_TYPE_IPV4, ETHER_TYPE_IPV6, ETHER_TYPE_OFFSET, MAX_PAYLOAD_OFFSET, MAX_VLAN_TAGS,
    VLAN_TAG_LEN, is_vlan_ether_type,
};

use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::user_packet::UserPacket;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_MIN_HEADER_LEN: u16 = 20;
const UDP_HEADER_LEN: u16 = 8;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Parses a TCP/UDP frame into a flow packet and returns it with the payload offset. Frames
/// without a usable TCP/UDP header (other protocols, non-first fragments, IPv6 header chains the
/// XDP parser reports as truncated) yield `None`. Extension headers and fragments are interpreted
/// exactly like `net_guardia_abi::ebpf::parsing`, through the shared `ip_header` definitions.
pub fn parse_packet_at(packet_data: &[u8], timestamp_us: u64) -> Option<(UserPacket, usize)> {
    match l3_header(packet_data)? {
        (ETHER_TYPE_IPV4, l3_start) => parse_ipv4(packet_data, l3_start, timestamp_us),
        (ETHER_TYPE_IPV6, l3_start) => parse_ipv6(packet_data, l3_start, timestamp_us),
        _ => None,
    }
}

/// Returns the encapsulated EtherType and the L3 header offset, skipping up to
/// `MAX_VLAN_TAGS` 802.1Q/802.1ad tags exactly like the XDP parser does.
pub fn l3_header(frame: &[u8]) -> Option<(u16, usize)> {
    if frame.len() < ETHER_HEADER_END {
        return None;
    }
    let mut ether_type = read_be_u16(frame, ETHER_TYPE_OFFSET)?;
    let mut l3_start = ETHER_HEADER_END;
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan_ether_type(ether_type) {
            break;
        }
        ether_type = read_be_u16(frame, l3_start + 2)?;
        l3_start += VLAN_TAG_LEN;
    }
    Some((ether_type, l3_start))
}

struct L4Header {
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    tcp_window_size: u16,
    header_length: u16,
    transport_len: u32,
}

fn parse_ipv4(packet_data: &[u8], l3_start: usize, timestamp_us: u64) -> Option<(UserPacket, usize)> {
    let ip_header = packet_data.get(l3_start..l3_start + IPV4_MIN_HEADER_LEN)?;
    if ip_header[0] >> 4 != 4 {
        return None;
    }

    let protocol = ip_header[9];
    let ihl = (ip_header[0] & 0x0F) as usize * 4;
    let total_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as usize;
    if ihl < IPV4_MIN_HEADER_LEN || total_len < ihl || packet_data.len() < l3_start + total_len {
        return None;
    }

    let fragment_field = read_be_u16(ip_header, IPV4_FRAGMENT_FIELD_OFFSET)?;
    if fragment_field & IPV4_FRAGMENT_OFFSET_MASK != 0 {
        return None;
    }
    let first_fragment = fragment_field & IPV4_MORE_FRAGMENTS != 0;

    let mut src_ip = [0u8; 16];
    src_ip[..4].copy_from_slice(&ip_header[12..16]);
    let mut dst_ip = [0u8; 16];
    dst_ip[..4].copy_from_slice(&ip_header[16..20]);

    let l4_start = l3_start + ihl;
    let l4 = parse_l4(packet_data, l4_start, total_len - ihl, protocol, first_fragment)?;
    let packet = user_packet(
        IpVersion::V4,
        protocol,
        src_ip,
        dst_ip,
        total_len as u32,
        &l4,
        timestamp_us,
    );
    Some((packet, l4_start + l4.header_length as usize))
}

fn parse_ipv6(packet_data: &[u8], l3_start: usize, timestamp_us: u64) -> Option<(UserPacket, usize)> {
    let ip_header = packet_data.get(l3_start..l3_start + IPV6_HEADER_LEN)?;
    if ip_header[0] >> 4 != 6 {
        return None;
    }

    let mut src_ip = [0u8; 16];
    src_ip.copy_from_slice(&ip_header[8..24]);
    let mut dst_ip = [0u8; 16];
    dst_ip.copy_from_slice(&ip_header[24..40]);

    let payload_len = u16::from_be_bytes([ip_header[4], ip_header[5]]) as usize;
    let total_len = payload_len + IPV6_HEADER_LEN;
    if packet_data.len() < l3_start + total_len {
        return None;
    }

    let ext_start = l3_start + IPV6_HEADER_LEN;
    let (protocol, l4_start, first_fragment) =
        walk_ipv6_ext_headers(packet_data, ext_start, ip_header[IPV6_NEXT_HEADER_OFFSET])?;
    let transport_len = payload_len.checked_sub(l4_start - ext_start)?;
    let l4 = parse_l4(packet_data, l4_start, transport_len, protocol, first_fragment)?;
    let payload_start = l4_start + l4.header_length as usize;
    if payload_start > MAX_PAYLOAD_OFFSET {
        return None;
    }
    let packet = user_packet(
        IpVersion::V6,
        protocol,
        src_ip,
        dst_ip,
        total_len as u32,
        &l4,
        timestamp_us,
    );
    Some((packet, payload_start))
}

/// Userspace twin of the XDP extension-header walk: returns the upper-layer protocol, its header
/// offset and whether the packet is a first fragment, or `None` for truncated chains and
/// non-first fragments.
fn walk_ipv6_ext_headers(frame: &[u8], ext_start: usize, first: u8) -> Option<(u8, usize, bool)> {
    let mut next_hdr = first;
    let mut offset = ext_start;
    let mut first_fragment = false;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if !is_ipv6_ext_header(next_hdr) {
            return Some((next_hdr, offset, first_fragment));
        }
        let header = frame.get(offset..offset + 2)?;
        if next_hdr == IPV6_EXT_FRAGMENT {
            let fragment_field = read_be_u16(frame, offset + IPV6_FRAGMENT_FIELD_OFFSET)?;
            if fragment_field & IPV6_FRAGMENT_OFFSET_MASK != 0 {
                return None;
            }
            first_fragment |= fragment_field & IPV6_MORE_FRAGMENTS != 0;
        }
        offset += ipv6_ext_header_len(next_hdr, header[1]);
        next_hdr = header[0];
        if offset > MAX_PAYLOAD_OFFSET || offset > frame.len() {
            return None;
        }
    }
    (!is_ipv6_ext_header(next_hdr)).then_some((next_hdr, offset, first_fragment))
}

/// In a first fragment the UDP length covers the whole datagram and may exceed the bytes this
/// fragment carries; the transport length is then limited to those bytes.
fn parse_l4(
    packet_data: &[u8],
    l4_start: usize,
    transport_len: usize,
    protocol: u8,
    first_fragment: bool,
) -> Option<L4Header> {
    let transport = packet_data.get(l4_start..l4_start + transport_len)?;
    let src_port = read_be_u16(transport, 0)?;
    let dst_port = read_be_u16(transport, 2)?;
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_HEADER_LEN as usize {
                return None;
            }
            let data_offset = (transport[12] >> 4) as u16 * 4;
            if data_offset < TCP_MIN_HEADER_LEN || transport.len() < data_offset as usize {
                return None;
            }
            Some(L4Header {
                src_port,
                dst_port,
                tcp_flags: transport[13],
                tcp_window_size: read_be_u16(transport, 14)?,
                header_length: data_offset,
                transport_len: transport_len as u32,
            })
        }
        PROTO_UDP => {
            let udp_len = read_be_u16(transport, 4)? as usize;
            if udp_len < UDP_HEADER_LEN as usize || (udp_len > transport_len && !first_fragment) {
                return None;
            }
            Some(L4Header {
                src_port,
                dst_port,
                tcp_flags: 0,
                tcp_window_size: 0,
                header_length: UDP_HEADER_LEN,
                transport_len: udp_len.min(transport_len) as u32,
            })
        }
        _ => None,
    }
}

fn user_packet(
    ip_version: IpVersion,
    protocol: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    packet_length: u32,
    l4: &L4Header,
    timestamp_us: u64,
) -> UserPacket {
    UserPacket {
        ip_version,
        protocol,
        tcp_flags: l4.tcp_flags,
        src_ip,
        dst_ip,
        src_port: l4.src_port,
        dst_port: l4.dst_port,
        packet_length,
        payload_length: l4.transport_len.saturating_sub(l4.header_length as u32),
        header_length: l4.header_length,
        tcp_window_size: l4.tcp_window_size,
        timestamp_us,
        is_forward: false,
    }
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes.get(offset..offset + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMESTAMP_US: u64 = 1_700_000_000_000_000;

    fn parse_packet(packet_data: &[u8]) -> Option<(UserPacket, usize)> {
        parse_packet_at(packet_data, TEST_TIMESTAMP_US)
    }

    fn ipv4_tcp_frame(ihl_words: u8, total_len: u16, tcp_offset_words: u8, frame_len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; frame_len];
        frame[12] = 0x08;
        frame[13] = 0x00;

        let ip_start = ETHER_HEADER_END;
        frame[ip_start] = 0x40 | ihl_words;
        frame[ip_start + 2..ip_start + 4].copy_from_slice(&total_len.to_be_bytes());
        frame[ip_start + 9] = 6;
        frame[ip_start + 12..ip_start + 16].copy_from_slice(&[192, 0, 2, 1]);
        frame[ip_start + 16..ip_start + 20].copy_from_slice(&[198, 51, 100, 2]);

        let tcp_start = ip_start + usize::from(ihl_words) * 4;
        if frame.len() >= tcp_start + 20 {
            frame[tcp_start..tcp_start + 2].copy_from_slice(&443u16.to_be_bytes());
            frame[tcp_start + 2..tcp_start + 4].copy_from_slice(&8443u16.to_be_bytes());
            frame[tcp_start + 12] = tcp_offset_words << 4;
            frame[tcp_start + 13] = 0x18;
            frame[tcp_start + 14..tcp_start + 16].copy_from_slice(&1024u16.to_be_bytes());
        }
        frame
    }

    fn ipv4_udp_frame(total_len: u16, udp_len: u16, frame_len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; frame_len];
        frame[12] = 0x08;
        frame[13] = 0x00;

        let ip_start = ETHER_HEADER_END;
        frame[ip_start] = 0x45;
        frame[ip_start + 2..ip_start + 4].copy_from_slice(&total_len.to_be_bytes());
        frame[ip_start + 9] = 17;
        frame[ip_start + 12..ip_start + 16].copy_from_slice(&[192, 0, 2, 1]);
        frame[ip_start + 16..ip_start + 20].copy_from_slice(&[198, 51, 100, 2]);

        let udp_start = ip_start + IPV4_MIN_HEADER_LEN;
        if frame.len() >= udp_start + UDP_HEADER_LEN as usize {
            frame[udp_start..udp_start + 2].copy_from_slice(&53u16.to_be_bytes());
            frame[udp_start + 2..udp_start + 4].copy_from_slice(&5353u16.to_be_bytes());
            frame[udp_start + 4..udp_start + 6].copy_from_slice(&udp_len.to_be_bytes());
        }
        frame
    }

    fn ipv6_udp_frame(payload_len: u16, udp_len: u16, frame_len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; frame_len];
        frame[12] = 0x86;
        frame[13] = 0xdd;

        let ip_start = ETHER_HEADER_END;
        frame[ip_start] = 0x60;
        frame[ip_start + 4..ip_start + 6].copy_from_slice(&payload_len.to_be_bytes());
        frame[ip_start + 6] = 17;
        frame[ip_start + 7] = 64;
        frame[ip_start + 8..ip_start + 24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame[ip_start + 24..ip_start + 40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        let udp_start = ip_start + IPV6_HEADER_LEN;
        if frame.len() >= udp_start + UDP_HEADER_LEN as usize {
            frame[udp_start..udp_start + 2].copy_from_slice(&53u16.to_be_bytes());
            frame[udp_start + 2..udp_start + 4].copy_from_slice(&5353u16.to_be_bytes());
            frame[udp_start + 4..udp_start + 6].copy_from_slice(&udp_len.to_be_bytes());
        }
        frame
    }

    fn with_vlan_tags(mut frame: Vec<u8>, tpids: &[u16]) -> Vec<u8> {
        for (i, tpid) in tpids.iter().enumerate().rev() {
            let tci = 100 + i as u16;
            let mut tag = [0u8; VLAN_TAG_LEN];
            tag[..2].copy_from_slice(&tpid.to_be_bytes());
            tag[2..].copy_from_slice(&tci.to_be_bytes());
            frame.splice(ETHER_TYPE_OFFSET..ETHER_TYPE_OFFSET, tag);
        }
        frame
    }

    #[test]
    fn parses_802_1q_tagged_frame() {
        let frame = with_vlan_tags(ipv4_tcp_frame(5, 44, 5, ETHER_HEADER_END + 44), &[0x8100]);
        let (packet, payload_start) = parse_packet(&frame).expect("tagged IPv4 TCP packet");

        assert_eq!(packet.src_port, 443);
        assert_eq!(packet.dst_port, 8443);
        assert_eq!(
            payload_start,
            ETHER_HEADER_END + VLAN_TAG_LEN + IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN as usize
        );
    }

    #[test]
    fn parses_qinq_tagged_frame() {
        let frame = with_vlan_tags(ipv6_udp_frame(12, 12, ETHER_HEADER_END + 52), &[0x88a8, 0x8100]);
        let (packet, _) = parse_packet(&frame).expect("QinQ IPv6 UDP packet");

        assert_eq!(packet.ip_version, IpVersion::V6);
        assert_eq!(packet.dst_port, 5353);
    }

    #[test]
    fn rejects_more_vlan_tags_than_supported() {
        let frame = with_vlan_tags(
            ipv4_tcp_frame(5, 44, 5, ETHER_HEADER_END + 44),
            &[0x88a8, 0x8100, 0x8100],
        );

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_ipv4_header_shorter_than_minimum() {
        let frame = ipv4_tcp_frame(4, 40, 5, ETHER_HEADER_END + 40);

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_ipv4_total_length_beyond_received_frame() {
        let frame = ipv4_tcp_frame(5, 64, 5, ETHER_HEADER_END + 40);

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_tcp_data_offset_shorter_than_minimum() {
        let frame = ipv4_tcp_frame(5, 40, 4, ETHER_HEADER_END + 40);

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn parses_valid_ipv4_tcp_frame() {
        let frame = ipv4_tcp_frame(5, 44, 5, ETHER_HEADER_END + 44);
        let (packet, payload_start) = parse_packet(&frame).expect("valid IPv4 TCP packet");

        assert_eq!(packet.ip_version, IpVersion::V4);
        assert_eq!(packet.protocol, 6);
        assert_eq!(packet.src_port, 443);
        assert_eq!(packet.dst_port, 8443);
        assert_eq!(packet.packet_length, 44);
        assert_eq!(packet.payload_length, 4);
        assert_eq!(
            payload_start,
            ETHER_HEADER_END + IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN as usize
        );
    }

    #[test]
    fn parses_ipv4_udp_payload_from_udp_length() {
        let frame = ipv4_udp_frame(40, 12, ETHER_HEADER_END + 40);
        let (packet, payload_start) = parse_packet(&frame).expect("valid IPv4 UDP packet");

        assert_eq!(packet.protocol, 17);
        assert_eq!(packet.payload_length, 4);
        assert_eq!(
            payload_start,
            ETHER_HEADER_END + IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN as usize
        );
    }

    #[test]
    fn rejects_ipv4_udp_length_beyond_ip_payload() {
        let frame = ipv4_udp_frame(32, 20, ETHER_HEADER_END + 32);

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn parses_ipv6_udp_payload_from_udp_length() {
        let frame = ipv6_udp_frame(20, 12, ETHER_HEADER_END + IPV6_HEADER_LEN + 20);
        let (packet, payload_start) = parse_packet(&frame).expect("valid IPv6 UDP packet");

        assert_eq!(packet.ip_version, IpVersion::V6);
        assert_eq!(packet.protocol, 17);
        assert_eq!(packet.payload_length, 4);
        assert_eq!(
            payload_start,
            ETHER_HEADER_END + IPV6_HEADER_LEN + UDP_HEADER_LEN as usize
        );
    }

    #[test]
    fn rejects_ipv6_udp_length_beyond_payload() {
        let frame = ipv6_udp_frame(12, 20, ETHER_HEADER_END + IPV6_HEADER_LEN + 12);

        assert!(parse_packet(&frame).is_none());
    }

    /// IPv6 frame whose payload is `ext` followed by `l4`; `first` is the IPv6 next header.
    fn ipv6_frame(first: u8, ext: &[u8], l4: &[u8]) -> Vec<u8> {
        let mut frame = ipv6_udp_frame(0, 0, ETHER_HEADER_END + IPV6_HEADER_LEN);
        let ip_start = ETHER_HEADER_END;
        frame[ip_start + 4..ip_start + 6].copy_from_slice(&((ext.len() + l4.len()) as u16).to_be_bytes());
        frame[ip_start + 6] = first;
        frame.extend_from_slice(ext);
        frame.extend_from_slice(l4);
        frame
    }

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

    fn tcp_header() -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&22u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02;
        tcp
    }

    fn udp_datagram(udp_len: u16, carried_payload: usize) -> Vec<u8> {
        let mut udp = vec![0u8; UDP_HEADER_LEN as usize + carried_payload];
        udp[..2].copy_from_slice(&5353u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp
    }

    #[test]
    fn walks_ipv6_extension_headers_to_tcp() {
        let ext = [ext_header(60, 0), ext_header(43, 1), ext_header(6, 0)].concat();
        let frame = ipv6_frame(0, &ext, &tcp_header());
        let (packet, payload_start) = parse_packet(&frame).expect("IPv6 TCP behind extension headers");

        assert_eq!(packet.protocol, 6);
        assert_eq!(packet.dst_port, 22);
        assert_eq!(packet.tcp_flags, 0x02);
        assert_eq!(payload_start, ETHER_HEADER_END + IPV6_HEADER_LEN + ext.len() + 20);
    }

    #[test]
    fn parses_ipv6_first_fragment_udp_with_partial_datagram() {
        let frame = ipv6_frame(
            IPV6_EXT_FRAGMENT,
            &fragment_header(17, 0, true),
            &udp_datagram(3000, 16),
        );
        let (packet, _) = parse_packet(&frame).expect("first fragment");

        assert_eq!(packet.dst_port, 53);
        assert_eq!(packet.payload_length, 16);
    }

    #[test]
    fn rejects_ipv6_non_first_fragment() {
        let frame = ipv6_frame(IPV6_EXT_FRAGMENT, &fragment_header(6, 2, true), &tcp_header());

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_ipv6_chain_longer_than_walk_bound() {
        let mut ext = Vec::new();
        for _ in 0..MAX_IPV6_EXT_HEADERS {
            ext.extend_from_slice(&ext_header(60, 0));
        }
        ext.extend_from_slice(&ext_header(6, 0));
        let frame = ipv6_frame(60, &ext, &tcp_header());

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_ipv6_chain_padded_past_payload_bound() {
        let frame = ipv6_frame(60, &ext_header(17, 60), &udp_datagram(28, 20));

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn rejects_ipv4_non_first_fragment() {
        let mut frame = ipv4_tcp_frame(5, 44, 5, ETHER_HEADER_END + 44);
        frame[ETHER_HEADER_END + IPV4_FRAGMENT_FIELD_OFFSET + 1] = 3;

        assert!(parse_packet(&frame).is_none());
    }

    #[test]
    fn parses_ipv4_first_fragment_udp_with_partial_datagram() {
        let mut frame = ipv4_udp_frame(40, 1200, ETHER_HEADER_END + 40);
        frame[ETHER_HEADER_END + IPV4_FRAGMENT_FIELD_OFFSET..ETHER_HEADER_END + IPV4_FRAGMENT_FIELD_OFFSET + 2]
            .copy_from_slice(&IPV4_MORE_FRAGMENTS.to_be_bytes());
        let (packet, _) = parse_packet(&frame).expect("first fragment");

        assert_eq!(packet.dst_port, 5353);
        assert_eq!(packet.payload_length, 12);
    }
}
