use core::mem::size_of;
use core::ptr;

use network_types::ip::{IpProto, Ipv4Hdr, Ipv6Hdr};
use network_types::tcp::TcpHdr;
use network_types::udp::UdpHdr;

use crate::define::offset::*;
use crate::model::ip_address::IpVersion;
use crate::model::parsed_packet::ParsedPacket;

/// Parses the frame between `start` and `end` into `target`.
///
/// # Safety
///
/// `start..end` must be the readable bytes of one frame and `target` must be valid for writes.
pub unsafe fn parse_packet(start: usize, end: usize, target: *mut ParsedPacket) -> Option<()> {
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
unsafe fn parse_ipv4_packet(start: usize, end: usize, l3_start: usize, target: *mut ParsedPacket) -> Option<()> {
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

        let t = &mut *target;
        ptr::copy_nonoverlapping(ipv4.src_addr.as_ptr(), t.src_ip.as_mut_ptr(), 4);
        ptr::copy_nonoverlapping(ipv4.dst_addr.as_ptr(), t.dst_ip.as_mut_ptr(), 4);
        t.packet_length = ip_total_len as u32;
        t.ip_version = IpVersion::V4.as_u8();
        t.protocol = ipv4.proto;
        fill_l4(start, end, l4_start, transport_len, ipv4.proto, t);
    }

    Some(())
}

#[inline(always)]
unsafe fn parse_ipv6_packet(start: usize, end: usize, l3_start: usize, target: *mut ParsedPacket) -> Option<()> {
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
        fill_l4(start, end, l3_start + IPV6_HEADER_LEN, payload_len, ipv6.next_hdr, t);
    }

    Some(())
}

/// A malformed or unknown L4 header leaves ports/flags zeroed instead of failing the whole
/// parse, so address-based ACL, geo and rate-limit rules still apply to the packet.
#[inline(always)]
unsafe fn fill_l4(start: usize, end: usize, l4_start: usize, transport_len: usize, proto: u8, t: &mut ParsedPacket) {
    let l4 = unsafe {
        match proto {
            value if value == IpProto::Tcp as u8 => parse_tcp(start, end, l4_start, transport_len),
            value if value == IpProto::Udp as u8 => parse_udp(start, end, l4_start, transport_len),
            _ => None,
        }
    };
    match l4 {
        Some((src_port, dst_port, tcp_flags, l4_header_len, transport_len)) => {
            t.payload_length = (transport_len as u32).saturating_sub(l4_header_len as u32);
            t.src_port = src_port;
            t.dst_port = dst_port;
            t.tcp_flags = tcp_flags;
            t.payload_offset = (l4_start + l4_header_len) as u16;
        }
        None => {
            t.payload_length = 0;
            t.src_port = 0;
            t.dst_port = 0;
            t.tcp_flags = 0;
            t.payload_offset = 0;
        }
    }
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
    if start + tcp_start + size_of::<TcpHdr>() > end {
        return None;
    }
    if transport_len < size_of::<TcpHdr>() {
        return None;
    }

    unsafe {
        let tcp = &*((start + tcp_start) as *const TcpHdr);
        let data_offset = (*((start + tcp_start + 12) as *const u8) >> 4) as usize;
        if !(5..=15).contains(&data_offset) {
            return None;
        }
        let header_len = data_offset * 4;
        if header_len > transport_len || start + tcp_start + header_len > end {
            return None;
        }
        let flags = *((start + tcp_start + 13) as *const u8);
        Some((
            u16::from_be_bytes(tcp.source),
            u16::from_be_bytes(tcp.dest),
            flags,
            header_len,
            transport_len,
        ))
    }
}

#[inline(always)]
unsafe fn parse_udp(
    start: usize,
    end: usize,
    udp_start: usize,
    transport_len: usize,
) -> Option<(u16, u16, u8, usize, usize)> {
    if start + udp_start + size_of::<UdpHdr>() > end {
        return None;
    }
    if transport_len < size_of::<UdpHdr>() {
        return None;
    }

    let udp = unsafe { &*((start + udp_start) as *const UdpHdr) };
    let udp_len = udp.len() as usize;
    if udp_len < size_of::<UdpHdr>() || udp_len > transport_len {
        return None;
    }
    Some((udp.src_port(), udp.dst_port(), 0u8, 8usize, udp_len))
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

    fn parse(frame: &[u8]) -> Option<ParsedPacket> {
        let mut packet = unsafe { core::mem::zeroed::<ParsedPacket>() };
        let start = frame.as_ptr() as usize;
        unsafe { parse_packet(start, start + frame.len(), &mut packet) }.map(|()| packet)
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
}
