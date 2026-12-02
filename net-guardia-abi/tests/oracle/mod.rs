use std::mem::MaybeUninit;

use arbitrary::{Result, Unstructured};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use net_guardia_abi::define::offset::{ETHER_TYPE_OFFSET, MAX_PAYLOAD_OFFSET, MAX_VLAN_TAGS, VLAN_TAG_LEN};
use net_guardia_abi::ebpf::dns::{DnsQueryScratch, encode_query_name};
use net_guardia_abi::ebpf::parsing::{HeaderChain, parse_packet};
use net_guardia_abi::model::dns_suffix::{
    DNS_LABEL_MARK, DNS_MAX_LABEL_LEN, DNS_MAX_NAME_LEN, DNS_SUFFIX_LEN, DnsSuffix, DnsWireName,
};
use net_guardia_abi::model::parsed_packet::ParsedPacket;

const STALE_BYTE: u8 = 0xa5;
const TPID_VLAN: u16 = 0x8100;
const TPID_QINQ: u16 = 0x88a8;
const TPID_LEGACY_QINQ: u16 = 0x9100;
const ETHER_TYPE_MACSEC: u16 = 0x88e5;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;
const UDP_HEADER_LEN: usize = 8;
const MAX_IPV6_EXT_HEADERS: usize = 6;

struct Parsed {
    chain: HeaderChain,
    packet: ParsedPacket,
}

struct Reference<'a> {
    version: u8,
    src: [u8; 16],
    dst: [u8; 16],
    protocol: u8,
    fragmented: bool,
    ipv6_ext_headers: usize,
    l4: Option<ReferenceL4<'a>>,
}

struct ReferenceL4<'a> {
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    payload_offset: usize,
    udp_payload: Option<&'a [u8]>,
}

pub fn check_input(input: &[u8]) {
    let Some((mode, rest)) = input.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        check_frame(rest);
    } else if let Ok(frame) = build_frame(&mut Unstructured::new(rest)) {
        check_frame(&frame);
    }
}

pub fn check_frame(frame: &[u8]) {
    let ours = parse(frame);
    if let Some(parsed) = &ours {
        check_invariants(frame, parsed);
    }
    if !tags_in_scope(frame) {
        return;
    }
    let Some(reference) = reference(frame) else {
        return;
    };
    let Some(parsed) = ours else {
        panic!(
            "reference parsed an IPv{} packet that the kernel parser skipped",
            reference.version
        );
    };
    compare(frame, &parsed, &reference);
}

fn parse(frame: &[u8]) -> Option<Parsed> {
    let mut slot = MaybeUninit::<ParsedPacket>::uninit();
    // SAFETY: every byte of the slot is written before it is read, mimicking a reused per-CPU slot.
    let mut packet = unsafe {
        slot.as_mut_ptr().write_bytes(STALE_BYTE, 1);
        slot.assume_init()
    };
    let start = frame.as_ptr() as usize;
    // SAFETY: start..start + len is the frame slice and packet is a valid, exclusive target.
    let chain = unsafe { parse_packet(start, start + frame.len(), &mut packet) }?;
    Some(Parsed { chain, packet })
}

fn check_invariants(frame: &[u8], parsed: &Parsed) {
    let p = &parsed.packet;
    assert!(p.ip_version == 4 || p.ip_version == 6, "ip_version {}", p.ip_version);
    let offset = p.payload_offset as usize;
    if parsed.chain == HeaderChain::Truncated || offset == 0 {
        assert_eq!(
            (p.src_port, p.dst_port, p.tcp_flags, p.payload_offset, p.payload_length),
            (0, 0, 0, 0, 0)
        );
        return;
    }
    assert!(
        offset <= MAX_PAYLOAD_OFFSET,
        "payload_offset {offset} above {MAX_PAYLOAD_OFFSET}"
    );
    assert!(
        offset <= frame.len(),
        "payload_offset {offset} past frame end {}",
        frame.len()
    );
    assert!(
        p.protocol == PROTO_TCP || p.protocol == PROTO_UDP,
        "ports set for protocol {}",
        p.protocol
    );
}

fn tags_in_scope(frame: &[u8]) -> bool {
    let mut at = ETHER_TYPE_OFFSET;
    for _ in 0..=MAX_VLAN_TAGS {
        let Some(bytes) = frame.get(at..at + 2) else {
            return true;
        };
        match u16::from_be_bytes([bytes[0], bytes[1]]) {
            TPID_VLAN | TPID_QINQ => at += VLAN_TAG_LEN,
            TPID_LEGACY_QINQ | ETHER_TYPE_MACSEC => return false,
            _ => return true,
        }
    }
    false
}

fn reference(frame: &[u8]) -> Option<Reference<'_>> {
    let sliced = SlicedPacket::from_ethernet(frame).ok()?;
    let (version, src, dst, payload, ipv6_ext_headers) = match sliced.net.as_ref()? {
        NetSlice::Ipv4(ipv4) => {
            let header = ipv4.header();
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&header.source());
            dst[..4].copy_from_slice(&header.destination());
            if ipv4.extensions().auth.is_some() {
                return Some(Reference {
                    version: 4,
                    src,
                    dst,
                    protocol: header.protocol().0,
                    fragmented: ipv4.payload().fragmented,
                    ipv6_ext_headers: 0,
                    l4: None,
                });
            }
            (4, src, dst, ipv4.payload(), 0)
        }
        NetSlice::Ipv6(ipv6) => {
            let header = ipv6.header();
            if header.payload_length() == 0 {
                return None;
            }
            let ext_count = ipv6.extensions().clone().into_iter().count();
            (6, header.source(), header.destination(), ipv6.payload(), ext_count)
        }
        NetSlice::Arp(_) => return None,
    };
    let l4 = match sliced.transport.as_ref() {
        Some(TransportSlice::Tcp(tcp)) => Some(ReferenceL4 {
            src_port: tcp.source_port(),
            dst_port: tcp.destination_port(),
            tcp_flags: tcp.header_slice()[13],
            payload_offset: end_offset(frame, tcp.header_slice()),
            udp_payload: None,
        }),
        Some(TransportSlice::Udp(udp)) if version == 6 || udp.length() as usize >= UDP_HEADER_LEN => {
            Some(ReferenceL4 {
                src_port: udp.source_port(),
                dst_port: udp.destination_port(),
                tcp_flags: 0,
                payload_offset: end_offset(frame, udp.header_slice()),
                udp_payload: Some(udp.payload()),
            })
        }
        _ => None,
    };
    Some(Reference {
        version,
        src,
        dst,
        protocol: payload.ip_number.0,
        fragmented: payload.fragmented,
        ipv6_ext_headers,
        l4,
    })
}

fn end_offset(frame: &[u8], header: &[u8]) -> usize {
    header.as_ptr() as usize - frame.as_ptr() as usize + header.len()
}

fn compare(frame: &[u8], parsed: &Parsed, reference: &Reference<'_>) {
    let p = &parsed.packet;
    assert_eq!(p.ip_version, reference.version, "ip version");
    let addr_len = if reference.version == 4 { 4 } else { 16 };
    assert_eq!(p.src_ip[..addr_len], reference.src[..addr_len], "source address");
    assert_eq!(p.dst_ip[..addr_len], reference.dst[..addr_len], "destination address");
    if reference.fragmented || reference.ipv6_ext_headers > MAX_IPV6_EXT_HEADERS {
        return;
    }
    if parsed.chain == HeaderChain::Complete {
        assert_eq!(p.protocol, reference.protocol, "protocol after extension headers");
    }
    let Some(l4) = &reference.l4 else {
        return;
    };
    if l4.payload_offset > MAX_PAYLOAD_OFFSET {
        return;
    }
    assert_eq!(
        parsed.chain,
        HeaderChain::Complete,
        "reference found ports the kernel parser dropped"
    );
    assert_eq!(
        (p.src_port, p.dst_port, p.tcp_flags, p.payload_offset as usize),
        (l4.src_port, l4.dst_port, l4.tcp_flags, l4.payload_offset),
        "transport header"
    );
    if let Some(udp_payload) = l4.udp_payload {
        compare_dns(frame, p, udp_payload);
    }
}

fn compare_dns(frame: &[u8], packet: &ParsedPacket, udp_payload: &[u8]) {
    let mut suffix = DnsSuffix::zeroed();
    let mut scratch = DnsQueryScratch {
        name: DnsWireName::zeroed(),
    };
    let start = frame.as_ptr() as usize;
    let ours = encode_query_name(start, start + frame.len(), packet, &mut scratch, &mut suffix);
    let expected = if packet.dst_port == DNS_PORT {
        reference_dns_key(udp_payload)
    } else {
        None
    };
    match (ours, expected) {
        (None, None) => {}
        (Some(bits), Some(key)) => {
            assert_eq!(bits as usize, key.len() * 8, "dns key length");
            assert_eq!(&suffix.data[..key.len()], key.as_slice(), "dns key bytes");
        }
        (ours, expected) => panic!("dns key mismatch: kernel {ours:?}, reference {expected:?}"),
    }
}

fn reference_dns_key(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() <= DNS_HEADER_LEN || payload[2] & 0x80 != 0 || payload[4..6] == [0, 0] {
        return None;
    }
    let name = &payload[DNS_HEADER_LEN..payload.len().min(DNS_HEADER_LEN + DNS_MAX_NAME_LEN)];
    let mut labels = Vec::new();
    let mut pos = 0;
    loop {
        let len = *name.get(pos)? as usize;
        if len == 0 {
            break;
        }
        if len > DNS_MAX_LABEL_LEN || pos + 1 + len >= DNS_MAX_NAME_LEN {
            return None;
        }
        labels.push(name.get(pos + 1..pos + 1 + len)?);
        pos += 1 + len;
    }
    if labels.is_empty() {
        return None;
    }
    let mut key = vec![0];
    for label in labels.iter().rev() {
        key.extend(label.iter().rev().map(u8::to_ascii_lowercase));
        key.push(label.len() as u8 | DNS_LABEL_MARK);
    }
    key.truncate(DNS_SUFFIX_LEN);
    Some(key)
}

pub fn build_frame(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&u.arbitrary::<[u8; 12]>()?);
    for _ in 0..u.int_in_range(0..=3)? {
        let tpid = *u.choose(&[TPID_VLAN, TPID_QINQ, TPID_LEGACY_QINQ])?;
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&u.arbitrary::<[u8; 2]>()?);
    }
    let other: u8 = u.arbitrary()?;
    let l4_proto = *u.choose(&[PROTO_TCP, PROTO_UDP, PROTO_UDP, 1, 58, other])?;
    let l4 = build_l4(u, l4_proto)?;
    if u.ratio(1, 2)? {
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        build_ipv4(u, &mut frame, l4_proto, &l4)?;
    } else {
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        build_ipv6(u, &mut frame, l4_proto, &l4)?;
    }
    mutate(u, &mut frame)?;
    Ok(frame)
}

fn build_ipv4(u: &mut Unstructured<'_>, frame: &mut Vec<u8>, proto: u8, l4: &[u8]) -> Result<()> {
    let ihl = if u.ratio(3, 4)? { 5 } else { u.int_in_range(5..=15)? };
    let total_len = (ihl as usize * 4 + l4.len()) as u16;
    let total_len = if u.ratio(7, 8)? { total_len } else { u.arbitrary()? };
    let fragment: u16 = match u.int_in_range(0..=5)? {
        0 => 0x2000,
        1 => u.int_in_range(1..=0x1fff)?,
        2 => u.arbitrary()?,
        _ => 0x4000,
    };
    frame.push(0x40 | ihl);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&fragment.to_be_bytes());
    frame.extend_from_slice(&[64, proto, 0, 0]);
    frame.extend_from_slice(&u.arbitrary::<[u8; 8]>()?);
    for _ in 5..ihl {
        frame.extend_from_slice(&u.arbitrary::<[u8; 4]>()?);
    }
    frame.extend_from_slice(l4);
    Ok(())
}

fn build_ipv6(u: &mut Unstructured<'_>, frame: &mut Vec<u8>, proto: u8, l4: &[u8]) -> Result<()> {
    let mut chain = Vec::new();
    let mut next = proto;
    let ext_count = if u.ratio(1, 2)? { 0 } else { u.int_in_range(1..=8)? };
    let mut headers: Vec<Vec<u8>> = Vec::new();
    for _ in 0..ext_count {
        let kind = *u.choose(&[0u8, 43, 44, 51, 60])?;
        let header = match kind {
            44 => {
                let field: u16 = match u.int_in_range(0..=3)? {
                    0 => 0x0001,
                    1 => u.int_in_range(1..=0x1fff)? << 3,
                    _ => 0,
                };
                let mut h = vec![next, 0];
                h.extend_from_slice(&field.to_be_bytes());
                h.extend_from_slice(&u.arbitrary::<[u8; 4]>()?);
                h
            }
            51 => {
                let units = u.int_in_range(1..=4)?;
                let mut h = vec![next, units];
                h.resize((units as usize + 2) * 4, 0);
                h
            }
            _ => {
                let units = u.int_in_range(0..=3)?;
                let mut h = vec![next, units];
                h.resize((units as usize + 1) * 8, 0);
                h
            }
        };
        headers.push(header);
        next = kind;
    }
    for header in headers.iter().rev() {
        chain.extend_from_slice(header);
    }
    let payload_len = (chain.len() + l4.len()) as u16;
    let payload_len = if u.ratio(7, 8)? { payload_len } else { u.arbitrary()? };
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&[next, 64]);
    frame.extend_from_slice(&u.arbitrary::<[u8; 32]>()?);
    frame.extend_from_slice(&chain);
    frame.extend_from_slice(l4);
    Ok(())
}

fn build_l4(u: &mut Unstructured<'_>, proto: u8) -> Result<Vec<u8>> {
    let payload = if proto == PROTO_UDP && u.ratio(1, 2)? {
        build_dns(u)?
    } else {
        arbitrary_bytes(u, 64)?
    };
    let mut l4 = Vec::new();
    match proto {
        PROTO_TCP => {
            let words: u8 = if u.ratio(3, 4)? { 5 } else { u.int_in_range(0..=15)? };
            l4.extend_from_slice(&u.arbitrary::<[u8; 12]>()?);
            l4.push(words << 4);
            l4.push(u.arbitrary()?);
            l4.extend_from_slice(&u.arbitrary::<[u8; 6]>()?);
            for _ in 5..words.max(5) {
                l4.extend_from_slice(&u.arbitrary::<[u8; 4]>()?);
            }
        }
        PROTO_UDP => {
            let src: u16 = u.arbitrary()?;
            let dst = if u.ratio(1, 2)? { DNS_PORT } else { u.arbitrary()? };
            let len = (8 + payload.len()) as u16;
            let len = if u.ratio(7, 8)? { len } else { u.arbitrary()? };
            l4.extend_from_slice(&src.to_be_bytes());
            l4.extend_from_slice(&dst.to_be_bytes());
            l4.extend_from_slice(&len.to_be_bytes());
            l4.extend_from_slice(&[0, 0]);
        }
        _ => {}
    }
    l4.extend_from_slice(&payload);
    Ok(l4)
}

fn build_dns(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    let flags = if u.ratio(7, 8)? { 0x01 } else { u.arbitrary()? };
    let qdcount: u16 = if u.ratio(7, 8)? { 1 } else { u.arbitrary()? };
    let mut dns = vec![0x12, 0x34, flags, 0];
    dns.extend_from_slice(&qdcount.to_be_bytes());
    dns.extend_from_slice(&[0; 6]);
    for _ in 0..u.int_in_range(0..=40)? {
        let len = if u.ratio(15, 16)? {
            u.int_in_range(1..=20)?
        } else {
            u.arbitrary::<u8>()?
        };
        dns.push(len);
        for _ in 0..len.min(DNS_MAX_LABEL_LEN as u8) {
            dns.push(*u.choose(b"abcXYZ09-")?);
        }
    }
    dns.push(0);
    dns.extend_from_slice(&[0, 1, 0, 1]);
    Ok(dns)
}

fn arbitrary_bytes(u: &mut Unstructured<'_>, max: usize) -> Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

fn mutate(u: &mut Unstructured<'_>, frame: &mut Vec<u8>) -> Result<()> {
    if u.ratio(1, 4)? {
        let cut = u.int_in_range(0..=frame.len())?;
        frame.truncate(cut);
    }
    if !frame.is_empty() && u.ratio(1, 4)? {
        for _ in 0..u.int_in_range(1..=3)? {
            let at = u.int_in_range(0..=frame.len() - 1)?;
            frame[at] = u.arbitrary()?;
        }
    }
    Ok(())
}
