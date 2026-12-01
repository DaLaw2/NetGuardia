use network_types::ip::IpProto;

use crate::define::offset::MAX_PAYLOAD_OFFSET;
use crate::model::dns_suffix::{DNS_MAX_NAME_LEN, DnsLabelOffsets, DnsSuffix, DnsWireName};
use crate::model::parsed_packet::ParsedPacket;

const DNS_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;
const DNS_FLAGS_OFFSET: usize = 2;
const DNS_QDCOUNT_OFFSET: usize = 4;
const DNS_RESPONSE_FLAG: u8 = 0x80;
/// Keeps payload offsets provably bounded for the verifier; covers [`MAX_PAYLOAD_OFFSET`].
const PAYLOAD_OFFSET_MASK: usize = 0x1ff;
const _: () = assert!(MAX_PAYLOAD_OFFSET <= PAYLOAD_OFFSET_MASK);

/// Working memory for [`encode_query_name`]; the XDP programs keep it in a per-CPU map.
#[repr(C)]
pub struct DnsQueryScratch {
    pub name: DnsWireName,
    pub labels: DnsLabelOffsets,
}

/// Encodes the question name of a DNS query over UDP into `suffix` and returns its trie prefix
/// length in bits, or `None` when the packet is not a well-formed query. `pkt` must describe the
/// frame between `start` and `end`; every read is checked against `end` and the UDP payload.
///
/// The name is first copied out of the packet in one straight loop, so the label walk in
/// [`DnsSuffix::encode`] works on map memory and never forks verifier states on packet bounds.
#[inline(always)]
pub fn encode_query_name(
    start: usize,
    end: usize,
    pkt: &ParsedPacket,
    scratch: &mut DnsQueryScratch,
    suffix: &mut DnsSuffix,
) -> Option<u32> {
    if pkt.protocol != IpProto::Udp as u8 || pkt.dst_port != DNS_PORT {
        return None;
    }
    let payload_offset = pkt.payload_offset as usize;
    let payload_len = pkt.payload_length as usize;
    if payload_offset == 0 || payload_offset > MAX_PAYLOAD_OFFSET || payload_len <= DNS_HEADER_LEN {
        return None;
    }

    let dns = start + (payload_offset & PAYLOAD_OFFSET_MASK);
    if dns + DNS_HEADER_LEN > end {
        return None;
    }
    let (flags, qd_hi, qd_lo) = unsafe {
        (
            *((dns + DNS_FLAGS_OFFSET) as *const u8),
            *((dns + DNS_QDCOUNT_OFFSET) as *const u8),
            *((dns + DNS_QDCOUNT_OFFSET + 1) as *const u8),
        )
    };
    if flags & DNS_RESPONSE_FLAG != 0 || (qd_hi == 0 && qd_lo == 0) {
        return None;
    }

    let qname = dns + DNS_HEADER_LEN;
    let limit = (payload_len - DNS_HEADER_LEN).min(DNS_MAX_NAME_LEN);
    let mut copied = 0u32;
    for (index, slot) in scratch.name.data.iter_mut().take(DNS_MAX_NAME_LEN).enumerate() {
        let addr = qname + index;
        if index >= limit || addr + 1 > end {
            break;
        }
        *slot = unsafe { *(addr as *const u8) };
        copied = index as u32 + 1;
    }
    scratch.name.len = copied;
    suffix.encode(&mut scratch.labels, &mut scratch.name)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::ebpf::parsing::parse_packet;

    fn dns_query_frame(name: &[u8], flags: u8) -> Vec<u8> {
        let mut dns = std::vec![0x12, 0x34, flags, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(name);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let udp_len = (8 + dns.len()) as u16;
        let ip_len = 20 + udp_len;

        let mut frame = std::vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
        frame.extend_from_slice(&ip_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 53]);
        frame.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35]);
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&dns);
        frame
    }

    fn encode_frame(frame: &[u8]) -> Option<(DnsSuffix, u32)> {
        let mut pkt = unsafe { core::mem::zeroed::<ParsedPacket>() };
        let start = frame.as_ptr() as usize;
        let end = start + frame.len();
        unsafe { parse_packet(start, end, &mut pkt) }?;
        let mut suffix = DnsSuffix::zeroed();
        let mut scratch = DnsQueryScratch {
            name: DnsWireName::zeroed(),
            labels: DnsLabelOffsets::zeroed(),
        };
        let bits = encode_query_name(start, end, &pkt, &mut scratch, &mut suffix)?;
        Some((suffix, bits))
    }

    #[test]
    fn query_name_is_encoded_from_the_frame() {
        let (suffix, bits) = encode_frame(&dns_query_frame(b"\x04EVIL\x07example\x03com\x00", 0x01)).expect("query");

        assert_eq!(bits, 17 * 8);
        assert_eq!(&suffix.data[..17], b"\x03com\x07example\x04evil");
    }

    #[test]
    fn responses_and_truncated_names_are_ignored() {
        assert!(encode_frame(&dns_query_frame(b"\x04evil\x03com\x00", 0x81)).is_none());

        let mut frame = dns_query_frame(b"\x04evil\x03com\x00", 0x01);
        frame.truncate(frame.len() - 8);
        assert!(encode_frame(&frame).is_none());
    }

    #[test]
    fn query_behind_ipv6_extension_headers_is_encoded() {
        let ipv4 = dns_query_frame(b"\x04evil\x03com\x00", 0x01);
        let udp = &ipv4[14 + 20..];
        // Hop-by-Hop (8 bytes) -> Destination Options (16 bytes) -> UDP.
        let mut ext = std::vec![60, 0, 0, 0, 0, 0, 0, 0, 17, 1];
        ext.resize(8 + 16, 0);

        let mut frame = std::vec![0u8; 12];
        frame.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
        frame.extend_from_slice(&((ext.len() + udp.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 64]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
        frame.extend_from_slice(&ext);
        frame.extend_from_slice(udp);

        let (suffix, bits) = encode_frame(&frame).expect("query");
        assert_eq!(bits, 9 * 8);
        assert_eq!(&suffix.data[..9], b"\x03com\x04evil");
    }
}
