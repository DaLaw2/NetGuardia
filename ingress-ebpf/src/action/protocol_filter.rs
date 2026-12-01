use core::slice;

use aya_ebpf::macros::map;
use aya_ebpf::maps::HashMap;
use net_guardia_abi::define::offset::MAX_PAYLOAD_OFFSET;
use net_guardia_abi::define::setting::MAX_RULES;
use net_guardia_abi::define::tcp_flags::*;
use net_guardia_abi::model::http_method::HttpMethodBitmap;
use net_guardia_abi::model::ip_address::*;
use net_guardia_abi::model::parsed_packet::ParsedPacket;
use network_types::ip::IpProto;

#[map]
static IPV4_HTTP_SERVICE: HashMap<AddrPortV4, HttpMethodBitmap> = HashMap::with_max_entries(MAX_RULES as u32, 0);
#[map]
static IPV6_HTTP_SERVICE: HashMap<AddrPortV6, HttpMethodBitmap> = HashMap::with_max_entries(MAX_RULES as u32, 0);

pub fn ipv4_service_rule_violation(start: usize, end: usize, pkt: &ParsedPacket) -> bool {
    http_service_violation(start, end, pkt, &IPV4_HTTP_SERVICE, &pkt.dst_addr_v4())
}

pub fn ipv6_service_rule_violation(start: usize, end: usize, pkt: &ParsedPacket) -> bool {
    http_service_violation(start, end, pkt, &IPV6_HTTP_SERVICE, &pkt.dst_addr_v6())
}

#[inline(always)]
fn http_service_violation<K>(
    start: usize,
    end: usize,
    pkt: &ParsedPacket,
    map: &HashMap<K, HttpMethodBitmap>,
    destination: &K,
) -> bool {
    match map.get_ptr_mut(destination) {
        Some(allow_method) => {
            if pkt.protocol != IpProto::Tcp as u8 {
                return false;
            }
            if pkt.tcp_flags & (TCP_SYN | TCP_RST | TCP_FIN) != 0 {
                return false;
            }
            if pkt.tcp_flags & (TCP_PSH | TCP_ACK) != (TCP_PSH | TCP_ACK) {
                return false;
            }
            let payload_offset = pkt.payload_offset as usize;
            if payload_offset == 0 || payload_offset > MAX_PAYLOAD_OFFSET {
                return false;
            }
            match get_http_request_method(start, end, payload_offset) {
                Some(http_method) => unsafe { *allow_method & http_method == 0 },
                None => false,
            }
        }
        None => false,
    }
}

#[inline(always)]
fn get_http_request_method(start: usize, end: usize, offset: usize) -> Option<HttpMethodBitmap> {
    if start + offset + 8 > end {
        return None;
    }
    let data = unsafe { slice::from_raw_parts((start + offset) as *const u8, 8) };
    match &data[..4] {
        b"GET " => Some(1 << 0),
        b"POST" if &data[4..5] == b" " => Some(1 << 1),
        b"PUT " => Some(1 << 2),
        b"DELE" if &data[4..7] == b"TE " => Some(1 << 3),
        b"HEAD" if &data[4..5] == b" " => Some(1 << 4),
        b"OPTI" if &data[4..8] == b"ONS " => Some(1 << 5),
        b"PATC" if &data[4..6] == b"H " => Some(1 << 6),
        b"TRAC" if &data[4..6] == b"E " => Some(1 << 7),
        b"CONN" if &data[4..8] == b"ECT " => Some(1 << 8),
        _ => None,
    }
}
