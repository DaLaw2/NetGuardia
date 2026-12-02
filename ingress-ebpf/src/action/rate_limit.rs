use aya_ebpf::btf_maps::{Array, LruHashMap};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::btf_map;
use net_guardia_abi::define::drop_reason::*;
use net_guardia_abi::define::setting::*;
use net_guardia_abi::define::tcp_flags::*;
use net_guardia_abi::model::ip_address::{IPv4, IPv6, IpVersion};
use net_guardia_abi::model::parsed_packet::ParsedPacket;
use net_guardia_abi::model::rate_limit::{RateLimitSettings, RateState, SourceRates};
use network_types::ip::IpProto;

#[btf_map]
static RATE_LIMIT_CONFIG: Array<RateLimitSettings, 1> = Array::new();
#[btf_map]
static IPV4_RATE_MAP: LruHashMap<IPv4, SourceRates, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV6_RATE_MAP: LruHashMap<IPv6, SourceRates, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();

const IDLE: RateState = RateState {
    count: 0,
    window_start: 0,
};

pub fn should_drop(pkt: &ParsedPacket) -> Option<u8> {
    match pkt.ip_version {
        value if value == IpVersion::V4.as_u8() => source_should_drop(&IPV4_RATE_MAP, &pkt.src_ip_v4(), pkt),
        value if value == IpVersion::V6.as_u8() => source_should_drop(&IPV6_RATE_MAP, &pkt.src_ip_v6(), pkt),
        _ => None,
    }
}

#[inline(always)]
fn source_should_drop<K>(
    map: &LruHashMap<K, SourceRates, { MAX_TRACKED_IPS as usize }>,
    key: &K,
    pkt: &ParsedPacket,
) -> Option<u8> {
    let now = unsafe { bpf_ktime_get_ns() };
    let syn = pkt.protocol == IpProto::Tcp as u8 && pkt.tcp_flags & (TCP_SYN | TCP_ACK) == TCP_SYN;
    let udp = pkt.protocol == IpProto::Udp as u8;
    let dns = udp && pkt.dst_port == 53;

    let Some(rates) = map.get_ptr_mut(key) else {
        let fresh = RateState {
            count: 1,
            window_start: now,
        };
        let rates = SourceRates {
            packet: fresh,
            syn: if syn { fresh } else { IDLE },
            udp: if udp { fresh } else { IDLE },
            dns: if dns { fresh } else { IDLE },
        };
        let _ = map.insert(key, &rates, 0);
        return None;
    };

    let settings = RATE_LIMIT_CONFIG.get(0).copied().unwrap_or_default();
    let window = or_default(settings.window_ns, DEFAULT_WINDOW_NS);
    let rates = unsafe { &mut *rates };
    if exceeded(
        &mut rates.packet,
        now,
        window,
        or_default(settings.packet, DEFAULT_PACKET_RATE),
    ) {
        return Some(DROP_REASON_RATE_LIMIT_PKT);
    }
    if syn && exceeded(&mut rates.syn, now, window, or_default(settings.syn, DEFAULT_SYN_RATE)) {
        return Some(DROP_REASON_RATE_LIMIT_SYN);
    }
    if udp && exceeded(&mut rates.udp, now, window, or_default(settings.udp, DEFAULT_UDP_RATE)) {
        return Some(DROP_REASON_RATE_LIMIT_UDP);
    }
    if dns && exceeded(&mut rates.dns, now, window, or_default(settings.dns, DEFAULT_DNS_RATE)) {
        return Some(DROP_REASON_RATE_LIMIT_DNS);
    }
    None
}

#[inline(always)]
fn or_default(value: u64, default: u64) -> u64 {
    if value > 0 { value } else { default }
}

#[inline(always)]
fn exceeded(state: &mut RateState, now: u64, window: u64, limit: u64) -> bool {
    if state.count == 0 || now - state.window_start >= window {
        state.count = 1;
        state.window_start = now;
        return false;
    }
    state.count += 1;
    state.count > limit
}
