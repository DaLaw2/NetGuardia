use aya_ebpf::btf_maps::{Array, LruHashMap};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::btf_map;
use net_guardia_abi::define::drop_reason::*;
use net_guardia_abi::define::rate_limit::*;
use net_guardia_abi::define::setting::*;
use net_guardia_abi::define::tcp_flags::*;
use net_guardia_abi::model::ip_address::{IPv4, IPv6, IpVersion};
use net_guardia_abi::model::parsed_packet::ParsedPacket;
use net_guardia_abi::model::rate_limit::RateState;
use network_types::ip::IpProto;

#[btf_map]
static RATE_LIMIT_CONFIG: Array<u64, 5> = Array::new();
#[btf_map]
static IPV4_PACKET_RATE_MAP: LruHashMap<IPv4, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV6_PACKET_RATE_MAP: LruHashMap<IPv6, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV4_SYN_RATE_MAP: LruHashMap<IPv4, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV6_SYN_RATE_MAP: LruHashMap<IPv6, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV4_UDP_RATE_MAP: LruHashMap<IPv4, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV6_UDP_RATE_MAP: LruHashMap<IPv6, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV4_DNS_RATE_MAP: LruHashMap<IPv4, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();
#[btf_map]
static IPV6_DNS_RATE_MAP: LruHashMap<IPv6, RateState, { MAX_TRACKED_IPS as usize }> = LruHashMap::new();

pub fn should_drop(pkt: &ParsedPacket) -> Option<u8> {
    match pkt.ip_version {
        value if value == IpVersion::V4.as_u8() => ipv4_should_drop(pkt),
        value if value == IpVersion::V6.as_u8() => ipv6_should_drop(pkt),
        _ => None,
    }
}

#[inline(always)]
fn get_config(index: u32, default: u64) -> u64 {
    RATE_LIMIT_CONFIG
        .get(index)
        .copied()
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

#[inline(always)]
fn is_syn_only(pkt: &ParsedPacket) -> bool {
    pkt.protocol == IpProto::Tcp as u8 && (pkt.tcp_flags & TCP_SYN != 0) && (pkt.tcp_flags & TCP_ACK == 0)
}

#[inline(always)]
fn check_rate<K>(
    map: &LruHashMap<K, RateState, { MAX_TRACKED_IPS as usize }>,
    key: &K,
    now: u64,
    window: u64,
    limit: u64,
) -> bool {
    unsafe {
        if let Some(state) = map.get_ptr_mut(key) {
            if now - (*state).window_start >= window {
                (*state).count = 1;
                (*state).window_start = now;
            } else {
                (*state).count += 1;
                if (*state).count > limit {
                    return true;
                }
            }
        } else {
            let new_state = RateState {
                count: 1,
                window_start: now,
            };
            let _ = map.insert(key, &new_state, 0);
        }
    }
    false
}

#[inline(always)]
fn ipv4_should_drop(pkt: &ParsedPacket) -> Option<u8> {
    let now = unsafe { bpf_ktime_get_ns() };
    let window = get_config(CFG_WINDOW_NS, DEFAULT_WINDOW_NS);
    let src_ip = pkt.src_ip_v4();

    if check_rate(
        &IPV4_PACKET_RATE_MAP,
        &src_ip,
        now,
        window,
        get_config(CFG_PACKET_RATE, DEFAULT_PACKET_RATE),
    ) {
        return Some(DROP_REASON_RATE_LIMIT_PKT);
    }

    if is_syn_only(pkt)
        && check_rate(
            &IPV4_SYN_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_SYN_RATE, DEFAULT_SYN_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_SYN);
    }

    if pkt.protocol == IpProto::Udp as u8
        && check_rate(
            &IPV4_UDP_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_UDP_RATE, DEFAULT_UDP_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_UDP);
    }

    if pkt.protocol == IpProto::Udp as u8
        && pkt.dst_port == 53
        && check_rate(
            &IPV4_DNS_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_DNS_RATE, DEFAULT_DNS_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_DNS);
    }

    None
}

#[inline(always)]
fn ipv6_should_drop(pkt: &ParsedPacket) -> Option<u8> {
    let now = unsafe { bpf_ktime_get_ns() };
    let window = get_config(CFG_WINDOW_NS, DEFAULT_WINDOW_NS);
    let src_ip = pkt.src_ip_v6();

    if check_rate(
        &IPV6_PACKET_RATE_MAP,
        &src_ip,
        now,
        window,
        get_config(CFG_PACKET_RATE, DEFAULT_PACKET_RATE),
    ) {
        return Some(DROP_REASON_RATE_LIMIT_PKT);
    }

    if is_syn_only(pkt)
        && check_rate(
            &IPV6_SYN_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_SYN_RATE, DEFAULT_SYN_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_SYN);
    }

    if pkt.protocol == IpProto::Udp as u8
        && check_rate(
            &IPV6_UDP_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_UDP_RATE, DEFAULT_UDP_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_UDP);
    }

    if pkt.protocol == IpProto::Udp as u8
        && pkt.dst_port == 53
        && check_rate(
            &IPV6_DNS_RATE_MAP,
            &src_ip,
            now,
            window,
            get_config(CFG_DNS_RATE, DEFAULT_DNS_RATE),
        )
    {
        return Some(DROP_REASON_RATE_LIMIT_DNS);
    }

    None
}
