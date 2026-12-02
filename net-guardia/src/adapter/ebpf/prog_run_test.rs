use std::collections::HashMap;
use std::fs;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};

use aya::maps::{MapData, ProgramArray, RingBuf};
use aya::programs::{TestRun, TestRunOptions, Xdp};
use aya::{Ebpf, EbpfLoader};
use etherparse::{
    IpHeaders, IpNumber, LaxNetSlice, LaxSlicedPacket, PacketBuilder, PacketBuilderStep, TcpHeader, TransportSlice,
};
use net_guardia_abi::define::drop_reason::{
    DROP_REASON_ACL_BLACKLIST, DROP_REASON_DNS_BLACKLIST, DROP_REASON_PROTOCOL_FILTER, DROP_REASON_RATE_LIMIT_DNS,
    DROP_REASON_RATE_LIMIT_PKT, DROP_REASON_RATE_LIMIT_SYN, DROP_REASON_RATE_LIMIT_UDP,
};
use net_guardia_abi::define::setting::{DEFAULT_DNS_RATE, DEFAULT_PACKET_RATE, DEFAULT_SYN_RATE, DEFAULT_UDP_RATE};
use net_guardia_abi::define::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
use net_guardia_abi::model::drop_event::DropEvent as RawDropEvent;
use net_guardia_abi::model::http_method::HttpMethod;

use crate::adapter::ebpf::access_control::AccessControl;
use crate::adapter::ebpf::dns_blacklist::DnsBlacklist;
use crate::adapter::ebpf::drop_monitor::raw_drop_event_from_bytes;
use crate::adapter::ebpf::protocol_filter::ProtocolFilter;
use crate::adapter::ebpf::rate_limit::RateLimitConfig;
use crate::adapter::ebpf::take_drop_ring_buf;
use crate::domain::data_plane::direction::FlowDirection::{self, Destination, Source};
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::list_type::ListType::{self, Black, White};
use crate::infrastructure::startup::data_plane::{configure_ingress_pipeline, ebpf_object};
use crate::interface::data_plane::dns_filter_api::DnsFilterPort;
use crate::interface::data_plane::protocol_filter::HttpFilterPort;

const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;
const DNS_RESPONSE: u8 = 0x81;

static PIN_DIRS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stage {
    AccessControl,
    RateLimit,
    Service,
    Dns,
}

impl Stage {
    const ALL: [Stage; 4] = [Stage::AccessControl, Stage::RateLimit, Stage::Service, Stage::Dns];

    fn config_name(self) -> &'static str {
        match self {
            Stage::AccessControl => "access_control",
            Stage::RateLimit => "rate_limit",
            Stage::Service => "service",
            Stage::Dns => "dns",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Side {
    Ingress,
    Egress,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Pass,
    Drop(u8),
}

#[derive(Debug, PartialEq)]
struct Observation {
    action: u32,
    events: Vec<Event>,
}

#[derive(Debug, PartialEq)]
struct Event {
    reason: u8,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
}

impl Event {
    fn from_raw(raw: &RawDropEvent) -> Self {
        let (src, dst) = match raw.ip_version {
            4 => (ipv4_prefix(&raw.src_ip), ipv4_prefix(&raw.dst_ip)),
            6 => (Ipv6Addr::from(raw.src_ip).into(), Ipv6Addr::from(raw.dst_ip).into()),
            other => panic!("drop event with ip_version {other}"),
        };
        Self {
            reason: raw.reason,
            src,
            dst,
            src_port: raw.src_port,
            dst_port: raw.dst_port,
            protocol: raw.protocol,
        }
    }
}

fn ipv4_prefix(bytes: &[u8; 16]) -> IpAddr {
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into()
}

struct PinDir(PathBuf);

impl PinDir {
    fn create() -> Self {
        let id = PIN_DIRS.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/sys/fs/bpf/ng-prog-run-{}-{id}", process::id()));
        fs::create_dir_all(&path).expect("create bpffs pin directory");
        Self(path)
    }
}

impl Drop for PinDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    ingress: Ebpf,
    egress: Ebpf,
    _program_array: ProgramArray<MapData>,
    access_control: AccessControl,
    protocol_filter: ProtocolFilter,
    dns_blacklist: DnsBlacklist,
    rate_limit: RateLimitConfig,
    ingress_drops: RingBuf<MapData>,
    egress_drops: RingBuf<MapData>,
    _pin_dir: PinDir,
}

impl Harness {
    fn new(stages: &[Stage]) -> Self {
        pin_to_current_cpu();
        let pin_dir = PinDir::create();
        let mut ingress = load(&pin_dir, "ingress");
        let mut egress = load(&pin_dir, "egress");
        let names: Vec<String> = stages.iter().map(|stage| stage.config_name().to_string()).collect();
        let program_array = configure_ingress_pipeline(&mut ingress, &names).expect("configure ingress pipeline");
        let egress_entry: &mut Xdp = egress
            .program_mut("net_guardia")
            .expect("egress entry")
            .try_into()
            .expect("egress entry is xdp");
        egress_entry.load().expect("load egress entry");
        Self {
            access_control: AccessControl::new(&mut ingress).expect("access control"),
            protocol_filter: ProtocolFilter::new(&mut ingress).expect("protocol filter"),
            dns_blacklist: DnsBlacklist::new(&mut ingress, &mut egress).expect("dns blacklist"),
            rate_limit: RateLimitConfig::new(&mut ingress).expect("rate limit"),
            ingress_drops: take_drop_ring_buf(&mut ingress).expect("ingress drop events"),
            egress_drops: take_drop_ring_buf(&mut egress).expect("egress drop events"),
            ingress,
            egress,
            _program_array: program_array,
            _pin_dir: pin_dir,
        }
    }

    fn run(&mut self, side: Side, frame: &[u8]) -> Observation {
        let (ebpf, drops) = match side {
            Side::Ingress => (&self.ingress, &mut self.ingress_drops),
            Side::Egress => (&self.egress, &mut self.egress_drops),
        };
        let program: &Xdp = ebpf
            .program("net_guardia")
            .expect("entry program")
            .try_into()
            .expect("entry is xdp");
        let result = program
            .test_run(TestRunOptions {
                data_in: Some(frame),
                repeat: 1,
                ..Default::default()
            })
            .expect("BPF_PROG_RUN");
        let mut events = Vec::new();
        while let Some(item) = drops.next() {
            events.push(Event::from_raw(&raw_drop_event_from_bytes(&item).expect("drop event")));
        }
        Observation {
            action: result.return_value,
            events,
        }
    }
}

fn load(pin_dir: &PinDir, name: &str) -> Ebpf {
    EbpfLoader::new()
        .default_map_pin_directory(&pin_dir.0)
        .load(ebpf_object(name).expect("ebpf object"))
        .expect("load ebpf object")
}

fn pin_to_current_cpu() {
    // SAFETY: sched_getcpu has no preconditions, and the zeroed cpu_set_t outlives the sched_setaffinity call.
    unsafe {
        let cpu = libc::sched_getcpu();
        assert!(cpu >= 0, "sched_getcpu failed");
        let mut set: libc::cpu_set_t = mem::zeroed();
        libc::CPU_SET(cpu as usize, &mut set);
        assert_eq!(libc::sched_setaffinity(0, mem::size_of::<libc::cpu_set_t>(), &set), 0);
    }
}

struct Limits {
    packet: u64,
    syn: u64,
    udp: u64,
    dns: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            packet: DEFAULT_PACKET_RATE,
            syn: DEFAULT_SYN_RATE,
            udp: DEFAULT_UDP_RATE,
            dns: DEFAULT_DNS_RATE,
        }
    }
}

#[derive(Default)]
struct Rules {
    acl: Vec<(FlowDirection, ListType, IpAddr, u16)>,
    http: Vec<(SocketAddr, Vec<HttpMethod>)>,
    dns: Vec<&'static str>,
    limits: Limits,
}

impl Rules {
    fn install(&self, harness: &Harness) {
        for &(direction, list, ip, port) in &self.acl {
            match ip {
                IpAddr::V4(ip) => harness
                    .access_control
                    .add_ipv4_list(direction, list, SocketAddrV4::new(ip, port)),
                IpAddr::V6(ip) => {
                    harness
                        .access_control
                        .add_ipv6_list(direction, list, SocketAddrV6::new(ip, port, 0, 0))
                }
            }
            .expect("acl rule");
        }
        for (address, methods) in &self.http {
            let version = if address.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            harness
                .protocol_filter
                .add_http_service(version, *address, methods.clone())
                .expect("http rule");
        }
        for domain in &self.dns {
            harness.dns_blacklist.add_domain(domain).expect("dns rule");
        }
        let rate_limit = &harness.rate_limit;
        rate_limit.set_window_ns(u64::MAX).expect("window");
        rate_limit.set_packet_rate(self.limits.packet).expect("packet rate");
        rate_limit.set_syn_rate(self.limits.syn).expect("syn rate");
        rate_limit.set_udp_rate(self.limits.udp).expect("udp rate");
        rate_limit.set_dns_rate(self.limits.dns).expect("dns rate");
    }
}

struct View<'a> {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    payload: &'a [u8],
}

fn view(frame: &[u8]) -> View<'_> {
    let packet = LaxSlicedPacket::from_ethernet(frame).expect("ethernet frame");
    let net = packet.net.expect("ip packet");
    let protocol = net.ip_payload_ref().expect("ip payload").ip_number.0;
    let (src, dst) = match &net {
        LaxNetSlice::Ipv4(ip) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        LaxNetSlice::Ipv6(ip) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        LaxNetSlice::Arp(_) => panic!("arp frame"),
    };
    let (src_port, dst_port, tcp_flags, payload) = match packet.transport {
        Some(TransportSlice::Tcp(tcp)) => (
            tcp.source_port(),
            tcp.destination_port(),
            tcp.slice()[13],
            tcp.payload(),
        ),
        Some(TransportSlice::Udp(udp)) => (udp.source_port(), udp.destination_port(), 0, udp.payload()),
        _ => (0, 0, 0, &[][..]),
    };
    View {
        src,
        dst,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        payload,
    }
}

struct Model {
    rules: Rules,
    counters: HashMap<(u8, IpAddr), u64>,
}

impl Model {
    fn expected(&mut self, stages: &[Stage], frame: &[u8]) -> Verdict {
        let packet = view(frame);
        for stage in stages {
            match stage {
                Stage::AccessControl => {
                    if self.acl_matches(White, &packet) {
                        return Verdict::Pass;
                    }
                    if self.acl_matches(Black, &packet) {
                        return Verdict::Drop(DROP_REASON_ACL_BLACKLIST);
                    }
                }
                Stage::RateLimit => {
                    if let Some(reason) = self.rate_limited(&packet) {
                        return Verdict::Drop(reason);
                    }
                }
                Stage::Service => {
                    if self.http_violation(&packet) {
                        return Verdict::Drop(DROP_REASON_PROTOCOL_FILTER);
                    }
                }
                Stage::Dns => {
                    if self.dns_blacklisted(&packet) {
                        return Verdict::Drop(DROP_REASON_DNS_BLACKLIST);
                    }
                }
            }
        }
        Verdict::Pass
    }

    fn acl_matches(&self, list: ListType, packet: &View) -> bool {
        self.rules.acl.iter().any(|&(direction, rule_list, ip, port)| {
            let (address, packet_port) = match direction {
                Source => (packet.src, packet.src_port),
                Destination => (packet.dst, packet.dst_port),
            };
            rule_list == list && ip == address && (port == 0 || port == packet_port)
        })
    }

    fn rate_limited(&mut self, packet: &View) -> Option<u8> {
        let tcp = packet.protocol == IpNumber::TCP.0;
        let udp = packet.protocol == IpNumber::UDP.0;
        let syn_only = tcp && packet.tcp_flags & TCP_SYN != 0 && packet.tcp_flags & TCP_ACK == 0;
        let limits = &self.rules.limits;
        let checks = [
            (true, limits.packet, DROP_REASON_RATE_LIMIT_PKT),
            (syn_only, limits.syn, DROP_REASON_RATE_LIMIT_SYN),
            (udp, limits.udp, DROP_REASON_RATE_LIMIT_UDP),
            (udp && packet.dst_port == 53, limits.dns, DROP_REASON_RATE_LIMIT_DNS),
        ];
        for (applies, limit, reason) in checks {
            if !applies {
                continue;
            }
            let count = self.counters.entry((reason, packet.src)).or_insert(0);
            *count += 1;
            if *count > limit {
                return Some(reason);
            }
        }
        None
    }

    fn http_violation(&self, packet: &View) -> bool {
        let flags = packet.tcp_flags;
        let request = packet.protocol == IpNumber::TCP.0
            && flags & (TCP_SYN | TCP_RST | TCP_FIN) == 0
            && flags & (TCP_PSH | TCP_ACK) == (TCP_PSH | TCP_ACK);
        let destination = SocketAddr::new(packet.dst, packet.dst_port);
        let Some((_, allowed)) = self.rules.http.iter().find(|(address, _)| *address == destination) else {
            return false;
        };
        request
            && packet.payload.len() >= 8
            && http_method(packet.payload).is_some_and(|method| !allowed.contains(&method))
    }

    fn dns_blacklisted(&self, packet: &View) -> bool {
        let Some(name) = dns_query_name(packet) else {
            return false;
        };
        self.rules.dns.iter().any(|domain| {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            name == domain || name.ends_with(&format!(".{domain}"))
        })
    }
}

fn http_method(payload: &[u8]) -> Option<HttpMethod> {
    let methods = [
        ("GET ", HttpMethod::GET),
        ("POST ", HttpMethod::POST),
        ("PUT ", HttpMethod::PUT),
        ("DELETE ", HttpMethod::DELETE),
        ("HEAD ", HttpMethod::HEAD),
        ("OPTIONS ", HttpMethod::OPTIONS),
        ("PATCH ", HttpMethod::PATCH),
        ("TRACE ", HttpMethod::TRACE),
        ("CONNECT ", HttpMethod::CONNECT),
    ];
    methods
        .into_iter()
        .find(|(prefix, _)| payload.starts_with(prefix.as_bytes()))
        .map(|(_, method)| method)
}

fn dns_query_name(packet: &View) -> Option<String> {
    let dns = packet.payload;
    if packet.protocol != IpNumber::UDP.0 || packet.dst_port != 53 || dns.len() <= 12 {
        return None;
    }
    if dns[2] & 0x80 != 0 || dns[4..6] == [0, 0] {
        return None;
    }
    let mut labels = Vec::new();
    let mut position = 12;
    loop {
        let length = *dns.get(position)? as usize;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(dns.get(position + 1..position + 1 + length)?).to_ascii_lowercase());
        position += 1 + length;
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

struct Bench {
    harness: Harness,
    model: Model,
    stages: Vec<Stage>,
}

impl Bench {
    fn new(stages: &[Stage], rules: Rules) -> Self {
        let harness = Harness::new(stages);
        rules.install(&harness);
        Self {
            harness,
            model: Model {
                rules,
                counters: HashMap::new(),
            },
            stages: stages.to_vec(),
        }
    }

    fn check(&mut self, side: Side, frame: &[u8]) -> Verdict {
        let stages = match side {
            Side::Ingress => self.stages.as_slice(),
            Side::Egress => &[Stage::Dns],
        };
        let verdict = self.model.expected(stages, frame);
        let packet = view(frame);
        let expected = match verdict {
            Verdict::Pass => Observation {
                action: XDP_PASS,
                events: Vec::new(),
            },
            Verdict::Drop(reason) => Observation {
                action: XDP_DROP,
                events: vec![Event {
                    reason,
                    src: packet.src,
                    dst: packet.dst,
                    src_port: packet.src_port,
                    dst_port: packet.dst_port,
                    protocol: packet.protocol,
                }],
            },
        };
        let observed = self.harness.run(side, frame);
        assert_eq!(observed, expected, "{side:?} stages {stages:?} frame {frame:02x?}");
        verdict
    }
}

fn host(v6: bool, n: u8) -> IpAddr {
    if v6 {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(n)).into()
    } else {
        Ipv4Addr::new(192, 0, 2, n).into()
    }
}

fn ip(src: IpAddr, dst: IpAddr) -> PacketBuilderStep<IpHeaders> {
    let ethernet = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ethernet.ipv4(src.octets(), dst.octets(), 64),
        (IpAddr::V6(src), IpAddr::V6(dst)) => ethernet.ipv6(src.octets(), dst.octets(), 64),
        _ => panic!("mixed address families"),
    }
}

fn tcp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut header = TcpHeader::new(src_port, dst_port, 1, 1024);
    header.fin = flags & TCP_FIN != 0;
    header.syn = flags & TCP_SYN != 0;
    header.rst = flags & TCP_RST != 0;
    header.psh = flags & TCP_PSH != 0;
    header.ack = flags & TCP_ACK != 0;
    let mut frame = Vec::new();
    ip(src, dst)
        .tcp_header(header)
        .write(&mut frame, payload)
        .expect("tcp frame");
    frame
}

fn udp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    ip(src, dst)
        .udp(src_port, dst_port)
        .write(&mut frame, payload)
        .expect("udp frame");
    frame
}

fn icmp(src: IpAddr, dst: IpAddr) -> Vec<u8> {
    let builder = ip(src, dst);
    let mut frame = Vec::new();
    if src.is_ipv4() {
        builder.icmpv4_echo_request(1, 1).write(&mut frame, b"ping")
    } else {
        builder.icmpv6_echo_request(1, 1).write(&mut frame, b"ping")
    }
    .expect("icmp frame");
    frame
}

fn bare(src: IpAddr, dst: IpAddr, protocol: IpNumber) -> Vec<u8> {
    let mut frame = Vec::new();
    ip(src, dst).write(&mut frame, protocol, &[]).expect("bare ip frame");
    frame
}

fn dns_query(name: &str, flags: u8) -> Vec<u8> {
    let mut payload = vec![0x12, 0x34, flags, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.extend_from_slice(&[0, 0, 1, 0, 1]);
    payload
}

fn orderings(prefix: &mut Vec<Stage>, out: &mut Vec<Vec<Stage>>) {
    for stage in Stage::ALL {
        if !prefix.contains(&stage) {
            prefix.push(stage);
            out.push(prefix.clone());
            orderings(prefix, out);
            prefix.pop();
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_access_control() {
    let mut rules = Rules::default();
    for v6 in [false, true] {
        let h = |n| host(v6, n);
        rules.acl.extend([
            (Source, Black, h(1), 0),
            (Source, Black, h(2), 22),
            (Destination, Black, h(3), 443),
            (Destination, Black, h(4), 0),
            (Source, White, h(5), 0),
            (Source, White, h(6), 1000),
            (Destination, White, h(7), 8080),
        ]);
    }
    let mut bench = Bench::new(&[Stage::AccessControl], rules);
    let blacklisted = Verdict::Drop(DROP_REASON_ACL_BLACKLIST);
    for v6 in [false, true] {
        let h = |n| host(v6, n);
        let other = h(100);
        let cases = [
            (udp(h(1), 5000, other, 9, b"x"), blacklisted),
            (icmp(h(1), other), blacklisted),
            (udp(h(2), 22, other, 9, b"x"), blacklisted),
            (udp(h(2), 23, other, 9, b"x"), Verdict::Pass),
            (icmp(h(2), other), Verdict::Pass),
            (tcp(other, 4000, h(3), 443, TCP_SYN, b""), blacklisted),
            (tcp(other, 4000, h(3), 80, TCP_SYN, b""), Verdict::Pass),
            (icmp(other, h(4)), blacklisted),
            (tcp(h(5), 1, h(4), 80, TCP_SYN, b""), Verdict::Pass),
            (tcp(h(6), 1000, h(4), 80, TCP_SYN, b""), Verdict::Pass),
            (tcp(h(6), 1001, h(4), 80, TCP_SYN, b""), blacklisted),
            (tcp(h(1), 1, h(7), 8080, TCP_SYN, b""), Verdict::Pass),
            (tcp(h(1), 1, h(7), 8081, TCP_SYN, b""), blacklisted),
            (tcp(other, 1, h(101), 80, TCP_SYN, b""), Verdict::Pass),
        ];
        for (frame, verdict) in cases {
            assert_eq!(bench.check(Side::Ingress, &frame), verdict, "{frame:02x?}");
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_rate_limit() {
    let rules = Rules {
        limits: Limits {
            packet: 8,
            syn: 3,
            udp: 5,
            dns: 3,
        },
        ..Rules::default()
    };
    let mut bench = Bench::new(&[Stage::RateLimit], rules);
    for v6 in [false, true] {
        let h = |n| host(v6, n);
        let server = h(100);
        let streams = [
            (tcp(h(1), 4000, server, 80, TCP_ACK, b""), 9, DROP_REASON_RATE_LIMIT_PKT),
            (tcp(h(2), 4000, server, 80, TCP_SYN, b""), 4, DROP_REASON_RATE_LIMIT_SYN),
            (
                tcp(h(3), 80, server, 4000, TCP_SYN | TCP_ACK, b""),
                9,
                DROP_REASON_RATE_LIMIT_PKT,
            ),
            (udp(h(4), 4000, server, 9999, b"x"), 6, DROP_REASON_RATE_LIMIT_UDP),
            (
                udp(h(5), 4000, server, 53, &dns_query("example.com", 0)),
                4,
                DROP_REASON_RATE_LIMIT_DNS,
            ),
            (udp(h(6), 53, server, 4000, b"x"), 6, DROP_REASON_RATE_LIMIT_UDP),
        ];
        for (frame, first_drop, reason) in streams {
            for n in 1..=12 {
                let verdict = bench.check(Side::Ingress, &frame);
                if n < first_drop {
                    assert_eq!(verdict, Verdict::Pass, "packet {n} of {frame:02x?}");
                } else if n == first_drop {
                    assert_eq!(verdict, Verdict::Drop(reason), "packet {n} of {frame:02x?}");
                }
            }
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_protocol_filter() {
    let mut rules = Rules::default();
    for v6 in [false, true] {
        rules.http.push((
            SocketAddr::new(host(v6, 10), 80),
            vec![HttpMethod::GET, HttpMethod::HEAD],
        ));
    }
    let mut bench = Bench::new(&[Stage::Service], rules);
    let request = TCP_PSH | TCP_ACK;
    let denied = Verdict::Drop(DROP_REASON_PROTOCOL_FILTER);
    for v6 in [false, true] {
        let client = host(v6, 1);
        let web = host(v6, 10);
        let post = b"POST / HTTP/1.1\r\n\r\n";
        let cases = [
            (
                tcp(client, 40000, web, 80, request, b"GET / HTTP/1.1\r\n\r\n"),
                Verdict::Pass,
            ),
            (
                tcp(client, 40000, web, 80, request, b"HEAD / HTTP/1.1\r\n\r\n"),
                Verdict::Pass,
            ),
            (tcp(client, 40000, web, 80, request, post), denied),
            (
                tcp(client, 40000, web, 80, request, b"DELETE /x HTTP/1.1\r\n\r\n"),
                denied,
            ),
            (
                tcp(client, 40000, web, 80, request, b"CONNECT a:443 HTTP/1.1\r\n\r\n"),
                denied,
            ),
            (
                tcp(client, 40000, web, 80, request, b"get / HTTP/1.1\r\n\r\n"),
                Verdict::Pass,
            ),
            (tcp(client, 40000, web, 80, request, b"POST"), Verdict::Pass),
            (tcp(client, 40000, web, 80, TCP_SYN, post), Verdict::Pass),
            (tcp(client, 40000, web, 80, TCP_ACK, post), Verdict::Pass),
            (tcp(client, 40000, web, 80, request | TCP_FIN, post), Verdict::Pass),
            (tcp(client, 40000, web, 8080, request, post), Verdict::Pass),
            (tcp(client, 40000, host(v6, 11), 80, request, post), Verdict::Pass),
            (udp(client, 40000, web, 80, post), Verdict::Pass),
        ];
        for (frame, verdict) in cases {
            assert_eq!(bench.check(Side::Ingress, &frame), verdict, "{frame:02x?}");
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_dns_filter() {
    let rules = Rules {
        dns: vec!["evil.example", "Bad.Test."],
        ..Rules::default()
    };
    let mut bench = Bench::new(&[Stage::Dns], rules);
    let blacklisted = Verdict::Drop(DROP_REASON_DNS_BLACKLIST);
    for v6 in [false, true] {
        let client = host(v6, 1);
        let resolver = host(v6, 53);
        let query = |name| udp(client, 5353, resolver, 53, &dns_query(name, 0));
        let cases = [
            (query("evil.example"), blacklisted),
            (query("www.a.evil.example"), blacklisted),
            (query("EVIL.Example"), blacklisted),
            (query("bad.test"), blacklisted),
            (query("Sub.BAD.test"), blacklisted),
            (query("xevil.example"), Verdict::Pass),
            (query("evil.example.org"), Verdict::Pass),
            (query("example"), Verdict::Pass),
            (query("test"), Verdict::Pass),
            (
                udp(client, 5353, resolver, 53, &dns_query("evil.example", DNS_RESPONSE)),
                Verdict::Pass,
            ),
            (
                udp(client, 5353, resolver, 5353, &dns_query("evil.example", 0)),
                Verdict::Pass,
            ),
            (
                tcp(
                    client,
                    5353,
                    resolver,
                    53,
                    TCP_PSH | TCP_ACK,
                    &dns_query("evil.example", 0),
                ),
                Verdict::Pass,
            ),
        ];
        for (frame, verdict) in cases {
            for side in [Side::Ingress, Side::Egress] {
                assert_eq!(bench.check(side, &frame), verdict, "{side:?} {frame:02x?}");
            }
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_stage_chaining() {
    let mut all = Vec::new();
    orderings(&mut Vec::new(), &mut all);
    assert_eq!(all.len(), 64);
    for stages in all {
        let mut rules = Rules {
            dns: vec!["evil.example"],
            limits: Limits {
                packet: 2,
                ..Limits::default()
            },
            ..Rules::default()
        };
        for v6 in [false, true] {
            rules.acl.push((Source, Black, host(v6, 2), 0));
            rules.acl.push((Source, White, host(v6, 4), 0));
            rules
                .http
                .push((SocketAddr::new(host(v6, 80), 80), vec![HttpMethod::GET]));
        }
        let mut bench = Bench::new(&stages, rules);
        for v6 in [false, true] {
            let h = |n| host(v6, n);
            let (resolver, web) = (h(53), h(80));
            let clean = udp(h(1), 5000, resolver, 53, &dns_query("good.example", 0));
            assert_eq!(bench.check(Side::Ingress, &clean), Verdict::Pass, "{stages:?}");
            let probes = [
                udp(h(2), 5000, resolver, 53, &dns_query("evil.example", 0)),
                tcp(h(3), 5000, web, 80, TCP_PSH | TCP_ACK, b"POST / HTTP/1.1\r\n\r\n"),
                udp(h(4), 5000, resolver, 53, &dns_query("evil.example", 0)),
                udp(h(5), 5000, resolver, 9999, b"payload"),
            ];
            for probe in probes {
                for _ in 0..3 {
                    bench.check(Side::Ingress, &probe);
                }
            }
        }
    }
}

#[test]
#[ignore = "needs root for BPF_PROG_RUN"]
fn prog_run_per_cpu_state_does_not_leak() {
    let mut rules = Rules {
        dns: vec!["evil.example"],
        ..Rules::default()
    };
    for v6 in [false, true] {
        rules.acl.push((Destination, Black, host(v6, 20), 80));
    }
    let mut bench = Bench::new(&[Stage::AccessControl, Stage::Dns], rules);
    let mut sequence = Vec::new();
    for v6 in [false, true] {
        let (client, server) = (host(v6, 1), host(v6, 20));
        sequence.extend([
            (
                tcp(client, 40000, server, 80, TCP_PSH | TCP_ACK, b"GET / HTTP/1.1\r\n\r\n"),
                Verdict::Drop(DROP_REASON_ACL_BLACKLIST),
            ),
            (bare(client, server, IpNumber::TCP), Verdict::Pass),
            (icmp(client, server), Verdict::Pass),
            (
                udp(client, 40000, server, 53, &dns_query("good.example", 0)),
                Verdict::Pass,
            ),
            (
                udp(client, 40000, server, 53, &dns_query("evil.example", 0)),
                Verdict::Drop(DROP_REASON_DNS_BLACKLIST),
            ),
            (bare(client, server, IpNumber::UDP), Verdict::Pass),
        ]);
    }
    for (frame, verdict) in sequence.iter().chain(sequence.iter().rev()) {
        assert_eq!(bench.check(Side::Ingress, frame), *verdict, "{frame:02x?}");
    }
}
