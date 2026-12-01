pub const MAX_STATS: usize = 131072;
pub const MAX_RULES: usize = 4096;
pub const MAX_RULES_PORT: usize = 32;
pub const MAX_TRACKED_IPS: u32 = 65536;
pub const DEFAULT_WINDOW_NS: u64 = 1_000_000_000;
pub const DEFAULT_PACKET_RATE: u64 = 10000;
pub const DEFAULT_SYN_RATE: u64 = 100;
pub const DEFAULT_UDP_RATE: u64 = 5000;
pub const DEFAULT_DNS_RATE: u64 = 200;
/// Capacity of each geo-blocking LPM trie (IPv4 and IPv6). The tries are BPF_F_NO_PREALLOC, so kernel
/// memory follows the entries actually inserted rather than this bound.
pub const MAX_GEO_ENTRIES: u32 = 524288;

/// Capacity of the ingress and egress XSK maps, i.e. the most hardware queues one NIC may expose.
pub const MAX_XSK_QUEUES: u32 = 64;

/// Capacity of the ingress and egress DNS blacklist tries.
pub const MAX_DNS_BLACKLIST_ENTRIES: u32 = 65536;
