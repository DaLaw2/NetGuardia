use aya_ebpf::macros::map;
use aya_ebpf::maps::lpm_trie::Key;
use aya_ebpf::maps::{LpmTrie, PerCpuArray};
use net_guardia_abi::define::setting::MAX_DNS_BLACKLIST_ENTRIES;
use net_guardia_abi::ebpf::dns::{self, DnsQueryScratch};
use net_guardia_abi::model::dns_suffix::DnsSuffix;
use net_guardia_abi::model::parsed_packet::ParsedPacket;

#[repr(C)]
struct DnsScratch {
    key: Key<DnsSuffix>,
    query: DnsQueryScratch,
}

#[map]
static DNS_BLACKLIST: LpmTrie<DnsSuffix, u8> = LpmTrie::with_max_entries(MAX_DNS_BLACKLIST_ENTRIES, 0);
#[map]
static DNS_SCRATCH: PerCpuArray<DnsScratch> = PerCpuArray::with_max_entries(1, 0);

/// Whether `pkt` is a DNS query for a blacklisted name or a name below one.
#[inline(always)]
pub fn is_blacklisted_query(start: usize, end: usize, pkt: &ParsedPacket) -> bool {
    let Some(scratch) = DNS_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    let scratch = unsafe { &mut *scratch };
    match dns::encode_query_name(start, end, pkt, &mut scratch.query, &mut scratch.key.data) {
        Some(prefix_len) => {
            scratch.key.prefix_len = prefix_len;
            DNS_BLACKLIST.get(&scratch.key).is_some()
        }
        None => false,
    }
}
