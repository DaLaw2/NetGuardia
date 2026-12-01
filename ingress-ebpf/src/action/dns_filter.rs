use aya_ebpf::btf_maps::lpm_trie::Key;
use aya_ebpf::btf_maps::{LpmTrie, PerCpuArray};
use aya_ebpf::macros::btf_map;
use net_guardia_abi::define::setting::MAX_DNS_BLACKLIST_ENTRIES;
use net_guardia_abi::ebpf::dns::{self, DnsScratch};
use net_guardia_abi::model::dns_suffix::DnsSuffix;
use net_guardia_abi::model::parsed_packet::ParsedPacket;

#[btf_map]
static DNS_BLACKLIST: LpmTrie<DnsSuffix, u8, { MAX_DNS_BLACKLIST_ENTRIES as usize }> = LpmTrie::new();
#[btf_map]
static DNS_SCRATCH: PerCpuArray<DnsScratch<Key<DnsSuffix>>, 1> = PerCpuArray::new();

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
