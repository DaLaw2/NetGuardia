#![cfg_attr(any(target_arch = "bpf", target_os = "none"), no_std)]
#![no_main]
mod action;

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::btf_maps::{PerCpuArray, RingBuf, XskMap};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{btf_map, xdp};
use aya_ebpf::programs::XdpContext;
#[allow(unused_imports)]
use aya_log_ebpf::info;
use net_guardia_abi::define::drop_reason::{DROP_REASON_DNS_BLACKLIST, DROP_REASON_HEADER_CHAIN};
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use net_guardia_abi::ebpf::parsing;
use net_guardia_abi::ebpf::parsing::HeaderChain;
use net_guardia_abi::model::drop_event::DropEvent;
use net_guardia_abi::model::parsed_packet::ParsedPacket;

use crate::action::dns_filter;

#[btf_map(pin_by_name)]
static EGRESS_XSKS_MAP: XskMap<{ MAX_XSK_QUEUES as usize }> = XskMap::new();
#[btf_map]
static PARSED_PACKET: PerCpuArray<ParsedPacket, 1> = PerCpuArray::new();
#[btf_map]
static DROP_EVENTS: RingBuf<DropEvent, { 64 * 1024 }> = RingBuf::new();

#[xdp]
pub fn net_guardia(ctx: XdpContext) -> u32 {
    if is_dropped(&ctx) {
        return xdp_action::XDP_DROP;
    }
    let queue_id = unsafe { (*ctx.ctx).rx_queue_index };
    match EGRESS_XSKS_MAP.redirect(queue_id, 0) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn is_dropped(ctx: &XdpContext) -> bool {
    let Some(ptr) = PARSED_PACKET.get_ptr_mut(0) else {
        return false;
    };
    let (start, end) = (ctx.data(), ctx.data_end());
    let reason = match unsafe { parsing::parse_packet(start, end, ptr) } {
        Some(HeaderChain::Complete) if dns_filter::is_blacklisted_query(start, end, unsafe { &*ptr }) => {
            DROP_REASON_DNS_BLACKLIST
        }
        Some(HeaderChain::Truncated) => DROP_REASON_HEADER_CHAIN,
        _ => return false,
    };
    if let Some(mut entry) = DROP_EVENTS.reserve(0) {
        unsafe {
            (*entry.as_mut_ptr()).fill(&*ptr, reason, bpf_ktime_get_ns());
        }
        entry.submit(0);
    }
    true
}

#[cfg(all(not(test), any(target_arch = "bpf", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
