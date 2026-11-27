#![cfg_attr(any(target_arch = "bpf", target_os = "none"), no_std)]
#![no_main]

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::XskMap;
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use aya_ebpf::programs::XdpContext;
#[allow(unused_imports)]
use aya_log_ebpf::info;

#[map]
static EGRESS_XSKS_MAP: XskMap = XskMap::pinned(MAX_XSK_QUEUES, 0);

#[xdp]
pub fn net_guardia(ctx: XdpContext) -> u32 {
    // An XSK socket only accepts frames from the hardware queue it is bound to.
    let queue_id = unsafe { (*ctx.ctx).rx_queue_index };
    match EGRESS_XSKS_MAP.redirect(queue_id, 0) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[cfg(all(not(test), any(target_arch = "bpf", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
