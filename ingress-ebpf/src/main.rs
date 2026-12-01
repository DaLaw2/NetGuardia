#![cfg_attr(any(target_arch = "bpf", target_os = "none"), no_std)]
#![no_main]
mod action;

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::{Array, PerCpuArray, ProgramArray, RingBuf, XskMap};
use aya_ebpf::programs::XdpContext;
#[allow(unused_imports)]
use aya_log_ebpf::info;
use net_guardia_abi::define::drop_reason::*;
use net_guardia_abi::define::pipeline::*;
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use net_guardia_abi::ebpf::parsing;
use net_guardia_abi::ebpf::parsing::HeaderChain;
use net_guardia_abi::model::drop_event::DropEvent;
use net_guardia_abi::model::ip_address::IpVersion;
use net_guardia_abi::model::parsed_packet::ParsedPacket;

use crate::action::{access_control, dns_filter, protocol_filter, rate_limit};

#[map]
static PROGRAM_ARRAY: ProgramArray = ProgramArray::with_max_entries(MAX_STAGES, 0);
#[map]
static NEXT_STAGE: Array<u32> = Array::with_max_entries(MAX_STAGES, 0);
#[map]
static PARSED_PACKET: PerCpuArray<ParsedPacket> = PerCpuArray::with_max_entries(1, 0);
#[map]
static INGRESS_XSKS_MAP: XskMap = XskMap::pinned(MAX_XSK_QUEUES, 0);
#[map]
static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn net_guardia(ctx: XdpContext) -> u32 {
    unsafe {
        if packet_intake(&ctx) {
            return xdp_action::XDP_DROP;
        }
        let _ = PROGRAM_ARRAY.tail_call(&ctx, STAGE_TRANSMISSION);
        xdp_action::XDP_PASS
    }
}

#[inline(always)]
fn chain_next(ctx: &XdpContext, current_id: u32) {
    unsafe {
        if let Some(&next_slot) = NEXT_STAGE.get(current_id)
            && next_slot != STAGE_NONE
        {
            let _ = PROGRAM_ARRAY.tail_call(ctx, next_slot);
        }
        let _ = PROGRAM_ARRAY.tail_call(ctx, STAGE_TRANSMISSION);
    }
}

#[inline(always)]
fn emit_drop_event(pkt: &ParsedPacket, reason: u8) {
    if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {
        unsafe {
            (*entry.as_mut_ptr()).fill(pkt, reason, bpf_ktime_get_ns());
        }
        entry.submit(0);
    }
}

/// Returns `true` when the frame must be dropped because its header chain hides the L4 header
/// from every port and payload check. Parsed frames continue down the stage chain.
#[inline(always)]
unsafe fn packet_intake(ctx: &XdpContext) -> bool {
    let Some(ptr) = PARSED_PACKET.get_ptr_mut(0) else {
        return false;
    };
    match unsafe { parsing::parse_packet(ctx.data(), ctx.data_end(), ptr) } {
        Some(HeaderChain::Complete) => {
            unsafe {
                (*ptr).timestamp_ns = bpf_ktime_get_ns();
            }
            chain_next(ctx, STAGE_ENTRY);
        }
        Some(HeaderChain::Truncated) => {
            emit_drop_event(unsafe { &*ptr }, DROP_REASON_HEADER_CHAIN);
            return true;
        }
        None => {
            // Unparsed frames go straight to `transmission`, which must not see the previous
            // frame's L4 fields.
            unsafe {
                (*ptr).protocol = 0;
                (*ptr).payload_offset = 0;
            }
        }
    }
    false
}

#[xdp]
pub fn access_control(ctx: XdpContext) -> u32 {
    unsafe {
        match try_access_control(&ctx) {
            Ok(action) => action,
            Err(_) => {
                chain_next(&ctx, STAGE_ACCESS_CONTROL);
                xdp_action::XDP_PASS
            }
        }
    }
}

#[inline(always)]
unsafe fn try_access_control(ctx: &XdpContext) -> Result<u32, ()> {
    unsafe {
        let ptr = PARSED_PACKET.get_ptr(0).ok_or(())?;
        let pkt = &*ptr;
        match pkt.ip_version {
            value if value == IpVersion::V4.as_u8() => {
                if access_control::ipv4_is_whitelisted(pkt) {
                    let _ = PROGRAM_ARRAY.tail_call(ctx, STAGE_TRANSMISSION);
                    return Err(());
                }
                if access_control::ipv4_is_geo_blocked(pkt) {
                    emit_drop_event(pkt, DROP_REASON_GEO_BLOCK);
                    return Ok(xdp_action::XDP_DROP);
                }
                if access_control::ipv4_is_blacklisted(pkt) {
                    emit_drop_event(pkt, DROP_REASON_ACL_BLACKLIST);
                    return Ok(xdp_action::XDP_DROP);
                }
            }
            value if value == IpVersion::V6.as_u8() => {
                if access_control::ipv6_is_whitelisted(pkt) {
                    let _ = PROGRAM_ARRAY.tail_call(ctx, STAGE_TRANSMISSION);
                    return Err(());
                }
                if access_control::ipv6_is_geo_blocked(pkt) {
                    emit_drop_event(pkt, DROP_REASON_GEO_BLOCK);
                    return Ok(xdp_action::XDP_DROP);
                }
                if access_control::ipv6_is_blacklisted(pkt) {
                    emit_drop_event(pkt, DROP_REASON_ACL_BLACKLIST);
                    return Ok(xdp_action::XDP_DROP);
                }
            }
            _ => {}
        }
        chain_next(ctx, STAGE_ACCESS_CONTROL);
        Err(())
    }
}

#[xdp]
pub fn rate_limit(ctx: XdpContext) -> u32 {
    unsafe {
        match try_rate_limit(&ctx) {
            Ok(action) => action,
            Err(_) => {
                chain_next(&ctx, STAGE_RATE_LIMIT);
                xdp_action::XDP_PASS
            }
        }
    }
}

#[inline(always)]
unsafe fn try_rate_limit(ctx: &XdpContext) -> Result<u32, ()> {
    unsafe {
        let ptr = PARSED_PACKET.get_ptr(0).ok_or(())?;
        let pkt = &*ptr;
        if let Some(reason) = rate_limit::should_drop(pkt) {
            emit_drop_event(pkt, reason);
            return Ok(xdp_action::XDP_DROP);
        }
        chain_next(ctx, STAGE_RATE_LIMIT);
        Err(())
    }
}

#[xdp]
pub fn protocol_filter(ctx: XdpContext) -> u32 {
    unsafe {
        match try_protocol_filter(&ctx) {
            Ok(action) => action,
            Err(_) => {
                chain_next(&ctx, STAGE_SERVICE);
                xdp_action::XDP_PASS
            }
        }
    }
}

#[inline(always)]
unsafe fn try_protocol_filter(ctx: &XdpContext) -> Result<u32, ()> {
    unsafe {
        let start = ctx.data();
        let end = ctx.data_end();
        let ptr = PARSED_PACKET.get_ptr(0).ok_or(())?;
        let pkt = &*ptr;

        match pkt.ip_version {
            value if value == IpVersion::V4.as_u8() => {
                if protocol_filter::ipv4_service_rule_violation(start, end, pkt) {
                    emit_drop_event(pkt, DROP_REASON_PROTOCOL_FILTER);
                    return Ok(xdp_action::XDP_DROP);
                }
            }
            value
                if value == IpVersion::V6.as_u8() && protocol_filter::ipv6_service_rule_violation(start, end, pkt) =>
            {
                emit_drop_event(pkt, DROP_REASON_PROTOCOL_FILTER);
                return Ok(xdp_action::XDP_DROP);
            }
            _ => {}
        }
        chain_next(ctx, STAGE_SERVICE);
        Err(())
    }
}

/// Every frame that is not dropped ends here, including whitelisted ones, so the DNS blacklist
/// applies to all traffic handed to AF_XDP regardless of the configured stages.
#[xdp]
pub fn transmission(ctx: XdpContext) -> u32 {
    if is_blacklisted_dns_query(&ctx) {
        return xdp_action::XDP_DROP;
    }
    // An XSK socket only accepts frames from the hardware queue it is bound to.
    let queue_id = unsafe { (*ctx.ctx).rx_queue_index };
    match INGRESS_XSKS_MAP.redirect(queue_id, 0) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn is_blacklisted_dns_query(ctx: &XdpContext) -> bool {
    let Some(ptr) = PARSED_PACKET.get_ptr(0) else {
        return false;
    };
    let pkt = unsafe { &*ptr };
    if dns_filter::is_blacklisted_query(ctx.data(), ctx.data_end(), pkt) {
        emit_drop_event(pkt, DROP_REASON_DNS_BLACKLIST);
        return true;
    }
    false
}

#[cfg(all(not(test), any(target_arch = "bpf", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
