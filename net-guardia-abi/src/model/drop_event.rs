use core::mem::offset_of;
use core::ptr;

use crate::model::parsed_packet::ParsedPacket;

const _: () = {
    assert!(offset_of!(ParsedPacket, src_ip) % 8 == 0);
    assert!(offset_of!(ParsedPacket, dst_ip) % 8 == 0);
    assert!(offset_of!(DropEvent, src_ip) % 8 == 0);
    assert!(offset_of!(DropEvent, dst_ip) % 8 == 0);
};

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct DropEvent {
    pub timestamp_ns: u64,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub reason: u8,
    pub ip_version: u8,
    pub _pad: u8,
}

impl DropEvent {
    #[inline(always)]
    pub fn fill(&mut self, pkt: &ParsedPacket, reason: u8, timestamp_ns: u64) {
        self.timestamp_ns = timestamp_ns;
        // SAFETY: both structs are align(8) and every address field starts at an 8-aligned offset (asserted above).
        unsafe {
            copy_words(ptr::addr_of_mut!(self.src_ip).cast(), ptr::addr_of!(pkt.src_ip).cast());
            copy_words(ptr::addr_of_mut!(self.dst_ip).cast(), ptr::addr_of!(pkt.dst_ip).cast());
        }
        self.src_port = pkt.src_port;
        self.dst_port = pkt.dst_port;
        self.protocol = pkt.protocol;
        self.reason = reason;
        self.ip_version = pkt.ip_version;
        self._pad = 0;
    }
}

#[inline(always)]
unsafe fn copy_words(dst: *mut u64, src: *const u64) {
    // SAFETY: callers pass 8-aligned pointers to 16-byte address fields.
    unsafe {
        let (low, high) = (src.read(), src.add(1).read());
        dst.write(low);
        dst.add(1).write(high);
    }
}
