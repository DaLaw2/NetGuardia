use crate::model::parsed_packet::ParsedPacket;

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
        self.src_ip = pkt.src_ip;
        self.dst_ip = pkt.dst_ip;
        self.src_port = pkt.src_port;
        self.dst_port = pkt.dst_port;
        self.protocol = pkt.protocol;
        self.reason = reason;
        self.ip_version = pkt.ip_version;
        self._pad = 0;
    }
}
