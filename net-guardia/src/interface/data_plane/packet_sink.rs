use crate::domain::data_plane::user_packet::UserPacket;

pub trait PacketSink: Send + Sync {
    fn process_packet(&self, packet: UserPacket, is_ingress: bool);
}
