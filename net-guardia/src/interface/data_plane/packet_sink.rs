use crate::domain::data_plane::user_packet::UserPacket;

/// Where the forwarding path hands packet metadata to detection.
pub trait PacketSink: Send + Sync {
    /// Opens a lane for one forwarding thread. Each thread pushes only into its own lane.
    fn open_lane(&self) -> Box<dyn PacketLane>;
}

pub trait PacketLane: Send {
    /// Never blocks: when detection is behind, the packet is dropped for detection only.
    fn push(&self, packet: UserPacket, is_ingress: bool);
}
