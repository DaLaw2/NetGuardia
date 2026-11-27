use crate::domain::detection::ml_detection::FlowKey;

/// The first packet of a new flow, oriented initiator to responder. Beaconing measures the
/// spacing of these events per (src, dst, protocol, dst_port).
#[derive(Debug, Clone, Copy)]
pub struct ConnectionStart {
    pub flow_key: FlowKey,
    pub start_time_us: u64,
}
