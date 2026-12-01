use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use moka::sync::Cache;
use net_guardia_abi::define::tcp_flags::*;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::domain::data_plane::direction::Direction;
use crate::domain::data_plane::flow_stats::FlowByteTotals;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::user_packet::UserPacket;
use crate::domain::detection::flow_tracker::{FlowData, FlowLimits, FlowSnapshot};
use crate::domain::detection::ml_detection::FlowKey;
use crate::interface::data_plane::packet_sink::PacketSink;

struct TrackedFlow {
    data: FlowData,
    last_inferred_us: u64,
}

type FlowEntry = Arc<Mutex<TrackedFlow>>;

#[derive(Debug, Clone, Copy)]
pub struct ClaimCandidate {
    pub key: FlowKey,
    last_inferred_us: u64,
    start_time_us: u64,
}

impl ClaimCandidate {
    pub fn priority(&self) -> (u64, u64) {
        (self.last_inferred_us, self.start_time_us)
    }
}

pub struct FlowTracker {
    active: Cache<FlowKey, FlowEntry>,
    limits: FlowLimits,
    connection_tx: Option<mpsc::Sender<FlowKey>>,
    dropped_connections: AtomicU64,
    byte_counters: [AtomicU64; 4],
}

impl FlowTracker {
    pub fn new(max_flows: usize, limits: FlowLimits, connection_tx: Option<mpsc::Sender<FlowKey>>) -> Self {
        let cap = max_flows.max(1) as u64;
        Self {
            active: Cache::builder().max_capacity(cap).build(),
            limits,
            connection_tx,
            dropped_connections: AtomicU64::new(0),
            byte_counters: [const { AtomicU64::new(0) }; 4],
        }
    }

    pub fn take_dropped_connections(&self) -> u64 {
        self.dropped_connections.swap(0, Ordering::Relaxed)
    }

    pub fn process_packet(&self, mut packet: UserPacket, is_ingress: bool) {
        let packet_key = FlowKey::from_packet(&packet);

        if let Some(entry) = self.active.get(&packet_key) {
            packet.is_forward = true;
            self.record_packet(&entry, &packet);
            return;
        }

        let reversed_key = packet_key.reverse();
        if let Some(entry) = self.active.get(&reversed_key) {
            packet.is_forward = false;
            self.record_packet(&entry, &packet);
            return;
        }

        let syn = packet.tcp_flags & TCP_SYN != 0;
        let ack = packet.tcp_flags & TCP_ACK != 0;
        let (actual_key, is_forward) = if syn && ack {
            if is_ingress {
                (reversed_key, false)
            } else {
                (packet_key, true)
            }
        } else if syn {
            (packet_key, true)
        } else if is_ingress {
            (reversed_key, false)
        } else {
            (packet_key, true)
        };

        packet.is_forward = is_forward;

        let initiator_direction = if is_forward {
            if is_ingress {
                Direction::Ingress
            } else {
                Direction::Egress
            }
        } else if is_ingress {
            Direction::Egress
        } else {
            Direction::Ingress
        };

        let key_for_init = actual_key;
        let mut created = false;
        let entry = self.active.get_with(actual_key, || {
            created = true;
            Arc::new(Mutex::new(TrackedFlow {
                data: FlowData::new(key_for_init, &packet, initiator_direction),
                last_inferred_us: 0,
            }))
        });
        self.record_packet(&entry, &packet);
        if created
            && let Some(tx) = &self.connection_tx
            && tx.try_send(actual_key).is_err()
        {
            self.dropped_connections.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_packet(&self, entry: &FlowEntry, packet: &UserPacket) {
        let (direction, ip_version) = {
            let mut tracked = entry.lock();
            tracked.data.add_packet(packet, &self.limits);
            (tracked.data.direction, tracked.data.flow_key.ip_version)
        };
        self.byte_counters[byte_counter_index(direction, ip_version)]
            .fetch_add(u64::from(packet.packet_length), Ordering::Relaxed);
    }

    pub fn byte_totals(&self) -> FlowByteTotals {
        let read = |direction, ip_version| {
            self.byte_counters[byte_counter_index(direction, ip_version)].load(Ordering::Relaxed)
        };
        FlowByteTotals {
            ingress_v4: read(Direction::Ingress, IpVersion::V4),
            egress_v4: read(Direction::Egress, IpVersion::V4),
            ingress_v6: read(Direction::Ingress, IpVersion::V6),
            egress_v6: read(Direction::Egress, IpVersion::V6),
        }
    }

    pub fn get_flow_stats<T>(&self, convert: impl Fn(&FlowData) -> T) -> Vec<T> {
        self.active
            .iter()
            .map(|(_, entry)| convert(&entry.lock().data))
            .collect()
    }

    pub fn get_filtered_flow_stats<T>(
        &self,
        filter: impl Fn(&FlowData) -> bool,
        convert: impl Fn(&FlowData) -> T,
    ) -> Vec<T> {
        self.active
            .iter()
            .filter_map(|(_, entry)| {
                let tracked = entry.lock();
                filter(&tracked.data).then(|| convert(&tracked.data))
            })
            .collect()
    }

    pub fn uninferred_candidates(&self, eligible: impl Fn(&FlowData) -> bool) -> Vec<ClaimCandidate> {
        self.active
            .iter()
            .filter_map(|(key, entry)| {
                let tracked = entry.lock();
                (tracked.data.last_time_us > tracked.last_inferred_us && eligible(&tracked.data)).then(|| {
                    ClaimCandidate {
                        key: *key,
                        last_inferred_us: tracked.last_inferred_us,
                        start_time_us: tracked.data.start_time_us,
                    }
                })
            })
            .collect()
    }

    pub fn claim(&self, keys: &[FlowKey]) -> Vec<FlowSnapshot> {
        keys.iter()
            .filter_map(|key| {
                let entry = self.active.get(key)?;
                let mut tracked = entry.lock();
                tracked.last_inferred_us = tracked.data.last_time_us;
                Some(FlowSnapshot::from_flow_data(&tracked.data))
            })
            .collect()
    }

    pub fn flow_count(&self) -> usize {
        self.active.entry_count() as usize
    }

    pub fn summary_stats(&self) -> (usize, u64, usize) {
        let mut total_flows = 0usize;
        let mut total_bytes = 0u64;
        let mut total_packets = 0usize;

        for (_, entry) in self.active.iter() {
            let flow = entry.lock();
            total_flows += 1;
            total_bytes += flow.data.fwd_total_bytes + flow.data.bwd_total_bytes;
            total_packets += flow.data.packet_count();
        }

        (total_flows, total_bytes, total_packets)
    }

    pub fn cleanup_stale_flows(&self, now_us: u64) -> usize {
        let mut keys_to_remove = Vec::new();
        for (key, entry) in self.active.iter() {
            let flow = entry.lock();
            let idle = now_us.saturating_sub(flow.data.last_time_us);
            let is_terminated = flow.data.fin_count > 0 || flow.data.rst_count > 0;
            let stale = if is_terminated {
                idle >= self.limits.terminated_timeout_us
            } else {
                idle >= self.limits.idle_timeout_us
            };
            if stale {
                keys_to_remove.push(*key);
            }
        }
        let mut removed = 0;
        for key in keys_to_remove {
            self.active.invalidate(&key);
            removed += 1;
        }
        removed
    }
}

impl PacketSink for FlowTracker {
    fn process_packet(&self, packet: UserPacket, is_ingress: bool) {
        FlowTracker::process_packet(self, packet, is_ingress);
    }
}

fn byte_counter_index(direction: Direction, ip_version: IpVersion) -> usize {
    match (direction, ip_version) {
        (Direction::Ingress, IpVersion::V4) => 0,
        (Direction::Egress, IpVersion::V4) => 1,
        (Direction::Ingress, IpVersion::V6) => 2,
        (Direction::Egress, IpVersion::V6) => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::data_plane::direction::Direction;
    use crate::domain::data_plane::ip_version::IpVersion;

    fn test_limits() -> FlowLimits {
        FlowLimits {
            max_packets_per_direction: 1000,
            max_periods: 1000,
            idle_threshold_us: 1_000_000,
            bulk_min_packets: 4,
            bulk_min_bytes: 1000,
            idle_timeout_us: 120_000_000,
            terminated_timeout_us: 5_000_000,
        }
    }

    fn make_packet(timestamp_us: u64, tcp_flags: u8) -> UserPacket {
        UserPacket {
            ip_version: IpVersion::V4,
            protocol: 6,
            tcp_flags,
            src_ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 12345,
            dst_port: 80,
            packet_length: 100,
            payload_length: 60,
            header_length: 40,
            tcp_window_size: 65535,
            timestamp_us,
            is_forward: true,
        }
    }

    fn claim_all(tracker: &FlowTracker) -> Vec<FlowSnapshot> {
        let keys: Vec<_> = tracker.uninferred_candidates(|_| true).iter().map(|c| c.key).collect();
        tracker.claim(&keys)
    }

    #[test]
    fn late_older_packet_does_not_hide_newer_data_from_inference() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        tracker.process_packet(make_packet(2_000_000, TCP_SYN), false);
        tracker.process_packet(make_packet(3_000_000, TCP_ACK), false);
        claim_all(&tracker);

        tracker.process_packet(make_packet(4_000_000, TCP_ACK), false);
        tracker.process_packet(make_packet(1_000_000, TCP_ACK), false);

        let snapshots = claim_all(&tracker);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            (snapshots[0].start_time_us, snapshots[0].last_time_us),
            (1_000_000, 4_000_000)
        );
    }

    #[test]
    fn new_flows_publish_one_connection_start_each() {
        let (tx, mut rx) = mpsc::channel(1);
        let tracker = FlowTracker::new(10000, test_limits(), Some(tx));
        let mut second = make_packet(1_000_000, TCP_SYN);
        second.src_port = 23456;

        tracker.process_packet(make_packet(1_000_000, TCP_SYN), false);
        tracker.process_packet(make_packet(1_001_000, TCP_ACK), false);
        tracker.process_packet(second, false);

        assert_eq!(rx.try_recv().map(|key| key.src_port), Ok(12345));
        assert!(rx.try_recv().is_err());
        assert_eq!(tracker.take_dropped_connections(), 1);
    }

    fn sync_count(tracker: &FlowTracker) -> usize {
        tracker.active.run_pending_tasks();
        tracker.flow_count()
    }

    #[test]
    fn reverse_packet_updates_existing_flow_backward_side() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let first = make_packet(1_000_000, TCP_SYN);
        let mut reply = make_packet(1_001_000, TCP_ACK);
        (reply.src_ip, reply.dst_ip) = (reply.dst_ip, reply.src_ip);
        (reply.src_port, reply.dst_port) = (reply.dst_port, reply.src_port);

        tracker.process_packet(first, false);
        tracker.process_packet(reply, true);

        let flows = tracker.get_flow_stats(|flow| {
            (
                flow.direction,
                flow.fwd_packets.len(),
                flow.bwd_packets.len(),
                flow.fwd_total_bytes + flow.bwd_total_bytes,
                flow.flow_key.src_port,
                flow.flow_key.dst_port,
            )
        });
        assert_eq!(flows, vec![(Direction::Egress, 1, 1, 200, 12345, 80)]);
        assert_eq!(tracker.summary_stats(), (1, 200, 2));
    }

    #[test]
    fn uninferred_snapshots_do_not_drain_packet_history() {
        let tracker = FlowTracker::new(10000, test_limits(), None);

        tracker.process_packet(make_packet(1_000_000, TCP_SYN), false);
        tracker.process_packet(make_packet(1_001_000, TCP_ACK), false);

        let first_snapshot = claim_all(&tracker);
        assert_eq!(first_snapshot[0].packet_count, 2);

        tracker.process_packet(make_packet(1_002_000, TCP_ACK), false);
        tracker.process_packet(make_packet(1_003_000, TCP_ACK), false);
        tracker.process_packet(make_packet(1_004_000, TCP_ACK), false);

        let second_snapshot = claim_all(&tracker);
        assert_eq!(second_snapshot[0].packet_count, 5);
    }

    #[test]
    fn byte_totals_count_both_packet_directions_and_survive_eviction() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let mut reply = make_packet(1_001_000, TCP_ACK);
        (reply.src_ip, reply.dst_ip) = (reply.dst_ip, reply.src_ip);
        (reply.src_port, reply.dst_port) = (reply.dst_port, reply.src_port);
        reply.packet_length = 60;

        tracker.process_packet(make_packet(1_000_000, TCP_SYN), false);
        tracker.process_packet(reply, true);
        let expected = FlowByteTotals {
            egress_v4: 160,
            ..FlowByteTotals::default()
        };
        assert_eq!(tracker.byte_totals(), expected);

        tracker.cleanup_stale_flows(u64::MAX);
        assert_eq!(sync_count(&tracker), 0);
        assert_eq!(tracker.byte_totals(), expected);
    }

    #[test]
    fn cleanup_removes_idle_flows() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let base_ts = 1_000_000_000u64;

        let pkt = make_packet(base_ts, 0x02);
        tracker.process_packet(pkt, false);
        assert_eq!(sync_count(&tracker), 1);

        let now = base_ts + 130_000_000;
        let removed = tracker.cleanup_stale_flows(now);
        assert_eq!(removed, 1);
        assert_eq!(sync_count(&tracker), 0);
    }

    #[test]
    fn cleanup_keeps_active_flows() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let base_ts = 1_000_000_000u64;

        let pkt = make_packet(base_ts, 0x02);
        tracker.process_packet(pkt, false);

        let now = base_ts + 10_000_000;
        let removed = tracker.cleanup_stale_flows(now);
        assert_eq!(removed, 0);
        assert_eq!(sync_count(&tracker), 1);
    }

    #[test]
    fn cleanup_removes_terminated_flows_after_short_idle() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let base_ts = 1_000_000_000u64;

        let pkt1 = make_packet(base_ts, 0x02);
        tracker.process_packet(pkt1, false);

        let pkt2 = make_packet(base_ts + 1_000_000, 0x01);
        tracker.process_packet(pkt2, false);

        let now = base_ts + 7_000_000;
        let removed = tracker.cleanup_stale_flows(now);
        assert_eq!(removed, 1);
        assert_eq!(sync_count(&tracker), 0);
    }

    #[test]
    fn cleanup_keeps_recently_terminated_flows() {
        let tracker = FlowTracker::new(10000, test_limits(), None);
        let base_ts = 1_000_000_000u64;

        let pkt1 = make_packet(base_ts, 0x02);
        tracker.process_packet(pkt1, false);

        let pkt2 = make_packet(base_ts + 1_000_000, 0x01);
        tracker.process_packet(pkt2, false);

        let now = base_ts + 3_000_000;
        let removed = tracker.cleanup_stale_flows(now);
        assert_eq!(removed, 0);
        assert_eq!(sync_count(&tracker), 1);
    }
}
