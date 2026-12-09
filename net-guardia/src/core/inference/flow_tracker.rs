use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use moka::sync::Cache;
use net_guardia_abi::define::tcp_flags::*;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::core::inference::inference_queue::InferenceQueue;
use crate::domain::data_plane::direction::Direction;
use crate::domain::data_plane::flow_stats::FlowByteTotals;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::user_packet::UserPacket;
use crate::domain::detection::flow_tracker::{FlowData, FlowLimits, FlowSnapshot};
use crate::domain::detection::inference_trigger::InferenceTrigger;
use crate::domain::detection::ml_detection::FlowKey;
use crate::interface::data_plane::packet_sink::PacketSink;

struct TrackedFlow {
    data: FlowData,
    packets: usize,
    inferred_packets: usize,
    next_trigger: usize,
    pending: Option<Box<PendingInference>>,
    retiring: bool,
}

struct PendingInference {
    snapshot: FlowSnapshot,
    packets: usize,
    queued_at_us: u64,
}

type FlowEntry = Arc<Mutex<TrackedFlow>>;

pub struct ClaimedFlow {
    pub snapshot: FlowSnapshot,
    pub first_queued_at_us: Option<u64>,
}

pub struct FlowTracker {
    active: Cache<FlowKey, FlowEntry>,
    limits: FlowLimits,
    trigger: InferenceTrigger,
    queue: Arc<InferenceQueue>,
    vanished: AtomicU64,
    retired_uninferred: AtomicU64,
    connection_tx: Option<mpsc::Sender<FlowKey>>,
    dropped_connections: AtomicU64,
    byte_counters: [AtomicU64; 4],
}

impl FlowTracker {
    pub fn new(
        max_flows: usize,
        limits: FlowLimits,
        trigger: InferenceTrigger,
        queue: Arc<InferenceQueue>,
        connection_tx: Option<mpsc::Sender<FlowKey>>,
    ) -> Self {
        let cap = max_flows.max(1) as u64;
        Self {
            active: Cache::builder().max_capacity(cap).build(),
            limits,
            trigger,
            queue,
            vanished: AtomicU64::new(0),
            retired_uninferred: AtomicU64::new(0),
            connection_tx,
            dropped_connections: AtomicU64::new(0),
            byte_counters: [const { AtomicU64::new(0) }; 4],
        }
    }

    pub fn take_vanished(&self) -> u64 {
        self.vanished.swap(0, Ordering::Relaxed)
    }

    pub fn take_retired_uninferred(&self) -> u64 {
        self.retired_uninferred.swap(0, Ordering::Relaxed)
    }

    pub fn take_dropped_connections(&self) -> u64 {
        self.dropped_connections.swap(0, Ordering::Relaxed)
    }

    pub fn process_packet(&self, mut packet: UserPacket, is_ingress: bool) {
        let packet_key = FlowKey::from_packet(&packet);

        if let Some(entry) = self.active.get(&packet_key) {
            packet.is_forward = true;
            self.record_packet(&entry, &packet, is_ingress);
            return;
        }

        let reversed_key = packet_key.reverse();
        if let Some(entry) = self.active.get(&reversed_key) {
            packet.is_forward = false;
            self.record_packet(&entry, &packet, is_ingress);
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
                packets: 0,
                inferred_packets: 0,
                next_trigger: self.trigger.first_threshold(&key_for_init),
                pending: None,
                retiring: false,
            }))
        });
        self.record_packet(&entry, &packet, is_ingress);
        if created
            && let Some(tx) = &self.connection_tx
            && tx.try_send(actual_key).is_err()
        {
            self.dropped_connections.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_packet(&self, entry: &FlowEntry, packet: &UserPacket, is_ingress: bool) {
        {
            let mut tracked = entry.lock();
            tracked.data.add_packet(packet, &self.limits);
            tracked.packets += 1;
            self.signal_if_due(&mut tracked, packet.timestamp_us);
        }
        let direction = if is_ingress {
            Direction::Ingress
        } else {
            Direction::Egress
        };
        self.byte_counters[byte_counter_index(direction, packet.ip_version)]
            .fetch_add(u64::from(packet.packet_length), Ordering::Relaxed);
    }

    fn signal_if_due(&self, tracked: &mut TrackedFlow, now_us: u64) {
        if tracked.pending.is_none() && tracked.packets >= tracked.next_trigger {
            self.enqueue(tracked, now_us);
        }
    }

    fn enqueue(&self, tracked: &mut TrackedFlow, now_us: u64) -> bool {
        let pushed = self.queue.push(tracked.data.flow_key, tracked.inferred_packets == 0);
        if pushed {
            tracked.pending = Some(Box::new(PendingInference {
                snapshot: FlowSnapshot::from_flow_data(&tracked.data),
                packets: tracked.packets,
                queued_at_us: now_us,
            }));
        }
        pushed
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

    pub fn claim(&self, keys: &[FlowKey]) -> Vec<ClaimedFlow> {
        keys.iter()
            .filter_map(|key| {
                let Some(entry) = self.active.get(key) else {
                    self.vanished.fetch_add(1, Ordering::Relaxed);
                    return None;
                };
                let mut tracked = entry.lock();
                let Some(pending) = tracked.pending.take() else {
                    self.vanished.fetch_add(1, Ordering::Relaxed);
                    return None;
                };
                let first_queued_at_us = (tracked.inferred_packets == 0).then_some(pending.queued_at_us);
                tracked.inferred_packets = pending.packets;
                tracked.next_trigger = InferenceTrigger::next_threshold(pending.packets);
                Some(ClaimedFlow {
                    snapshot: pending.snapshot,
                    first_queued_at_us,
                })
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
            let mut flow = entry.lock();
            if !self.is_stale(&flow.data, now_us) {
                flow.retiring = false;
                continue;
            }
            if self.retire_later(&mut flow, now_us) {
                continue;
            }
            if flow.inferred_packets == 0 && flow.packets >= self.trigger.first_threshold(&flow.data.flow_key) {
                self.retired_uninferred.fetch_add(1, Ordering::Relaxed);
            }
            keys_to_remove.push(*key);
        }
        let mut removed = 0;
        for key in keys_to_remove {
            self.active.invalidate(&key);
            removed += 1;
        }
        removed
    }

    fn is_stale(&self, flow: &FlowData, now_us: u64) -> bool {
        let idle = now_us.saturating_sub(flow.last_time_us);
        if flow.fin_count > 0 || flow.rst_count > 0 {
            idle >= self.limits.terminated_timeout_us
        } else {
            idle >= self.limits.idle_timeout_us
        }
    }

    fn retire_later(&self, flow: &mut TrackedFlow, now_us: u64) -> bool {
        if flow.retiring {
            return false;
        }
        let has_new_packets =
            flow.packets > flow.inferred_packets && flow.packets >= self.trigger.first_threshold(&flow.data.flow_key);
        flow.retiring = flow.pending.is_some() || (has_new_packets && self.enqueue(flow, now_us));
        flow.retiring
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

    fn tracker_with_queue(queue_capacity: usize) -> FlowTracker {
        FlowTracker::new(
            10000,
            test_limits(),
            InferenceTrigger::new(5, 5),
            Arc::new(InferenceQueue::new(queue_capacity)),
            None,
        )
    }

    fn send(tracker: &FlowTracker, count: u64) {
        for i in 0..count {
            tracker.process_packet(make_packet(1_000_000 + i, TCP_ACK), false);
        }
    }

    fn other_flow_packet(src_port: u16) -> UserPacket {
        let mut packet = make_packet(1_000_000, TCP_ACK);
        packet.src_port = src_port;
        packet
    }

    #[test]
    fn flow_is_queued_once_when_it_reaches_min_packets() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 4);
        assert!(tracker.queue.next_batch(16).is_empty());

        send(&tracker, 4);

        assert_eq!(tracker.queue.next_batch(16).len(), 1);
        assert!(tracker.queue.next_batch(16).is_empty());
    }

    #[test]
    fn claimed_flow_is_queued_again_when_its_packet_count_doubles() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 6);
        let keys = tracker.queue.next_batch(16);
        tracker.claim(&keys);

        send(&tracker, 3);
        assert!(tracker.queue.next_batch(16).is_empty());
        send(&tracker, 1);

        assert_eq!(tracker.queue.next_batch(16), keys);
    }

    #[test]
    fn claimed_flow_is_the_flow_as_it_was_when_queued() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 5);
        let keys = tracker.queue.next_batch(16);
        send(&tracker, 2);

        let claimed = tracker.claim(&keys);

        assert_eq!(claimed[0].snapshot.packet_count, 5);
    }

    #[test]
    fn key_without_a_pending_inference_counts_as_vanished() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 5);
        let keys = tracker.queue.next_batch(16);

        let claimed = tracker.claim(&[keys[0], keys[0]]);

        assert_eq!(claimed.len(), 1);
        assert_eq!(tracker.take_vanished(), 1);
    }

    #[test]
    fn full_queue_counts_and_retries_on_the_next_packet() {
        let tracker = tracker_with_queue(1);
        for _ in 0..5 {
            tracker.process_packet(other_flow_packet(1), false);
        }
        send(&tracker, 5);
        assert_eq!(tracker.queue.take_full(), 1);
        tracker.queue.next_batch(1);

        send(&tracker, 1);

        assert_eq!(tracker.queue.next_batch(1).len(), 1);
    }

    #[test]
    fn first_inferences_are_taken_before_followups() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 5);
        let keys = tracker.queue.next_batch(16);
        tracker.claim(&keys);
        send(&tracker, 5);
        for _ in 0..5 {
            tracker.process_packet(other_flow_packet(1), false);
        }

        let batch = tracker.queue.next_batch(16);

        assert_eq!(batch.iter().map(|key| key.src_port).collect::<Vec<_>>(), vec![1, 12345]);
    }

    const LONG_AFTER_US: u64 = 1_000_000_000;

    #[test]
    fn stale_flow_with_new_packets_is_inferred_before_removal() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 6);
        tracker.claim(&tracker.queue.next_batch(16));
        send(&tracker, 2);

        assert_eq!(tracker.cleanup_stale_flows(LONG_AFTER_US), 0);
        let claimed = tracker.claim(&tracker.queue.next_batch(16));
        assert_eq!(claimed[0].snapshot.packet_count, 8);
        assert_eq!(tracker.cleanup_stale_flows(LONG_AFTER_US), 1);
    }

    #[test]
    fn stale_flow_without_new_packets_is_removed_at_once() {
        let tracker = tracker_with_queue(16);
        send(&tracker, 5);
        tracker.claim(&tracker.queue.next_batch(16));

        assert_eq!(tracker.cleanup_stale_flows(LONG_AFTER_US), 1);
        assert_eq!(tracker.take_retired_uninferred(), 0);
    }

    #[test]
    fn eligible_flow_retired_without_inference_is_counted() {
        let tracker = tracker_with_queue(1);
        for _ in 0..5 {
            tracker.process_packet(other_flow_packet(1), false);
        }
        send(&tracker, 5);

        tracker.cleanup_stale_flows(LONG_AFTER_US);

        assert_eq!(tracker.take_retired_uninferred(), 1);
    }

    #[test]
    fn flow_past_the_per_direction_packet_cap_is_inferred_at_retire() {
        let tracker = tracker_with_queue(16);
        for i in 0..1500 {
            tracker.process_packet(make_packet(1_000_000 + i, TCP_ACK), false);
            tracker.claim(&tracker.queue.next_batch(16));
        }

        assert_eq!(tracker.cleanup_stale_flows(LONG_AFTER_US), 0);
        assert_eq!(tracker.queue.next_batch(16).len(), 1);
    }

    #[test]
    fn flow_past_the_per_direction_packet_cap_is_still_requeued() {
        let tracker = tracker_with_queue(16);
        let mut inferences = 0;
        for i in 0..2560 {
            tracker.process_packet(make_packet(1_000_000 + i, TCP_ACK), false);
            inferences += tracker.claim(&tracker.queue.next_batch(16)).len();
        }

        assert_eq!(inferences, 10);
    }

    #[test]
    fn new_flows_publish_one_connection_start_each() {
        let (tx, mut rx) = mpsc::channel(1);
        let tracker = FlowTracker::new(
            10000,
            test_limits(),
            InferenceTrigger::new(5, 5),
            Arc::new(InferenceQueue::new(16)),
            Some(tx),
        );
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
        let tracker = tracker_with_queue(16);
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
    fn byte_totals_follow_packet_direction_and_survive_eviction() {
        let tracker = tracker_with_queue(16);
        let mut reply = make_packet(1_001_000, TCP_ACK);
        (reply.src_ip, reply.dst_ip) = (reply.dst_ip, reply.src_ip);
        (reply.src_port, reply.dst_port) = (reply.dst_port, reply.src_port);
        reply.packet_length = 60;

        tracker.process_packet(make_packet(1_000_000, TCP_SYN), false);
        tracker.process_packet(reply, true);
        let expected = FlowByteTotals {
            ingress_v4: 60,
            egress_v4: 100,
            ..FlowByteTotals::default()
        };
        assert_eq!(tracker.byte_totals(), expected);

        tracker.cleanup_stale_flows(u64::MAX);
        assert_eq!(sync_count(&tracker), 0);
        assert_eq!(tracker.byte_totals(), expected);
    }

    #[test]
    fn cleanup_removes_idle_flows() {
        let tracker = tracker_with_queue(16);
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
        let tracker = tracker_with_queue(16);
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
        let tracker = tracker_with_queue(16);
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
        let tracker = tracker_with_queue(16);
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
