use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use arc_swap::ArcSwap;
use crossbeam::queue::ArrayQueue;
use tokio::sync::oneshot::{self, error::TryRecvError};

use crate::common::worker::Worker;
use crate::core::inference::flow_tracker::FlowTracker;
use crate::domain::data_plane::user_packet::UserPacket;
use crate::domain::detection::error::MLError;
use crate::interface::data_plane::packet_sink::{PacketLane, PacketSink};

const THREAD_NAME: &str = "flow-feed";
/// Packets taken from one lane before moving to the next, so a busy queue cannot starve others.
const DRAIN_BATCH: usize = 256;

struct FeedEntry {
    packet: UserPacket,
    is_ingress: bool,
}

type Lane = Arc<ArrayQueue<FeedEntry>>;

/// Moves packet metadata from the forwarding threads into the shared flow table. Every
/// forwarding thread pushes into its own bounded lane and never waits: a full lane drops the
/// packet for detection only and counts it. One consumer thread drains all lanes into the single
/// [`FlowTracker`], so the moka lookups and per-flow locks the inference tick also takes are
/// never touched on the forwarding path, and both directions of a flow still meet in one table.
pub struct PacketFeed {
    tracker: Arc<FlowTracker>,
    lanes: ArcSwap<Vec<Lane>>,
    lane_capacity: usize,
    dropped: Arc<AtomicU64>,
}

impl PacketFeed {
    pub fn new(tracker: Arc<FlowTracker>, lane_capacity: usize) -> Self {
        Self {
            tracker,
            lanes: ArcSwap::from_pointee(Vec::new()),
            lane_capacity: lane_capacity.max(1),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Packets dropped for detection since the previous call because a lane was full.
    pub fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }

    /// Starts the consumer thread that drains every lane into the flow table.
    pub fn start(self: &Arc<Self>) -> Result<Worker, MLError> {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let feed = Arc::clone(self);
        let handle = thread::Builder::new()
            .name(THREAD_NAME.to_string())
            .spawn(move || {
                let mut idle_rounds: u32 = 0;
                while matches!(shutdown_rx.try_recv(), Err(TryRecvError::Empty)) {
                    if feed.drain() > 0 {
                        idle_rounds = 0;
                        continue;
                    }
                    idle_rounds = idle_rounds.saturating_add(1);
                    thread::sleep(idle_backoff(idle_rounds));
                }
            })
            .map_err(MLError::FlowFeedSpawnFailed)?;
        Ok(Worker::thread(THREAD_NAME, shutdown_tx, handle))
    }

    /// Moves up to [`DRAIN_BATCH`] packets from every lane into the flow table and returns how
    /// many were moved.
    fn drain(&self) -> usize {
        let lanes = self.lanes.load();
        let mut moved = 0;
        for lane in lanes.iter() {
            for _ in 0..DRAIN_BATCH {
                let Some(entry) = lane.pop() else {
                    break;
                };
                self.tracker.process_packet(entry.packet, entry.is_ingress);
                moved += 1;
            }
        }
        moved
    }
}

impl PacketSink for PacketFeed {
    fn open_lane(&self) -> Box<dyn PacketLane> {
        let queue: Lane = Arc::new(ArrayQueue::new(self.lane_capacity));
        self.lanes.rcu(|lanes| {
            let mut next = Vec::clone(lanes);
            next.push(queue.clone());
            next
        });
        Box::new(FeedLane {
            queue,
            dropped: self.dropped.clone(),
        })
    }
}

struct FeedLane {
    queue: Lane,
    dropped: Arc<AtomicU64>,
}

impl PacketLane for FeedLane {
    fn push(&self, packet: UserPacket, is_ingress: bool) {
        if self.queue.push(FeedEntry { packet, is_ingress }).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn idle_backoff(idle_rounds: u32) -> Duration {
    match idle_rounds {
        0..=10 => Duration::from_micros(10),
        11..=100 => Duration::from_micros(100),
        _ => Duration::from_millis(1),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Instant;

    use net_guardia_abi::define::tcp_flags::{TCP_ACK, TCP_SYN};

    use super::*;
    use crate::domain::data_plane::direction::Direction;
    use crate::domain::data_plane::ip_version::IpVersion;
    use crate::domain::detection::flow_tracker::FlowLimits;

    fn tracker() -> Arc<FlowTracker> {
        let limits = FlowLimits {
            max_packets_per_direction: 1000,
            max_periods: 1000,
            idle_threshold_us: 1_000_000,
            bulk_min_packets: 4,
            bulk_min_bytes: 1000,
            idle_timeout_us: 120_000_000,
            terminated_timeout_us: 5_000_000,
        };
        Arc::new(FlowTracker::new(1000, limits, None))
    }

    fn packet(timestamp_us: u64, tcp_flags: u8) -> UserPacket {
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

    fn reply(timestamp_us: u64, tcp_flags: u8) -> UserPacket {
        let mut packet = packet(timestamp_us, tcp_flags);
        (packet.src_ip, packet.dst_ip) = (packet.dst_ip, packet.src_ip);
        (packet.src_port, packet.dst_port) = (packet.dst_port, packet.src_port);
        packet
    }

    #[test]
    fn full_lane_drops_and_counts_instead_of_blocking() {
        let feed = PacketFeed::new(tracker(), 4);
        let lane = feed.open_lane();

        for ts in 0..10 {
            lane.push(packet(ts, TCP_ACK), false);
        }

        assert_eq!(feed.take_dropped(), 6);
        assert_eq!(feed.take_dropped(), 0);
        assert_eq!(feed.drain(), 4);
    }

    #[test]
    fn directions_from_different_lanes_land_in_one_flow() {
        let tracker = tracker();
        let feed = PacketFeed::new(tracker.clone(), 16);
        let egress_lane = feed.open_lane();
        let ingress_lane = feed.open_lane();

        egress_lane.push(packet(1_000_000, TCP_SYN), false);
        ingress_lane.push(reply(1_001_000, TCP_SYN | TCP_ACK), true);
        assert_eq!(feed.drain(), 2);

        let flows = tracker.get_flow_stats(|flow| (flow.direction, flow.fwd_packets.len(), flow.bwd_packets.len()));
        assert_eq!(flows, vec![(Direction::Egress, 1, 1)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn producer_keeps_running_while_consumer_is_stuck_on_a_flow_lock() {
        let tracker = tracker();
        let feed = Arc::new(PacketFeed::new(tracker.clone(), 8));
        let lane = feed.open_lane();
        lane.push(packet(1_000_000, TCP_SYN), false);
        assert_eq!(feed.drain(), 1);

        // Hold the flow's lock the way an inference tick does while it iterates the table.
        let locked = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let holder = {
            let (tracker, locked, release) = (tracker.clone(), locked.clone(), release.clone());
            thread::spawn(move || {
                tracker.get_flow_stats(|_| {
                    locked.wait();
                    release.wait();
                })
            })
        };
        locked.wait();
        let worker = feed.start().expect("start consumer");

        let started = Instant::now();
        for ts in 0..1_000 {
            lane.push(packet(2_000_000 + ts, TCP_ACK), false);
        }
        let elapsed = started.elapsed();

        release.wait();
        holder.join().expect("lock holder");
        worker.stop(Duration::from_secs(5)).await;

        assert!(elapsed < Duration::from_secs(1), "producer blocked for {elapsed:?}");
        assert!(feed.take_dropped() > 0);
    }
}
