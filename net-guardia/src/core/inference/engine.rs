use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use macros::log;
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;
use tokio::time::interval;

use super::alert::MLAlert;
use super::drift_detector::DriftDetectorHandle;
use super::runner::Inference;
use crate::core::inference::aggregator::AttackAggregator;
use crate::core::inference::flow_tracker::{ClaimCandidate, FlowTracker};
use crate::domain::common::config::constants::KNOWN_C2_PORTS;
use crate::domain::detection::flow_features::FlowFeatures;
use crate::domain::detection::flow_tracker::{FlowData, FlowLimits, FlowSnapshot};
use crate::domain::detection::log::MLLog;
use crate::domain::detection::ml_detection::{FlowKey, InferenceStats};
use crate::interface::data_plane::packet_sink::PacketSink;
use crate::interface::detection::flow_trace_sink::FlowTraceSink;

const ICMP_PROTOCOL: u8 = 1;
const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
const DNS_PORT: u16 = 53;
const NTP_PORT: u16 = 123;
const PENDING_CONFIRMATION_SHARE: usize = 2;

pub struct EngineConfig {
    pub max_flows: usize,
    pub min_packets: usize,
    pub min_packets_floor: usize,
    pub batch_size: usize,
    pub inference_interval_secs: u64,
    pub aggregator_window_secs: u64,
    pub confirmation_window_fraction: u64,
}

pub struct Engine {
    tracker: Arc<FlowTracker>,
    inference_pipeline: Arc<Inference>,
    aggregator: AttackAggregator,
    drift_detector: DriftDetectorHandle,
    ml_alert: Arc<MLAlert>,
    min_packets: usize,
    min_packets_floor: usize,
    default_confirmations: usize,
    batch_size: usize,
    inference_interval_secs: u64,
    flow_trace_sink: Option<Arc<dyn FlowTraceSink>>,
}

impl Engine {
    pub fn new(
        inference_pipeline: Arc<Inference>,
        ml_alert: Arc<MLAlert>,
        drift_detector: DriftDetectorHandle,
        engine_config: EngineConfig,
        flow_limits: FlowLimits,
        flow_trace_sink: Option<Arc<dyn FlowTraceSink>>,
        connection_tx: mpsc::Sender<FlowKey>,
    ) -> Self {
        let interval_secs = engine_config.inference_interval_secs.max(1);
        let ticks_per_window = engine_config.aggregator_window_secs / interval_secs;
        let default_confirmations =
            (ticks_per_window / engine_config.confirmation_window_fraction.max(1)).max(1) as usize;
        let aggregator = AttackAggregator::new(engine_config.aggregator_window_secs, engine_config.max_flows);

        let tracker = Arc::new(FlowTracker::new(
            engine_config.max_flows,
            flow_limits,
            Some(connection_tx),
        ));

        Self {
            tracker,
            inference_pipeline,
            aggregator,
            drift_detector,
            ml_alert,
            min_packets: engine_config.min_packets,
            min_packets_floor: engine_config.min_packets_floor.max(1),
            default_confirmations,
            batch_size: engine_config.batch_size,
            inference_interval_secs: engine_config.inference_interval_secs,
            flow_trace_sink,
        }
    }

    pub fn tracker(&self) -> &Arc<FlowTracker> {
        &self.tracker
    }

    pub fn packet_sink(&self) -> Arc<dyn PacketSink> {
        self.tracker.clone()
    }

    pub fn inference_interval_secs(&self) -> u64 {
        self.inference_interval_secs
    }

    pub fn has_traffic_logger(&self) -> bool {
        self.flow_trace_sink.is_some()
    }

    pub fn traffic_logger_directory(&self) -> Option<&Path> {
        self.flow_trace_sink.as_ref().map(|sink| sink.directory())
    }

    fn is_eligible(&self, flow: &FlowData) -> bool {
        flow.packet_count() >= Self::effective_min_packets(&flow.flow_key, self.min_packets, self.min_packets_floor)
    }

    fn effective_min_packets(flow_key: &FlowKey, global: usize, floor: usize) -> usize {
        let floored = global.max(floor.max(1));
        match flow_key.protocol {
            ICMP_PROTOCOL => 1,
            UDP_PROTOCOL => match flow_key.dst_port {
                DNS_PORT => 1,
                NTP_PORT => 2,
                3333 | 45700 => 2,
                _ => floored,
            },
            TCP_PROTOCOL => match flow_key.dst_port {
                DNS_PORT => 2,
                3333 | 45700 => 2,
                port if KNOWN_C2_PORTS.contains(&port) => 2,
                _ => floored,
            },
            _ => floored,
        }
    }

    pub async fn run(self: Arc<Self>, mut shutdown_rx: oneshot::Receiver<()>) {
        let mut ticker = interval(Duration::from_secs(self.inference_interval_secs));

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                _ = ticker.tick() => {}
            }

            let engine = Arc::clone(&self);
            if let Err(err) = spawn_blocking(move || {
                engine.run_inference_tick();
            })
            .await
            {
                log!(MLLog::InferenceTaskJoinFailed(err.to_string()));
            }
        }
    }

    fn run_inference_tick(&self) {
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);

        self.tracker.cleanup_stale_flows(now_us);
        let dropped_connections = self.tracker.take_dropped_connections();
        if dropped_connections > 0 {
            log!(MLLog::ConnectionFeedDropped(dropped_connections));
        }

        let total_count = self.tracker.flow_count();
        let mut candidates = self.tracker.uninferred_candidates(|flow| self.is_eligible(flow));
        let eligible_count = candidates.len();
        select_claims(&mut candidates, self.batch_size, |key| {
            self.aggregator.is_pending_confirmation(key)
        });
        let keys: Vec<_> = candidates.iter().map(|candidate| candidate.key).collect();
        let all_flows = self.tracker.claim(&keys);

        log!(MLLog::FlowStats(total_count, eligible_count, self.min_packets));

        if all_flows.is_empty() {
            return;
        }

        if let Some(ref sink) = self.flow_trace_sink {
            self.log_traffic(&all_flows, sink.as_ref());
        }

        if !self.inference_pipeline.is_active() {
            return;
        }

        self.update_drift(&all_flows);
        self.run_inference(&all_flows);
    }

    fn log_traffic(&self, flows: &[FlowSnapshot], sink: &dyn FlowTraceSink) {
        let feature_names = FlowFeatures::all_feature_names_owned();
        for flow in flows {
            let features = FlowFeatures::extract_from_stats(&flow.feature_stats, feature_names);
            sink.log_row(features.to_csv_line());
        }
    }

    fn update_drift(&self, batch: &[FlowSnapshot]) {
        let Some(config) = self.inference_pipeline.active_config() else {
            return;
        };
        let batch = &batch[..batch.len().min(self.batch_size)];
        for flow in batch {
            let features = FlowFeatures::extract_from_stats(&flow.feature_stats, &config.ae_feature_names);
            self.drift_detector.update(features.features, config.clone());
        }
    }

    fn run_inference(&self, flows: &[FlowSnapshot]) {
        let batch = &flows[..flows.len().min(self.batch_size)];

        log!(MLLog::RunningInference(batch.len()));

        let start = Instant::now();
        let results = self.inference_pipeline.infer_batch(batch);
        let elapsed_us = start.elapsed().as_micros() as u64;

        let stats = InferenceStats::from_results(&results, elapsed_us);
        self.inference_pipeline.record_tick_qps(stats.flows_per_second);

        if results.len() != batch.len() {
            log!(MLLog::InferenceResults(batch.len(), results.len()));
        }

        log!(MLLog::InferenceCompleted(
            stats.total_flows,
            stats.malicious_flows,
            stats.benign_flows,
            (elapsed_us as f64 / 1000.0) as u32,
            stats.flows_per_second
        ));

        for result in &results {
            if result.is_attack {
                let required_confirmations = result
                    .attack_type
                    .and_then(|attack_type| self.inference_pipeline.confirmations_for_attack_type(attack_type))
                    .unwrap_or(self.default_confirmations);
                let should_alert = self
                    .aggregator
                    .should_alert(&result.flow_key_raw, required_confirmations);

                if should_alert {
                    log!(MLLog::ThreatDetected(
                        format!("{:?}", result.direction),
                        result.flow_key.clone(),
                        result
                            .attack_type
                            .map(|attack_type| attack_type.to_string())
                            .unwrap_or_else(|| "unknown".to_string()),
                        result.confidence,
                        result.ae_score,
                    ));

                    self.ml_alert.broadcast_alert(result);
                }
            }
        }

        self.aggregator.cleanup();
    }
}

fn select_claims(candidates: &mut Vec<ClaimCandidate>, batch: usize, is_pending: impl Fn(&FlowKey) -> bool) {
    if candidates.len() <= batch {
        return;
    }
    let reserved = (batch / PENDING_CONFIRMATION_SHARE).max(1).min(batch);
    let (mut pending, mut rest): (Vec<_>, Vec<_>) =
        candidates.drain(..).partition(|candidate| is_pending(&candidate.key));
    rest.extend(split_off_lowest_priority(&mut pending, reserved));
    split_off_lowest_priority(&mut rest, batch - pending.len());
    candidates.append(&mut pending);
    candidates.append(&mut rest);
}

fn split_off_lowest_priority(candidates: &mut Vec<ClaimCandidate>, keep: usize) -> Vec<ClaimCandidate> {
    if candidates.len() <= keep {
        return Vec::new();
    }
    if keep > 0 {
        candidates.select_nth_unstable_by_key(keep - 1, ClaimCandidate::priority);
    }
    candidates.split_off(keep)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use net_guardia_abi::define::tcp_flags::TCP_ACK;

    use super::*;
    use crate::domain::data_plane::ip_version::IpVersion;
    use crate::domain::data_plane::user_packet::UserPacket;

    const HTTPS_PORT: u16 = 443;

    fn flow_key(protocol: u8, dst_port: u16) -> FlowKey {
        FlowKey {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port: 12345,
            dst_port,
            protocol,
            ip_version: IpVersion::V4,
        }
    }

    const TEST_FLOOR: usize = 5;

    #[test]
    fn floor_applies_when_global_below_five() {
        assert_eq!(
            Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, HTTPS_PORT), 2, TEST_FLOOR),
            TEST_FLOOR
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, 500), 0, TEST_FLOOR),
            TEST_FLOOR
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(132, 9), 1, TEST_FLOOR),
            TEST_FLOOR
        );
    }

    #[test]
    fn floor_respects_higher_global() {
        assert_eq!(
            Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, HTTPS_PORT), 12, TEST_FLOOR),
            12
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, 500), 8, TEST_FLOOR),
            8
        );
    }

    #[test]
    fn icmp_override_bypasses_floor() {
        assert_eq!(
            Engine::effective_min_packets(&flow_key(ICMP_PROTOCOL, 0), 100, TEST_FLOOR),
            1
        );
    }

    #[test]
    fn low_packet_overrides_preserved() {
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, DNS_PORT), 100, TEST_FLOOR),
            1
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, NTP_PORT), 100, TEST_FLOOR),
            2
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, 3333), 100, TEST_FLOOR),
            2
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(UDP_PROTOCOL, 45700), 100, TEST_FLOOR),
            2
        );
        assert_eq!(
            Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, DNS_PORT), 100, TEST_FLOOR),
            2
        );
        for port in [4444u16, 8443, 8080, 1337, 31337] {
            assert_eq!(
                Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, port), 100, TEST_FLOOR),
                2
            );
        }
        assert_eq!(
            Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, 3333), 100, TEST_FLOOR),
            2
        );
    }

    #[test]
    fn exact_floor_value_passes_through() {
        assert_eq!(
            Engine::effective_min_packets(&flow_key(TCP_PROTOCOL, HTTPS_PORT), 5, TEST_FLOOR),
            5
        );
    }

    fn test_limits() -> FlowLimits {
        FlowLimits {
            max_packets_per_direction: 1000,
            max_periods: 1000,
            idle_threshold_us: 1_000_000,
            bulk_min_packets: 4,
            bulk_min_bytes: 1000,
            idle_timeout_us: u64::MAX,
            terminated_timeout_us: u64::MAX,
        }
    }

    fn packet(src_port: u16, timestamp_us: u64) -> UserPacket {
        UserPacket {
            ip_version: IpVersion::V4,
            protocol: TCP_PROTOCOL,
            tcp_flags: TCP_ACK,
            src_ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port,
            dst_port: 80,
            packet_length: 100,
            payload_length: 60,
            header_length: 40,
            tcp_window_size: 65535,
            timestamp_us,
            is_forward: true,
        }
    }

    #[test]
    fn batch_budget_rotates_across_all_eligible_flows() {
        let tracker = FlowTracker::new(100, test_limits(), None);
        let mut inferred = HashSet::new();
        for tick in 1..=4u64 {
            for port in 1..=10u16 {
                tracker.process_packet(packet(port, tick * 1_000_000), false);
            }
            let mut candidates = tracker.uninferred_candidates(|flow| flow.flow_key.src_port != 10);
            select_claims(&mut candidates, 3, |_| false);
            let keys: Vec<_> = candidates.iter().map(|candidate| candidate.key).collect();
            inferred.extend(tracker.claim(&keys).iter().map(|flow| flow.flow_key.src_port));
        }

        assert_eq!(inferred, (1..=9).collect());
    }

    #[test]
    fn pending_confirmation_flow_confirms_under_a_new_flow_flood() {
        const BATCH: usize = 4;
        const REQUIRED_CONFIRMATIONS: usize = 3;
        let tracker = FlowTracker::new(100_000, test_limits(), None);
        let aggregator = AttackAggregator::new(60, 100_000);
        let attack_key = FlowKey::from_packet(&packet(1, 1_000_000));
        tracker.process_packet(packet(1, 1_000_000), false);

        let mut next_port = 10_000u16;
        let mut alerted_at_tick = None;
        for tick in 0..10u64 {
            let timestamp_us = (tick + 2) * 1_000_000;
            tracker.process_packet(packet(1, timestamp_us), false);
            for _ in 0..BATCH * 3 {
                tracker.process_packet(packet(next_port, timestamp_us), false);
                next_port += 1;
            }

            let mut candidates = tracker.uninferred_candidates(|_| true);
            select_claims(&mut candidates, BATCH, |key| aggregator.is_pending_confirmation(key));
            let keys: Vec<_> = candidates.iter().map(|candidate| candidate.key).collect();
            tracker.claim(&keys);

            if keys.contains(&attack_key) && aggregator.should_alert(&attack_key, REQUIRED_CONFIRMATIONS) {
                alerted_at_tick = Some(tick);
                break;
            }
        }

        assert_eq!(alerted_at_tick, Some(2));
    }
}
