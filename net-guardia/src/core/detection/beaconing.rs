use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use macros::log;
use tokio::sync::mpsc;
use tokio::time::interval;

use crate::domain::common::config::AppConfig;
use crate::domain::common::event::{DetectionEvent, DetectionSource};
use crate::domain::detection::attack_type::CanonicalAttackType;
use crate::domain::detection::connection_start::ConnectionStart;
use crate::domain::detection::log::DetectionLog;

/// Flags (src, dst, protocol, dst_port) pairs whose new connections start at regular intervals.
/// Fed by every new flow on the packet path, not by ML alerts, so it finds C2 the model misses
/// and does not mistake per-tick ML re-alerts of one long flow for periodicity.
pub struct BeaconingDetector {
    state: BeaconingState,
    connection_rx: mpsc::Receiver<ConnectionStart>,
    detection_tx: mpsc::Sender<DetectionEvent>,
    analysis_interval_secs: u64,
}

impl BeaconingDetector {
    pub fn new(
        app_config: &Arc<ArcSwap<AppConfig>>,
        connection_rx: mpsc::Receiver<ConnectionStart>,
        detection_tx: mpsc::Sender<DetectionEvent>,
    ) -> Self {
        let cfg = app_config.load();
        let beaconing = &cfg.detection.beaconing;
        Self {
            state: BeaconingState::new(
                beaconing.min_observations,
                beaconing.cv_threshold,
                beaconing.max_cache_entries,
                beaconing.max_timestamps_per_flow,
                beaconing.expiry_secs,
                beaconing.alert_cooldown_secs,
            ),
            connection_rx,
            detection_tx,
            analysis_interval_secs: beaconing.analysis_interval_secs,
        }
    }

    pub async fn run(mut self) {
        log!(DetectionLog::BeaconingDetectorStarted);
        let mut analysis_interval = interval(Duration::from_secs(self.analysis_interval_secs));
        loop {
            tokio::select! {
                connection = self.connection_rx.recv() => {
                    match connection {
                        Some(connection) => self.state.record_connection(&connection),
                        None => break,
                    }
                }
                _ = analysis_interval.tick() => {
                    for event in self.state.analyze() {
                        super::send_detection_or_log(&self.detection_tx, event);
                    }
                    self.state.cleanup();
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct BeaconingKey {
    src_ip: String,
    dst_ip: String,
    protocol: u8,
    dst_port: u16,
}

struct CachedFlow {
    /// Connection start times in microseconds, kept sorted.
    start_times_us: Vec<u64>,
    last_seen: Instant,
    last_alerted: Option<Instant>,
}

pub struct BeaconingState {
    flow_cache: DashMap<BeaconingKey, CachedFlow>,
    min_observations: usize,
    cv_threshold: f64,
    max_cache_entries: usize,
    max_timestamps_per_flow: usize,
    expiry_secs: u64,
    alert_cooldown_secs: u64,
}

impl BeaconingState {
    pub fn new(
        min_observations: usize,
        cv_threshold: f64,
        max_cache_entries: usize,
        max_timestamps_per_flow: usize,
        expiry_secs: u64,
        alert_cooldown_secs: u64,
    ) -> Self {
        Self {
            flow_cache: DashMap::new(),
            min_observations,
            cv_threshold,
            max_cache_entries,
            max_timestamps_per_flow,
            expiry_secs,
            alert_cooldown_secs,
        }
    }

    pub fn record_connection(&self, connection: &ConnectionStart) {
        let flow_key = &connection.flow_key;
        let key = BeaconingKey {
            src_ip: flow_key.src_ip_string(),
            dst_ip: flow_key.dst_ip_string(),
            protocol: flow_key.protocol,
            dst_port: flow_key.dst_port,
        };
        let now = Instant::now();

        let mut entry = self.flow_cache.entry(key).or_insert_with(|| CachedFlow {
            start_times_us: Vec::new(),
            last_seen: now,
            last_alerted: None,
        });

        let position = entry.start_times_us.partition_point(|&t| t <= connection.start_time_us);
        entry.start_times_us.insert(position, connection.start_time_us);
        entry.last_seen = now;

        if entry.start_times_us.len() > self.max_timestamps_per_flow {
            let excess = entry.start_times_us.len() - self.max_timestamps_per_flow;
            entry.start_times_us.drain(..excess);
        }
    }

    pub fn analyze(&self) -> Vec<DetectionEvent> {
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.alert_cooldown_secs);

        let mut candidates: Vec<(BeaconingKey, f64, usize)> = Vec::new();
        for entry in self.flow_cache.iter() {
            let flow = entry.value();
            if flow.start_times_us.len() < self.min_observations {
                continue;
            }
            if let Some(last) = flow.last_alerted
                && now.duration_since(last) < cooldown
            {
                continue;
            }
            let cv = compute_cv(&flow.start_times_us);
            if cv < self.cv_threshold {
                candidates.push((entry.key().clone(), cv, flow.start_times_us.len()));
            }
        }

        let mut events = Vec::new();
        for (key, cv, count) in candidates {
            log!(DetectionLog::BeaconingDetected(
                key.src_ip.clone(),
                key.dst_ip.clone(),
                key.dst_port,
                cv,
                count,
            ));

            events.push(DetectionEvent {
                source: DetectionSource::Beaconing,
                attack_type: CanonicalAttackType::C2Beacon.as_str().to_string(),
                confidence: (1.0 - cv / self.cv_threshold) as f32 * 0.5 + 0.5,
                source_ip: key.src_ip.clone(),
                dest_ip: key.dst_ip.clone(),
                protocol: key.protocol,
                packet_count: count as u64,
                flow_duration_us: 0,
                ae_score: 0.0,
                anomaly_score: 0.0,
                c2_score: 0.0,
            });

            if let Some(mut entry) = self.flow_cache.get_mut(&key) {
                entry.last_alerted = Some(now);
            }
        }

        events
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        let expiry = Duration::from_secs(self.expiry_secs);

        self.flow_cache
            .retain(|_, flow| now.duration_since(flow.last_seen) < expiry);

        if self.flow_cache.len() > self.max_cache_entries {
            let excess = self.flow_cache.len() - self.max_cache_entries;
            let keys_to_remove: Vec<BeaconingKey> =
                self.flow_cache.iter().take(excess).map(|e| e.key().clone()).collect();
            for key in keys_to_remove {
                self.flow_cache.remove(&key);
            }
        }
    }
}

pub fn compute_cv(timestamps_us: &[u64]) -> f64 {
    if timestamps_us.len() < 2 {
        return f64::MAX;
    }

    let mut sum = 0.0;
    let mut sum_sq = 0.0;
    let mut count = 0;
    for window in timestamps_us.windows(2) {
        let interval = window[1].saturating_sub(window[0]) as f64 / 1_000_000.0;
        sum += interval;
        sum_sq += interval * interval;
        count += 1;
    }

    let n = count as f64;
    let mean = sum / n;

    if mean <= 0.0 {
        return f64::MAX;
    }
    let variance = ((sum_sq / n) - (mean * mean)).max(0.0);
    let std = variance.sqrt();

    std / mean
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use crate::core::detection::beaconing::{BeaconingState, CachedFlow, compute_cv};
    use crate::domain::common::event::DetectionSource;
    use crate::domain::data_plane::ip_version::IpVersion;
    use crate::domain::detection::attack_type::CanonicalAttackType;
    use crate::domain::detection::connection_start::ConnectionStart;
    use crate::domain::detection::ml_detection::FlowKey;

    const SEC_US: u64 = 1_000_000;

    fn test_key(protocol: u8, dst_port: u16) -> super::BeaconingKey {
        super::BeaconingKey {
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "1.2.3.4".to_string(),
            protocol,
            dst_port,
        }
    }

    fn cached(start_times_us: Vec<u64>) -> CachedFlow {
        CachedFlow {
            start_times_us,
            last_seen: Instant::now(),
            last_alerted: None,
        }
    }

    fn connection(src_port: u16, start_time_us: u64) -> ConnectionStart {
        let mut src_ip = [0u8; 16];
        src_ip[..4].copy_from_slice(&[10, 0, 0, 1]);
        let mut dst_ip = [0u8; 16];
        dst_ip[..4].copy_from_slice(&[1, 2, 3, 4]);
        ConnectionStart {
            flow_key: FlowKey {
                src_ip,
                dst_ip,
                src_port,
                dst_port: 443,
                protocol: 6,
                ip_version: IpVersion::V4,
            },
            start_time_us,
        }
    }

    #[test]
    fn cv_perfectly_periodic() {
        let timestamps: Vec<u64> = (0..10).map(|i| i * 60 * SEC_US).collect();
        let cv = compute_cv(&timestamps);
        assert!(cv < 0.01, "Perfectly periodic CV should be ~0, got {cv}");
    }

    #[test]
    fn cv_random_high() {
        let timestamps: Vec<u64> = [0, 1, 100, 101, 500, 501].iter().map(|s| s * SEC_US).collect();
        let cv = compute_cv(&timestamps);
        assert!(cv > 0.5, "Random intervals CV should be high, got {cv}");
    }

    #[test]
    fn cv_with_slight_jitter() {
        let timestamps: Vec<u64> = [0, 60_000, 121_000, 179_000, 240_000, 299_000]
            .iter()
            .map(|ms| ms * 1_000)
            .collect();
        let cv = compute_cv(&timestamps);
        assert!(cv < 0.3, "Slight jitter CV should be < 0.3, got {cv}");
    }

    #[test]
    fn cv_insufficient_data() {
        assert_eq!(compute_cv(&[0]), f64::MAX);
        assert_eq!(compute_cv(&[]), f64::MAX);
    }

    #[test]
    fn beaconing_state_detects_periodic_flows() {
        let state = BeaconingState::new(5, 0.3, 50_000, 100, 3600, 120);
        state
            .flow_cache
            .insert(test_key(6, 443), cached((0..10).map(|i| i * 60 * SEC_US).collect()));
        let events = state.analyze();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source, DetectionSource::Beaconing);
        assert_eq!(events[0].attack_type, CanonicalAttackType::C2Beacon.as_str());
        assert_eq!(events[0].protocol, 6);
    }

    #[test]
    fn periodic_new_connections_are_detected_from_their_start_times() {
        let state = BeaconingState::new(5, 0.3, 50_000, 100, 3600, 120);
        for i in 0..6u64 {
            state.record_connection(&connection(40_000 + i as u16, i * 30 * SEC_US));
        }

        let events = state.analyze();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source_ip, "10.0.0.1");
        assert_eq!(events[0].dest_ip, "1.2.3.4");
    }

    #[test]
    fn out_of_order_connections_are_kept_sorted() {
        let state = BeaconingState::new(1, 0.3, 50_000, 100, 3600, 120);
        for start in [3, 1, 2] {
            state.record_connection(&connection(40_000, start * SEC_US));
        }

        let flow = state.flow_cache.get(&test_key(6, 443)).expect("tracked");
        assert_eq!(flow.start_times_us, vec![SEC_US, 2 * SEC_US, 3 * SEC_US]);
    }

    #[test]
    fn record_connection_respects_configured_timestamp_cap() {
        let state = BeaconingState::new(1, 0.3, 50_000, 3, 3600, 120);
        for i in 0..5u64 {
            state.record_connection(&connection(40_000, i * SEC_US));
        }

        assert_eq!(
            state
                .flow_cache
                .get(&test_key(6, 443))
                .expect("tracked")
                .start_times_us
                .len(),
            3
        );
    }

    #[test]
    fn beaconing_state_keeps_protocols_separate_and_emits_observed_protocol() {
        let state = BeaconingState::new(3, 0.3, 50_000, 100, 3600, 120);
        state
            .flow_cache
            .insert(test_key(17, 53), cached((0..3).map(|i| i * 60 * SEC_US).collect()));
        state.flow_cache.insert(test_key(6, 53), cached(vec![0]));

        let events = state.analyze();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].protocol, 17);
        assert_eq!(events[0].source_ip, "10.0.0.1");
        assert_eq!(events[0].dest_ip, "1.2.3.4");
    }
}
