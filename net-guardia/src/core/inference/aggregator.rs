use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::domain::detection::ml_detection::FlowKey;

#[derive(Default)]
struct FlowDetections {
    hits: Vec<Instant>,
    required: usize,
}

pub struct AttackAggregator {
    detections: DashMap<FlowKey, FlowDetections>,
    window_duration: Duration,
    max_flow_keys: usize,
}

impl AttackAggregator {
    pub fn new(window_secs: u64, max_flow_keys: usize) -> Self {
        Self {
            detections: DashMap::new(),
            window_duration: Duration::from_secs(window_secs),
            max_flow_keys: max_flow_keys.max(1),
        }
    }

    pub fn should_alert(&self, flow_key: &FlowKey, required_confirmations: usize) -> bool {
        if required_confirmations <= 1 {
            return true;
        }
        if self.detections.len() >= self.max_flow_keys && !self.detections.contains_key(flow_key) {
            return false;
        }

        let now = Instant::now();
        let mut flow = self.detections.entry(*flow_key).or_default();
        flow.hits
            .retain(|time| now.duration_since(*time) < self.window_duration);
        flow.hits.push(now);
        flow.required = required_confirmations;
        if flow.hits.len() < required_confirmations {
            return false;
        }
        drop(flow);
        self.detections.remove(flow_key);
        true
    }

    pub fn is_pending_confirmation(&self, flow_key: &FlowKey) -> bool {
        let now = Instant::now();
        self.detections.get(flow_key).is_some_and(|flow| {
            let live = flow
                .hits
                .iter()
                .filter(|time| now.duration_since(**time) < self.window_duration)
                .count();
            live > 0 && live < flow.required
        })
    }

    pub fn cleanup(&self) {
        self.cleanup_at(Instant::now());
    }

    fn cleanup_at(&self, now: Instant) {
        self.detections.retain(|_, flow| {
            flow.hits
                .retain(|time| now.duration_since(*time) < self.window_duration);
            !flow.hits.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::data_plane::ip_version::IpVersion;

    fn aggregator() -> AttackAggregator {
        AttackAggregator::new(60, 1024)
    }

    fn test_key() -> FlowKey {
        FlowKey {
            src_ip: [192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 12345,
            dst_port: 80,
            protocol: 6,
            ip_version: IpVersion::V4,
        }
    }

    #[test]
    fn required_three_fires_on_third_hit() {
        let agg = aggregator();
        let key = test_key();
        assert!(!agg.should_alert(&key, 3));
        assert!(!agg.should_alert(&key, 3));
        assert!(agg.should_alert(&key, 3));
    }

    #[test]
    fn required_one_fires_immediately() {
        let agg = aggregator();
        let key = test_key();
        assert!(agg.should_alert(&key, 1));
    }

    #[test]
    fn required_six_needs_six_hits() {
        let agg = aggregator();
        let key = test_key();
        for _ in 0..5 {
            assert!(!agg.should_alert(&key, 6));
        }
        assert!(agg.should_alert(&key, 6));
    }

    #[test]
    fn cleanup_preserves_fresh_entries() {
        let agg = aggregator();
        let key = test_key();
        agg.should_alert(&key, 10);
        assert!(agg.detections.contains_key(&key));
        agg.cleanup();
        assert!(agg.detections.contains_key(&key));
    }

    #[test]
    fn independent_flows_track_separately() {
        let agg = aggregator();
        let key_a = test_key();
        let mut key_b = test_key();
        key_b.dst_port = 81;
        assert!(!agg.should_alert(&key_a, 2));
        assert!(!agg.should_alert(&key_b, 2));
        assert!(agg.should_alert(&key_a, 2));
        assert!(agg.should_alert(&key_b, 2));
    }

    #[test]
    fn full_table_rejects_new_pending_keys_but_not_single_confirmation_alerts() {
        let agg = AttackAggregator::new(60, 1);
        let mut second_key = test_key();
        second_key.dst_port = 81;

        assert!(!agg.should_alert(&test_key(), 2));
        assert!(!agg.should_alert(&second_key, 2));
        assert!(!agg.should_alert(&second_key, 2));
        assert!(agg.should_alert(&second_key, 1));
        assert!(agg.should_alert(&test_key(), 2));
        assert_eq!(agg.detections.len(), 0);
    }
}
