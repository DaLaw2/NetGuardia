use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

use macros::log;
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;
use tokio::time::interval;

use super::alert::MLAlert;
use super::drift_detector::DriftDetectorHandle;
use super::runner::Inference;
use crate::core::inference::aggregator::AttackAggregator;
use crate::core::inference::flow_tracker::{ClaimedFlow, FlowTracker};
use crate::core::inference::inference_queue::InferenceQueue;
use crate::domain::detection::flow_features::FlowFeatures;
use crate::domain::detection::flow_tracker::{FlowLimits, FlowSnapshot};
use crate::domain::detection::inference_trigger::InferenceTrigger;
use crate::domain::detection::log::MLLog;
use crate::domain::detection::ml_detection::{DetectionResult, FlowKey, InferenceStats};
use crate::interface::data_plane::packet_sink::PacketSink;
use crate::interface::detection::flow_trace_sink::FlowTraceSink;

const DEFAULT_CONFIRMATIONS: usize = 1;

pub struct EngineConfig {
    pub max_flows: usize,
    pub min_packets: usize,
    pub min_packets_floor: usize,
    pub batch_size: usize,
    pub workers: usize,
    pub queue_capacity: usize,
    pub cleanup_interval_secs: u64,
    pub aggregator_window_secs: u64,
}

#[derive(Default)]
struct EngineCounters {
    first: AtomicU64,
    followup: AtomicU64,
    first_latency_sum_us: AtomicU64,
    first_latency_max_us: AtomicU64,
    alerts_by_class: DashMap<String, u64>,
    traffic_log_dropped: AtomicU64,
    drift_dropped: AtomicU64,
}

pub struct Engine {
    tracker: Arc<FlowTracker>,
    queue: Arc<InferenceQueue>,
    inference_pipeline: Arc<Inference>,
    aggregator: AttackAggregator,
    drift_detector: DriftDetectorHandle,
    ml_alert: Arc<MLAlert>,
    batch_size: usize,
    workers: usize,
    cleanup_interval_secs: u64,
    flow_trace_sink: Option<Arc<dyn FlowTraceSink>>,
    counters: EngineCounters,
    stopped: AtomicBool,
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
        let aggregator = AttackAggregator::new(engine_config.aggregator_window_secs, engine_config.max_flows);
        let trigger = InferenceTrigger::new(engine_config.min_packets, engine_config.min_packets_floor);
        let queue = Arc::new(InferenceQueue::new(engine_config.queue_capacity));
        let tracker = Arc::new(FlowTracker::new(
            engine_config.max_flows,
            flow_limits,
            trigger,
            Arc::clone(&queue),
            Some(connection_tx),
        ));

        Self {
            tracker,
            queue,
            inference_pipeline,
            aggregator,
            drift_detector,
            ml_alert,
            batch_size: engine_config.batch_size.max(1),
            workers: engine_config.workers.max(1),
            cleanup_interval_secs: engine_config.cleanup_interval_secs.max(1),
            flow_trace_sink,
            counters: EngineCounters::default(),
            stopped: AtomicBool::new(false),
        }
    }

    pub fn tracker(&self) -> &Arc<FlowTracker> {
        &self.tracker
    }

    pub fn packet_sink(&self) -> Arc<dyn PacketSink> {
        self.tracker.clone()
    }

    pub fn inference_workers(&self) -> usize {
        self.workers
    }

    pub fn has_traffic_logger(&self) -> bool {
        self.flow_trace_sink.is_some()
    }

    pub fn traffic_logger_directory(&self) -> Option<&Path> {
        self.flow_trace_sink.as_ref().map(|sink| sink.directory())
    }

    pub async fn run(self: Arc<Self>, mut shutdown_rx: oneshot::Receiver<()>) {
        let mut worker_threads = Vec::with_capacity(self.workers);
        for index in 0..self.workers {
            let engine = Arc::clone(&self);
            match thread::Builder::new()
                .name(format!("ml-infer-{index}"))
                .spawn(move || engine.run_worker())
            {
                Ok(handle) => worker_threads.push(handle.thread().clone()),
                Err(err) => log!(MLLog::InferenceWorkerSpawnFailed(err.to_string())),
            }
        }
        self.queue.register_workers(worker_threads);

        let mut ticker = interval(Duration::from_secs(self.cleanup_interval_secs));
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                _ = ticker.tick() => {}
            }

            let engine = Arc::clone(&self);
            if let Err(err) = spawn_blocking(move || engine.housekeeping()).await {
                log!(MLLog::InferenceTaskJoinFailed(err.to_string()));
            }
        }
        self.stopped.store(true, Ordering::Relaxed);
        self.queue.wake_workers();
    }

    fn run_worker(&self) {
        while !self.stopped.load(Ordering::Relaxed) {
            let keys = self.queue.next_batch(self.batch_size);
            if keys.is_empty() {
                self.queue.wait_for_work();
                continue;
            }
            self.process_batch(&keys);
        }
    }

    fn process_batch(&self, keys: &[FlowKey]) {
        let claimed = self.tracker.claim(keys);
        self.record_claims(&claimed, now_us());
        let flows: Vec<FlowSnapshot> = claimed.into_iter().map(|flow| flow.snapshot).collect();
        if flows.is_empty() {
            return;
        }

        if let Some(ref sink) = self.flow_trace_sink {
            self.log_traffic(&flows, sink.as_ref());
        }

        if !self.inference_pipeline.is_active() {
            return;
        }

        self.update_drift(&flows);
        self.run_inference(&flows);
    }

    fn record_claims(&self, claimed: &[ClaimedFlow], now_us: u64) {
        for flow in claimed {
            match flow.first_queued_at_us {
                Some(queued_at_us) => {
                    let latency_us = now_us.saturating_sub(queued_at_us);
                    self.counters.first.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .first_latency_sum_us
                        .fetch_add(latency_us, Ordering::Relaxed);
                    self.counters
                        .first_latency_max_us
                        .fetch_max(latency_us, Ordering::Relaxed);
                }
                None => {
                    self.counters.followup.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn housekeeping(&self) {
        self.tracker.cleanup_stale_flows(now_us());
        self.aggregator.cleanup();
        self.log_alert_summary();

        let dropped_connections = self.tracker.take_dropped_connections();
        if dropped_connections > 0 {
            log!(MLLog::ConnectionFeedDropped(dropped_connections));
        }
        let queue_full = self.queue.take_full();
        let retired_uninferred = self.tracker.take_retired_uninferred();
        let vanished = self.tracker.take_vanished();
        if queue_full + retired_uninferred + vanished > 0 {
            log!(MLLog::InferenceBackpressure(queue_full, retired_uninferred, vanished));
        }
        let traffic_log_dropped = self.counters.traffic_log_dropped.swap(0, Ordering::Relaxed);
        let drift_dropped = self.counters.drift_dropped.swap(0, Ordering::Relaxed);
        if traffic_log_dropped + drift_dropped > 0 {
            log!(MLLog::InferredRowsDropped(traffic_log_dropped, drift_dropped));
        }

        let first = self.counters.first.swap(0, Ordering::Relaxed);
        let latency_sum_us = self.counters.first_latency_sum_us.swap(0, Ordering::Relaxed);
        let latency_max_us = self.counters.first_latency_max_us.swap(0, Ordering::Relaxed);
        let latency_avg_ms = latency_sum_us as f64 / first.max(1) as f64 / 1000.0;
        log!(MLLog::FlowStats(
            self.tracker.flow_count(),
            first,
            self.counters.followup.swap(0, Ordering::Relaxed),
            latency_avg_ms,
            latency_max_us as f64 / 1000.0,
        ));
    }

    fn log_traffic(&self, flows: &[FlowSnapshot], sink: &dyn FlowTraceSink) {
        let feature_names = FlowFeatures::all_feature_names_owned();
        for flow in flows {
            let features = FlowFeatures::extract_from_stats(&flow.feature_stats, feature_names);
            if !sink.log_row(features.to_csv_line()) {
                self.counters.traffic_log_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn update_drift(&self, flows: &[FlowSnapshot]) {
        let Some(config) = self.inference_pipeline.active_config() else {
            return;
        };
        for flow in flows {
            let features = FlowFeatures::extract_from_stats(&flow.feature_stats, &config.ae_feature_names);
            if !self.drift_detector.update(features.features, config.clone()) {
                self.counters.drift_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn run_inference(&self, flows: &[FlowSnapshot]) {
        log!(MLLog::RunningInference(flows.len()));

        let start = Instant::now();
        let results = self.inference_pipeline.infer_batch(flows);
        let elapsed_us = start.elapsed().as_micros() as u64;

        let stats = InferenceStats::from_results(&results, elapsed_us);
        self.inference_pipeline.record_qps(stats.flows_per_second);

        if results.len() != flows.len() {
            log!(MLLog::InferenceResults(flows.len(), results.len()));
        }

        log!(MLLog::InferenceCompleted(
            stats.total_flows,
            stats.malicious_flows,
            stats.benign_flows,
            (elapsed_us as f64 / 1000.0) as u32,
            stats.flows_per_second
        ));

        for result in results.iter().filter(|result| result.is_attack) {
            if self.should_alert(result) {
                let attack_type = result
                    .attack_type
                    .map(|attack_type| attack_type.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                log!(MLLog::ThreatDetected(
                    format!("{:?}", result.direction),
                    result.flow_key.clone(),
                    attack_type.clone(),
                    result.confidence,
                    result.ae_score,
                ));
                self.ml_alert.broadcast_alert(result);
                *self.counters.alerts_by_class.entry(attack_type).or_default() += 1;
            }
        }
    }

    fn log_alert_summary(&self) {
        let classes: Vec<String> = self
            .counters
            .alerts_by_class
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        let mut counts: Vec<(String, u64)> = classes
            .iter()
            .filter_map(|class| self.counters.alerts_by_class.remove(class))
            .collect();
        if counts.is_empty() {
            return;
        }
        counts.sort();
        let total: u64 = counts.iter().map(|(_, count)| count).sum();
        let summary: Vec<String> = counts.iter().map(|(class, count)| format!("{class}={count}")).collect();
        log!(MLLog::ThreatSummary(total, summary.join(", ")));
    }

    fn should_alert(&self, result: &DetectionResult) -> bool {
        let required_confirmations = result
            .attack_type
            .and_then(|attack_type| self.inference_pipeline.confirmations_for_attack_type(attack_type))
            .unwrap_or(DEFAULT_CONFIRMATIONS);
        self.aggregator
            .should_alert(&result.flow_key_raw, required_confirmations)
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}
