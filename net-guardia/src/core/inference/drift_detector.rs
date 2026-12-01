use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use macros::log;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::interval;

use crate::common::log::audit::AuditLog;
use crate::domain::common::event::DriftDetectedEvent;
use crate::domain::detection::drift::{DriftReport, FeatureBaselines};
use crate::domain::detection::log::MLLog;
use crate::domain::detection::ml_inference_config::MLInferenceConfig;

const DRIFT_AUDIT_ACTOR: &str = "system";
const DRIFT_DETECTED_ACTION: &str = "ml_drift_detected";
const DRIFT_CLEARED_ACTION: &str = "ml_drift_cleared";

enum DriftCmd {
    Update {
        features: Vec<f64>,
        config: Arc<MLInferenceConfig>,
    },
    CheckDrift {
        reply: oneshot::Sender<Option<DriftReport>>,
    },
}

#[derive(Clone)]
pub struct DriftDetectorHandle {
    tx: mpsc::Sender<DriftCmd>,
}

pub struct DriftDetectorRunner {
    rx: mpsc::Receiver<DriftCmd>,
    drift_window: Duration,
    max_snapshots: usize,
}

impl DriftDetectorHandle {
    pub fn new(drift_window: Duration, max_snapshots: usize, channel_capacity: usize) -> (Self, DriftDetectorRunner) {
        let (tx, rx) = mpsc::channel::<DriftCmd>(channel_capacity);
        (
            Self { tx },
            DriftDetectorRunner {
                rx,
                drift_window,
                max_snapshots,
            },
        )
    }
}

impl DriftDetectorRunner {
    pub async fn run(mut self) {
        let mut detector = DriftDetector::new(None, self.drift_window, self.max_snapshots);
        let mut baseline_source: Option<Arc<MLInferenceConfig>> = None;
        while let Some(cmd) = self.rx.recv().await {
            match cmd {
                DriftCmd::Update { features, config } => {
                    if !baseline_source
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &config))
                    {
                        detector = DriftDetector::new(
                            FeatureBaselines::from_inference_config(&config),
                            self.drift_window,
                            self.max_snapshots,
                        );
                        baseline_source = Some(config);
                    }
                    detector.update(features);
                }
                DriftCmd::CheckDrift { reply } => {
                    let _ = reply.send(detector.check_drift());
                }
            }
        }
    }
}

impl DriftDetectorHandle {
    pub fn update(&self, features: Vec<f64>, config: Arc<MLInferenceConfig>) {
        if let Err(err) = self.tx.try_send(DriftCmd::Update { features, config }) {
            let reason = match err {
                TrySendError::Full(_) => "channel full",
                TrySendError::Closed(_) => "channel closed",
            };
            log!(MLLog::DriftUpdateDropped(reason));
        }
    }

    pub async fn check_drift(&self) -> Option<Option<DriftReport>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if let Err(err) = self.tx.try_send(DriftCmd::CheckDrift { reply: reply_tx }) {
            let reason = match err {
                TrySendError::Full(_) => "channel full",
                TrySendError::Closed(_) => "channel closed",
            };
            log!(MLLog::DriftCheckFailed(reason));
            return None;
        }
        reply_rx
            .await
            .inspect_err(|_| log!(MLLog::DriftCheckFailed("reply channel closed")))
            .ok()
    }
}

pub struct DriftDetector {
    snapshots: VecDeque<(Instant, Vec<f64>)>,
    num_features: usize,
    baselines: Option<FeatureBaselines>,
    drift_window: Duration,
    max_snapshots: usize,
}

impl DriftDetector {
    pub fn new(baselines: Option<FeatureBaselines>, drift_window: Duration, max_snapshots: usize) -> Self {
        let num_features = baselines.as_ref().map_or(0, |b| b.names.len());
        Self {
            snapshots: VecDeque::new(),
            num_features,
            baselines,
            drift_window,
            max_snapshots,
        }
    }

    pub fn update(&mut self, features: Vec<f64>) {
        let now = Instant::now();
        self.snapshots.push_back((now, features));
        self.evict_stale(now);
        while self.snapshots.len() > self.max_snapshots {
            self.snapshots.pop_front();
        }
    }

    pub fn check_drift(&self) -> Option<DriftReport> {
        let baselines = self.baselines.as_ref()?;
        if self.snapshots.is_empty() || self.num_features == 0 {
            return None;
        }

        let n = self.snapshots.len() as f64;
        let mut sums = vec![0.0_f64; self.num_features];

        for (_, features) in &self.snapshots {
            for (i, &val) in features.iter().enumerate().take(self.num_features) {
                sums[i] += val;
            }
        }

        let mut drifted_features = Vec::new();
        let mut max_deviation = 0.0_f64;

        for (i, (sum, (bl_mean, bl_std))) in sums
            .iter()
            .zip(baselines.means.iter().zip(baselines.stds.iter()))
            .enumerate()
            .take(self.num_features)
        {
            let current_mean = sum / n;

            if *bl_std < 1e-12 {
                continue;
            }

            let deviation = ((current_mean - bl_mean) / bl_std).abs();
            if deviation > 3.0 {
                drifted_features.push(baselines.names[i].clone());
                if deviation > max_deviation {
                    max_deviation = deviation;
                }
            }
        }

        if drifted_features.is_empty() {
            None
        } else {
            Some(DriftReport {
                drifted_features,
                max_deviation,
            })
        }
    }

    fn evict_stale(&mut self, now: Instant) {
        while let Some((ts, _)) = self.snapshots.front() {
            if now.duration_since(*ts) > self.drift_window {
                self.snapshots.pop_front();
            } else {
                break;
            }
        }
    }
}

pub async fn run_drift_monitor(drift_detector: DriftDetectorHandle, drift_tx: broadcast::Sender<DriftDetectedEvent>) {
    let mut tick = interval(Duration::from_secs(60));
    let mut drifting = false;
    loop {
        tick.tick().await;
        let Some(report) = drift_detector.check_drift().await else {
            continue;
        };
        let Some((event, action)) = drift_transition(&mut drifting, report) else {
            continue;
        };
        if drift_tx.send(event).is_err() {
            log!(AuditLog::AuditPublishFailed(
                "no active drift audit receivers",
                DRIFT_AUDIT_ACTOR,
                action,
            ));
        }
    }
}

fn drift_transition(drifting: &mut bool, report: Option<DriftReport>) -> Option<(DriftDetectedEvent, &'static str)> {
    if report.is_some() == *drifting {
        return None;
    }
    *drifting = report.is_some();
    Some(match report {
        Some(report) => {
            log!(MLLog::DriftDetected(
                report.drifted_features.len(),
                report.max_deviation
            ));
            let event = DriftDetectedEvent {
                drifted_features: report.drifted_features,
                max_deviation: report.max_deviation,
            };
            (event, DRIFT_DETECTED_ACTION)
        }
        None => {
            log!(MLLog::DriftCleared);
            let event = DriftDetectedEvent {
                drifted_features: Vec::new(),
                max_deviation: 0.0,
            };
            (event, DRIFT_CLEARED_ACTION)
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::time::timeout;

    use crate::core::inference::drift_detector::{
        DRIFT_CLEARED_ACTION, DRIFT_DETECTED_ACTION, DriftDetector, DriftDetectorHandle, drift_transition,
    };
    use crate::domain::detection::drift::{DriftReport, FeatureBaselines};
    use crate::domain::detection::ml_inference_config::MLInferenceConfig;

    fn sidecar(mean: f64, std: f64) -> Arc<MLInferenceConfig> {
        Arc::new(MLInferenceConfig {
            ae_feature_names: vec!["fwd_bytes".to_string()],
            ae_clip_params: HashMap::new(),
            ae_scaler_mean: vec![mean],
            ae_scaler_std: vec![std],
            ae_post_clip_min: -5.0,
            ae_post_clip_max: 5.0,
            classifier_feature_names: vec!["fwd_bytes".to_string()],
            minmax_params: HashMap::new(),
            robust_params: HashMap::new(),
            quantile_params: HashMap::new(),
        })
    }

    fn make_baselines(n: usize) -> FeatureBaselines {
        FeatureBaselines {
            names: (0..n).map(|i| format!("feature_{i}")).collect(),
            means: vec![0.0; n],
            stds: vec![1.0; n],
        }
    }

    #[test]
    fn no_drift_when_within_threshold() {
        let baselines = make_baselines(3);
        let mut detector = DriftDetector::new(Some(baselines), Duration::from_secs(3600), 10_000);
        detector.update(vec![1.0, -1.0, 2.0]);
        detector.update(vec![0.5, -0.5, 1.5]);
        assert!(detector.check_drift().is_none());
    }

    #[test]
    fn drift_detected_when_exceeds_threshold() {
        let baselines = make_baselines(3);
        let mut detector = DriftDetector::new(Some(baselines), Duration::from_secs(3600), 10_000);
        detector.update(vec![5.0, 0.0, 0.0]);
        detector.update(vec![5.0, 0.0, 0.0]);
        let report = detector.check_drift().unwrap();
        assert!(report.drifted_features.contains(&"feature_0".to_string()));
        assert!(report.max_deviation > 3.0);
    }

    #[test]
    fn no_baselines_means_no_drift() {
        let mut detector = DriftDetector::new(None, Duration::from_secs(3600), 10_000);
        detector.update(vec![100.0, 200.0]);
        assert!(detector.check_drift().is_none());
    }

    #[test]
    fn empty_snapshots_no_drift() {
        let baselines = make_baselines(3);
        let detector = DriftDetector::new(Some(baselines), Duration::from_secs(3600), 10_000);
        assert!(detector.check_drift().is_none());
    }

    #[test]
    fn raw_features_at_training_mean_do_not_drift() {
        let baselines = FeatureBaselines {
            names: vec!["flow_duration".to_string(), "fwd_bytes".to_string()],
            means: vec![1_775_639.8, 673.4],
            stds: vec![12_196_313.2, 1_969.9],
        };
        let mut detector = DriftDetector::new(Some(baselines), Duration::from_secs(3600), 10_000);
        detector.update(vec![1_775_639.8, 673.4]);
        assert!(detector.check_drift().is_none());

        detector.update(vec![1_775_639.8, 673.4 + 10.0 * 1_969.9]);
        let report = detector.check_drift().expect("shifted raw mean must drift");
        assert_eq!(report.drifted_features, vec!["fwd_bytes".to_string()]);
    }

    #[tokio::test]
    async fn baselines_follow_model_reload() {
        let (handle, runner) = DriftDetectorHandle::new(Duration::from_secs(3600), 10_000, 16);
        tokio::spawn(runner.run());
        let old_model = sidecar(0.0, 1.0);
        let new_model = sidecar(1_000.0, 10.0);

        handle.update(vec![0.0], old_model);
        assert!(matches!(handle.check_drift().await, Some(None)));

        handle.update(vec![1_000.0], new_model);
        assert!(matches!(handle.check_drift().await, Some(None)));
    }

    #[test]
    fn persistent_drift_is_reported_only_on_transitions() {
        let report = || {
            Some(DriftReport {
                drifted_features: vec!["fwd_bytes".to_string()],
                max_deviation: 4.0,
            })
        };
        let mut drifting = false;

        let actions: Vec<_> = [report(), report(), report(), None, None, report()]
            .into_iter()
            .map(|report| drift_transition(&mut drifting, report).map(|(_, action)| action))
            .collect();

        assert_eq!(
            actions,
            vec![
                Some(DRIFT_DETECTED_ACTION),
                None,
                None,
                Some(DRIFT_CLEARED_ACTION),
                None,
                Some(DRIFT_DETECTED_ACTION),
            ]
        );
    }

    #[tokio::test]
    async fn check_drift_does_not_wait_behind_full_update_channel() {
        let (handle, _runner) = DriftDetectorHandle::new(Duration::from_secs(3600), 10, 1);
        handle.update(vec![1.0], sidecar(0.0, 1.0));

        let result = timeout(Duration::from_millis(50), handle.check_drift())
            .await
            .expect("check must not wait behind queued updates");

        assert!(result.is_none());
    }
}
