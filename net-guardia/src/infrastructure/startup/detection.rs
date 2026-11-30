use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use macros::log;

use crate::adapter::flow_trace_store::FsFlowTraceStore;
use crate::adapter::model_loading::artifact_resolver::FsModelArtifactResolver;
use crate::adapter::model_loading::config_loader::FsModelConfigLoader;
use crate::adapter::model_loading::onnx_runtime::OnnxRuntimeLoader;
use crate::adapter::model_promotion_store::FsModelPromotionStore;
use crate::common::error::io::IOError;
use crate::core::common::statistics::FlowStatistics;
use crate::core::inference::connection_feed::ConnectionFeed;
use crate::core::inference::drift_detector::{DriftDetectorHandle, DriftDetectorRunner};
use crate::core::inference::inference_runtime::{InferencePorts, InferenceRuntime, InitialModel};
use crate::core::inference::model_lifecycle::ModelLifecycleService;
use crate::core::inference::model_promotion::ModelPromotionDeps;
use crate::core::inference::model_promotion::PromoteGate;
use crate::domain::common::config::AppConfig;
use crate::domain::data_plane::flow_stats::FlowStatsLimits;
use crate::domain::detection::flow_features::FlowFeatures;
use crate::domain::detection::log::MLLog;
use crate::domain::detection::model_files::{MANIFEST_FILENAME, MODELS_DIR};
use crate::infrastructure::flow_trace_logger::{RotationPolicy, TrafficLogger};
use crate::infrastructure::startup::{DetectionRuntime, FoundationRuntime};
use crate::interface::detection::flow_trace_sink::FlowTraceSink;
use crate::interface::detection::model_artifact_resolver::ModelArtifactResolver;
use crate::interface::detection::model_config_loader::ModelConfigLoader;
use crate::interface::detection::model_promotion_store::ModelPromotionStore;
use crate::interface::detection::model_runtime::ModelRuntimeLoader;
use crate::interface::system::audit::AuditRepo;

pub fn build_detection(foundation: &FoundationRuntime) -> Result<DetectionRuntime, IOError> {
    let initial_model = load_initial_model(&PathBuf::from(MODELS_DIR).join(MANIFEST_FILENAME));
    let (drift_detector, drift_detector_runner) = build_drift_detector(&foundation.app_config);
    let connection_channel_capacity = foundation
        .app_config
        .load()
        .detection
        .beaconing
        .connection_channel_capacity;
    let (connection_feed, connection_start_rx) = ConnectionFeed::channel(connection_channel_capacity);
    let ports = InferencePorts {
        model_runtime_loader: Arc::new(OnnxRuntimeLoader),
        model_artifact_resolver: Arc::new(FsModelArtifactResolver),
        flow_trace_sink: build_flow_trace_sink(foundation)?,
    };
    let inference_runtime = Arc::new(InferenceRuntime::new(
        foundation.app_config.clone(),
        initial_model,
        drift_detector.clone(),
        connection_feed,
        ports,
    ));

    let flow_stats_cfg = foundation.app_config.load();
    let flow_stats_limits = FlowStatsLimits::new(
        flow_stats_cfg.detection.flow_stats.max_snapshot_entries,
        flow_stats_cfg.detection.flow_stats.max_top_n,
    );
    drop(flow_stats_cfg);
    let flow_statistics = Arc::new(FlowStatistics::new(
        inference_runtime.ml_engine.clone(),
        flow_stats_limits,
    ));

    let promote_gate = Arc::new(PromoteGate::new());
    let validation_gate = Arc::new(PromoteGate::new());
    let model_promotion_deps = Arc::new(ModelPromotionDeps {
        model_runtime_loader: Arc::new(OnnxRuntimeLoader) as Arc<dyn ModelRuntimeLoader>,
        model_artifact_resolver: Arc::new(FsModelArtifactResolver) as Arc<dyn ModelArtifactResolver>,
        model_config_loader: Arc::new(FsModelConfigLoader) as Arc<dyn ModelConfigLoader>,
        promotion_store: Arc::new(FsModelPromotionStore) as Arc<dyn ModelPromotionStore>,
        validation_gate,
    });
    let model_lifecycle = Arc::new(ModelLifecycleService::new(
        inference_runtime.ml_inference.clone(),
        foundation.app_config.clone(),
        model_promotion_deps.clone(),
        foundation.database.clone() as Arc<dyn AuditRepo>,
    ));

    Ok(DetectionRuntime {
        inference_runtime,
        flow_statistics,
        drift_detector,
        drift_detector_runner: Some(drift_detector_runner),
        connection_start_rx: Some(connection_start_rx),
        promote_gate,
        model_promotion_deps,
        model_lifecycle,
    })
}

fn load_initial_model(manifest_path: &Path) -> InitialModel {
    if !manifest_path.exists() {
        return InitialModel::Absent;
    }
    match FsModelConfigLoader.load_manifest_with_sidecar(manifest_path) {
        Ok((config, manifest)) => {
            log!(MLLog::ManifestLoaded(
                manifest.name.clone(),
                manifest.runtime_adapter().to_string(),
                manifest.runtime_feature_count(),
                manifest.labels.len(),
            ));
            InitialModel::Loaded {
                config: Arc::new(config),
                manifest,
            }
        }
        Err(error) => InitialModel::Invalid {
            path: manifest_path.to_path_buf(),
            error,
        },
    }
}

fn build_drift_detector(app_config: &Arc<ArcSwap<AppConfig>>) -> (DriftDetectorHandle, DriftDetectorRunner) {
    let drift_cfg = app_config.load();
    let drift_window_secs = drift_cfg.ml.drift.window_secs;
    let drift_max_snapshots = drift_cfg.ml.drift.max_snapshots;
    let drift_channel_capacity = drift_cfg.ml.drift.channel_capacity;
    drop(drift_cfg);
    DriftDetectorHandle::new(
        Duration::from_secs(drift_window_secs),
        drift_max_snapshots,
        drift_channel_capacity,
    )
}

/// CSV flow-trace logger, present only while traffic logging mode is on.
fn build_flow_trace_sink(foundation: &FoundationRuntime) -> Result<Option<Arc<dyn FlowTraceSink>>, IOError> {
    let config = foundation.app_config.load();
    if config.ml.inference.traffic_logging_mode {
        let csv_path = config.ml.inference.traffic_log_csv_path.clone();
        let mut header = FlowFeatures::all_feature_names_owned().to_vec();
        header.push("Label".to_string());
        let base_path = PathBuf::from(&csv_path);
        let policy = RotationPolicy {
            max_file_bytes: config.ml.flow_trace.max_file_bytes,
            max_file_age: Duration::from_secs(config.ml.flow_trace.max_file_age_secs),
            total_budget_bytes: config.ml.flow_trace.total_budget_bytes,
        };
        let logger = TrafficLogger::new(
            &base_path,
            header,
            policy,
            config.ml.flow_trace.traffic_logger_channel_capacity,
            Some(foundation.channels.control_audit_tx.clone()),
            Arc::new(FsFlowTraceStore),
        )
        .map_err(|e| IOError::CreateFileFailed(csv_path.clone(), e))?;
        log!(MLLog::TrafficLoggingEnabled(csv_path));
        Ok(Some(Arc::new(logger) as Arc<dyn FlowTraceSink>))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;

    use uuid::Uuid;

    use super::*;
    use crate::core::inference::model_adapter::ModelSourceState;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("nguardia-initial-model-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn runtime_for(initial_model: InitialModel) -> InferenceRuntime {
        let app_config = Arc::new(ArcSwap::from_pointee(AppConfig::defaults()));
        let (drift_detector, _runner) = build_drift_detector(&app_config);
        let (connection_feed, _rx) = ConnectionFeed::channel(8);
        let ports = InferencePorts {
            model_runtime_loader: Arc::new(OnnxRuntimeLoader),
            model_artifact_resolver: Arc::new(FsModelArtifactResolver),
            flow_trace_sink: None,
        };
        InferenceRuntime::new(app_config, initial_model, drift_detector, connection_feed, ports)
    }

    #[test]
    fn missing_manifest_starts_dormant() {
        let dir = scratch_dir("missing");

        let initial_model = load_initial_model(&dir.join(MANIFEST_FILENAME));

        assert!(matches!(initial_model, InitialModel::Absent));
        let runtime = runtime_for(initial_model);
        assert!(matches!(
            runtime.ml_inference.model_source_state(),
            ModelSourceState::Dormant
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_manifest_degrades_instead_of_failing_startup() {
        let dir = scratch_dir("invalid");
        let manifest_path = dir.join(MANIFEST_FILENAME);
        fs::write(&manifest_path, "not: [a valid manifest").expect("write manifest");

        let initial_model = load_initial_model(&manifest_path);

        assert!(matches!(initial_model, InitialModel::Invalid { .. }));
        let runtime = runtime_for(initial_model);
        assert!(!runtime.ml_inference.is_active());
        assert!(matches!(
            runtime.ml_inference.model_source_state(),
            ModelSourceState::Error { last_attempted_path: Some(ref path), .. } if *path == manifest_path
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
