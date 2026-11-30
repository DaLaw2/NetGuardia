use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use macros::log;
use tokio::sync::oneshot;

use crate::common::worker::Worker;
use crate::core::detection::metrics::FusionMetrics;
use crate::core::inference::alert::MLAlert;
use crate::core::inference::connection_feed::ConnectionFeed;
use crate::core::inference::drift_detector::DriftDetectorHandle;
use crate::core::inference::engine::EngineConfig;
use crate::core::inference::engine::{Engine, FlowTracking};
use crate::core::inference::model_adapter::ModelSourceState;
use crate::core::inference::model_loader::build_adapter;
use crate::core::inference::runner::Inference;
use crate::domain::common::config::AppConfig;
use crate::domain::detection::error::MLError;
use crate::domain::detection::flow_tracker::FlowLimits;
use crate::domain::detection::log::MLLog;
use crate::domain::detection::manifest::ModelManifest;
use crate::domain::detection::ml_inference_config::MLInferenceConfig;
use crate::domain::detection::model_files::{MANIFEST_FILENAME, MODELS_DIR};
use crate::domain::detection::model_source::ModelInfo;
use crate::interface::detection::flow_trace_sink::FlowTraceSink;
use crate::interface::detection::model_artifact_resolver::ModelArtifactResolver;
use crate::interface::detection::model_runtime::ModelRuntimeLoader;

/// Driven ports the inference runtime is built on; the composition root supplies the adapters.
pub struct InferencePorts {
    pub model_runtime_loader: Arc<dyn ModelRuntimeLoader>,
    pub model_artifact_resolver: Arc<dyn ModelArtifactResolver>,
    pub flow_trace_sink: Option<Arc<dyn FlowTraceSink>>,
}

/// The model package found on disk at startup. A package that fails to load does not abort
/// startup: the runtime starts in the `Error` source state and the model watcher can recover it.
pub enum InitialModel {
    Absent,
    Loaded {
        config: Arc<MLInferenceConfig>,
        manifest: ModelManifest,
    },
    Invalid {
        path: PathBuf,
        error: MLError,
    },
}

pub struct InferenceRuntime {
    pub ml_alert: Arc<MLAlert>,
    pub ml_inference: Arc<Inference>,
    pub ml_engine: Arc<Engine>,
    pub fusion_metrics: Arc<FusionMetrics>,
    pub model_runtime_loader: Arc<dyn ModelRuntimeLoader>,
    pub model_artifact_resolver: Arc<dyn ModelArtifactResolver>,
}

impl InferenceRuntime {
    pub fn new(
        app_config: Arc<ArcSwap<AppConfig>>,
        initial_model: InitialModel,
        drift_detector: DriftDetectorHandle,
        connection_feed: Arc<ConnectionFeed>,
        ports: InferencePorts,
    ) -> Self {
        let InferencePorts {
            model_runtime_loader,
            model_artifact_resolver,
            flow_trace_sink,
        } = ports;
        let config = app_config.load();
        let batch_size = config.ml.inference.inference_batch_size;
        let onnx_load_timeout = Duration::from_secs(config.ml.inference.onnx_load_timeout_secs);

        let initial_state = match initial_model {
            InitialModel::Loaded {
                config: inference_config,
                manifest,
            } => {
                let manifest_path = PathBuf::from(MODELS_DIR).join(MANIFEST_FILENAME);
                match build_adapter(
                    &manifest,
                    Some(&manifest_path),
                    &inference_config,
                    batch_size,
                    onnx_load_timeout,
                    model_runtime_loader.as_ref(),
                    model_artifact_resolver.as_ref(),
                ) {
                    Ok(adapter) => {
                        let info = ModelInfo::new(
                            manifest.name.clone(),
                            manifest.runtime_adapter().to_string(),
                            current_epoch_secs(),
                            manifest.runtime_feature_count(),
                        );
                        log!(MLLog::ModelsLoaded(format!(
                            "{} ({}) — {} features, {} labels",
                            manifest.name,
                            manifest.runtime_adapter(),
                            manifest.runtime_feature_count(),
                            manifest.labels.len()
                        )));
                        ModelSourceState::Active {
                            adapter,
                            config: inference_config,
                            info,
                        }
                    }
                    Err(e) => {
                        log!(MLLog::ModelReloadFailed(e.to_string()));
                        ModelSourceState::Error {
                            msg: e.to_string(),
                            since: SystemTime::now(),
                            last_attempted_path: Some(manifest_path),
                        }
                    }
                }
            }
            InitialModel::Invalid { path, error } => {
                log!(MLLog::ModelReloadFailed(error.to_string()));
                ModelSourceState::Error {
                    msg: error.to_string(),
                    since: SystemTime::now(),
                    last_attempted_path: Some(path),
                }
            }
            InitialModel::Absent => {
                log!(MLLog::ModelsLoaded(
                    "no manifest present — ML source dormant".to_string()
                ));
                ModelSourceState::Dormant
            }
        };

        let ml_inference = Arc::new(Inference::new(initial_state, app_config.clone()));
        let ml_alert = Arc::new(MLAlert::new(config.ml.alert_channel_capacity));

        let engine_config = EngineConfig {
            max_flows: config.ml.inference.max_concurrent_flows,
            min_packets: config.ml.inference.min_packets_for_inference,
            min_packets_floor: config.ml.inference.min_packets_floor,
            batch_size: config.ml.inference.inference_batch_size,
            inference_interval_secs: config.ml.inference.inference_interval_secs,
            aggregator_window_secs: config.ml.inference.aggregator_window_secs,
            confirmation_window_fraction: config.ml.inference.confirmation_window_fraction,
        };

        let flow_limits = FlowLimits {
            max_packets_per_direction: config.ml.flow.max_packets_per_direction,
            max_periods: config.ml.flow.max_periods,
            idle_threshold_us: config.ml.flow.idle_threshold_us,
            bulk_min_packets: config.ml.flow.bulk_min_packets,
            bulk_min_bytes: config.ml.flow.bulk_min_bytes,
            idle_timeout_us: config.ml.flow.idle_timeout_us,
            terminated_timeout_us: config.ml.flow.terminated_timeout_us,
        };

        let ml_engine = Arc::new(Engine::new(
            ml_inference.clone(),
            ml_alert.clone(),
            drift_detector,
            engine_config,
            FlowTracking {
                limits: flow_limits,
                connection_feed,
                feed_lane_capacity: config.ml.inference.flow_feed_lane_capacity,
            },
            flow_trace_sink,
        ));

        let fusion_metrics = Arc::new(FusionMetrics::new());

        Self {
            ml_alert,
            ml_inference,
            ml_engine,
            fusion_metrics,
            model_runtime_loader,
            model_artifact_resolver,
        }
    }

    pub fn run(&self) -> Worker {
        let ml_engine = self.ml_engine.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            ml_engine.run(shutdown_rx).await;
        });
        Worker::task("inference_engine", shutdown_tx, handle)
    }

    /// Starts the thread that moves packets from the forwarding lanes into the flow table.
    pub fn start_packet_feed(&self) -> Result<Worker, MLError> {
        self.ml_engine.packet_feed().start()
    }
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
