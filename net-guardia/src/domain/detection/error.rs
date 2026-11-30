use std::path::PathBuf;

use macros::traceable;

traceable! {
    MLError {
        #[no_source]
        #[error("Initialize Machine Learning detection failed")]
        InitializeFailed => tracing::Level::ERROR,

        #[error("Failed to spawn the flow feed thread: {err}")]
        FlowFeedSpawnFailed => tracing::Level::ERROR,

        #[error("Failed to load ONNX model from {path:?}: {err}")]
        ModelLoadFailed { path: PathBuf } => tracing::Level::ERROR,

        #[error("Failed to load inference configuration from {path:?}: {err}")]
        ConfigLoadFailed { path: PathBuf } => tracing::Level::ERROR,

        #[error("Failed to parse inference configuration: {err}")]
        ConfigParseFailed => tracing::Level::ERROR,

        #[no_source]
        #[error("Inference configuration is invalid: {detail}")]
        ConfigInvalid { detail: String } => tracing::Level::ERROR,

        #[error("Failed to flush traffic log: {err}")]
        TrafficLogFlushFailed => tracing::Level::ERROR,

        #[error("Failed to read model manifest at {path:?}: {err}")]
        ManifestReadFailed { path: PathBuf } => tracing::Level::ERROR,

        #[error("Failed to parse model manifest at {path:?}: {err}")]
        ManifestParseFailed { path: PathBuf } => tracing::Level::ERROR,

        #[no_source]
        #[error("Model manifest at {path:?} is invalid: {detail}")]
        ManifestInvalid { path: PathBuf, detail: String } => tracing::Level::ERROR,

        #[no_source]
        #[error("Feature count mismatch for {model:?}: manifest declares {declared}, ONNX input expects {onnx_dim}")]
        FeatureMismatch { model: PathBuf, declared: usize, onnx_dim: usize } => tracing::Level::ERROR,

        #[no_source]
        #[error("Model load timed out after {seconds}s: {path:?}")]
        ModelLoadTimeout { path: PathBuf, seconds: u64 } => tracing::Level::ERROR,

        #[error("Model runtime failed for {model}: {err}")]
        RuntimeFailed { model: String } => tracing::Level::ERROR,

        #[no_source]
        #[error("Unknown feature '{name}' — not registered in FEATURE_REGISTRY")]
        UnknownFeature { name: String } => tracing::Level::ERROR,

        #[error("Model watcher failed: {err}")]
        ModelWatcherFailed => tracing::Level::ERROR,

        #[error("Model reload task failed: {err}")]
        ModelReloadTaskFailed => tracing::Level::ERROR,

        #[error("Required {action} audit write failed: {err}")]
        LifecycleAuditFailed { action: String } => tracing::Level::ERROR,
    }
}
