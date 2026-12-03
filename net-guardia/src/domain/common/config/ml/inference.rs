use macros::config_settings;

use crate::common::error::system::SystemError;
use crate::domain::common::config::require_config_field;

#[config_settings]
#[derive(Debug, Clone)]
pub struct InferenceConfig {
    #[setting(section = "inference", key = "max_concurrent_flows", default = "10000")]
    pub max_concurrent_flows: usize,
    #[setting(section = "inference", key = "min_packets_for_inference", default = "5")]
    pub min_packets_for_inference: usize,
    #[setting(section = "inference", key = "ml_min_packets_floor", default = "5")]
    pub min_packets_floor: usize,
    #[setting(section = "inference", key = "flow_cleanup_interval_secs", default = "5")]
    pub flow_cleanup_interval_secs: u64,
    #[setting(section = "inference", key = "ml_inference_workers", default = "1")]
    pub inference_workers: usize,
    #[setting(section = "inference", key = "ml_inference_queue_capacity", default = "16384")]
    pub inference_queue_capacity: usize,
    #[setting(section = "inference", key = "aggregator_window_secs", default = "30")]
    pub aggregator_window_secs: u64,
    #[setting(section = "inference", key = "inference_batch_size", default = "256")]
    pub inference_batch_size: usize,
    #[setting(section = "inference", key = "traffic_logging_mode", default = "false")]
    pub traffic_logging_mode: bool,
    #[setting(section = "inference", key = "traffic_log_csv_path", default = "traffic_log.csv")]
    pub traffic_log_csv_path: String,
    #[setting(section = "ml", key = "ml_model_watcher_debounce_secs", default = "5")]
    pub model_watcher_debounce_secs: u64,
}

impl InferenceConfig {
    pub fn validate(&self) -> Result<(), SystemError> {
        require_config_field(self.max_concurrent_flows > 0, "ml.inference.max_concurrent_flows")?;
        require_config_field(
            self.min_packets_for_inference > 0,
            "ml.inference.min_packets_for_inference",
        )?;
        require_config_field(self.min_packets_floor > 0, "ml.inference.min_packets_floor")?;
        require_config_field(
            self.flow_cleanup_interval_secs > 0,
            "ml.inference.flow_cleanup_interval_secs",
        )?;
        require_config_field(self.inference_workers > 0, "ml.inference.inference_workers")?;
        require_config_field(
            self.inference_queue_capacity > 0,
            "ml.inference.inference_queue_capacity",
        )?;
        require_config_field(self.aggregator_window_secs > 0, "ml.inference.aggregator_window_secs")?;
        require_config_field(self.inference_batch_size > 0, "ml.inference.inference_batch_size")
    }
}
