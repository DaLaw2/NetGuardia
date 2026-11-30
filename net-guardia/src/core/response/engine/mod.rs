use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use arc_swap::ArcSwap;

use crate::core::response::matcher::PlaybookMatcher;
use crate::core::response::rate_limit_owner::RateLimitOwnerHandle;
use crate::domain::common::config::AppConfig;
use crate::interface::data_plane::access_control::AccessControlPort;
use crate::interface::error::Error;
use crate::interface::response::alert_dispatch::AlertDispatchPort;
use crate::interface::response::soar::SoarControlRepo;

mod dry_run;
mod execution;
mod playbook;

pub struct SoarEngine {
    pub db: Arc<dyn SoarControlRepo>,
    pub access_control: Arc<dyn AccessControlPort>,
    pub matcher: PlaybookMatcher,
    pub alert_dispatch: Arc<dyn AlertDispatchPort>,
    pub rate_limit: Option<RateLimitOwnerHandle>,
    pub enforce_level_cache: Arc<AtomicU8>,
}

pub struct SoarEngineDeps {
    pub db: Arc<dyn SoarControlRepo>,
    pub config: Arc<ArcSwap<AppConfig>>,
    pub access_control: Arc<dyn AccessControlPort>,
    pub alert_dispatch: Arc<dyn AlertDispatchPort>,
    pub rate_limit: Option<RateLimitOwnerHandle>,
    pub enforce_level_cache: Arc<AtomicU8>,
}

impl SoarEngine {
    pub async fn new(deps: SoarEngineDeps) -> Result<Self, Error> {
        let SoarEngineDeps {
            db,
            config,
            access_control,
            alert_dispatch,
            rate_limit,
            enforce_level_cache,
        } = deps;
        let soar_cfg = config.load();
        let freq_max_keys = soar_cfg.soar.frequency_max_tracked_keys;
        let freq_max_events_per_key = soar_cfg.soar.frequency_max_events_per_key;
        let freq_retention_secs = soar_cfg.soar.frequency_retention_secs;
        drop(soar_cfg);
        let matcher = PlaybookMatcher::new(config, freq_max_keys, freq_max_events_per_key, freq_retention_secs);
        let engine = Self {
            db,
            access_control,
            matcher,
            alert_dispatch,
            rate_limit,
            enforce_level_cache,
        };
        engine.reload_cache().await?;
        Ok(engine)
    }
}

#[cfg(test)]
mod tests;
