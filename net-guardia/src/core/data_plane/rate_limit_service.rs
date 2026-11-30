use std::sync::Arc;

use crate::core::data_plane::rate_limit_owner::RateLimitOwnerHandle;
use crate::domain::common::system::rate_limit_settings::RateLimitSettings;
use crate::interface::data_plane::rate_limit_api::RateLimitPort;
use crate::interface::error::Error;

pub struct RateLimitService {
    owner: RateLimitOwnerHandle,
    config: Arc<dyn RateLimitPort>,
}

impl RateLimitService {
    pub fn new(owner: RateLimitOwnerHandle, config: Arc<dyn RateLimitPort>) -> Self {
        Self { owner, config }
    }

    pub fn current_settings(&self) -> Result<RateLimitSettings, Error> {
        Ok(RateLimitSettings {
            packet_rate: Some(self.config.get_packet_rate()?),
            syn_rate: Some(self.config.get_syn_rate()?),
            udp_rate: Some(self.config.get_udp_rate()?),
            dns_rate: Some(self.config.get_dns_rate()?),
            window_ns: Some(self.config.get_window_ns()?),
        })
    }

    pub async fn update(&self, settings: &RateLimitSettings) -> Result<(), Error> {
        self.owner.update(settings.clone()).await
    }
}
