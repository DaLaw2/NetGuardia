use macros::config_settings;

use crate::common::error::system::SystemError;
use crate::domain::common::config::require_config_field;

#[config_settings(section = "misc")]
#[derive(Debug, Clone)]
pub struct AclConfig {
    #[setting(
        key = "geoip_db_path",
        default = "net-guardia/static/geo/dbip-city-lite.mmdb",
        restart = true
    )]
    pub geoip_db_path: String,
    #[setting(key = "geoip_cache_capacity", default = "10000", restart = true)]
    pub geoip_cache_capacity: usize,
}

impl AclConfig {
    pub fn validate(&self) -> Result<(), SystemError> {
        require_config_field(self.geoip_cache_capacity > 0, "acl.geoip_cache_capacity")
    }
}
