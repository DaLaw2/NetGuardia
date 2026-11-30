use macros::loggable;
use tracing;

loggable! {
    DataPlaneLog {
        #[error("GeoIP service initialized")]
        GeoIpInitialized => tracing::Level::INFO,

        #[error("Restored {count} DNS blacklist domains from database")]
        DnsBlacklistRestored { count: usize } => tracing::Level::INFO,

        #[error("Restored {count} geo-blocked countries from database")]
        GeoCountriesRestored { count: usize } => tracing::Level::INFO,

        #[error("Restored {count} rate limit settings from database")]
        RateLimitsRestored { count: usize } => tracing::Level::INFO,

        #[error("Restored {count} ACL entries from database")]
        AclEntriesRestored { count: usize } => tracing::Level::INFO,

        #[error("GeoIP database not available: {reason}. Country lookups disabled.")]
        GeoIpUnavailable { reason: String } => tracing::Level::WARN,

        #[error("Failed to restore DNS domain '{domain}': {error}")]
        DnsRestoreFailed { domain: String, error: String } => tracing::Level::WARN,

        #[error("Failed to roll back DNS domain '{domain}': {error}")]
        DnsRollbackFailed { domain: String, error: String } => tracing::Level::ERROR,

        #[error("Restored {count} protocol filter rules from database")]
        ProtocolFiltersRestored { count: usize } => tracing::Level::INFO,

        #[error("Failed to load protocol filter rules: {error}")]
        ProtocolFilterLoadFailed { error: String } => tracing::Level::ERROR,

        #[error("Failed to restore protocol filter rule '{entry}': {error}")]
        ProtocolFilterRestoreFailed { entry: String, error: String } => tracing::Level::WARN,

        #[error("Failed to roll back protocol filter rule '{entry}': {error}")]
        ProtocolFilterRollbackFailed { entry: String, error: String } => tracing::Level::ERROR,

        #[error("Failed to restore geo-blocked countries: {error}")]
        GeoRestoreFailed { error: String } => tracing::Level::WARN,

        #[error("Failed to restore rate limit '{key}': {error}")]
        RateLimitRestoreFailed { key: String, error: String } => tracing::Level::WARN,

        #[error("Failed to roll back rate limit '{key}': {error}")]
        RateLimitRollbackFailed { key: String, error: String } => tracing::Level::ERROR,

        #[error("SOAR adjust_rate_limit: factor={factor}, ttl={ttl_secs}s, trigger=IP {ip} ({attack_type}). {details}")]
        RateLimitAdjusted { factor: String, ttl_secs: u64, ip: String, attack_type: String, details: String } => tracing::Level::INFO,

        #[error("SOAR rate limit adjustment expired; operator baseline restored")]
        RateLimitAdjustmentRestored => tracing::Level::INFO,

        #[error("SOAR rate limit restoration failed: {error}")]
        RateLimitAdjustmentRestoreFailed { error: String } => tracing::Level::ERROR,

        #[error("Failed to parse ACL address '{address}': {error}")]
        AclAddressParseFailed { address: String, error: String } => tracing::Level::WARN,

        #[error("Failed to load ACL policy from database: {error}")]
        AclPolicyLoadFailed { error: String } => tracing::Level::ERROR,

        #[error("Failed to restore ACL entry ({key}): {error}")]
        AclEntryRestoreFailed { key: String, error: String } => tracing::Level::WARN,

        #[error("ACL entry ({key}) diverged from the database after a failed rollback: {error}; it is rebuilt from the database on next start")]
        AclProjectionDiverged { key: String, error: String } => tracing::Level::ERROR,
    }
}
