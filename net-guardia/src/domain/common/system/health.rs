use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Serialize)]
pub struct SystemHealthMetrics {
    pub timestamp: u64,
    pub boot_time: u64,
    pub uptime_seconds: u64,
    pub system_info: SystemInfo,
    pub cpu_details: CpuDetails,
    pub memory_usage: MemoryUsage,
    pub network_stats: ConfiguredNetworkStats,
    pub load_average: Option<LoadAverage>,
    pub temperature: Option<f32>,
    pub ebpf: EbpfHealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueueCoverage {
    pub bound_mask: u64,
    pub total: u32,
}

impl QueueCoverage {
    fn bound(&self) -> u32 {
        self.bound_mask.count_ones()
    }

    fn is_complete(&self) -> bool {
        self.total > 0 && self.bound() == self.total
    }

    pub fn describe(&self, direction: &str) -> String {
        let unbound: Vec<String> = (0..self.total)
            .filter(|queue_id| self.bound_mask & 1u64.checked_shl(*queue_id).unwrap_or(0) == 0)
            .map(|queue_id| queue_id.to_string())
            .collect();
        if self.total == 0 {
            format!("{direction} forwarding not set up")
        } else if unbound.is_empty() {
            format!("{direction} {}/{} queues inspected", self.bound(), self.total)
        } else {
            format!(
                "{direction} {}/{} queues inspected (unbound: {})",
                self.bound(),
                self.total,
                unbound.join(", ")
            )
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EbpfHealth {
    Healthy,
    Degraded {
        ingress: QueueCoverage,
        egress: QueueCoverage,
    },
    Unavailable,
}

impl EbpfHealth {
    pub fn derive(attached: bool, ingress: QueueCoverage, egress: QueueCoverage) -> Self {
        if !attached {
            Self::Unavailable
        } else if ingress.is_complete() && egress.is_complete() {
            Self::Healthy
        } else {
            Self::Degraded { ingress, egress }
        }
    }

    pub fn public_status(&self) -> &'static str {
        match self {
            Self::Healthy => "running",
            Self::Degraded { .. } => "degraded",
            Self::Unavailable => "unavailable",
        }
    }

    fn public_state(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded { .. } => "degraded",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn public_message(&self) -> String {
        match self {
            Self::Healthy => "Security engine is active.".to_string(),
            Self::Degraded { ingress, egress } => format!(
                "Security engine is filtering; {}, {}.",
                ingress.describe("ingress"),
                egress.describe("egress")
            ),
            Self::Unavailable => "Security engine is unavailable.".to_string(),
        }
    }
}

impl Serialize for EbpfHealth {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("EbpfHealth", 3)?;
        state.serialize_field("state", self.public_state())?;
        state.serialize_field("status", self.public_status())?;
        state.serialize_field("message", &self.public_message())?;
        state.end()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemInfo {
    pub kernel_version: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub architecture: String,
    pub total_processes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuDetails {
    pub cpu_brand: String,
    pub core_count: usize,
    pub cpu_usage: f32,
    pub cpu_frequency: u64,
    pub cores: Vec<CpuCoreInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuCoreInfo {
    pub core_id: usize,
    pub usage_percent: f32,
    pub frequency: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryUsage {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub usage_percent: f32,
    pub swap_total: u64,
    pub swap_used: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfiguredNetworkStats {
    pub ingress: Option<NetworkStats>,
    pub egress: Option<NetworkStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkStats {
    pub interface: String,
    pub bytes_received: u64,
    pub bytes_transmitted: u64,
    pub packets_received: u64,
    pub packets_transmitted: u64,
    pub errors_received: u64,
    pub errors_transmitted: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadAverage {
    pub one_minute: f64,
    pub five_minute: f64,
    pub fifteen_minute: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemHealthStatus {
    pub overall_healthy: bool,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage(bound_mask: u64, total: u32) -> QueueCoverage {
        QueueCoverage { bound_mask, total }
    }

    #[test]
    fn attached_with_every_queue_bound_is_healthy() {
        assert_eq!(
            EbpfHealth::derive(true, coverage(0b1111, 4), coverage(0b11, 2)),
            EbpfHealth::Healthy
        );
    }

    #[test]
    fn attached_with_unbound_queues_is_degraded() {
        let degraded = EbpfHealth::derive(true, coverage(0b1011, 4), coverage(0b11, 2));
        assert_eq!(
            degraded,
            EbpfHealth::Degraded {
                ingress: coverage(0b1011, 4),
                egress: coverage(0b11, 2),
            }
        );
        assert_eq!(
            degraded.public_message(),
            "Security engine is filtering; ingress 3/4 queues inspected (unbound: 2), egress 2/2 queues inspected."
        );
        assert_eq!(
            EbpfHealth::derive(true, coverage(0, 0), coverage(0, 0)),
            EbpfHealth::Degraded {
                ingress: coverage(0, 0),
                egress: coverage(0, 0),
            }
        );
    }

    #[test]
    fn not_attached_is_unavailable() {
        assert_eq!(
            EbpfHealth::derive(false, coverage(0b1111, 4), coverage(0b11, 2)),
            EbpfHealth::Unavailable
        );
    }
}
