use macros::config_settings;

use crate::common::error::system::SystemError;
use crate::domain::common::config::require_config_field;

#[config_settings]
#[derive(Debug, Clone)]
pub struct EbpfConfig {
    #[setting(section = "network", key = "ingress_interface", default = "eth0")]
    pub ingress_ifname: String,
    #[setting(section = "network", key = "egress_interface", default = "eth1")]
    pub egress_ifname: String,
    #[setting(section = "xdp", key = "fill_queue_size", default = "4096")]
    pub fill_queue_size: u32,
    #[setting(section = "xdp", key = "comp_queue_size", default = "4096")]
    pub comp_queue_size: u32,
    #[setting(section = "xdp", key = "tx_queue_size", default = "4096")]
    pub tx_queue_size: u32,
    #[setting(section = "xdp", key = "rx_queue_size", default = "4096")]
    pub rx_queue_size: u32,
    #[setting(section = "xdp", key = "frame_size", default = "4096")]
    pub frame_size: u32,
    #[setting(section = "xdp", key = "frame_count", default = "4096")]
    pub frame_count: u32,
    #[setting(section = "xdp", key = "xsk_completion_batch_size", default = "256")]
    pub xsk_completion_batch_size: usize,
    #[setting(section = "xdp", key = "xsk_rx_batch_size", default = "64")]
    pub xsk_rx_batch_size: usize,
    #[setting(section = "xdp", key = "default_packet_rate", default = "10000", api = false)]
    pub default_packet_rate: u64,
    #[setting(section = "xdp", key = "default_syn_rate", default = "100", api = false)]
    pub default_syn_rate: u64,
    #[setting(section = "xdp", key = "default_udp_rate", default = "5000", api = false)]
    pub default_udp_rate: u64,
    #[setting(section = "xdp", key = "default_dns_rate", default = "200", api = false)]
    pub default_dns_rate: u64,
}

impl EbpfConfig {
    pub fn validate(&self) -> Result<(), SystemError> {
        require_config_field(self.xsk_completion_batch_size > 0, "ebpf.xsk_completion_batch_size")?;
        require_config_field(self.xsk_rx_batch_size > 0, "ebpf.xsk_rx_batch_size")
    }
}

#[cfg(test)]
mod tests {
    use super::EbpfConfig;

    #[test]
    fn zero_runtime_sizes_are_invalid() {
        let invalid_cases: [fn(&mut EbpfConfig); 2] = [
            |cfg: &mut EbpfConfig| cfg.xsk_completion_batch_size = 0,
            |cfg: &mut EbpfConfig| cfg.xsk_rx_batch_size = 0,
        ];

        for apply_invalid in invalid_cases {
            let mut cfg = EbpfConfig::defaults();
            apply_invalid(&mut cfg);

            assert!(cfg.validate().is_err());
        }
    }
}
