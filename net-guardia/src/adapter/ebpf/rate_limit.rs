use aya::Ebpf;
use aya::maps::{Array, MapData};
use net_guardia_abi::define::rate_limit::{CFG_DNS_RATE, CFG_PACKET_RATE, CFG_SYN_RATE, CFG_UDP_RATE, CFG_WINDOW_NS};
use net_guardia_abi::define::setting::{
    DEFAULT_DNS_RATE, DEFAULT_PACKET_RATE, DEFAULT_SYN_RATE, DEFAULT_UDP_RATE, DEFAULT_WINDOW_NS,
};
use parking_lot::Mutex;

use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::rate_limit_api::RateLimitPort;
use crate::interface::error::Error;

pub struct RateLimitConfig {
    config_map: Mutex<Option<Array<MapData, u64>>>,
}

impl RateLimitConfig {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self, Error> {
        let map = ebpf.take_map("RATE_LIMIT_CONFIG").ok_or(EbpfError::MapNotFound)?;
        let config_map = Array::try_from(map).map_err(EbpfError::MapOperationError)?;
        Ok(Self {
            config_map: Mutex::new(Some(config_map)),
        })
    }

    pub fn unavailable() -> Self {
        Self {
            config_map: Mutex::new(None),
        }
    }

    /// Returns the limit the XDP program actually enforces: an unset (zero) slot falls back to the
    /// same compiled-in default that `get_config` uses on the kernel side.
    fn get_at(&self, index: u32, default: u64) -> Result<u64, Error> {
        let guard = self.config_map.lock();
        let map = guard.as_ref().ok_or(EbpfError::NotLoaded)?;
        let value = map.get(&index, 0).map_err(EbpfError::MapOperationError)?;
        Ok(effective_value(value, default))
    }

    fn set_at(&self, index: u32, value: u64) -> Result<(), Error> {
        let mut guard = self.config_map.lock();
        let map = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        map.set(index, &value, 0).map_err(EbpfError::MapOperationError)?;
        Ok(())
    }

    pub fn get_packet_rate(&self) -> Result<u64, Error> {
        self.get_at(CFG_PACKET_RATE, DEFAULT_PACKET_RATE)
    }

    pub fn get_syn_rate(&self) -> Result<u64, Error> {
        self.get_at(CFG_SYN_RATE, DEFAULT_SYN_RATE)
    }

    pub fn get_udp_rate(&self) -> Result<u64, Error> {
        self.get_at(CFG_UDP_RATE, DEFAULT_UDP_RATE)
    }

    pub fn get_dns_rate(&self) -> Result<u64, Error> {
        self.get_at(CFG_DNS_RATE, DEFAULT_DNS_RATE)
    }

    pub fn get_window_ns(&self) -> Result<u64, Error> {
        self.get_at(CFG_WINDOW_NS, DEFAULT_WINDOW_NS)
    }

    pub fn set_packet_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_at(CFG_PACKET_RATE, rate)
    }

    pub fn set_syn_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_at(CFG_SYN_RATE, rate)
    }

    pub fn set_udp_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_at(CFG_UDP_RATE, rate)
    }

    pub fn set_dns_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_at(CFG_DNS_RATE, rate)
    }

    pub fn set_window_ns(&self, ns: u64) -> Result<(), Error> {
        self.set_at(CFG_WINDOW_NS, ns)
    }
}

fn effective_value(stored: u64, default: u64) -> u64 {
    if stored == 0 { default } else { stored }
}

impl RateLimitPort for RateLimitConfig {
    fn get_packet_rate(&self) -> Result<u64, Error> {
        self.get_packet_rate()
    }

    fn get_syn_rate(&self) -> Result<u64, Error> {
        self.get_syn_rate()
    }

    fn get_udp_rate(&self) -> Result<u64, Error> {
        self.get_udp_rate()
    }

    fn get_dns_rate(&self) -> Result<u64, Error> {
        self.get_dns_rate()
    }

    fn get_window_ns(&self) -> Result<u64, Error> {
        self.get_window_ns()
    }

    fn set_packet_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_packet_rate(rate)
    }

    fn set_syn_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_syn_rate(rate)
    }

    fn set_udp_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_udp_rate(rate)
    }

    fn set_dns_rate(&self, rate: u64) -> Result<(), Error> {
        self.set_dns_rate(rate)
    }

    fn set_window_ns(&self, ns: u64) -> Result<(), Error> {
        self.set_window_ns(ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_slot_reports_kernel_default() {
        assert_eq!(effective_value(0, DEFAULT_PACKET_RATE), DEFAULT_PACKET_RATE);
    }

    #[test]
    fn configured_slot_reports_stored_value() {
        assert_eq!(effective_value(42, DEFAULT_PACKET_RATE), 42);
    }
}
