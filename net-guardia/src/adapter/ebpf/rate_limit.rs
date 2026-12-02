use aya::Ebpf;
use aya::maps::{Array, MapData};
use net_guardia_abi::model::rate_limit::RateLimitSettings;
use parking_lot::Mutex;

use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::rate_limit_api::RateLimitPort;
use crate::interface::error::Error;

pub struct RateLimitConfig {
    config_map: Mutex<Option<Array<MapData, RateLimitSettings>>>,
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

    fn get(&self, field: fn(&RateLimitSettings) -> u64) -> Result<u64, Error> {
        let guard = self.config_map.lock();
        let map = guard.as_ref().ok_or(EbpfError::NotLoaded)?;
        let settings = map.get(&0, 0).map_err(EbpfError::MapOperationError)?;
        Ok(field(&settings))
    }

    fn set(&self, update: impl FnOnce(&mut RateLimitSettings)) -> Result<(), Error> {
        let mut guard = self.config_map.lock();
        let map = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        let mut settings = map.get(&0, 0).map_err(EbpfError::MapOperationError)?;
        update(&mut settings);
        map.set(0, &settings, 0).map_err(EbpfError::MapOperationError)?;
        Ok(())
    }

    pub fn get_packet_rate(&self) -> Result<u64, Error> {
        self.get(|s| s.packet)
    }

    pub fn get_syn_rate(&self) -> Result<u64, Error> {
        self.get(|s| s.syn)
    }

    pub fn get_udp_rate(&self) -> Result<u64, Error> {
        self.get(|s| s.udp)
    }

    pub fn get_dns_rate(&self) -> Result<u64, Error> {
        self.get(|s| s.dns)
    }

    pub fn get_window_ns(&self) -> Result<u64, Error> {
        self.get(|s| s.window_ns)
    }

    pub fn set_packet_rate(&self, rate: u64) -> Result<(), Error> {
        self.set(|s| s.packet = rate)
    }

    pub fn set_syn_rate(&self, rate: u64) -> Result<(), Error> {
        self.set(|s| s.syn = rate)
    }

    pub fn set_udp_rate(&self, rate: u64) -> Result<(), Error> {
        self.set(|s| s.udp = rate)
    }

    pub fn set_dns_rate(&self, rate: u64) -> Result<(), Error> {
        self.set(|s| s.dns = rate)
    }

    pub fn set_window_ns(&self, ns: u64) -> Result<(), Error> {
        self.set(|s| s.window_ns = ns)
    }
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
