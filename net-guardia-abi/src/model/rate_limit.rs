#[cfg(feature = "user")]
use aya::Pod;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RateState {
    pub count: u64,
    pub window_start: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourceRates {
    pub packet: RateState,
    pub syn: RateState,
    pub udp: RateState,
    pub dns: RateState,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RateLimitSettings {
    pub packet: u64,
    pub syn: u64,
    pub udp: u64,
    pub dns: u64,
    pub window_ns: u64,
}

#[cfg(feature = "user")]
unsafe impl Pod for RateState {}

#[cfg(feature = "user")]
unsafe impl Pod for SourceRates {}

#[cfg(feature = "user")]
unsafe impl Pod for RateLimitSettings {}
