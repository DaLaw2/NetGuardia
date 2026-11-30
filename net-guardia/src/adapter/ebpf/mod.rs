pub mod access_control;
pub mod dns_blacklist;
pub mod drop_monitor;
pub mod frame_mirror;
pub mod geo_block;
pub mod protocol_filter;
pub mod rate_limit;
pub mod xsk_manager;

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::maps::{MapData, RingBuf};
use parking_lot::Mutex;

use crate::adapter::ebpf::access_control::AccessControl;
use crate::adapter::ebpf::dns_blacklist::DnsBlacklist;
use crate::adapter::ebpf::drop_monitor::DropMonitor;
use crate::adapter::ebpf::geo_block::GeoBlock;
use crate::adapter::ebpf::protocol_filter::ProtocolFilter;
use crate::adapter::ebpf::rate_limit::RateLimitConfig;
use crate::adapter::ebpf::xsk_manager::XskManager;
use crate::common::worker::{Worker, stop_all};
use crate::domain::common::config::AppConfig;
use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::packet_sink::PacketSink;
use crate::interface::error::Error;

const ROLLBACK_DEADLINE: Duration = Duration::from_secs(5);

pub struct EbpfServices {
    pub xsk_manager: Arc<XskManager>,
    pub access_control: Arc<AccessControl>,
    pub protocol_filter: Arc<ProtocolFilter>,
    pub dns_blacklist: Arc<DnsBlacklist>,
    pub geo_block: Arc<GeoBlock>,
    pub rate_limit: Arc<RateLimitConfig>,
    pub drop_monitor: Arc<DropMonitor>,
    drop_ring_bufs: Mutex<Vec<RingBuf<MapData>>>,
}

impl EbpfServices {
    pub fn new(
        app_config: Arc<ArcSwap<AppConfig>>,
        ingress_ebpf: &mut Ebpf,
        egress_ebpf: &mut Ebpf,
    ) -> Result<Self, Error> {
        let xsk_manager = XskManager::new(app_config.clone(), ingress_ebpf, egress_ebpf)?;
        let access_control = AccessControl::new(ingress_ebpf)?;
        let protocol_filter = ProtocolFilter::new(ingress_ebpf)?;
        let geo_block = GeoBlock::new(ingress_ebpf, app_config.clone())?;
        let rate_limit = RateLimitConfig::new(ingress_ebpf)?;
        let dns_blacklist = DnsBlacklist::new(ingress_ebpf, egress_ebpf)?;
        let drop_monitor = Arc::new(DropMonitor::new(app_config.load().observability.drop_channel_capacity));
        let drop_ring_bufs = vec![take_drop_ring_buf(ingress_ebpf)?, take_drop_ring_buf(egress_ebpf)?];
        Ok(Self {
            xsk_manager: Arc::new(xsk_manager),
            access_control: Arc::new(access_control),
            protocol_filter: Arc::new(protocol_filter),
            dns_blacklist: Arc::new(dns_blacklist),
            geo_block: Arc::new(geo_block),
            rate_limit: Arc::new(rate_limit),
            drop_monitor,
            drop_ring_bufs: Mutex::new(drop_ring_bufs),
        })
    }

    pub fn unavailable(app_config: Arc<ArcSwap<AppConfig>>) -> Self {
        Self {
            xsk_manager: Arc::new(XskManager::unavailable(app_config.clone())),
            access_control: Arc::new(AccessControl::unavailable()),
            protocol_filter: Arc::new(ProtocolFilter::unavailable()),
            dns_blacklist: Arc::new(DnsBlacklist::unavailable()),
            geo_block: Arc::new(GeoBlock::unavailable(app_config.clone())),
            rate_limit: Arc::new(RateLimitConfig::unavailable()),
            drop_monitor: Arc::new(DropMonitor::new(app_config.load().observability.drop_channel_capacity)),
            drop_ring_bufs: Mutex::new(Vec::new()),
        }
    }

    /// Starts one consumer per XDP program's drop-event ring. Drops happen in XDP whether or not
    /// AF_XDP comes up, so the consumers must not depend on XSK bring-up.
    pub fn start_drop_consumers(&self) -> Vec<Worker> {
        self.drop_ring_bufs
            .lock()
            .drain(..)
            .map(|ring_buf| drop_monitor::start_consumer(ring_buf, self.drop_monitor.clone()))
            .collect()
    }

    /// Starts the AF_XDP queues. Bring-up is all-or-nothing: if any queue fails, the workers
    /// already started are stopped and joined before the error returns.
    pub async fn run_xsk(&self, packet_sink: Arc<dyn PacketSink>) -> Result<Vec<Worker>, Error> {
        let mut workers = Vec::new();
        if let Err(err) = self.xsk_manager.run(Some(packet_sink), &mut workers) {
            stop_all(workers, ROLLBACK_DEADLINE).await;
            return Err(err);
        }
        Ok(workers)
    }
}

fn take_drop_ring_buf(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>, Error> {
    let map = ebpf.take_map("DROP_EVENTS").ok_or(EbpfError::MapNotFound)?;
    let ring_buf = RingBuf::try_from(map).map_err(EbpfError::MapOperationError)?;
    Ok(ring_buf)
}
