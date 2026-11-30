use std::ffi::CString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::num::NonZero;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::maps::{MapData, XskMap};
use crossbeam::channel::{Receiver, Sender, TrySendError, bounded};
use macros::log;
use net_guardia_abi::define::drop_reason::DROP_REASON_DNS_BLACKLIST;
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use parking_lot::Mutex;
use tokio::sync::oneshot::{self, error::TryRecvError};
use xsk_rs::config::{BindFlags, FrameSize, Interface, LibxdpFlags, QueueSize, SocketConfig, UmemConfig};
use xsk_rs::{CompQueue, FillQueue, FrameDesc, RxQueue, Socket, TxQueue, Umem};

use crate::adapter::ebpf::drop_monitor::DropMonitor;
use crate::adapter::ebpf::frame_mirror::FrameMirror;
use crate::common::error::system::SystemError;
use crate::common::worker::Worker;
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::ebpf::EbpfConfig;
use crate::domain::data_plane::direction::Direction;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::log::EbpfLog;
use crate::domain::data_plane::packet_parser::parse_packet_at;
use crate::interface::data_plane::dns_query_filter::DnsQueryFilter;
use crate::interface::data_plane::packet_sink::{PacketLane, PacketSink};
use crate::interface::error::Error;

struct BufferPool {
    buffers: Vec<Vec<u8>>,
    buffer_size: usize,
    max_capacity: usize,
}

impl BufferPool {
    fn new(capacity: usize, buffer_size: usize) -> Self {
        let buffers = (0..capacity).map(|_| Vec::with_capacity(buffer_size)).collect();
        Self {
            buffers,
            buffer_size,
            max_capacity: capacity * 2,
        }
    }

    fn get(&mut self) -> Vec<u8> {
        self.buffers
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.buffer_size))
    }

    fn put(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if self.buffers.len() < self.max_capacity {
            self.buffers.push(buf);
        }
    }
}

pub struct XskManager {
    app_config: Arc<ArcSwap<AppConfig>>,
    ingress_xsk_map: Mutex<Option<XskMap<MapData>>>,
    egress_xsk_map: Mutex<Option<XskMap<MapData>>>,
}

impl XskManager {
    pub fn new(
        app_config: Arc<ArcSwap<AppConfig>>,
        ingress_ebpf: &mut Ebpf,
        egress_ebpf: &mut Ebpf,
    ) -> Result<Self, Error> {
        let ingress_map = ingress_ebpf
            .take_map("INGRESS_XSKS_MAP")
            .ok_or(EbpfError::MapNotFound)?;
        let ingress_xsk_map = XskMap::try_from(ingress_map).map_err(EbpfError::MapOperationError)?;

        let egress_map = egress_ebpf.take_map("EGRESS_XSKS_MAP").ok_or(EbpfError::MapNotFound)?;
        let egress_xsk_map = XskMap::try_from(egress_map).map_err(EbpfError::MapOperationError)?;

        Ok(Self {
            app_config,
            ingress_xsk_map: Mutex::new(Some(ingress_xsk_map)),
            egress_xsk_map: Mutex::new(Some(egress_xsk_map)),
        })
    }

    pub fn unavailable(app_config: Arc<ArcSwap<AppConfig>>) -> Self {
        Self {
            app_config,
            ingress_xsk_map: Mutex::new(None),
            egress_xsk_map: Mutex::new(None),
        }
    }

    /// Binds one AF_XDP socket to every RX queue of both NICs. XDP redirects each frame to the
    /// socket of the queue it arrived on (the kernel drops frames redirected to a socket bound to
    /// any other queue), and a socket forwards to the opposite NIC's socket with the same index,
    /// wrapping when the two NICs expose different queue counts. All sockets feed one shared
    /// flow table through a per-socket lane that never blocks forwarding, so a flow whose
    /// directions land on different queues is still tracked whole.
    /// Every worker started is pushed onto `workers` before the next step can fail, so a caller
    /// that gets `Err` can stop and join exactly what was already running.
    pub fn run(
        &self,
        sink: Option<Arc<dyn PacketSink>>,
        dns_filter: Option<Arc<dyn DnsQueryFilter>>,
        drop_monitor: Option<Arc<DropMonitor>>,
        workers: &mut Vec<Worker>,
    ) -> Result<(), Error> {
        if self.ingress_xsk_map.lock().is_none() || self.egress_xsk_map.lock().is_none() {
            return Ok(());
        }

        let network = self.app_config.load().ebpf.clone();
        let (mirror, mirror_worker) = FrameMirror::start(self.app_config.clone())?;
        workers.push(mirror_worker);
        let ingress_queues = rx_queue_count(&network.ingress_ifname)?;
        let egress_queues = rx_queue_count(&network.egress_ifname)?;

        // Channel k carries the frames socket k of that NIC transmits.
        let ingress_tx: Vec<_> = (0..ingress_queues).map(|_| bounded(network.channel_size)).collect();
        let egress_tx: Vec<_> = (0..egress_queues).map(|_| bounded(network.channel_size)).collect();

        for queue_id in 0..ingress_queues {
            let mut pair = XskPair::new(
                network.clone(),
                queue_id,
                &network.ingress_ifname,
                Direction::Ingress,
                sink.as_ref().map(|sink| sink.open_lane()),
                dns_filter.clone(),
                drop_monitor.clone(),
            )?;
            pair.mirror = Some(mirror.clone());
            self.register(&self.ingress_xsk_map, queue_id, &pair)?;
            let forward_to = egress_tx[(queue_id % egress_queues) as usize].0.clone();
            workers.push(pair.run(forward_to, ingress_tx[queue_id as usize].1.clone())?);
            log!(EbpfLog::XskQueueStarted(network.ingress_ifname.clone(), queue_id));
        }

        for queue_id in 0..egress_queues {
            let mut pair = XskPair::new(
                network.clone(),
                queue_id,
                &network.egress_ifname,
                Direction::Egress,
                sink.as_ref().map(|sink| sink.open_lane()),
                None,
                drop_monitor.clone(),
            )?;
            pair.mirror = Some(mirror.clone());
            self.register(&self.egress_xsk_map, queue_id, &pair)?;
            let forward_to = ingress_tx[(queue_id % ingress_queues) as usize].0.clone();
            workers.push(pair.run(forward_to, egress_tx[queue_id as usize].1.clone())?);
            log!(EbpfLog::XskQueueStarted(network.egress_ifname.clone(), queue_id));
        }

        Ok(())
    }

    fn register(&self, map: &Mutex<Option<XskMap<MapData>>>, queue_id: u32, pair: &XskPair) -> Result<(), Error> {
        let mut guard = map.lock();
        let xsk_map = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        xsk_map
            .set(queue_id, pair.rx.fd().as_raw_fd(), 0)
            .map_err(EbpfError::AfXdpSetFailed)?;
        Ok(())
    }
}

/// Number of RX queues the kernel exposes for `ifname` (combined channels on most NICs).
fn rx_queue_count(ifname: &str) -> Result<u32, Error> {
    let dir = Path::new("/sys/class/net").join(ifname).join("queues");
    let entries = fs::read_dir(&dir).map_err(|e| EbpfError::QueueCountUnavailable(ifname.to_string(), e))?;
    let count = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("rx-"))
        .count() as u32;
    if count == 0 {
        Err(EbpfError::QueueCountUnavailable(ifname.to_string(), "no rx queues"))?;
    }
    if count > MAX_XSK_QUEUES {
        Err(EbpfError::TooManyQueues(ifname.to_string(), count, MAX_XSK_QUEUES))?;
    }
    Ok(count)
}

pub struct XskPair {
    direction: Direction,
    queue_id: u32,
    umem: Arc<Umem>,
    fill_queue: FillQueue,
    comp_queue: CompQueue,
    tx: TxQueue,
    rx: RxQueue,
    frame_pool: Vec<FrameDesc>,
    flow_lane: Option<Box<dyn PacketLane>>,
    dns_filter: Option<Arc<dyn DnsQueryFilter>>,
    drop_monitor: Option<Arc<DropMonitor>>,
    mirror: Option<Arc<FrameMirror>>,
    packet_buffer_size: usize,
    buffer_pool_capacity: usize,
    completion_batch_size: usize,
    rx_batch_size: usize,
    tx_batch_size: usize,
    tx_packet_buf: Vec<Vec<u8>>,
    tx_frame_buf: Vec<FrameDesc>,
}

impl XskPair {
    pub fn new(
        config: EbpfConfig,
        queue_id: u32,
        rx_ifname: &str,
        direction: Direction,
        flow_lane: Option<Box<dyn PacketLane>>,
        dns_filter: Option<Arc<dyn DnsQueryFilter>>,
        drop_monitor: Option<Arc<DropMonitor>>,
    ) -> Result<Self, Error> {
        let ifname_field = match direction {
            Direction::Ingress => "ebpf.ingress_ifname",
            Direction::Egress => "ebpf.egress_ifname",
        };
        let rx_ifname_c = CString::new(rx_ifname).map_err(|_| SystemError::InvalidConfigField(ifname_field))?;

        let fill_queue_size = QueueSize::new(config.fill_queue_size)
            .map_err(|_| SystemError::InvalidConfigField("ebpf.fill_queue_size"))?;
        let comp_queue_size = QueueSize::new(config.comp_queue_size)
            .map_err(|_| SystemError::InvalidConfigField("ebpf.comp_queue_size"))?;
        let tx_queue_size =
            QueueSize::new(config.tx_queue_size).map_err(|_| SystemError::InvalidConfigField("ebpf.tx_queue_size"))?;
        let rx_queue_size =
            QueueSize::new(config.rx_queue_size).map_err(|_| SystemError::InvalidConfigField("ebpf.rx_queue_size"))?;
        let frame_size =
            FrameSize::new(config.frame_size).map_err(|_| SystemError::InvalidConfigField("ebpf.frame_size"))?;
        let frame_count =
            NonZero::new(config.frame_count).ok_or(SystemError::InvalidConfigField("ebpf.frame_count"))?;

        let umem_config = UmemConfig::builder()
            .fill_queue_size(fill_queue_size)
            .comp_queue_size(comp_queue_size)
            .frame_size(frame_size)
            .frame_headroom(0)
            .build()
            .map_err(EbpfError::UmemSetFailed)?;

        let (umem, frame_descs) = Umem::new(umem_config, frame_count, false).map_err(EbpfError::UmemSetFailed)?;

        let socket_config = SocketConfig::builder()
            .tx_queue_size(tx_queue_size)
            .rx_queue_size(rx_queue_size)
            .bind_flags(BindFlags::XDP_COPY)
            .libxdp_flags(LibxdpFlags::XSK_LIBXDP_FLAGS_INHIBIT_PROG_LOAD)
            .build();

        let interface = Interface::new(rx_ifname_c);

        let (tx, rx, queue) =
            unsafe { Socket::new(socket_config, &umem, &interface, queue_id).map_err(EbpfError::SocketSetFailed)? };

        let (mut fill_queue, comp_queue) = queue.ok_or(EbpfError::AfXdpQueueUnavailable(direction, queue_id))?;

        let total_frames = frame_descs.len();
        let fill_frames_count = (total_frames / 2).min(config.fill_queue_size as usize);

        let fill_frames: Vec<FrameDesc> = frame_descs.iter().take(fill_frames_count).copied().collect();

        let submitted = unsafe { fill_queue.produce(&fill_frames) };
        if submitted != fill_frames.len() {
            Err(EbpfError::FillQueueInitIncomplete(submitted, fill_frames.len()))?;
        }

        let pool_frames: Vec<FrameDesc> = frame_descs.iter().skip(fill_frames_count).copied().collect();

        let xsk_pair = Self {
            direction,
            queue_id,
            umem: Arc::new(umem),
            fill_queue,
            comp_queue,
            tx,
            rx,
            frame_pool: pool_frames,
            flow_lane,
            dns_filter,
            drop_monitor,
            mirror: None,
            packet_buffer_size: config.packet_buffer_size,
            buffer_pool_capacity: config.buffer_pool_capacity,
            completion_batch_size: config.xsk_completion_batch_size,
            rx_batch_size: config.xsk_rx_batch_size,
            tx_batch_size: config.xsk_tx_batch_size,
            tx_packet_buf: Vec::with_capacity(config.xsk_tx_batch_size),
            tx_frame_buf: Vec::with_capacity(config.xsk_tx_batch_size),
        };

        Ok(xsk_pair)
    }

    pub fn run(mut self, forward_tx: Sender<Vec<u8>>, forward_rx: Receiver<Vec<u8>>) -> Result<Worker, EbpfError> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let thread_name = format!("xsk-{:?}-{}", self.direction, self.queue_id);

        thread::Builder::new()
            .name(thread_name.clone())
            .spawn(move || {
                let mut shutdown_rx = Some(shutdown_rx);
                let mut idle_count: u32 = 0;
                let mut buffer_pool = BufferPool::new(self.buffer_pool_capacity, self.packet_buffer_size);
                let mut comp_descs = vec![FrameDesc::default(); self.completion_batch_size];
                let mut rx_descs = vec![FrameDesc::default(); self.rx_batch_size];

                loop {
                    if let Some(ref mut rx) = shutdown_rx {
                        match rx.try_recv() {
                            Ok(_) | Err(TryRecvError::Closed) => {
                                break;
                            }
                            Err(TryRecvError::Empty) => {}
                        }
                    }

                    let mut total_activity = 0;

                    match self.process_comp_queue(&mut comp_descs) {
                        Ok(count) => total_activity += count,
                        Err(e) => log!(EbpfLog::CompQueueError(format!("{:?}", e))),
                    }

                    match self.process_rx_queue(&forward_tx, &mut buffer_pool, &mut rx_descs) {
                        Ok(count) => total_activity += count,
                        Err(e) => log!(EbpfLog::RXQueueError(format!("{:?}", e))),
                    }

                    match self.process_tx_queue(&forward_rx, &mut buffer_pool, &mut comp_descs) {
                        Ok(count) => total_activity += count,
                        Err(e) => log!(EbpfLog::TXQueueError(format!("{:?}", e))),
                    }

                    if total_activity == 0 {
                        idle_count = idle_count.saturating_add(1);
                    } else {
                        idle_count = 0;
                    }

                    if idle_count > 0 {
                        let sleep_us = match idle_count {
                            1..=10 => 1,
                            11..=100 => 10,
                            _ => 100,
                        };
                        thread::sleep(Duration::from_micros(sleep_us));
                    }
                }

                log!(EbpfLog::XSKShutdown);
            })
            .map(|handle| Worker::thread(thread_name.clone(), shutdown_tx, handle))
            .map_err(|e| {
                log!(EbpfLog::ThreadSpawnFailed(thread_name.clone(), e.to_string()));
                EbpfError::ThreadSpawnFailed(e)
            })
    }

    fn process_comp_queue(&mut self, comp_descs: &mut [FrameDesc]) -> Result<usize, EbpfError> {
        let nb_completed = unsafe { self.comp_queue.consume(comp_descs) };

        if nb_completed > 0 {
            for desc in comp_descs.iter().take(nb_completed) {
                self.frame_pool.push(*desc);
            }
        }

        Ok(nb_completed)
    }

    fn process_rx_queue(
        &mut self,
        forward_tx: &Sender<Vec<u8>>,
        buffer_pool: &mut BufferPool,
        rx_descs: &mut [FrameDesc],
    ) -> Result<usize, EbpfError> {
        let rx_count = unsafe { self.rx.consume(rx_descs) };

        if rx_count > 0 {
            let is_ingress = self.direction == Direction::Ingress;
            let timestamp_us = current_timestamp_us();

            for rx_desc in rx_descs.iter().take(rx_count) {
                let lengths = rx_desc.lengths();
                let packet_len = lengths.data();

                let data = unsafe { self.umem.data(rx_desc) };
                let contents = data.contents();
                if packet_len > contents.len() {
                    log!(EbpfLog::InvalidPacketLength);
                    continue;
                }

                let raw = &contents[..packet_len];
                if let Some(ref dns) = self.dns_filter
                    && dns.is_query_blacklisted(raw)
                {
                    if let Some(ref monitor) = self.drop_monitor {
                        monitor.record_drop_count(DROP_REASON_DNS_BLACKLIST);
                    }
                    continue;
                }
                if let Some(ref lane) = self.flow_lane
                    && let Some((packet_info, _)) = parse_packet_at(raw, timestamp_us)
                {
                    lane.push(packet_info, is_ingress);
                }
                if let Some(ref mirror) = self.mirror {
                    mirror.mirror(raw);
                }
                let mut buf = buffer_pool.get();
                buf.extend_from_slice(raw);
                if let Err(e) = forward_tx.try_send(buf) {
                    match e {
                        TrySendError::Full(returned) => {
                            buffer_pool.put(returned);
                            log!(EbpfLog::ForwardChannelFull);
                        }
                        TrySendError::Disconnected(returned) => {
                            buffer_pool.put(returned);
                            log!(EbpfLog::ForwardChannelDisconnected);
                        }
                    }
                }
            }

            unsafe {
                let produced = self.fill_queue.produce(&rx_descs[..rx_count]);
                if produced != rx_count {
                    log!(EbpfLog::FillQueueIncomplete(produced, rx_count));
                }
            }
        }

        Ok(rx_count)
    }

    fn process_tx_queue(
        &mut self,
        forward_rx: &Receiver<Vec<u8>>,
        buffer_pool: &mut BufferPool,
        comp_descs: &mut [FrameDesc],
    ) -> Result<usize, EbpfError> {
        self.tx_packet_buf.clear();
        while let Ok(packet) = forward_rx.try_recv() {
            self.tx_packet_buf.push(packet);
            if self.tx_packet_buf.len() >= self.tx_batch_size {
                break;
            }
        }

        if self.tx_packet_buf.is_empty() {
            return Ok(0);
        }

        if let Err(e) = self.process_comp_queue(comp_descs) {
            log!(EbpfLog::CompQueueError(format!("{:?}", e)));
        }

        let total_packets = self.tx_packet_buf.len();

        if self.frame_pool.is_empty() {
            for pkt in self.tx_packet_buf.drain(..) {
                buffer_pool.put(pkt);
            }
            log!(EbpfLog::FramePoolExhausted(total_packets));
            return Ok(0);
        }

        let available = self.frame_pool.len().min(total_packets);
        self.tx_frame_buf.clear();
        self.tx_frame_buf
            .extend(self.frame_pool.drain(self.frame_pool.len() - available..));

        if self.tx_frame_buf.is_empty() {
            for pkt in self.tx_packet_buf.drain(..) {
                buffer_pool.put(pkt);
            }
            log!(EbpfLog::NoFramesAvailable);
            return Ok(0);
        }

        for (frame, packet) in self.tx_frame_buf.iter_mut().zip(self.tx_packet_buf.iter()) {
            unsafe {
                self.umem
                    .data_mut(frame)
                    .cursor()
                    .write_all(packet)
                    .map_err(EbpfError::AfXdpSetFailed)?;
            }
        }

        let nb_submitted = unsafe { self.tx.produce(&self.tx_frame_buf) };
        if nb_submitted < self.tx_frame_buf.len() {
            for frame in self.tx_frame_buf[nb_submitted..].iter() {
                self.frame_pool.push(*frame);
            }
        }

        if let Err(e) = self.tx.wakeup()
            && e.kind() != ErrorKind::WouldBlock
        {
            log!(EbpfLog::TXWakeupFailed(e.to_string()));
        }
        let dropped = total_packets - nb_submitted;
        if dropped > 0 {
            log!(EbpfLog::FramePoolExhausted(dropped));
        }
        for pkt in self.tx_packet_buf.drain(..) {
            buffer_pool.put(pkt);
        }

        Ok(nb_submitted)
    }
}

fn current_timestamp_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}
