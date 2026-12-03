use std::any::Any;
use std::error::Error as _;
use std::ffi::CString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::num::NonZero;
use std::os::fd::AsRawFd;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::maps::{MapData, XskMap};
use crossbeam::channel::{Receiver, Sender, TrySendError, bounded};
use crossbeam::queue::SegQueue;
use macros::log;
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use parking_lot::Mutex;
use tokio::sync::oneshot::{self, error::TryRecvError};
use xsk_rs::config::{BindFlags, FrameSize, Interface, LibxdpFlags, QueueSize, SocketConfig, UmemConfig};
use xsk_rs::{CompQueue, FillQueue, FrameDesc, RxQueue, Socket, TxQueue, Umem};

use crate::adapter::ebpf::frame_mirror::FrameMirror;
use crate::common::error::system::SystemError;
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::ebpf::EbpfConfig;
use crate::domain::common::system::backoff::Backoff;
use crate::domain::common::system::health::QueueCoverage;
use crate::domain::data_plane::direction::Direction;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::log::EbpfLog;
use crate::domain::data_plane::packet_parser::parse_packet_at;
use crate::interface::data_plane::packet_sink::PacketSink;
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

const QUEUE_RETRY_INITIAL: Duration = Duration::from_secs(1);
const QUEUE_RETRY_MAX: Duration = Duration::from_secs(60);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
struct QueueStatus {
    total: AtomicU32,
    bound: AtomicU64,
}

impl QueueStatus {
    fn coverage(&self) -> QueueCoverage {
        QueueCoverage {
            bound_mask: self.bound.load(Ordering::Acquire),
            total: self.total.load(Ordering::Acquire),
        }
    }

    fn set_bound(&self, queue_id: u32, bound: bool) {
        let bit = 1u64.checked_shl(queue_id).unwrap_or(0);
        if bound {
            self.bound.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.bound.fetch_and(!bit, Ordering::AcqRel);
        }
    }
}

pub struct XskManager {
    app_config: Arc<ArcSwap<AppConfig>>,
    ingress_xsk_map: Mutex<Option<XskMap<MapData>>>,
    egress_xsk_map: Mutex<Option<XskMap<MapData>>>,
    ingress_status: Arc<QueueStatus>,
    egress_status: Arc<QueueStatus>,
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
            ingress_status: Arc::default(),
            egress_status: Arc::default(),
        })
    }

    pub fn unavailable(app_config: Arc<ArcSwap<AppConfig>>) -> Self {
        Self {
            app_config,
            ingress_xsk_map: Mutex::new(None),
            egress_xsk_map: Mutex::new(None),
            ingress_status: Arc::default(),
            egress_status: Arc::default(),
        }
    }

    pub fn coverage(&self) -> (QueueCoverage, QueueCoverage) {
        (self.ingress_status.coverage(), self.egress_status.coverage())
    }

    pub fn run(
        self: &Arc<Self>,
        sink: Option<Arc<dyn PacketSink>>,
        shutdowns: &SegQueue<oneshot::Sender<()>>,
    ) -> Result<(), Error> {
        if self.ingress_xsk_map.lock().is_none() || self.egress_xsk_map.lock().is_none() {
            return Ok(());
        }

        let config = self.app_config.load_full();
        let network = config.ebpf.clone();
        let ingress_queues = rx_queue_count(&network.ingress_ifname)?;
        let egress_queues = rx_queue_count(&network.egress_ifname)?;
        self.ingress_status.total.store(ingress_queues, Ordering::Release);
        self.egress_status.total.store(egress_queues, Ordering::Release);

        let mirror = if config.suricata.enabled {
            let (mirror, shutdown) = FrameMirror::start(config.suricata.mirror_interface.clone())?;
            shutdowns.push(shutdown);
            Some(mirror)
        } else {
            None
        };

        let (ingress_senders, ingress_receivers): (Vec<_>, Vec<_>) =
            (0..ingress_queues).map(|_| bounded(network.channel_size)).unzip();
        let (egress_senders, egress_receivers): (Vec<_>, Vec<_>) =
            (0..egress_queues).map(|_| bounded(network.channel_size)).unzip();

        for queue_id in 0..ingress_queues {
            let forward = Forwarder {
                peers: egress_senders.clone(),
                peer_status: self.egress_status.clone(),
                default: (queue_id % egress_queues) as usize,
            };
            let receiver = ingress_receivers[queue_id as usize].clone();
            let worker = QueueWorker {
                direction: Direction::Ingress,
                queue_id,
                config: network.clone(),
                sink: sink.clone(),
                mirror: mirror.clone(),
            };
            shutdowns.push(self.spawn_queue(worker, forward, receiver));
        }

        for queue_id in 0..egress_queues {
            let forward = Forwarder {
                peers: ingress_senders.clone(),
                peer_status: self.ingress_status.clone(),
                default: (queue_id % ingress_queues) as usize,
            };
            let receiver = egress_receivers[queue_id as usize].clone();
            let worker = QueueWorker {
                direction: Direction::Egress,
                queue_id,
                config: network.clone(),
                sink: sink.clone(),
                mirror: mirror.clone(),
            };
            shutdowns.push(self.spawn_queue(worker, forward, receiver));
        }

        Ok(())
    }

    fn spawn_queue(
        self: &Arc<Self>,
        worker: QueueWorker,
        forward: Forwarder,
        forward_rx: Receiver<Vec<u8>>,
    ) -> oneshot::Sender<()> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let queue = SupervisedQueue {
            ifname: worker.ifname().to_string(),
            queue_id: worker.queue_id,
            status: self.status(worker.direction).clone(),
        };
        let manager = Arc::clone(self);
        let mut bind = move || -> Result<XskPair, Error> {
            let pair = worker.bind()?;
            manager.register(worker.direction, worker.queue_id, &pair)?;
            Ok(pair)
        };
        let first = queue.bind(&mut bind);
        let status = queue.status.clone();
        let queue_id = queue.queue_id;
        let thread_name = format!("xsk-{}-{}", queue.ifname, queue_id);
        let spawned = thread::Builder::new().name(thread_name.clone()).spawn(move || {
            let mut stop = StopSignal::new(shutdown_rx);
            let backoff = Backoff::new(QUEUE_RETRY_INITIAL, QUEUE_RETRY_MAX);
            supervise(&queue, first, &mut stop, backoff, bind, |mut pair: XskPair, stop| {
                pair.poll(&forward, &forward_rx, stop)
            });
            log!(EbpfLog::XSKShutdown);
        });
        if let Err(e) = spawned {
            status.set_bound(queue_id, false);
            log!(EbpfLog::ThreadSpawnFailed(thread_name, e.to_string()));
        }
        shutdown_tx
    }

    fn status(&self, direction: Direction) -> &Arc<QueueStatus> {
        match direction {
            Direction::Ingress => &self.ingress_status,
            Direction::Egress => &self.egress_status,
        }
    }

    fn register(&self, direction: Direction, queue_id: u32, pair: &XskPair) -> Result<(), Error> {
        let map = match direction {
            Direction::Ingress => &self.ingress_xsk_map,
            Direction::Egress => &self.egress_xsk_map,
        };
        let mut guard = map.lock();
        let xsk_map = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        xsk_map
            .set(queue_id, pair.rx.fd().as_raw_fd(), 0)
            .map_err(EbpfError::AfXdpSetFailed)?;
        Ok(())
    }
}

struct Forwarder {
    peers: Vec<Sender<Vec<u8>>>,
    peer_status: Arc<QueueStatus>,
    default: usize,
}

impl Forwarder {
    fn target(&self) -> &Sender<Vec<u8>> {
        let bound_mask = self.peer_status.bound.load(Ordering::Acquire);
        let index = forward_target(self.default, self.peers.len(), bound_mask);
        &self.peers[index]
    }
}

fn forward_target(default: usize, peer_count: usize, bound_mask: u64) -> usize {
    (0..peer_count)
        .map(|offset| (default + offset) % peer_count)
        .find(|&index| bound_mask & 1u64.checked_shl(index as u32).unwrap_or(0) != 0)
        .unwrap_or(default)
}

struct QueueWorker {
    direction: Direction,
    queue_id: u32,
    config: EbpfConfig,
    sink: Option<Arc<dyn PacketSink>>,
    mirror: Option<Arc<FrameMirror>>,
}

impl QueueWorker {
    fn ifname(&self) -> &str {
        match self.direction {
            Direction::Ingress => &self.config.ingress_ifname,
            Direction::Egress => &self.config.egress_ifname,
        }
    }

    fn bind(&self) -> Result<XskPair, Error> {
        XskPair::new(
            self.config.clone(),
            self.queue_id,
            self.ifname(),
            self.direction,
            self.sink.clone(),
            self.mirror.clone(),
        )
    }
}

struct SupervisedQueue {
    ifname: String,
    queue_id: u32,
    status: Arc<QueueStatus>,
}

impl SupervisedQueue {
    fn bind<T>(&self, bind: &mut impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
        let worker = bind()?;
        self.status.set_bound(self.queue_id, true);
        log!(EbpfLog::XskQueueStarted(self.ifname.clone(), self.queue_id));
        Ok(worker)
    }
}

struct StopSignal {
    rx: oneshot::Receiver<()>,
    stopped: bool,
}

impl StopSignal {
    fn new(rx: oneshot::Receiver<()>) -> Self {
        Self { rx, stopped: false }
    }

    fn is_stopped(&mut self) -> bool {
        if !self.stopped {
            self.stopped = !matches!(self.rx.try_recv(), Err(TryRecvError::Empty));
        }
        self.stopped
    }

    fn sleep(&mut self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        while !self.is_stopped() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            thread::sleep(remaining.min(STOP_POLL_INTERVAL));
        }
        true
    }
}

fn supervise<T>(
    queue: &SupervisedQueue,
    first: Result<T, Error>,
    stop: &mut StopSignal,
    mut backoff: Backoff,
    mut bind: impl FnMut() -> Result<T, Error>,
    mut run: impl FnMut(T, &mut StopSignal),
) {
    let mut attempt = first;
    loop {
        let failure = match attempt {
            Ok(worker) => {
                let started = Instant::now();
                let outcome = panic::catch_unwind(AssertUnwindSafe(|| run(worker, stop)));
                queue.status.set_bound(queue.queue_id, false);
                match outcome {
                    Ok(()) => break,
                    Err(payload) => {
                        if started.elapsed() >= backoff.max() {
                            backoff.reset();
                        }
                        format!("worker panicked: {}", panic_message(payload.as_ref()))
                    }
                }
            }
            Err(e) => e.to_string(),
        };
        let delay = backoff.next_delay();
        log!(EbpfLog::XskQueueRestarting(
            queue.ifname.clone(),
            queue.queue_id,
            failure,
            delay.as_secs()
        ));
        if stop.sleep(delay) {
            break;
        }
        attempt = queue.bind(&mut bind);
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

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

struct XskPair {
    direction: Direction,
    umem: Arc<Umem>,
    fill_queue: FillQueue,
    comp_queue: CompQueue,
    tx: TxQueue,
    rx: RxQueue,
    frame_pool: Vec<FrameDesc>,
    sink: Option<Arc<dyn PacketSink>>,
    mirror: Option<Arc<FrameMirror>>,
    packet_buffer_size: usize,
    buffer_pool_capacity: usize,
    completion_batch_size: usize,
    rx_batch_size: usize,
    tx_batch_size: usize,
    tx_packet_buf: Vec<Vec<u8>>,
    tx_frame_buf: Vec<FrameDesc>,
    tx_in_flight: usize,
}

impl XskPair {
    fn new(
        config: EbpfConfig,
        queue_id: u32,
        rx_ifname: &str,
        direction: Direction,
        sink: Option<Arc<dyn PacketSink>>,
        mirror: Option<Arc<FrameMirror>>,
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

        let socket_config = |bind_flags| {
            SocketConfig::builder()
                .tx_queue_size(tx_queue_size)
                .rx_queue_size(rx_queue_size)
                .bind_flags(bind_flags)
                .libxdp_flags(LibxdpFlags::XSK_LIBXDP_FLAGS_INHIBIT_PROG_LOAD)
                .build()
        };

        let interface = Interface::new(rx_ifname_c);

        let (tx, rx, queue, mode) =
            match unsafe { Socket::new(socket_config(BindFlags::XDP_ZEROCOPY), &umem, &interface, queue_id) } {
                Ok((tx, rx, queue)) => (tx, rx, queue, "zero-copy"),
                Err(e) => {
                    let reason = e
                        .source()
                        .map_or_else(|| e.to_string(), |source| format!("{e}: {source}"));
                    log!(EbpfLog::XskZeroCopyUnavailable(rx_ifname.to_string(), queue_id, reason));
                    let (tx, rx, queue) = unsafe {
                        Socket::new(socket_config(BindFlags::XDP_COPY), &umem, &interface, queue_id)
                            .map_err(EbpfError::SocketSetFailed)?
                    };
                    (tx, rx, queue, "copy")
                }
            };
        log!(EbpfLog::XskBindMode(rx_ifname.to_string(), queue_id, mode.to_string()));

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
            umem: Arc::new(umem),
            fill_queue,
            comp_queue,
            tx,
            rx,
            frame_pool: pool_frames,
            sink,
            mirror,
            packet_buffer_size: config.packet_buffer_size,
            buffer_pool_capacity: config.buffer_pool_capacity,
            completion_batch_size: config.xsk_completion_batch_size,
            rx_batch_size: config.xsk_rx_batch_size,
            tx_batch_size: config.xsk_tx_batch_size,
            tx_packet_buf: Vec::with_capacity(config.xsk_tx_batch_size),
            tx_frame_buf: Vec::with_capacity(config.xsk_tx_batch_size),
            tx_in_flight: 0,
        };

        Ok(xsk_pair)
    }

    fn poll(&mut self, forward: &Forwarder, forward_rx: &Receiver<Vec<u8>>, stop: &mut StopSignal) {
        let mut idle_count: u32 = 0;
        let mut buffer_pool = BufferPool::new(self.buffer_pool_capacity, self.packet_buffer_size);
        let mut comp_descs = vec![FrameDesc::default(); self.completion_batch_size];
        let mut rx_descs = vec![FrameDesc::default(); self.rx_batch_size];

        while !stop.is_stopped() {
            let mut total_activity = 0;

            match self.process_comp_queue(&mut comp_descs) {
                Ok(count) => total_activity += count,
                Err(e) => log!(EbpfLog::CompQueueError(format!("{:?}", e))),
            }

            match self.process_rx_queue(forward, &mut buffer_pool, &mut rx_descs) {
                Ok(count) => total_activity += count,
                Err(e) => log!(EbpfLog::RXQueueError(format!("{:?}", e))),
            }

            match self.process_tx_queue(forward_rx, &mut buffer_pool, &mut comp_descs) {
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
    }

    fn process_comp_queue(&mut self, comp_descs: &mut [FrameDesc]) -> Result<usize, EbpfError> {
        let nb_completed = unsafe { self.comp_queue.consume(comp_descs) };

        if nb_completed > 0 {
            for desc in comp_descs.iter().take(nb_completed) {
                self.frame_pool.push(*desc);
            }
            self.tx_in_flight = self.tx_in_flight.saturating_sub(nb_completed);
        }

        Ok(nb_completed)
    }

    fn process_rx_queue(
        &mut self,
        forward: &Forwarder,
        buffer_pool: &mut BufferPool,
        rx_descs: &mut [FrameDesc],
    ) -> Result<usize, EbpfError> {
        let rx_count = unsafe { self.rx.consume(rx_descs) };

        if rx_count > 0 {
            let forward_tx = forward.target();
            let is_ingress = self.direction == Direction::Ingress;
            let timestamp_us = current_timestamp_us();

            for rx_desc in rx_descs.iter().take(rx_count) {
                let data = unsafe { self.umem.data(rx_desc) };
                let raw = data.contents();
                if let Some(ref sink) = self.sink
                    && let Some((packet_info, _)) = parse_packet_at(raw, timestamp_us)
                {
                    sink.process_packet(packet_info, is_ingress);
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
            if self.tx_in_flight > 0 {
                self.kick_tx();
            }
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

        self.tx_in_flight += nb_submitted;
        self.kick_tx();
        let dropped = total_packets - nb_submitted;
        if dropped > 0 {
            log!(EbpfLog::FramePoolExhausted(dropped));
        }
        for pkt in self.tx_packet_buf.drain(..) {
            buffer_pool.put(pkt);
        }

        Ok(nb_submitted)
    }

    fn kick_tx(&self) {
        if let Err(e) = self.tx.wakeup()
            && e.kind() != ErrorKind::WouldBlock
        {
            log!(EbpfLog::TXWakeupFailed(e.to_string()));
        }
    }
}

fn current_timestamp_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn forwarding_falls_back_to_the_next_bound_peer_queue() {
        assert_eq!(forward_target(1, 4, 0b1111), 1);
        assert_eq!(forward_target(1, 4, 0b1001), 3);
        assert_eq!(forward_target(3, 4, 0b0011), 0);
        assert_eq!(forward_target(2, 4, 0), 2);
    }

    #[test]
    fn panicking_queue_worker_is_reported_unbound_and_bound_again() {
        let status = Arc::new(QueueStatus::default());
        status.total.store(1, Ordering::Release);
        let queue = SupervisedQueue {
            ifname: "test0".to_string(),
            queue_id: 0,
            status: status.clone(),
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (bound_at_bind_tx, bound_at_bind_rx) = mpsc::channel();
        let (running_tx, running_rx) = mpsc::channel();
        let bind_status = status.clone();
        let mut bind = move || -> Result<(), Error> {
            bound_at_bind_tx.send(bind_status.coverage().bound_mask).ok();
            Ok(())
        };
        let first = queue.bind(&mut bind);
        let supervisor = thread::spawn(move || {
            let mut stop = StopSignal::new(shutdown_rx);
            let backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(1));
            let mut runs = 0;
            supervise(&queue, first, &mut stop, backoff, bind, |(), stop| {
                runs += 1;
                if runs == 1 {
                    panic!("injected worker failure");
                }
                running_tx.send(()).ok();
                while !stop.is_stopped() {
                    thread::sleep(Duration::from_millis(1));
                }
            });
        });

        running_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker should be restarted after the panic");
        assert_eq!(bound_at_bind_rx.try_iter().collect::<Vec<_>>(), vec![0, 0]);
        assert_eq!(
            status.coverage(),
            QueueCoverage {
                bound_mask: 1,
                total: 1
            }
        );

        shutdown_tx.send(()).ok();
        supervisor.join().expect("supervisor should exit on shutdown");
        assert_eq!(
            status.coverage(),
            QueueCoverage {
                bound_mask: 0,
                total: 1
            }
        );
    }
}
