use std::any::Any;
use std::error::Error as _;
use std::ffi::CString;
use std::fs;
use std::io;
use std::num::NonZero;
use std::os::fd::{AsRawFd, RawFd};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::maps::{MapData, XskMap};
use crossbeam::queue::{ArrayQueue, SegQueue};
use macros::log;
use net_guardia_abi::define::setting::MAX_XSK_QUEUES;
use parking_lot::Mutex;
use tokio::sync::oneshot::{self, error::TryRecvError};
use xsk_rs::config::{BindFlags, FrameSize, Interface, LibxdpFlags, QueueSize, SocketConfig, UmemConfig};
use xsk_rs::socket::SocketCreateError;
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

const QUEUE_RETRY_INITIAL: Duration = Duration::from_secs(1);
const QUEUE_RETRY_MAX: Duration = Duration::from_secs(60);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_KICKS_PER_POLL: usize = 4;

type QueueRef = (Direction, u32);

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

        for (group, queues) in components(ingress_queues, egress_queues).into_iter().enumerate() {
            let worker = ComponentWorker {
                group,
                targets: forward_targets(&queues, ingress_queues, egress_queues),
                queues,
                config: network.clone(),
                sink: sink.clone(),
                mirror: mirror.clone(),
            };
            shutdowns.push(self.spawn_component(worker));
        }

        Ok(())
    }

    fn spawn_component(self: &Arc<Self>, worker: ComponentWorker) -> oneshot::Sender<()> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let component = SupervisedComponent {
            members: worker
                .queues
                .iter()
                .map(|&(direction, queue_id)| ComponentMember {
                    ifname: worker.ifname(direction).to_string(),
                    queue_id,
                    status: self.status(direction).clone(),
                })
                .collect(),
        };
        let thread_name = component
            .members
            .first()
            .map_or_else(|| format!("xsk-{}", worker.group), ComponentMember::thread_name);
        let manager = Arc::clone(self);
        let mut bind = move || -> Result<XskComponent, Error> {
            let xsk_component = worker.bind()?;
            for socket in &xsk_component.sockets {
                manager.register(socket.direction, socket.queue_id, socket.fd())?;
            }
            Ok(xsk_component)
        };
        let first = component.bind(&mut bind);
        let supervised = component.clone();
        let spawned = thread::Builder::new().name(thread_name.clone()).spawn(move || {
            let mut stop = StopSignal::new(shutdown_rx);
            let backoff = Backoff::new(QUEUE_RETRY_INITIAL, QUEUE_RETRY_MAX);
            supervise(&supervised, first, &mut stop, backoff, bind, XskComponent::run);
            log!(EbpfLog::XSKShutdown);
        });
        if let Err(e) = spawned {
            component.set_bound(false);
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

    fn register(&self, direction: Direction, queue_id: u32, fd: RawFd) -> Result<(), Error> {
        let map = match direction {
            Direction::Ingress => &self.ingress_xsk_map,
            Direction::Egress => &self.egress_xsk_map,
        };
        let mut guard = map.lock();
        let xsk_map = guard.as_mut().ok_or(EbpfError::NotLoaded)?;
        xsk_map.set(queue_id, fd, 0).map_err(EbpfError::AfXdpSetFailed)?;
        Ok(())
    }
}

fn forward_peer((direction, queue_id): QueueRef, ingress_queues: u32, egress_queues: u32) -> QueueRef {
    match direction {
        Direction::Ingress => (Direction::Egress, queue_id.checked_rem(egress_queues).unwrap_or(0)),
        Direction::Egress => (Direction::Ingress, queue_id.checked_rem(ingress_queues).unwrap_or(0)),
    }
}

fn components(ingress_queues: u32, egress_queues: u32) -> Vec<Vec<QueueRef>> {
    let queues: Vec<QueueRef> = (0..ingress_queues)
        .map(|queue_id| (Direction::Ingress, queue_id))
        .chain((0..egress_queues).map(|queue_id| (Direction::Egress, queue_id)))
        .collect();
    let node = |queue: QueueRef| queues.iter().position(|&candidate| candidate == queue).unwrap_or(0);
    let mut parent: Vec<usize> = (0..queues.len()).collect();
    let root = |parent: &[usize], mut index: usize| {
        while parent[index] != index {
            index = parent[index];
        }
        index
    };
    for &queue in &queues {
        let from = root(&parent, node(queue));
        let to = root(&parent, node(forward_peer(queue, ingress_queues, egress_queues)));
        parent[from] = to;
    }
    let mut groups: Vec<(usize, Vec<QueueRef>)> = Vec::new();
    for (index, &queue) in queues.iter().enumerate() {
        let group = root(&parent, index);
        match groups.iter_mut().find(|(candidate, _)| *candidate == group) {
            Some((_, members)) => members.push(queue),
            None => groups.push((group, vec![queue])),
        }
    }
    groups.into_iter().map(|(_, members)| members).collect()
}

fn forward_targets(queues: &[QueueRef], ingress_queues: u32, egress_queues: u32) -> Vec<usize> {
    queues
        .iter()
        .enumerate()
        .map(|(index, &queue)| {
            let peer = forward_peer(queue, ingress_queues, egress_queues);
            queues.iter().position(|&candidate| candidate == peer).unwrap_or(index)
        })
        .collect()
}

struct Link<T> {
    forward: ArrayQueue<T>,
    back: ArrayQueue<T>,
}

struct MemberLinks<T> {
    outgoing: Arc<Link<T>>,
    incoming: Vec<Option<Arc<Link<T>>>>,
}

impl<T> MemberLinks<T> {
    fn return_home(&self, owner: usize, frame: T) -> Result<(), T> {
        match self.incoming.get(owner).and_then(Option::as_ref) {
            Some(link) => link.back.push(frame),
            None => Err(frame),
        }
    }
}

fn link_members<T>(targets: &[usize], capacity: usize) -> Vec<MemberLinks<T>> {
    let outgoing: Vec<Arc<Link<T>>> = targets
        .iter()
        .map(|_| {
            Arc::new(Link {
                forward: ArrayQueue::new(capacity),
                back: ArrayQueue::new(capacity),
            })
        })
        .collect();
    outgoing
        .iter()
        .enumerate()
        .map(|(index, link)| MemberLinks {
            outgoing: link.clone(),
            incoming: targets
                .iter()
                .zip(&outgoing)
                .map(|(&target, source)| (target == index).then(|| source.clone()))
                .collect(),
        })
        .collect()
}

#[derive(Clone, Copy)]
struct FrameHome {
    partition_bytes: NonZero<usize>,
}

impl FrameHome {
    fn owner(&self, addr: usize) -> usize {
        addr / self.partition_bytes
    }
}

#[derive(Clone, Copy)]
enum BindMode {
    ZeroCopy,
    Copy,
}

impl BindMode {
    fn flags(self) -> BindFlags {
        match self {
            BindMode::ZeroCopy => BindFlags::XDP_ZEROCOPY,
            BindMode::Copy => BindFlags::XDP_COPY,
        }
    }

    fn label(self) -> &'static str {
        match self {
            BindMode::ZeroCopy => "zero-copy",
            BindMode::Copy => "copy",
        }
    }
}

struct ComponentWorker {
    group: usize,
    queues: Vec<QueueRef>,
    targets: Vec<usize>,
    config: EbpfConfig,
    sink: Option<Arc<dyn PacketSink>>,
    mirror: Option<Arc<FrameMirror>>,
}

impl ComponentWorker {
    fn ifname(&self, direction: Direction) -> &str {
        match direction {
            Direction::Ingress => &self.config.ingress_ifname,
            Direction::Egress => &self.config.egress_ifname,
        }
    }

    fn bind(&self) -> Result<XskComponent, Error> {
        XskComponent::new(self, BindMode::ZeroCopy).or_else(|e| {
            log!(EbpfLog::XskZeroCopyUnavailable(self.group, e.to_string()));
            XskComponent::new(self, BindMode::Copy)
        })
    }
}

#[derive(Clone)]
struct ComponentMember {
    ifname: String,
    queue_id: u32,
    status: Arc<QueueStatus>,
}

impl ComponentMember {
    fn thread_name(&self) -> String {
        format!("xsk-{}-{}", self.ifname, self.queue_id)
    }
}

#[derive(Clone)]
struct SupervisedComponent {
    members: Vec<ComponentMember>,
}

impl SupervisedComponent {
    fn bind<T>(&self, bind: &mut impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
        let worker = bind()?;
        self.set_bound(true);
        for member in &self.members {
            log!(EbpfLog::XskQueueStarted(member.ifname.clone(), member.queue_id));
        }
        Ok(worker)
    }

    fn set_bound(&self, bound: bool) {
        for member in &self.members {
            member.status.set_bound(member.queue_id, bound);
        }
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
    component: &SupervisedComponent,
    first: Result<T, Error>,
    stop: &mut StopSignal,
    mut backoff: Backoff,
    mut bind: impl FnMut() -> Result<T, Error>,
    mut run: impl FnMut(T, &mut StopSignal) -> Result<(), Error>,
) {
    let mut attempt = first;
    loop {
        let failure = match attempt {
            Ok(worker) => {
                let started = Instant::now();
                let outcome = panic::catch_unwind(AssertUnwindSafe(|| run(worker, stop)));
                component.set_bound(false);
                if started.elapsed() >= backoff.max() {
                    backoff.reset();
                }
                match outcome {
                    Ok(Ok(())) => break,
                    Ok(Err(e)) => e.to_string(),
                    Err(payload) => format!("worker panicked: {}", panic_message(payload.as_ref())),
                }
            }
            Err(e) => e.to_string(),
        };
        let delay = backoff.next_delay();
        for member in &component.members {
            log!(EbpfLog::XskQueueRestarting(
                member.ifname.clone(),
                member.queue_id,
                failure.clone(),
                delay.as_secs()
            ));
        }
        if stop.sleep(delay) {
            break;
        }
        attempt = component.bind(&mut bind);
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

fn socket_error(error: &SocketCreateError) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |source| format!("{error}: {source}"))
}

struct HaltOnDrop<'a>(&'a AtomicBool);

impl Drop for HaltOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct XskComponent {
    sockets: Vec<XskSocket>,
}

impl XskComponent {
    fn new(worker: &ComponentWorker, mode: BindMode) -> Result<Self, Error> {
        let config = &worker.config;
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
        let frames_per_socket =
            NonZero::new(config.frame_count as usize).ok_or(SystemError::InvalidConfigField("ebpf.frame_count"))?;
        let frame_count = u32::try_from(worker.queues.len())
            .ok()
            .and_then(|sockets| config.frame_count.checked_mul(sockets))
            .and_then(NonZero::new)
            .ok_or(SystemError::InvalidConfigField("ebpf.frame_count"))?;
        let home = FrameHome {
            partition_bytes: frames_per_socket
                .checked_mul(
                    NonZero::new(config.frame_size as usize)
                        .ok_or(SystemError::InvalidConfigField("ebpf.frame_size"))?,
                )
                .ok_or(SystemError::InvalidConfigField("ebpf.frame_count"))?,
        };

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
            .bind_flags(mode.flags())
            .libxdp_flags(LibxdpFlags::XSK_LIBXDP_FLAGS_INHIBIT_PROG_LOAD)
            .build();

        let mut links = link_members(&worker.targets, frames_per_socket.get()).into_iter();
        let mut partitions = frame_descs.chunks(frames_per_socket.get()).map(<[FrameDesc]>::to_vec);
        let mut sockets = Vec::with_capacity(worker.queues.len());
        for &(direction, queue_id) in &worker.queues {
            let ifname_field = match direction {
                Direction::Ingress => "ebpf.ingress_ifname",
                Direction::Egress => "ebpf.egress_ifname",
            };
            let ifname =
                CString::new(worker.ifname(direction)).map_err(|_| SystemError::InvalidConfigField(ifname_field))?;
            let interface = Interface::new(ifname);
            let (tx, rx, rings) = unsafe {
                Socket::new(socket_config, &umem, &interface, queue_id)
                    .map_err(|e| EbpfError::SocketSetFailed(socket_error(&e)))?
            };
            let (fill, comp) = rings.ok_or(EbpfError::AfXdpQueueUnavailable(direction, queue_id))?;
            let links = links
                .next()
                .ok_or(EbpfError::AfXdpQueueUnavailable(direction, queue_id))?;
            let mut socket = XskSocket {
                direction,
                queue_id,
                thread_name: format!("xsk-{}-{}", worker.ifname(direction), queue_id),
                umem: umem.clone(),
                home,
                fill,
                comp,
                tx,
                rx,
                links,
                refill: partitions.next().unwrap_or_default(),
                backlog: Vec::with_capacity(config.xsk_rx_batch_size),
                tx_batch: Vec::with_capacity(config.tx_queue_size as usize),
                tx_in_flight: 0,
                sink: worker.sink.clone(),
                mirror: worker.mirror.clone(),
                completion_batch_size: config.xsk_completion_batch_size,
                rx_batch_size: config.xsk_rx_batch_size,
            };
            socket.refill_ring();
            sockets.push(socket);
        }

        for socket in &sockets {
            log!(EbpfLog::XskBindMode(
                worker.ifname(socket.direction).to_string(),
                socket.queue_id,
                mode.label().to_string()
            ));
        }

        Ok(Self { sockets })
    }

    fn run(self, stop: &mut StopSignal) -> Result<(), Error> {
        let halt = AtomicBool::new(false);
        let mut sockets = self.sockets.into_iter();
        let Some(mut leader) = sockets.next() else {
            return Ok(());
        };
        thread::scope(|scope| {
            let _halt = HaltOnDrop(&halt);
            for mut socket in sockets {
                let halt = &halt;
                thread::Builder::new()
                    .name(socket.thread_name.clone())
                    .spawn_scoped(scope, move || {
                        let _halt = HaltOnDrop(halt);
                        socket.poll(halt, None);
                    })
                    .map_err(EbpfError::ThreadSpawnFailed)?;
            }
            leader.poll(&halt, Some(stop));
            Ok(())
        })
    }
}

struct XskSocket {
    direction: Direction,
    queue_id: u32,
    thread_name: String,
    umem: Umem,
    home: FrameHome,
    fill: FillQueue,
    comp: CompQueue,
    tx: TxQueue,
    rx: RxQueue,
    links: MemberLinks<FrameDesc>,
    refill: Vec<FrameDesc>,
    backlog: Vec<FrameDesc>,
    tx_batch: Vec<FrameDesc>,
    tx_in_flight: usize,
    sink: Option<Arc<dyn PacketSink>>,
    mirror: Option<Arc<FrameMirror>>,
    completion_batch_size: usize,
    rx_batch_size: usize,
}

impl XskSocket {
    fn fd(&self) -> RawFd {
        self.rx.fd().as_raw_fd()
    }

    fn poll(&mut self, halt: &AtomicBool, mut stop: Option<&mut StopSignal>) {
        let mut idle_count: u32 = 0;
        let mut comp_descs = vec![FrameDesc::default(); self.completion_batch_size];
        let mut rx_descs = vec![FrameDesc::default(); self.rx_batch_size];

        while !halt.load(Ordering::Acquire) {
            if stop.as_deref_mut().is_some_and(StopSignal::is_stopped) {
                break;
            }

            let mut total_activity = self.complete(&mut comp_descs);
            total_activity += self.reclaim();
            total_activity += self.transmit();
            total_activity += self.flush_backlog();
            if self.backlog.is_empty() {
                total_activity += self.receive(&mut rx_descs);
            }
            self.refill_ring();
            if self.tx_in_flight > 0 {
                total_activity += self.kick_tx();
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

    fn complete(&mut self, comp_descs: &mut [FrameDesc]) -> usize {
        let completed = unsafe { self.comp.consume(comp_descs) };
        self.tx_in_flight = self.tx_in_flight.saturating_sub(completed);
        let lost = comp_descs[..completed]
            .iter()
            .filter(|desc| self.links.return_home(self.home.owner(desc.addr()), **desc).is_err())
            .count();
        if lost > 0 {
            log!(EbpfLog::FramesLost(lost));
        }
        completed
    }

    fn reclaim(&mut self) -> usize {
        let before = self.refill.len();
        while let Some(desc) = self.links.outgoing.back.pop() {
            self.refill.push(desc);
        }
        self.refill.len() - before
    }

    fn transmit(&mut self) -> usize {
        let room = self.tx.nb_free_exact() as usize;
        for link in self.links.incoming.iter().flatten() {
            let share = (self.tx_batch.len() + self.rx_batch_size).min(room);
            while self.tx_batch.len() < share {
                match link.forward.pop() {
                    Some(desc) => self.tx_batch.push(desc),
                    None => break,
                }
            }
        }
        if self.tx_batch.is_empty() {
            return 0;
        }
        let produced = unsafe { self.tx.produce(&self.tx_batch[..self.tx_batch.len().min(room)]) };
        self.tx_batch.drain(..produced);
        self.tx_in_flight += produced;
        produced
    }

    fn receive(&mut self, rx_descs: &mut [FrameDesc]) -> usize {
        let received = unsafe { self.rx.consume(rx_descs) };
        if received == 0 {
            return 0;
        }
        let is_ingress = self.direction == Direction::Ingress;
        let timestamp_us = current_timestamp_us();
        for desc in &rx_descs[..received] {
            let data = unsafe { self.umem.data(desc) };
            let raw = data.contents();
            if let Some(ref sink) = self.sink
                && let Some((packet_info, _)) = parse_packet_at(raw, timestamp_us)
            {
                sink.process_packet(packet_info, is_ingress);
            }
            if let Some(ref mirror) = self.mirror {
                mirror.mirror(raw);
            }
        }
        self.backlog.extend_from_slice(&rx_descs[..received]);
        self.flush_backlog();
        received
    }

    fn flush_backlog(&mut self) -> usize {
        let forwarded = self
            .backlog
            .iter()
            .take_while(|desc| self.links.outgoing.forward.push(**desc).is_ok())
            .count();
        self.backlog.drain(..forwarded);
        forwarded
    }

    fn refill_ring(&mut self) {
        let len = self.refill.len();
        if len == 0 {
            return;
        }
        let room = (self.fill.nb_free(len as u32) as usize).min(len);
        let start = len - room;
        let produced = unsafe { self.fill.produce(&self.refill[start..]) };
        self.refill.drain(start..start + produced);
    }

    fn kick_tx(&self) -> usize {
        let fd = self.fd();
        for kick in 0..MAX_KICKS_PER_POLL {
            let sent = unsafe { libc::sendto(fd, ptr::null(), 0, libc::MSG_DONTWAIT, ptr::null(), 0) };
            if sent >= 0 {
                return kick;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EAGAIN) => {}
                Some(libc::ENOBUFS | libc::EBUSY | libc::ENETDOWN) => return kick,
                _ => {
                    log!(EbpfLog::TXWakeupFailed(error.to_string()));
                    return kick;
                }
            }
        }
        MAX_KICKS_PER_POLL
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

    const INGRESS: Direction = Direction::Ingress;
    const EGRESS: Direction = Direction::Egress;

    #[test]
    fn components_group_queues_along_the_default_forwarding_pairs() {
        assert_eq!(
            components(4, 2),
            vec![
                vec![(INGRESS, 0), (INGRESS, 2), (EGRESS, 0)],
                vec![(INGRESS, 1), (INGRESS, 3), (EGRESS, 1)],
            ]
        );
        assert_eq!(
            components(2, 2),
            vec![vec![(INGRESS, 0), (EGRESS, 0)], vec![(INGRESS, 1), (EGRESS, 1)]]
        );
        for (ingress_queues, egress_queues) in [(4, 4), (1, 1), (4, 1), (1, 4), (4, 2), (3, 2), (4, 3)] {
            let groups = components(ingress_queues, egress_queues);
            let mut seen: Vec<QueueRef> = groups.iter().flatten().copied().collect();
            seen.sort_by_key(|&(direction, queue_id)| (direction == EGRESS, queue_id));
            let all: Vec<QueueRef> = (0..ingress_queues)
                .map(|queue_id| (INGRESS, queue_id))
                .chain((0..egress_queues).map(|queue_id| (EGRESS, queue_id)))
                .collect();
            assert_eq!(seen, all);
            for queues in &groups {
                for (index, &target) in forward_targets(queues, ingress_queues, egress_queues)
                    .iter()
                    .enumerate()
                {
                    assert_eq!(
                        queues[target],
                        forward_peer(queues[index], ingress_queues, egress_queues)
                    );
                }
            }
        }
    }

    #[test]
    fn frame_owner_is_the_socket_whose_partition_holds_the_address() {
        let frame_size = 4096;
        let home = FrameHome {
            partition_bytes: NonZero::new(4 * frame_size).expect("non-zero partition"),
        };
        let owners: Vec<usize> = (0..12).map(|frame| home.owner(frame * frame_size + 256)).collect();
        assert_eq!(owners, vec![0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2]);
        assert_eq!(home.owner(4 * frame_size - 1), 0);
        assert_eq!(home.owner(4 * frame_size), 1);
    }

    #[test]
    fn every_forwarded_frame_returns_to_the_socket_it_came_from() {
        let frames_per_socket = 4;
        let frame_size = 4096;
        let home = FrameHome {
            partition_bytes: NonZero::new(frames_per_socket * frame_size).expect("non-zero partition"),
        };
        let queues = &components(4, 2)[0];
        let targets = forward_targets(queues, 4, 2);
        let links: Vec<MemberLinks<usize>> = link_members(&targets, frames_per_socket);
        let partition = |owner: usize| {
            (0..frames_per_socket).map(move |frame| (owner * frames_per_socket + frame) * frame_size + 256)
        };

        for (owner, member) in links.iter().enumerate() {
            for addr in partition(owner) {
                member
                    .outgoing
                    .forward
                    .push(addr)
                    .expect("forward queue holds a partition");
            }
        }
        for member in &links {
            for link in member.incoming.iter().flatten() {
                while let Some(addr) = link.forward.pop() {
                    member
                        .return_home(home.owner(addr), addr)
                        .expect("completed frame has a way home");
                }
            }
        }
        for (owner, member) in links.iter().enumerate() {
            let mut returned = Vec::new();
            while let Some(addr) = member.outgoing.back.pop() {
                returned.push(addr);
            }
            returned.sort_unstable();
            assert_eq!(returned, partition(owner).collect::<Vec<_>>());
        }
    }

    #[test]
    fn panicking_component_is_reported_unbound_and_bound_again() {
        let ingress = Arc::new(QueueStatus::default());
        let egress = Arc::new(QueueStatus::default());
        ingress.total.store(4, Ordering::Release);
        egress.total.store(2, Ordering::Release);
        let component = SupervisedComponent {
            members: [(ingress.clone(), 1), (ingress.clone(), 3), (egress.clone(), 1)]
                .into_iter()
                .map(|(status, queue_id)| ComponentMember {
                    ifname: "test0".to_string(),
                    queue_id,
                    status,
                })
                .collect(),
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (bound_at_bind_tx, bound_at_bind_rx) = mpsc::channel();
        let (running_tx, running_rx) = mpsc::channel();
        let (bind_ingress, bind_egress) = (ingress.clone(), egress.clone());
        let mut bind = move || -> Result<(), Error> {
            bound_at_bind_tx
                .send((bind_ingress.coverage().bound_mask, bind_egress.coverage().bound_mask))
                .ok();
            Ok(())
        };
        let first = component.bind(&mut bind);
        let supervisor = thread::spawn(move || {
            let mut stop = StopSignal::new(shutdown_rx);
            let backoff = Backoff::new(Duration::from_millis(1), Duration::from_millis(1));
            let mut runs = 0;
            supervise(&component, first, &mut stop, backoff, bind, |(), stop| {
                runs += 1;
                if runs == 1 {
                    panic!("injected worker failure");
                }
                running_tx.send(()).ok();
                while !stop.is_stopped() {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            });
        });

        running_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker should be restarted after the panic");
        assert_eq!(bound_at_bind_rx.try_iter().collect::<Vec<_>>(), vec![(0, 0), (0, 0)]);
        assert_eq!(ingress.coverage().bound_mask, 0b1010);
        assert_eq!(egress.coverage().bound_mask, 0b10);

        shutdown_tx.send(()).ok();
        supervisor.join().expect("supervisor should exit on shutdown");
        assert_eq!(ingress.coverage().bound_mask, 0);
        assert_eq!(egress.coverage().bound_mask, 0);
    }

    #[test]
    fn a_failed_socket_thread_halts_the_rest_of_its_component() {
        let halt = AtomicBool::new(false);
        let outcome = thread::scope(|scope| {
            let peer = scope.spawn(|| {
                while !halt.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(1));
                }
            });
            let failed = scope.spawn(|| {
                let _halt = HaltOnDrop(&halt);
                panic!("injected socket failure");
            });
            (failed.join().is_err(), peer.join().is_ok())
        });
        assert_eq!(outcome, (true, true));
    }
}
