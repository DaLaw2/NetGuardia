use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use crossbeam::channel::{Receiver, RecvTimeoutError, Sender, TrySendError, bounded};
use macros::log;
use tokio::sync::oneshot::{self, error::TryRecvError};

use crate::common::worker::Worker;
use crate::domain::common::config::AppConfig;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::log::EbpfLog;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const MIRROR_QUEUE_CAPACITY: usize = 8192;
const POLL_INTERVAL: Duration = Duration::from_millis(500);
const CONFIG_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const SETUP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Copies forwarded frames into a TAP device for Suricata. Frames redirected to AF_XDP never
/// reach the kernel stack, so an AF_PACKET capture on the NIC sees nothing; the TAP re-injects
/// a copy where AF_PACKET can read it. Copying only happens while Suricata is enabled and the
/// device is up; the forwarding path never blocks, and frames are dropped and counted when the
/// writer falls behind.
pub struct FrameMirror {
    tx: Sender<Vec<u8>>,
    active: AtomicBool,
    dropped: AtomicU64,
}

impl FrameMirror {
    pub fn start(app_config: Arc<ArcSwap<AppConfig>>) -> Result<(Arc<Self>, Worker), EbpfError> {
        let (tx, rx) = bounded(MIRROR_QUEUE_CAPACITY);
        let mirror = Arc::new(Self {
            tx,
            active: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        });
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let writer = mirror.clone();
        let handle = thread::Builder::new()
            .name("frame-mirror".to_string())
            .spawn(move || writer.write_loop(&app_config, &rx, shutdown_rx))
            .map_err(EbpfError::MirrorStartFailed)?;
        Ok((mirror, Worker::thread("frame-mirror", shutdown_tx, handle)))
    }

    pub fn mirror(&self, frame: &[u8]) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(frame.to_vec()) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn write_loop(
        &self,
        app_config: &ArcSwap<AppConfig>,
        rx: &Receiver<Vec<u8>>,
        mut shutdown_rx: oneshot::Receiver<()>,
    ) {
        let mut tap: Option<File> = None;
        let mut next_setup_attempt = Instant::now();
        let mut last_refresh = Instant::now() - CONFIG_REFRESH_INTERVAL;
        let mut last_drop_report = Instant::now();

        loop {
            match shutdown_rx.try_recv() {
                Ok(()) | Err(TryRecvError::Closed) => break,
                Err(TryRecvError::Empty) => {}
            }

            if last_refresh.elapsed() >= CONFIG_REFRESH_INTERVAL {
                last_refresh = Instant::now();
                let config = app_config.load();
                let enabled = config.suricata.enabled;
                if enabled && tap.is_none() && Instant::now() >= next_setup_attempt {
                    let ifname = &config.suricata.mirror_interface;
                    match open_tap(ifname) {
                        Ok(file) => {
                            log!(EbpfLog::MirrorReady(ifname.clone()));
                            tap = Some(file);
                        }
                        Err(err) => {
                            log!(EbpfLog::MirrorSetupFailed(ifname.clone(), err.to_string()));
                            next_setup_attempt = Instant::now() + SETUP_RETRY_INTERVAL;
                        }
                    }
                }
                self.active.store(enabled && tap.is_some(), Ordering::Relaxed);
            }

            if last_drop_report.elapsed() >= DROP_REPORT_INTERVAL {
                last_drop_report = Instant::now();
                let dropped = self.dropped.swap(0, Ordering::Relaxed);
                if dropped > 0 {
                    log!(EbpfLog::MirrorDropped(dropped));
                }
            }

            match rx.recv_timeout(POLL_INTERVAL) {
                Ok(frame) => {
                    if let Some(file) = tap.as_mut()
                        && let Err(err) = file.write_all(&frame)
                    {
                        log!(EbpfLog::MirrorWriteFailed(err.to_string()));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.active.store(false, Ordering::Relaxed);
    }
}

fn open_tap(ifname: &str) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request = ifreq_for(ifname)?;
    request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF takes a pointer to an initialised ifreq that outlives the call.
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // The device carries copies only; IPv6 autoconfiguration would add its own traffic.
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6"), "1");
    set_link_up(ifname)?;
    Ok(file)
}

fn set_link_up(ifname: &str) -> io::Result<()> {
    // SAFETY: plain socket(2) call; the descriptor is closed below on every path.
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if socket < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut request = ifreq_for(ifname)?;
    request.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
    // SAFETY: SIOCSIFFLAGS reads the initialised ifreq for the duration of the call.
    let result = unsafe { libc::ioctl(socket, libc::SIOCSIFFLAGS, &mut request) };
    let error = io::Error::last_os_error();
    // SAFETY: closing the descriptor opened above exactly once.
    unsafe { libc::close(socket) };
    if result < 0 { Err(error) } else { Ok(()) }
}

fn ifreq_for(ifname: &str) -> io::Result<libc::ifreq> {
    let bytes = ifname.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"));
    }
    // SAFETY: ifreq is a plain C struct for which all-zero bytes are a valid value.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    Ok(request)
}
