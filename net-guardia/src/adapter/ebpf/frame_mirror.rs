use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crossbeam::channel::{Receiver, RecvTimeoutError, Sender, bounded};
use macros::log;
use tokio::sync::oneshot::{self, error::TryRecvError};

use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::log::EbpfLog;

const MIRROR_QUEUE_CAPACITY: usize = 8192;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

pub struct FrameMirror {
    tx: Sender<Vec<u8>>,
    active: AtomicBool,
    dropped: AtomicU64,
}

impl FrameMirror {
    pub fn start(ifname: String) -> Result<(Arc<Self>, oneshot::Sender<()>), EbpfError> {
        let (mirror, rx) = Self::with_capacity(MIRROR_QUEUE_CAPACITY);
        let mirror = Arc::new(mirror);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let tap = match open_tap(&ifname) {
            Ok(file) => file,
            Err(err) => {
                log!(EbpfLog::MirrorSetupFailed(ifname, err.to_string()));
                return Ok((mirror, shutdown_tx));
            }
        };
        log!(EbpfLog::MirrorReady(ifname));
        mirror.active.store(true, Ordering::Relaxed);
        let writer = mirror.clone();
        thread::Builder::new()
            .name("frame-mirror".to_string())
            .spawn(move || writer.write_loop(tap, &rx, shutdown_rx))
            .map_err(EbpfError::ThreadSpawnFailed)?;
        Ok((mirror, shutdown_tx))
    }

    fn with_capacity(capacity: usize) -> (Self, Receiver<Vec<u8>>) {
        let (tx, rx) = bounded(capacity);
        let mirror = Self {
            tx,
            active: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        };
        (mirror, rx)
    }

    pub fn mirror(&self, frame: &[u8]) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        if self.tx.try_send(frame.to_vec()).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn write_loop(&self, mut tap: File, rx: &Receiver<Vec<u8>>, mut shutdown_rx: oneshot::Receiver<()>) {
        loop {
            match shutdown_rx.try_recv() {
                Ok(()) | Err(TryRecvError::Closed) => break,
                Err(TryRecvError::Empty) => {}
            }
            match rx.recv_timeout(POLL_INTERVAL) {
                Ok(frame) => {
                    if let Err(err) = tap.write_all(&frame) {
                        log!(EbpfLog::MirrorWriteFailed(err.to_string()));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.active.store(false, Ordering::Relaxed);
        log!(EbpfLog::MirrorStopped(self.dropped.load(Ordering::Relaxed)));
    }
}

fn open_tap(ifname: &str) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request = ifreq_for(ifname)?;
    request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads an initialised ifreq that outlives the call on a descriptor owned by `file`.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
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
    // SAFETY: closes the descriptor opened above exactly once.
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::FrameMirror;

    #[test]
    fn full_queue_drops_and_counts_without_blocking() {
        let (mirror, rx) = FrameMirror::with_capacity(2);
        mirror.active.store(true, Ordering::Relaxed);

        for _ in 0..5 {
            mirror.mirror(&[0xAB; 64]);
        }

        assert_eq!(rx.len(), 2);
        assert_eq!(mirror.dropped.load(Ordering::Relaxed), 3);
    }
}
