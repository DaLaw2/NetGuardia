use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;

use crate::domain::detection::connection_start::ConnectionStart;

/// Carries new-flow events from the packet path to the beaconing detector. Publishing never
/// blocks the forwarding thread: when the channel is full the event is dropped and counted.
pub struct ConnectionFeed {
    tx: mpsc::Sender<ConnectionStart>,
    dropped: AtomicU64,
}

impl ConnectionFeed {
    pub fn channel(capacity: usize) -> (Arc<Self>, mpsc::Receiver<ConnectionStart>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Arc::new(Self {
                tx,
                dropped: AtomicU64::new(0),
            }),
            rx,
        )
    }

    pub fn publish(&self, event: ConnectionStart) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }
}
