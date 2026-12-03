use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use std::thread::{self, Thread};
use std::time::Duration;

use crossbeam::queue::ArrayQueue;

use crate::domain::detection::ml_detection::FlowKey;

const WORKER_PARK_TIMEOUT: Duration = Duration::from_secs(1);

pub struct InferenceQueue {
    first: ArrayQueue<FlowKey>,
    followup: ArrayQueue<FlowKey>,
    full: AtomicU64,
    idle_workers: AtomicUsize,
    workers: OnceLock<Vec<Thread>>,
}

impl InferenceQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            first: ArrayQueue::new(capacity.max(1)),
            followup: ArrayQueue::new(capacity.max(1)),
            full: AtomicU64::new(0),
            idle_workers: AtomicUsize::new(0),
            workers: OnceLock::new(),
        }
    }

    pub fn push(&self, key: FlowKey, first_inference: bool) -> bool {
        let queue = if first_inference { &self.first } else { &self.followup };
        if queue.push(key).is_err() {
            self.full.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        fence(Ordering::SeqCst);
        if self.idle_workers.load(Ordering::Relaxed) > 0 {
            self.wake_workers();
        }
        true
    }

    pub fn next_batch(&self, max: usize) -> Vec<FlowKey> {
        let mut keys = Vec::new();
        while keys.len() < max
            && let Some(key) = self.first.pop().or_else(|| self.followup.pop())
        {
            keys.push(key);
        }
        keys
    }

    pub fn register_workers(&self, workers: Vec<Thread>) {
        let _ = self.workers.set(workers);
    }

    pub fn wake_workers(&self) {
        for worker in self.workers.get().into_iter().flatten() {
            worker.unpark();
        }
    }

    pub fn wait_for_work(&self) {
        self.idle_workers.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if self.first.is_empty() && self.followup.is_empty() {
            thread::park_timeout(WORKER_PARK_TIMEOUT);
        }
        self.idle_workers.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn take_full(&self) -> u64 {
        self.full.swap(0, Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;
    use crate::domain::data_plane::ip_version::IpVersion;

    fn key(src_port: u16) -> FlowKey {
        FlowKey {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port,
            dst_port: 80,
            protocol: 6,
            ip_version: IpVersion::V4,
        }
    }

    #[test]
    fn parked_worker_is_unparked_by_a_push() {
        let queue = Arc::new(InferenceQueue::new(4));
        let worker_queue = Arc::clone(&queue);
        let worker = thread::spawn(move || {
            worker_queue.wait_for_work();
            worker_queue.next_batch(4)
        });
        queue.register_workers(vec![worker.thread().clone()]);
        while queue.idle_workers.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        thread::sleep(Duration::from_millis(50));

        let pushed_at = Instant::now();
        queue.push(key(1), true);
        let batch = worker.join().expect("worker thread");

        assert_eq!(batch.len(), 1);
        assert!(pushed_at.elapsed() < WORKER_PARK_TIMEOUT / 4);
    }
}
