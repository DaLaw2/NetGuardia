use std::future::Future;
use std::time::Duration;

use macros::log;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::common::error::system::SystemError;
use crate::common::worker::Worker;

/// Owns every background unit the running system started. Workers have a stop signal and are
/// joined on shutdown; plain tasks hold no state worth flushing and are aborted. A subsystem
/// whose loss leaves the process unmanageable reports it through `failure_reporter`.
pub struct Lifecycle {
    workers: Vec<Worker>,
    tasks: Vec<NamedTask>,
    failure_tx: mpsc::Sender<&'static str>,
    failure_rx: mpsc::Receiver<&'static str>,
}

struct NamedTask {
    name: &'static str,
    handle: JoinHandle<()>,
}

#[derive(Clone)]
pub struct FailureReporter(mpsc::Sender<&'static str>);

impl FailureReporter {
    pub fn report(&self, subsystem: &'static str) {
        let _ = self.0.try_send(subsystem);
    }
}

impl Default for Lifecycle {
    fn default() -> Self {
        let (failure_tx, failure_rx) = mpsc::channel(1);
        Self {
            workers: Vec::new(),
            tasks: Vec::new(),
            failure_tx,
            failure_rx,
        }
    }
}

impl Lifecycle {
    const STOP_DEADLINE: Duration = Duration::from_secs(5);

    pub fn register(&mut self, worker: Worker) {
        self.workers.push(worker);
    }

    pub fn register_all(&mut self, workers: Vec<Worker>) {
        self.workers.extend(workers);
    }

    pub fn graceful(&mut self, name: &'static str, tx: oneshot::Sender<()>, handle: JoinHandle<()>) {
        self.register(Worker::task(name, tx, handle));
    }

    pub fn spawn<F>(&mut self, name: &'static str, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.track(name, tokio::spawn(future));
    }

    pub fn track(&mut self, name: &'static str, handle: JoinHandle<()>) {
        self.tasks.push(NamedTask { name, handle });
    }

    pub fn failure_reporter(&self) -> FailureReporter {
        FailureReporter(self.failure_tx.clone())
    }

    /// Resolves with the name of the first critical subsystem that failed. Never resolves while
    /// every subsystem is healthy, because the lifecycle itself keeps a sender alive.
    pub async fn next_failure(&mut self) -> &'static str {
        self.failure_rx.recv().await.unwrap_or("lifecycle")
    }

    /// Aborts plain tasks first so producers go quiet, then stops workers in reverse start order:
    /// front ends (HTTP, Suricata) before the consumers that drain what they produced, and the
    /// data plane last.
    pub async fn terminate(&mut self) {
        for task in self.tasks.drain(..) {
            task.handle.abort();
            if let Err(err) = task.handle.await
                && !err.is_cancelled()
            {
                log!(SystemError::UnexpectedError(format!(
                    "background task '{}' failed during shutdown: {err}",
                    task.name
                )));
            }
        }

        while let Some(worker) = self.workers.pop() {
            worker.stop(Self::STOP_DEADLINE).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::UnboundedSender;

    use super::*;

    fn recording_worker(name: &'static str, order: UnboundedSender<&'static str>) -> Worker {
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = rx.await;
            let _ = order.send(name);
        });
        Worker::task(name, tx, handle)
    }

    #[tokio::test]
    async fn terminate_stops_workers_in_reverse_start_order() {
        let (order_tx, mut order_rx) = mpsc::unbounded_channel();
        let mut lifecycle = Lifecycle::default();
        lifecycle.register(recording_worker("data_plane", order_tx.clone()));
        lifecycle.register(recording_worker("audit", order_tx.clone()));
        lifecycle.register(recording_worker("http", order_tx));

        lifecycle.terminate().await;

        let mut order = Vec::new();
        while let Ok(name) = order_rx.try_recv() {
            order.push(name);
        }
        assert_eq!(order, vec!["http", "audit", "data_plane"]);
    }

    #[tokio::test]
    async fn terminate_aborts_plain_tasks() {
        let mut lifecycle = Lifecycle::default();
        let (_tx, rx) = oneshot::channel::<()>();
        lifecycle.spawn("forever", async move {
            let _ = rx.await;
        });

        lifecycle.terminate().await;

        assert!(lifecycle.tasks.is_empty());
    }

    #[tokio::test]
    async fn reported_failure_is_observed() {
        let mut lifecycle = Lifecycle::default();
        lifecycle.failure_reporter().report("http_server");

        assert_eq!(lifecycle.next_failure().await, "http_server");
    }
}
