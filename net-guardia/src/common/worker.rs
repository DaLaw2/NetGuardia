use std::thread;
use std::time::Duration;

use macros::log;
use tokio::sync::oneshot;
use tokio::task::{self, spawn_blocking};
use tokio::time::timeout;

use crate::common::log::system::SystemLog;

/// A long-running unit of work (OS thread or Tokio task) that stops on a oneshot signal and is
/// joined, so its owner can tell when it has actually exited.
pub struct Worker {
    name: String,
    shutdown: Option<oneshot::Sender<()>>,
    join: Join,
}

enum Join {
    Thread(thread::JoinHandle<()>),
    Task(task::JoinHandle<()>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkerExit {
    Finished,
    Panicked,
    TimedOut,
}

impl Worker {
    pub fn thread(name: impl Into<String>, shutdown: oneshot::Sender<()>, handle: thread::JoinHandle<()>) -> Self {
        Self {
            name: name.into(),
            shutdown: Some(shutdown),
            join: Join::Thread(handle),
        }
    }

    pub fn task(name: impl Into<String>, shutdown: oneshot::Sender<()>, handle: task::JoinHandle<()>) -> Self {
        Self {
            name: name.into(),
            shutdown: Some(shutdown),
            join: Join::Task(handle),
        }
    }

    /// Asks the worker to exit. A worker that already exited dropped its receiver, which is fine.
    pub fn signal(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    /// Waits up to `deadline` for the worker to exit. A task that overruns is aborted; a thread
    /// cannot be, so it is left to finish on its own.
    pub async fn join(self, deadline: Duration) -> WorkerExit {
        let exit = match self.join {
            Join::Task(mut handle) => match timeout(deadline, &mut handle).await {
                Ok(Ok(())) => WorkerExit::Finished,
                Ok(Err(err)) if err.is_cancelled() => WorkerExit::Finished,
                Ok(Err(_)) => WorkerExit::Panicked,
                Err(_) => {
                    handle.abort();
                    WorkerExit::TimedOut
                }
            },
            Join::Thread(handle) => match timeout(deadline, spawn_blocking(move || handle.join())).await {
                Ok(Ok(Ok(()))) => WorkerExit::Finished,
                Ok(Ok(Err(_)) | Err(_)) => WorkerExit::Panicked,
                Err(_) => WorkerExit::TimedOut,
            },
        };
        match exit {
            WorkerExit::Finished => {}
            WorkerExit::Panicked => log!(SystemLog::WorkerPanicked(self.name)),
            WorkerExit::TimedOut => log!(SystemLog::WorkerStopTimedOut(self.name, deadline.as_millis() as u64)),
        }
        exit
    }

    pub async fn stop(mut self, deadline: Duration) -> WorkerExit {
        self.signal();
        self.join(deadline).await
    }
}

/// Signals every worker first so they wind down concurrently, then joins them in order.
pub async fn stop_all(workers: Vec<Worker>, deadline: Duration) {
    let mut workers = workers;
    for worker in &mut workers {
        worker.signal();
    }
    for worker in workers {
        worker.join(deadline).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::oneshot::error::TryRecvError;
    use tokio::time::sleep;

    use super::*;

    fn thread_worker(exited: Arc<AtomicBool>) -> Worker {
        let (tx, mut rx) = oneshot::channel::<()>();
        let handle = thread::spawn(move || {
            while matches!(rx.try_recv(), Err(TryRecvError::Empty)) {
                thread::sleep(Duration::from_millis(1));
            }
            exited.store(true, Ordering::SeqCst);
        });
        Worker::thread("test-thread", tx, handle)
    }

    #[tokio::test]
    async fn stop_joins_thread_worker() {
        let exited = Arc::new(AtomicBool::new(false));
        let worker = thread_worker(exited.clone());

        assert_eq!(worker.stop(Duration::from_secs(5)).await, WorkerExit::Finished);
        assert!(exited.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stop_joins_task_worker() {
        let exited = Arc::new(AtomicBool::new(false));
        let (tx, rx) = oneshot::channel::<()>();
        let flag = exited.clone();
        let handle = tokio::spawn(async move {
            let _ = rx.await;
            flag.store(true, Ordering::SeqCst);
        });

        let worker = Worker::task("test-task", tx, handle);

        assert_eq!(worker.stop(Duration::from_secs(5)).await, WorkerExit::Finished);
        assert!(exited.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn task_ignoring_signal_is_aborted_after_deadline() {
        let (tx, _rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async {
            sleep(Duration::from_secs(3600)).await;
        });

        let worker = Worker::task("stuck-task", tx, handle);

        assert_eq!(worker.stop(Duration::from_millis(20)).await, WorkerExit::TimedOut);
    }

    #[tokio::test]
    async fn stop_all_stops_every_worker() {
        let flags: Vec<_> = (0..3).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let workers = flags.iter().map(|flag| thread_worker(flag.clone())).collect();

        stop_all(workers, Duration::from_secs(5)).await;

        assert!(flags.iter().all(|flag| flag.load(Ordering::SeqCst)));
    }
}
