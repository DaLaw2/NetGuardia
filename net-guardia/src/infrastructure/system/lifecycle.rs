use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use macros::log;
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::common::error::system::SystemError;
use crate::common::log::system::SystemLog;
use crate::infrastructure::health::{TaskExit, TaskFailure, TaskHealth};

const CRITICAL_TASKS: [&str; 3] = ["detection_orchestrator", "soar_threat_consumer", "http_server"];

type Restart = Box<dyn FnMut() -> BoxFuture<'static, Ended> + Send>;

#[derive(Default)]
pub struct Lifecycle {
    graceful_tasks: Vec<NamedGracefulTask>,
    tasks: Vec<NamedTask>,
    supervisor: Supervisor,
}

struct NamedGracefulTask {
    name: &'static str,
    tx: oneshot::Sender<()>,
    task: NamedTask,
}

struct NamedTask {
    name: &'static str,
    handle: JoinHandle<()>,
    abort: AbortHandle,
}

#[derive(Clone, Default)]
struct Supervisor {
    task_health: Arc<TaskHealth>,
    stopping: Arc<AtomicBool>,
    backoff: Backoff,
}

#[derive(Clone, Copy)]
struct Backoff {
    initial: Duration,
    max: Duration,
    max_restarts: u32,
    healthy_run: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            max_restarts: 8,
            healthy_run: Duration::from_secs(300),
        }
    }
}

enum Ended {
    Completed,
    Returned,
    Panicked(String),
    Cancelled,
}

impl Ended {
    fn from_exit(exit: TaskExit) -> Self {
        match exit {
            TaskExit::Completed => Self::Completed,
            TaskExit::Unexpected => Self::Returned,
        }
    }

    fn from_join<T: Into<TaskExit>>(result: Result<T, JoinError>) -> Self {
        match result {
            Ok(output) => Self::from_exit(output.into()),
            Err(err) => match err.try_into_panic() {
                Ok(payload) => Self::Panicked(panic_message(payload.as_ref())),
                Err(_) => Self::Cancelled,
            },
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::Completed => "finished".to_string(),
            Self::Returned => "returned unexpectedly".to_string(),
            Self::Panicked(message) => format!("panicked: {message}"),
            Self::Cancelled => "cancelled".to_string(),
        }
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| message.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

fn inline<F>(future: F) -> BoxFuture<'static, Ended>
where
    F: Future<Output = TaskExit> + Send + 'static,
{
    Box::pin(async move {
        match AssertUnwindSafe(future).catch_unwind().await {
            Ok(exit) => Ended::from_exit(exit),
            Err(payload) => Ended::Panicked(panic_message(payload.as_ref())),
        }
    })
}

impl Supervisor {
    async fn run(self, name: &'static str, mut attempt: BoxFuture<'static, Ended>, mut restart: Option<Restart>) {
        let critical = CRITICAL_TASKS.contains(&name);
        let mut restarts = 0u32;
        loop {
            let started = Instant::now();
            let ended = loop {
                tokio::select! {
                    ended = &mut attempt => break ended,
                    _ = sleep_until(started + self.backoff.healthy_run), if restarts > 0 => {
                        restarts = 0;
                        self.task_health.clear(name);
                        log!(SystemLog::TaskRecovered(name));
                    }
                }
            };

            if self.stopping.load(Ordering::SeqCst) {
                if let Ended::Panicked(_) = ended {
                    log!(SystemError::UnexpectedError(format!(
                        "background task '{name}' failed during shutdown: {}",
                        ended.reason()
                    )));
                }
                return;
            }

            if let Ended::Completed = ended {
                self.task_health.clear(name);
                log!(SystemLog::TaskCompleted(name));
                return;
            }

            let reason = ended.reason();
            match restart.as_mut() {
                Some(start) if restarts < self.backoff.max_restarts => {
                    let delay = self
                        .backoff
                        .initial
                        .checked_mul(2u32.saturating_pow(restarts))
                        .map_or(self.backoff.max, |delay| delay.min(self.backoff.max));
                    restarts += 1;
                    log!(SystemLog::TaskRestarting(
                        name,
                        reason.clone(),
                        restarts,
                        delay.as_millis()
                    ));
                    self.task_health.record(
                        name,
                        TaskFailure {
                            reason,
                            restarting: true,
                            critical,
                        },
                    );
                    sleep(delay).await;
                    if self.stopping.load(Ordering::SeqCst) {
                        return;
                    }
                    attempt = start();
                }
                _ => {
                    log!(SystemLog::TaskFailed(name, reason.clone()));
                    self.task_health.record(
                        name,
                        TaskFailure {
                            reason,
                            restarting: false,
                            critical,
                        },
                    );
                    return;
                }
            }
        }
    }
}

impl Lifecycle {
    const GRACEFUL_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(task_health: Arc<TaskHealth>) -> Self {
        Self {
            supervisor: Supervisor {
                task_health,
                ..Supervisor::default()
            },
            ..Self::default()
        }
    }

    pub fn graceful<T>(&mut self, name: &'static str, tx: oneshot::Sender<()>, handle: JoinHandle<T>)
    where
        T: Into<TaskExit> + Send + 'static,
    {
        let task = self.supervise_handle(name, handle);
        self.graceful_tasks.push(NamedGracefulTask { name, tx, task });
    }

    pub fn spawn<F>(&mut self, name: &'static str, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.supervise(name, inline(future.map(TaskExit::from)), None);
    }

    pub fn spawn_restartable<M, F>(&mut self, name: &'static str, mut make: M)
    where
        M: FnMut() -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn_restartable_finite(name, move || make().map(TaskExit::from));
    }

    pub fn spawn_restartable_finite<M, F>(&mut self, name: &'static str, mut make: M)
    where
        M: FnMut() -> F + Send + 'static,
        F: Future<Output = TaskExit> + Send + 'static,
    {
        let first = inline(make());
        self.supervise(name, first, Some(Box::new(move || inline(make()))));
    }

    pub fn track<T>(&mut self, name: &'static str, handle: JoinHandle<T>)
    where
        T: Into<TaskExit> + Send + 'static,
    {
        let task = self.supervise_handle(name, handle);
        self.tasks.push(task);
    }

    pub fn begin_shutdown(&self) {
        self.supervisor.stopping.store(true, Ordering::SeqCst);
    }

    fn supervise(&mut self, name: &'static str, first: BoxFuture<'static, Ended>, restart: Option<Restart>) {
        let handle = tokio::spawn(self.supervisor.clone().run(name, first, restart));
        let abort = handle.abort_handle();
        self.tasks.push(NamedTask { name, handle, abort });
    }

    fn supervise_handle<T>(&self, name: &'static str, handle: JoinHandle<T>) -> NamedTask
    where
        T: Into<TaskExit> + Send + 'static,
    {
        let abort = handle.abort_handle();
        let attempt: BoxFuture<'static, Ended> = Box::pin(async move { Ended::from_join(handle.await) });
        let handle = tokio::spawn(self.supervisor.clone().run(name, attempt, None));
        NamedTask { name, handle, abort }
    }

    pub async fn terminate(&mut self) {
        self.begin_shutdown();
        let mut graceful_tasks = Vec::new();
        for graceful in self.graceful_tasks.drain(..) {
            if graceful.tx.send(()).is_err() {
                log!(SystemError::UnexpectedError(format!(
                    "failed to signal graceful shutdown for '{}'",
                    graceful.name
                )));
            }
            graceful_tasks.push(graceful.task);
        }

        for mut task in graceful_tasks {
            if timeout(Self::GRACEFUL_TIMEOUT, &mut task.handle).await.is_err() {
                task.abort.abort();
                Self::join(task).await;
            }
        }

        for task in self.tasks.drain(..) {
            task.abort.abort();
            Self::join(task).await;
        }
    }

    async fn join(task: NamedTask) {
        if let Err(err) = task.handle.await
            && !err.is_cancelled()
        {
            log!(SystemError::UnexpectedError(format!(
                "background task '{}' failed during shutdown: {err}",
                task.name
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    fn lifecycle() -> (Lifecycle, Arc<TaskHealth>) {
        let task_health = Arc::new(TaskHealth::default());
        let lifecycle = Lifecycle {
            supervisor: Supervisor {
                task_health: task_health.clone(),
                backoff: Backoff {
                    initial: Duration::from_millis(1),
                    max: Duration::from_millis(4),
                    max_restarts: 3,
                    healthy_run: Duration::from_secs(60),
                },
                ..Supervisor::default()
            },
            ..Lifecycle::default()
        };
        (lifecycle, task_health)
    }

    async fn settle() {
        sleep(Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn panicking_restartable_task_is_restarted_and_reported() {
        let (mut lifecycle, task_health) = lifecycle();
        let runs = Arc::new(AtomicU32::new(0));
        let counter = runs.clone();
        lifecycle.spawn_restartable("ttl_scheduler", move || {
            let run = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if run == 0 {
                    panic!("sweep exploded");
                }
                std::future::pending::<()>().await;
            }
        });
        settle().await;

        assert_eq!(runs.load(Ordering::SeqCst), 2);
        let issues = task_health.issues();
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("ttl_scheduler"));
        assert!(issues[0].contains("restarting"));
        assert!(issues[0].contains("sweep exploded"));
        assert_eq!(task_health.critical_failure(), None);
        lifecycle.terminate().await;
    }

    #[tokio::test]
    async fn restartable_task_fails_after_restart_budget() {
        let (mut lifecycle, task_health) = lifecycle();
        let runs = Arc::new(AtomicU32::new(0));
        let counter = runs.clone();
        lifecycle.spawn_restartable("soar_threat_consumer", move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async {}
        });
        settle().await;

        assert_eq!(runs.load(Ordering::SeqCst), 4);
        assert_eq!(task_health.critical_failure(), Some("soar_threat_consumer"));
        lifecycle.terminate().await;
    }

    #[tokio::test]
    async fn ended_non_restartable_task_is_marked_failed() {
        let (mut lifecycle, task_health) = lifecycle();
        lifecycle.spawn("beaconing_detector", async {});
        settle().await;

        let issues = task_health.issues();
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("beaconing_detector"));
        assert!(issues[0].contains("failed"));
        assert_eq!(task_health.critical_failure(), None);
        lifecycle.terminate().await;
    }

    #[tokio::test]
    async fn task_finishing_by_design_is_not_reported() {
        let (mut lifecycle, task_health) = lifecycle();
        lifecycle.spawn_restartable_finite("model_watcher", || async { TaskExit::Completed });
        let (tx, rx) = oneshot::channel::<()>();
        lifecycle.graceful("suricata_manager", tx, tokio::spawn(async { TaskExit::Completed }));
        drop(rx);
        settle().await;

        assert!(task_health.issues().is_empty());
        assert_eq!(task_health.critical_failure(), None);
        lifecycle.terminate().await;
    }

    #[tokio::test]
    async fn watchdog_gate_closes_when_critical_task_fails() {
        let (mut lifecycle, task_health) = lifecycle();
        let (tx, rx) = oneshot::channel::<()>();
        lifecycle.track(
            "detection_orchestrator",
            tokio::spawn(async move {
                let _ = rx.await;
            }),
        );
        settle().await;
        assert_eq!(task_health.critical_failure(), None);

        drop(tx);
        settle().await;
        assert_eq!(task_health.critical_failure(), Some("detection_orchestrator"));
        lifecycle.terminate().await;
    }

    #[tokio::test]
    async fn tasks_ending_during_terminate_are_not_reported() {
        let (mut lifecycle, task_health) = lifecycle();
        let (tx, rx) = oneshot::channel::<()>();
        lifecycle.graceful(
            "system_health",
            tx,
            tokio::spawn(async move {
                let _ = rx.await;
            }),
        );
        lifecycle.spawn("detection_orchestrator", std::future::pending::<()>());
        lifecycle.terminate().await;

        assert!(task_health.issues().is_empty());
        assert_eq!(task_health.critical_failure(), None);
    }
}
