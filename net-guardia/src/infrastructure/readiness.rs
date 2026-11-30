use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Instant;

use crate::core::inference::runner::Inference;
use crate::interface::system::http_runtime::{ReadinessQuery, ReadySnapshot, ReadySubsystems};

/// Subsystem flags set by the lifecycle as subsystems start, degrade and stop.
pub struct ReadinessState {
    pub db_connected: AtomicBool,
    pub soar_engine_running: AtomicBool,
    pub soar_blocks_recovered: AtomicBool,
    pub ebpf_attached: AtomicBool,
    pub started_at: Instant,
}

impl ReadinessState {
    pub fn new() -> Self {
        Self {
            db_connected: AtomicBool::new(false),
            soar_engine_running: AtomicBool::new(false),
            soar_blocks_recovered: AtomicBool::new(false),
            ebpf_attached: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }

    /// Sets `flag` and returns a guard that clears it when dropped, so a flag owned by a task
    /// stays true only while that task is alive, however it ends.
    pub fn mark_running(self: &Arc<Self>, flag: fn(&ReadinessState) -> &AtomicBool) -> RunningGuard {
        flag(self).store(true, SeqCst);
        RunningGuard {
            state: self.clone(),
            flag,
        }
    }
}

pub struct RunningGuard {
    state: Arc<ReadinessState>,
    flag: fn(&ReadinessState) -> &AtomicBool,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        (self.flag)(&self.state).store(false, SeqCst);
    }
}

/// Readiness as served by `/health/ready`: lifecycle flags plus model state read live, so a model
/// loaded or lost after startup is reflected without anyone re-sampling it.
pub struct ReadinessProbe {
    state: Arc<ReadinessState>,
    inference: Arc<Inference>,
}

impl ReadinessProbe {
    pub fn new(state: Arc<ReadinessState>, inference: Arc<Inference>) -> Self {
        Self { state, inference }
    }
}

impl ReadinessQuery for ReadinessProbe {
    fn snapshot(&self, ready: bool) -> ReadySnapshot {
        ReadySnapshot {
            ready,
            subsystems: ReadySubsystems {
                db_connected: self.state.db_connected.load(SeqCst),
                ml_model_loaded: self.inference.is_active(),
                soar_engine_running: self.state.soar_engine_running.load(SeqCst),
                soar_blocks_recovered: self.state.soar_blocks_recovered.load(SeqCst),
                ebpf_attached: self.state.ebpf_attached.load(SeqCst),
            },
            uptime_secs: self.state.started_at.elapsed().as_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::time::SystemTime;

    use arc_swap::ArcSwap;

    use super::*;
    use crate::core::inference::model_adapter::ModelSourceState;
    use crate::domain::common::config::AppConfig;

    fn probe(state: Arc<ReadinessState>) -> (ReadinessProbe, Arc<Inference>) {
        let app_config = Arc::new(ArcSwap::from_pointee(AppConfig::defaults()));
        let inference = Arc::new(Inference::new(ModelSourceState::Dormant, app_config));
        (ReadinessProbe::new(state, inference.clone()), inference)
    }

    #[test]
    fn running_guard_clears_flag_on_drop() {
        let state = Arc::new(ReadinessState::new());

        let guard = state.mark_running(|s| &s.soar_engine_running);
        assert!(state.soar_engine_running.load(SeqCst));

        drop(guard);
        assert!(!state.soar_engine_running.load(SeqCst));
    }

    #[tokio::test]
    async fn running_guard_clears_flag_when_task_is_aborted() {
        let state = Arc::new(ReadinessState::new());
        let guard = state.mark_running(|s| &s.soar_engine_running);
        let handle = tokio::spawn(async move {
            let _guard = guard;
            pending::<()>().await;
        });

        handle.abort();
        let _ = handle.await;

        assert!(!state.soar_engine_running.load(SeqCst));
    }

    #[test]
    fn model_readiness_follows_live_model_state() {
        let (probe, inference) = probe(Arc::new(ReadinessState::new()));
        assert!(!probe.snapshot(true).subsystems.ml_model_loaded);

        inference.swap_state(ModelSourceState::Error {
            msg: "sidecar missing".to_string(),
            since: SystemTime::now(),
            last_attempted_path: None,
        });
        assert!(!probe.snapshot(true).subsystems.ml_model_loaded);
    }

    #[test]
    fn block_recovery_flag_is_reported() {
        let state = Arc::new(ReadinessState::new());
        let (probe, _inference) = probe(state.clone());
        assert!(!probe.snapshot(true).subsystems.soar_blocks_recovered);

        state.soar_blocks_recovered.store(true, SeqCst);
        assert!(probe.snapshot(true).subsystems.soar_blocks_recovered);
    }
}
